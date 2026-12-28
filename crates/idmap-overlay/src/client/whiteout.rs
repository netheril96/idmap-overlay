//! One-time lazy AUFS-to-native `overlayfs` whiteout normalization for lower layers.
//!
//! When Podman (`containers/storage`) uses any `mount_program`, it disables native overlay diff
//! and extracts/commits whiteouts in AUFS format:
//! - 0-byte regular file `.wh.<name>` -> native `char 0,0` whiteout node `<name>`
//! - 0-byte regular file `.wh..wh..opq` -> `user.overlay.opaque="y"` xattr on the parent dir
//!
//! Native kernel `overlayfs` only recognizes `char 0,0` nodes and `user.overlay.opaque="y"`.
//! This module normalizes each `lowerdir` (never `upperdir` or `workdir`) in place inside the
//! caller's namespace before mounting, and records that in an xattr so that subsequent mounts hit
//! an `O(1)` lock-free fast path.
//!
//! The xattr is on the parent of the layer root, because an image can set any `user.*` xattr on
//! the layer root itself.

use std::ffi::CString;
use std::fs;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{
    AtFlags, CWD, FileType, FlockOperation, Mode, OFlags, RawDir, Statx, StatxFlags, Timespec,
    Timestamps, XattrFlags, fgetxattr, flock, fremovexattr, fsetxattr, fstat, futimens, mknodat,
    openat, statat, statx, unlinkat,
};
use rustix::io::{self, Errno};
use rustix::path::Arg;
use rustix::process::{Resource, getrlimit};

use crate::client::ClientError;

/// Marker that older versions set on the layer root itself. It is never trusted, because an image
/// can contain it, and is removed when the layer is normalized.
pub const LEGACY_WHITEOUT_MARKER_XATTR: &str = "user.idmap-overlay.wh-v1";

const OVERLAY_OPAQUE_XATTR: &str = "user.overlay.opaque";
const OVERLAY_OPAQUE_VALUE: &[u8] = b"y";

const WHITEOUT_PREFIX: &[u8] = b".wh.";
const AUFS_OPAQUE_NAME: &[u8] = b".wh..wh..opq";
const AUFS_META_PREFIX: &[u8] = b".wh..wh.";

const INITIAL_DIRENT_BUF_CAP: usize = 8192;
const MAX_DIRENT_BUF_CAP: usize = 1024 * 1024;

/// How long to wait for another process to finish normalizing the same layer.
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Upper bound on how deeply nested the directories of a layer may be.
const MAX_DFS_DEPTH: u64 = 512;

/// RAII exclusive `flock(2)` guard on a directory FD.
struct FlockGuard<'a> {
    fd: BorrowedFd<'a>,
}

impl<'a> FlockGuard<'a> {
    /// Locks `fd`, retrying every `interval` while another process holds the lock.
    ///
    /// Returns `Errno::TIMEDOUT` if the lock is still held after `timeout`. It is always tried at
    /// least once.
    fn lock_exclusive_bounded(
        fd: BorrowedFd<'a>,
        timeout: Duration,
        interval: Duration,
    ) -> io::Result<Self> {
        let start = Instant::now();
        let deadline = start.checked_add(timeout).unwrap_or(start);
        loop {
            match flock(fd, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Self { fd }),
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(e) => return Err(e),
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Errno::TIMEDOUT);
            }
            thread::sleep(interval.min(deadline - now));
        }
    }
}

impl Drop for FlockGuard<'_> {
    fn drop(&mut self) {
        let _ = flock(self.fd, FlockOperation::Unlock);
    }
}

enum WhiteoutAction {
    Opaque,
    Entry(CString),
}

/// Returns the name of the xattr, set on the parent of a layer root, that marks the layer root with
/// inode number `ino` as normalized.
#[must_use]
pub fn whiteout_marker_xattr_for_inode(ino: u64) -> String {
    format!("user.idmap-overlay.wh-v1.{ino:x}")
}

/// Returns the value that the marker of the layer root `fd` must have to be valid.
///
/// It identifies the inode by its creation time, so that a marker left behind by a deleted layer
/// does not apply to a new one that reuses the inode number. If the filesystem does not report
/// creation times, the value has the `ctime` instead, and any change to the inode invalidates the
/// marker.
pub fn whiteout_marker_value_for_fd(fd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    let stx = statx(
        fd,
        c"",
        AtFlags::EMPTY_PATH,
        StatxFlags::CTIME | StatxFlags::BTIME,
    )?;
    Ok(marker_value_from_statx(&stx))
}

fn marker_value_from_statx(stx: &Statx) -> Vec<u8> {
    let (kind, time) = if stx.stx_mask & StatxFlags::BTIME.bits() != 0 {
        ('b', &stx.stx_btime)
    } else {
        ('c', &stx.stx_ctime)
    };
    format!("v2:{kind}:{}.{}", time.tv_sec, time.tv_nsec).into_bytes()
}

/// The marker xattr of one layer root, on the parent directory.
struct ParentMarker {
    parent_fd: OwnedFd,
    xattr: String,
}

impl ParentMarker {
    /// Returns whether the layer root `root_fd` is marked as normalized.
    fn is_valid(&self, root_fd: BorrowedFd<'_>) -> io::Result<bool> {
        let expected = whiteout_marker_value_for_fd(root_fd)?;
        let mut buf = [0u8; 64];
        let read = fgetxattr(&self.parent_fd, &self.xattr, &mut buf);
        marker_read_matches(read.map(|n| &buf[..n]), &expected)
    }

    /// Marks the layer root `root_fd` as normalized, if the parent can store the marker.
    ///
    /// Must be called after the last change to the layer root, which may alter its `ctime`.
    fn stamp(&self, root_fd: BorrowedFd<'_>) -> io::Result<()> {
        let value = whiteout_marker_value_for_fd(root_fd)?;
        tolerate_unstampable_parent(fsetxattr(
            &self.parent_fd,
            &self.xattr,
            &value,
            XattrFlags::empty(),
        ))
    }
}

/// Interprets the result of reading a marker. Errors that only mean that there is no usable marker
/// count as a mismatch, including `ERANGE` for a value longer than any valid one.
fn marker_read_matches(read: io::Result<&[u8]>, expected: &[u8]) -> io::Result<bool> {
    match read {
        Ok(value) => Ok(value == expected),
        Err(Errno::NODATA | Errno::OPNOTSUPP | Errno::RANGE | Errno::ACCESS | Errno::PERM) => {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Ignores errors that mean the parent directory cannot store a marker. The layer is already
/// normalized by then, so the only consequence is that the next mount scans it again.
fn tolerate_unstampable_parent(res: io::Result<()>) -> io::Result<()> {
    match res {
        Err(
            Errno::ROFS
            | Errno::ACCESS
            | Errno::PERM
            | Errno::OPNOTSUPP
            | Errno::NOSPC
            | Errno::DQUOT,
        ) => Ok(()),
        other => other,
    }
}

fn classify_whiteout_name(name: &[u8]) -> Option<WhiteoutAction> {
    if name == AUFS_OPAQUE_NAME {
        return Some(WhiteoutAction::Opaque);
    }
    if !name.starts_with(WHITEOUT_PREFIX) || name.starts_with(AUFS_META_PREFIX) {
        return None;
    }
    let target = &name[WHITEOUT_PREFIX.len()..];
    if target.is_empty()
        || target == b"."
        || target == b".."
        || target.contains(&b'/')
        || target.contains(&0)
    {
        return None;
    }
    CString::new(target).ok().map(WhiteoutAction::Entry)
}

struct DirFrame {
    fd: OwnedFd,
    pending_subdirs: Vec<CString>,
}

fn open_dir_nofollow(dir_fd: impl AsFd, path: impl Arg) -> io::Result<OwnedFd> {
    openat(
        dir_fd,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Opens the layer root at the canonical path `canon`, along with its marker.
///
/// There is no marker if `canon` is `/`, if the parent directory is not readable, or if it is on
/// another filesystem, where the inode number would not identify the layer root.
fn open_layer_root(canon: &Path) -> io::Result<(OwnedFd, Option<ParentMarker>)> {
    let (Some(parent), Some(name)) = (canon.parent(), canon.file_name()) else {
        return Ok((open_dir_nofollow(CWD, canon)?, None));
    };
    let parent_fd = match open_dir_nofollow(CWD, parent) {
        Ok(fd) => fd,
        Err(Errno::ACCESS | Errno::PERM) => return Ok((open_dir_nofollow(CWD, canon)?, None)),
        Err(e) => return Err(e),
    };
    let root_fd = open_dir_nofollow(&parent_fd, name)?;
    let root_st = fstat(&root_fd)?;
    let marker = (fstat(&parent_fd)?.st_dev == root_st.st_dev).then(|| ParentMarker {
        parent_fd,
        xattr: whiteout_marker_xattr_for_inode(root_st.st_ino),
    });
    Ok((root_fd, marker))
}

fn open_subdir(parent_fd: BorrowedFd<'_>, name: &CString) -> Result<OwnedFd, ClientError> {
    open_dir_nofollow(parent_fd, name).map_err(|e| {
        ClientError::Runtime(format!(
            "failed to open subdirectory '{}' during whiteout normalization: {e}",
            name.to_string_lossy()
        ))
    })
}

/// Returns how deep the walk may descend below the layer root. It keeps one descriptor open per
/// level, so this leaves half of `soft_nofile` (`None` if unlimited) for other descriptors.
fn compute_max_dfs_depth(soft_nofile: Option<u64>) -> usize {
    soft_nofile.map_or(MAX_DFS_DEPTH, |n| (n / 2).min(MAX_DFS_DEPTH)) as usize
}

/// Normalizes AUFS `.wh.*` whiteouts inside a single `lowerdir` to native kernel `overlayfs`
/// `char 0,0` whiteouts and `user.overlay.opaque="y"` xattrs.
///
/// Must ONLY be called on `lowerdir`s (never `upperdir` or `workdir`).
///
/// Fast path: if the parent directory has a valid marker for this layer root, returns immediately
/// without acquiring `flock` or walking the directory tree. A marker on the layer root itself is
/// ignored.
///
/// Slow path: acquires an exclusive `flock` on the canonicalized layer root, re-checks the marker,
/// walks the tree iteratively using `O(tree depth)` open file descriptors without following
/// symlinks, performs crash-safe conversions (`mknodat` before `unlinkat`), restores modified
/// directory `(atime, mtime)`, removes [`LEGACY_WHITEOUT_MARKER_XATTR`] from the layer root, and
/// stamps the marker on the parent directory. Fails closed without stamping the marker on any
/// conversion error, or if directories are nested more than 512 levels deep (fewer if
/// `RLIMIT_NOFILE` is below 1024). Also fails if another process holds the lock for more than 5
/// seconds. If the parent directory cannot hold a marker, the layer is still normalized, but every
/// mount takes the slow path.
///
/// Returns the canonical path of the layer root and the `O_RDONLY` descriptor that was used to
/// normalize it, which no longer holds the lock.
pub fn normalize_lower_whiteouts(lower_path: &Path) -> Result<(PathBuf, OwnedFd), ClientError> {
    let max_depth = compute_max_dfs_depth(getrlimit(Resource::Nofile).current);
    normalize_lower_whiteouts_with_max_depth(lower_path, max_depth)
}

/// Implements [`normalize_lower_whiteouts`], failing if a directory is more than `max_depth` levels
/// below the layer root.
fn normalize_lower_whiteouts_with_max_depth(
    lower_path: &Path,
    max_depth: usize,
) -> Result<(PathBuf, OwnedFd), ClientError> {
    let canon = fs::canonicalize(lower_path).map_err(|e| {
        ClientError::Runtime(format!(
            "failed to canonicalize lowerdir '{}' for whiteout normalization: {e}",
            lower_path.display()
        ))
    })?;

    let (root_fd, parent_marker) = open_layer_root(&canon).map_err(|e| {
        ClientError::Runtime(format!(
            "failed to open lowerdir '{}' for whiteout normalization: {e}",
            canon.display()
        ))
    })?;
    normalize_layer_root(&canon, root_fd.as_fd(), parent_marker.as_ref(), max_depth)?;
    Ok((canon, root_fd))
}

/// Normalizes the layer root `root_fd`, opened from the canonical path `canon`, unless
/// `parent_marker` says that it already is. Releases the lock before returning.
fn normalize_layer_root(
    canon: &Path,
    root_fd: BorrowedFd<'_>,
    parent_marker: Option<&ParentMarker>,
    max_depth: usize,
) -> Result<(), ClientError> {
    let is_normalized = || match parent_marker {
        Some(marker) => marker.is_valid(root_fd).map_err(|e| {
            ClientError::Runtime(format!(
                "failed to read the whiteout marker of lowerdir '{}': {e}",
                canon.display()
            ))
        }),
        None => Ok(false),
    };

    // Fast path: already normalized.
    if is_normalized()? {
        return Ok(());
    }

    // Slow path: serialize per-layer normalization across concurrent mounts.
    let _lock = FlockGuard::lock_exclusive_bounded(root_fd, LOCK_TIMEOUT, LOCK_POLL_INTERVAL)
        .map_err(|e| {
            ClientError::Runtime(format!(
                "flock(LOCK_EX) on lowerdir '{}' failed: {e}",
                canon.display()
            ))
        })?;

    // Double-check under exclusive lock in case a peer just finished normalizing.
    if is_normalized()? {
        return Ok(());
    }

    let mut dirent_buf: Vec<u8> = Vec::with_capacity(INITIAL_DIRENT_BUF_CAP);

    // Iterative DFS holding at most `O(tree depth)` open directory FDs at once (never `O(breadth)`).
    let mut root_pending = process_dir(root_fd, &mut dirent_buf)?;

    let mut stack: Vec<DirFrame> = Vec::new();
    loop {
        // `stack` has one frame per level between the layer root and the next child.
        let child_depth = stack.len() + 1;
        let (parent_fd, pending_subdirs) = match stack.last_mut() {
            Some(top) => (top.fd.as_fd(), &mut top.pending_subdirs),
            None => (root_fd, &mut root_pending),
        };
        let Some(name) = pending_subdirs.pop() else {
            if stack.pop().is_none() {
                break;
            }
            continue;
        };
        if child_depth > max_depth {
            return Err(ClientError::Runtime(format!(
                "whiteout normalization of lowerdir '{}' failed: directories are nested deeper \
                 than the limit of {max_depth}",
                canon.display()
            )));
        }
        let child_fd = open_subdir(parent_fd, &name)?;

        let child_pending = process_dir(child_fd.as_fd(), &mut dirent_buf)?;
        if !child_pending.is_empty() {
            stack.push(DirFrame {
                fd: child_fd,
                pending_subdirs: child_pending,
            });
        }
        // Leaf directories drop and close `child_fd` immediately.
    }

    // Best effort, because nothing trusts this xattr. It may change the `ctime` of the layer root,
    // so it must happen before stamping.
    let _ = fremovexattr(root_fd, LEGACY_WHITEOUT_MARKER_XATTR);

    if let Some(marker) = parent_marker {
        marker.stamp(root_fd).map_err(|e| {
            ClientError::Runtime(format!(
                "failed to stamp the whiteout marker of lowerdir '{}': {e}",
                canon.display()
            ))
        })?;
    }
    Ok(())
}

fn process_dir(
    dir_fd: BorrowedFd<'_>,
    dirent_buf: &mut Vec<u8>,
) -> Result<Vec<CString>, ClientError> {
    let mut pending_subdirs: Vec<CString> = Vec::new();
    let mut candidates: Vec<CString> = Vec::new();

    'read: loop {
        let mut need_grow = false;
        {
            let mut iter = RawDir::new(dir_fd, dirent_buf.spare_capacity_mut());
            while let Some(entry_res) = iter.next() {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(Errno::INVAL) => {
                        need_grow = true;
                        break;
                    }
                    Err(e) => {
                        return Err(ClientError::Runtime(format!(
                            "getdents64 failed during whiteout normalization: {e}"
                        )));
                    }
                };

                let name_cstr = entry.file_name();
                let name = name_cstr.to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }

                match entry.file_type() {
                    FileType::Directory => {
                        pending_subdirs.push(name_cstr.to_owned());
                    }
                    FileType::RegularFile => {
                        // Zero stat() calls on normal files: only inspect `.wh.*` names.
                        if name.starts_with(WHITEOUT_PREFIX) {
                            candidates.push(name_cstr.to_owned());
                        }
                    }
                    FileType::Unknown => {
                        let st =
                            statat(dir_fd, name_cstr, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
                                ClientError::Runtime(format!(
                                    "statat('{}') failed during whiteout normalization: {e}",
                                    name_cstr.to_string_lossy()
                                ))
                            })?;
                        match FileType::from_raw_mode(st.st_mode) {
                            FileType::Directory => {
                                pending_subdirs.push(name_cstr.to_owned());
                            }
                            FileType::RegularFile
                                if st.st_size == 0 && name.starts_with(WHITEOUT_PREFIX) =>
                            {
                                candidates.push(name_cstr.to_owned());
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }

        if need_grow {
            let new_cap = dirent_buf.capacity().saturating_mul(2);
            if new_cap > MAX_DIRENT_BUF_CAP {
                return Err(ClientError::Runtime(
                    "getdents64 buffer exceeded maximum size during whiteout normalization"
                        .to_owned(),
                ));
            }
            dirent_buf.reserve(new_cap - dirent_buf.len());
            continue 'read;
        }
        break 'read;
    }

    if candidates.is_empty() {
        return Ok(pending_subdirs);
    }

    let mut saved_times: Option<Timestamps> = None;

    for cand_cstr in candidates {
        let Some(action) = classify_whiteout_name(cand_cstr.as_bytes()) else {
            continue;
        };

        let st = statat(dir_fd, &cand_cstr, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
            ClientError::Runtime(format!(
                "statat('{}') failed during whiteout normalization: {e}",
                cand_cstr.to_string_lossy()
            ))
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_size != 0 {
            continue;
        }

        if saved_times.is_none() {
            let dir_st = fstat(dir_fd).map_err(|e| {
                ClientError::Runtime(format!(
                    "fstat on directory failed during whiteout normalization: {e}"
                ))
            })?;
            saved_times = Some(Timestamps {
                last_access: Timespec {
                    tv_sec: dir_st.st_atime,
                    tv_nsec: i64::try_from(dir_st.st_atime_nsec).unwrap_or(0),
                },
                last_modification: Timespec {
                    tv_sec: dir_st.st_mtime,
                    tv_nsec: i64::try_from(dir_st.st_mtime_nsec).unwrap_or(0),
                },
            });
        }

        match action {
            WhiteoutAction::Opaque => {
                fsetxattr(
                    dir_fd,
                    OVERLAY_OPAQUE_XATTR,
                    OVERLAY_OPAQUE_VALUE,
                    XattrFlags::empty(),
                )
                .map_err(|e| {
                    ClientError::Runtime(format!(
                        "fsetxattr({OVERLAY_OPAQUE_XATTR}) failed for '{}': {e}",
                        cand_cstr.to_string_lossy()
                    ))
                })?;
                unlinkat(dir_fd, &cand_cstr, AtFlags::empty()).map_err(|e| {
                    ClientError::Runtime(format!(
                        "unlinkat('{}') failed during whiteout normalization: {e}",
                        cand_cstr.to_string_lossy()
                    ))
                })?;
            }
            WhiteoutAction::Entry(target_cstr) => {
                // Crash-safe ordering: create char 0,0 whiteout FIRST, then unlink `.wh.<name>`.
                match mknodat(
                    dir_fd,
                    &target_cstr,
                    FileType::CharacterDevice,
                    Mode::empty(),
                    0,
                ) {
                    Ok(()) => {}
                    Err(Errno::EXIST) => {
                        let existing = statat(dir_fd, &target_cstr, AtFlags::SYMLINK_NOFOLLOW)
                            .map_err(|e| {
                                ClientError::Runtime(format!(
                                    "statat existing whiteout target '{}' failed: {e}",
                                    target_cstr.to_string_lossy()
                                ))
                            })?;
                        if FileType::from_raw_mode(existing.st_mode) != FileType::CharacterDevice
                            || existing.st_rdev != 0
                        {
                            return Err(ClientError::Runtime(format!(
                                "cannot convert AUFS whiteout '{}': target '{}' already exists and is not a char 0,0 whiteout ({})",
                                cand_cstr.to_string_lossy(),
                                target_cstr.to_string_lossy(),
                                Errno::EXIST,
                            )));
                        }
                    }
                    Err(e) => {
                        return Err(ClientError::Runtime(format!(
                            "mknodat char 0,0 whiteout '{}' for '{}' failed: {e}",
                            target_cstr.to_string_lossy(),
                            cand_cstr.to_string_lossy(),
                        )));
                    }
                }
                unlinkat(dir_fd, &cand_cstr, AtFlags::empty()).map_err(|e| {
                    ClientError::Runtime(format!(
                        "unlinkat('{}') failed during whiteout normalization: {e}",
                        cand_cstr.to_string_lossy()
                    ))
                })?;
            }
        }
    }

    if let Some(times) = saved_times {
        let _ = futimens(dir_fd, &times);
    }

    Ok(pending_subdirs)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::{Arc, Barrier};
    use std::time::UNIX_EPOCH;

    use rustix::fs::{getxattr, lstat, setxattr, utimensat};
    use tempfile::TempDir;

    use super::*;

    fn read_xattr_opt(path: &Path, name: &str) -> Option<Vec<u8>> {
        let mut buf = [0u8; 64];
        match getxattr(path, name, &mut buf) {
            Ok(n) => Some(buf[..n].to_vec()),
            Err(Errno::NODATA) => None,
            Err(e) => panic!("unexpected getxattr({name}) on {}: {e}", path.display()),
        }
    }

    /// Returns the marker of `layer` on its parent directory.
    fn read_parent_marker(layer: &Path) -> Option<Vec<u8>> {
        let xattr = whiteout_marker_xattr_for_inode(lstat(layer).unwrap().st_ino);
        read_xattr_opt(layer.parent().unwrap(), &xattr)
    }

    fn assert_marked(layer: &Path) {
        let fd = open_dir_nofollow(CWD, layer).unwrap();
        assert_eq!(
            read_parent_marker(layer),
            Some(whiteout_marker_value_for_fd(fd.as_fd()).unwrap())
        );
        assert_eq!(read_xattr_opt(layer, LEGACY_WHITEOUT_MARKER_XATTR), None);
    }

    fn assert_char00(path: &Path) {
        let st = lstat(path).unwrap();
        assert_eq!(
            FileType::from_raw_mode(st.st_mode),
            FileType::CharacterDevice
        );
        assert_eq!(st.st_rdev, 0);
    }

    fn set_dir_mtime(path: &Path, sec: i64) {
        let times = Timestamps {
            last_access: Timespec {
                tv_sec: sec,
                tv_nsec: 0,
            },
            last_modification: Timespec {
                tv_sec: sec,
                tv_nsec: 0,
            },
        };
        utimensat(CWD, path, &times, AtFlags::empty()).unwrap();
    }

    #[test]
    fn converts_aufs_whiteouts_and_opaque_preserves_nonempty_symlinks_and_mtime() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("layer");
        let sub = layer.join("sub");
        let opaq = layer.join("opaq");
        let outside = tmp.path().join("outside_dir");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&opaq).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // 0-byte `.wh.mode000` (mode 0000) and `.wh.mode644` (mode 0644)
        let wh_000 = sub.join(".wh.mode000");
        File::create(&wh_000).unwrap();
        fs::set_permissions(&wh_000, fs::Permissions::from_mode(0o000)).unwrap();

        let wh_644 = sub.join(".wh.mode644");
        File::create(&wh_644).unwrap();
        fs::set_permissions(&wh_644, fs::Permissions::from_mode(0o644)).unwrap();

        // Non-empty `.wh.nonempty` must be preserved untouched.
        let wh_nonempty = sub.join(".wh.nonempty");
        fs::write(&wh_nonempty, b"real data").unwrap();

        // AUFS internal metadata `.wh..wh.aufs` must be left untouched.
        let wh_meta = sub.join(".wh..wh.aufs");
        File::create(&wh_meta).unwrap();

        // Symlink to outside directory containing `.wh.escape` must NEVER be followed.
        let outside_wh = outside.join(".wh.escape");
        File::create(&outside_wh).unwrap();
        symlink(&outside, layer.join("sym_to_outside")).unwrap();

        // Symlink named `.wh.symlink` must NOT be converted.
        symlink("some_target", sub.join(".wh.symlink")).unwrap();

        // `.wh..wh..opq` in `opaq/`
        let opq_file = opaq.join(".wh..wh..opq");
        File::create(&opq_file).unwrap();
        fs::write(opaq.join("kept.txt"), b"fresh").unwrap();

        // Pin known historical mtimes on modified dirs.
        const PINNED_SEC: i64 = 1_700_000_000;
        set_dir_mtime(&sub, PINNED_SEC);
        set_dir_mtime(&opaq, PINNED_SEC);

        normalize_lower_whiteouts(&layer).unwrap();

        // Both 0-byte whiteouts converted to char 0,0 and `.wh.*` unlinked.
        for name in ["mode000", "mode644"] {
            assert!(!sub.join(format!(".wh.{name}")).exists());
            let st = lstat(sub.join(name)).unwrap();
            assert_eq!(
                FileType::from_raw_mode(st.st_mode),
                FileType::CharacterDevice
            );
            assert_eq!(st.st_rdev, 0);
        }

        // Non-empty `.wh.nonempty`, `.wh..wh.aufs`, and `.wh.symlink` preserved.
        assert_eq!(fs::read(&wh_nonempty).unwrap(), b"real data");
        assert!(!sub.join("nonempty").exists());
        assert!(wh_meta.exists());
        assert_eq!(
            FileType::from_raw_mode(lstat(sub.join(".wh.symlink")).unwrap().st_mode),
            FileType::Symlink
        );

        // Symlink to outside directory was NOT followed.
        assert!(outside_wh.exists());
        assert!(!outside.join("escape").exists());

        // Opaque dir converted and `.wh..wh..opq` removed.
        assert!(!opq_file.exists());
        assert_eq!(
            read_xattr_opt(&opaq, OVERLAY_OPAQUE_XATTR).as_deref(),
            Some(OVERLAY_OPAQUE_VALUE)
        );
        assert_eq!(fs::read(opaq.join("kept.txt")).unwrap(), b"fresh");

        // Modified directory mtimes restored.
        assert_eq!(lstat(&sub).unwrap().st_mtime, PINNED_SEC);
        assert_eq!(lstat(&opaq).unwrap().st_mtime, PINNED_SEC);

        assert_marked(&layer);
    }

    #[test]
    fn fast_path_skips_rewalk_when_marker_present() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("layer");
        let sub = layer.join("sub");
        fs::create_dir_all(&sub).unwrap();

        normalize_lower_whiteouts(&layer).unwrap();
        assert_marked(&layer);

        // Plant a sentinel 0-byte `.wh.sentinel` AFTER stamping. It is in a subdirectory because the
        // marker may depend on the `ctime` of the layer root.
        let sentinel = sub.join(".wh.sentinel");
        File::create(&sentinel).unwrap();

        // Second call MUST short-circuit on the xattr fast path without walking.
        normalize_lower_whiteouts(&layer).unwrap();
        assert!(
            sentinel.exists(),
            "fast path unexpectedly re-walked stamped layer and converted sentinel"
        );
        assert!(!sub.join("sentinel").exists());
    }

    #[test]
    fn crash_recovery_allows_existing_char00_and_fails_closed_on_existing_regular_file() {
        let tmp = TempDir::new().unwrap();

        // Case 1: Pre-existing char 0,0 `foo` + `.wh.foo` (simulating crash after mknod before unlink).
        let layer_ok = tmp.path().join("layer_ok");
        fs::create_dir(&layer_ok).unwrap();
        let dir_fd = openat(
            CWD,
            &layer_ok,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        mknodat(&dir_fd, "foo", FileType::CharacterDevice, Mode::empty(), 0).unwrap();
        File::create(layer_ok.join(".wh.foo")).unwrap();

        normalize_lower_whiteouts(&layer_ok).unwrap();
        assert!(!layer_ok.join(".wh.foo").exists());
        let st = lstat(layer_ok.join("foo")).unwrap();
        assert_eq!(
            FileType::from_raw_mode(st.st_mode),
            FileType::CharacterDevice
        );
        assert_eq!(st.st_rdev, 0);
        assert_marked(&layer_ok);

        // Case 2: Pre-existing regular file `bar` + `.wh.bar` MUST fail closed (EEXIST) without stamping.
        let layer_conflict = tmp.path().join("layer_conflict");
        fs::create_dir(&layer_conflict).unwrap();
        fs::write(layer_conflict.join("bar"), b"existing").unwrap();
        File::create(layer_conflict.join(".wh.bar")).unwrap();

        let err = normalize_lower_whiteouts(&layer_conflict).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(
            err.to_string().contains("already exists"),
            "expected EEXIST conflict error, got: {err}"
        );
        assert!(layer_conflict.join(".wh.bar").exists());
        assert_eq!(fs::read(layer_conflict.join("bar")).unwrap(), b"existing");
        assert_eq!(read_parent_marker(&layer_conflict), None);
    }

    #[test]
    fn concurrent_normalizations_serialize_cleanly() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("shared_layer");
        let opaq = layer.join("opaq");
        fs::create_dir_all(&opaq).unwrap();

        for i in 0..16 {
            File::create(layer.join(format!(".wh.item{i}"))).unwrap();
        }
        File::create(opaq.join(".wh..wh..opq")).unwrap();

        let n_threads = 6;
        let barrier = Arc::new(Barrier::new(n_threads));
        let mut handles = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let b = Arc::clone(&barrier);
            let p: PathBuf = layer.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                normalize_lower_whiteouts(&p)
            }));
        }

        for h in handles {
            h.join().unwrap().unwrap();
        }

        for i in 0..16 {
            assert!(!layer.join(format!(".wh.item{i}")).exists());
            let st = lstat(layer.join(format!("item{i}"))).unwrap();
            assert_eq!(
                FileType::from_raw_mode(st.st_mode),
                FileType::CharacterDevice
            );
            assert_eq!(st.st_rdev, 0);
        }
        assert!(!opaq.join(".wh..wh..opq").exists());
        assert_eq!(
            read_xattr_opt(&opaq, OVERLAY_OPAQUE_XATTR).as_deref(),
            Some(OVERLAY_OPAQUE_VALUE)
        );
        assert_marked(&layer);
    }

    #[test]
    fn bounded_lock_succeeds_immediately_when_uncontended_and_unlocks_on_drop() {
        let tmp = TempDir::new().unwrap();
        let first = File::open(tmp.path()).unwrap();
        let second = File::open(tmp.path()).unwrap();
        let lock = |file| FlockGuard::lock_exclusive_bounded(file, Duration::ZERO, Duration::ZERO);

        let guard = lock(first.as_fd()).unwrap();
        assert_eq!(lock(second.as_fd()).err(), Some(Errno::TIMEDOUT));
        drop(guard);
        assert!(lock(second.as_fd()).is_ok());
    }

    #[test]
    fn bounded_lock_times_out_while_contended() {
        let tmp = TempDir::new().unwrap();
        let holder = File::open(tmp.path()).unwrap();
        let waiter = File::open(tmp.path()).unwrap();
        flock(&holder, FlockOperation::LockExclusive).unwrap();

        // `Duration::MAX` has no representable deadline, which must not mean waiting forever.
        for (timeout, min_wait) in [
            (Duration::from_millis(50), Duration::from_millis(50)),
            (Duration::MAX, Duration::ZERO),
        ] {
            let start = Instant::now();
            let res = FlockGuard::lock_exclusive_bounded(
                waiter.as_fd(),
                timeout,
                Duration::from_millis(10),
            );
            assert_eq!(res.err(), Some(Errno::TIMEDOUT), "{timeout:?}");
            let waited = start.elapsed();
            assert!(waited >= min_wait && waited < LOCK_TIMEOUT, "{waited:?}");
        }
    }

    #[test]
    fn bounded_lock_succeeds_when_released_during_the_wait() {
        const HOLD: Duration = Duration::from_millis(30);
        let tmp = TempDir::new().unwrap();
        let holder = File::open(tmp.path()).unwrap();
        let waiter = File::open(tmp.path()).unwrap();
        flock(&holder, FlockOperation::LockExclusive).unwrap();

        thread::scope(|scope| {
            let start = Instant::now();
            // Unlock explicitly, because closing `holder` has no effect while a child forked by
            // another test still has a copy of it.
            scope.spawn(|| {
                thread::sleep(HOLD);
                flock(&holder, FlockOperation::Unlock).unwrap();
            });
            let res = FlockGuard::lock_exclusive_bounded(
                waiter.as_fd(),
                LOCK_TIMEOUT,
                Duration::from_millis(10),
            );
            assert!(res.is_ok(), "{:?}", res.err());
            assert!(start.elapsed() >= HOLD);
        });
    }

    #[test]
    fn unwritable_dir_with_whiteout_fails_closed_without_stamping() {
        // When running as root (CAP_DAC_OVERRIDE), chmod 0555 does not block mknodat.
        if rustix::process::geteuid().is_root() {
            return;
        }

        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("ro_layer");
        let ro_sub = layer.join("ro_sub");
        fs::create_dir_all(&ro_sub).unwrap();
        File::create(ro_sub.join(".wh.blocked")).unwrap();
        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o555)).unwrap();

        let res = normalize_lower_whiteouts(&layer);

        // Always restore write permissions before assertions so TempDir cleans up cleanly.
        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o755)).unwrap();

        let err = res.unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(ro_sub.join(".wh.blocked").exists());
        assert!(!ro_sub.join("blocked").exists());
        assert_eq!(
            read_parent_marker(&layer),
            None,
            "marker xattr must NOT be stamped after failed conversion"
        );
    }

    #[test]
    fn wide_layer_with_over_1200_subdirs_avoids_emfile() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("wide_layer");
        fs::create_dir(&layer).unwrap();

        // Create 1,250 sibling directories (exceeds typical RLIMIT_NOFILE=1024 if held open at once).
        const SIBLINGS: usize = 1250;
        for i in 0..SIBLINGS {
            fs::create_dir(layer.join(format!("d{i:04}"))).unwrap();
        }
        File::create(layer.join("d0000/.wh.first")).unwrap();
        fs::create_dir(layer.join("d0625/nested")).unwrap();
        File::create(layer.join("d0625/nested/.wh.deep")).unwrap();
        File::create(layer.join("d1249/.wh.last")).unwrap();

        normalize_lower_whiteouts(&layer).unwrap();

        for (wh, target) in [
            ("d0000/.wh.first", "d0000/first"),
            ("d0625/nested/.wh.deep", "d0625/nested/deep"),
            ("d1249/.wh.last", "d1249/last"),
        ] {
            assert!(!layer.join(wh).exists());
            let st = lstat(layer.join(target)).unwrap();
            assert_eq!(
                FileType::from_raw_mode(st.st_mode),
                FileType::CharacterDevice
            );
            assert_eq!(st.st_rdev, 0);
        }
        assert_marked(&layer);
    }

    #[test]
    fn max_dfs_depth_is_half_of_the_descriptor_limit_up_to_512() {
        for (soft_nofile, want) in [
            (None, 512),
            (Some(u64::MAX), 512),
            (Some(2048), 512),
            (Some(1026), 512),
            (Some(1024), 512),
            (Some(1023), 511),
            (Some(100), 50),
            (Some(3), 1),
            (Some(2), 1),
            (Some(1), 0),
            (Some(0), 0),
        ] {
            assert_eq!(compute_max_dfs_depth(soft_nofile), want, "{soft_nofile:?}");
        }
    }

    #[test]
    fn directories_at_max_depth_are_normalized() {
        // The second branch checks that depth does not accumulate across siblings.
        for (max_depth, dirs) in [(0, &[""][..]), (1, &["a", "b"]), (2, &["a/b", "c/d"])] {
            let tmp = TempDir::new().unwrap();
            let layer = tmp.path().join("layer");
            for dir in dirs {
                fs::create_dir_all(layer.join(dir)).unwrap();
                File::create(layer.join(dir).join(".wh.gone")).unwrap();
            }

            normalize_lower_whiteouts_with_max_depth(&layer, max_depth).unwrap();

            for dir in dirs {
                assert!(!layer.join(dir).join(".wh.gone").exists());
                assert_char00(&layer.join(dir).join("gone"));
            }
            assert_marked(&layer);
        }
    }

    #[test]
    fn directory_below_max_depth_fails_closed_without_stamping() {
        for (max_depth, dir) in [(0, "a"), (1, "a/b"), (2, "a/b/c")] {
            let tmp = TempDir::new().unwrap();
            let layer = tmp.path().join("layer");
            fs::create_dir_all(layer.join(dir)).unwrap();
            File::create(layer.join(dir).join(".wh.gone")).unwrap();

            let err = normalize_lower_whiteouts_with_max_depth(&layer, max_depth).unwrap_err();

            assert_eq!(err.exit_code(), 1);
            let msg = err.to_string();
            let want = format!("nested deeper than the limit of {max_depth}");
            assert!(msg.contains(&want), "{msg}");
            assert!(layer.join(dir).join(".wh.gone").exists());
            assert_eq!(read_parent_marker(&layer), None);
        }
    }

    #[test]
    fn dotfile_whiteout_converts_without_triggering_aufs_meta_skip() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("dotfile_layer");
        fs::create_dir(&layer).unwrap();

        // `.wh..hidden` targets `.hidden` and must NOT be confused with `.wh..wh.*`.
        File::create(layer.join(".wh..hidden")).unwrap();
        // `.wh..wh.plnk` is AUFS metadata and must remain untouched.
        File::create(layer.join(".wh..wh.plnk")).unwrap();

        normalize_lower_whiteouts(&layer).unwrap();

        assert!(!layer.join(".wh..hidden").exists());
        let st = lstat(layer.join(".hidden")).unwrap();
        assert_eq!(
            FileType::from_raw_mode(st.st_mode),
            FileType::CharacterDevice
        );
        assert_eq!(st.st_rdev, 0);
        assert!(layer.join(".wh..wh.plnk").exists());
        assert!(!layer.join(".wh.plnk").exists());
    }

    #[test]
    fn read_only_layer_root_with_zero_whiteouts_returns_ok() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("ro_clean_layer");
        let sub = layer.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("normal.txt"), b"hello").unwrap();

        fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&layer, fs::Permissions::from_mode(0o555)).unwrap();

        let res = normalize_lower_whiteouts(&layer);

        // Restore write permissions before assertions so TempDir always cleans up.
        fs::set_permissions(&layer, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();

        res.expect("0555 layer with zero whiteouts must return Ok(())");
    }

    #[test]
    fn marker_xattr_name_has_the_inode_number_in_hex() {
        for (ino, want) in [
            (0, "user.idmap-overlay.wh-v1.0"),
            (0xabc, "user.idmap-overlay.wh-v1.abc"),
            (u64::MAX, "user.idmap-overlay.wh-v1.ffffffffffffffff"),
        ] {
            assert_eq!(whiteout_marker_xattr_for_inode(ino), want);
        }
    }

    #[test]
    fn marker_value_has_btime_if_reported_and_ctime_otherwise() {
        let tmp = TempDir::new().unwrap();
        let fd = open_dir_nofollow(CWD, tmp.path()).unwrap();

        let want = match fs::metadata(tmp.path()).unwrap().created() {
            Ok(btime) => {
                let t = btime.duration_since(UNIX_EPOCH).unwrap();
                format!("v2:b:{}.{}", t.as_secs(), t.subsec_nanos())
            }
            Err(_) => {
                let st = lstat(tmp.path()).unwrap();
                format!("v2:c:{}.{}", st.st_ctime, st.st_ctime_nsec)
            }
        };
        assert_eq!(
            whiteout_marker_value_for_fd(fd.as_fd()).unwrap(),
            want.as_bytes()
        );

        let mut stx = statx(&fd, c"", AtFlags::EMPTY_PATH, StatxFlags::CTIME).unwrap();
        (stx.stx_btime.tv_sec, stx.stx_btime.tv_nsec) = (-5, 7);
        (stx.stx_ctime.tv_sec, stx.stx_ctime.tv_nsec) = (1_700_000_000, 999_999_999);
        stx.stx_mask = (StatxFlags::CTIME | StatxFlags::BTIME).bits();
        assert_eq!(marker_value_from_statx(&stx), b"v2:b:-5.7");
        stx.stx_mask = StatxFlags::CTIME.bits();
        assert_eq!(marker_value_from_statx(&stx), b"v2:c:1700000000.999999999");
    }

    #[test]
    fn marker_read_treats_missing_or_different_value_as_unmarked_and_propagates_other_errors() {
        assert_eq!(marker_read_matches(Ok(b"v2:b:1.2"), b"v2:b:1.2"), Ok(true));
        for value in [&b""[..], b"1", b"v2:b:1.", b"v2:b:1.23", b"v2:c:1.2"] {
            assert_eq!(marker_read_matches(Ok(value), b"v2:b:1.2"), Ok(false));
        }
        for errno in [
            Errno::NODATA,
            Errno::OPNOTSUPP,
            Errno::RANGE,
            Errno::ACCESS,
            Errno::PERM,
        ] {
            assert_eq!(marker_read_matches(Err(errno), b"v2:b:1.2"), Ok(false));
        }
        for errno in [Errno::IO, Errno::BADF] {
            assert_eq!(marker_read_matches(Err(errno), b"v2:b:1.2"), Err(errno));
        }
    }

    #[test]
    fn stamping_tolerates_only_a_parent_that_cannot_store_the_marker() {
        assert_eq!(tolerate_unstampable_parent(Ok(())), Ok(()));
        for errno in [
            Errno::ROFS,
            Errno::ACCESS,
            Errno::PERM,
            Errno::OPNOTSUPP,
            Errno::NOSPC,
            Errno::DQUOT,
        ] {
            assert_eq!(tolerate_unstampable_parent(Err(errno)), Ok(()), "{errno}");
        }
        for errno in [Errno::IO, Errno::BADF] {
            assert_eq!(tolerate_unstampable_parent(Err(errno)), Err(errno));
        }
    }

    #[test]
    fn marker_on_layer_root_is_not_trusted_and_is_removed() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("diff");
        fs::create_dir(&layer).unwrap();
        File::create(layer.join(".wh.gone")).unwrap();
        setxattr(
            &layer,
            LEGACY_WHITEOUT_MARKER_XATTR,
            b"1",
            XattrFlags::empty(),
        )
        .unwrap();

        normalize_lower_whiteouts(&layer).unwrap();

        assert!(!layer.join(".wh.gone").exists());
        assert_char00(&layer.join("gone"));
        assert_marked(&layer);
    }

    #[test]
    fn stale_marker_of_a_reused_inode_number_triggers_a_new_scan() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("diff");
        fs::create_dir(&layer).unwrap();
        normalize_lower_whiteouts(&layer).unwrap();
        let xattr = whiteout_marker_xattr_for_inode(lstat(&layer).unwrap().st_ino);

        // The second value is longer than the buffer it is read into.
        for (name, stale) in [("short", &b"v2:b:1.0"[..]), ("long", &[b'1'; 200])] {
            File::create(layer.join(format!(".wh.{name}"))).unwrap();
            setxattr(tmp.path(), &xattr, stale, XattrFlags::REPLACE).unwrap();

            normalize_lower_whiteouts(&layer).unwrap();

            assert!(!layer.join(format!(".wh.{name}")).exists());
            assert_char00(&layer.join(name));
            assert_marked(&layer);
        }
    }

    #[test]
    fn unwritable_or_unreadable_parent_still_converts_without_marker() {
        // Root (CAP_DAC_OVERRIDE) ignores these modes.
        if rustix::process::geteuid().is_root() {
            return;
        }

        for mode in [0o555, 0o111] {
            let tmp = TempDir::new().unwrap();
            let parent = tmp.path().join("parent");
            let layer = parent.join("diff");
            fs::create_dir_all(&layer).unwrap();
            File::create(layer.join(".wh.gone")).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();

            let has_marker = open_layer_root(&layer).map(|(_, marker)| marker.is_some());
            let res = normalize_lower_whiteouts(&layer);

            // Restore permissions before assertions so TempDir always cleans up.
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();

            assert_eq!(has_marker, Ok(mode == 0o555), "{mode:o}");
            res.unwrap();
            assert!(!layer.join(".wh.gone").exists());
            assert_char00(&layer.join("gone"));
            assert_eq!(read_parent_marker(&layer), None, "{mode:o}");
        }
    }

    #[test]
    fn filesystem_root_and_mount_point_have_no_marker() {
        for path in ["/", "/proc"] {
            let (_, marker) = open_layer_root(Path::new(path)).unwrap();
            assert!(marker.is_none(), "{path}");
        }
    }

    #[test]
    fn returns_canonical_path_and_unlocked_fd_of_the_layer_root() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("layer/diff");
        let link = tmp.path().join("l/SHORTID");
        fs::create_dir_all(&layer).unwrap();
        fs::create_dir(tmp.path().join("l")).unwrap();
        symlink("../layer/diff", &link).unwrap();
        let canon = fs::canonicalize(&layer).unwrap();
        let want = lstat(&layer).unwrap();

        // The first call takes the slow path and stamps the marker. The others take the fast path.
        for (case, path) in [("slow", &layer), ("fast", &layer), ("symlink", &link)] {
            assert_eq!(read_parent_marker(&layer).is_none(), case == "slow");
            let (path, fd) = normalize_lower_whiteouts(path).unwrap();

            assert_eq!(path, canon, "{case}");
            let st = fstat(&fd).unwrap();
            assert_eq!((st.st_dev, st.st_ino), (want.st_dev, want.st_ino), "{case}");
            let other = File::open(&layer).unwrap();
            assert_eq!(
                flock(&other, FlockOperation::NonBlockingLockExclusive),
                Ok(()),
                "{case}"
            );
        }
    }

    #[test]
    fn symlinked_lowerdir_is_marked_on_the_parent_of_its_target() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("layer/diff");
        let links = tmp.path().join("l");
        fs::create_dir_all(&layer).unwrap();
        fs::create_dir(&links).unwrap();
        symlink("../layer/diff", links.join("SHORTID")).unwrap();

        normalize_lower_whiteouts(&links.join("SHORTID")).unwrap();

        assert_marked(&layer);
        let xattr = whiteout_marker_xattr_for_inode(lstat(&layer).unwrap().st_ino);
        assert_eq!(read_xattr_opt(&links, &xattr), None);
    }
}
