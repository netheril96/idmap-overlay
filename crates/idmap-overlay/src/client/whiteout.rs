//! One-time lazy AUFS-to-native `overlayfs` whiteout normalization for lower layers.
//!
//! When Podman (`containers/storage`) uses any `mount_program`, it disables native overlay diff
//! and extracts/commits whiteouts in AUFS format:
//! - 0-byte regular file `.wh.<name>` -> native `char 0,0` whiteout node `<name>`
//! - 0-byte regular file `.wh..wh..opq` -> `user.overlay.opaque="y"` xattr on the parent dir
//!
//! Native kernel `overlayfs` only recognizes `char 0,0` nodes and `user.overlay.opaque="y"`.
//! This module normalizes each `lowerdir` (never `upperdir` or `workdir`) in place inside the
//! caller's namespace before mounting, stamping `user.idmap-overlay.wh-v1="1"` on the layer root
//! so subsequent mounts hit an `O(1)` lock-free `fgetxattr` fast path.

use std::ffi::CString;
use std::fs;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{
    AtFlags, CWD, FileType, FlockOperation, Mode, OFlags, RawDir, Timespec, Timestamps, XattrFlags,
    fgetxattr, flock, fsetxattr, fstat, futimens, mknodat, openat, statat, unlinkat,
};
use rustix::io::Errno;

use crate::client::ClientError;

/// Layer-root extended attribute marking a `lowerdir` as normalized to native kernel whiteouts.
pub const WHITEOUT_MARKER_XATTR: &str = "user.idmap-overlay.wh-v1";

const WHITEOUT_MARKER_VALUE: &[u8] = b"1";
const OVERLAY_OPAQUE_XATTR: &str = "user.overlay.opaque";
const OVERLAY_OPAQUE_VALUE: &[u8] = b"y";

const WHITEOUT_PREFIX: &[u8] = b".wh.";
const AUFS_OPAQUE_NAME: &[u8] = b".wh..wh..opq";
const AUFS_META_PREFIX: &[u8] = b".wh..wh.";

const INITIAL_DIRENT_BUF_CAP: usize = 8192;
const MAX_DIRENT_BUF_CAP: usize = 1024 * 1024;

/// RAII exclusive `flock(2)` guard on a directory FD.
struct FlockGuard<'a> {
    fd: BorrowedFd<'a>,
}

impl<'a> FlockGuard<'a> {
    fn lock_exclusive(fd: BorrowedFd<'a>) -> rustix::io::Result<Self> {
        loop {
            match flock(fd, FlockOperation::LockExclusive) {
                Ok(()) => return Ok(Self { fd }),
                Err(Errno::INTR) => continue,
                Err(e) => return Err(e),
            }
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

fn has_whiteout_marker(fd: BorrowedFd<'_>) -> bool {
    let mut buf = [0u8; 8];
    matches!(
        fgetxattr(fd, WHITEOUT_MARKER_XATTR, &mut buf),
        Ok(n) if &buf[..n] == WHITEOUT_MARKER_VALUE
    )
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

fn open_subdir(parent_fd: BorrowedFd<'_>, name: &CString) -> Result<OwnedFd, ClientError> {
    openat(
        parent_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        ClientError::Runtime(format!(
            "failed to open subdirectory '{}' during whiteout normalization: {e}",
            name.to_string_lossy()
        ))
    })
}

fn handle_marker_stamp_result(
    res: rustix::io::Result<()>,
    converted_count: usize,
    canon: &Path,
) -> Result<(), ClientError> {
    match res {
        Ok(()) => Ok(()),
        Err(Errno::ROFS | Errno::ACCESS | Errno::PERM | Errno::OPNOTSUPP)
            if converted_count == 0 =>
        {
            Ok(())
        }
        Err(e) => Err(ClientError::Runtime(format!(
            "failed to stamp {WHITEOUT_MARKER_XATTR} on lowerdir '{}': {e}",
            canon.display()
        ))),
    }
}

/// Normalizes AUFS `.wh.*` whiteouts inside a single `lowerdir` to native kernel `overlayfs`
/// `char 0,0` whiteouts and `user.overlay.opaque="y"` xattrs.
///
/// Must ONLY be called on `lowerdir`s (never `upperdir` or `workdir`).
///
/// Fast path: lock-free `fgetxattr(WHITEOUT_MARKER_XATTR) == b"1"` returns immediately without
/// acquiring `flock` or walking the directory tree.
///
/// Slow path: acquires an exclusive `flock` on the canonicalized layer root, re-checks the marker,
/// walks the tree iteratively using `O(tree depth)` open file descriptors without following
/// symlinks, performs crash-safe conversions (`mknodat` before `unlinkat`), restores modified
/// directory `(atime, mtime)`, and stamps `user.idmap-overlay.wh-v1="1"`. Fails closed without
/// stamping the marker on any conversion error.
pub fn normalize_lower_whiteouts(lower_path: &Path) -> Result<(), ClientError> {
    let canon = fs::canonicalize(lower_path).map_err(|e| {
        ClientError::Runtime(format!(
            "failed to canonicalize lowerdir '{}' for whiteout normalization: {e}",
            lower_path.display()
        ))
    })?;

    let root_fd = openat(
        CWD,
        &canon,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        ClientError::Runtime(format!(
            "failed to open lowerdir '{}' for whiteout normalization: {e}",
            canon.display()
        ))
    })?;

    // Fast path: already normalized.
    if has_whiteout_marker(root_fd.as_fd()) {
        return Ok(());
    }

    // Slow path: serialize per-layer normalization across concurrent mounts.
    let _lock = FlockGuard::lock_exclusive(root_fd.as_fd()).map_err(|e| {
        ClientError::Runtime(format!(
            "flock(LOCK_EX) on lowerdir '{}' failed: {e}",
            canon.display()
        ))
    })?;

    // Double-check under exclusive lock in case a peer just finished normalizing.
    if has_whiteout_marker(root_fd.as_fd()) {
        return Ok(());
    }

    let mut dirent_buf: Vec<u8> = Vec::with_capacity(INITIAL_DIRENT_BUF_CAP);
    let mut converted_count: usize = 0;

    // Iterative DFS holding at most `O(tree depth)` open directory FDs at once (never `O(breadth)`).
    let (root_converted, mut root_pending) = process_dir(root_fd.as_fd(), &mut dirent_buf)?;
    converted_count = converted_count.saturating_add(root_converted);

    let mut stack: Vec<DirFrame> = Vec::new();
    loop {
        let child_fd = if let Some(top) = stack.last_mut() {
            if let Some(name) = top.pending_subdirs.pop() {
                open_subdir(top.fd.as_fd(), &name)?
            } else {
                stack.pop();
                continue;
            }
        } else if let Some(name) = root_pending.pop() {
            open_subdir(root_fd.as_fd(), &name)?
        } else {
            break;
        };

        let (child_converted, child_pending) = process_dir(child_fd.as_fd(), &mut dirent_buf)?;
        converted_count = converted_count.saturating_add(child_converted);
        if !child_pending.is_empty() {
            stack.push(DirFrame {
                fd: child_fd,
                pending_subdirs: child_pending,
            });
        }
        // Leaf directories drop and close `child_fd` immediately.
    }

    let stamp_res = fsetxattr(
        &root_fd,
        WHITEOUT_MARKER_XATTR,
        WHITEOUT_MARKER_VALUE,
        XattrFlags::empty(),
    );
    handle_marker_stamp_result(stamp_res, converted_count, &canon)
}

fn process_dir(
    dir_fd: BorrowedFd<'_>,
    dirent_buf: &mut Vec<u8>,
) -> Result<(usize, Vec<CString>), ClientError> {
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
        return Ok((0, pending_subdirs));
    }

    let mut saved_times: Option<Timestamps> = None;
    let mut converted: usize = 0;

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
                converted = converted.saturating_add(1);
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
                converted = converted.saturating_add(1);
            }
        }
    }

    if let Some(times) = saved_times {
        let _ = futimens(dir_fd, &times);
    }

    Ok((converted, pending_subdirs))
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::{Arc, Barrier};
    use std::thread;

    use rustix::fs::{getxattr, lstat, utimensat};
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

        // Layer root stamped with marker xattr.
        assert_eq!(
            read_xattr_opt(&layer, WHITEOUT_MARKER_XATTR).as_deref(),
            Some(WHITEOUT_MARKER_VALUE)
        );
    }

    #[test]
    fn fast_path_skips_rewalk_when_marker_present() {
        let tmp = TempDir::new().unwrap();
        let layer = tmp.path().join("layer");
        fs::create_dir(&layer).unwrap();

        // First call stamps `user.idmap-overlay.wh-v1="1"`.
        normalize_lower_whiteouts(&layer).unwrap();
        assert_eq!(
            read_xattr_opt(&layer, WHITEOUT_MARKER_XATTR).as_deref(),
            Some(WHITEOUT_MARKER_VALUE)
        );

        // Plant a sentinel 0-byte `.wh.sentinel` AFTER stamping.
        let sentinel = layer.join(".wh.sentinel");
        File::create(&sentinel).unwrap();

        // Second call MUST short-circuit on the xattr fast path without walking.
        normalize_lower_whiteouts(&layer).unwrap();
        assert!(
            sentinel.exists(),
            "fast path unexpectedly re-walked stamped layer and converted sentinel"
        );
        assert!(!layer.join("sentinel").exists());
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
        assert_eq!(
            read_xattr_opt(&layer_ok, WHITEOUT_MARKER_XATTR).as_deref(),
            Some(WHITEOUT_MARKER_VALUE)
        );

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
        assert_eq!(read_xattr_opt(&layer_conflict, WHITEOUT_MARKER_XATTR), None);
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
        assert_eq!(
            read_xattr_opt(&layer, WHITEOUT_MARKER_XATTR).as_deref(),
            Some(WHITEOUT_MARKER_VALUE)
        );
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
            read_xattr_opt(&layer, WHITEOUT_MARKER_XATTR),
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
        assert_eq!(
            read_xattr_opt(&layer, WHITEOUT_MARKER_XATTR).as_deref(),
            Some(WHITEOUT_MARKER_VALUE)
        );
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

        // Also directly test marker-stamp error policy for read-only / no-xattr filesystems.
        for errno in [Errno::ROFS, Errno::ACCESS, Errno::PERM, Errno::OPNOTSUPP] {
            assert!(
                handle_marker_stamp_result(Err(errno), 0, &layer).is_ok(),
                "{errno} with 0 conversions must succeed"
            );
            assert!(
                handle_marker_stamp_result(Err(errno), 1, &layer).is_err(),
                "{errno} with >=1 conversions must fail closed"
            );
        }
        assert!(handle_marker_stamp_result(Err(Errno::IO), 0, &layer).is_err());
    }
}
