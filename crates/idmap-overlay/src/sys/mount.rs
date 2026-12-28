//! Linux new mount API wrappers (`rustix::mount`) plus a `rustix`-convention `mount_setattr`
//! shim for `MOUNT_ATTR_IDMAP`.

use std::ffi::CStr;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd};

pub use rustix::fs::AtFlags;
use rustix::fs::fstatfs;
use rustix::io::{self, Errno};
pub use rustix::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MountPropagationFlags, MoveMountFlags,
    OpenTreeFlags, UnmountFlags, fsconfig_create, fsconfig_set_flag, fsconfig_set_string, fsmount,
    fsopen, mount_change, move_mount, open_tree, unmount,
};

/// Maximum total diagnostic bytes drained from a Linux `fsopen` context FD.
const MAX_FS_LOG_BYTES: usize = 4096;

/// Strongly typed attribute set for `mount_setattr(..., MOUNT_ATTR_IDMAP)`.
///
/// Guarantees at construction that `MOUNT_ATTR_IDMAP` is always present in `attr_set`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct MountAttrIdmap(u64);

impl MountAttrIdmap {
    /// `MOUNT_ATTR_IDMAP | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV`.
    pub const IDMAP_NOSUID_NODEV: Self = Self(
        (MountAttrFlags::MOUNT_ATTR_IDMAP.bits()
            | MountAttrFlags::MOUNT_ATTR_NOSUID.bits()
            | MountAttrFlags::MOUNT_ATTR_NODEV.bits()) as u64,
    );

    /// `MOUNT_ATTR_IDMAP | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOSYMFOLLOW`.
    pub const IDMAP_NOSUID_NODEV_NOSYMFOLLOW: Self =
        Self(Self::IDMAP_NOSUID_NODEV.0 | MountAttrFlags::MOUNT_ATTR_NOSYMFOLLOW.bits() as u64);

    /// Constructs a `MountAttrIdmap` combining `extra` with `MOUNT_ATTR_IDMAP`.
    #[must_use]
    pub const fn with_flags(extra: MountAttrFlags) -> Self {
        Self((extra.bits() | MountAttrFlags::MOUNT_ATTR_IDMAP.bits()) as u64)
    }

    /// Returns the raw `struct mount_attr.attr_set` bitmask.
    #[must_use]
    pub const fn bits(self) -> u64 {
        self.0
    }
}

/// Linux UAPI `struct mount_attr` (`MOUNT_ATTR_SIZE_VER0`, 32 bytes).
#[repr(C)]
struct LinuxMountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

const _: () = assert!(size_of::<LinuxMountAttr>() == 32);

/// Calls Linux `mount_setattr(dirfd, path, flags, &attr, sizeof(attr))` to attach an idmapping
/// user namespace (`MOUNT_ATTR_IDMAP`) to a detached mount tree.
#[allow(unsafe_code)]
pub fn mount_setattr_idmap(
    dirfd: impl AsFd,
    path: &CStr,
    flags: AtFlags,
    attr_set: MountAttrIdmap,
    userns_fd: impl AsFd,
) -> io::Result<()> {
    let raw_userns = userns_fd.as_fd().as_raw_fd();
    if raw_userns < 0 {
        return Err(Errno::BADF);
    }

    let attr = LinuxMountAttr {
        attr_set: attr_set.bits(),
        attr_clr: 0,
        propagation: 0,
        userns_fd: raw_userns as u64,
    };

    // SAFETY: `dirfd` and `userns_fd` are live borrowed descriptors, `path` is a valid
    // NUL-terminated C string, and `attr` matches Linux `MOUNT_ATTR_SIZE_VER0` (32 bytes).
    // Variadic `syscall` reads register-width arguments, so 32-bit integers are widened explicitly.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            dirfd.as_fd().as_raw_fd() as libc::c_long,
            path.as_ptr(),
            flags.bits() as libc::c_ulong,
            (&raw const attr).cast::<libc::c_void>(),
            size_of::<LinuxMountAttr>() as libc::size_t,
        )
    };
    if rc < 0 {
        Err(super::last_os_errno())
    } else {
        Ok(())
    }
}

/// Returns the superblock magic of the filesystem that `fd` is on (`fstatfs(2)`).
///
/// On a FUSE filesystem this can send a request to the FUSE server, which may never answer. Use it
/// only for descriptors from a trusted source, such as a client checking the mount FD returned by
/// the daemon. The daemon must inspect descriptors supplied by a peer with
/// [`statmount`](super::statmount::statmount) instead.
pub fn fstatfs_magic(fd: impl AsFd) -> io::Result<u64> {
    let f_type = fstatfs(fd)?.f_type;
    // `f_type` is a signed `long` on some targets. Converting through the unsigned type of the same
    // width keeps a 32-bit magic with its top bit set from being sign-extended.
    let magic = f_type as libc::c_ulong;
    Ok(magic as u64)
}

/// Recursively marks the current mount namespace's `/` tree `MS_PRIVATE` (`MS_REC | MS_PRIVATE`)
/// to prevent propagation to or from parent mount namespaces.
pub fn make_mount_tree_private() -> io::Result<()> {
    mount_change(
        "/",
        MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    )
}

/// Drains diagnostic messages queued on an `fsopen()` context FD (e.g. after `fsconfig` fails).
///
/// Each `read()` on a Linux `fsopen` FD yields one kernel log line until `ENODATA` / `EAGAIN` / EOF.
/// Output is strictly capped at `MAX_FS_LOG_BYTES` without leaving a dangling `"; "` separator or
/// splitting multi-byte UTF-8 sequences.
#[must_use]
pub fn read_fs_context_log(fsfd: impl AsFd) -> String {
    let fd = fsfd.as_fd();
    let mut combined = String::new();
    let mut buf = [0u8; 512];

    while combined.len() < MAX_FS_LOG_BYTES {
        match io::read(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = String::from_utf8_lossy(&buf[..n]);
                let trimmed = chunk.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let sep = if combined.is_empty() { "" } else { "; " };
                let Some(avail) = MAX_FS_LOG_BYTES.checked_sub(combined.len() + sep.len()) else {
                    break;
                };
                if avail == 0 {
                    break;
                }
                let take_len = if trimmed.len() <= avail {
                    trimmed.len()
                } else {
                    trimmed.floor_char_boundary(avail)
                };
                if take_len == 0 {
                    break;
                }
                combined.push_str(sep);
                combined.push_str(&trimmed[..take_len]);
                if take_len < trimmed.len() {
                    break;
                }
            }
            Err(Errno::INTR) => continue,
            Err(Errno::NODATA | Errno::AGAIN) => break,
            Err(_) => break,
        }
    }

    combined
}

#[cfg(test)]
mod tests {
    use rustix::net::{AddressFamily, SendFlags, SocketFlags, SocketType, send, socketpair};
    use rustix::pipe::{PipeFlags, pipe_with};
    use tempfile::TempDir;

    use super::super::statmount::{statmount, statx_mnt_id_unique};
    use super::*;

    #[test]
    fn fstatfs_magic_matches_statmount_and_pipefs() {
        let tmp = TempDir::new().unwrap();
        let dir = std::fs::File::open(tmp.path()).unwrap();
        let magic = fstatfs_magic(&dir).unwrap();
        assert_ne!(magic, 0);
        let mount = statmount(statx_mnt_id_unique(&dir).unwrap(), 0).unwrap();
        assert_eq!(magic, mount.sb_magic);

        // `PIPEFS_MAGIC` from Linux `<linux/magic.h>`.
        let (pipe_read, _pipe_write) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        assert_eq!(fstatfs_magic(&pipe_read), Ok(0x5049_5045));
    }

    #[test]
    fn mount_attr_idmap_always_includes_idmap_flag() {
        let idmap_bit = MountAttrFlags::MOUNT_ATTR_IDMAP.bits() as u64;
        let nosuid_bit = MountAttrFlags::MOUNT_ATTR_NOSUID.bits() as u64;
        let nodev_bit = MountAttrFlags::MOUNT_ATTR_NODEV.bits() as u64;
        let rdonly_bit = MountAttrFlags::MOUNT_ATTR_RDONLY.bits() as u64;

        let default_bits = MountAttrIdmap::IDMAP_NOSUID_NODEV.bits();
        assert_eq!(default_bits, idmap_bit | nosuid_bit | nodev_bit);

        let custom = MountAttrIdmap::with_flags(MountAttrFlags::MOUNT_ATTR_RDONLY);
        assert_eq!(custom.bits(), idmap_bit | rdonly_bit);
    }

    #[test]
    fn idmap_nosuid_nodev_nosymfollow_matches_kernel_uapi_bits() {
        // Literal values from Linux `<linux/mount.h>`.
        assert_eq!(
            MountAttrIdmap::IDMAP_NOSUID_NODEV_NOSYMFOLLOW.bits(),
            0x0010_0000 | 0x0000_0002 | 0x0000_0004 | 0x0020_0000
        );
    }

    #[test]
    fn read_fs_context_log_drains_and_caps_messages() {
        // Multi-record joining via record-preserving SOCK_SEQPACKET (mirrors kernel fsopen log reads).
        let (tx, rx) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        send(&tx, b"e overlayfs: invalid lowerdir\n", SendFlags::NOSIGNAL).unwrap();
        send(&tx, b"   \n", SendFlags::NOSIGNAL).unwrap();
        send(
            &tx,
            b"w overlayfs: fallback disabled\n",
            SendFlags::NOSIGNAL,
        )
        .unwrap();
        assert_eq!(
            read_fs_context_log(&rx),
            "e overlayfs: invalid lowerdir; w overlayfs: fallback disabled"
        );

        // Empty non-blocking pipe returns empty string cleanly on EAGAIN.
        let (r2, _w2) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
        assert_eq!(read_fs_context_log(&r2), "");

        // Exact cap with NO dangling "; " separator when only 2 bytes remain (sep fits, payload doesn't).
        let (tx, rx) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        // Fill to exactly MAX_FS_LOG_BYTES - 2 using 16 records:
        // 15 * (254 + 2) + 254 = 3840 + 254 = 4094 bytes.
        let chunk_254 = "a".repeat(254);
        for _ in 0..16 {
            send(&tx, chunk_254.as_bytes(), SendFlags::NOSIGNAL).unwrap();
        }
        send(&tx, b"overflow", SendFlags::NOSIGNAL).unwrap();
        let capped = read_fs_context_log(&rx);
        assert_eq!(capped.len(), MAX_FS_LOG_BYTES - 2);
        assert!(!capped.ends_with("; "));

        // Multi-byte UTF-8 boundary truncation: fill to MAX_FS_LOG_BYTES - 3 so after "; " only
        // 1 byte remains, and send a 4-byte emoji ("🦀"). Must NOT append dangling "; " and must
        // stay <= MAX_FS_LOG_BYTES.
        let (tx, rx) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        // 15 * (254 + 2) + 253 = 4093 bytes (leaving 3 bytes -> 1 byte after "; ").
        for _ in 0..15 {
            send(&tx, chunk_254.as_bytes(), SendFlags::NOSIGNAL).unwrap();
        }
        let chunk_253 = "b".repeat(253);
        send(&tx, chunk_253.as_bytes(), SendFlags::NOSIGNAL).unwrap();
        send(&tx, "🦀tail".as_bytes(), SendFlags::NOSIGNAL).unwrap();
        let utf8_no_sep = read_fs_context_log(&rx);
        assert_eq!(utf8_no_sep.len(), MAX_FS_LOG_BYTES - 3);
        assert!(!utf8_no_sep.ends_with("; "));

        // Multi-byte UTF-8 boundary truncation where the first emoji fits and the second does not:
        // 15 * 256 + 249 = 4089 bytes; after "; " (2 bytes) -> 5 bytes remain -> "🦀" (4 bytes) fits!
        let (tx, rx) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        for _ in 0..15 {
            send(&tx, chunk_254.as_bytes(), SendFlags::NOSIGNAL).unwrap();
        }
        let chunk_249 = "c".repeat(249);
        send(&tx, chunk_249.as_bytes(), SendFlags::NOSIGNAL).unwrap();
        send(&tx, "🦀🦀".as_bytes(), SendFlags::NOSIGNAL).unwrap();
        let utf8_partial = read_fs_context_log(&rx);
        assert_eq!(utf8_partial.len(), MAX_FS_LOG_BYTES - 1);
        assert!(utf8_partial.ends_with("; 🦀"));
    }
}
