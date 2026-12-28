//! Mount inspection by unique mount ID: `statx(STATX_MNT_ID_UNIQUE)` through `rustix`, plus thin
//! `libc::syscall` shims for `statmount(2)` and `listmount(2)`, which `rustix` lacks.

use std::ffi::{CStr, OsString};
use std::mem::{offset_of, size_of, size_of_val};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::{ptr, slice};

use idmap_overlay_core::mount_policy::MountSummary;
use rustix::fs::{AtFlags, StatxFlags, statx};
use rustix::io::{self, Errno};
use rustix::mount::MountAttrFlags;

/// Maximum number of mounts [`listmount_descendants`] returns before failing with `Errno::TOOBIG`.
pub const MAX_LISTMOUNT_ENTRIES: usize = 65_536;

/// Number of mount IDs requested per `listmount(2)` call.
const LISTMOUNT_BATCH_SIZE: usize = 1024;

/// Initial and maximum `statmount(2)` buffer sizes, in `u64` words (4 KiB and 1 MiB).
const STATMOUNT_INITIAL_WORDS: usize = 512;
const STATMOUNT_MAX_WORDS: usize = 131_072;

// `libc` defines these two syscall numbers for only a few targets. They are the same on every
// architecture except for the offset that some ABIs add to all of their syscall numbers.
const SYS_STATMOUNT: libc::c_long = SYSCALL_NUMBER_OFFSET + 457;
const SYS_LISTMOUNT: libc::c_long = SYSCALL_NUMBER_OFFSET + 458;

#[cfg(any(
    all(target_arch = "x86_64", target_pointer_width = "64"),
    target_arch = "x86",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "s390x",
    target_arch = "loongarch64",
    target_arch = "sparc",
    target_arch = "sparc64",
    target_arch = "m68k",
))]
const SYSCALL_NUMBER_OFFSET: libc::c_long = 0;

/// x32 ABI.
#[cfg(all(target_arch = "x86_64", target_pointer_width = "32"))]
const SYSCALL_NUMBER_OFFSET: libc::c_long = 0x4000_0000;

/// MIPS o32 ABI.
#[cfg(any(target_arch = "mips", target_arch = "mips32r6"))]
const SYSCALL_NUMBER_OFFSET: libc::c_long = 4000;

/// MIPS n64 ABI.
#[cfg(all(
    any(target_arch = "mips64", target_arch = "mips64r6"),
    target_pointer_width = "64",
))]
const SYSCALL_NUMBER_OFFSET: libc::c_long = 5000;

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "s390x",
    target_arch = "loongarch64",
    target_arch = "sparc",
    target_arch = "sparc64",
    target_arch = "m68k",
    target_arch = "mips",
    target_arch = "mips32r6",
    all(
        any(target_arch = "mips64", target_arch = "mips64r6"),
        target_pointer_width = "64",
    ),
)))]
compile_error!("statmount(2) and listmount(2) syscall numbers are not known for this target");

/// `STATX_MNT_ID_UNIQUE` from Linux `<linux/stat.h>`, which `rustix` does not name.
const STATX_MNT_ID_UNIQUE: u32 = 0x4000;

const STATMOUNT_SB_BASIC: u64 = 0x01;
const STATMOUNT_MNT_BASIC: u64 = 0x02;
const STATMOUNT_MNT_POINT: u64 = 0x10;

/// Read-only superblock bit in `sb_flags`.
const SB_RDONLY: u32 = 0x01;

const MOUNT_ATTR_RDONLY: u64 = MountAttrFlags::MOUNT_ATTR_RDONLY.bits() as u64;
const MOUNT_ATTR_NOEXEC: u64 = MountAttrFlags::MOUNT_ATTR_NOEXEC.bits() as u64;
const MOUNT_ATTR_NOSYMFOLLOW: u64 = MountAttrFlags::MOUNT_ATTR_NOSYMFOLLOW.bits() as u64;

/// Linux UAPI `struct mnt_id_req` (`MNT_ID_REQ_SIZE_VER1`, 32 bytes).
#[repr(C)]
struct MntIdReq {
    size: u32,
    /// Always 0: namespaces are selected with `mnt_ns_id`.
    mnt_ns_fd: u32,
    mnt_id: u64,
    /// The request mask for `statmount`, or the last ID already listed for `listmount`.
    param: u64,
    mnt_ns_id: u64,
}

const MNT_ID_REQ_SIZE: usize = size_of::<MntIdReq>();
const _: () = assert!(MNT_ID_REQ_SIZE == 32);

impl MntIdReq {
    const fn new(mnt_id: u64, mnt_ns_id: u64, param: u64) -> Self {
        Self {
            size: MNT_ID_REQ_SIZE as u32,
            mnt_ns_fd: 0,
            mnt_id,
            param,
            mnt_ns_id,
        }
    }
}

/// Fixed-size part of Linux 6.12 UAPI `struct statmount`. Strings follow it, and the `u32` fields
/// marked `[str]` are byte offsets into them.
///
/// Newer kernels use part of `_spare2` for more fields, without changing the size.
#[derive(Copy, Clone)]
#[repr(C)]
struct StatmountHeader {
    /// Total size in bytes, including strings.
    size: u32,
    mnt_opts: u32, // [str]
    /// Which of the requested fields were filled in.
    mask: u64,
    sb_dev_major: u32,
    sb_dev_minor: u32,
    sb_magic: u64,
    sb_flags: u32,
    fs_type: u32, // [str]
    mnt_id: u64,
    mnt_parent_id: u64,
    mnt_id_old: u32,
    mnt_parent_id_old: u32,
    mnt_attr: u64,
    mnt_propagation: u64,
    mnt_peer_group: u64,
    mnt_master: u64,
    propagate_from: u64,
    mnt_root: u32,  // [str]
    mnt_point: u32, // [str]
    mnt_ns_id: u64,
    _spare2: [u64; 49],
}

const STATMOUNT_HEADER_SIZE: usize = size_of::<StatmountHeader>();
const _: () = {
    assert!(STATMOUNT_HEADER_SIZE == 512);
    assert!(offset_of!(StatmountHeader, mask) == 8);
    assert!(offset_of!(StatmountHeader, sb_magic) == 24);
    assert!(offset_of!(StatmountHeader, sb_flags) == 32);
    assert!(offset_of!(StatmountHeader, mnt_id) == 40);
    assert!(offset_of!(StatmountHeader, mnt_attr) == 64);
    assert!(offset_of!(StatmountHeader, propagate_from) == 96);
    assert!(offset_of!(StatmountHeader, mnt_point) == 108);
    assert!(offset_of!(StatmountHeader, mnt_ns_id) == 112);
};

/// Returns the unique ID of the mount that `fd` is on (`STATX_MNT_ID_UNIQUE`).
///
/// Requests nothing else and passes `AT_STATX_DONT_SYNC`, so a network or FUSE filesystem is not
/// asked to refresh any attributes. Returns `Errno::NOSYS` if the kernel does not report unique
/// mount IDs.
pub fn statx_mnt_id_unique(fd: impl AsFd) -> io::Result<u64> {
    let stx = statx(
        fd,
        c"",
        AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC,
        StatxFlags::from_bits_retain(STATX_MNT_ID_UNIQUE),
    )?;
    validate_statx_mnt_id(stx.stx_mask, stx.stx_mnt_id)
}

fn validate_statx_mnt_id(mask: u32, mnt_id: u64) -> io::Result<u64> {
    if mask & STATX_MNT_ID_UNIQUE == 0 {
        // The field is unset, or holds a reusable mount ID instead.
        return Err(Errno::NOSYS);
    }
    if mnt_id == 0 {
        return Err(Errno::IO);
    }
    Ok(mnt_id)
}

/// Returns the properties of the mount with unique ID `mnt_id` in the mount namespace `mnt_ns_id`,
/// or in the caller's own mount namespace if `mnt_ns_id` is 0.
///
/// In the caller's own mount namespace, `mnt_point` is relative to the caller's root directory. In
/// another one, it is relative to the first mount attached to that namespace's root mount, which is
/// normally its `/`. `mnt_point` is empty if the mount is not reachable from there.
///
/// Inspecting another mount namespace requires `CAP_SYS_ADMIN` in the user namespace that owns it.
///
/// Returns:
/// - `Errno::NOENT` if there is no such mount.
/// - `Errno::PERM` if the caller lacks the capability above.
/// - `Errno::INVAL` if `mnt_id` is too small to be a unique ID.
pub fn statmount(mnt_id: u64, mnt_ns_id: u64) -> io::Result<MountSummary> {
    let req = MntIdReq::new(
        mnt_id,
        mnt_ns_id,
        STATMOUNT_SB_BASIC | STATMOUNT_MNT_BASIC | STATMOUNT_MNT_POINT,
    );
    statmount_with(mnt_id, |buf| statmount_raw(&req, buf))
}

/// Implements [`statmount`] with an injected syscall that fills a buffer, which is doubled in size
/// for as long as the syscall returns `Errno::OVERFLOW`, up to `STATMOUNT_MAX_WORDS`.
fn statmount_with(
    mnt_id: u64,
    mut fill: impl FnMut(&mut [u64]) -> io::Result<()>,
) -> io::Result<MountSummary> {
    let mut words = STATMOUNT_INITIAL_WORDS;
    loop {
        let mut buf = vec![0u64; words];
        match fill(&mut buf) {
            Ok(()) => return parse_statmount_buffer(mnt_id, words_as_bytes(&buf)),
            Err(Errno::OVERFLOW) if words < STATMOUNT_MAX_WORDS => words *= 2,
            Err(e) => return Err(e),
        }
    }
}

#[allow(unsafe_code)]
fn statmount_raw(req: &MntIdReq, buf: &mut [u64]) -> io::Result<()> {
    // SAFETY: `req` is a valid `struct mnt_id_req` of the size it declares, and the kernel writes
    // at most `size_of_val(buf)` bytes to `buf`, for which any bit pattern is valid. Variadic
    // `syscall` reads register-width arguments, so the flags are widened explicitly.
    let rc = unsafe {
        libc::syscall(
            SYS_STATMOUNT,
            ptr::from_ref(req),
            buf.as_mut_ptr(),
            size_of_val(buf) as libc::size_t,
            0 as libc::c_ulong,
        )
    };
    if rc < 0 {
        Err(super::last_os_errno())
    } else {
        Ok(())
    }
}

#[allow(unsafe_code)]
fn words_as_bytes(words: &[u64]) -> &[u8] {
    // SAFETY: The result covers exactly the memory of `words` for the same lifetime. `u64` has no
    // padding, and `u8` has no alignment requirement and is valid for any bit pattern.
    unsafe { slice::from_raw_parts(words.as_ptr().cast::<u8>(), size_of_val(words)) }
}

/// Parses the `struct statmount` at the start of `buf`.
///
/// Returns `Errno::IO` if it is malformed, describes a mount other than `expected_mnt_id`, or lacks
/// a requested field. Only the mount point may be missing, which gives an empty path.
#[allow(unsafe_code)]
fn parse_statmount_buffer(expected_mnt_id: u64, buf: &[u8]) -> io::Result<MountSummary> {
    if buf.len() < STATMOUNT_HEADER_SIZE {
        return Err(Errno::IO);
    }
    // SAFETY: `buf` holds at least `STATMOUNT_HEADER_SIZE` bytes, the read may be unaligned, and
    // `StatmountHeader` has only integer fields, which are valid for any bit pattern.
    let header = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<StatmountHeader>()) };

    let has = |field: u64| header.mask & field != 0;
    if !has(STATMOUNT_SB_BASIC) || !has(STATMOUNT_MNT_BASIC) || header.mnt_id != expected_mnt_id {
        return Err(Errno::IO);
    }
    let strings = buf
        .get(STATMOUNT_HEADER_SIZE..header.size as usize)
        .ok_or(Errno::IO)?;

    let mnt_point = if has(STATMOUNT_MNT_POINT) {
        let bytes = strings.get(header.mnt_point as usize..).ok_or(Errno::IO)?;
        let path = CStr::from_bytes_until_nul(bytes).map_err(|_| Errno::IO)?;
        PathBuf::from(OsString::from_vec(path.to_bytes().to_vec()))
    } else {
        PathBuf::new()
    };

    Ok(MountSummary {
        mnt_id: header.mnt_id,
        sb_magic: header.sb_magic,
        is_read_only: header.mnt_attr & MOUNT_ATTR_RDONLY != 0 || header.sb_flags & SB_RDONLY != 0,
        is_noexec: header.mnt_attr & MOUNT_ATTR_NOEXEC != 0,
        is_nosymfollow: header.mnt_attr & MOUNT_ATTR_NOSYMFOLLOW != 0,
        mnt_point,
    })
}

/// Returns every mount below the mount with unique ID `mnt_id`, at any depth, in the mount
/// namespace `mnt_ns_id`, or in the caller's own mount namespace if `mnt_ns_id` is 0.
///
/// The result is in ascending ID order and does not include `mnt_id` itself. See [`statmount`] for
/// the meaning of each `mnt_point`.
///
/// Inspecting another mount namespace requires `CAP_SYS_ADMIN` in the user namespace that owns it.
///
/// Returns:
/// - `Errno::TOOBIG` if there are more than [`MAX_LISTMOUNT_ENTRIES`] such mounts.
/// - `Errno::NOENT` if `mnt_id` does not exist, if the caller lacks the capability above (unlike
///   [`statmount`], which returns `Errno::PERM`), or if a listed mount disappeared before it could
///   be inspected and the same happened again on a second attempt.
/// - `Errno::INVAL` if `mnt_id` is too small to be a unique ID.
///
/// This is not an atomic snapshot: mounts can still change during and after the call.
pub fn listmount_descendants(mnt_id: u64, mnt_ns_id: u64) -> io::Result<Vec<MountSummary>> {
    listmount_descendants_with(
        MAX_LISTMOUNT_ENTRIES,
        LISTMOUNT_BATCH_SIZE,
        |last_mnt_id, page| listmount_raw(&MntIdReq::new(mnt_id, mnt_ns_id, last_mnt_id), page),
        |id| statmount(id, mnt_ns_id),
    )
}

/// Implements [`listmount_descendants`] with injected limits and syscalls.
///
/// `list_page` fills a page with the IDs following the given one and returns how many it wrote.
fn listmount_descendants_with(
    max_entries: usize,
    batch_size: usize,
    mut list_page: impl FnMut(u64, &mut [u64]) -> io::Result<usize>,
    mut stat_mount: impl FnMut(u64) -> io::Result<MountSummary>,
) -> io::Result<Vec<MountSummary>> {
    let mut retried = false;
    loop {
        let ids = list_mount_ids(max_entries, batch_size, &mut list_page)?;
        match ids.into_iter().map(&mut stat_mount).collect() {
            // A mount was removed after it was listed, so list again.
            Err(Errno::NOENT) if !retried => retried = true,
            result => return result,
        }
    }
}

/// Collects all pages of mount IDs, requiring them to be strictly ascending so that the loop always
/// terminates.
fn list_mount_ids(
    max_entries: usize,
    batch_size: usize,
    list_page: &mut impl FnMut(u64, &mut [u64]) -> io::Result<usize>,
) -> io::Result<Vec<u64>> {
    let mut ids = Vec::new();
    let mut buf = vec![0u64; batch_size];
    let mut last_mnt_id = 0;
    // Nothing can follow the highest possible ID.
    while last_mnt_id < u64::MAX {
        let count = list_page(last_mnt_id, &mut buf)?;
        let page = buf.get(..count).ok_or(Errno::IO)?;
        let (Some(&first), Some(&last)) = (page.first(), page.last()) else {
            break;
        };
        if first <= last_mnt_id || !page.is_sorted_by(|a, b| a < b) {
            return Err(Errno::IO);
        }
        if ids.len() + page.len() > max_entries {
            return Err(Errno::TOOBIG);
        }
        ids.extend_from_slice(page);
        last_mnt_id = last;
    }
    Ok(ids)
}

#[allow(unsafe_code)]
fn listmount_raw(req: &MntIdReq, page: &mut [u64]) -> io::Result<usize> {
    // SAFETY: `req` is a valid `struct mnt_id_req` of the size it declares, and the kernel writes
    // at most `page.len()` IDs to `page`. Variadic `syscall` reads register-width arguments, so the
    // flags are widened explicitly.
    let rc = unsafe {
        libc::syscall(
            SYS_LISTMOUNT,
            ptr::from_ref(req),
            page.as_mut_ptr(),
            page.len() as libc::size_t,
            0 as libc::c_ulong,
        )
    };
    if rc < 0 {
        Err(super::last_os_errno())
    } else {
        usize::try_from(rc).map_err(|_| Errno::IO)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use rustix::fs::{CWD, Mode, OFlags, openat};
    use tempfile::TempDir;

    use super::*;

    /// Far above any real unique mount ID.
    const NONEXISTENT_MNT_ID: u64 = u64::MAX - 1;

    fn mnt_id_of(path: &Path) -> u64 {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let dir = openat(CWD, path, flags, Mode::empty()).unwrap();
        statx_mnt_id_unique(&dir).unwrap()
    }

    #[test]
    fn statmount_describes_the_mounts_of_open_directories() {
        let root_id = mnt_id_of(Path::new("/"));
        let root = statmount(root_id, 0).unwrap();
        assert_eq!(root.mnt_id, root_id);
        assert_ne!(root.sb_magic, 0);
        assert_eq!(root.mnt_point, Path::new("/"));

        let tmp = TempDir::new().unwrap();
        let tmp_mount = statmount(mnt_id_of(tmp.path()), 0).unwrap();
        assert_ne!(tmp_mount.sb_magic, 0);
        assert!(tmp_mount.mnt_point.is_absolute());
        assert!(
            tmp.path()
                .canonicalize()
                .unwrap()
                .starts_with(&tmp_mount.mnt_point)
        );
    }

    #[test]
    fn listmount_descendants_excludes_the_mount_itself() {
        let root_id = mnt_id_of(Path::new("/"));
        let mounts = listmount_descendants(root_id, 0).unwrap();
        assert!(mounts.iter().all(|mount| mount.mnt_id != root_id));
        // `/proc` is always mounted separately from `/`.
        let proc_id = mnt_id_of(Path::new("/proc"));
        assert!(mounts.iter().any(|mount| mount.mnt_id == proc_id));
    }

    #[test]
    fn mount_syscalls_reject_unknown_ids() {
        assert_eq!(statmount(NONEXISTENT_MNT_ID, 0), Err(Errno::NOENT));
        assert_eq!(statmount(1, 0), Err(Errno::INVAL));
        assert_eq!(
            listmount_descendants(NONEXISTENT_MNT_ID, 0),
            Err(Errno::NOENT)
        );
        assert_eq!(listmount_descendants(1, 0), Err(Errno::INVAL));
    }

    #[test]
    fn validate_statx_mnt_id_requires_reported_nonzero_id() {
        assert_eq!(validate_statx_mnt_id(0x4000, 7), Ok(7));
        assert_eq!(validate_statx_mnt_id(0x47ff, 7), Ok(7));
        // `STATX_MNT_ID` (0x1000) alone means the ID is not the unique one.
        assert_eq!(validate_statx_mnt_id(0x1000, 7), Err(Errno::NOSYS));
        assert_eq!(validate_statx_mnt_id(0x4000, 0), Err(Errno::IO));
    }

    /// Fields of a `struct statmount` buffer to encode at the offsets the kernel UAPI defines.
    #[derive(Clone, Copy)]
    struct RawStatmount<'a> {
        size: Option<u32>,
        mask: u64,
        sb_flags: u32,
        mnt_attr: u64,
        mnt_point: u32,
        strings: &'a [u8],
    }

    const MNT_ID: u64 = 0x1_0000_0001;
    const SB_MAGIC: u64 = 0xef53;
    const VALID: RawStatmount<'_> = RawStatmount {
        size: None,
        mask: 0x13,
        sb_flags: 0,
        mnt_attr: 0,
        mnt_point: 0,
        strings: b"/mnt\0",
    };

    impl RawStatmount<'_> {
        fn encode(&self) -> Vec<u8> {
            let mut buf = vec![0u8; 512];
            buf.extend_from_slice(self.strings);
            let size = self.size.unwrap_or(buf.len() as u32);
            buf[0..4].copy_from_slice(&size.to_ne_bytes());
            buf[8..16].copy_from_slice(&self.mask.to_ne_bytes());
            buf[24..32].copy_from_slice(&SB_MAGIC.to_ne_bytes());
            buf[32..36].copy_from_slice(&self.sb_flags.to_ne_bytes());
            buf[40..48].copy_from_slice(&MNT_ID.to_ne_bytes());
            buf[64..72].copy_from_slice(&self.mnt_attr.to_ne_bytes());
            buf[108..112].copy_from_slice(&self.mnt_point.to_ne_bytes());
            buf
        }

        fn parse(&self) -> io::Result<MountSummary> {
            parse_statmount_buffer(MNT_ID, &self.encode())
        }
    }

    fn summary(mnt_id: u64) -> MountSummary {
        MountSummary {
            mnt_id,
            sb_magic: SB_MAGIC,
            is_read_only: false,
            is_noexec: false,
            is_nosymfollow: false,
            mnt_point: PathBuf::from("/mnt"),
        }
    }

    #[test]
    fn parse_statmount_buffer_reads_flags() {
        assert_eq!(VALID.parse(), Ok(summary(MNT_ID)));

        // (sb_flags, mnt_attr) -> (is_read_only, is_noexec, is_nosymfollow)
        for (sb_flags, mnt_attr, expected) in [
            (0x1, 0, (true, false, false)),
            (0, 0x1, (true, false, false)),
            (0, 0x8, (false, true, false)),
            (0, 0x20_0000, (false, false, true)),
            // Unrelated bits: `SB_SYNCHRONOUS`, and nosuid, nodev, and idmapped mounts.
            (0x10, 0x10_0006, (false, false, false)),
        ] {
            let raw = RawStatmount {
                sb_flags,
                mnt_attr,
                ..VALID
            };
            let mount = raw.parse().unwrap();
            assert_eq!(
                (mount.is_read_only, mount.is_noexec, mount.is_nosymfollow),
                expected,
                "sb_flags {sb_flags:#x} mnt_attr {mnt_attr:#x}"
            );
        }
    }

    #[test]
    fn parse_statmount_buffer_reads_mount_point() {
        for (strings, offset, expected) in [
            (&b"/\0"[..], 0, &b"/"[..]),
            (b"ext4\0/a b\0tail\0", 5, b"/a b"),
            (b"/\xff\xfe\n\0", 0, b"/\xff\xfe\n"),
        ] {
            let raw = RawStatmount {
                mnt_point: offset,
                strings,
                ..VALID
            };
            let mount = raw.parse().unwrap();
            assert_eq!(mount.mnt_point.as_os_str().as_bytes(), expected);
        }

        // Not reported, because the mount is unreachable. The offset must then be ignored.
        let unreachable = RawStatmount {
            mask: 0x3,
            mnt_point: u32::MAX,
            ..VALID
        };
        assert_eq!(unreachable.parse().unwrap().mnt_point, PathBuf::new());
    }

    #[test]
    fn parse_statmount_buffer_rejects_malformed_buffers() {
        let end = 512 + VALID.strings.len() as u32;
        for (name, raw) in [
            (
                "no SB_BASIC",
                RawStatmount {
                    mask: 0x12,
                    ..VALID
                },
            ),
            (
                "no MNT_BASIC",
                RawStatmount {
                    mask: 0x11,
                    ..VALID
                },
            ),
            (
                "size below header",
                RawStatmount {
                    size: Some(511),
                    ..VALID
                },
            ),
            (
                "size beyond buffer",
                RawStatmount {
                    size: Some(end + 1),
                    ..VALID
                },
            ),
            (
                "size excludes NUL",
                RawStatmount {
                    size: Some(end - 1),
                    ..VALID
                },
            ),
            (
                "no strings",
                RawStatmount {
                    size: Some(512),
                    ..VALID
                },
            ),
            (
                "offset at end",
                RawStatmount {
                    mnt_point: 5,
                    ..VALID
                },
            ),
            (
                "offset beyond end",
                RawStatmount {
                    mnt_point: 6,
                    ..VALID
                },
            ),
            (
                "huge offset",
                RawStatmount {
                    mnt_point: u32::MAX,
                    ..VALID
                },
            ),
            (
                "no NUL",
                RawStatmount {
                    strings: b"/mnt",
                    ..VALID
                },
            ),
        ] {
            assert_eq!(raw.parse(), Err(Errno::IO), "{name}");
        }

        let buf = VALID.encode();
        assert_eq!(parse_statmount_buffer(MNT_ID + 1, &buf), Err(Errno::IO));
        assert_eq!(parse_statmount_buffer(MNT_ID, &buf[..511]), Err(Errno::IO));
        assert_eq!(parse_statmount_buffer(MNT_ID, &[]), Err(Errno::IO));
    }

    #[test]
    fn statmount_with_doubles_buffer_on_overflow_up_to_limit() {
        let mut sizes = Vec::new();
        let result = statmount_with(MNT_ID, |buf| {
            sizes.push(size_of_val(buf));
            if size_of_val(buf) <= 4096 {
                return Err(Errno::OVERFLOW);
            }
            let mut encoded = VALID.encode();
            encoded.resize(size_of_val(buf), 0);
            for (word, bytes) in buf.iter_mut().zip(encoded.as_chunks::<8>().0) {
                *word = u64::from_ne_bytes(*bytes);
            }
            Ok(())
        });
        assert_eq!(result, Ok(summary(MNT_ID)));
        assert_eq!(sizes, [4096, 8192]);

        let mut largest = 0;
        let result = statmount_with(MNT_ID, |buf| {
            largest = size_of_val(buf);
            Err(Errno::OVERFLOW)
        });
        assert_eq!(result, Err(Errno::OVERFLOW));
        assert_eq!(largest, 1024 * 1024);

        // Any other error is returned at once.
        let mut calls = 0;
        let result = statmount_with(MNT_ID, |_| {
            calls += 1;
            Err(Errno::PERM)
        });
        assert_eq!((result, calls), (Err(Errno::PERM), 1));
    }

    /// Emulates `listmount` over `ids`, which must be ascending.
    fn fake_listmount(ids: &[u64]) -> impl FnMut(u64, &mut [u64]) -> io::Result<usize> {
        move |last_mnt_id, page| {
            let remaining = ids.iter().filter(|&&id| id > last_mnt_id);
            Ok(page
                .iter_mut()
                .zip(remaining)
                .map(|(slot, id)| *slot = *id)
                .count())
        }
    }

    fn list_ids(max_entries: usize, batch_size: usize, ids: &[u64]) -> io::Result<Vec<u64>> {
        let mounts =
            listmount_descendants_with(max_entries, batch_size, fake_listmount(ids), |id| {
                Ok(summary(id))
            })?;
        Ok(mounts.into_iter().map(|mount| mount.mnt_id).collect())
    }

    #[test]
    fn listmount_descendants_with_collects_all_pages() {
        for ids in [
            &[][..],
            &[7],
            &[7, 8],
            &[7, 8, 9],
            &[7, 8, 9, 10],
            &[7, 8, u64::MAX],
        ] {
            assert_eq!(list_ids(100, 2, ids).as_deref(), Ok(ids));
        }

        // A short page is not the end: only an empty one is.
        let mut pages = VecDeque::from([&[1][..], &[2, 3], &[]]);
        let mounts = listmount_descendants_with(
            100,
            2,
            |_, page| {
                let next = pages.pop_front().unwrap();
                page[..next.len()].copy_from_slice(next);
                Ok(next.len())
            },
            |id| Ok(summary(id)),
        );
        assert_eq!(mounts, Ok(vec![summary(1), summary(2), summary(3)]));
    }

    #[test]
    fn listmount_descendants_with_enforces_max_entries() {
        assert_eq!(list_ids(3, 2, &[1, 2]), Ok(vec![1, 2]));
        assert_eq!(list_ids(3, 2, &[1, 2, 3]), Ok(vec![1, 2, 3]));
        assert_eq!(list_ids(3, 2, &[1, 2, 3, 4]), Err(Errno::TOOBIG));
    }

    #[test]
    fn listmount_descendants_with_rejects_invalid_pages() {
        // Each case is the pages that successive calls return for a batch size of 2.
        for pages in [
            &[&[2, 1][..]][..],
            &[&[1, 1]],
            &[&[0, 1]],
            &[&[1, 2], &[2, 3]],
            &[&[1, 2], &[1]],
        ] {
            let mut calls = pages.iter();
            let result = listmount_descendants_with(
                100,
                2,
                |_, page| {
                    let next = calls.next().expect("must stop at the invalid page");
                    page[..next.len()].copy_from_slice(next);
                    Ok(next.len())
                },
                |_| panic!("must not inspect mounts from an invalid listing"),
            );
            assert_eq!(result, Err(Errno::IO), "{pages:?}");
        }

        // More IDs reported than fit in the page.
        let result = listmount_descendants_with(100, 2, |_, _| Ok(3), |id| Ok(summary(id)));
        assert_eq!(result, Err(Errno::IO));
    }

    /// Runs `listmount_descendants_with` over mounts 1 and 2, where inspecting mount 2 returns each
    /// of `errors` in turn and then succeeds. Also returns how often mount 2 was inspected.
    fn list_with_stat_errors(errors: &[Errno]) -> (io::Result<Vec<MountSummary>>, usize) {
        let mut attempts = 0;
        let result = listmount_descendants_with(100, 8, fake_listmount(&[1, 2]), |id| {
            if id == 2 {
                attempts += 1;
                if let Some(&err) = errors.get(attempts - 1) {
                    return Err(err);
                }
            }
            Ok(summary(id))
        });
        (result, attempts)
    }

    #[test]
    fn listmount_descendants_with_retries_once_if_a_mount_disappears() {
        let both = Ok(vec![summary(1), summary(2)]);
        assert_eq!(list_with_stat_errors(&[]), (both.clone(), 1));
        assert_eq!(list_with_stat_errors(&[Errno::NOENT]), (both, 2));
        assert_eq!(
            list_with_stat_errors(&[Errno::NOENT, Errno::NOENT]),
            (Err(Errno::NOENT), 2)
        );
        assert_eq!(list_with_stat_errors(&[Errno::PERM]), (Err(Errno::PERM), 1));
    }

    #[test]
    fn listmount_descendants_with_does_not_retry_failed_listing() {
        let mut calls = 0;
        let result = listmount_descendants_with(
            100,
            2,
            |_, _| {
                calls += 1;
                Err(Errno::NOENT)
            },
            |id| Ok(summary(id)),
        );
        assert_eq!((result, calls), (Err(Errno::NOENT), 1));
    }
}
