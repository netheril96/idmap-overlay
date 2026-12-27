//! Safe `openat2(2)` containment wrappers and unlinked-directory checks.

use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use idmap_overlay_core::path_policy::RelPath;
use rustix::fs::{self, Mode, OFlags, ResolveFlags};
use rustix::io;

/// Opens a directory strictly beneath `dirfd` with `O_PATH | O_DIRECTORY | O_CLOEXEC` and
/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS` (plus `RESOLVE_NO_XDEV` when `no_xdev` is `true`).
pub fn openat2_dir_beneath(dirfd: impl AsFd, rel: &RelPath, no_xdev: bool) -> io::Result<OwnedFd> {
    openat2_dir_beneath_raw(dirfd, rel.as_str(), no_xdev)
}

pub(crate) fn openat2_dir_beneath_raw<P: rustix::path::Arg>(
    dirfd: impl AsFd,
    rel: P,
    no_xdev: bool,
) -> io::Result<OwnedFd> {
    let mut resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
    if no_xdev {
        resolve |= ResolveFlags::NO_XDEV;
    }
    fs::openat2(
        dirfd,
        rel,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        resolve,
    )
}

/// Returns `true` if `fd` has been unlinked (`st_nlink == 0`) or its resolved `/proc/self/fd/N`
/// target ends with Linux's `" (deleted)"` suffix.
pub fn is_unlinked_or_deleted(fd: impl AsFd, resolved_path: &Path) -> io::Result<bool> {
    let st = fs::fstat(fd)?;
    if st.st_nlink == 0 {
        return Ok(true);
    }
    Ok(resolved_path
        .as_os_str()
        .as_bytes()
        .ends_with(b" (deleted)"))
}

#[cfg(test)]
mod tests {
    use std::fs as stdfs;
    use std::os::unix::fs::symlink;

    use idmap_overlay_core::path_policy::PathPolicyError;
    use rustix::fs::{CWD, fstat, openat};
    use rustix::io::{Errno, FdFlags, fcntl_getfd};
    use tempfile::TempDir;

    use super::*;

    fn open_dir_opath(path: &Path) -> OwnedFd {
        openat(
            CWD,
            path,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    #[test]
    fn openat2_resolves_dot_and_nested_subdir_with_cloexec() {
        let tmp = TempDir::new().unwrap();
        let nested = tmp.path().join("a/b c");
        stdfs::create_dir_all(&nested).unwrap();

        let root_fd = open_dir_opath(tmp.path());
        let root_st = fstat(&root_fd).unwrap();

        // "." resolves to dirfd itself.
        let dot_fd = openat2_dir_beneath(&root_fd, &RelPath::dot(), true).unwrap();
        let dot_st = fstat(&dot_fd).unwrap();
        assert_eq!(
            (dot_st.st_dev, dot_st.st_ino),
            (root_st.st_dev, root_st.st_ino)
        );
        assert!(fcntl_getfd(&dot_fd).unwrap().contains(FdFlags::CLOEXEC));

        // Nested relative directory resolves with exact (st_dev, st_ino).
        let rel = RelPath::parse("a/b c").unwrap();
        let nested_fd = openat2_dir_beneath(&root_fd, &rel, true).unwrap();
        let nested_st = fstat(&nested_fd).unwrap();
        let direct_st = fstat(open_dir_opath(&nested)).unwrap();
        assert_eq!(
            (nested_st.st_dev, nested_st.st_ino),
            (direct_st.st_dev, direct_st.st_ino)
        );
        assert!(fcntl_getfd(&nested_fd).unwrap().contains(FdFlags::CLOEXEC));
    }

    #[test]
    fn openat2_rejects_intermediate_and_terminal_symlinks_and_regular_files() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real/sub");
        stdfs::create_dir_all(&real).unwrap();
        symlink(tmp.path().join("real"), tmp.path().join("link")).unwrap();
        stdfs::write(tmp.path().join("regular_file"), b"hello").unwrap();

        let root_fd = open_dir_opath(tmp.path());

        // Intermediate symlink rejected with ELOOP.
        let err =
            openat2_dir_beneath(&root_fd, &RelPath::parse("link/sub").unwrap(), false).unwrap_err();
        assert_eq!(err, Errno::LOOP);

        // Terminal symlink rejected with ELOOP.
        let err =
            openat2_dir_beneath(&root_fd, &RelPath::parse("link").unwrap(), false).unwrap_err();
        assert_eq!(err, Errno::LOOP);

        // Regular file rejected with ENOTDIR.
        let err = openat2_dir_beneath(&root_fd, &RelPath::parse("regular_file").unwrap(), false)
            .unwrap_err();
        assert_eq!(err, Errno::NOTDIR);
    }

    #[test]
    fn openat2_rejects_parent_traversal_escape() {
        let tmp = TempDir::new().unwrap();
        let sub = tmp.path().join("sub");
        let sibling = tmp.path().join("sibling");
        stdfs::create_dir_all(&sub).unwrap();
        stdfs::create_dir_all(&sibling).unwrap();

        // Parse-time rejection via RelPath.
        assert!(matches!(
            RelPath::parse(".."),
            Err(PathPolicyError::ParentDirComponent(_))
        ));
        assert!(matches!(
            RelPath::parse("a/../../sibling"),
            Err(PathPolicyError::ParentDirComponent(_))
        ));

        // Kernel-level RESOLVE_BENEATH rejection via raw openat2.
        let sub_fd = open_dir_opath(&sub);
        assert_eq!(
            openat2_dir_beneath_raw(&sub_fd, "..", false).unwrap_err(),
            Errno::XDEV
        );
        assert_eq!(
            openat2_dir_beneath_raw(&sub_fd, "../sibling", false).unwrap_err(),
            Errno::XDEV
        );
    }

    #[test]
    fn is_unlinked_or_deleted_detects_nlink_zero_and_deleted_suffix() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("target");
        stdfs::create_dir(&dir).unwrap();

        let fd = open_dir_opath(&dir);
        assert!(!is_unlinked_or_deleted(&fd, &dir).unwrap());
        assert!(is_unlinked_or_deleted(&fd, Path::new("/tmp/some/dir (deleted)")).unwrap());
        assert!(!is_unlinked_or_deleted(&fd, Path::new("/tmp/some (deleted) middle/dir")).unwrap());

        // Removing the directory drops st_nlink to 0 while O_PATH FD stays open.
        stdfs::remove_dir(&dir).unwrap();
        assert!(is_unlinked_or_deleted(&fd, &dir).unwrap());
    }
}
