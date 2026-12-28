//! Safe `openat2(2)` containment wrappers, unlinked-directory checks, and ownership checks of whole
//! directory chains.

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

use idmap_overlay_core::ids::HostUid;
use idmap_overlay_core::path_policy::RelPath;
use idmap_overlay_core::proc_map::{UserNsMap, parse_proc_idmap};
use rustix::fs::{self, CWD, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::{self, Errno};

/// Opens an existing directory with `O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
pub fn open_dir_opath<P: rustix::path::Arg>(path: P) -> io::Result<OwnedFd> {
    fs::openat(
        CWD,
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Resolves the canonical kernel path of an open file descriptor via `readlink("/proc/self/fd/<fd>")`.
pub fn readlink_proc_fd(fd: impl AsFd) -> io::Result<PathBuf> {
    let link_path = format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd());
    let target = fs::readlink(link_path, Vec::new())?;
    Ok(PathBuf::from(OsString::from_vec(target.into_bytes())))
}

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

/// When [`validate_safe_dir_chain`] accepts a directory owned by the kernel's overflow UID (usually
/// 65534).
///
/// `stat` reports that UID for every owner that is not mapped in the caller's user namespace, so it
/// can stand for host root as well as for any other unmapped user. Accepting it means trusting all
/// of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverflowUidPolicy {
    /// Accept it on strict ancestors only, and only if the overflow UID is not itself mapped in the
    /// caller's user namespace, where it would be an ordinary user such as `nobody`.
    UnmappedAncestorsOnly,
    /// Accept it on every directory, including the last one, but only in a user namespace that does
    /// not map UID 0 to UID 0. This excludes the initial user namespace.
    ///
    /// This policy also accepts UID 0 as the owner of the last directory, in any user namespace.
    AllowInUnprivilegedUserNs,
}

/// Verifies that only trusted users can modify or replace `dir` or any directory above it.
///
/// Returns the canonical path of `dir` and an `O_PATH | O_DIRECTORY | O_CLOEXEC` descriptor for the
/// directory that was checked. `dir` may contain symlinks; the checks apply to its canonical path.
///
/// Every directory from `/` down to `dir` is opened relative to the previous one without following
/// symlinks, and then checked:
/// - `dir` itself must be owned by `expected_uid`, or by an owner that `policy` accepts, and must
///   not be writable by group or others, even if it is sticky.
/// - An ancestor owned by UID 0, or by the overflow UID if `policy` accepts it, must be sticky if
///   it is writable by group or others.
/// - An ancestor owned by `expected_uid` must not be writable by group or others.
/// - No other owner is accepted.
///
/// Returns `Errno::PERM` if a directory fails these checks, and `Errno::IO` if the user namespace's
/// UID map or the overflow UID cannot be parsed.
pub fn validate_safe_dir_chain(
    dir: &Path,
    expected_uid: u32,
    policy: OverflowUidPolicy,
) -> io::Result<(PathBuf, OwnedFd)> {
    let canonical = std::fs::canonicalize(dir).map_err(io_error_to_errno)?;
    let segments = absolute_path_segments(&canonical)?;
    let overflow = OverflowUidContext::read_current()?;
    let check = |fd: &OwnedFd, is_leaf| {
        let st = fs::fstat(fd)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(Errno::NOTDIR);
        }
        let allowed_overflow = overflow.allows_overflow(st.st_uid, policy, is_leaf);
        if is_safe_dir_entry(
            st.st_uid,
            st.st_mode,
            expected_uid,
            policy,
            is_leaf,
            allowed_overflow,
        ) {
            Ok(())
        } else {
            Err(Errno::PERM)
        }
    };

    let mut current = open_dir_opath("/")?;
    check(&current, segments.is_empty())?;
    for (idx, segment) in segments.iter().enumerate() {
        // Directories such as `/run` are often separate mounts, so mount crossings are allowed.
        current = openat2_dir_beneath_raw(&current, *segment, false)?;
        check(&current, idx + 1 == segments.len())?;
    }
    Ok((canonical, current))
}

fn io_error_to_errno(err: std::io::Error) -> Errno {
    Errno::from_io_error(&err).unwrap_or(Errno::IO)
}

/// Splits an absolute path into its components below `/`, returning `Errno::INVAL` if it is
/// relative or contains `..`.
fn absolute_path_segments(path: &Path) -> io::Result<Vec<&OsStr>> {
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(Errno::INVAL);
    }
    components
        .map(|component| match component {
            Component::Normal(segment) => Ok(segment),
            _ => Err(Errno::INVAL),
        })
        .collect()
}

/// Parses `/proc/sys/kernel/overflowuid`: one decimal `u32` without a sign or leading zeros,
/// optionally surrounded by ASCII whitespace.
fn parse_overflow_uid(content: &str) -> io::Result<u32> {
    let text = content.trim_ascii();
    let uid: u32 = text.parse().map_err(|_| Errno::IO)?;
    // `u32::from_str` also accepts a leading `+` and leading zeros.
    if uid.to_string() == text {
        Ok(uid)
    } else {
        Err(Errno::IO)
    }
}

/// What the overflow UID means in a user namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OverflowUidContext {
    overflow_uid: u32,
    /// The overflow UID is also a mapped UID, so it can be the real owner of a file.
    overflow_is_mapped: bool,
    /// UID 0 maps to UID 0, as in the initial user namespace.
    maps_zero_to_zero: bool,
}

impl OverflowUidContext {
    /// Reads the overflow UID and the UID map of the calling process.
    fn read_current() -> io::Result<Self> {
        let read = |path| std::fs::read_to_string(path).map_err(io_error_to_errno);
        Self::parse(
            &read("/proc/sys/kernel/overflowuid")?,
            &read("/proc/self/uid_map")?,
        )
    }

    fn parse(overflow_uid: &str, uid_map: &str) -> io::Result<Self> {
        let overflow_uid = parse_overflow_uid(overflow_uid)?;
        let uid_map: UserNsMap<HostUid, HostUid> =
            parse_proc_idmap(uid_map).map_err(|_| Errno::IO)?;
        Ok(Self {
            overflow_uid,
            overflow_is_mapped: uid_map.contains_inside(HostUid(overflow_uid)),
            maps_zero_to_zero: uid_map.translate_inside(HostUid(0)) == Some(HostUid(0)),
        })
    }

    /// Returns whether `uid` is the overflow UID and `policy` accepts it as an owner here.
    fn allows_overflow(&self, uid: u32, policy: OverflowUidPolicy, is_leaf: bool) -> bool {
        uid == self.overflow_uid
            && match policy {
                OverflowUidPolicy::UnmappedAncestorsOnly => !is_leaf && !self.overflow_is_mapped,
                OverflowUidPolicy::AllowInUnprivilegedUserNs => !self.maps_zero_to_zero,
            }
    }
}

/// Applies the owner and permission rules of [`validate_safe_dir_chain`] to one directory.
///
/// `uid_is_allowed_overflow` is the result of `OverflowUidContext::allows_overflow` for `uid`.
fn is_safe_dir_entry(
    uid: u32,
    mode: u32,
    expected_uid: u32,
    policy: OverflowUidPolicy,
    is_leaf: bool,
    uid_is_allowed_overflow: bool,
) -> bool {
    let no_group_or_other_write = mode & 0o022 == 0;
    let is_sticky = mode & 0o1000 != 0;
    let is_root_or_overflow = uid == 0 || uid_is_allowed_overflow;

    if is_leaf {
        let is_trusted_owner = uid == expected_uid
            || (policy == OverflowUidPolicy::AllowInUnprivilegedUserNs && is_root_or_overflow);
        is_trusted_owner && no_group_or_other_write
    } else if is_root_or_overflow {
        no_group_or_other_write || is_sticky
    } else {
        uid == expected_uid && no_group_or_other_write
    }
}

#[cfg(test)]
mod tests {
    use std::fs as stdfs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use idmap_overlay_core::path_policy::PathPolicyError;
    use rustix::fs::{fcntl_getfl, fstat};
    use rustix::io::{FdFlags, fcntl_getfd};
    use rustix::process::geteuid;
    use tempfile::TempDir;

    use super::OverflowUidPolicy::{AllowInUnprivilegedUserNs, UnmappedAncestorsOnly};
    use super::*;

    fn open_test_dir(path: &Path) -> OwnedFd {
        open_dir_opath(path).unwrap()
    }

    #[test]
    fn openat2_resolves_dot_and_nested_subdir_with_cloexec() {
        let tmp = TempDir::new().unwrap();
        let nested = tmp.path().join("a/b c");
        stdfs::create_dir_all(&nested).unwrap();

        let root_fd = open_test_dir(tmp.path());
        let root_st = fstat(&root_fd).unwrap();

        // readlink_proc_fd resolves the canonical path of the O_PATH FD.
        let resolved_root = readlink_proc_fd(&root_fd).unwrap();
        assert_eq!(resolved_root, stdfs::canonicalize(tmp.path()).unwrap());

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
        let direct_st = fstat(open_test_dir(&nested)).unwrap();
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

        let root_fd = open_test_dir(tmp.path());

        // Intermediate symlink rejected with ELOOP.
        let err =
            openat2_dir_beneath(&root_fd, &RelPath::parse("link/sub").unwrap(), false).unwrap_err();
        assert_eq!(err, Errno::LOOP);

        // Terminal symlink rejected: openat2(RESOLVE_NO_SYMLINKS) returns ELOOP, while
        // openat(O_PATH | O_DIRECTORY | O_NOFOLLOW) opens the symlink inode itself and fails
        // the O_DIRECTORY check with ENOTDIR.
        let err =
            openat2_dir_beneath(&root_fd, &RelPath::parse("link").unwrap(), false).unwrap_err();
        assert_eq!(err, Errno::LOOP);
        assert_eq!(
            open_dir_opath(tmp.path().join("link")).unwrap_err(),
            Errno::NOTDIR
        );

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
        let sub_fd = open_test_dir(&sub);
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

        let fd = open_test_dir(&dir);
        assert!(!is_unlinked_or_deleted(&fd, &dir).unwrap());
        assert!(is_unlinked_or_deleted(&fd, Path::new("/tmp/some/dir (deleted)")).unwrap());
        assert!(!is_unlinked_or_deleted(&fd, Path::new("/tmp/some (deleted) middle/dir")).unwrap());

        // Removing the directory drops st_nlink to 0 while O_PATH FD stays open.
        stdfs::remove_dir(&dir).unwrap();
        assert!(is_unlinked_or_deleted(&fd, &dir).unwrap());
    }

    const OVERFLOW: u32 = 65534;
    const USER: u32 = 1000;
    const OTHER_USER: u32 = 1002;
    const BOTH_POLICIES: [OverflowUidPolicy; 2] =
        [UnmappedAncestorsOnly, AllowInUnprivilegedUserNs];

    /// UID map of the initial user namespace.
    const INIT_MAP: &str = "         0          0 4294967295\n";
    /// User namespace in which the overflow UID is not mapped.
    const UNMAPPED_MAP: &str = "0 482993 1\n1001 1000000 1\n165536 1000001 65535\n";
    /// Rootless user namespace that maps the overflow UID to an ordinary subordinate UID.
    const MAPPED_MAP: &str = "0 1000 1\n1 100000 65536\n";

    /// Whether a directory with this owner and mode is accepted for `USER` under `uid_map`.
    fn is_safe(
        uid_map: &str,
        policy: OverflowUidPolicy,
        is_leaf: bool,
        uid: u32,
        mode: u32,
    ) -> bool {
        let overflow = OverflowUidContext::parse("65534\n", uid_map).unwrap();
        let allowed_overflow = overflow.allows_overflow(uid, policy, is_leaf);
        is_safe_dir_entry(uid, mode, USER, policy, is_leaf, allowed_overflow)
    }

    #[test]
    fn parse_overflow_uid_accepts_only_canonical_u32() {
        for (content, expected) in [("65534\n", 65534), ("0\n", 0), ("4294967295", u32::MAX)] {
            assert_eq!(parse_overflow_uid(content), Ok(expected));
        }
        for content in [
            "",
            "\n",
            "-1",
            "+65534",
            "065534",
            "00",
            "4294967296",
            "bad",
            "65534 1",
        ] {
            assert_eq!(parse_overflow_uid(content), Err(Errno::IO), "{content:?}");
        }
    }

    #[test]
    fn overflow_uid_context_classifies_user_namespaces() {
        for (uid_map, overflow_is_mapped, maps_zero_to_zero) in [
            (INIT_MAP, true, true),
            (UNMAPPED_MAP, false, false),
            (MAPPED_MAP, true, false),
            // UID 0 is not mapped at all.
            ("1000 1000 1\n", false, false),
        ] {
            assert_eq!(
                OverflowUidContext::parse("65534\n", uid_map),
                Ok(OverflowUidContext {
                    overflow_uid: OVERFLOW,
                    overflow_is_mapped,
                    maps_zero_to_zero,
                }),
                "{uid_map:?}"
            );
        }
        for uid_map in ["", "\n", "0 0\n", "0 0 bad\n"] {
            let result = OverflowUidContext::parse("65534\n", uid_map);
            assert_eq!(result, Err(Errno::IO), "{uid_map:?}");
        }
        assert_eq!(OverflowUidContext::parse("bad", INIT_MAP), Err(Errno::IO));
    }

    #[test]
    fn overflow_owner_is_accepted_only_where_policy_allows() {
        // (uid_map, policy, accepted on a leaf, accepted on an ancestor)
        for (uid_map, policy, leaf, ancestor) in [
            (INIT_MAP, UnmappedAncestorsOnly, false, false),
            (INIT_MAP, AllowInUnprivilegedUserNs, false, false),
            (UNMAPPED_MAP, UnmappedAncestorsOnly, false, true),
            (UNMAPPED_MAP, AllowInUnprivilegedUserNs, true, true),
            (MAPPED_MAP, UnmappedAncestorsOnly, false, false),
            (MAPPED_MAP, AllowInUnprivilegedUserNs, true, true),
        ] {
            let context = format!("{uid_map:?} {policy:?}");
            let check = |is_leaf, mode| is_safe(uid_map, policy, is_leaf, OVERFLOW, mode);
            assert_eq!(check(true, 0o755), leaf, "leaf {context}");
            assert_eq!(check(false, 0o755), ancestor, "ancestor {context}");
            assert_eq!(check(false, 0o1777), ancestor, "sticky ancestor {context}");
            assert!(!check(true, 0o1777), "sticky leaf {context}");
            assert!(!check(false, 0o777), "writable ancestor {context}");
        }
    }

    #[test]
    fn root_owner_is_accepted_on_ancestors_and_by_policy_on_leaf() {
        for uid_map in [INIT_MAP, UNMAPPED_MAP, MAPPED_MAP] {
            for policy in BOTH_POLICIES {
                let ancestor = |mode| is_safe(uid_map, policy, false, 0, mode);
                assert!(ancestor(0o755));
                assert!(ancestor(0o1777));
                for mode in [0o777, 0o775, 0o757] {
                    assert!(!ancestor(mode), "{mode:o}");
                }
            }
            assert!(is_safe(uid_map, AllowInUnprivilegedUserNs, true, 0, 0o755));
            assert!(!is_safe(uid_map, UnmappedAncestorsOnly, true, 0, 0o755));
        }

        // Root as the expected owner, which is how the daemon runs.
        let root_leaf = |mode| is_safe_dir_entry(0, mode, 0, UnmappedAncestorsOnly, true, false);
        assert!(root_leaf(0o755));
        assert!(!root_leaf(0o1777));
    }

    #[test]
    fn expected_and_other_owners_follow_strict_rules() {
        for policy in BOTH_POLICIES {
            for is_leaf in [true, false] {
                let check = |uid, mode| is_safe(INIT_MAP, policy, is_leaf, uid, mode);
                assert!(check(USER, 0o700));
                assert!(check(USER, 0o755));
                // Writable by group or others: never accepted, even if sticky.
                for mode in [0o720, 0o702, 0o722, 0o1777] {
                    assert!(!check(USER, mode), "leaf {is_leaf} {mode:o}");
                }
                assert!(!check(OTHER_USER, 0o755), "leaf {is_leaf}");
                assert!(!check(OTHER_USER, 0o1777), "leaf {is_leaf}");
            }
            for mode in [0o720, 0o702, 0o1777] {
                assert!(!is_safe(INIT_MAP, policy, true, 0, mode), "{mode:o}");
            }
        }
    }

    #[test]
    fn absolute_path_segments_rejects_relative_and_parent_paths() {
        assert_eq!(absolute_path_segments(Path::new("/")), Ok(vec![]));
        assert_eq!(
            absolute_path_segments(Path::new("/a/b c")),
            Ok(vec![OsStr::new("a"), OsStr::new("b c")])
        );
        for path in ["", "a/b", "./a", "/a/../b"] {
            let result = absolute_path_segments(Path::new(path));
            assert_eq!(result, Err(Errno::INVAL), "{path:?}");
        }
    }

    /// Creates a temporary directory that only its owner can write to, whatever the umask is.
    fn private_temp_dir() -> TempDir {
        tempfile::Builder::new()
            .permissions(stdfs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    /// Creates a directory with exactly `mode`, regardless of the umask.
    fn make_dir(path: &Path, mode: u32) {
        stdfs::create_dir(path).unwrap();
        stdfs::set_permissions(path, stdfs::Permissions::from_mode(mode)).unwrap();
    }

    /// Validates `path` for the user running the tests, returning only the canonical path.
    fn validate(path: &Path) -> io::Result<PathBuf> {
        validate_safe_dir_chain(path, geteuid().as_raw(), UnmappedAncestorsOnly)
            .map(|(canonical, _fd)| canonical)
    }

    #[test]
    fn validate_safe_dir_chain_returns_canonical_path_and_pinned_fd() {
        let tmp = private_temp_dir();
        let safe = tmp.path().join("safe");
        make_dir(&safe, 0o700);
        let link = tmp.path().join("link");
        symlink(&safe, &link).unwrap();

        for path in [&safe, &link] {
            let (canonical, fd) =
                validate_safe_dir_chain(path, geteuid().as_raw(), UnmappedAncestorsOnly).unwrap();
            assert_eq!(canonical, stdfs::canonicalize(&safe).unwrap());
            assert!(fcntl_getfd(&fd).unwrap().contains(FdFlags::CLOEXEC));
            assert!(fcntl_getfl(&fd).unwrap().contains(OFlags::PATH));
            let (st, expected) = (fstat(&fd).unwrap(), stdfs::metadata(&safe).unwrap());
            assert_eq!((st.st_dev, st.st_ino), (expected.dev(), expected.ino()));
        }
    }

    #[test]
    fn validate_safe_dir_chain_rejects_writable_directories() {
        let tmp = private_temp_dir();
        for mode in [0o720, 0o702, 0o1777] {
            let dir = tmp.path().join(format!("{mode:o}"));
            make_dir(&dir, mode);
            assert_eq!(validate(&dir), Err(Errno::PERM), "{mode:o}");
        }

        let link = tmp.path().join("link");
        symlink(tmp.path().join("720"), &link).unwrap();
        assert_eq!(validate(&link), Err(Errno::PERM));

        // A safe directory below a writable one.
        let parent = tmp.path().join("parent");
        make_dir(&parent, 0o777);
        let child = parent.join("child");
        make_dir(&child, 0o700);
        assert_eq!(validate(&child), Err(Errno::PERM));
        stdfs::set_permissions(&parent, stdfs::Permissions::from_mode(0o755)).unwrap();
        assert!(validate(&child).is_ok());
    }

    #[test]
    fn validate_safe_dir_chain_rejects_wrong_owner_and_non_directories() {
        let tmp = private_temp_dir();
        let wrong_uid = geteuid().as_raw() + 1;
        let result = validate_safe_dir_chain(tmp.path(), wrong_uid, UnmappedAncestorsOnly);
        assert_eq!(result.unwrap_err(), Errno::PERM);

        let file = tmp.path().join("file");
        stdfs::write(&file, b"").unwrap();
        assert_eq!(validate(&file), Err(Errno::NOTDIR));
        assert_eq!(validate(&tmp.path().join("missing")), Err(Errno::NOENT));
    }

    #[test]
    fn validate_safe_dir_chain_treats_root_directory_as_leaf() {
        // The owner of `/` depends on the environment, so derive the expectations from it.
        let root = stdfs::metadata("/").unwrap();
        assert_eq!(root.mode() & 0o022, 0, "test requires a non-writable `/`");
        let validate_root =
            |uid| validate_safe_dir_chain(Path::new("/"), uid, UnmappedAncestorsOnly);
        let (canonical, fd) = validate_root(root.uid()).unwrap();
        assert_eq!(canonical, Path::new("/"));
        assert_eq!(fstat(&fd).unwrap().st_ino, root.ino());
        // A strict ancestor could be owned by root or the overflow UID, but a leaf cannot.
        assert_eq!(validate_root(root.uid() + 1).unwrap_err(), Errno::PERM);
    }
}
