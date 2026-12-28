use std::error::Error;
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Superblock magics of the filesystems that may back an overlay layer.
pub const ALLOWED_FS_MAGICS: &[u64] = &[
    0xEF53,      // EXT4_SUPER_MAGIC (shared with ext2 and ext3)
    0x5846_5342, // XFS_SUPER_MAGIC
    0x9123_683E, // BTRFS_SUPER_MAGIC
    0x0102_1994, // TMPFS_MAGIC
    0x2FC1_2FC1, // ZFS_SUPER_MAGIC (OpenZFS)
];

/// Superblock magic of overlayfs, which is not allowed as a backing filesystem.
pub const OVERLAYFS_SUPER_MAGIC: u64 = 0x794C_7630;

/// Returns `true` if `magic` is in `ALLOWED_FS_MAGICS`.
#[must_use]
pub const fn is_allowed_fs_magic(magic: u64) -> bool {
    let mut i = 0;
    while i < ALLOWED_FS_MAGICS.len() {
        if ALLOWED_FS_MAGICS[i] == magic {
            return true;
        }
        i += 1;
    }
    false
}

/// Properties of one mount, as reported by `statmount(2)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSummary {
    /// Unique mount ID, never reused while the system is running.
    pub mnt_id: u64,
    /// Superblock magic of the mounted filesystem.
    pub sb_magic: u64,
    /// Whether the mount is read-only.
    pub is_read_only: bool,
    /// Whether the mount has `noexec` set.
    pub is_noexec: bool,
    /// Whether the mount has `nosymfollow` set.
    pub is_nosymfollow: bool,
    /// Path the mount is attached at.
    pub mnt_point: PathBuf,
}

/// Restrictions on the peer's layer mounts that the overlay mount must also carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PropagatedMountFlags {
    /// At least one layer mount has `noexec` set.
    pub noexec: bool,
    /// At least one layer mount has `nosymfollow` set.
    pub nosymfollow: bool,
}

/// Error returned when the mounts behind, or on the path to, the requested layers violate policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountPolicyError {
    /// Fewer layers were given than the mount mode needs.
    InvalidLayerCount { count: usize, min: usize },
    /// A layer, or a mount on the path to `common_base`, is on a filesystem that is not in
    /// `ALLOWED_FS_MAGICS`.
    DisallowedFilesystem { magic: u64 },
    /// `upperdir` or `workdir` is on a read-only mount.
    ReadOnlyUpperOrWork,
    /// `upperdir` and `workdir` are on different mounts.
    SplitUpperAndWork,
    /// A path was not absolute, contained `..`, or was not beneath the expected directory.
    InvalidPath,
}

impl fmt::Display for MountPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLayerCount { count, min } => {
                write!(f, "overlay mount has {count} layers (min {min})")
            }
            Self::DisallowedFilesystem { magic } => {
                write!(f, "filesystem is not allowed (magic {magic:#x})")
            }
            Self::ReadOnlyUpperOrWork => write!(f, "upperdir or workdir is on a read-only mount"),
            Self::SplitUpperAndWork => write!(f, "upperdir and workdir are on different mounts"),
            Self::InvalidPath => write!(f, "mount or layer path is invalid"),
        }
    }
}

impl Error for MountPolicyError {}

/// Checks the mounts behind the requested layers, as seen in the peer's mount namespace, and
/// returns the restrictions the overlay mount must carry over from them.
///
/// `layers` has one entry per layer in the order the FDs arrive in the request: every `lowerdir`,
/// then, if `has_upper_work`, `upperdir` second to last and `workdir` last.
///
/// Checks run in this order, and the first failure is returned:
/// 1. There is at least one `lowerdir`, plus `upperdir` and `workdir` if `has_upper_work`.
/// 2. Every layer is on a filesystem in `ALLOWED_FS_MAGICS`.
/// 3. Neither `upperdir` nor `workdir` is on a read-only mount.
/// 4. `upperdir` and `workdir` are on the same mount.
///
/// A `lowerdir` may be on a read-only mount and on a different mount from any other layer.
pub fn evaluate_peer_layer_mounts(
    layers: &[MountSummary],
    has_upper_work: bool,
) -> Result<PropagatedMountFlags, MountPolicyError> {
    let min = if has_upper_work { 3 } else { 1 };
    if layers.len() < min {
        return Err(MountPolicyError::InvalidLayerCount {
            count: layers.len(),
            min,
        });
    }

    for layer in layers {
        if !is_allowed_fs_magic(layer.sb_magic) {
            return Err(MountPolicyError::DisallowedFilesystem {
                magic: layer.sb_magic,
            });
        }
    }

    if has_upper_work && let [.., upper, work] = layers {
        if upper.is_read_only || work.is_read_only {
            return Err(MountPolicyError::ReadOnlyUpperOrWork);
        }
        if upper.mnt_id != work.mnt_id {
            return Err(MountPolicyError::SplitUpperAndWork);
        }
    }

    Ok(PropagatedMountFlags {
        noexec: layers.iter().any(|layer| layer.is_noexec),
        nosymfollow: layers.iter().any(|layer| layer.is_nosymfollow),
    })
}

/// Returns `true` if `path` is absolute and has no `..` component.
///
/// `.` components and repeated slashes are not detected, because `Path` ignores them when comparing
/// components.
fn is_clean_abs(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|c| c == Component::ParentDir)
}

/// Checks that every mount crossed on the way from `allow_root` down to `common_base` is on a
/// filesystem in `ALLOWED_FS_MAGICS`.
///
/// `init_descendants` are the mounts below `allow_root`'s own mount in the daemon's mount
/// namespace. Only those strictly beneath `allow_root` and at or above `common_base` are checked.
/// Callers must check the filesystem of `allow_root` itself separately, and use
/// `has_blocking_init_submount` for mounts beneath `common_base`.
///
/// All paths must be canonical. Returns `InvalidPath` if any path is not absolute or contains `..`,
/// or if `common_base` is not at or beneath `allow_root`.
pub fn check_init_path_mounts(
    allow_root: &Path,
    common_base: &Path,
    init_descendants: &[MountSummary],
) -> Result<(), MountPolicyError> {
    if !is_clean_abs(allow_root)
        || !is_clean_abs(common_base)
        || !common_base.starts_with(allow_root)
    {
        return Err(MountPolicyError::InvalidPath);
    }
    for mount in init_descendants {
        let mnt_point = mount.mnt_point.as_path();
        if !is_clean_abs(mnt_point) {
            return Err(MountPolicyError::InvalidPath);
        }
        let is_crossed = mnt_point != allow_root
            && mnt_point.starts_with(allow_root)
            && common_base.starts_with(mnt_point);
        if is_crossed && !is_allowed_fs_magic(mount.sb_magic) {
            return Err(MountPolicyError::DisallowedFilesystem {
                magic: mount.sb_magic,
            });
        }
    }
    Ok(())
}

/// Returns `true` if any mount in the daemon's mount namespace is at or beneath `common_base`,
/// whatever its filesystem.
///
/// `descendants` must be listed from the unique mount ID of the opened `common_base` FD. That list
/// excludes the FD's own mount, so an entry at exactly `common_base` is a mount stacked on top of
/// it.
///
/// All paths must be canonical. Fails closed (`true`) if any path is not absolute or contains `..`.
#[must_use]
pub fn has_blocking_init_submount(common_base: &Path, descendants: &[MountSummary]) -> bool {
    !is_clean_abs(common_base)
        || descendants
            .iter()
            .any(|m| !is_clean_abs(&m.mnt_point) || m.mnt_point.starts_with(common_base))
}

/// Returns `true` if any mount in the peer's mount namespace could change what the requested layers
/// contain, or is an unexpected mount next to them.
///
/// `descendants` must exclude the layers' own mounts. Mounts outside `common_base` are ignored. A
/// mount at or beneath `common_base` blocks the request if either:
/// - It is at, above, or beneath any path in `layer_paths`, whatever its filesystem. This includes
///   a mount stacked on `common_base` itself.
/// - It is beside every layer and is not overlayfs. Overlayfs is allowed there because the mounts
///   of other containers (`overlay/<id>/merged`) sit next to the layers.
///
/// All paths must be canonical. Fails closed (`true`) if any path is not absolute or contains `..`,
/// if `layer_paths` is empty, or if a layer is not at or beneath `common_base`.
#[must_use]
pub fn has_blocking_peer_submount(
    common_base: &Path,
    layer_paths: &[&Path],
    descendants: &[MountSummary],
) -> bool {
    if !is_clean_abs(common_base)
        || layer_paths.is_empty()
        || !layer_paths
            .iter()
            .all(|layer| is_clean_abs(layer) && layer.starts_with(common_base))
    {
        return true;
    }
    descendants.iter().any(|mount| {
        let mnt_point = mount.mnt_point.as_path();
        if !is_clean_abs(mnt_point) {
            return true;
        }
        if !mnt_point.starts_with(common_base) {
            return false;
        }
        let touches_layer = layer_paths
            .iter()
            .any(|layer| mnt_point.starts_with(layer) || layer.starts_with(mnt_point));
        touches_layer || mount.sb_magic != OVERLAYFS_SUPER_MAGIC
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXT4: u64 = 0xEF53;
    const FUSE: u64 = 0x6573_5546;
    const AUTOFS: u64 = 0x0187;

    // Positions in the layers returned by `rw_layers`.
    const LOWER: usize = 0;
    const UPPER: usize = 2;
    const WORK: usize = 3;

    fn mount(mnt_id: u64) -> MountSummary {
        MountSummary {
            mnt_id,
            sb_magic: EXT4,
            is_read_only: false,
            is_noexec: false,
            is_nosymfollow: false,
            mnt_point: PathBuf::from("/home"),
        }
    }

    /// Two lowers on their own mounts, then `upperdir` and `workdir` sharing a third mount.
    fn rw_layers() -> [MountSummary; 4] {
        [mount(1), mount(2), mount(3), mount(3)]
    }

    #[test]
    fn allows_only_listed_filesystems() {
        for magic in [0xEF53, 0x5846_5342, 0x9123_683E, 0x0102_1994, 0x2FC1_2FC1] {
            assert!(is_allowed_fs_magic(magic), "magic {magic:#x}");
            let mut layers = rw_layers();
            for layer in &mut layers {
                layer.sb_magic = magic;
            }
            assert_eq!(
                evaluate_peer_layer_mounts(&layers, true),
                Ok(PropagatedMountFlags::default()),
                "magic {magic:#x}"
            );
        }

        assert_eq!(OVERLAYFS_SUPER_MAGIC, 0x794C_7630);
        for magic in [FUSE, OVERLAYFS_SUPER_MAGIC, AUTOFS, 0, u64::MAX] {
            assert!(!is_allowed_fs_magic(magic), "magic {magic:#x}");
            for position in [LOWER, UPPER, WORK] {
                let mut layers = rw_layers();
                layers[position].sb_magic = magic;
                assert_eq!(
                    evaluate_peer_layer_mounts(&layers, true),
                    Err(MountPolicyError::DisallowedFilesystem { magic }),
                    "magic {magic:#x} at position {position}"
                );
            }
        }
    }

    #[test]
    fn requires_a_lower_plus_upper_and_work_when_present() {
        let layers = [mount(1), mount(1), mount(1)];
        for (count, has_upper_work, min) in
            [(0, false, 1), (0, true, 3), (1, true, 3), (2, true, 3)]
        {
            assert_eq!(
                evaluate_peer_layer_mounts(&layers[..count], has_upper_work),
                Err(MountPolicyError::InvalidLayerCount { count, min }),
                "count {count}, has_upper_work {has_upper_work}"
            );
        }
        for (count, has_upper_work) in [(1, false), (3, true)] {
            assert_eq!(
                evaluate_peer_layer_mounts(&layers[..count], has_upper_work),
                Ok(PropagatedMountFlags::default()),
                "count {count}, has_upper_work {has_upper_work}"
            );
        }
    }

    #[test]
    fn lowers_may_be_read_only_and_on_separate_mounts() {
        let mut layers = rw_layers();
        layers[0].is_read_only = true;
        layers[1].is_read_only = true;
        assert_eq!(
            evaluate_peer_layer_mounts(&layers, true),
            Ok(PropagatedMountFlags::default())
        );

        // Without `upperdir` and `workdir`, the last two layers are lowers too.
        assert_eq!(
            evaluate_peer_layer_mounts(&layers[..2], false),
            Ok(PropagatedMountFlags::default())
        );
    }

    #[test]
    fn rejects_read_only_or_split_upper_and_work() {
        for position in [UPPER, WORK] {
            let mut read_only = rw_layers();
            read_only[position].is_read_only = true;
            assert_eq!(
                evaluate_peer_layer_mounts(&read_only, true),
                Err(MountPolicyError::ReadOnlyUpperOrWork),
                "position {position}"
            );

            let mut split = rw_layers();
            split[position].mnt_id = 4;
            assert_eq!(
                evaluate_peer_layer_mounts(&split, true),
                Err(MountPolicyError::SplitUpperAndWork),
                "position {position}"
            );
        }
    }

    #[test]
    fn reports_disallowed_filesystem_then_read_only_then_split() {
        let mut layers = rw_layers();
        layers[UPPER].is_read_only = true;
        layers[WORK].mnt_id = 4;
        assert_eq!(
            evaluate_peer_layer_mounts(&layers, true),
            Err(MountPolicyError::ReadOnlyUpperOrWork)
        );

        layers[WORK].sb_magic = FUSE;
        assert_eq!(
            evaluate_peer_layer_mounts(&layers, true),
            Err(MountPolicyError::DisallowedFilesystem { magic: FUSE })
        );
    }

    #[test]
    fn propagates_noexec_and_nosymfollow_from_any_layer() {
        for position in [LOWER, UPPER, WORK] {
            for (noexec, nosymfollow) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let mut layers = rw_layers();
                layers[position].is_noexec = noexec;
                layers[position].is_nosymfollow = nosymfollow;
                assert_eq!(
                    evaluate_peer_layer_mounts(&layers, true),
                    Ok(PropagatedMountFlags {
                        noexec,
                        nosymfollow
                    }),
                    "position {position}"
                );
            }
        }

        // Each flag comes from a different layer, in a mount without `upperdir` and `workdir`.
        let mut lowers = [mount(1), mount(2)];
        lowers[0].is_noexec = true;
        lowers[1].is_nosymfollow = true;
        assert_eq!(
            evaluate_peer_layer_mounts(&lowers, false),
            Ok(PropagatedMountFlags {
                noexec: true,
                nosymfollow: true,
            })
        );
    }

    const ZFS: u64 = 0x2FC1_2FC1;
    const TMPFS: u64 = 0x0102_1994;

    /// Paths that every helper must refuse, wherever they appear.
    const UNCLEAN_PATHS: [&str; 4] = ["", "home/alice", "/home/alice/..", "/home/../home/alice/s"];

    fn mount_at(mnt_point: &str, sb_magic: u64) -> MountSummary {
        MountSummary {
            sb_magic,
            mnt_point: PathBuf::from(mnt_point),
            ..mount(1)
        }
    }

    #[test]
    fn init_path_checks_mounts_between_allow_root_and_common_base() {
        let check = |mnt_point, magic| {
            check_init_path_mounts(
                Path::new("/home"),
                Path::new("/home/alice/s"),
                &[mount_at("/home/alice", ZFS), mount_at(mnt_point, magic)],
            )
        };

        for mnt_point in ["/home/alice", "/home/alice/s"] {
            for magic in [EXT4, ZFS] {
                assert_eq!(check(mnt_point, magic), Ok(()), "{mnt_point} {magic:#x}");
            }
            for magic in [FUSE, OVERLAYFS_SUPER_MAGIC] {
                assert_eq!(
                    check(mnt_point, magic),
                    Err(MountPolicyError::DisallowedFilesystem { magic }),
                    "{mnt_point} {magic:#x}"
                );
            }
        }

        for not_crossed in [
            "/",
            "/home",
            "/home/bob",
            "/home/ali",
            "/home/alice2",
            "/home/alice/s2",
            "/home/alice/s/sub",
            "/home2",
        ] {
            assert_eq!(check(not_crossed, FUSE), Ok(()), "{not_crossed}");
        }
    }

    #[test]
    fn init_path_crosses_nothing_when_common_base_is_allow_root() {
        let home = Path::new("/home");
        assert_eq!(
            check_init_path_mounts(home, home, &[mount_at("/home", FUSE)]),
            Ok(())
        );
    }

    #[test]
    fn init_path_rejects_invalid_paths() {
        let check = |allow_root: &str, common_base: &str, mnt_point: &str| {
            check_init_path_mounts(
                Path::new(allow_root),
                Path::new(common_base),
                &[mount_at(mnt_point, EXT4)],
            )
        };
        assert_eq!(check("/home", "/home/alice", "/home/alice"), Ok(()));

        for (allow_root, common_base) in [
            ("/home", "/var"),
            ("/home2", "/home/alice"),
            ("/home", "/home2/alice"),
        ] {
            assert_eq!(
                check(allow_root, common_base, "/home/alice"),
                Err(MountPolicyError::InvalidPath),
                "allow_root {allow_root:?}, common_base {common_base:?}"
            );
        }
        // Every path starts with the empty path, so only the cleanliness check catches this.
        assert_eq!(
            check("", "/home/alice", "/home/alice"),
            Err(MountPolicyError::InvalidPath)
        );
        for bad in UNCLEAN_PATHS {
            for (allow_root, common_base, mnt_point) in [
                (bad, bad, "/home/alice"),
                ("/", bad, "/home/alice"),
                ("/home", "/home/alice", bad),
            ] {
                assert_eq!(
                    check(allow_root, common_base, mnt_point),
                    Err(MountPolicyError::InvalidPath),
                    "{allow_root:?}, {common_base:?}, {mnt_point:?}"
                );
            }
        }
    }

    #[test]
    fn init_submount_blocks_at_or_beneath_common_base() {
        let base = Path::new("/a/b");
        assert!(!has_blocking_init_submount(base, &[]));
        for magic in [EXT4, TMPFS, OVERLAYFS_SUPER_MAGIC] {
            for (mnt_point, expected) in [
                ("/a/b", true),
                ("/a/b/c", true),
                ("/a/b/c/d", true),
                ("/", false),
                ("/a", false),
                ("/a/c", false),
                ("/a/b2", false),
                ("/a2", false),
            ] {
                let mounts = [mount_at("/z", EXT4), mount_at(mnt_point, magic)];
                assert_eq!(
                    has_blocking_init_submount(base, &mounts),
                    expected,
                    "{mnt_point} {magic:#x}"
                );
            }
        }
        for bad in UNCLEAN_PATHS {
            assert!(has_blocking_init_submount(Path::new(bad), &[]), "{bad:?}");
            assert!(
                has_blocking_init_submount(base, &[mount_at(bad, EXT4)]),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn peer_submount_allows_only_sibling_overlayfs_beneath_common_base() {
        let base = Path::new("/home/alice/overlay");
        let layers = [
            Path::new("/home/alice/overlay/l1/diff"),
            Path::new("/home/alice/overlay/ctr/work"),
        ];
        assert!(!has_blocking_peer_submount(base, &layers, &[]));

        // (mount point, blocks if overlayfs, blocks if any other filesystem)
        for (mnt_point, overlay_blocks, other_blocks) in [
            // Beside every layer
            ("/home/alice/overlay/other/merged", false, true),
            ("/home/alice/overlay/l1/merged", false, true),
            ("/home/alice/overlay/l1/diff2", false, true),
            ("/home/alice/overlay/l12/merged", false, true),
            ("/home/alice/overlay/l", false, true),
            // At, beneath, or above a layer
            ("/home/alice/overlay/l1/diff", true, true),
            ("/home/alice/overlay/l1/diff/sub", true, true),
            ("/home/alice/overlay/l1", true, true),
            ("/home/alice/overlay/ctr/work", true, true),
            ("/home/alice/overlay", true, true),
            // Outside `common_base`
            ("/home/alice", false, false),
            ("/home/alice/overlay2/x", false, false),
            ("/home/bob", false, false),
        ] {
            for (magic, expected) in [
                (OVERLAYFS_SUPER_MAGIC, overlay_blocks),
                (TMPFS, other_blocks),
                (EXT4, other_blocks),
                (FUSE, other_blocks),
            ] {
                let mounts = [mount_at("/z", EXT4), mount_at(mnt_point, magic)];
                assert_eq!(
                    has_blocking_peer_submount(base, &layers, &mounts),
                    expected,
                    "{mnt_point} {magic:#x}"
                );
            }
        }
    }

    #[test]
    fn peer_submount_handles_common_base_that_is_the_only_layer() {
        let base = Path::new("/home/alice/l1");
        for (mnt_point, expected) in [("/home/alice/l1", true), ("/home/alice/l2", false)] {
            assert_eq!(
                has_blocking_peer_submount(
                    base,
                    &[base],
                    &[mount_at(mnt_point, OVERLAYFS_SUPER_MAGIC)]
                ),
                expected,
                "{mnt_point}"
            );
        }
    }

    #[test]
    fn peer_submount_fails_closed_on_invalid_paths() {
        let base = Path::new("/home/alice");
        let layer = Path::new("/home/alice/l1");
        assert!(!has_blocking_peer_submount(base, &[layer], &[]));

        assert!(has_blocking_peer_submount(base, &[], &[]));
        // Every path starts with the empty path, so only the cleanliness check catches this.
        assert!(has_blocking_peer_submount(Path::new(""), &[layer], &[]));
        for outside in ["/home", "/home/alice2/l1", "/var"] {
            assert!(
                has_blocking_peer_submount(base, &[layer, Path::new(outside)], &[]),
                "layer {outside:?}"
            );
        }
        for bad in UNCLEAN_PATHS {
            let bad_path = Path::new(bad);
            // Using `bad` as its own layer satisfies `starts_with`, so only cleanliness fails.
            assert!(
                has_blocking_peer_submount(bad_path, &[bad_path], &[]),
                "common_base {bad:?}"
            );
            assert!(
                has_blocking_peer_submount(Path::new("/"), &[layer, bad_path], &[]),
                "layer {bad:?}"
            );
            assert!(
                has_blocking_peer_submount(base, &[layer], &[mount_at(bad, OVERLAYFS_SUPER_MAGIC)]),
                "mount {bad:?}"
            );
        }
    }
}
