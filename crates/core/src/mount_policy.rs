use std::error::Error;
use std::fmt;
use std::path::PathBuf;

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

/// Error returned when the mounts behind the requested layers violate policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountPolicyError {
    /// Fewer layers were given than the mount mode needs.
    InvalidLayerCount { count: usize, min: usize },
    /// A layer is on a filesystem that is not in `ALLOWED_FS_MAGICS`.
    DisallowedFilesystem { magic: u64 },
    /// `upperdir` or `workdir` is on a read-only mount.
    ReadOnlyUpperOrWork,
    /// `upperdir` and `workdir` are on different mounts.
    SplitUpperAndWork,
}

impl fmt::Display for MountPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLayerCount { count, min } => {
                write!(f, "overlay mount has {count} layers (min {min})")
            }
            Self::DisallowedFilesystem { magic } => {
                write!(f, "layer filesystem is not allowed (magic {magic:#x})")
            }
            Self::ReadOnlyUpperOrWork => write!(f, "upperdir or workdir is on a read-only mount"),
            Self::SplitUpperAndWork => write!(f, "upperdir and workdir are on different mounts"),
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
}
