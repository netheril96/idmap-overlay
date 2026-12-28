//! Zero-IPC direct native kernel `overlayfs` fast path for unmapped mounts (`MappingMode::Direct`).

use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use idmap_overlay_core::options::OverlayMountSpec;
use rustix::fs::CWD;
use rustix::io::Errno;

use crate::client::{ClientError, whiteout};
use crate::sys::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, fsconfig_create, fsconfig_set_flag,
    fsconfig_set_string, fsmount, fsopen, move_mount, read_fs_context_log,
};

/// Longest string value that `fsconfig` accepts, in bytes without the terminating NUL.
const MAX_FSCONFIG_STRING_LEN: usize = 255;

/// Returns the path to mount a lower layer from: `canonical`, so that a symlink that changes after
/// normalization has no effect, or `original` if `canonical` is too long for `fsconfig`.
///
/// With a long graphroot, only Podman's short `l/<SHORTID>` symlinks fit. Following them again is
/// acceptable, because this mount uses only the caller's own privileges.
fn select_direct_lower_path(original: &Path, canonical: PathBuf) -> PathBuf {
    if canonical.as_os_str().as_bytes().len() <= MAX_FSCONFIG_STRING_LEN {
        canonical
    } else {
        original.to_owned()
    }
}

/// Mounts a native kernel `overlayfs` directly inside the caller's rootless user/mount namespace
/// (`U1+M1`) using `fsopen`/`fsconfig`/`fsmount`/`move_mount` with `userxattr` and
/// `MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV` (plus `MOUNT_ATTR_RDONLY` for `ReadOnly` mounts).
pub fn mount_direct(spec: &OverlayMountSpec, target: &Path) -> Result<(), ClientError> {
    // Normalize any AUFS `.wh.*` whiteouts in lower layers before mounting (never upper/work).
    let mut lowers = Vec::with_capacity(spec.lowers().len());
    for lower in spec.lowers() {
        let (canon, _) = whiteout::normalize_lower_whiteouts(lower)?;
        lowers.push(select_direct_lower_path(lower, canon));
    }

    let fsfd = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)
        .map_err(|e| ClientError::Runtime(format!("fsopen(overlay) failed: {e}")))?;

    let fs_err = |step: &'static str, errno: Errno| -> ClientError {
        let log = read_fs_context_log(&fsfd);
        if log.is_empty() {
            ClientError::Runtime(format!("{step} failed: {errno}"))
        } else {
            ClientError::Runtime(format!("{step} failed: {errno} ({log})"))
        }
    };

    for lower in &lowers {
        fsconfig_set_string(&fsfd, "lowerdir+", lower)
            .map_err(|e| fs_err("fsconfig(lowerdir+)", e))?;
    }

    let is_read_only = match spec {
        OverlayMountSpec::ReadOnly { .. } => true,
        OverlayMountSpec::ReadWrite {
            upper,
            work,
            volatile,
            ..
        } => {
            fsconfig_set_string(&fsfd, "upperdir", upper)
                .map_err(|e| fs_err("fsconfig(upperdir)", e))?;
            fsconfig_set_string(&fsfd, "workdir", work)
                .map_err(|e| fs_err("fsconfig(workdir)", e))?;
            if *volatile {
                fsconfig_set_flag(&fsfd, "volatile")
                    .map_err(|e| fs_err("fsconfig(volatile)", e))?;
            }
            false
        }
    };

    fsconfig_set_flag(&fsfd, "userxattr").map_err(|e| fs_err("fsconfig(userxattr)", e))?;
    fsconfig_create(&fsfd).map_err(|e| fs_err("fsconfig(CMD_CREATE)", e))?;

    let mut attrs = MountAttrFlags::MOUNT_ATTR_NOSUID | MountAttrFlags::MOUNT_ATTR_NODEV;
    if is_read_only {
        attrs |= MountAttrFlags::MOUNT_ATTR_RDONLY;
    }

    let mntfd = fsmount(&fsfd, FsMountFlags::FSMOUNT_CLOEXEC, attrs)
        .map_err(|e| fs_err("fsmount(overlay)", e))?;
    drop(fsfd);

    move_mount(
        &mntfd,
        c"",
        CWD,
        target,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
    .map_err(|e| {
        ClientError::Runtime(format!(
            "move_mount(overlay -> '{}') failed: {e}",
            target.display()
        ))
    })?;
    drop(mntfd);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_path_is_canonical_unless_longer_than_255_bytes() {
        let original = Path::new("l/SHORTID");
        // `é` is 2 bytes long, so the last path has 256 bytes but only 129 characters.
        for (canonical, len, fits) in [
            (format!("/{}", "a".repeat(254)), 255, true),
            (format!("/{}", "a".repeat(255)), 256, false),
            (format!("/{}", "é".repeat(127)), 255, true),
            (format!("/a{}", "é".repeat(127)), 256, false),
        ] {
            assert_eq!(canonical.len(), len);
            let canonical = PathBuf::from(canonical);
            let want = if fits { canonical.as_path() } else { original };
            assert_eq!(select_direct_lower_path(original, canonical.clone()), want);
        }
    }
}
