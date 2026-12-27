//! Zero-IPC direct native kernel `overlayfs` fast path for unmapped mounts (`MappingMode::Direct`).

use std::path::Path;

use idmap_overlay_core::options::OverlayMountSpec;
use rustix::fs::CWD;
use rustix::io::Errno;

use crate::client::{ClientError, whiteout};
use crate::sys::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, fsconfig_create, fsconfig_set_flag,
    fsconfig_set_string, fsmount, fsopen, move_mount, read_fs_context_log,
};

/// Mounts a native kernel `overlayfs` directly inside the caller's rootless user/mount namespace
/// (`U1+M1`) using `fsopen`/`fsconfig`/`fsmount`/`move_mount` with `userxattr` and
/// `MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV` (plus `MOUNT_ATTR_RDONLY` for `ReadOnly` mounts).
pub fn mount_direct(spec: &OverlayMountSpec, target: &Path) -> Result<(), ClientError> {
    // Normalize any AUFS `.wh.*` whiteouts in lower layers before mounting (never upper/work).
    for lower in spec.lowers() {
        whiteout::normalize_lower_whiteouts(lower)?;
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

    for lower in spec.lowers() {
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
