//! Linux 6.12 `overlayfs` layer configuration backend (`PrivMount612`).
//!
//! Linux 6.12 `overlayfs` does not yet support `FSCONFIG_SET_FD` on `lowerdir+` / `upperdir` /
//! `workdir` (added in Linux 6.13). This backend attaches the detached `MOUNT_ATTR_IDMAP` tree
//! onto a private mountpoint (`priv_mp`) inside an ephemeral private mount namespace, drops
//! irreversibly into the peer's pause user namespace (`U1`) under `worker_creds` with
//! `PR_SET_KEEPCAPS` + `capset` + `PR_SET_KEEPCAPS(0)`, creates a second `U1`-owned mount
//! namespace, and configures `overlayfs` via `FSCONFIG_SET_STRING` + `userxattr` + `fsmount`.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use idmap_overlay_core::path_policy::ValidatedRelativeLayers;
use rustix::fs::CWD;
use rustix::io::Errno;

use crate::backend::{LayerConfigBackend, MountError, WorkerPauseCreds};
use crate::sys::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MoveMountFlags, fsconfig_create, fsconfig_set_flag,
    fsconfig_set_string, fsmount, fsopen, make_mount_tree_private, move_mount, read_fs_context_log,
};
use crate::sys::ns;

/// Linux 6.12 [`LayerConfigBackend`] implementation using an ephemeral private mount namespace
/// and `priv_mp` attachment point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivMount612 {
    priv_mp: PathBuf,
}

impl PrivMount612 {
    /// Creates a `PrivMount612` backend anchored at `priv_mp`.
    ///
    /// Rejects non-absolute paths at construction so `priv_mp` remains unambiguous before and
    /// after `chdir("/")`.
    pub fn new(priv_mp: PathBuf) -> Result<Self, MountError> {
        if !priv_mp.is_absolute() {
            return Err(MountError::with_detail(
                "PrivMount612::new",
                Errno::INVAL,
                "priv_mp must be an absolute path",
            ));
        }
        Ok(Self { priv_mp })
    }

    /// Returns the configured private mountpoint path.
    #[must_use]
    pub fn priv_mp(&self) -> &Path {
        &self.priv_mp
    }
}

impl LayerConfigBackend for PrivMount612 {
    fn configure_and_mount(
        &self,
        idmap_tfd: OwnedFd,
        peer_uns_fd: OwnedFd,
        worker_creds: WorkerPauseCreds,
        layers: &ValidatedRelativeLayers,
    ) -> Result<OwnedFd, MountError> {
        // 1. Isolate our mount table from shared host propagation (e.g. `shared:157`).
        ns::unshare_mount_ns().map_err(|e| MountError::new("unshare(CLONE_NEWNS)", e))?;
        make_mount_tree_private().map_err(|e| MountError::new("mount(/, MS_REC|MS_PRIVATE)", e))?;

        // 2. Attach the detached idmapped tree onto `priv_mp` and immediately drop `idmap_tfd`.
        move_mount(
            &idmap_tfd,
            "",
            CWD,
            &self.priv_mp,
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
        )
        .map_err(|e| MountError::new("move_mount(idmap_tfd -> priv_mp)", e))?;
        drop(idmap_tfd);

        // 3. Irreversible privilege drop into the peer's pause user namespace (`U1`).
        ns::chdir_root().map_err(|e| MountError::new("chdir(/)", e))?;
        ns::set_dumpable(false)
            .map_err(|e| MountError::new("prctl(PR_SET_DUMPABLE, 0) pre-setns", e))?;
        ns::setgroups_empty().map_err(|e| MountError::new("setgroups(0, NULL)", e))?;
        ns::setns_user(&peer_uns_fd).map_err(|e| MountError::new("setns(CLONE_NEWUSER)", e))?;
        drop(peer_uns_fd);

        ns::set_keep_capabilities(true)
            .map_err(|e| MountError::new("prctl(PR_SET_KEEPCAPS, 1)", e))?;
        ns::set_resgid(worker_creds.gid)
            .map_err(|e| MountError::new("setresgid(worker_gid)", e))?;
        ns::set_resuid(worker_creds.uid)
            .map_err(|e| MountError::new("setresuid(worker_uid)", e))?;
        // Re-apply PR_SET_DUMPABLE=0 after setresuid() before regaining U1 effective caps.
        ns::set_dumpable(false)
            .map_err(|e| MountError::new("prctl(PR_SET_DUMPABLE, 0) post-setresuid", e))?;
        ns::raise_effective_caps_to_permitted()
            .map_err(|e| MountError::new("capset(effective = permitted)", e))?;
        // Clear SECURE_KEEP_CAPS before creating `ofs->creator_cred` via fsopen("overlay").
        ns::set_keep_capabilities(false)
            .map_err(|e| MountError::new("prctl(PR_SET_KEEPCAPS, 0)", e))?;
        ns::unshare_mount_ns().map_err(|e| MountError::new("unshare(CLONE_NEWNS in U1)", e))?;

        // 4. Configure and instantiate the overlayfs superblock inside U1.
        let fsfd = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)
            .map_err(|e| MountError::new("fsopen(overlay)", e))?;

        let with_fs_log = |step: &'static str, errno: Errno| -> MountError {
            MountError::with_detail(step, errno, read_fs_context_log(&fsfd))
        };

        for rel in layers.lowers() {
            let full = rel.join_under(&self.priv_mp);
            fsconfig_set_string(&fsfd, "lowerdir+", &full)
                .map_err(|e| with_fs_log("fsconfig(lowerdir+)", e))?;
        }

        let is_read_only = match layers {
            ValidatedRelativeLayers::ReadOnly { .. } => true,
            ValidatedRelativeLayers::ReadWrite {
                upper,
                work,
                volatile,
                ..
            } => {
                let upper_full = upper.join_under(&self.priv_mp);
                fsconfig_set_string(&fsfd, "upperdir", &upper_full)
                    .map_err(|e| with_fs_log("fsconfig(upperdir)", e))?;

                let work_full = work.join_under(&self.priv_mp);
                fsconfig_set_string(&fsfd, "workdir", &work_full)
                    .map_err(|e| with_fs_log("fsconfig(workdir)", e))?;

                if *volatile {
                    fsconfig_set_flag(&fsfd, "volatile")
                        .map_err(|e| with_fs_log("fsconfig(volatile)", e))?;
                }
                false
            }
        };

        fsconfig_set_flag(&fsfd, "userxattr").map_err(|e| with_fs_log("fsconfig(userxattr)", e))?;
        fsconfig_create(&fsfd).map_err(|e| with_fs_log("fsconfig(CMD_CREATE)", e))?;

        let mut mount_attrs = MountAttrFlags::MOUNT_ATTR_NOSUID | MountAttrFlags::MOUNT_ATTR_NODEV;
        if is_read_only {
            mount_attrs |= MountAttrFlags::MOUNT_ATTR_RDONLY;
        }

        let ovl_mntfd = fsmount(&fsfd, FsMountFlags::FSMOUNT_CLOEXEC, mount_attrs)
            .map_err(|e| with_fs_log("fsmount(overlay)", e))?;
        drop(fsfd);

        Ok(ovl_mntfd)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priv_mount_612_accepts_absolute_and_rejects_relative_priv_mp() {
        let backend = PrivMount612::new(PathBuf::from("/run/idmap-overlayd/mp")).unwrap();
        assert_eq!(backend.priv_mp(), Path::new("/run/idmap-overlayd/mp"));

        for rel in ["", "mp", "./mp", "../mp"] {
            let err = PrivMount612::new(PathBuf::from(rel)).unwrap_err();
            assert_eq!(err.errno(), Errno::INVAL);
            assert_eq!(err.step(), "PrivMount612::new");
        }
    }
}
