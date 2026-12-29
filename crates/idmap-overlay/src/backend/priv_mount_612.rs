//! Linux 6.12 `overlayfs` layer configuration backend (`PrivMount612`).
//!
//! Linux 6.12 `overlayfs` does not yet support `FSCONFIG_SET_FD` on `lowerdir+` / `upperdir` /
//! `workdir` (added in Linux 6.13). This backend attaches the detached `MOUNT_ATTR_IDMAP` tree
//! onto a private mountpoint (`priv_mp`) inside an ephemeral private mount namespace, makes that
//! tree its root via `pivot_root` and detaches the host root, drops irreversibly into the peer's
//! pause user namespace (`U1`) under `worker_creds` with `PR_SET_KEEPCAPS` + `capset` +
//! `PR_SET_KEEPCAPS(0)`, creates a second `U1`-owned mount namespace, and configures `overlayfs`
//! via `FSCONFIG_SET_STRING` (with layer paths anchored at the new `/`) + `userxattr` + `fsmount`.

use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use idmap_overlay_core::mount_policy::PropagatedMountFlags;
use idmap_overlay_core::path_policy::{RelPath, ValidatedRelativeLayers};
use idmap_overlay_core::proc_status::effective_overlay_caps;
use rustix::fs::fstat;
use rustix::io::Errno;

use crate::backend::{LayerConfigBackend, MountError, WorkerPauseCreds};
use crate::sys::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MountPropagationFlags, MoveMountFlags, UnmountFlags,
    fsconfig_create, fsconfig_set_flag, fsconfig_set_string, fsmount, fsopen,
    make_mount_tree_private, mount_change, move_mount, read_fs_context_log, unmount,
};
use crate::sys::ns;
use crate::sys::openat2::{open_dir_opath, openat2_dir_beneath_raw};

/// Linux 6.12 [`LayerConfigBackend`] implementation using an ephemeral private mount namespace
/// and `priv_mp` attachment point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivMount612 {
    priv_mp: PathBuf,
    dev: u64,
    ino: u64,
}

impl PrivMount612 {
    /// Creates a `PrivMount612` backend anchored at `priv_mp`, whose `st_dev` and `st_ino` were
    /// `dev` and `ino` when it was validated. Workers refuse to use any other directory.
    ///
    /// Rejects non-absolute paths at construction so resolving `priv_mp` never depends on the
    /// worker's current directory. Also rejects `/`, which workers cannot open beneath itself.
    pub fn new(priv_mp: PathBuf, dev: u64, ino: u64) -> Result<Self, MountError> {
        if !priv_mp.is_absolute() || priv_mp == Path::new("/") {
            return Err(MountError::with_detail(
                "PrivMount612::new",
                Errno::INVAL,
                "priv_mp must be an absolute path other than /",
            ));
        }
        Ok(Self { priv_mp, dev, ino })
    }

    /// Returns the configured private mountpoint path.
    #[must_use]
    pub fn priv_mp(&self) -> &Path {
        &self.priv_mp
    }
}

/// Opens the directory `rel_mp` beneath `root_fd` without following symlinks, and verifies that it
/// is the inode identified by `expected_dev` and `expected_ino`.
fn open_verified_priv_mp(
    root_fd: impl AsFd,
    rel_mp: &Path,
    expected_dev: u64,
    expected_ino: u64,
) -> Result<OwnedFd, MountError> {
    let mp_fd = openat2_dir_beneath_raw(root_fd, rel_mp, false)
        .map_err(|e| MountError::new("openat2(priv_mp)", e))?;
    let st = fstat(&mp_fd).map_err(|e| MountError::new("fstat(priv_mp)", e))?;
    if (st.st_dev, st.st_ino) != (expected_dev, expected_ino) {
        return Err(MountError::with_detail(
            "verify(priv_mp inode)",
            Errno::PERM,
            "priv_mp is not the directory validated at startup",
        ));
    }
    Ok(mp_fd)
}

/// Absolute layer paths passed to `fsconfig`, resolved after `pivot_root` into the backing tree.
#[derive(Debug, PartialEq, Eq)]
struct LayerConfigPaths {
    lowers: Vec<PathBuf>,
    writable: Option<WritableConfigPaths>,
}

/// The `upperdir` and `workdir` paths of a read-write overlay.
#[derive(Debug, PartialEq, Eq)]
struct WritableConfigPaths {
    upper: PathBuf,
    work: PathBuf,
}

/// Anchors every layer path at `/`, which is the backing tree root after `pivot_root`.
fn resolve_layer_config_paths(layers: &ValidatedRelativeLayers) -> LayerConfigPaths {
    let at_root = |rel: &RelPath| rel.join_under(Path::new("/"));
    LayerConfigPaths {
        lowers: layers.lowers().iter().map(at_root).collect(),
        writable: match layers {
            ValidatedRelativeLayers::ReadOnly { .. } => None,
            ValidatedRelativeLayers::ReadWrite { upper, work, .. } => Some(WritableConfigPaths {
                upper: at_root(upper),
                work: at_root(work),
            }),
        },
    }
}

/// Returns the capabilities the worker keeps in `U1` when it creates the overlay, which overlayfs
/// then uses (as `ofs->creator_cred`) for file operations on the layers.
fn creator_cred_caps(worker_creds: WorkerPauseCreds) -> u64 {
    effective_overlay_caps(worker_creds.caps_mask)
}

/// Returns the attributes of the overlay mount, including the restrictions carried over from the
/// peer's layer mounts.
fn overlay_fsmount_attrs(is_read_only: bool, propagated: PropagatedMountFlags) -> MountAttrFlags {
    let mut attrs = MountAttrFlags::MOUNT_ATTR_NOSUID | MountAttrFlags::MOUNT_ATTR_NODEV;
    attrs.set(MountAttrFlags::MOUNT_ATTR_RDONLY, is_read_only);
    attrs.set(MountAttrFlags::MOUNT_ATTR_NOEXEC, propagated.noexec);
    attrs.set(
        MountAttrFlags::MOUNT_ATTR_NOSYMFOLLOW,
        propagated.nosymfollow,
    );
    attrs
}

impl LayerConfigBackend for PrivMount612 {
    fn configure_and_mount(
        &self,
        idmap_tfd: OwnedFd,
        peer_uns_fd: OwnedFd,
        worker_creds: WorkerPauseCreds,
        layers: &ValidatedRelativeLayers,
        propagated_flags: PropagatedMountFlags,
    ) -> Result<OwnedFd, MountError> {
        // 1. Isolate our mount table from shared host propagation (e.g. `shared:157`).
        ns::unshare_mount_ns().map_err(|e| MountError::new("unshare(CLONE_NEWNS)", e))?;
        make_mount_tree_private().map_err(|e| MountError::new("mount(/, MS_REC|MS_PRIVATE)", e))?;

        // 2. Attach the detached idmapped tree onto `priv_mp`, after checking that it is still the
        // directory validated at startup. It must be opened after `unshare`, because `move_mount`
        // rejects a target in another mount namespace.
        let rel_mp = self
            .priv_mp
            .strip_prefix("/")
            .map_err(|_| MountError::new("strip_prefix(priv_mp)", Errno::INVAL))?;
        let slash_fd = open_dir_opath("/").map_err(|e| MountError::new("open(/)", e))?;
        let mp_fd = open_verified_priv_mp(&slash_fd, rel_mp, self.dev, self.ino)?;
        drop(slash_fd);
        move_mount(
            &idmap_tfd,
            "",
            &mp_fd,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
        .map_err(|e| MountError::new("move_mount(idmap_tfd -> priv_mp)", e))?;
        drop(idmap_tfd);
        // `mp_fd` refers to the directory below the new mount, so `chdir` must use the path.
        drop(mp_fd);

        // 3. Make the idmapped tree our root and detach the host root, so layer paths cannot
        // resolve outside it. This must precede `setns`: once we enter `U1` and unshare again, the
        // inherited mounts are `MNT_LOCKED` and `pivot_root` rejects them.
        ns::chdir(&self.priv_mp).map_err(|e| MountError::new("chdir(priv_mp)", e))?;
        // `open_tree(OPEN_TREE_CLONE)` preserves `MS_SHARED` from shared host backing mounts
        // (such as `/` and `/ext` under systemd). `make_mount_tree_private()` ran before
        // `move_mount`, so detach this mount's propagation group before `pivot_root(".", ".")`
        // (which rejects an `MS_SHARED` `new_root` / `put_old` with `EINVAL`).
        mount_change(".", MountPropagationFlags::PRIVATE)
            .map_err(|e| MountError::new("mount(priv_mp, MS_PRIVATE)", e))?;
        // `pivot_root(".", ".")` stacks the old root on top of the new one, so `umount2(".")`
        // resolves to the old root and detaches it.
        ns::pivot_root(".", ".").map_err(|e| MountError::new("pivot_root(priv_mp)", e))?;
        unmount(".", UnmountFlags::DETACH)
            .map_err(|e| MountError::new("umount2(old root, MNT_DETACH)", e))?;
        ns::chdir_root().map_err(|e| MountError::new("chdir(/)", e))?;

        // 4. Irreversible privilege drop into the peer's pause user namespace (`U1`).
        ns::set_dumpable(false)
            .map_err(|e| MountError::new("prctl(PR_SET_DUMPABLE, 0) pre-setns", e))?;
        ns::setgroups_empty().map_err(|e| MountError::new("setgroups(0, NULL)", e))?;
        ns::setns_user(&peer_uns_fd).map_err(|e| MountError::new("setns(CLONE_NEWUSER)", e))?;
        drop(peer_uns_fd);
        // The kernel resets the flag to `fs.suid_dumpable` when we enter a user namespace owned by
        // another UID, and again when `setresgid` or `setresuid` changes our IDs. Clear it after
        // each step, starting here while we still hold host UID and GID 0. A process in `U1` could
        // still trace us between a step and its `prctl` if `fs.suid_dumpable` were 1, so that mode
        // must also be refused.
        ns::set_dumpable(false)
            .map_err(|e| MountError::new("prctl(PR_SET_DUMPABLE, 0) post-setns", e))?;

        ns::set_keep_capabilities(true)
            .map_err(|e| MountError::new("prctl(PR_SET_KEEPCAPS, 1)", e))?;
        ns::set_resgid(worker_creds.gid)
            .map_err(|e| MountError::new("setresgid(worker_gid)", e))?;
        ns::set_dumpable(false)
            .map_err(|e| MountError::new("prctl(PR_SET_DUMPABLE, 0) post-setresgid", e))?;
        ns::set_resuid(worker_creds.uid)
            .map_err(|e| MountError::new("setresuid(worker_uid)", e))?;
        // Re-apply PR_SET_DUMPABLE=0 after setresuid() before regaining U1 effective caps.
        ns::set_dumpable(false)
            .map_err(|e| MountError::new("prctl(PR_SET_DUMPABLE, 0) post-setresuid", e))?;
        // Permanently drop the caps overlayfs does not need, and make the rest effective.
        ns::set_caps_mask(creator_cred_caps(worker_creds))
            .map_err(|e| MountError::new("capset(overlay caps)", e))?;
        // Clear SECURE_KEEP_CAPS before creating `ofs->creator_cred` via fsopen("overlay").
        ns::set_keep_capabilities(false)
            .map_err(|e| MountError::new("prctl(PR_SET_KEEPCAPS, 0)", e))?;
        ns::unshare_mount_ns().map_err(|e| MountError::new("unshare(CLONE_NEWNS in U1)", e))?;

        // 5. Configure and instantiate the overlayfs superblock inside U1.
        let fsfd = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)
            .map_err(|e| MountError::new("fsopen(overlay)", e))?;

        let with_fs_log = |step: &'static str, errno: Errno| -> MountError {
            MountError::with_detail(step, errno, read_fs_context_log(&fsfd))
        };

        let paths = resolve_layer_config_paths(layers);
        for lower in &paths.lowers {
            fsconfig_set_string(&fsfd, "lowerdir+", lower)
                .map_err(|e| with_fs_log("fsconfig(lowerdir+)", e))?;
        }
        if let Some(WritableConfigPaths { upper, work }) = &paths.writable {
            fsconfig_set_string(&fsfd, "upperdir", upper)
                .map_err(|e| with_fs_log("fsconfig(upperdir)", e))?;
            fsconfig_set_string(&fsfd, "workdir", work)
                .map_err(|e| with_fs_log("fsconfig(workdir)", e))?;
        }

        let is_read_only = match layers {
            ValidatedRelativeLayers::ReadOnly { .. } => true,
            ValidatedRelativeLayers::ReadWrite { volatile, .. } => {
                if *volatile {
                    fsconfig_set_flag(&fsfd, "volatile")
                        .map_err(|e| with_fs_log("fsconfig(volatile)", e))?;
                }
                false
            }
        };

        fsconfig_set_flag(&fsfd, "userxattr").map_err(|e| with_fs_log("fsconfig(userxattr)", e))?;
        fsconfig_create(&fsfd).map_err(|e| with_fs_log("fsconfig(CMD_CREATE)", e))?;

        let mount_attrs = overlay_fsmount_attrs(is_read_only, propagated_flags);
        let ovl_mntfd = fsmount(&fsfd, FsMountFlags::FSMOUNT_CLOEXEC, mount_attrs)
            .map_err(|e| with_fs_log("fsmount(overlay)", e))?;
        drop(fsfd);

        Ok(ovl_mntfd)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, symlink};

    use idmap_overlay_core::ids::{PauseGid, PauseUid};
    use idmap_overlay_core::options::NonEmptyVec;
    use tempfile::TempDir;

    use super::*;

    fn rel(s: &str) -> RelPath {
        RelPath::parse(s).unwrap()
    }

    #[test]
    fn priv_mount_612_accepts_absolute_and_rejects_relative_or_root_priv_mp() {
        let backend = PrivMount612::new(PathBuf::from("/run/idmap-overlayd/mp"), 1, 2).unwrap();
        assert_eq!(backend.priv_mp(), Path::new("/run/idmap-overlayd/mp"));

        for bad in ["", "mp", "./mp", "../mp", "/", "//", "/."] {
            let err = PrivMount612::new(PathBuf::from(bad), 1, 2).unwrap_err();
            assert_eq!(err.errno(), Errno::INVAL, "{bad:?}");
            assert_eq!(err.step(), "PrivMount612::new", "{bad:?}");
        }
    }

    #[test]
    fn open_verified_priv_mp_accepts_only_the_expected_inode() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("run/mp")).unwrap();
        symlink("run", tmp.path().join("link")).unwrap();
        let root_fd = open_dir_opath(tmp.path()).unwrap();
        let meta = fs::metadata(tmp.path().join("run/mp")).unwrap();
        let (dev, ino) = (meta.dev(), meta.ino());
        let open = |rel: &str, dev, ino| open_verified_priv_mp(&root_fd, Path::new(rel), dev, ino);

        let st = fstat(open("run/mp", dev, ino).unwrap()).unwrap();
        assert_eq!((st.st_dev, st.st_ino), (dev, ino));

        for (dev, ino) in [(dev + 1, ino), (dev, ino + 1)] {
            let err = open("run/mp", dev, ino).unwrap_err();
            assert_eq!(err.errno(), Errno::PERM);
            assert_eq!(err.step(), "verify(priv_mp inode)");
        }

        let err = open("link/mp", dev, ino).unwrap_err();
        assert_eq!(err.errno(), Errno::LOOP);
        assert_eq!(err.step(), "openat2(priv_mp)");
    }

    #[test]
    fn overlay_fsmount_attrs_sets_exactly_the_requested_restrictions() {
        for is_read_only in [false, true] {
            for noexec in [false, true] {
                for nosymfollow in [false, true] {
                    // Literal values from Linux `<linux/mount.h>`, starting with `nosuid | nodev`.
                    let mut want = 0x2 | 0x4;
                    if is_read_only {
                        want |= 0x1;
                    }
                    if noexec {
                        want |= 0x8;
                    }
                    if nosymfollow {
                        want |= 0x0020_0000;
                    }
                    let propagated = PropagatedMountFlags {
                        noexec,
                        nosymfollow,
                    };
                    assert_eq!(
                        overlay_fsmount_attrs(is_read_only, propagated).bits(),
                        want,
                        "is_read_only {is_read_only}, {propagated:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn creator_cred_caps_keeps_setfcap_only_if_peer_has_it_and_never_setid_caps() {
        // Bits from `<linux/capability.h>`.
        const CAP_SETGID: u64 = 1 << 6;
        const CAP_SETUID: u64 = 1 << 7;
        const CAP_SETFCAP: u64 = 1 << 31;
        let caps = |caps_mask| {
            creator_cred_caps(WorkerPauseCreds {
                uid: PauseUid(1),
                gid: PauseGid(1),
                caps_mask,
            })
        };

        let from_full_peer = caps(u64::MAX);
        assert_eq!(from_full_peer & CAP_SETFCAP, CAP_SETFCAP);
        assert_eq!(from_full_peer & (CAP_SETUID | CAP_SETGID), 0);
        assert_eq!(caps(!CAP_SETFCAP), from_full_peer & !CAP_SETFCAP);
    }

    #[test]
    fn resolve_layer_config_paths_anchors_read_only_lowers_at_root_in_order() {
        let cases: [(Vec<RelPath>, &[&str]); 2] = [
            (vec![RelPath::dot()], &["/"]),
            (vec![rel("l2/diff"), rel("l1")], &["/l2/diff", "/l1"]),
        ];
        for (lowers, want) in cases {
            let layers = ValidatedRelativeLayers::ReadOnly {
                lowers: NonEmptyVec::new(lowers).unwrap(),
            };
            assert_eq!(
                resolve_layer_config_paths(&layers),
                LayerConfigPaths {
                    lowers: want.iter().map(PathBuf::from).collect(),
                    writable: None,
                }
            );
        }
    }

    #[test]
    fn resolve_layer_config_paths_anchors_read_write_upper_and_work_at_root() {
        let layers = ValidatedRelativeLayers::ReadWrite {
            lowers: NonEmptyVec::new(vec![RelPath::dot(), rel("l1/diff")]).unwrap(),
            upper: rel("ctr/diff"),
            work: rel("ctr/work"),
            volatile: false,
        };
        assert_eq!(
            resolve_layer_config_paths(&layers),
            LayerConfigPaths {
                lowers: vec![PathBuf::from("/"), PathBuf::from("/l1/diff")],
                writable: Some(WritableConfigPaths {
                    upper: PathBuf::from("/ctr/diff"),
                    work: PathBuf::from("/ctr/work"),
                }),
            }
        );
    }
}
