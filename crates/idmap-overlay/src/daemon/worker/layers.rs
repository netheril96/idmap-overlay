//! Verification of the backing directories received from the peer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use idmap_overlay_core::ids::{HostGid, HostUid};
use idmap_overlay_core::mount_policy::{
    MountPolicyError, MountSummary, PropagatedMountFlags, check_init_path_mounts,
    evaluate_peer_layer_mounts, has_blocking_init_submount, has_blocking_peer_submount,
    is_allowed_fs_magic,
};
use idmap_overlay_core::options::NonEmptyVec;
use idmap_overlay_core::path_policy::{
    RelPath, ValidatedRelativeLayers, compute_common_ancestor, match_allow_root, relative_to_base,
};
use idmap_overlay_core::proto::{MountRequestWire, WireOverlayMode};
use idmap_overlay_core::subid::AllowedRanges;
use rustix::fs::{FileType, Stat, fstat};
use rustix::io::Errno;

use super::{SELF_MNT_NS_ID, WorkerOutcome, mount_policy_errno, path_policy_errno};
use crate::daemon::AllowRoot;
use crate::sys::mount::{MountAttrIdmap, OpenTreeFlags};
use crate::sys::openat2::{
    is_unlinked_or_deleted, openat2_dir_beneath, openat2_dir_beneath_raw, readlink_proc_fd,
};
use crate::sys::statmount::{listmount_descendants, statmount, statx_mnt_id_unique};

/// Flags for cloning the backing tree from its already verified directory FD.
///
/// `AT_NO_AUTOMOUNT` ensures that cloning can never trigger an automount.
pub(super) const BACKING_TREE_OPEN_FLAGS: OpenTreeFlags = OpenTreeFlags::OPEN_TREE_CLONE
    .union(OpenTreeFlags::OPEN_TREE_CLOEXEC)
    .union(OpenTreeFlags::AT_EMPTY_PATH)
    .union(OpenTreeFlags::AT_NO_AUTOMOUNT);

/// Attributes set on the cloned backing tree.
///
/// `NOSYMFOLLOW` stops layer path lookups from following symlinks in the peer-writable tree.
/// Symlinks inside the resulting overlay still resolve, since that mount carries its own flags.
pub(super) const BACKING_TREE_MOUNT_ATTRS: MountAttrIdmap =
    MountAttrIdmap::IDMAP_NOSUID_NODEV_NOSYMFOLLOW;

/// Looks up the mounts that file descriptors are on.
pub(super) trait MountInspector {
    /// Returns the unique ID of the mount that `fd` is on.
    fn mnt_id_unique(&self, fd: BorrowedFd<'_>) -> rustix::io::Result<u64>;

    /// Returns the properties of mount `mnt_id` in the mount namespace `mnt_ns_id`, or
    /// `Errno::NOENT` if that namespace has no such mount.
    fn stat_mount(&self, mnt_id: u64, mnt_ns_id: u64) -> rustix::io::Result<MountSummary>;

    /// Returns all mounts beneath mount `mnt_id` in the mount namespace `mnt_ns_id`, not including
    /// `mnt_id` itself.
    fn list_descendant_mounts(
        &self,
        mnt_id: u64,
        mnt_ns_id: u64,
    ) -> rustix::io::Result<Vec<MountSummary>>;
}

/// [`MountInspector`] that asks the kernel.
pub(super) struct KernelMountInspector;

impl MountInspector for KernelMountInspector {
    fn mnt_id_unique(&self, fd: BorrowedFd<'_>) -> rustix::io::Result<u64> {
        statx_mnt_id_unique(fd)
    }

    fn stat_mount(&self, mnt_id: u64, mnt_ns_id: u64) -> rustix::io::Result<MountSummary> {
        statmount(mnt_id, mnt_ns_id)
    }

    fn list_descendant_mounts(
        &self,
        mnt_id: u64,
        mnt_ns_id: u64,
    ) -> rustix::io::Result<Vec<MountSummary>> {
        listmount_descendants(mnt_id, mnt_ns_id)
    }
}

/// Checks that `fd`, called `what` in errors, is on a mount in the mount namespace `mnt_ns_id`
/// with a filesystem in the allowlist, and returns that mount.
fn check_mount_of_fd(
    fd: BorrowedFd<'_>,
    what: impl fmt::Display,
    mnt_ns_id: u64,
    inspector: &dyn MountInspector,
) -> Result<MountSummary, WorkerOutcome> {
    let mnt_id = inspector
        .mnt_id_unique(fd)
        .map_err(|e| WorkerOutcome::err(e, format!("get mount ID of {what} failed: {e}")))?;
    let mount = inspector
        .stat_mount(mnt_id, mnt_ns_id)
        .map_err(|e| WorkerOutcome::err(e, format!("statmount on {what} failed: {e}")))?;
    if !is_allowed_fs_magic(mount.sb_magic) {
        let err = MountPolicyError::DisallowedFilesystem {
            magic: mount.sb_magic,
        };
        return Err(WorkerOutcome::err(
            mount_policy_errno(&err),
            format!("{what}: {err}"),
        ));
    }
    Ok(mount)
}

/// Checks that every backing FD is on a mount in the peer's mount namespace `peer_mnt_ns_id`, with
/// a filesystem in the allowlist. Returns the mount of each FD, in the same order.
pub(super) fn check_backing_filesystems(
    recv_fds: &[OwnedFd],
    peer_mnt_ns_id: u64,
    inspector: &dyn MountInspector,
) -> Result<Vec<MountSummary>, WorkerOutcome> {
    recv_fds
        .iter()
        .enumerate()
        .map(|(idx, fd)| {
            let what = format_args!("backing fd {idx}");
            check_mount_of_fd(fd.as_fd(), what, peer_mnt_ns_id, inspector)
        })
        .collect()
}

/// Opens `common_base`, which is `rel_base` beneath `allow_root`, without ever looking up a path on
/// a filesystem outside the allowlist: on a FUSE filesystem, that could block on its server.
///
/// `open_dir` opens a path beneath a directory as an `O_PATH` FD without following symlinks. If its
/// last argument is true, it must fail with `Errno::XDEV` instead of entering another mount.
pub(super) fn open_common_base(
    allow_root: &AllowRoot,
    common_base: &Path,
    rel_base: &RelPath,
    inspector: &dyn MountInspector,
    mut open_dir: impl FnMut(BorrowedFd<'_>, &str, bool) -> rustix::io::Result<OwnedFd>,
) -> Result<OwnedFd, WorkerOutcome> {
    let root_fd = allow_root.fd.as_fd();
    let root_mount = check_mount_of_fd(root_fd, "allow-root", SELF_MNT_NS_ID, inspector)?;

    let open_err = |path: &str, e: Errno| {
        WorkerOutcome::err(e, format!("openat2(allow_root, '{path}') failed: {e}"))
    };
    match open_dir(root_fd, rel_base.as_str(), true) {
        Err(Errno::XDEV) => {}
        result => return result.map_err(|e| open_err(rel_base.as_str(), e)),
    }

    // There is another mount on the way. Reject a disallowed one before entering it.
    let descendants = inspector
        .list_descendant_mounts(root_mount.mnt_id, SELF_MNT_NS_ID)
        .map_err(|e| WorkerOutcome::err(e, format!("listmount on allow-root failed: {e}")))?;
    check_init_path_mounts(&allow_root.path, common_base, &descendants).map_err(|e| {
        WorkerOutcome::err(mount_policy_errno(&e), format!("path to common_base: {e}"))
    })?;

    // Mounts may have changed since then, so enter one component at a time, and check each mount
    // entered before looking anything up on it.
    let mut open_component = |dir: BorrowedFd<'_>, name: &str| match open_dir(dir, name, true) {
        Err(Errno::XDEV) => {
            let fd = open_dir(dir, name, false).map_err(|e| open_err(name, e))?;
            check_mount_of_fd(
                fd.as_fd(),
                "mount on the path to common_base",
                SELF_MNT_NS_ID,
                inspector,
            )?;
            Ok(fd)
        }
        result => result.map_err(|e| open_err(name, e)),
    };
    let mut components = rel_base.as_str().split('/');
    let mut dir = open_component(root_fd, components.next().unwrap_or("."))?;
    for name in components {
        dir = open_component(dir.as_fd(), name)?;
    }
    Ok(dir)
}

/// Checks that nothing is mounted on top of `base_fd` or beneath it in the worker's own mount
/// namespace. The cloned backing tree does not include such mounts, so it would expose the
/// directories they cover.
fn check_init_submounts(
    base_fd: &OwnedFd,
    common_base: &Path,
    inspector: &dyn MountInspector,
) -> Result<(), WorkerOutcome> {
    let base_mnt_id = inspector
        .mnt_id_unique(base_fd.as_fd())
        .map_err(|e| WorkerOutcome::err(e, format!("get mount ID of common_base failed: {e}")))?;
    let descendants = inspector
        .list_descendant_mounts(base_mnt_id, SELF_MNT_NS_ID)
        .map_err(|e| WorkerOutcome::err(e, format!("listmount on common_base failed: {e}")))?;
    if has_blocking_init_submount(common_base, &descendants) {
        return Err(WorkerOutcome::err(
            Errno::PERM,
            "common_base has a mount on or beneath it in the daemon's mount namespace",
        ));
    }
    Ok(())
}

/// Checks that no mount in the peer's mount namespace hides part of the layers from the peer, since
/// the overlay would expose what is underneath.
///
/// `layer_mounts` are the mounts that the layers themselves are on, such as Podman's bind mount of
/// `common_base` onto itself. They are exempt, although the peer chooses them, because the caller
/// of this function must also check that each layer FD is the same directory, by
/// `(st_dev, st_ino)`, as the one at its path beneath the daemon's `common_base`. A mount that puts
/// a different directory at a layer's path fails that check.
fn check_peer_submounts(
    layer_mounts: &[MountSummary],
    layer_paths: &[&Path],
    common_base: &Path,
    peer_mnt_ns_id: u64,
    inspector: &dyn MountInspector,
) -> Result<(), WorkerOutcome> {
    let layer_mnt_ids: BTreeSet<u64> = layer_mounts.iter().map(|m| m.mnt_id).collect();
    let mut descendants = BTreeMap::new();
    for mnt_id in &layer_mnt_ids {
        let mounts = inspector
            .list_descendant_mounts(*mnt_id, peer_mnt_ns_id)
            .map_err(|e| WorkerOutcome::err(e, format!("listmount on peer layer failed: {e}")))?;
        descendants.extend(mounts.into_iter().map(|m| (m.mnt_id, m)));
    }
    // Exempt the layers' own mounts, as explained above.
    descendants.retain(|mnt_id, _| !layer_mnt_ids.contains(mnt_id));
    let descendants: Vec<MountSummary> = descendants.into_values().collect();
    if has_blocking_peer_submount(common_base, layer_paths, &descendants) {
        return Err(WorkerOutcome::err(
            Errno::PERM,
            "a mount in the peer's mount namespace hides part of common_base",
        ));
    }
    Ok(())
}

/// Layers that passed [`validate_and_prepare_layers_with`].
#[derive(Debug)]
pub(super) struct PreparedLayers {
    /// The common ancestor directory of all layers.
    pub(super) base_fd: OwnedFd,
    /// The layers, relative to `base_fd`.
    pub(super) layers: ValidatedRelativeLayers,
    /// Restrictions of the peer's layer mounts that the overlay must also have.
    pub(super) propagated_flags: PropagatedMountFlags,
}

/// Validates every backing directory FD and pins their common ancestor beneath an allow-root.
///
/// Each FD must be on an allowed filesystem mounted in the peer's mount namespace, be a live
/// directory on one filesystem owned by an authorized UID and GID, and resolve beneath the returned
/// common-ancestor FD to the same `(st_dev, st_ino)`. In that namespace, `upperdir` and `workdir`
/// must also share one writable mount. No other mount may hide part of the layers, in either mount
/// namespace.
pub(super) fn validate_and_prepare_layers_with(
    req: &MountRequestWire,
    recv_fds: &[OwnedFd],
    allow_roots: &[AllowRoot],
    allowed_u: &AllowedRanges<HostUid>,
    allowed_g: &AllowedRanges<HostGid>,
    peer_mnt_ns_id: u64,
    inspector: &dyn MountInspector,
) -> Result<PreparedLayers, WorkerOutcome> {
    // Must come first and cover every FD: `fstat` on a FUSE filesystem can block on its server,
    // which the peer may control.
    let peer_mounts = check_backing_filesystems(recv_fds, peer_mnt_ns_id, inspector)?;
    // The overlay is created from the daemon's view of the layers, so it would bypass a read-only
    // mount that the peer's namespace has on `upperdir` or `workdir`.
    let has_upper_work = matches!(req.mode(), WireOverlayMode::ReadWrite { .. });
    let propagated_flags = evaluate_peer_layer_mounts(&peer_mounts, has_upper_work)
        .map_err(|e| WorkerOutcome::err(mount_policy_errno(&e), format!("peer mounts: {e}")))?;

    let mut layer_info: Vec<(Stat, PathBuf)> = Vec::with_capacity(recv_fds.len());
    let mut common_dev: Option<u64> = None;

    for (idx, fd) in recv_fds.iter().enumerate() {
        let st = fstat(fd)
            .map_err(|e| WorkerOutcome::err(e, format!("fstat on backing fd {idx} failed: {e}")))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(WorkerOutcome::err(
                Errno::NOTDIR,
                format!("backing fd {idx} is not a directory"),
            ));
        }
        if st.st_nlink == 0 {
            return Err(WorkerOutcome::err(
                Errno::INVAL,
                format!("backing fd {idx} is unlinked"),
            ));
        }
        match common_dev {
            None => common_dev = Some(st.st_dev),
            Some(dev) if st.st_dev != dev => {
                return Err(WorkerOutcome::err(
                    Errno::XDEV,
                    format!("backing fd {idx} resides on a different filesystem"),
                ));
            }
            Some(_) => {}
        }
        if !allowed_u.contains(HostUid(st.st_uid)) || !allowed_g.contains(HostGid(st.st_gid)) {
            return Err(WorkerOutcome::err(
                Errno::PERM,
                format!(
                    "backing fd {idx} owned by unauthorized uid={} gid={}",
                    st.st_uid, st.st_gid
                ),
            ));
        }

        let resolved = readlink_proc_fd(fd).map_err(|e| {
            WorkerOutcome::err(e, format!("readlink on backing fd {idx} failed: {e}"))
        })?;
        if is_unlinked_or_deleted(fd, &resolved).map_err(|e| {
            WorkerOutcome::err(e, format!("deleted-state check on fd {idx} failed: {e}"))
        })? {
            return Err(WorkerOutcome::err(
                Errno::INVAL,
                format!("backing fd {idx} refers to an unlinked/deleted directory"),
            ));
        }

        layer_info.push((st, resolved));
    }

    let common_dev = common_dev.ok_or_else(|| {
        WorkerOutcome::err(Errno::INVAL, "request contained zero backing layer FDs")
    })?;

    let path_refs: Vec<&Path> = layer_info.iter().map(|(_, p)| p.as_path()).collect();
    let common_base = compute_common_ancestor(&path_refs)
        .map_err(|e| WorkerOutcome::err(path_policy_errno(&e), format!("common ancestor: {e}")))?;

    let allow_root_paths: Vec<&Path> = allow_roots.iter().map(|r| r.path.as_path()).collect();
    let (root_idx, rel_base) = match_allow_root(&common_base, &allow_root_paths)
        .map_err(|e| WorkerOutcome::err(path_policy_errno(&e), format!("allow-root check: {e}")))?;

    // Open `common_base` strictly beneath the pinned `allow_root_fd` with RESOLVE_BENEATH |
    // RESOLVE_NO_SYMLINKS, closing any intermediate symlink escape out of `--allow-root`.
    let base_fd = open_common_base(
        &allow_roots[root_idx],
        &common_base,
        &rel_base,
        inspector,
        |dir, path, no_xdev| openat2_dir_beneath_raw(dir, path, no_xdev),
    )?;

    let bst = fstat(&base_fd)
        .map_err(|e| WorkerOutcome::err(e, format!("fstat(common_base) failed: {e}")))?;
    if FileType::from_raw_mode(bst.st_mode) != FileType::Directory {
        return Err(WorkerOutcome::err(
            Errno::NOTDIR,
            "common_base is not a directory",
        ));
    }
    if bst.st_nlink == 0 {
        return Err(WorkerOutcome::err(Errno::INVAL, "common_base is unlinked"));
    }
    if bst.st_dev != common_dev {
        return Err(WorkerOutcome::err(
            Errno::XDEV,
            "common_base resides on a different filesystem than layers",
        ));
    }
    if !allowed_u.contains(HostUid(bst.st_uid)) || !allowed_g.contains(HostGid(bst.st_gid)) {
        return Err(WorkerOutcome::err(
            Errno::PERM,
            format!(
                "common_base owned by unauthorized uid={} gid={}",
                bst.st_uid, bst.st_gid
            ),
        ));
    }

    check_init_submounts(&base_fd, &common_base, inspector)?;
    check_peer_submounts(
        &peer_mounts,
        &path_refs,
        &common_base,
        peer_mnt_ns_id,
        inspector,
    )?;

    // Verify every layer FD relative to `base_fd` via openat2(RESOLVE_BENEATH |
    // RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV) + exact (st_dev, st_ino) equality.
    // `check_peer_submounts` relies on this to exempt the mounts that the layers are on.
    let mut rel_paths: Vec<RelPath> = Vec::with_capacity(layer_info.len());
    for (idx, (recv_st, resolved)) in layer_info.iter().enumerate() {
        let rel = relative_to_base(&common_base, resolved).map_err(|e| {
            WorkerOutcome::err(path_policy_errno(&e), format!("layer {idx} relpath: {e}"))
        })?;
        let check_fd = openat2_dir_beneath(&base_fd, &rel, true).map_err(|e| {
            WorkerOutcome::err(
                e,
                format!("openat2(base_fd, '{rel}') for layer {idx} failed: {e}"),
            )
        })?;
        let check_st = fstat(&check_fd).map_err(|e| {
            WorkerOutcome::err(e, format!("fstat(check_fd) for layer {idx} failed: {e}"))
        })?;
        drop(check_fd);

        if (check_st.st_dev, check_st.st_ino) != (recv_st.st_dev, recv_st.st_ino) {
            return Err(WorkerOutcome::err(
                Errno::PERM,
                format!("TOCTOU identity mismatch on backing layer {idx}"),
            ));
        }
        rel_paths.push(rel);
    }

    let layers = build_validated_layers(req.mode(), usize::from(req.n_lowers()), rel_paths)?;
    Ok(PreparedLayers {
        base_fd,
        layers,
        propagated_flags,
    })
}

pub(super) fn build_validated_layers(
    mode: WireOverlayMode,
    n_lowers: usize,
    mut rel_paths: Vec<RelPath>,
) -> Result<ValidatedRelativeLayers, WorkerOutcome> {
    match mode {
        WireOverlayMode::ReadOnly => {
            if rel_paths.len() != n_lowers {
                return Err(WorkerOutcome::err(
                    Errno::INVAL,
                    "read-only layer count mismatch",
                ));
            }
            let lowers = NonEmptyVec::new(rel_paths)
                .ok_or_else(|| WorkerOutcome::err(Errno::INVAL, "empty lower layer list"))?;
            Ok(ValidatedRelativeLayers::ReadOnly { lowers })
        }
        WireOverlayMode::ReadWrite { volatile } => {
            if rel_paths.len() != n_lowers + 2 {
                return Err(WorkerOutcome::err(
                    Errno::INVAL,
                    "read-write layer count mismatch",
                ));
            }
            let work = rel_paths
                .pop()
                .ok_or_else(|| WorkerOutcome::err(Errno::INVAL, "missing workdir relpath"))?;
            let upper = rel_paths
                .pop()
                .ok_or_else(|| WorkerOutcome::err(Errno::INVAL, "missing upperdir relpath"))?;
            let lowers = NonEmptyVec::new(rel_paths)
                .ok_or_else(|| WorkerOutcome::err(Errno::INVAL, "empty lower layer list"))?;
            Ok(ValidatedRelativeLayers::ReadWrite {
                lowers,
                upper,
                work,
                volatile,
            })
        }
    }
}
