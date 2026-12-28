//! Disposable per-connection worker implementing peer authentication, `/etc/sub{u,g}id`
//! authorization, `openat2` backing-directory verification, `MOUNT_ATTR_IDMAP` creation,
//! privileged-FD scrubbing, and `LayerConfigBackend` delegation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use idmap_overlay_core::compose::{ComposeError, choose_worker_pause_id, compose_idmap};
use idmap_overlay_core::ids::{HostGid, HostId, HostUid, PauseGid, PauseUid};
use idmap_overlay_core::mount_policy::{
    MountPolicyError, MountSummary, PropagatedMountFlags, check_init_path_mounts,
    evaluate_peer_layer_mounts, has_blocking_init_submount, has_blocking_peer_submount,
    is_allowed_fs_magic,
};
use idmap_overlay_core::options::{MAX_LOWERS, NonEmptyVec};
use idmap_overlay_core::path_policy::{
    PathPolicyError, RelPath, ValidatedRelativeLayers, compute_common_ancestor, match_allow_root,
    relative_to_base,
};
use idmap_overlay_core::proc_map::{UserNsMap, parse_proc_idmap};
use idmap_overlay_core::proc_status::{parse_proc_status, verify_ns_bracket, verify_peer_status};
use idmap_overlay_core::proto::{
    MAX_REQUEST_WIRE_BYTES, MountRequestWire, MountResponseWire, WireOverlayMode,
};
use idmap_overlay_core::subid::{AllowedRanges, nsswitch_allows_subid_files, parse_subid_ranges};
use rustix::fs::{CWD, FileType, Mode, OFlags, Stat, fstat, openat};
use rustix::io::Errno;

use crate::backend::{LayerConfigBackend, MountError, WorkerPauseCreds};
use crate::daemon::supervisor::WorkerHandler;
use crate::daemon::{AllowRoot, SUID_DUMPABLE_PATH, StartupError, check_suid_dumpable_at};
use crate::sys::mount::{AtFlags, MountAttrIdmap, OpenTreeFlags, mount_setattr_idmap, open_tree};
use crate::sys::ns::{
    create_mapping_userns, get_mntns_id, lookup_username_by_uid_isolated, pidfd_get_mnt_ns,
    pidfd_get_user_ns, set_dumpable,
};
use crate::sys::openat2::{
    is_unlinked_or_deleted, openat2_dir_beneath, openat2_dir_beneath_raw, readlink_proc_fd,
};
use crate::sys::sock::{
    SockRecvError, peer_cred, peer_pidfd, pidfd_is_alive, recv_with_fds, send_with_fds,
    set_socket_timeouts,
};
use crate::sys::statmount::{listmount_descendants, statmount, statx_mnt_id_unique};

/// Mount namespace ID that stands for the calling process's own mount namespace.
pub(super) const SELF_MNT_NS_ID: u64 = 0;

/// Flags for cloning the backing tree from its already verified directory FD.
///
/// `AT_NO_AUTOMOUNT` ensures that cloning can never trigger an automount.
const BACKING_TREE_OPEN_FLAGS: OpenTreeFlags = OpenTreeFlags::OPEN_TREE_CLONE
    .union(OpenTreeFlags::OPEN_TREE_CLOEXEC)
    .union(OpenTreeFlags::AT_EMPTY_PATH)
    .union(OpenTreeFlags::AT_NO_AUTOMOUNT);

/// Attributes set on the cloned backing tree.
///
/// `NOSYMFOLLOW` stops layer path lookups from following symlinks in the peer-writable tree.
/// Symlinks inside the resulting overlay still resolve, since that mount carries its own flags.
const BACKING_TREE_MOUNT_ATTRS: MountAttrIdmap = MountAttrIdmap::IDMAP_NOSUID_NODEV_NOSYMFOLLOW;

/// File that selects the source of subordinate IDs, among others.
const NSSWITCH_PATH: &str = "/etc/nsswitch.conf";

/// Maximum size of `/etc/subuid`, `/etc/subgid`, and `/etc/nsswitch.conf`.
const MAX_POLICY_FILE_BYTES: usize = 1024 * 1024;

/// Maximum length of a line written by [`write_audit_log_line`], without the final newline.
const MAX_AUDIT_LOG_BYTES: usize = 512;

/// Disposable per-connection mount worker configured at daemon startup.
pub struct MountWorker<B: LayerConfigBackend> {
    pub allow_roots: Vec<AllowRoot>,
    pub subuid_path: PathBuf,
    pub subgid_path: PathBuf,
    /// Use `subuid_path` only if `/etc/nsswitch.conf` permits local subordinate ID files.
    pub check_nsswitch_subuid: bool,
    /// Like `check_nsswitch_subuid`, for `subgid_path`.
    pub check_nsswitch_subgid: bool,
    pub io_timeout: Duration,
    pub backend: B,
}

#[derive(Debug)]
enum WorkerOutcome {
    PeerClosed,
    Error {
        /// Sent to the peer.
        errno: Errno,
        /// Sent to the peer, so it must not reveal anything the peer may not know.
        message: String,
        /// What to log instead of `message`, if there is more to say than the peer may know.
        detail: Option<String>,
    },
}

impl WorkerOutcome {
    fn err(errno: Errno, message: impl Into<String>) -> Self {
        Self::Error {
            errno,
            message: message.into(),
            detail: None,
        }
    }

    fn err_with_detail(
        errno: Errno,
        message: impl Into<String>,
        detail: impl fmt::Display,
    ) -> Self {
        Self::Error {
            errno,
            message: message.into(),
            detail: Some(detail.to_string()),
        }
    }

    /// Replaces the message sent to the peer, keeping the errno. The old message is only logged.
    fn with_message(self, message: &str) -> Self {
        match self {
            Self::PeerClosed => Self::PeerClosed,
            Self::Error {
                errno,
                message: old,
                detail,
            } => Self::err_with_detail(errno, message, detail.unwrap_or(old)),
        }
    }
}

/// Converts any error from checking the backing directories to the reply for the peer.
///
/// The reply is always the same, because the peer could otherwise use the daemon to learn about
/// files and mounts that it cannot access itself. The original error is only logged.
fn backing_dir_rejected(err: WorkerOutcome) -> WorkerOutcome {
    const MESSAGE: &str = "backing directory rejected";
    match err {
        WorkerOutcome::PeerClosed => WorkerOutcome::err(Errno::PERM, MESSAGE),
        WorkerOutcome::Error {
            message, detail, ..
        } => WorkerOutcome::err_with_detail(Errno::PERM, MESSAGE, detail.unwrap_or(message)),
    }
}

/// Converts a failure to create the overlay. The backend's diagnostics are only logged.
fn overlay_mount_failed(err: &MountError) -> WorkerOutcome {
    WorkerOutcome::err_with_detail(err.errno(), "overlay mount failed", err)
}

/// Converts a refusal because of `fs.suid_dumpable`.
fn suid_dumpable_refused(err: &StartupError) -> WorkerOutcome {
    let message = match err {
        StartupError::UnsafeSuidDumpable(err) => format!("refusing request: {err}"),
        _ => "refusing request: failed to read fs.suid_dumpable".to_owned(),
    };
    WorkerOutcome::err_with_detail(Errno::PERM, message, err)
}

/// What to log about a request besides its error, updated while the request is processed.
#[derive(Default)]
struct AuditContext {
    peer_uid: Option<HostUid>,
    /// The current step, to tell in which one an error occurred.
    stage: &'static str,
}

/// Formats the log line for a rejected request, without a final newline.
///
/// `detail` may contain text that the peer controls, such as paths. It is escaped, so the result is
/// always one line of printable ASCII, and at most `MAX_AUDIT_LOG_BYTES` long. A longer line is cut
/// and ends in `...`.
fn format_audit_log_line(
    peer_uid: Option<HostUid>,
    errno: Errno,
    stage: &str,
    detail: &str,
) -> String {
    const CUT_MARK: &str = "...";
    let peer_uid = peer_uid.map_or_else(|| "unknown".to_owned(), |uid| uid.to_string());
    let mut line = format!(
        "idmap-overlayd: request rejected: peer_uid={peer_uid} errno={} stage={} detail=\"{}\"",
        errno.raw_os_error(),
        stage.escape_default(),
        detail.escape_default()
    );
    if line.len() > MAX_AUDIT_LOG_BYTES {
        // Every byte is a character boundary, since all parts are ASCII after escaping.
        debug_assert!(line.is_ascii());
        line.truncate(MAX_AUDIT_LOG_BYTES - CUT_MARK.len());
        line.push_str(CUT_MARK);
    }
    line
}

/// Writes `line` to stderr in a single write, so that lines of concurrent workers do not mix.
fn write_audit_log_line(mut line: String) {
    line.push('\n');
    // There is nowhere to report a failure, and `eprintln!` would panic on it.
    let _ = io::stderr().write_all(line.as_bytes());
}

fn compose_error_errno(err: &ComposeError) -> Errno {
    match err {
        ComposeError::UnmappedSourcePauseId { .. }
        | ComposeError::UnmappedTargetPauseId { .. }
        | ComposeError::HostZeroForbidden
        | ComposeError::UnauthorizedInsideRange { .. }
        | ComposeError::UnauthorizedOutsideRange { .. } => Errno::PERM,
        ComposeError::TooManyExtents { .. } => Errno::TOOBIG,
        ComposeError::OverlappingInside { .. }
        | ComposeError::OverlappingOutside { .. }
        | ComposeError::InvalidRange(_) => Errno::INVAL,
    }
}

fn path_policy_errno(err: &PathPolicyError) -> Errno {
    match err {
        PathPolicyError::OutsideAllowRoots { .. } | PathPolicyError::NotUnderBase { .. } => {
            Errno::PERM
        }
        _ => Errno::INVAL,
    }
}

fn mount_policy_errno(err: &MountPolicyError) -> Errno {
    match err {
        MountPolicyError::DisallowedFilesystem { .. } => Errno::PERM,
        MountPolicyError::ReadOnlyUpperOrWork => Errno::ROFS,
        MountPolicyError::SplitUpperAndWork => Errno::XDEV,
        MountPolicyError::InvalidLayerCount { .. } | MountPolicyError::InvalidPath => Errno::INVAL,
    }
}

fn io_err_to_errno(err: &io::Error) -> Errno {
    match err.raw_os_error() {
        Some(raw) => Errno::from_raw_os_error(raw),
        None if err.kind() == ErrorKind::FileTooLarge => Errno::FBIG,
        None => Errno::IO,
    }
}

/// Reads a UTF-8 text file of at most `max_bytes`. Fails with `ErrorKind::FileTooLarge` if it is
/// larger, without reading the rest, so memory use is bounded whatever the file is.
fn read_bounded_file(path: &Path, max_bytes: usize) -> io::Result<String> {
    // One byte more than allowed, to notice a larger file.
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut content = Vec::new();
    fs::File::open(path)?
        .take(limit)
        .read_to_end(&mut content)?;
    if content.len() > max_bytes {
        return Err(io::Error::new(
            ErrorKind::FileTooLarge,
            format!("file is larger than {max_bytes} bytes"),
        ));
    }
    String::from_utf8(content).map_err(|e| io::Error::new(ErrorKind::InvalidData, e.utf8_error()))
}

/// Checks that the `nsswitch.conf` file at `path` permits using local subordinate ID files, if
/// either of them depends on it. A missing file permits them. One that cannot be read, is
/// malformed, or names another source does not.
fn check_nsswitch(
    check_subuid: bool,
    check_subgid: bool,
    path: &Path,
) -> Result<(), WorkerOutcome> {
    if !check_subuid && !check_subgid {
        return Ok(());
    }
    let content = match read_bounded_file(path, MAX_POLICY_FILE_BYTES) {
        Ok(content) => content,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(WorkerOutcome::err_with_detail(
                io_err_to_errno(&e),
                "failed to read nsswitch.conf",
                format_args!("failed to read '{}': {e}", path.display()),
            ));
        }
    };
    if nsswitch_allows_subid_files(&content) {
        return Ok(());
    }
    Err(WorkerOutcome::err_with_detail(
        Errno::PERM,
        "local subid files are not enabled in nsswitch.conf",
        format_args!(
            "'{}' is malformed or its 'subid:' line does not start with 'files'; pass --subuid and \
             --subgid to use local files anyway",
            path.display()
        ),
    ))
}

/// Reads the IDs that `/etc/subuid` or `/etc/subgid`, called `kind` in errors, allows the user
/// `uid` to use, in addition to `primary_id`. A missing file allows no others. A file larger than
/// `MAX_POLICY_FILE_BYTES` is an error.
fn read_allowed_ranges<D: HostId>(
    path: &Path,
    kind: &str,
    uid: HostUid,
    username: Option<&str>,
    primary_id: D,
) -> Result<AllowedRanges<D>, WorkerOutcome> {
    let content = match read_bounded_file(path, MAX_POLICY_FILE_BYTES) {
        Ok(content) => content,
        Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(WorkerOutcome::err_with_detail(
                io_err_to_errno(&e),
                format!("failed to read {kind} file"),
                format_args!("failed to read '{}': {e}", path.display()),
            ));
        }
    };
    parse_subid_ranges(uid, username, primary_id, &content).map_err(|e| {
        WorkerOutcome::err_with_detail(
            Errno::PERM,
            format!("{kind} policy error"),
            format_args!("'{}': {e}", path.display()),
        )
    })
}

/// Identity and namespace state of a peer that passed [`authenticate_peer`].
struct AuthenticatedPeer {
    uid: HostUid,
    gid: HostGid,
    uid_map: UserNsMap<PauseUid, HostUid>,
    gid_map: UserNsMap<PauseGid, HostGid>,
    userns_fd: OwnedFd,
    /// Effective capabilities held in the user namespace referenced by `userns_fd`.
    cap_eff: u64,
    /// Unique ID of the peer's mount namespace.
    mnt_ns_id: u64,
}

/// The user and mount namespaces a peer was in at one point in time.
struct PeerNamespaces {
    user: OwnedFd,
    mnt: OwnedFd,
}

impl PeerNamespaces {
    fn open(pidfd: &OwnedFd) -> Result<Self, WorkerOutcome> {
        Ok(Self {
            user: pidfd_get_user_ns(pidfd)
                .map_err(|e| WorkerOutcome::err(e, "failed to open peer user namespace"))?,
            mnt: pidfd_get_mnt_ns(pidfd)
                .map_err(|e| WorkerOutcome::err(e, "failed to open peer mount namespace"))?,
        })
    }
}

/// Checks that the peer's namespaces are the same in `before` and `after`, and that its user
/// namespace is not the daemon's own (`self_userns`).
fn verify_peer_namespaces(
    before: &PeerNamespaces,
    after: &PeerNamespaces,
    self_userns: &OwnedFd,
) -> Result<(), WorkerOutcome> {
    let identity = |fd: &OwnedFd| {
        fstat(fd)
            .map(|st| (st.st_dev, st.st_ino))
            .map_err(|e| WorkerOutcome::err(e, "failed to identify namespace"))
    };
    verify_ns_bracket(
        identity(&before.user)?,
        identity(&after.user)?,
        identity(self_userns)?,
        identity(&before.mnt)?,
        identity(&after.mnt)?,
    )
    .map_err(|e| WorkerOutcome::err(Errno::PERM, e.to_string()))
}

/// Checks from the content of `/proc/<pid>/status` that the peer still runs as `expected_uid` and
/// holds the capabilities required to use the daemon. Returns all its effective capabilities.
fn check_peer_status(status: &[u8], expected_uid: HostUid) -> Result<u64, WorkerOutcome> {
    // The peer chooses its process name, which may not be UTF-8. The lines we use are ASCII.
    let status = parse_proc_status(&String::from_utf8_lossy(status))
        .map_err(|e| WorkerOutcome::err(Errno::INVAL, format!("invalid peer status: {e}")))?;
    verify_peer_status(status, expected_uid)
        .map_err(|e| WorkerOutcome::err(Errno::PERM, e.to_string()))
}

/// Authenticates the peer of `cfd` via `SO_PEERCRED` and `SO_PEERPIDFD`, rejecting host root, peers
/// in the daemon's own user namespace, and peers without the required capabilities in theirs.
///
/// The peer's `/proc/<pid>` state is read between two pidfd liveness checks, so a recycled PID
/// can never be mistaken for the peer. It is also read between two openings of the peer's
/// namespaces, so the ID maps and capabilities are known to belong to the returned user namespace.
fn authenticate_peer(cfd: &OwnedFd) -> Result<AuthenticatedPeer, WorkerOutcome> {
    let cred =
        peer_cred(cfd).map_err(|e| WorkerOutcome::err(e, "failed to get peer credentials"))?;
    if cred.uid == HostUid(0) {
        return Err(WorkerOutcome::err(
            Errno::PERM,
            "host root (uid 0) is not permitted to use idmap-overlayd",
        ));
    }

    let pidfd = peer_pidfd(cfd).map_err(|e| WorkerOutcome::err(e, "failed to get peer pidfd"))?;
    if !pidfd_is_alive(&pidfd).map_err(|e| WorkerOutcome::err(e, "peer liveness check failed"))? {
        return Err(WorkerOutcome::err(
            Errno::SRCH,
            "peer exited before authentication",
        ));
    }

    // Kept open until verified below, so that a freed namespace cannot have its inode reused.
    let namespaces = PeerNamespaces::open(&pidfd)?;

    let raw_pid = cred.pid.as_raw_nonzero().get();
    let uid_map_text = fs::read_to_string(format!("/proc/{raw_pid}/uid_map"))
        .map_err(|e| WorkerOutcome::err(io_err_to_errno(&e), "failed to read peer uid_map"))?;
    let gid_map_text = fs::read_to_string(format!("/proc/{raw_pid}/gid_map"))
        .map_err(|e| WorkerOutcome::err(io_err_to_errno(&e), "failed to read peer gid_map"))?;
    let status = fs::read(format!("/proc/{raw_pid}/status"))
        .map_err(|e| WorkerOutcome::err(io_err_to_errno(&e), "failed to read peer status"))?;

    let namespaces_after = PeerNamespaces::open(&pidfd)?;
    if !pidfd_is_alive(&pidfd).map_err(|e| WorkerOutcome::err(e, "peer liveness check failed"))? {
        return Err(WorkerOutcome::err(
            Errno::SRCH,
            "peer exited during authentication",
        ));
    }
    drop(pidfd);

    let self_userns = openat(
        CWD,
        "/proc/self/ns/user",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| WorkerOutcome::err(e, "failed to open own user namespace"))?;
    verify_peer_namespaces(&namespaces, &namespaces_after, &self_userns)?;
    let cap_eff = check_peer_status(&status, cred.uid)
        .map_err(|e| e.with_message("peer lacks the required credentials"))?;
    let mnt_ns_id = get_mntns_id(&namespaces.mnt)
        .map_err(|e| WorkerOutcome::err(e, "failed to identify peer mount namespace"))?;

    let uid_map = parse_proc_idmap(&uid_map_text)
        .map_err(|e| WorkerOutcome::err_with_detail(Errno::INVAL, "invalid peer uid_map", e))?;
    let gid_map = parse_proc_idmap(&gid_map_text)
        .map_err(|e| WorkerOutcome::err_with_detail(Errno::INVAL, "invalid peer gid_map", e))?;

    Ok(AuthenticatedPeer {
        uid: cred.uid,
        gid: cred.gid,
        uid_map,
        gid_map,
        userns_fd: namespaces.user,
        cap_eff,
        mnt_ns_id,
    })
}

/// Looks up the mounts that file descriptors are on.
trait MountInspector {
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
struct KernelMountInspector;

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
fn check_backing_filesystems(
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
fn open_common_base(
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
struct PreparedLayers {
    /// The common ancestor directory of all layers.
    base_fd: OwnedFd,
    /// The layers, relative to `base_fd`.
    layers: ValidatedRelativeLayers,
    /// Restrictions of the peer's layer mounts that the overlay must also have.
    propagated_flags: PropagatedMountFlags,
}

/// Validates every backing directory FD and pins their common ancestor beneath an allow-root.
///
/// Each FD must be on an allowed filesystem mounted in the peer's mount namespace, be a live
/// directory on one filesystem owned by an authorized UID and GID, and resolve beneath the returned
/// common-ancestor FD to the same `(st_dev, st_ino)`. In that namespace, `upperdir` and `workdir`
/// must also share one writable mount. No other mount may hide part of the layers, in either mount
/// namespace.
fn validate_and_prepare_layers_with(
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

impl<B: LayerConfigBackend> MountWorker<B> {
    /// Handles the request on `cfd` and returns the overlay mount.
    fn process_request(
        &mut self,
        cfd: &OwnedFd,
        suid_dumpable_path: &Path,
        audit: &mut AuditContext,
    ) -> Result<OwnedFd, WorkerOutcome> {
        audit.stage = "setup";
        // Keep unprivileged processes from tracing this worker while it handles untrusted input.
        set_dumpable(false).map_err(|e| WorkerOutcome::err(e, "failed to set up worker"))?;

        // For logging only. Read it now: after entering the peer's user namespace, the kernel would
        // report the UID as seen from there.
        audit.peer_uid = peer_cred(cfd).ok().map(|cred| cred.uid);

        // 1. Apply bounded receive/send socket timeouts so a stalled client cannot hang us.
        set_socket_timeouts(cfd, self.io_timeout)
            .map_err(|e| WorkerOutcome::err(e, "failed to set up worker"))?;

        // 2. Receive wire request + SCM_RIGHTS backing directory FDs.
        audit.stage = "recv";
        let (payload, recv_fds) = recv_with_fds(cfd, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2)
            .map_err(|e| match e {
                SockRecvError::PeerClosed => WorkerOutcome::PeerClosed,
                other => WorkerOutcome::err(other.errno(), other.to_string()),
            })?;

        audit.stage = "decode";
        let req = MountRequestWire::decode(&payload)
            .map_err(|e| WorkerOutcome::err(Errno::INVAL, format!("invalid request wire: {e}")))?;

        if recv_fds.len() != req.expected_fd_count() {
            return Err(WorkerOutcome::err(
                Errno::INVAL,
                format!(
                    "expected {} layer FDs, received {}",
                    req.expected_fd_count(),
                    recv_fds.len()
                ),
            ));
        }

        // The sysctl may have changed since startup. Check it only after receiving the request:
        // closing the socket with that data unread would reset the connection and lose the reply.
        audit.stage = "suid_dumpable";
        check_suid_dumpable_at(suid_dumpable_path).map_err(|e| suid_dumpable_refused(&e))?;

        // 3. Authenticate peer via SO_PEERCRED + SO_PEERPIDFD (race-free against PID reuse).
        audit.stage = "auth";
        let peer = authenticate_peer(cfd)?;

        audit.stage = "username";
        // This may run code of third-party NSS modules, so do it as the peer in a child without our
        // FDs and capabilities. If it hangs, the supervisor's watchdog ends it along with us.
        let username = lookup_username_by_uid_isolated(peer.uid, peer.uid, peer.gid)
            .map_err(|e| WorkerOutcome::err_with_detail(e, "username lookup failed", e))?;

        audit.stage = "subid";
        check_nsswitch(
            self.check_nsswitch_subuid,
            self.check_nsswitch_subgid,
            Path::new(NSSWITCH_PATH),
        )?;
        // Per subuid(5) & subgid(5), BOTH files are keyed strictly by `HostUid(peer.uid)`.
        let username = username.as_deref();
        let allowed_u =
            read_allowed_ranges(&self.subuid_path, "subuid", peer.uid, username, peer.uid)?;
        let allowed_g =
            read_allowed_ranges(&self.subgid_path, "subgid", peer.uid, username, peer.gid)?;

        audit.stage = "compose";
        let composed_u = compose_idmap(&peer.uid_map, req.uid_maps(), &allowed_u).map_err(|e| {
            WorkerOutcome::err_with_detail(
                compose_error_errno(&e),
                "uid map composition rejected",
                e,
            )
        })?;
        let composed_g = compose_idmap(&peer.gid_map, req.gid_maps(), &allowed_g).map_err(|e| {
            WorkerOutcome::err_with_detail(
                compose_error_errno(&e),
                "gid map composition rejected",
                e,
            )
        })?;

        let worker_puid = choose_worker_pause_id(&peer.uid_map, req.uid_maps()).map_err(|e| {
            WorkerOutcome::err_with_detail(
                compose_error_errno(&e),
                "worker uid selection failed",
                e,
            )
        })?;
        let worker_pgid = choose_worker_pause_id(&peer.gid_map, req.gid_maps()).map_err(|e| {
            WorkerOutcome::err_with_detail(
                compose_error_errno(&e),
                "worker gid selection failed",
                e,
            )
        })?;

        // 4. Validate every received layer FD, compute common_base, enforce allow-root + openat2.
        audit.stage = "layers";
        let PreparedLayers {
            base_fd,
            layers,
            propagated_flags,
        } = validate_and_prepare_layers_with(
            &req,
            &recv_fds,
            &self.allow_roots,
            &allowed_u,
            &allowed_g,
            peer.mnt_ns_id,
            &KernelMountInspector,
        )
        .map_err(backing_dir_rejected)?;

        // 5. Create throwaway mapping userns `U_map`.
        audit.stage = "idmap";
        let umap_fd =
            create_mapping_userns(&composed_u.format_proc_map(), &composed_g.format_proc_map())
                .map_err(|e| WorkerOutcome::err(e, "failed to create mapping user namespace"))?;

        // 6. Clone & idmap detached mount tree directly from `base_fd` (zero path re-lookup).
        let idmap_tfd = open_tree(&base_fd, c"", BACKING_TREE_OPEN_FLAGS)
            .map_err(|e| WorkerOutcome::err(e, "failed to clone backing mount"))?;

        mount_setattr_idmap(
            &idmap_tfd,
            c"",
            AtFlags::EMPTY_PATH,
            BACKING_TREE_MOUNT_ATTRS,
            &umap_fd,
        )
        .map_err(|e| WorkerOutcome::err(e, "failed to idmap backing mount"))?;

        // Scrub ALL privileged and backing directory FDs BEFORE transitioning into `U1`.
        drop(umap_fd);
        drop(base_fd);
        drop(recv_fds);
        self.allow_roots.clear();

        // 7. Hand off to LayerConfigBackend (`PrivMount612`) for U1 drop & overlayfs creation.
        audit.stage = "mount";
        let ovl_mntfd = self
            .backend
            .configure_and_mount(
                idmap_tfd,
                peer.userns_fd,
                WorkerPauseCreds {
                    uid: worker_puid,
                    gid: worker_pgid,
                    caps_mask: peer.cap_eff,
                },
                &layers,
                propagated_flags,
            )
            .map_err(|e| overlay_mount_failed(&e))?;

        Ok(ovl_mntfd)
    }
}

fn build_validated_layers(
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

impl<B: LayerConfigBackend> WorkerHandler for MountWorker<B> {
    fn handle_connection(&mut self, client_fd: OwnedFd) -> i32 {
        self.handle_connection_with_suid_dumpable(client_fd, Path::new(SUID_DUMPABLE_PATH))
    }
}

impl<B: LayerConfigBackend> MountWorker<B> {
    fn handle_connection_with_suid_dumpable(
        &mut self,
        client_fd: OwnedFd,
        suid_dumpable_path: &Path,
    ) -> i32 {
        let mut audit = AuditContext::default();
        match self.process_request(&client_fd, suid_dumpable_path, &mut audit) {
            Ok(ovl_mntfd) => {
                let Ok(frame) = MountResponseWire::Ok.encode() else {
                    return 1;
                };
                if send_with_fds(&client_fd, &frame, &[ovl_mntfd.as_fd()]).is_ok() {
                    0
                } else {
                    1
                }
            }
            Err(WorkerOutcome::PeerClosed) => 0,
            Err(WorkerOutcome::Error {
                errno,
                message,
                detail,
            }) => {
                let resp = MountResponseWire::err_truncated(errno.raw_os_error(), &message);
                if let Ok(frame) = resp.encode() {
                    let _ = send_with_fds(&client_fd, &frame, &[]);
                }
                let detail = detail.as_deref().unwrap_or(&message);
                write_audit_log_line(format_audit_log_line(
                    audit.peer_uid,
                    errno,
                    audit.stage,
                    detail,
                ));
                1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::os::fd::{AsRawFd, RawFd};
    use std::process::Command;

    use idmap_overlay_core::ids::{ContainerUid, IdRange, PauseUid, PodmanMapExtent};
    use idmap_overlay_core::options::IdmapSpec;
    use idmap_overlay_core::proc_status::{NsBracketError, REQUIRED_PEER_CAPS};
    use idmap_overlay_core::proto::MAX_RESPONSE_WIRE_BYTES;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use rustix::process::{getgid, getuid};
    use tempfile::TempDir;

    use crate::daemon::open_allow_roots_with;
    use crate::sys::mount::MountAttrFlags;
    use crate::sys::openat2::open_dir_opath;

    use super::*;

    const ENV_ISOLATED_HELPER: &str = "IDMAP_OVERLAY_TEST_WORKER_ISOLATED_HELPER";

    /// Runs the `#[ignore]`d test `helper` of this module in a process of its own.
    ///
    /// Handling a connection makes the whole process non-dumpable, which hides `/proc/self` files
    /// from other tests. A helper must return early unless [`in_isolated_process`] is true.
    ///
    /// Returns the audit log lines that it wrote.
    fn run_isolated(helper: &str) -> Vec<String> {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("daemon::worker::tests::{helper}")])
            .args(["--ignored", "--test-threads=1"])
            .env(ENV_ISOLATED_HELPER, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{helper} failed: {stdout}"
        );
        String::from_utf8(output.stderr)
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("idmap-overlayd: request rejected: "))
            .map(str::to_owned)
            .collect()
    }

    /// Returns the start of the audit log line for a request by this process.
    fn own_audit_line_prefix(errno: Errno, stage: &str) -> String {
        format!(
            "idmap-overlayd: request rejected: peer_uid={} errno={} stage={stage} detail=\"",
            getuid().as_raw(),
            errno.raw_os_error()
        )
    }

    fn in_isolated_process() -> bool {
        std::env::var_os(ENV_ISOLATED_HELPER).is_some()
    }

    struct DummyBackend;

    impl LayerConfigBackend for DummyBackend {
        fn configure_and_mount(
            &self,
            _idmap_tfd: OwnedFd,
            _peer_uns_fd: OwnedFd,
            _worker_creds: WorkerPauseCreds,
            _layers: &ValidatedRelativeLayers,
            _propagated_flags: PropagatedMountFlags,
        ) -> Result<OwnedFd, MountError> {
            Err(MountError::new("dummy", Errno::NOSYS))
        }
    }

    fn dummy_worker() -> MountWorker<DummyBackend> {
        MountWorker {
            allow_roots: Vec::new(),
            subuid_path: PathBuf::from("/nonexistent-subuid"),
            subgid_path: PathBuf::from("/nonexistent-subgid"),
            check_nsswitch_subuid: false,
            check_nsswitch_subgid: false,
            io_timeout: Duration::from_secs(2),
            backend: DummyBackend,
        }
    }

    #[test]
    fn worker_rejects_malformed_wire_frame_and_mismatched_fd_count_with_structured_err() {
        let log = run_isolated("worker_rejects_malformed_requests_helper");
        // One line per rejected request, and none for the peer that closed its connection.
        assert_eq!(log.len(), 2, "{log:?}");
        let prefix = own_audit_line_prefix(Errno::INVAL, "decode");
        for (line, detail) in log
            .iter()
            .zip(["invalid request wire", "expected 1 layer FDs"])
        {
            assert!(line.starts_with(&format!("{prefix}{detail}")), "{line}");
        }
    }

    #[test]
    #[ignore = "invoked as isolated subprocess by worker_rejects_malformed_wire_frame_and_mismatched_fd_count_with_structured_err"]
    fn worker_rejects_malformed_requests_helper() {
        if !in_isolated_process() {
            return;
        }

        // 1. Malformed wire frame -> EINVAL response over socket.
        let (client, server) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        send_with_fds(&client, b"garbage-bytes", &[]).unwrap();
        let mut worker = dummy_worker();
        assert_eq!(worker.handle_connection(server), 1);

        let (resp_bytes, resp_fds) = recv_with_fds(&client, MAX_RESPONSE_WIRE_BYTES, 1).unwrap();
        assert!(resp_fds.is_empty());
        let resp = MountResponseWire::decode(&resp_bytes).unwrap();
        assert!(matches!(
            resp,
            MountResponseWire::Err { errno, .. } if errno == Errno::INVAL.raw_os_error()
        ));

        // 2. Valid wire frame claiming 1 lowerdir FD but sent with 0 FDs -> EINVAL response.
        let (client2, server2) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let idmaps = IdmapSpec::new(
            vec![PodmanMapExtent::new(ContainerUid(0), PauseUid(1), 1).unwrap()],
            vec![],
        )
        .unwrap();
        let req = MountRequestWire::new(WireOverlayMode::ReadOnly, 1, idmaps).unwrap();
        send_with_fds(&client2, &req.encode(), &[]).unwrap();
        let mut worker2 = dummy_worker();
        assert_eq!(worker2.handle_connection(server2), 1);

        let (resp_bytes, resp_fds) = recv_with_fds(&client2, MAX_RESPONSE_WIRE_BYTES, 1).unwrap();
        assert!(resp_fds.is_empty());
        let resp = MountResponseWire::decode(&resp_bytes).unwrap();
        assert!(matches!(
            resp,
            MountResponseWire::Err { errno, .. } if errno == Errno::INVAL.raw_os_error()
        ));

        // 3. Peer closes without sending -> clean exit 0.
        let (client3, server3) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        drop(client3);
        let mut worker3 = dummy_worker();
        assert_eq!(worker3.handle_connection(server3), 0);
    }

    /// Returns the worker's error reply to a complete request for the backing directory `layer`,
    /// queued before the worker starts. Call only in an isolated process.
    fn reply_to_queued_request(layer: &Path, suid_dumpable_path: &Path) -> (i32, String) {
        let (client, server) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let layer_fd = open_dir_opath(layer).unwrap();
        send_with_fds(&client, &read_only_request(1).encode(), &[layer_fd.as_fd()]).unwrap();
        assert_eq!(
            dummy_worker().handle_connection_with_suid_dumpable(server, suid_dumpable_path),
            1
        );
        let (resp, fds) = recv_with_fds(&client, MAX_RESPONSE_WIRE_BYTES, 1).unwrap();
        assert!(fds.is_empty());
        // An unread request would have caused `ECONNRESET` instead.
        assert_eq!(
            recv_with_fds(&client, MAX_RESPONSE_WIRE_BYTES, 1).unwrap_err(),
            SockRecvError::PeerClosed
        );
        match MountResponseWire::decode(&resp).unwrap() {
            MountResponseWire::Err { errno, message } => (errno, message),
            MountResponseWire::Ok => panic!("expected an error reply"),
        }
    }

    #[test]
    fn worker_refuses_queued_request_when_suid_dumpable_is_not_known_safe() {
        let log = run_isolated("worker_refuses_unsafe_suid_dumpable_helper");
        // The helper makes three requests that are refused for this reason, then two others.
        assert_eq!(log.len(), 5, "{log:?}");
        let prefix = own_audit_line_prefix(Errno::PERM, "suid_dumpable");
        // Unlike the reply, the log has the path.
        assert!(
            log[0].starts_with(&format!("{prefix}failed to read \\'/")),
            "{}",
            log[0]
        );
        assert!(log[1].starts_with(&prefix) && log[2].starts_with(&prefix));
        assert!(!log[3].contains("suid_dumpable") && !log[4].contains("suid_dumpable"));
    }

    #[test]
    #[ignore = "invoked as isolated subprocess by worker_refuses_queued_request_when_suid_dumpable_is_not_known_safe"]
    fn worker_refuses_unsafe_suid_dumpable_helper() {
        if !in_isolated_process() {
            return;
        }

        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("suid_dumpable");
        let reply = || reply_to_queued_request(tmp.path(), &path);

        for (content, want) in [
            (None, "failed to read fs.suid_dumpable"),
            (Some("1\n"), "fs.suid_dumpable is 1"),
            (Some("bad\n"), "fs.suid_dumpable is not a recognized mode"),
        ] {
            if let Some(content) = content {
                fs::write(&path, content).unwrap();
            }
            let (errno, message) = reply();
            assert_eq!(errno, Errno::PERM.raw_os_error(), "got: {message}");
            assert!(!message.contains('/'), "leaked a path: {message}");
            assert!(
                message.starts_with(&format!("refusing request: {want}")),
                "got: {message}"
            );
        }

        // Safe modes get past the check, so the request fails later for an unrelated reason.
        for content in ["0\n", "2\n"] {
            fs::write(&path, content).unwrap();
            let (_, message) = reply();
            assert!(!message.starts_with("refusing request"), "got: {message}");
        }
    }

    #[test]
    fn worker_rejects_peer_in_its_own_user_namespace() {
        let log = run_isolated("worker_rejects_same_userns_helper");
        if !getuid().is_root() {
            let prefix = own_audit_line_prefix(Errno::PERM, "auth");
            let detail = NsBracketError::SameUserNsAsDaemon
                .to_string()
                .escape_default()
                .to_string();
            assert_eq!(log, [format!("{prefix}{detail}\"")]);
        }
    }

    #[test]
    #[ignore = "invoked as isolated subprocess by worker_rejects_peer_in_its_own_user_namespace"]
    fn worker_rejects_same_userns_helper() {
        // UID 0 is rejected before the namespace check.
        if !in_isolated_process() || getuid().is_root() {
            return;
        }

        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("suid_dumpable");
        fs::write(&path, "2\n").unwrap();
        assert_eq!(
            reply_to_queued_request(tmp.path(), &path),
            (
                Errno::PERM.raw_os_error(),
                NsBracketError::SameUserNsAsDaemon.to_string()
            )
        );
    }

    /// Splits an error into the errno and message for the peer, and the detail to log.
    fn error_parts(outcome: WorkerOutcome) -> (Errno, String, Option<String>) {
        match outcome {
            WorkerOutcome::Error {
                errno,
                message,
                detail,
            } => (errno, message, detail),
            WorkerOutcome::PeerClosed => panic!("unexpected outcome"),
        }
    }

    #[test]
    fn replies_keep_only_a_fixed_message_and_errno_while_the_log_gets_the_detail() {
        let detail = "openat2(allow_root, 'alice') failed";
        assert_eq!(
            error_parts(backing_dir_rejected(WorkerOutcome::err(
                Errno::NOENT,
                detail
            ))),
            (
                Errno::PERM,
                "backing directory rejected".to_owned(),
                Some(detail.to_owned())
            )
        );

        let mount_err = MountError::with_detail(
            "fsconfig(CMD_CREATE)",
            Errno::INVAL,
            "overlayfs: failed to resolve '/home/alice/l1'",
        );
        assert_eq!(
            error_parts(overlay_mount_failed(&mount_err)),
            (
                Errno::INVAL,
                "overlay mount failed".to_owned(),
                Some(mount_err.to_string())
            )
        );

        let detail = "peer effective UID is 1001";
        let replaced = WorkerOutcome::err(Errno::PERM, detail).with_message("fixed");
        let want = (Errno::PERM, "fixed".to_owned(), Some(detail.to_owned()));
        assert_eq!(error_parts(replaced), want);
        // Replacing the message again does not lose the original one.
        let replaced = WorkerOutcome::err(Errno::PERM, detail)
            .with_message("other")
            .with_message("fixed");
        assert_eq!(error_parts(replaced), want);
    }

    #[test]
    fn subid_errors_reveal_file_path_and_line_number_only_in_the_log() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("subuid");
        let read = |path: &Path, kind| {
            read_allowed_ranges(path, kind, HostUid(1000), Some("alice"), HostUid(1000))
        };

        let primary_only =
            AllowedRanges::from_ranges(vec![IdRange::single(HostUid(1000)).unwrap()]);
        assert_eq!(read(&file, "subuid").unwrap(), primary_only);

        fs::write(&file, "alice:100000:65536\n").unwrap();
        assert!(read(&file, "subuid").unwrap().contains(HostUid(165_535)));

        fs::write(&file, "bob:1:1\nalice:bad:1\n").unwrap();
        let (errno, message, detail) = error_parts(read(&file, "subuid").unwrap_err());
        assert_eq!(
            (errno, message.as_str()),
            (Errno::PERM, "subuid policy error")
        );
        let detail = detail.unwrap();
        assert!(
            detail.starts_with(&format!("'{}': ", file.display())),
            "{detail}"
        );
        assert!(detail.contains("line 2"), "{detail}");

        // Reading a directory fails.
        let (errno, message, detail) = error_parts(read(tmp.path(), "subgid").unwrap_err());
        assert_eq!(
            (errno, message.as_str()),
            (Errno::ISDIR, "failed to read subgid file")
        );
        let want = format!("failed to read '{}': ", tmp.path().display());
        assert!(detail.unwrap().starts_with(&want));
    }

    #[test]
    fn read_bounded_file_enforces_limit_and_utf8() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("file");
        let read = |content: &[u8]| {
            fs::write(&file, content).unwrap();
            read_bounded_file(&file, 4).map_err(|e| e.kind())
        };
        assert_eq!(read(b""), Ok(String::new()));
        assert_eq!(read(b"abc"), Ok("abc".to_owned()));
        assert_eq!(read(b"abcd"), Ok("abcd".to_owned()));
        assert_eq!(read(b"abcde"), Err(ErrorKind::FileTooLarge));
        assert_eq!(read(b"a\xff"), Err(ErrorKind::InvalidData));

        let kind = |path: &Path| read_bounded_file(path, 4).unwrap_err().kind();
        assert_eq!(kind(&tmp.path().join("missing")), ErrorKind::NotFound);
        // An endless file, whose size is reported as 0.
        assert_eq!(kind(Path::new("/dev/zero")), ErrorKind::FileTooLarge);
    }

    #[test]
    fn subid_file_may_be_at_most_1_mib() {
        const MIB: usize = 1 << 20;
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("subuid");
        // Reads a file of `len` bytes: one entry, then a comment.
        let read = |len: usize| {
            let mut content = "alice:100000:65536\n#".to_owned();
            content.push_str(&"x".repeat(len - content.len()));
            fs::write(&file, content).unwrap();
            read_allowed_ranges(&file, "subuid", HostUid(1000), Some("alice"), HostUid(1000))
        };

        assert!(read(MIB).unwrap().contains(HostUid(100_000)));

        let (errno, message, detail) = error_parts(read(MIB + 1).unwrap_err());
        assert_eq!(
            (errno, message.as_str()),
            (Errno::FBIG, "failed to read subuid file")
        );
        let want = format!(
            "failed to read '{}': file is larger than 1048576 bytes",
            file.display()
        );
        assert_eq!(detail, Some(want));
    }

    #[test]
    fn nsswitch_is_checked_if_either_subid_file_depends_on_it() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("nsswitch.conf");
        let either = [(true, true), (true, false), (false, true)];

        for (check_subuid, check_subgid) in either {
            let check = || check_nsswitch(check_subuid, check_subgid, &file);
            let _ = fs::remove_file(&file);
            assert!(check().is_ok(), "missing file");

            for content in ["", "passwd: sss\n", "subid: files\n", "subid: files sss\n"] {
                fs::write(&file, content).unwrap();
                assert!(check().is_ok(), "{content:?}");
            }
            for content in [
                "subid: sss\n",
                "subid: sss files\n",
                "subid:\n",
                "subid: files\nsubid: files\n",
                "no colon\n",
            ] {
                fs::write(&file, content).unwrap();
                let (errno, message, detail) = error_parts(check().unwrap_err());
                assert_eq!(errno, Errno::PERM, "{content:?}");
                assert_eq!(
                    message,
                    "local subid files are not enabled in nsswitch.conf"
                );
                let detail = detail.unwrap();
                assert!(
                    detail.starts_with(&format!("'{}' ", file.display())),
                    "{detail}"
                );
                assert!(detail.contains("--subuid"), "{detail}");
            }
        }

        // Not read at all if both files were given explicitly.
        fs::write(&file, "subid: sss\n").unwrap();
        assert!(check_nsswitch(false, false, &file).is_ok());
        assert!(check_nsswitch(false, false, tmp.path()).is_ok());
    }

    #[test]
    fn unreadable_nsswitch_rejects_the_request() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("nsswitch.conf");
        let check = |path: &Path, want_errno, want_cause: &str| {
            let (errno, message, detail) =
                error_parts(check_nsswitch(true, true, path).unwrap_err());
            assert_eq!(errno, want_errno);
            assert_eq!(message, "failed to read nsswitch.conf");
            let want = format!("failed to read '{}': {want_cause}", path.display());
            assert!(detail.as_ref().unwrap().starts_with(&want), "{detail:?}");
        };

        // Reading a directory fails.
        check(tmp.path(), Errno::ISDIR, "Is a directory");
        fs::write(&file, b"subid: files\n#\xff").unwrap();
        check(&file, Errno::IO, "invalid utf-8");
        fs::write(&file, "#".repeat(MAX_POLICY_FILE_BYTES + 1)).unwrap();
        check(&file, Errno::FBIG, "file is larger than 1048576 bytes");
        fs::write(&file, "#".repeat(MAX_POLICY_FILE_BYTES)).unwrap();
        assert!(check_nsswitch(true, true, &file).is_ok());
    }

    #[test]
    fn audit_log_line_is_one_line_of_escaped_printable_ascii() {
        assert_eq!(
            format_audit_log_line(Some(HostUid(1000)), Errno::PERM, "layers", "plain text"),
            "idmap-overlayd: request rejected: peer_uid=1000 errno=1 stage=layers \
             detail=\"plain text\""
        );
        assert_eq!(
            format_audit_log_line(None, Errno::INVAL, "recv", ""),
            "idmap-overlayd: request rejected: peer_uid=unknown errno=22 stage=recv detail=\"\""
        );

        let hostile = "a\nb\r\nc\td\0e\x07f\x7fg\x1b[31mred\x1b[0m \u{e9} \u{202e} \" stage=x \\";
        let line = format_audit_log_line(None, Errno::PERM, "s\nt", hostile);
        assert!(line.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{line:?}");
        // The quote is escaped, so the peer cannot make up further fields.
        assert!(
            line.ends_with(
                r#"stage=s\nt detail="a\nb\r\nc\td\u{0}e\u{7}f\u{7f}g\u{1b}[31mred\u{1b}[0m \u{e9} \u{202e} \" stage=x \\""#
            ),
            "{line}"
        );
    }

    #[test]
    fn audit_log_line_is_cut_at_the_maximum_length() {
        let format = |detail: &str| format_audit_log_line(None, Errno::PERM, "layers", detail);
        let room = MAX_AUDIT_LOG_BYTES - format("").len();

        for len in [room - 1, room] {
            let line = format(&"a".repeat(len));
            assert_eq!(line.len(), MAX_AUDIT_LOG_BYTES - (room - len));
            assert!(line.ends_with("a\""), "{line}");
        }
        // The limit applies after escaping, which makes these much longer.
        for detail in [
            "a".repeat(room + 1),
            "\x1b".repeat(room / 6 + 1),
            "\u{1f600}".repeat(room),
            "\n".repeat(100_000),
        ] {
            let line = format(&detail);
            assert_eq!(line.len(), MAX_AUDIT_LOG_BYTES);
            assert!(line.ends_with("..."), "{line}");
            assert!(line.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{line:?}");
        }
    }

    #[test]
    fn verify_peer_namespaces_compares_each_namespace_with_its_own_counterpart() {
        // Only file identities are compared, so directories stand in for namespace files.
        let tmp = TempDir::new().unwrap();
        let ns = |name: &str| {
            let path = tmp.path().join(name);
            fs::create_dir_all(&path).unwrap();
            open_dir_opath(&path).unwrap()
        };
        let peer = |user: &str, mnt: &str| PeerNamespaces {
            user: ns(user),
            mnt: ns(mnt),
        };
        let before = peer("user", "mnt");

        for (after, self_userns, want) in [
            (peer("user", "mnt"), "daemon_user", None),
            // Only the user namespaces are compared with the daemon's.
            (peer("user", "mnt"), "mnt", None),
            (
                peer("other", "mnt"),
                "daemon_user",
                Some(NsBracketError::UserNsChanged),
            ),
            (
                peer("user", "other"),
                "daemon_user",
                Some(NsBracketError::MountNsChanged),
            ),
            (
                peer("user", "mnt"),
                "user",
                Some(NsBracketError::SameUserNsAsDaemon),
            ),
        ] {
            let got = match verify_peer_namespaces(&before, &after, &ns(self_userns)) {
                Ok(()) => None,
                Err(WorkerOutcome::Error { errno, message, .. }) => Some((errno, message)),
                Err(WorkerOutcome::PeerClosed) => panic!("unexpected outcome"),
            };
            assert_eq!(got, want.map(|e| (Errno::PERM, e.to_string())));
        }
    }

    #[test]
    fn check_peer_status_requires_expected_euid_and_capabilities() {
        const PEER: HostUid = HostUid(1000);
        // The name is not UTF-8, and `no_new_privs` must not matter.
        let status = |euid: u32, caps: u64| {
            let mut out = b"Name:\tpod\xff\xfeman\n".to_vec();
            out.extend_from_slice(
                format!("Uid:\t1000\t{euid}\t1000\t1000\nCapEff:\t{caps:016x}\nNoNewPrivs:\t1\n")
                    .as_bytes(),
            );
            out
        };
        let check = |status: &[u8]| match check_peer_status(status, PEER) {
            Ok(caps) => Ok(caps),
            Err(WorkerOutcome::Error { errno, message, .. }) => Err((errno, message)),
            Err(WorkerOutcome::PeerClosed) => panic!("unexpected outcome"),
        };

        for caps in [REQUIRED_PEER_CAPS, u64::MAX] {
            assert_eq!(check(&status(1000, caps)), Ok(caps));
        }

        let (errno, message) = check(&status(1001, u64::MAX)).unwrap_err();
        assert_eq!(errno, Errno::PERM);
        assert_eq!(message, "peer effective UID is 1001, expected 1000");

        // Lacks only `CAP_SYS_ADMIN`.
        let (errno, message) = check(&status(1000, !(1 << 21))).unwrap_err();
        assert_eq!(errno, Errno::PERM);
        assert!(
            message.starts_with("peer lacks required capabilities"),
            "got: {message}"
        );

        let (errno, message) = check(b"Name:\t\xff\nUid:\t1000\t1000\t1000\t1000\n").unwrap_err();
        assert_eq!(errno, Errno::INVAL);
        assert_eq!(
            message,
            "invalid peer status: process status has no 'CapEff:' line"
        );
    }

    #[test]
    fn backing_tree_open_flags_are_exactly_clone_cloexec_empty_path_no_automount() {
        // Literal values from Linux `<linux/mount.h>` and `<linux/fcntl.h>`, except that
        // `OPEN_TREE_CLOEXEC` is `O_CLOEXEC`, which depends on the architecture.
        assert_eq!(
            BACKING_TREE_OPEN_FLAGS.bits(),
            0x1 | OFlags::CLOEXEC.bits() | 0x1000 | 0x800
        );
    }

    #[test]
    fn backing_tree_mount_attrs_are_exactly_idmap_nosuid_nodev_nosymfollow() {
        let want = MountAttrFlags::MOUNT_ATTR_IDMAP
            | MountAttrFlags::MOUNT_ATTR_NOSUID
            | MountAttrFlags::MOUNT_ATTR_NODEV
            | MountAttrFlags::MOUNT_ATTR_NOSYMFOLLOW;
        assert_eq!(BACKING_TREE_MOUNT_ATTRS.bits(), u64::from(want.bits()));
    }

    #[test]
    fn build_validated_layers_splits_readonly_and_readwrite_cleanly() {
        let l1 = RelPath::parse("l1").unwrap();
        let l2 = RelPath::parse("l2").unwrap();
        let up = RelPath::parse("up").unwrap();
        let wk = RelPath::parse("wk").unwrap();

        let ro = build_validated_layers(WireOverlayMode::ReadOnly, 2, vec![l1.clone(), l2.clone()])
            .unwrap();
        assert_eq!(
            ro,
            ValidatedRelativeLayers::ReadOnly {
                lowers: NonEmptyVec::new(vec![l1.clone(), l2.clone()]).unwrap(),
            }
        );

        let rw = build_validated_layers(
            WireOverlayMode::ReadWrite { volatile: true },
            2,
            vec![l1.clone(), l2.clone(), up.clone(), wk.clone()],
        )
        .unwrap();
        assert_eq!(
            rw,
            ValidatedRelativeLayers::ReadWrite {
                lowers: NonEmptyVec::new(vec![l1, l2]).unwrap(),
                upper: up,
                work: wk,
                volatile: true,
            }
        );

        assert!(
            build_validated_layers(WireOverlayMode::ReadOnly, 2, vec![RelPath::dot()]).is_err()
        );
        assert!(
            build_validated_layers(
                WireOverlayMode::ReadWrite { volatile: false },
                1,
                vec![RelPath::dot(), RelPath::dot()]
            )
            .is_err()
        );
    }

    /// Returns ranges covering only the current user, or `None` as root (ID 0 is never allowed).
    fn own_allowed_ranges() -> Option<(AllowedRanges<HostUid>, AllowedRanges<HostGid>)> {
        let (uid, gid) = (getuid(), getgid());
        if uid.is_root() || gid.is_root() {
            return None;
        }
        let uid = HostUid(uid.as_raw());
        let gid = HostGid(gid.as_raw());
        Some((
            parse_subid_ranges(uid, None, uid, "").unwrap(),
            parse_subid_ranges(uid, None, gid, "").unwrap(),
        ))
    }

    fn read_only_request(n_lowers: u16) -> MountRequestWire {
        request(WireOverlayMode::ReadOnly, n_lowers)
    }

    fn request(mode: WireOverlayMode, n_lowers: u16) -> MountRequestWire {
        let idmaps = IdmapSpec::new(
            vec![PodmanMapExtent::new(ContainerUid(0), PauseUid(1), 1).unwrap()],
            vec![],
        )
        .unwrap();
        MountRequestWire::new(mode, n_lowers, idmaps).unwrap()
    }

    const PEER_MNT_NS_ID: u64 = 7;
    const EXT4_MAGIC: u64 = 0xEF53;
    const FUSE_MAGIC: u64 = 0x6573_5546;

    /// Opens `path` as the only `--allow-root`, whatever filesystem it is on.
    fn open_allow_root(path: &Path) -> Vec<AllowRoot> {
        open_allow_roots_with(&[path.to_path_buf()], |_| Ok(EXT4_MAGIC)).unwrap()
    }

    /// The peer's mount namespace and the worker's own.
    struct FakeMountInspector {
        /// Mounts by mount namespace ID and mount ID.
        mounts: HashMap<(u64, u64), MountSummary>,
        /// The mount that each mount is attached to. Those without one are roots.
        parents: HashMap<(u64, u64), u64>,
        /// Mounts that appear only after mounts have been listed.
        unlisted: HashSet<u64>,
        /// Mounts whose descendants cannot be listed.
        list_errors: HashMap<(u64, u64), Errno>,
        mnt_ids: RefCell<HashMap<RawFd, rustix::io::Result<u64>>>,
        /// The mount of every FD without an entry in `mnt_ids`: those the worker opened itself.
        opened_mnt_id: u64,
        /// Mount namespace ID and mount ID of every call to `list_descendant_mounts`.
        list_calls: RefCell<Vec<(u64, u64)>>,
    }

    impl FakeMountInspector {
        const PEER_MNT_ID: u64 = 100;
        const ALLOW_ROOT_MNT_ID: u64 = 200;

        /// Creates an inspector whose peer namespace has only a root mount with `sb_magic`, which
        /// `peer_fds` are on.
        fn new(sb_magic: u64, peer_fds: &[OwnedFd]) -> Self {
            let mut fake = Self {
                mounts: HashMap::new(),
                parents: HashMap::new(),
                unlisted: HashSet::new(),
                list_errors: HashMap::new(),
                mnt_ids: RefCell::new(HashMap::new()),
                opened_mnt_id: Self::ALLOW_ROOT_MNT_ID,
                list_calls: RefCell::new(Vec::new()),
            }
            .with_mount(PEER_MNT_NS_ID, Self::PEER_MNT_ID, sb_magic, "/");
            for fd in peer_fds {
                fake = fake.with_mnt_id(fd, Ok(Self::PEER_MNT_ID));
            }
            fake
        }

        /// Adds the mount that `root` is on, as the root mount of the worker's namespace.
        fn with_allow_root(self, root: &AllowRoot, sb_magic: u64) -> Self {
            self.with_mnt_id(&root.fd, Ok(Self::ALLOW_ROOT_MNT_ID))
                .with_mount(
                    SELF_MNT_NS_ID,
                    Self::ALLOW_ROOT_MNT_ID,
                    sb_magic,
                    &root.path,
                )
        }

        /// Adds a mount, attached to the root mount of its namespace unless it is that mount.
        fn with_mount(
            mut self,
            mnt_ns_id: u64,
            mnt_id: u64,
            sb_magic: u64,
            mnt_point: impl Into<PathBuf>,
        ) -> Self {
            let mount = MountSummary {
                mnt_id,
                sb_magic,
                is_read_only: false,
                is_noexec: false,
                is_nosymfollow: false,
                mnt_point: mnt_point.into(),
            };
            self.mounts.insert((mnt_ns_id, mnt_id), mount);
            let root = match mnt_ns_id {
                SELF_MNT_NS_ID => Self::ALLOW_ROOT_MNT_ID,
                _ => Self::PEER_MNT_ID,
            };
            if mnt_id != root {
                self.parents.insert((mnt_ns_id, mnt_id), root);
            }
            self
        }

        fn with_read_only(mut self, mnt_ns_id: u64, mnt_id: u64) -> Self {
            self.mounts
                .get_mut(&(mnt_ns_id, mnt_id))
                .unwrap()
                .is_read_only = true;
            self
        }

        fn with_restrictions(
            mut self,
            mnt_ns_id: u64,
            mnt_id: u64,
            restrictions: PropagatedMountFlags,
        ) -> Self {
            let mount = self.mounts.get_mut(&(mnt_ns_id, mnt_id)).unwrap();
            mount.is_noexec = restrictions.noexec;
            mount.is_nosymfollow = restrictions.nosymfollow;
            self
        }

        fn with_unlisted(mut self, mnt_id: u64) -> Self {
            self.unlisted.insert(mnt_id);
            self
        }

        fn with_list_error(mut self, mnt_ns_id: u64, mnt_id: u64, errno: Errno) -> Self {
            self.list_errors.insert((mnt_ns_id, mnt_id), errno);
            self
        }

        fn with_opened_mnt_id(mut self, mnt_id: u64) -> Self {
            self.opened_mnt_id = mnt_id;
            self
        }

        fn with_mnt_id(self, fd: &OwnedFd, mnt_id: rustix::io::Result<u64>) -> Self {
            self.set_mnt_id(fd, mnt_id);
            self
        }

        fn set_mnt_id(&self, fd: &OwnedFd, mnt_id: rustix::io::Result<u64>) {
            self.mnt_ids.borrow_mut().insert(fd.as_raw_fd(), mnt_id);
        }

        fn is_beneath(&self, mnt_ns_id: u64, mnt_id: u64, ancestor: u64) -> bool {
            let parent = |id: &u64| self.parents.get(&(mnt_ns_id, *id)).copied();
            std::iter::successors(parent(&mnt_id), parent).any(|id| id == ancestor)
        }
    }

    impl MountInspector for FakeMountInspector {
        fn mnt_id_unique(&self, fd: BorrowedFd<'_>) -> rustix::io::Result<u64> {
            self.mnt_ids
                .borrow()
                .get(&fd.as_raw_fd())
                .copied()
                .unwrap_or(Ok(self.opened_mnt_id))
        }

        fn stat_mount(&self, mnt_id: u64, mnt_ns_id: u64) -> rustix::io::Result<MountSummary> {
            self.mounts
                .get(&(mnt_ns_id, mnt_id))
                .cloned()
                .ok_or(Errno::NOENT)
        }

        fn list_descendant_mounts(
            &self,
            mnt_id: u64,
            mnt_ns_id: u64,
        ) -> rustix::io::Result<Vec<MountSummary>> {
            self.list_calls.borrow_mut().push((mnt_ns_id, mnt_id));
            self.stat_mount(mnt_id, mnt_ns_id)?;
            if let Some(errno) = self.list_errors.get(&(mnt_ns_id, mnt_id)) {
                return Err(*errno);
            }
            Ok(self
                .mounts
                .iter()
                .filter(|((ns, id), _)| {
                    *ns == mnt_ns_id
                        && self.is_beneath(*ns, *id, mnt_id)
                        && !self.unlisted.contains(id)
                })
                .map(|(_, mount)| mount.clone())
                .collect())
        }
    }

    #[test]
    fn check_backing_filesystems_enforces_allowlist() {
        let fds = [open_dir_opath("/").unwrap()];
        let check = |magic| {
            check_backing_filesystems(&fds, PEER_MNT_NS_ID, &FakeMountInspector::new(magic, &fds))
        };

        // ext4, xfs, btrfs, tmpfs, and zfs.
        for magic in [
            EXT4_MAGIC,
            0x5846_5342,
            0x9123_683E,
            0x0102_1994,
            0x2FC1_2FC1,
        ] {
            assert!(check(magic).is_ok(), "magic {magic:#x}");
        }
        // FUSE, overlayfs, and an unknown filesystem.
        for (magic, hex) in [
            (FUSE_MAGIC, "0x65735546"),
            (0x794C_7630, "0x794c7630"),
            (0xDEAD_BEEF, "0xdeadbeef"),
        ] {
            let Err(WorkerOutcome::Error { errno, message, .. }) = check(magic) else {
                panic!("magic {magic:#x} must be rejected");
            };
            assert_eq!(errno, Errno::PERM);
            assert_eq!(
                message,
                format!("backing fd 0: filesystem is not allowed (magic {hex})")
            );
        }
    }

    #[test]
    fn every_backing_mount_is_checked_before_any_backing_fd_is_accessed() {
        let Some((allowed_u, allowed_g)) = own_allowed_ranges() else {
            return;
        };
        let tmp = TempDir::new().unwrap();
        let allow_roots = open_allow_root(tmp.path());
        // `fstat` would reject FD 0 with `ENOTDIR`, so any other error came before it.
        let file = tmp.path().join("file");
        fs::write(&file, b"").unwrap();
        let fds = [
            fs::File::open(&file).unwrap().into(),
            open_dir_opath(tmp.path()).unwrap(),
        ];
        let fake = || FakeMountInspector::new(EXT4_MAGIC, &fds);

        for (inspector, want_errno, want_message) in [
            (
                fake()
                    .with_mount(PEER_MNT_NS_ID, 101, FUSE_MAGIC, "/fuse")
                    .with_mnt_id(&fds[1], Ok(101)),
                Errno::PERM,
                "backing fd 1: filesystem is not allowed",
            ),
            (
                fake().with_mnt_id(&fds[1], Err(Errno::NOSYS)),
                Errno::NOSYS,
                "get mount ID of backing fd 1 failed",
            ),
            // The mount is detached or in another namespace.
            (
                fake().with_mnt_id(&fds[1], Ok(999)),
                Errno::NOENT,
                "statmount on backing fd 1 failed",
            ),
            // Control: once all mounts pass, FD 0 is accessed.
            (fake(), Errno::NOTDIR, "backing fd 0 is not a directory"),
        ] {
            match validate_and_prepare_layers_with(
                &read_only_request(2),
                &fds,
                &allow_roots,
                &allowed_u,
                &allowed_g,
                PEER_MNT_NS_ID,
                &inspector,
            ) {
                Err(WorkerOutcome::Error { errno, message, .. }) => {
                    assert_eq!(errno, want_errno, "got: {message}");
                    assert!(message.starts_with(want_message), "got: {message}");
                }
                other => panic!("expected {want_errno:?} error, got: {other:?}"),
            }
        }
    }

    #[test]
    fn upper_and_work_must_share_one_writable_mount_in_the_peer_namespace() {
        // All on the same filesystem, so that only the peer's mounts differ.
        const RW: u64 = FakeMountInspector::PEER_MNT_ID;
        const RO: u64 = 101;
        const OTHER_RW: u64 = 102;
        const READ_WRITE: WireOverlayMode = WireOverlayMode::ReadWrite { volatile: false };

        let Some((allowed_u, allowed_g)) = own_allowed_ranges() else {
            return;
        };
        let tmp = TempDir::new().unwrap();
        for name in ["d0", "d1", "d2"] {
            fs::create_dir(tmp.path().join(name)).unwrap();
        }
        let file = tmp.path().join("file");
        fs::write(&file, b"").unwrap();
        let allow_roots = open_allow_root(tmp.path());

        // Requests the layers `fds`, each on the mount with the corresponding ID in the peer's
        // namespace.
        let run = |mode, fds: &[OwnedFd], mnt_ids: &[u64]| {
            let n_lowers = match mode {
                WireOverlayMode::ReadOnly => fds.len(),
                WireOverlayMode::ReadWrite { .. } => fds.len() - 2,
            };
            let mut inspector = FakeMountInspector::new(EXT4_MAGIC, fds)
                .with_allow_root(&allow_roots[0], EXT4_MAGIC)
                .with_mount(PEER_MNT_NS_ID, RO, EXT4_MAGIC, "/ro")
                .with_read_only(PEER_MNT_NS_ID, RO)
                .with_mount(PEER_MNT_NS_ID, OTHER_RW, EXT4_MAGIC, "/other");
            assert_eq!(fds.len(), mnt_ids.len());
            for (fd, mnt_id) in fds.iter().zip(mnt_ids) {
                inspector = inspector.with_mnt_id(fd, Ok(*mnt_id));
            }
            match validate_and_prepare_layers_with(
                &request(mode, u16::try_from(n_lowers).unwrap()),
                fds,
                &allow_roots,
                &allowed_u,
                &allowed_g,
                PEER_MNT_NS_ID,
                &inspector,
            ) {
                Ok(_) => Ok(()),
                Err(WorkerOutcome::Error { errno, message, .. }) => Err((errno, message)),
                Err(WorkerOutcome::PeerClosed) => panic!("unexpected outcome"),
            }
        };
        let open_dirs =
            || ["d0", "d1", "d2"].map(|name| open_dir_opath(tmp.path().join(name)).unwrap());

        // `fstat` would reject a file as the lowerdir, so these errors came before it.
        let mut fds = open_dirs();
        fds[0] = fs::File::open(&file).unwrap().into();
        for (mnt_ids, want_errno, want) in [
            (
                [RW, RO, RW],
                Errno::ROFS,
                MountPolicyError::ReadOnlyUpperOrWork,
            ),
            (
                [RW, RW, RO],
                Errno::ROFS,
                MountPolicyError::ReadOnlyUpperOrWork,
            ),
            (
                [RW, RW, OTHER_RW],
                Errno::XDEV,
                MountPolicyError::SplitUpperAndWork,
            ),
        ] {
            assert_eq!(
                run(READ_WRITE, &fds, &mnt_ids),
                Err((want_errno, format!("peer mounts: {want}"))),
                "{mnt_ids:?}"
            );
        }

        // Lowerdirs may be read-only and on any mount, wherever they are in the request.
        let fds = open_dirs();
        assert_eq!(run(READ_WRITE, &fds, &[RO, RW, RW]), Ok(()));
        assert_eq!(run(READ_WRITE, &fds, &[OTHER_RW, RW, RW]), Ok(()));
        assert_eq!(run(WireOverlayMode::ReadOnly, &fds[..1], &[RO]), Ok(()));
        for mnt_ids in [[RW, RO, RW], [RW, RW, RO], [RW, RW, OTHER_RW]] {
            assert_eq!(
                run(WireOverlayMode::ReadOnly, &fds, &mnt_ids),
                Ok(()),
                "{mnt_ids:?}"
            );
        }
    }

    const ZFS_MAGIC: u64 = 0x2FC1_2FC1;
    const OVERLAYFS_MAGIC: u64 = 0x794C_7630;

    /// A read-write request whose layers are all in the directory `store` beneath the allow-root,
    /// which is their `common_base`. `store/other` is next to all layers.
    struct SubmountFixture {
        _tmp: TempDir,
        allow_roots: Vec<AllowRoot>,
        allowed_u: AllowedRanges<HostUid>,
        allowed_g: AllowedRanges<HostGid>,
        store: PathBuf,
        /// `store/l1/diff` as `lowerdir`, then `store/ctr/diff` and `store/ctr/work`.
        fds: [OwnedFd; 3],
    }

    impl SubmountFixture {
        /// Returns `None` as root, like [`own_allowed_ranges`].
        fn new() -> Option<Self> {
            let (allowed_u, allowed_g) = own_allowed_ranges()?;
            let tmp = TempDir::new().unwrap();
            let allow_roots = open_allow_root(tmp.path());
            let store = allow_roots[0].path.join("store");
            let fds = ["l1/diff", "ctr/diff", "ctr/work"].map(|name| {
                let dir = store.join(name);
                fs::create_dir_all(&dir).unwrap();
                open_dir_opath(&dir).unwrap()
            });
            Some(Self {
                _tmp: tmp,
                allow_roots,
                allowed_u,
                allowed_g,
                store,
                fds,
            })
        }

        /// Returns an inspector without any submounts.
        fn inspector(&self) -> FakeMountInspector {
            FakeMountInspector::new(EXT4_MAGIC, &self.fds)
                .with_allow_root(&self.allow_roots[0], EXT4_MAGIC)
        }

        fn run(
            &self,
            inspector: &FakeMountInspector,
        ) -> Result<PropagatedMountFlags, (Errno, String)> {
            match validate_and_prepare_layers_with(
                &request(WireOverlayMode::ReadWrite { volatile: false }, 1),
                &self.fds,
                &self.allow_roots,
                &self.allowed_u,
                &self.allowed_g,
                PEER_MNT_NS_ID,
                inspector,
            ) {
                Ok(prepared) => Ok(prepared.propagated_flags),
                Err(WorkerOutcome::Error { errno, message, .. }) => Err((errno, message)),
                Err(WorkerOutcome::PeerClosed) => panic!("unexpected outcome"),
            }
        }
    }

    #[test]
    fn mounts_that_hide_no_layer_are_accepted() {
        const PEER_ROOT: u64 = FakeMountInspector::PEER_MNT_ID;
        const ALLOW_ROOT: u64 = FakeMountInspector::ALLOW_ROOT_MNT_ID;
        const EXTRA: u64 = 300;
        let Some(fixture) = SubmountFixture::new() else {
            return;
        };
        let store = &fixture.store;
        let [lower, upper, work] = &fixture.fds;
        let with_peer_mount = |magic, mnt_point: PathBuf| {
            fixture
                .inspector()
                .with_mount(PEER_MNT_NS_ID, EXTRA, magic, mnt_point)
        };

        for (name, inspector, want_list_calls) in [
            (
                "Podman's bind mount of the store onto itself, which all layers are on",
                with_peer_mount(EXT4_MAGIC, store.clone())
                    .with_mnt_id(lower, Ok(EXTRA))
                    .with_mnt_id(upper, Ok(EXTRA))
                    .with_mnt_id(work, Ok(EXTRA)),
                vec![(SELF_MNT_NS_ID, ALLOW_ROOT), (PEER_MNT_NS_ID, EXTRA)],
            ),
            (
                "a lowerdir on its own mount, beneath the mount of the other layers",
                with_peer_mount(EXT4_MAGIC, store.join("l1/diff")).with_mnt_id(lower, Ok(EXTRA)),
                vec![
                    (SELF_MNT_NS_ID, ALLOW_ROOT),
                    (PEER_MNT_NS_ID, PEER_ROOT),
                    (PEER_MNT_NS_ID, EXTRA),
                ],
            ),
            (
                "the overlay of another container",
                with_peer_mount(OVERLAYFS_MAGIC, store.join("other/merged")),
                vec![(SELF_MNT_NS_ID, ALLOW_ROOT), (PEER_MNT_NS_ID, PEER_ROOT)],
            ),
            (
                "a mount outside common_base",
                with_peer_mount(FUSE_MAGIC, store.with_file_name("elsewhere")),
                vec![(SELF_MNT_NS_ID, ALLOW_ROOT), (PEER_MNT_NS_ID, PEER_ROOT)],
            ),
            (
                // Listing from the allow-root's mount instead would include this one.
                "a filesystem mounted at common_base, which the daemon opened",
                fixture
                    .inspector()
                    .with_mount(SELF_MNT_NS_ID, EXTRA, ZFS_MAGIC, store)
                    .with_opened_mnt_id(EXTRA),
                vec![(SELF_MNT_NS_ID, EXTRA), (PEER_MNT_NS_ID, PEER_ROOT)],
            ),
        ] {
            assert_eq!(
                fixture.run(&inspector),
                Ok(PropagatedMountFlags::default()),
                "{name}"
            );
            assert_eq!(*inspector.list_calls.borrow(), want_list_calls, "{name}");
        }
    }

    #[test]
    fn mounts_that_may_hide_part_of_a_layer_are_rejected_in_both_namespaces() {
        const EXTRA: u64 = 300;
        let Some(fixture) = SubmountFixture::new() else {
            return;
        };
        let store = &fixture.store;

        for (mnt_ns_id, magic, mnt_point) in [
            // On `common_base`, between it and a layer, on a layer, and beneath a layer.
            (PEER_MNT_NS_ID, OVERLAYFS_MAGIC, store.clone()),
            (PEER_MNT_NS_ID, OVERLAYFS_MAGIC, store.join("ctr")),
            (PEER_MNT_NS_ID, OVERLAYFS_MAGIC, store.join("l1/diff")),
            (PEER_MNT_NS_ID, OVERLAYFS_MAGIC, store.join("l1/diff/etc")),
            // Next to all layers, but not an overlay.
            (PEER_MNT_NS_ID, EXT4_MAGIC, store.join("other")),
            // In the daemon's namespace, even an overlay next to all layers is rejected.
            (SELF_MNT_NS_ID, EXT4_MAGIC, store.clone()),
            (SELF_MNT_NS_ID, OVERLAYFS_MAGIC, store.join("other/merged")),
        ] {
            let want = match mnt_ns_id {
                SELF_MNT_NS_ID => {
                    "common_base has a mount on or beneath it in the daemon's mount namespace"
                }
                _ => "a mount in the peer's mount namespace hides part of common_base",
            };
            let inspector =
                fixture
                    .inspector()
                    .with_mount(mnt_ns_id, EXTRA, magic, mnt_point.clone());
            assert_eq!(
                fixture.run(&inspector),
                Err((Errno::PERM, want.to_owned())),
                "{magic:#x} at {mnt_point:?} in namespace {mnt_ns_id}"
            );
        }
    }

    #[test]
    fn noexec_and_nosymfollow_of_any_layer_mount_are_propagated() {
        const LOWER_MNT_ID: u64 = 300;
        let Some(fixture) = SubmountFixture::new() else {
            return;
        };
        for noexec in [false, true] {
            for nosymfollow in [false, true] {
                // One restriction is on the mount of the lowerdir, and the other on the mount of
                // upperdir and workdir.
                let inspector = fixture
                    .inspector()
                    .with_mount(
                        PEER_MNT_NS_ID,
                        LOWER_MNT_ID,
                        EXT4_MAGIC,
                        fixture.store.join("l1/diff"),
                    )
                    .with_mnt_id(&fixture.fds[0], Ok(LOWER_MNT_ID))
                    .with_restrictions(
                        PEER_MNT_NS_ID,
                        LOWER_MNT_ID,
                        PropagatedMountFlags {
                            noexec,
                            nosymfollow: false,
                        },
                    )
                    .with_restrictions(
                        PEER_MNT_NS_ID,
                        FakeMountInspector::PEER_MNT_ID,
                        PropagatedMountFlags {
                            noexec: false,
                            nosymfollow,
                        },
                    );
                assert_eq!(
                    fixture.run(&inspector),
                    Ok(PropagatedMountFlags {
                        noexec,
                        nosymfollow,
                    })
                );
            }
        }
    }

    #[test]
    fn failure_to_list_submounts_rejects_the_request() {
        let Some(fixture) = SubmountFixture::new() else {
            return;
        };
        for (mnt_ns_id, mnt_id, want) in [
            (
                SELF_MNT_NS_ID,
                FakeMountInspector::ALLOW_ROOT_MNT_ID,
                "listmount on common_base failed",
            ),
            (
                PEER_MNT_NS_ID,
                FakeMountInspector::PEER_MNT_ID,
                "listmount on peer layer failed",
            ),
        ] {
            let inspector = fixture
                .inspector()
                .with_list_error(mnt_ns_id, mnt_id, Errno::TOOBIG);
            let (errno, message) = fixture.run(&inspector).unwrap_err();
            assert_eq!(errno, Errno::TOOBIG);
            assert!(message.starts_with(want), "got: {message}");
        }
    }

    /// Result of [`run_open_common_base`]: the identity of the opened directory, or the error.
    type OpenedBase = Result<(u64, u64), (Errno, String)>;

    /// Opens `rel_base` beneath `root`. If `crossing` is a path component and a mount ID, pretends
    /// that this mount is attached at that component.
    ///
    /// Also returns every path passed to `open_dir`, with its `no_xdev` argument.
    fn run_open_common_base(
        root: &AllowRoot,
        rel_base: &str,
        inspector: &FakeMountInspector,
        crossing: Option<(&str, u64)>,
    ) -> (OpenedBase, Vec<(String, bool)>) {
        let rel_base = RelPath::parse(rel_base).unwrap();
        let mut opened = Vec::new();
        let result = open_common_base(
            root,
            &rel_base.join_under(&root.path),
            &rel_base,
            inspector,
            |dir, path, no_xdev| {
                opened.push((path.to_owned(), no_xdev));
                let crossed = crossing.filter(|(name, _)| path.split('/').any(|c| c == *name));
                if crossed.is_some() && no_xdev {
                    return Err(Errno::XDEV);
                }
                let fd = openat2_dir_beneath_raw(dir, path, no_xdev)?;
                if let Some((_, mnt_id)) = crossed {
                    inspector.set_mnt_id(&fd, Ok(mnt_id));
                }
                Ok(fd)
            },
        );
        let result = match result {
            Ok(fd) => {
                let st = fstat(&fd).unwrap();
                Ok((st.st_dev, st.st_ino))
            }
            Err(WorkerOutcome::Error { errno, message, .. }) => Err((errno, message)),
            Err(WorkerOutcome::PeerClosed) => panic!("unexpected outcome"),
        };
        (result, opened)
    }

    fn open_root_with_nested_dirs(tmp: &TempDir) -> AllowRoot {
        fs::create_dir_all(tmp.path().join("a/b")).unwrap();
        std::os::unix::fs::symlink("a", tmp.path().join("link")).unwrap();
        open_allow_root(tmp.path()).remove(0)
    }

    fn dir_identity(path: &Path) -> (u64, u64) {
        let st = fstat(open_dir_opath(path).unwrap()).unwrap();
        (st.st_dev, st.st_ino)
    }

    #[test]
    fn open_common_base_rejects_allow_root_on_disallowed_filesystem_before_any_lookup() {
        let tmp = TempDir::new().unwrap();
        let root = open_root_with_nested_dirs(&tmp);
        const AUTOFS_MAGIC: u64 = 0x0187;
        for (magic, hex) in [(FUSE_MAGIC, "0x65735546"), (AUTOFS_MAGIC, "0x187")] {
            // The peer's mount is allowed, so only the allow-root's own mount can be at fault.
            let inspector = FakeMountInspector::new(EXT4_MAGIC, &[]).with_allow_root(&root, magic);
            let (result, opened) = run_open_common_base(&root, "a/b", &inspector, None);
            let want = format!("allow-root: filesystem is not allowed (magic {hex})");
            assert_eq!(result, Err((Errno::PERM, want)));
            assert_eq!(opened, []);
        }
    }

    #[test]
    fn open_common_base_uses_one_lookup_and_never_retries_unless_a_mount_is_in_the_way() {
        let tmp = TempDir::new().unwrap();
        let root = open_root_with_nested_dirs(&tmp);
        let inspector = FakeMountInspector::new(EXT4_MAGIC, &[]).with_allow_root(&root, EXT4_MAGIC);

        for (rel, want) in [
            ("a/b", Ok(dir_identity(&root.path.join("a/b")))),
            (".", Ok(dir_identity(&root.path))),
            ("a/missing", Err(Errno::NOENT)),
            ("link/b", Err(Errno::LOOP)),
        ] {
            let (result, opened) = run_open_common_base(&root, rel, &inspector, None);
            assert_eq!(result.map_err(|(errno, _)| errno), want, "{rel}");
            assert_eq!(opened, [(rel.to_owned(), true)]);
        }
    }

    #[test]
    fn open_common_base_checks_every_mount_it_crosses() {
        const CROSSED_MNT_ID: u64 = 201;
        let tmp = TempDir::new().unwrap();
        let root = open_root_with_nested_dirs(&tmp);
        // Returns an inspector with a mount at `at`, which the path to `common_base` crosses.
        let with_crossed = |at: &str, magic: u64| {
            FakeMountInspector::new(EXT4_MAGIC, &[])
                .with_allow_root(&root, EXT4_MAGIC)
                .with_mount(SELF_MNT_NS_ID, CROSSED_MNT_ID, magic, root.path.join(at))
        };
        let run = |rel: &str, crossing: &str, inspector: &FakeMountInspector| {
            run_open_common_base(&root, rel, inspector, Some((crossing, CROSSED_MNT_ID)))
        };
        let calls = |calls: &[(&str, bool)]| -> Vec<(String, bool)> {
            calls.iter().map(|(p, x)| ((*p).to_owned(), *x)).collect()
        };

        // A listed FUSE mount is never entered.
        let (result, opened) = run("a/b", "a", &with_crossed("a", FUSE_MAGIC));
        let want = "path to common_base: filesystem is not allowed (magic 0x65735546)";
        assert_eq!(result, Err((Errno::PERM, want.to_owned())));
        assert_eq!(opened, calls(&[("a/b", true)]));

        // One mounted after the listing is noticed before looking up `b` on it.
        let raced = with_crossed("a", FUSE_MAGIC).with_unlisted(CROSSED_MNT_ID);
        let (result, opened) = run("a/b", "a", &raced);
        let want = "mount on the path to common_base: filesystem is not allowed (magic 0x65735546)";
        assert_eq!(result, Err((Errno::PERM, want.to_owned())));
        assert_eq!(opened, calls(&[("a/b", true), ("a", true), ("a", false)]));

        // An allowed mount is entered, and only at the component where it is attached.
        let (result, opened) = run("a/b", "a", &with_crossed("a", ZFS_MAGIC));
        assert_eq!(result, Ok(dir_identity(&root.path.join("a/b"))));
        assert_eq!(
            opened,
            calls(&[("a/b", true), ("a", true), ("a", false), ("b", true)])
        );

        // An error past the crossing is reported as is.
        let (result, opened) = run("a/missing", "a", &with_crossed("a", ZFS_MAGIC));
        assert_eq!(result.map_err(|(errno, _)| errno), Err(Errno::NOENT));
        assert_eq!(opened.last(), Some(&("missing".to_owned(), true)));

        // The allow-root itself is `common_base`.
        let (result, opened) = run(".", ".", &with_crossed("", ZFS_MAGIC));
        assert_eq!(result, Ok(dir_identity(&root.path)));
        assert_eq!(opened, calls(&[(".", true), (".", true), (".", false)]));
    }

    #[test]
    fn worker_rejects_non_dir_unlinked_dir_and_outside_allow_root_backing_fds() {
        let Some((allowed_u, allowed_g)) = own_allowed_ranges() else {
            return;
        };
        let req = read_only_request(1);

        let tmp = TempDir::new().unwrap();
        let allowed_dir = tmp.path().join("allowed");
        let outside_dir = tmp.path().join("allowed2");
        let unlinked_dir = tmp.path().join("allowed/ephemeral");
        let regular_file = tmp.path().join("allowed/file.txt");
        fs::create_dir_all(&unlinked_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        fs::write(&regular_file, b"not-a-dir").unwrap();
        let allow_roots = open_allow_root(&allowed_dir);

        let assert_rejected = |fd: OwnedFd, want_errno: Errno, want_message: &str| {
            let fds = [fd];
            let inspector = FakeMountInspector::new(EXT4_MAGIC, &fds)
                .with_allow_root(&allow_roots[0], EXT4_MAGIC);
            match validate_and_prepare_layers_with(
                &req,
                &fds,
                &allow_roots,
                &allowed_u,
                &allowed_g,
                PEER_MNT_NS_ID,
                &inspector,
            ) {
                Err(WorkerOutcome::Error { errno, message, .. }) => {
                    assert_eq!(errno, want_errno, "got: {message}");
                    assert!(message.contains(want_message), "got: {message}");
                }
                other => panic!("expected {want_errno:?} error, got: {other:?}"),
            }
        };

        // 1. Regular file FD -> ENOTDIR
        let reg_fd = openat(
            CWD,
            &regular_file,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert_rejected(reg_fd, Errno::NOTDIR, "not a directory");

        // 2. Unlinked directory FD (st_nlink == 0) -> EINVAL
        let unlinked_fd = open_dir_opath(&unlinked_dir).unwrap();
        fs::remove_dir(&unlinked_dir).unwrap();
        assert_rejected(unlinked_fd, Errno::INVAL, "unlinked");

        // 3. Directory outside `--allow-root` (sibling prefix `allowed2` vs `allowed`) -> EPERM
        let outside_fd = open_dir_opath(&outside_dir).unwrap();
        assert_rejected(outside_fd, Errno::PERM, "allow-root");
    }

    #[test]
    fn validate_and_prepare_layers_pins_common_base_and_returns_relative_layers() {
        let Some((allowed_u, allowed_g)) = own_allowed_ranges() else {
            return;
        };
        let tmp = TempDir::new().unwrap();
        let base = tmp.path().join("store");
        fs::create_dir_all(base.join("l1")).unwrap();
        fs::create_dir_all(base.join("l2/diff")).unwrap();
        let allow_roots = open_allow_root(tmp.path());
        let fds = ["l1", "l2/diff"].map(|rel| open_dir_opath(base.join(rel)).unwrap());

        let PreparedLayers {
            base_fd, layers, ..
        } = validate_and_prepare_layers_with(
            &read_only_request(2),
            &fds,
            &allow_roots,
            &allowed_u,
            &allowed_g,
            PEER_MNT_NS_ID,
            &FakeMountInspector::new(EXT4_MAGIC, &fds).with_allow_root(&allow_roots[0], EXT4_MAGIC),
        )
        .unwrap();

        let got = fstat(&base_fd).unwrap();
        assert_eq!((got.st_dev, got.st_ino), dir_identity(&base));
        let lowers = ["l1", "l2/diff"].map(|rel| RelPath::parse(rel).unwrap());
        assert_eq!(
            layers,
            ValidatedRelativeLayers::ReadOnly {
                lowers: NonEmptyVec::new(lowers.to_vec()).unwrap(),
            }
        );
    }
}
