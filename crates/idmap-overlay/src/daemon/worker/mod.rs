//! Disposable per-connection worker implementing peer authentication, `/etc/sub{u,g}id`
//! authorization, `openat2` backing-directory verification, `MOUNT_ATTR_IDMAP` creation,
//! privileged-FD scrubbing, and `LayerConfigBackend` delegation.

mod auth;
mod layers;

use std::fmt;
use std::io::{self, ErrorKind, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use idmap_overlay_core::compose::{ComposeError, choose_worker_pause_id, compose_idmap};
use idmap_overlay_core::ids::HostUid;
use idmap_overlay_core::mount_policy::MountPolicyError;
use idmap_overlay_core::options::MAX_LOWERS;
use idmap_overlay_core::path_policy::PathPolicyError;
use idmap_overlay_core::proto::{MAX_REQUEST_WIRE_BYTES, MountRequestWire, MountResponseWire};
use rustix::io::Errno;

use crate::backend::{LayerConfigBackend, MountError, WorkerPauseCreds};
use crate::daemon::supervisor::WorkerHandler;
use crate::daemon::{AllowRoot, SUID_DUMPABLE_PATH, StartupError, check_suid_dumpable_at};
use crate::sys::mount::{AtFlags, mount_setattr_idmap, open_tree};
use crate::sys::ns::{create_mapping_userns, lookup_username_by_uid_isolated, set_dumpable};
use crate::sys::sock::{
    SockRecvError, peer_cred, recv_with_fds, send_with_fds, set_socket_timeouts,
};

use auth::{NSSWITCH_PATH, authenticate_peer, check_nsswitch, read_allowed_ranges};
use layers::{
    BACKING_TREE_MOUNT_ATTRS, BACKING_TREE_OPEN_FLAGS, KernelMountInspector, PreparedLayers,
    validate_and_prepare_layers_with,
};

/// Mount namespace ID that stands for the calling process's own mount namespace.
pub(super) const SELF_MNT_NS_ID: u64 = 0;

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
mod tests;
