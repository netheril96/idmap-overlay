//! Peer authentication, and reading of the subordinate ID ranges the peer may use.

use std::fs;
use std::io::{self, ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::path::Path;

use idmap_overlay_core::ids::{HostGid, HostId, HostUid, PauseGid, PauseUid};
use idmap_overlay_core::proc_map::{UserNsMap, parse_proc_idmap};
use idmap_overlay_core::proc_status::{parse_proc_status, verify_ns_bracket, verify_peer_status};
use idmap_overlay_core::subid::{AllowedRanges, nsswitch_allows_subid_files, parse_subid_ranges};
use rustix::fs::{CWD, Mode, OFlags, fstat, openat};
use rustix::io::Errno;

use super::{WorkerOutcome, io_err_to_errno};
use crate::sys::ns::{get_mntns_id, pidfd_get_mnt_ns, pidfd_get_user_ns};
use crate::sys::sock::{peer_cred, peer_pidfd, pidfd_is_alive};

/// File that selects the source of subordinate IDs, among others.
pub(super) const NSSWITCH_PATH: &str = "/etc/nsswitch.conf";

/// Maximum size of `/etc/subuid`, `/etc/subgid`, and `/etc/nsswitch.conf`.
pub(super) const MAX_POLICY_FILE_BYTES: usize = 1024 * 1024;

/// Reads a UTF-8 text file of at most `max_bytes`. Fails with `ErrorKind::FileTooLarge` if it is
/// larger, without reading the rest, so memory use is bounded whatever the file is.
pub(super) fn read_bounded_file(path: &Path, max_bytes: usize) -> io::Result<String> {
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
pub(super) fn check_nsswitch(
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
pub(super) fn read_allowed_ranges<D: HostId>(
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
pub(super) struct AuthenticatedPeer {
    pub(super) uid: HostUid,
    pub(super) gid: HostGid,
    pub(super) uid_map: UserNsMap<PauseUid, HostUid>,
    pub(super) gid_map: UserNsMap<PauseGid, HostGid>,
    pub(super) userns_fd: OwnedFd,
    /// Effective capabilities held in the user namespace referenced by `userns_fd`.
    pub(super) cap_eff: u64,
    /// Unique ID of the peer's mount namespace.
    pub(super) mnt_ns_id: u64,
}

/// The user and mount namespaces a peer was in at one point in time.
pub(super) struct PeerNamespaces {
    pub(super) user: OwnedFd,
    pub(super) mnt: OwnedFd,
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
pub(super) fn verify_peer_namespaces(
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
pub(super) fn check_peer_status(
    status: &[u8],
    expected_uid: HostUid,
) -> Result<u64, WorkerOutcome> {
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
pub(super) fn authenticate_peer(cfd: &OwnedFd) -> Result<AuthenticatedPeer, WorkerOutcome> {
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
