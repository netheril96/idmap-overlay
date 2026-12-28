//! Systemd socket activation (`LISTEN_PID` / `LISTEN_FDS`) parsing and FD 3 validation, and closing
//! of all other inherited descriptors.

use std::env::VarError;
use std::error::Error;
use std::fmt;
use std::os::fd::{BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{self, Errno, FdFlags, fcntl_getfd, fcntl_setfd};
use rustix::net::sockopt::{socket_acceptconn, socket_domain, socket_type};
use rustix::net::{AddressFamily, SocketType};
use rustix::process::getpid;

use super::ns::close_fds_from;

/// First file descriptor passed by systemd socket activation (`SD_LISTEN_FDS_START`).
pub const SD_LISTEN_FDS_START: u32 = 3;

/// Process-wide single-ownership guard ensuring FD 3 cannot be wrapped in `OwnedFd` twice.
static SYSTEMD_LISTENER_TAKEN: AtomicBool = AtomicBool::new(false);

/// Process-wide latch allowing [`claim_systemd_listener_and_sweep_fds`] to run only once.
static STARTUP_FD_INIT_DONE: AtomicBool = AtomicBool::new(false);

/// Outcome of parsing systemd `LISTEN_PID` and `LISTEN_FDS` environment variables.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ListenFdsState {
    /// No socket activation applies to this process (unset, `LISTEN_FDS=0`, or `LISTEN_PID`
    /// belongs to a different process per `sd_listen_fds(3)`).
    None,
    /// Exactly one listening socket was passed on `SD_LISTEN_FDS_START` (FD `3`).
    Activated,
}

/// Error returned when validating systemd socket activation environment or inherited FD, or when
/// closing the other inherited descriptors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SystemdError {
    /// `LISTEN_PID` was set but was not a valid strictly positive decimal `u32` PID.
    InvalidListenPid(String),
    /// `LISTEN_FDS` was set but was not a valid decimal `u32`.
    InvalidListenFds(String),
    /// `LISTEN_PID` matched the current process, but `LISTEN_FDS` was unset.
    MissingListenFds,
    /// `LISTEN_FDS` was set without `LISTEN_PID`.
    MissingListenPid,
    /// `LISTEN_FDS` exceeded 1 (only a single activated listener socket is supported).
    TooManyFds(u32),
    /// FD `3` was already claimed, or [`claim_systemd_listener_and_sweep_fds`] was already called.
    AlreadyTaken,
    /// Descriptor had `FD_CLOEXEC` set, so it was opened by this process rather than inherited.
    UnexpectedCloexec,
    /// Syscall failed while inspecting or configuring the inherited socket descriptor.
    Io(Errno),
    /// Inherited descriptor was not an `AF_UNIX` socket.
    WrongDomain(AddressFamily),
    /// Inherited descriptor was not a `SOCK_SEQPACKET` socket.
    WrongSocketType(SocketType),
    /// Inherited socket was not in listening state (`SO_ACCEPTCONN == 0`).
    NotListening,
    /// Closing the other inherited descriptors failed. This is unrelated to socket activation.
    Sweep(Errno),
}

impl fmt::Display for SystemdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidListenPid(v) => write!(f, "malformed LISTEN_PID value: '{v}'"),
            Self::InvalidListenFds(v) => write!(f, "malformed LISTEN_FDS value: '{v}'"),
            Self::MissingListenFds => {
                write!(f, "LISTEN_PID matched current PID but LISTEN_FDS is unset")
            }
            Self::MissingListenPid => write!(f, "LISTEN_FDS is set without LISTEN_PID"),
            Self::TooManyFds(n) => {
                write!(
                    f,
                    "LISTEN_FDS={n} unsupported (expected 0 or 1 listening socket)"
                )
            }
            Self::AlreadyTaken => write!(f, "systemd listener FD setup was already done"),
            Self::UnexpectedCloexec => {
                write!(
                    f,
                    "systemd listener FD has FD_CLOEXEC set, so it was not inherited"
                )
            }
            Self::Io(e) => write!(f, "failed validating systemd listener FD: {e}"),
            Self::WrongDomain(d) => {
                write!(f, "systemd listener FD domain is {d:?}, expected AF_UNIX")
            }
            Self::WrongSocketType(t) => {
                write!(
                    f,
                    "systemd listener FD type is {t:?}, expected SOCK_SEQPACKET"
                )
            }
            Self::NotListening => {
                write!(f, "systemd listener FD is not listening (SO_ACCEPTCONN=0)")
            }
            Self::Sweep(e) => write!(f, "failed to close inherited file descriptors: {e}"),
        }
    }
}

impl Error for SystemdError {}

fn parse_strict_ascii_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

/// Pure, testable parser for systemd `LISTEN_PID` and `LISTEN_FDS` environment variables.
///
/// Rules:
/// - `(None, None)` -> `Ok(ListenFdsState::None)` (no socket activation).
/// - Per `sd_listen_fds(3)`: if `LISTEN_PID` parses cleanly as a positive PID different from
///   `current_pid`, returns `Ok(ListenFdsState::None)` (ignores `LISTEN_FDS` and allows fallback
///   to `--socket`).
/// - Malformed `LISTEN_PID` (empty, non-numeric, `0`, signed, whitespace, overflow) or malformed
///   `LISTEN_FDS` fails closed (`Err`).
/// - When `LISTEN_PID == current_pid`: `0` -> `Ok(ListenFdsState::None)`, `1` ->
///   `Ok(ListenFdsState::Activated)`, `> 1` -> `Err(SystemdError::TooManyFds(n))`.
pub fn parse_listen_fds_env(
    listen_pid: Option<&str>,
    listen_fds: Option<&str>,
    current_pid: u32,
) -> Result<ListenFdsState, SystemdError> {
    match (listen_pid, listen_fds) {
        (None, None) => Ok(ListenFdsState::None),
        (None, Some(fds_str)) => {
            if parse_strict_ascii_u32(fds_str).is_none() {
                return Err(SystemdError::InvalidListenFds(fds_str.to_owned()));
            }
            Err(SystemdError::MissingListenPid)
        }
        (Some(pid_str), fds_opt) => {
            let pid = parse_strict_ascii_u32(pid_str)
                .filter(|&p| p > 0)
                .ok_or_else(|| SystemdError::InvalidListenPid(pid_str.to_owned()))?;
            if pid != current_pid {
                return Ok(ListenFdsState::None);
            }
            let fds_str = fds_opt.ok_or(SystemdError::MissingListenFds)?;
            let count = parse_strict_ascii_u32(fds_str)
                .ok_or_else(|| SystemdError::InvalidListenFds(fds_str.to_owned()))?;
            match count {
                0 => Ok(ListenFdsState::None),
                1 => Ok(ListenFdsState::Activated),
                n => Err(SystemdError::TooManyFds(n)),
            }
        }
    }
}

/// Validates that `fd` is a listening `AF_UNIX` `SOCK_SEQPACKET` socket (`SO_DOMAIN == AF_UNIX`,
/// `SO_TYPE == SOCK_SEQPACKET`, `SO_ACCEPTCONN != 0`) and ensures `FD_CLOEXEC` and `O_NONBLOCK`
/// are set on it.
pub fn validate_seqpacket_listener_fd(fd: BorrowedFd<'_>) -> Result<(), SystemdError> {
    let domain = socket_domain(fd).map_err(SystemdError::Io)?;
    if domain != AddressFamily::UNIX {
        return Err(SystemdError::WrongDomain(domain));
    }

    let sock_type = socket_type(fd).map_err(SystemdError::Io)?;
    if sock_type != SocketType::SEQPACKET {
        return Err(SystemdError::WrongSocketType(sock_type));
    }

    let accepting = socket_acceptconn(fd).map_err(SystemdError::Io)?;
    if !accepting {
        return Err(SystemdError::NotListening);
    }

    let fd_flags = fcntl_getfd(fd).map_err(SystemdError::Io)?;
    if !fd_flags.contains(FdFlags::CLOEXEC) {
        fcntl_setfd(fd, fd_flags | FdFlags::CLOEXEC).map_err(SystemdError::Io)?;
    }

    let fl_flags = fcntl_getfl(fd).map_err(SystemdError::Io)?;
    if !fl_flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(fd, fl_flags | OFlags::NONBLOCK).map_err(SystemdError::Io)?;
    }

    Ok(())
}

/// Rejects a descriptor with `FD_CLOEXEC` set.
///
/// An inherited descriptor never has the flag, because `exec` would have closed it. `std` and
/// `rustix` normally set it on descriptors they open, so its presence means `fd` likely already has
/// an owner in this process.
fn require_cloexec_unset(fd: BorrowedFd<'_>) -> Result<(), SystemdError> {
    let fd_flags = fcntl_getfd(fd).map_err(SystemdError::Io)?;
    if fd_flags.contains(FdFlags::CLOEXEC) {
        return Err(SystemdError::UnexpectedCloexec);
    }
    Ok(())
}

/// Takes ownership of the inherited listener `raw_fd`, at most once per `taken` guard.
///
/// `taken` stays set only on success, after which every call returns `AlreadyTaken`. If a check
/// fails, this function does not own or close `raw_fd`, and `taken` is cleared so a later call
/// checks it again.
///
/// `FD_CLOEXEC` is checked first, because `validate_seqpacket_listener_fd` sets it.
#[allow(unsafe_code)]
fn claim_listener_fd_once(taken: &AtomicBool, raw_fd: RawFd) -> Result<OwnedFd, SystemdError> {
    if taken
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(SystemdError::AlreadyTaken);
    }

    // SAFETY: The atomic guard guarantees exclusive single-caller access to `raw_fd` before
    // taking ownership; validate it as a live listening AF_UNIX SOCK_SEQPACKET first.
    let borrowed = unsafe { BorrowedFd::borrow_raw(raw_fd) };
    let checked =
        require_cloexec_unset(borrowed).and_then(|()| validate_seqpacket_listener_fd(borrowed));
    if let Err(err) = checked {
        taken.store(false, Ordering::Release);
        return Err(err);
    }

    // SAFETY: `raw_fd` passed validation, was not opened close-on-exec by this process, and `taken`
    // prevents any second `OwnedFd` wrap.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

/// If `LISTEN_PID` and `LISTEN_FDS` say that systemd passed a listener to this process on FD `3`,
/// validates it and takes ownership of it. Then closes every other inherited descriptor: FD `4` and
/// above if a listener was claimed, FD `3` and above otherwise.
///
/// Must be called first thing at startup, before this process opens any descriptor it means to
/// keep. The kernel cannot tell an inherited descriptor from one this process opened without
/// `O_CLOEXEC`, so nothing here can detect a call made too late.
///
/// Runs at most once per process: any later call returns `Err(SystemdError::AlreadyTaken)` without
/// closing anything, whatever the first call returned. If claiming the listener fails, nothing is
/// closed. If closing fails, the claimed listener is closed and `Err(SystemdError::Sweep)` is
/// returned.
pub fn claim_systemd_listener_and_sweep_fds() -> Result<Option<OwnedFd>, SystemdError> {
    let claim = || {
        let listen_pid = match std::env::var("LISTEN_PID") {
            Ok(v) => Some(v),
            Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(os)) => {
                return Err(SystemdError::InvalidListenPid(
                    os.to_string_lossy().into_owned(),
                ));
            }
        };
        let listen_fds = match std::env::var("LISTEN_FDS") {
            Ok(v) => Some(v),
            Err(VarError::NotPresent) => None,
            Err(VarError::NotUnicode(os)) => {
                return Err(SystemdError::InvalidListenFds(
                    os.to_string_lossy().into_owned(),
                ));
            }
        };

        let current_pid = getpid().as_raw_nonzero().get() as u32;
        match parse_listen_fds_env(listen_pid.as_deref(), listen_fds.as_deref(), current_pid)? {
            ListenFdsState::None => Ok(None),
            ListenFdsState::Activated => {
                claim_listener_fd_once(&SYSTEMD_LISTENER_TAKEN, SD_LISTEN_FDS_START as RawFd)
                    .map(Some)
            }
        }
    };
    claim_and_sweep_with(&STARTUP_FD_INIT_DONE, claim, close_fds_from)
}

/// Implements [`claim_systemd_listener_and_sweep_fds`] with an injected latch, claim, and sweep.
fn claim_and_sweep_with<T>(
    init_done: &AtomicBool,
    claim: impl FnOnce() -> Result<Option<T>, SystemdError>,
    sweep: impl FnOnce(u32) -> io::Result<()>,
) -> Result<Option<T>, SystemdError> {
    if init_done
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(SystemdError::AlreadyTaken);
    }

    let listener = claim()?;
    let min_fd = match listener {
        Some(_) => SD_LISTEN_FDS_START + 1,
        None => SD_LISTEN_FDS_START,
    };
    sweep(min_fd).map_err(SystemdError::Sweep)?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::os::fd::{AsFd, AsRawFd, IntoRawFd};
    use std::path::Path;
    use std::rc::Rc;

    use rustix::net::{SocketAddrUnix, SocketAddrV4, SocketFlags, bind, listen, socket_with};
    use rustix::pipe::{PipeFlags, pipe_with};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn parse_listen_fds_env_covers_valid_ignored_and_malformed_cases() {
        // Unset -> None
        assert_eq!(
            parse_listen_fds_env(None, None, 1234),
            Ok(ListenFdsState::None)
        );

        // Matching PID: 0, 1, >1
        assert_eq!(
            parse_listen_fds_env(Some("1234"), Some("0"), 1234),
            Ok(ListenFdsState::None)
        );
        assert_eq!(
            parse_listen_fds_env(Some("1234"), Some("1"), 1234),
            Ok(ListenFdsState::Activated)
        );
        assert_eq!(
            parse_listen_fds_env(Some("1234"), Some("2"), 1234),
            Err(SystemdError::TooManyFds(2))
        );
        assert_eq!(
            parse_listen_fds_env(Some("1234"), Some("100"), 1234),
            Err(SystemdError::TooManyFds(100))
        );

        // Different valid PID -> ignored per sd_listen_fds(3)
        assert_eq!(
            parse_listen_fds_env(Some("9999"), Some("1"), 1234),
            Ok(ListenFdsState::None)
        );
        assert_eq!(
            parse_listen_fds_env(Some("9999"), Some("7"), 1234),
            Ok(ListenFdsState::None)
        );
        assert_eq!(
            parse_listen_fds_env(Some("9999"), None, 1234),
            Ok(ListenFdsState::None)
        );

        // Malformed LISTEN_PID fails closed
        for bad_pid in [
            "",
            "0",
            "-1",
            "+1234",
            " 1234",
            "1234 ",
            "abc",
            "4294967296",
        ] {
            assert_eq!(
                parse_listen_fds_env(Some(bad_pid), Some("1"), 1234),
                Err(SystemdError::InvalidListenPid(bad_pid.to_owned())),
                "LISTEN_PID='{bad_pid}' should fail closed"
            );
        }

        // Malformed LISTEN_FDS (with matching PID) fails closed
        for bad_fds in ["", "-1", "+1", " 1", "1 ", "abc", "4294967296"] {
            assert_eq!(
                parse_listen_fds_env(Some("1234"), Some(bad_fds), 1234),
                Err(SystemdError::InvalidListenFds(bad_fds.to_owned())),
                "LISTEN_FDS='{bad_fds}' should fail closed"
            );
        }

        // Missing counterpart fails closed
        assert_eq!(
            parse_listen_fds_env(Some("1234"), None, 1234),
            Err(SystemdError::MissingListenFds)
        );
        assert_eq!(
            parse_listen_fds_env(None, Some("1"), 1234),
            Err(SystemdError::MissingListenPid)
        );
        assert_eq!(
            parse_listen_fds_env(None, Some("not-a-number"), 1234),
            Err(SystemdError::InvalidListenFds("not-a-number".to_owned()))
        );
    }

    #[test]
    fn validate_seqpacket_listener_fd_accepts_listening_seqpacket_and_sets_flags() {
        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("systemd.sock");

        // Deliberately create WITHOUT CLOEXEC or NONBLOCK to prove validation enforces both.
        let sock = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::empty(),
            None,
        )
        .unwrap();
        assert!(!fcntl_getfd(&sock).unwrap().contains(FdFlags::CLOEXEC));
        assert!(!fcntl_getfl(&sock).unwrap().contains(OFlags::NONBLOCK));

        // Unbound / non-listening rejected.
        assert_eq!(
            validate_seqpacket_listener_fd(sock.as_fd()),
            Err(SystemdError::NotListening)
        );

        bind(&sock, &SocketAddrUnix::new(&sock_path).unwrap()).unwrap();
        // Bound but not yet listening -> still rejected.
        assert_eq!(
            validate_seqpacket_listener_fd(sock.as_fd()),
            Err(SystemdError::NotListening)
        );

        listen(&sock, 4).unwrap();
        // Listening AF_UNIX SOCK_SEQPACKET -> accepted and CLOEXEC + NONBLOCK applied.
        validate_seqpacket_listener_fd(sock.as_fd()).unwrap();
        assert!(fcntl_getfd(&sock).unwrap().contains(FdFlags::CLOEXEC));
        assert!(fcntl_getfl(&sock).unwrap().contains(OFlags::NONBLOCK));
    }

    #[test]
    fn validate_seqpacket_listener_fd_rejects_wrong_type_domain_and_non_socket() {
        let tmp = TempDir::new().unwrap();

        // Listening AF_UNIX SOCK_STREAM rejected.
        let stream_sock = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        bind(
            &stream_sock,
            &SocketAddrUnix::new(tmp.path().join("stream.sock")).unwrap(),
        )
        .unwrap();
        listen(&stream_sock, 4).unwrap();
        assert_eq!(
            validate_seqpacket_listener_fd(stream_sock.as_fd()),
            Err(SystemdError::WrongSocketType(SocketType::STREAM))
        );

        // Listening AF_INET SOCK_STREAM rejected.
        let inet_sock = socket_with(
            AddressFamily::INET,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        bind(&inet_sock, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        listen(&inet_sock, 4).unwrap();
        assert_eq!(
            validate_seqpacket_listener_fd(inet_sock.as_fd()),
            Err(SystemdError::WrongDomain(AddressFamily::INET))
        );

        // Non-socket FD (pipe) rejected with ENOTSOCK.
        let (r, _w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        assert_eq!(
            validate_seqpacket_listener_fd(r.as_fd()),
            Err(SystemdError::Io(Errno::NOTSOCK))
        );
    }

    fn listening_seqpacket(path: &Path, flags: SocketFlags) -> OwnedFd {
        let sock = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap();
        bind(&sock, &SocketAddrUnix::new(path).unwrap()).unwrap();
        listen(&sock, 4).unwrap();
        sock
    }

    #[test]
    fn claim_listener_fd_once_enforces_single_ownership() {
        let tmp = TempDir::new().unwrap();
        // Without CLOEXEC, as inherited from systemd.
        let sock = listening_seqpacket(&tmp.path().join("once.sock"), SocketFlags::empty());

        let taken = AtomicBool::new(false);
        let raw_fd = sock.into_raw_fd();
        let owned = claim_listener_fd_once(&taken, raw_fd).unwrap();
        assert_eq!(owned.as_raw_fd(), raw_fd);
        assert!(fcntl_getfd(&owned).unwrap().contains(FdFlags::CLOEXEC));

        // Second claim against the same guard fails closed without double-owning `raw_fd`.
        assert_eq!(
            claim_listener_fd_once(&taken, owned.as_raw_fd()).unwrap_err(),
            SystemdError::AlreadyTaken
        );
        drop(owned);
    }

    #[test]
    fn claim_listener_fd_once_rejects_cloexec_fd_without_taking_ownership() {
        let tmp = TempDir::new().unwrap();
        let sock = listening_seqpacket(&tmp.path().join("cloexec.sock"), SocketFlags::CLOEXEC);
        // Validation would reject a pipe with ENOTSOCK, so this also proves which check runs first.
        let (pipe_read, _pipe_write) = pipe_with(PipeFlags::CLOEXEC).unwrap();

        let taken = AtomicBool::new(false);
        for fd in [&sock, &pipe_read] {
            assert_eq!(
                claim_listener_fd_once(&taken, fd.as_raw_fd()).unwrap_err(),
                SystemdError::UnexpectedCloexec
            );
            // Still open, so the rejected claim did not take ownership and close it.
            assert!(fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC));
        }
        assert!(!fcntl_getfl(&sock).unwrap().contains(OFlags::NONBLOCK));

        // The failed claims released the guard, so an inherited listener can still be claimed.
        let inherited =
            listening_seqpacket(&tmp.path().join("inherited.sock"), SocketFlags::empty());
        claim_listener_fd_once(&taken, inherited.into_raw_fd()).unwrap();
    }

    /// Asserts that a latched `init_done` rejects another call before it claims or sweeps.
    fn assert_second_call_is_rejected(init_done: &AtomicBool) {
        assert_eq!(
            claim_and_sweep_with::<()>(
                init_done,
                || panic!("second call must not claim"),
                |_| panic!("second call must not sweep"),
            ),
            Err(SystemdError::AlreadyTaken)
        );
    }

    #[test]
    fn claim_and_sweep_with_sweeps_above_claimed_fds_exactly_once() {
        for (claimed, expected_min_fd) in [(Some("listener"), 4), (None, 3)] {
            let init_done = AtomicBool::new(false);
            let mut swept_from = None;
            let result = claim_and_sweep_with(
                &init_done,
                || Ok(claimed),
                |min_fd| {
                    swept_from = Some(min_fd);
                    Ok(())
                },
            );
            assert_eq!(result, Ok(claimed));
            assert_eq!(swept_from, Some(expected_min_fd));
            assert_second_call_is_rejected(&init_done);
        }
    }

    #[test]
    fn claim_and_sweep_with_skips_sweep_when_claim_fails() {
        for err in [
            SystemdError::UnexpectedCloexec,
            SystemdError::TooManyFds(2),
            SystemdError::AlreadyTaken,
        ] {
            let init_done = AtomicBool::new(false);
            let result = claim_and_sweep_with::<()>(
                &init_done,
                || Err(err.clone()),
                |_| panic!("failed claim must not sweep"),
            );
            assert_eq!(result, Err(err));
            assert_second_call_is_rejected(&init_done);
        }
    }

    #[test]
    fn claim_and_sweep_with_drops_claimed_listener_when_sweep_fails() {
        let listener = Rc::new(());
        for claimed in [Some(Rc::clone(&listener)), None] {
            let init_done = AtomicBool::new(false);
            let result = claim_and_sweep_with(&init_done, || Ok(claimed), |_| Err(Errno::NOSYS));
            let err = result.unwrap_err();
            assert_eq!(err, SystemdError::Sweep(Errno::NOSYS));
            assert_eq!(
                err.to_string(),
                format!(
                    "failed to close inherited file descriptors: {}",
                    Errno::NOSYS
                )
            );
            assert_eq!(Rc::strong_count(&listener), 1);
            assert_second_call_is_rejected(&init_done);
        }
    }
}
