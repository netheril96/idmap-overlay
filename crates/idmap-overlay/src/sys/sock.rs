//! Unix domain `SOCK_SEQPACKET` IPC helpers, `SCM_RIGHTS` FD passing with zero-leak guarantees,
//! peer credential/pidfd inspection, and RAII `signalfd` support.

use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::io::{IoSlice, IoSliceMut};
use std::mem::{MaybeUninit, offset_of, size_of};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::time::Duration;

use idmap_overlay_core::ids::{HostGid, HostUid, INVALID_ID};
use rustix::cmsg_space;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{self, Errno, FdFlags, fcntl_getfd, fcntl_setfd};
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};
use rustix::process::{Pid, Signal};

/// Linux `SCM_MAX_FD` maximum number of file descriptors in a single `SCM_RIGHTS` message.
///
/// [`recv_with_fds`] always allocates space for `RECV_FD_SLOTS` descriptors so that any excess
/// FDs sent by an adversarial peer are received, owned, and closed immediately without leaking.
pub const RECV_FD_SLOTS: usize = 253;

const SIGNALFD_SIGINFO_SIZE: usize = size_of::<libc::signalfd_siginfo>();
const _: () = assert!(offset_of!(libc::signalfd_siginfo, ssi_signo) == 0);

/// Kernel-authenticated Unix domain socket peer identity (`SO_PEERCRED`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PeerCred {
    pub uid: HostUid,
    pub gid: HostGid,
    pub pid: Pid,
}

/// Error returned by [`recv_with_fds`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SockRecvError {
    /// Underlying `recvmsg(2)` syscall failed (e.g. `EAGAIN` timeout, `ECONNRESET`).
    Io(Errno),
    /// Peer closed the `SOCK_SEQPACKET` connection (0 bytes and 0 FDs received).
    PeerClosed,
    /// Message payload exceeded `max_payload` (`MSG_TRUNC` set); any received FDs were closed.
    PayloadTruncated { max_payload: usize },
    /// Control ancillary data was truncated (`MSG_CTRUNC` set); any received FDs were closed.
    ControlTruncated,
    /// Peer sent more `SCM_RIGHTS` FDs than `max_expected`; all received FDs were closed.
    TooManyFds {
        received: usize,
        max_expected: usize,
    },
}

impl SockRecvError {
    /// Maps this receive error to an appropriate Linux `Errno` for structured IPC error replies.
    #[must_use]
    pub const fn errno(&self) -> Errno {
        match self {
            Self::Io(e) => *e,
            Self::PeerClosed => Errno::CONNRESET,
            Self::PayloadTruncated { .. } => Errno::MSGSIZE,
            Self::ControlTruncated | Self::TooManyFds { .. } => Errno::INVAL,
        }
    }
}

impl fmt::Display for SockRecvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "socket recvmsg failed: {e}"),
            Self::PeerClosed => write!(f, "peer closed socket connection"),
            Self::PayloadTruncated { max_payload } => {
                write!(f, "socket payload truncated (max {max_payload} bytes)")
            }
            Self::ControlTruncated => write!(f, "socket ancillary control data truncated"),
            Self::TooManyFds {
                received,
                max_expected,
            } => write!(
                f,
                "received {received} SCM_RIGHTS FDs, exceeding maximum {max_expected}"
            ),
        }
    }
}

impl Error for SockRecvError {}

/// Sends a single `SOCK_SEQPACKET` message carrying `payload` and optional `SCM_RIGHTS` `fds`
/// using `MSG_NOSIGNAL`.
pub fn send_with_fds(sock: impl AsFd, payload: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    if fds.len() > RECV_FD_SLOTS {
        return Err(Errno::INVAL);
    }

    let sock = sock.as_fd();
    let iov = [IoSlice::new(payload)];
    let mut cmsg_space = [MaybeUninit::<u8>::uninit(); cmsg_space!(ScmRights(RECV_FD_SLOTS))];
    let mut cmsg_buf = if fds.is_empty() {
        SendAncillaryBuffer::default()
    } else {
        let mut buf = SendAncillaryBuffer::new(&mut cmsg_space);
        if !buf.push(SendAncillaryMessage::ScmRights(fds)) {
            return Err(Errno::INVAL);
        }
        buf
    };

    let sent = loop {
        match sendmsg(sock, &iov, &mut cmsg_buf, SendFlags::NOSIGNAL) {
            Ok(n) => break n,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        }
    };

    if sent != payload.len() {
        return Err(Errno::MSGSIZE);
    }
    Ok(())
}

/// Receives a single `SOCK_SEQPACKET` message carrying up to `max_payload` bytes and up to
/// `max_expected_fds` `SCM_RIGHTS` file descriptors (`MSG_CMSG_CLOEXEC`).
///
/// Always sizes the ancillary receive buffer to [`RECV_FD_SLOTS`] (253) so that any excess FDs
/// or FDs accompanying a `MSG_CTRUNC` / `MSG_TRUNC` message are unconditionally closed via
/// `OwnedFd` drop before returning an error.
pub fn recv_with_fds(
    sock: impl AsFd,
    max_payload: usize,
    max_expected_fds: usize,
) -> Result<(Vec<u8>, Vec<OwnedFd>), SockRecvError> {
    let mut cmsg_space = [MaybeUninit::<u8>::uninit(); cmsg_space!(ScmRights(RECV_FD_SLOTS))];
    recv_with_fds_in_cmsg(sock.as_fd(), max_payload, max_expected_fds, &mut cmsg_space)
}

fn recv_with_fds_in_cmsg(
    sock: BorrowedFd<'_>,
    max_payload: usize,
    max_expected_fds: usize,
    cmsg_space: &mut [MaybeUninit<u8>],
) -> Result<(Vec<u8>, Vec<OwnedFd>), SockRecvError> {
    let mut payload = vec![0u8; max_payload];
    let mut cmsg_buf = RecvAncillaryBuffer::new(cmsg_space);

    let recv = loop {
        let mut iov = [IoSliceMut::new(&mut payload)];
        match recvmsg(sock, &mut iov, &mut cmsg_buf, RecvFlags::CMSG_CLOEXEC) {
            Ok(msg) => break msg,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(SockRecvError::Io(e)),
        }
    };

    // Always drain all received FDs into owned wrappers first so every FD is closed cleanly on
    // any error path (CTRUNC, TRUNC, TooManyFds, or early return).
    let mut fds = Vec::new();
    for msg in cmsg_buf.drain() {
        if let RecvAncillaryMessage::ScmRights(iter) = msg {
            fds.extend(iter);
        }
    }

    if recv.flags.contains(ReturnFlags::CTRUNC) {
        drop(fds);
        return Err(SockRecvError::ControlTruncated);
    }

    if recv.flags.contains(ReturnFlags::TRUNC) {
        drop(fds);
        return Err(SockRecvError::PayloadTruncated { max_payload });
    }

    if recv.bytes == 0 && fds.is_empty() {
        return Err(SockRecvError::PeerClosed);
    }

    if fds.len() > max_expected_fds {
        let received = fds.len();
        drop(fds);
        return Err(SockRecvError::TooManyFds {
            received,
            max_expected: max_expected_fds,
        });
    }

    payload.truncate(recv.bytes);
    Ok((payload, fds))
}

/// Reads kernel-authenticated peer credentials via `getsockopt(SO_PEERCRED)`.
///
/// Returns `Errno::INVAL` if the kernel reports no usable peer identity: an unconnected socket, or
/// a peer whose PID is not visible in the caller's PID namespace (`pid == 0`).
#[allow(unsafe_code)]
pub fn peer_cred(sock: impl AsFd) -> io::Result<PeerCred> {
    // Not `rustix::net::sockopt::socket_peercred`: it materializes the kernel's `pid` directly as
    // a `NonZeroI32`-backed `Pid`, which is undefined behavior when `pid == 0`.
    let mut ucred = MaybeUninit::<libc::ucred>::uninit();
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;

    // SAFETY: `sock` stays open for the duration of the call, `ucred` is valid writable storage of
    // `len` bytes, and `len` is a valid in/out `socklen_t`.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            ucred.as_mut_ptr().cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc < 0 {
        return Err(super::last_os_errno());
    }
    if len as usize != size_of::<libc::ucred>() {
        return Err(Errno::IO);
    }

    // SAFETY: `getsockopt` succeeded and wrote all `size_of::<libc::ucred>()` bytes of `ucred`,
    // whose integer fields are valid for any bit pattern.
    parse_peer_ucred(unsafe { ucred.assume_init() })
}

/// Validates a raw kernel `ucred`, rejecting `pid <= 0` and the `(uid_t)-1` / `(gid_t)-1` sentinels
/// with `Errno::INVAL`.
fn parse_peer_ucred(ucred: libc::ucred) -> io::Result<PeerCred> {
    // Check the sign first: `Pid::from_raw` accepts negative values in release builds and panics
    // on them in debug builds.
    if ucred.pid <= 0 || ucred.uid == INVALID_ID || ucred.gid == INVALID_ID {
        return Err(Errno::INVAL);
    }
    Ok(PeerCred {
        uid: HostUid(ucred.uid),
        gid: HostGid(ucred.gid),
        pid: Pid::from_raw(ucred.pid).ok_or(Errno::INVAL)?,
    })
}

/// Obtains a race-free process file descriptor (`pidfd`) for the connected Unix socket peer
/// via Linux `getsockopt(SO_PEERPIDFD)`, guaranteeing `FD_CLOEXEC`.
#[allow(unsafe_code)]
pub fn peer_pidfd(sock: impl AsFd) -> io::Result<OwnedFd> {
    let mut raw_pidfd: libc::c_int = -1;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;

    // SAFETY: `sock` is a live borrowed socket FD, `raw_pidfd` is valid writable storage of
    // size `len`, and `SO_PEERPIDFD` returns an owned kernel pidfd on success.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut raw_pidfd).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc < 0 {
        return Err(super::last_os_errno());
    }
    if len != size_of::<libc::c_int>() as libc::socklen_t || raw_pidfd < 0 {
        return Err(Errno::IO);
    }

    // SAFETY: `getsockopt(SO_PEERPIDFD)` succeeded and returned a freshly allocated FD owned
    // exclusively by this process.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_pidfd) };

    // Linux sets O_CLOEXEC on SO_PEERPIDFD, but enforce FD_CLOEXEC defensively.
    let flags = fcntl_getfd(&fd)?;
    if !flags.contains(FdFlags::CLOEXEC) {
        fcntl_setfd(&fd, flags | FdFlags::CLOEXEC)?;
    }

    Ok(fd)
}

/// Non-blocking liveness probe for a `pidfd` via `poll(pidfd, POLLIN, 0)`.
///
/// Returns `Ok(true)` if the process is still alive and `Ok(false)` once it has exited.
pub fn pidfd_is_alive(pidfd: impl AsFd) -> io::Result<bool> {
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    loop {
        let mut pfd = [PollFd::new(&pidfd, PollFlags::IN)];
        match poll(&mut pfd, Some(&zero)) {
            Ok(0) => return Ok(true),
            Ok(_) => {
                let revents = pfd[0].revents();
                if revents.contains(PollFlags::NVAL) {
                    return Err(Errno::BADF);
                }
                if revents.intersects(PollFlags::IN | PollFlags::HUP) {
                    return Ok(false);
                }
                if revents.contains(PollFlags::ERR) {
                    return Err(Errno::IO);
                }
                return Ok(true);
            }
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Configures both `SO_RCVTIMEO` and `SO_SNDTIMEO` on `sock` to `timeout`.
pub fn set_socket_timeouts(sock: impl AsFd, timeout: Duration) -> io::Result<()> {
    let sock = sock.as_fd();
    set_socket_timeout(sock, Timeout::Recv, Some(timeout))?;
    set_socket_timeout(sock, Timeout::Send, Some(timeout))?;
    Ok(())
}

/// Strongly typed wrapper around POSIX `sigset_t`.
#[derive(Copy, Clone)]
pub struct SignalMask(libc::sigset_t);

impl SignalMask {
    /// Creates an empty signal mask (`sigemptyset`).
    #[allow(unsafe_code)]
    pub fn empty() -> io::Result<Self> {
        let mut set = MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: `set` points to valid uninitialized `sigset_t` storage for `sigemptyset`.
        let rc = unsafe { libc::sigemptyset(set.as_mut_ptr()) };
        if rc < 0 {
            return Err(super::last_os_errno());
        }
        // SAFETY: `sigemptyset` succeeded and initialized `set`.
        Ok(Self(unsafe { set.assume_init() }))
    }

    /// Adds `signal` to this mask (`sigaddset`).
    #[allow(unsafe_code)]
    pub fn add(&mut self, signal: Signal) -> io::Result<()> {
        // SAFETY: `self.0` is an initialized `sigset_t` and `signal` is a valid signal number.
        let rc = unsafe { libc::sigaddset(&raw mut self.0, signal.as_raw()) };
        if rc < 0 {
            Err(super::last_os_errno())
        } else {
            Ok(())
        }
    }

    /// Creates the default daemon supervisor signal mask: `SIGCHLD`, `SIGTERM`, and `SIGINT`.
    pub fn supervisor_default() -> io::Result<Self> {
        let mut mask = Self::empty()?;
        mask.add(Signal::CHILD)?;
        mask.add(Signal::TERM)?;
        mask.add(Signal::INT)?;
        Ok(mask)
    }
}

/// RAII wrapper around a Linux `signalfd(SFD_NONBLOCK | SFD_CLOEXEC)` descriptor.
///
/// Blocks the requested signals via `sigprocmask(SIG_BLOCK, ...)` on creation and restores the
/// previous signal mask on `Drop` (unless disarmed via [`Self::close_without_restoring_mask`],
/// e.g. inside a freshly forked worker right before [`reset_signals_for_worker`]).
pub struct SignalFd {
    fd: OwnedFd,
    prev_mask: Option<libc::sigset_t>,
}

impl SignalFd {
    /// Blocks all signals in `mask` and opens a `signalfd(SFD_NONBLOCK | SFD_CLOEXEC)` for them.
    #[allow(unsafe_code)]
    pub fn new(mask: &SignalMask) -> io::Result<Self> {
        let mut old_mask = MaybeUninit::<libc::sigset_t>::uninit();
        // SAFETY: `mask.0` is initialized and `old_mask` is valid writable storage.
        let rc =
            unsafe { libc::sigprocmask(libc::SIG_BLOCK, &raw const mask.0, old_mask.as_mut_ptr()) };
        if rc < 0 {
            return Err(super::last_os_errno());
        }
        // SAFETY: `sigprocmask` succeeded and initialized `old_mask`.
        let old_mask = unsafe { old_mask.assume_init() };

        // SAFETY: `mask.0` is a valid initialized `sigset_t`; `-1` requests a new signalfd.
        let raw_fd = unsafe {
            libc::signalfd(
                -1,
                &raw const mask.0,
                libc::SFD_NONBLOCK | libc::SFD_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            let err = super::last_os_errno();
            // Restore previous mask on failure so caller state stays consistent.
            // SAFETY: `old_mask` is a valid initialized `sigset_t`.
            unsafe {
                libc::sigprocmask(libc::SIG_SETMASK, &raw const old_mask, ptr::null_mut());
            }
            return Err(err);
        }

        // SAFETY: `signalfd` succeeded and returned a freshly allocated owned FD.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        Ok(Self {
            fd,
            prev_mask: Some(old_mask),
        })
    }

    /// Blocks `SIGCHLD`, `SIGTERM`, and `SIGINT` and creates the supervisor `SignalFd`.
    pub fn new_supervisor() -> io::Result<Self> {
        let mask = SignalMask::supervisor_default()?;
        Self::new(&mask)
    }

    /// Drains all currently pending signals from the non-blocking `signalfd`.
    pub fn drain_signals(&self) -> io::Result<Vec<Signal>> {
        let mut signals = Vec::new();
        let mut buf = [0u8; SIGNALFD_SIGINFO_SIZE * 16];

        loop {
            match io::read(&self.fd, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let (chunks, _) = buf[..n].as_chunks::<SIGNALFD_SIGINFO_SIZE>();
                    for chunk in chunks {
                        let raw_signo =
                            u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                        if let Ok(signo_i32) = i32::try_from(raw_signo)
                            && let Some(sig) = Signal::from_named_raw(signo_i32)
                        {
                            signals.push(sig);
                        }
                    }
                }
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => break,
                Err(e) => return Err(e),
            }
        }

        Ok(signals)
    }

    /// Closes the `signalfd` without restoring the parent's previous signal mask.
    ///
    /// Useful in freshly forked worker processes right before calling [`reset_signals_for_worker`].
    pub fn close_without_restoring_mask(mut self) {
        self.prev_mask = None;
        drop(self);
    }
}

impl AsFd for SignalFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Drop for SignalFd {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if let Some(prev) = self.prev_mask.take() {
            // SAFETY: `prev` was initialized by `sigprocmask` during `SignalFd::new`.
            unsafe {
                libc::sigprocmask(libc::SIG_SETMASK, &raw const prev, ptr::null_mut());
            }
        }
    }
}

/// Splits a socket path into its directory and file name, without normalizing either.
///
/// Returns `Errno::INVAL` if the last component is empty, `.` or `..`.
pub(crate) fn split_socket_path(path: &Path) -> io::Result<(&Path, &OsStr)> {
    let bytes = path.as_os_str().as_bytes();
    let (parent, name) = match bytes.iter().rposition(|&b| b == b'/') {
        Some(0) => (&b"/"[..], &bytes[1..]),
        Some(slash) => (&bytes[..slash], &bytes[slash + 1..]),
        None => (&b"."[..], bytes),
    };
    if matches!(name, b"" | b"." | b"..") {
        return Err(Errno::INVAL);
    }
    Ok((
        Path::new(OsStr::from_bytes(parent)),
        OsStr::from_bytes(name),
    ))
}

#[allow(unsafe_code)]
fn set_signal_disposition(sig: Signal, handler: libc::sighandler_t) -> io::Result<()> {
    // SAFETY: Zeroed `sigaction` with `sigemptyset(&sa_mask)` and `SIG_IGN`/`SIG_DFL` is valid.
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = handler;
    // SAFETY: `sa.sa_mask` is valid `sigset_t` storage.
    if unsafe { libc::sigemptyset(&raw mut sa.sa_mask) } < 0 {
        return Err(super::last_os_errno());
    }
    // SAFETY: `sa` is fully initialized with a standard disposition (`SIG_IGN` / `SIG_DFL`).
    let rc = unsafe { libc::sigaction(sig.as_raw(), &raw const sa, ptr::null_mut()) };
    if rc < 0 {
        Err(super::last_os_errno())
    } else {
        Ok(())
    }
}

/// Ignores `SIGPIPE` (`SIG_IGN`) so broken IPC sockets return `EPIPE` instead of terminating
/// the process.
pub fn ignore_sigpipe() -> io::Result<()> {
    set_signal_disposition(Signal::PIPE, libc::SIG_IGN)
}

/// Resets signal state in a freshly forked worker: restores default dispositions for
/// `SIGCHLD`/`SIGTERM`/`SIGINT` and ignores `SIGPIPE` **before** unblocking all signals
/// (`SIG_SETMASK` to empty set) so no pending signal can be delivered under a stale disposition.
#[allow(unsafe_code)]
pub fn reset_signals_for_worker() -> io::Result<()> {
    set_signal_disposition(Signal::CHILD, libc::SIG_DFL)?;
    set_signal_disposition(Signal::TERM, libc::SIG_DFL)?;
    set_signal_disposition(Signal::INT, libc::SIG_DFL)?;
    ignore_sigpipe()?;

    let empty = SignalMask::empty()?;
    // SAFETY: `empty.0` is an initialized empty `sigset_t`.
    let rc = unsafe { libc::sigprocmask(libc::SIG_SETMASK, &raw const empty.0, ptr::null_mut()) };
    if rc < 0 {
        return Err(super::last_os_errno());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::process::{Command, Stdio};

    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind, connect, listen,
        socket_with, socketpair,
    };
    use rustix::pipe::{PipeFlags, pipe_with};
    use rustix::process::{getegid, geteuid, getgid, getpid, getuid};
    use tempfile::TempDir;

    use super::*;

    const ENV_PEER_SOCK: &str = "IDMAP_TEST_PEER_SOCK";
    const ENV_FD_LEAK_SELF_CHECK: &str = "IDMAP_TEST_FD_LEAK_SELF_CHECK";

    fn count_open_fds() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    fn make_seqpacket_pair() -> (OwnedFd, OwnedFd) {
        socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    }

    #[test]
    fn seqpacket_round_trip_with_zero_one_and_multiple_fds() {
        let (a, b) = make_seqpacket_pair();

        // 0 FDs
        send_with_fds(&a, b"ping-no-fds", &[]).unwrap();
        let (payload, fds) = recv_with_fds(&b, 64, 0).unwrap();
        assert_eq!(payload, b"ping-no-fds");
        assert!(fds.is_empty());

        // 1 FD
        let (p_read, p_write) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        io::write(&p_write, b"secret-1").unwrap();
        send_with_fds(&a, b"one-fd", &[p_read.as_fd()]).unwrap();
        drop(p_read);
        let (payload, fds) = recv_with_fds(&b, 64, 1).unwrap();
        assert_eq!(payload, b"one-fd");
        assert_eq!(fds.len(), 1);
        assert!(fcntl_getfd(&fds[0]).unwrap().contains(FdFlags::CLOEXEC));
        let mut buf = [0u8; 16];
        let n = io::read(&fds[0], &mut buf).unwrap();
        assert_eq!(&buf[..n], b"secret-1");

        // Multiple FDs (3)
        let (r1, w1) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let (r2, w2) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let (r3, w3) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        io::write(&w1, b"A").unwrap();
        io::write(&w2, b"B").unwrap();
        io::write(&w3, b"C").unwrap();
        send_with_fds(&a, b"three-fds", &[r1.as_fd(), r2.as_fd(), r3.as_fd()]).unwrap();
        drop((r1, r2, r3));
        let (payload, fds) = recv_with_fds(&b, 64, 4).unwrap();
        assert_eq!(payload, b"three-fds");
        assert_eq!(fds.len(), 3);
        for (fd, expected) in fds.iter().zip([b"A", b"B", b"C"]) {
            assert!(fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC));
            let mut b1 = [0u8; 4];
            let n = io::read(fd, &mut b1).unwrap();
            assert_eq!(&b1[..n], expected);
        }

        // Peer close detection
        drop(a);
        assert_eq!(
            recv_with_fds(&b, 64, 1).unwrap_err(),
            SockRecvError::PeerClosed
        );
    }

    #[test]
    fn msg_trunc_and_excess_fds_rejected_without_fd_leak() {
        // Run exact before==after /proc/self/fd leak check in a clean single-threaded child
        // process so parallel unit tests in this binary can never perturb the FD count.
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sys::sock::tests::fd_leak_single_threaded_helper",
                "--ignored",
                "--test-threads=1",
            ])
            .env(ENV_FD_LEAK_SELF_CHECK, "1")
            .status()
            .unwrap();
        assert!(status.success(), "single-threaded FD-leak helper failed");
    }

    #[test]
    #[ignore = "invoked as isolated single-threaded subprocess by msg_trunc_and_excess_fds_rejected_without_fd_leak"]
    fn fd_leak_single_threaded_helper() {
        if std::env::var_os(ENV_FD_LEAK_SELF_CHECK).is_none() {
            return;
        }
        let (a, b) = make_seqpacket_pair();
        let (r1, _w1) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let (r2, _w2) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let (r3, _w3) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let (r4, _w4) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let send_fds = [r1.as_fd(), r2.as_fd(), r3.as_fd(), r4.as_fd()];

        let fds_before = count_open_fds();

        // 1. Excess FDs: send 4 FDs, allow max 2 -> TooManyFds and zero leaked FDs.
        for _ in 0..16 {
            send_with_fds(&a, b"excess", &send_fds).unwrap();
            let err = recv_with_fds(&b, 64, 2).unwrap_err();
            assert_eq!(
                err,
                SockRecvError::TooManyFds {
                    received: 4,
                    max_expected: 2,
                }
            );
        }
        assert_eq!(
            count_open_fds(),
            fds_before,
            "excess SCM_RIGHTS FDs leaked after rejection"
        );

        // 2. MSG_TRUNC with attached FDs: send 64 bytes + 4 FDs, allow max 16 bytes ->
        //    PayloadTruncated and zero leaked FDs.
        let big_payload = [0x5Au8; 64];
        for _ in 0..16 {
            send_with_fds(&a, &big_payload, &send_fds).unwrap();
            let err = recv_with_fds(&b, 16, 4).unwrap_err();
            assert_eq!(err, SockRecvError::PayloadTruncated { max_payload: 16 });
        }
        assert_eq!(
            count_open_fds(),
            fds_before,
            "SCM_RIGHTS FDs leaked after MSG_TRUNC rejection"
        );

        // 3. MSG_CTRUNC with partially received FDs: send 8 FDs (16B header + 32B payload = 48B)
        //    into a 1-FD cmsg buffer (<= 32B even with alignment headroom) -> kernel delivers a
        //    partial FD subset with MSG_CTRUNC, and all received FDs must be closed cleanly.
        let eight_fds = [
            r1.as_fd(),
            r2.as_fd(),
            r3.as_fd(),
            r4.as_fd(),
            r1.as_fd(),
            r2.as_fd(),
            r3.as_fd(),
            r4.as_fd(),
        ];
        for _ in 0..16 {
            send_with_fds(&a, b"ctrunc", &eight_fds).unwrap();
            let mut tiny_cmsg = [MaybeUninit::<u8>::uninit(); cmsg_space!(ScmRights(1))];
            let err = recv_with_fds_in_cmsg(b.as_fd(), 64, 8, &mut tiny_cmsg).unwrap_err();
            assert_eq!(err, SockRecvError::ControlTruncated);
        }
        assert_eq!(
            count_open_fds(),
            fds_before,
            "partially received SCM_RIGHTS FDs leaked after MSG_CTRUNC rejection"
        );
    }

    #[test]
    fn split_socket_path_requires_a_plain_file_name() {
        for (path, parent, name) in [
            ("/run/d.sock", "/run", "d.sock"),
            ("/d.sock", "/", "d.sock"),
            ("d.sock", ".", "d.sock"),
            ("../x/..d", "../x", "..d"),
        ] {
            assert_eq!(
                split_socket_path(Path::new(path)),
                Ok((Path::new(parent), OsStr::new(name))),
                "{path:?}"
            );
        }
        for path in ["", "/", ".", "..", "/run/", "/run/.", "/run/.."] {
            assert_eq!(
                split_socket_path(Path::new(path)),
                Err(Errno::INVAL),
                "{path:?}"
            );
        }
    }

    #[test]
    fn set_socket_timeouts_enforces_recv_timeout() {
        let (_a, b) = make_seqpacket_pair();
        set_socket_timeouts(&b, Duration::from_millis(20)).unwrap();

        let err = recv_with_fds(&b, 64, 0).unwrap_err();
        assert_eq!(err, SockRecvError::Io(Errno::AGAIN));
    }

    #[test]
    #[allow(unsafe_code)]
    fn signalfd_blocks_and_drains_signals_cleanly() {
        let mut mask = SignalMask::empty().unwrap();
        mask.add(Signal::USR1).unwrap();
        let sfd = SignalFd::new(&mask).unwrap();
        assert!(fcntl_getfd(&sfd).unwrap().contains(FdFlags::CLOEXEC));

        // Direct SIGUSR1 strictly to this thread (where SignalFd blocked it) so it cannot
        // affect other test harness threads even under parallel `cargo test`.
        // SAFETY: `pthread_self()` is always a valid thread handle and `SIGUSR1` is blocked
        // on this thread by `sfd`.
        let rc = unsafe { libc::pthread_kill(libc::pthread_self(), libc::SIGUSR1) };
        assert_eq!(rc, 0);

        let drained = sfd.drain_signals().unwrap();
        assert_eq!(drained, vec![Signal::USR1]);
        assert!(sfd.drain_signals().unwrap().is_empty());

        // Drop restores the thread's previous signal mask cleanly.
        drop(sfd);
    }

    #[test]
    fn peer_cred_rejects_unconnected_and_non_socket_fds() {
        let unconnected = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        assert_eq!(peer_cred(&unconnected), Err(Errno::INVAL));

        let (pipe_read, _pipe_write) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        assert_eq!(peer_cred(&pipe_read), Err(Errno::NOTSOCK));
    }

    #[test]
    fn peer_cred_on_socketpair_reports_own_effective_identity() {
        let (a, _b) = make_seqpacket_pair();
        assert_eq!(
            peer_cred(&a),
            Ok(PeerCred {
                uid: HostUid(geteuid().as_raw()),
                gid: HostGid(getegid().as_raw()),
                pid: getpid(),
            })
        );
    }

    #[test]
    fn parse_peer_ucred_accepts_boundary_ids() {
        for (pid, uid, gid) in [
            (1, 0, 0),
            (2, 1000, 1001),
            (i32::MAX, u32::MAX - 1, u32::MAX - 1),
        ] {
            let cred = parse_peer_ucred(libc::ucred { pid, uid, gid }).unwrap();
            assert_eq!(cred.pid.as_raw_nonzero().get(), pid);
            assert_eq!(cred.uid, HostUid(uid));
            assert_eq!(cred.gid, HostGid(gid));
        }
    }

    #[test]
    fn parse_peer_ucred_rejects_non_positive_pid_and_sentinel_ids() {
        for (pid, uid, gid) in [
            (0, 1000, 1000),
            (-1, 1000, 1000),
            (i32::MIN, 1000, 1000),
            (1, u32::MAX, 1000),
            (1, 1000, u32::MAX),
        ] {
            assert_eq!(
                parse_peer_ucred(libc::ucred { pid, uid, gid }),
                Err(Errno::INVAL),
                "pid={pid} uid={uid} gid={gid}"
            );
        }
    }

    #[test]
    fn peer_cred_and_peer_pidfd_track_live_vs_exited_child() {
        let tmp = TempDir::new().unwrap();
        let sock_path = tmp.path().join("peer.sock");

        let listener = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let addr = SocketAddrUnix::new(&sock_path).unwrap();
        bind(&listener, &addr).unwrap();
        listen(&listener, 4).unwrap();

        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sys::sock::tests::peer_pidfd_child_helper",
                "--ignored",
            ])
            .env(ENV_PEER_SOCK, &sock_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();

        let conn = accept_with(&listener, SocketFlags::CLOEXEC).unwrap();
        set_socket_timeouts(&conn, Duration::from_secs(2)).unwrap();

        let cred = peer_cred(&conn).unwrap();
        assert_eq!(cred.pid.as_raw_nonzero().get() as u32, child.id());
        assert_eq!(cred.uid, HostUid(getuid().as_raw()));
        assert_eq!(cred.gid, HostGid(getgid().as_raw()));

        let pidfd = peer_pidfd(&conn).unwrap();
        assert!(fcntl_getfd(&pidfd).unwrap().contains(FdFlags::CLOEXEC));
        assert!(
            pidfd_is_alive(&pidfd).unwrap(),
            "child should still be alive while stdin pipe is open"
        );

        // Close child's stdin to let it exit cleanly (zero sleeps).
        drop(child.stdin.take());
        let exit = child.wait().unwrap();
        assert!(exit.success());

        assert!(
            !pidfd_is_alive(&pidfd).unwrap(),
            "pidfd must report exited once child terminates"
        );
    }

    #[test]
    #[ignore = "invoked as child process by peer_cred_and_peer_pidfd_track_live_vs_exited_child"]
    fn peer_pidfd_child_helper() {
        let Some(sock_path) = std::env::var_os(ENV_PEER_SOCK) else {
            return;
        };
        let sock = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let addr = SocketAddrUnix::new(sock_path).unwrap();
        connect(&sock, &addr).unwrap();

        // Block until parent closes stdin.
        let mut buf = [0u8; 16];
        let _ = std::io::stdin().read(&mut buf);
    }
}
