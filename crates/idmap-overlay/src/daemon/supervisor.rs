//! Strictly single-threaded `poll()` + `SignalFd` daemon supervisor with bounded disposable
//! per-connection `fork()` workers and monotonic `SIGKILL` watchdog deadlines.

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, chmod, fstat, openat, statat, unlinkat};
use rustix::io::{self, Errno};
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind, listen, socket_with,
};
use rustix::process::{Pid, Signal, WaitOptions, geteuid, kill_process, umask, waitpid};

use crate::sys::ns::fork_process;
use crate::sys::openat2::{OverflowUidPolicy, validate_safe_dir_chain};
use crate::sys::sock::{SignalFd, ignore_sigpipe, reset_signals_for_worker};

const LISTEN_BACKLOG: i32 = 64;

/// How long to stop accepting connections after a first failure, doubled for each further one.
const INITIAL_ACCEPT_BACKOFF: Duration = Duration::from_millis(10);

/// Upper bound on the time to stop accepting connections after repeated failures.
const MAX_ACCEPT_BACKOFF: Duration = Duration::from_millis(500);

/// Number of messages that [`LogRateLimiter`] allows at once after a quiet period.
const LOG_BURST: u64 = 16;

/// How long to wait before trying again to kill a worker.
const KILL_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Listening Unix `SOCK_SEQPACKET` socket managed by the supervisor.
pub enum ListenerSocket {
    /// Inherited via systemd socket activation (FD `3`); MUST NOT be unlinked on shutdown.
    Systemd(OwnedFd),
    /// Bound directly by this daemon process; unlinked when the supervisor ends, but not if this
    /// value is dropped before that.
    Bound {
        fd: OwnedFd,
        path: PathBuf,
        entry: BoundSocketEntry,
    },
}

impl ListenerSocket {
    /// Returns the path given to [`bind_seqpacket_listener`] if this socket was bound directly.
    #[must_use]
    pub fn bound_path(&self) -> Option<&Path> {
        match self {
            Self::Systemd(_) => None,
            Self::Bound { path, .. } => Some(path.as_path()),
        }
    }
}

/// The directory entry of a socket bound by this process, identified by its inode.
///
/// `fstat` on the socket descriptor itself describes an inode of the kernel's internal `sockfs`
/// instead of this one.
pub struct BoundSocketEntry {
    parent_fd: OwnedFd,
    file_name: OsString,
    dev: u64,
    ino: u64,
}

impl BoundSocketEntry {
    /// Opens the entry `file_name` in `parent_fd` that `bind` has just created under
    /// `umask(0o777)`. Returns it along with an `O_PATH` descriptor for the same inode.
    ///
    /// Returns `Errno::PERM` if the entry cannot be that socket: it must be a socket owned by the
    /// effective UID, with mode 0, on the same filesystem as its directory.
    fn open_new(parent_fd: OwnedFd, file_name: &OsStr) -> io::Result<(Self, OwnedFd)> {
        let sock_opath = openat(
            &parent_fd,
            file_name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let parent_st = fstat(&parent_fd)?;
        let st = fstat(&sock_opath)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Socket
            || st.st_dev != parent_st.st_dev
            || st.st_uid != geteuid().as_raw()
            || st.st_mode & 0o7777 != 0
        {
            return Err(Errno::PERM);
        }
        let entry = Self {
            parent_fd,
            file_name: file_name.to_owned(),
            dev: st.st_dev,
            ino: st.st_ino,
        };
        Ok((entry, sock_opath))
    }

    /// Removes the entry, unless it has been replaced by another file.
    ///
    /// The listening socket must still be open. It keeps the inode in use, so that no replacement
    /// can have the same inode number.
    fn unlink_if_unchanged(&self) {
        let Ok(st) = statat(&self.parent_fd, &self.file_name, AtFlags::SYMLINK_NOFOLLOW) else {
            return;
        };
        if FileType::from_raw_mode(st.st_mode) == FileType::Socket
            && (st.st_dev, st.st_ino) == (self.dev, self.ino)
        {
            let _ = unlinkat(&self.parent_fd, &self.file_name, AtFlags::empty());
        }
    }
}

struct UmaskGuard(Mode);

impl UmaskGuard {
    fn set(mask: Mode) -> Self {
        Self(umask(mask))
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        let _ = umask(self.0);
    }
}

/// Splits a socket path into its directory and file name, without normalizing either.
///
/// Returns `Errno::INVAL` if the last component is empty, `.` or `..`.
fn split_socket_path(path: &Path) -> io::Result<(&Path, &OsStr)> {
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

/// Binds a non-blocking, close-on-exec `AF_UNIX` `SOCK_SEQPACKET` listening socket at `path`
/// and applies `mode` (e.g. `0o666`).
///
/// The directory of `path` must pass [`validate_safe_dir_chain`] for the effective UID, so that
/// only this user and root can replace the socket. Otherwise returns `Errno::PERM`.
///
/// Creates the socket with mode `0o000` (via a scoped `umask(0o777)` RAII guard) and calls
/// `listen()` **before** widening permissions to `mode`, eliminating both the permissive-window
/// race and the pre-listen `ECONNREFUSED` race.
///
/// If an existing socket file is present at `path`, unlinks it before binding. Refuses to unlink
/// non-socket entries (regular files, directories, symlinks), failing closed with `EEXIST`.
///
/// On failure, removes the new socket file only if it was verified to be the one just bound.
///
/// # Preconditions
///
/// Must be called from a single-threaded process because `umask(2)` is process-global.
pub fn bind_seqpacket_listener(path: &Path, mode: u32) -> io::Result<ListenerSocket> {
    let (parent, file_name) = split_socket_path(path)?;
    let (canonical_parent, parent_fd) = validate_safe_dir_chain(
        parent,
        geteuid().as_raw(),
        OverflowUidPolicy::UnmappedAncestorsOnly,
    )?;

    match statat(&parent_fd, file_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Socket => {
            unlinkat(&parent_fd, file_name, AtFlags::empty())?;
        }
        Ok(_) => return Err(Errno::EXIST),
        Err(Errno::NOENT) => {}
        Err(e) => return Err(e),
    }

    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    let addr = SocketAddrUnix::new(canonical_parent.join(file_name))?;
    {
        let _umask_guard = UmaskGuard::set(Mode::from_raw_mode(0o777));
        bind(&fd, &addr)?;
    }

    let (entry, sock_opath) = BoundSocketEntry::open_new(parent_fd, file_name)?;
    // `fchmod` does not accept an `O_PATH` descriptor, but its link in `/proc` leads to the inode
    // that was just verified.
    let sock_link = format!("/proc/self/fd/{}", sock_opath.as_raw_fd());
    if let Err(err) =
        listen(&fd, LISTEN_BACKLOG).and_then(|()| chmod(sock_link, Mode::from_raw_mode(mode)))
    {
        entry.unlink_if_unchanged();
        return Err(err);
    }

    Ok(ListenerSocket::Bound {
        fd,
        path: path.to_path_buf(),
        entry,
    })
}

/// Runtime parameters for [`run_supervisor`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SupervisorOptions {
    pub max_workers: usize,
    pub worker_timeout: Duration,
    pub shutdown_grace: Duration,
}

/// Counters reported when [`run_supervisor`] exits cleanly after `SIGTERM` / `SIGINT`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SupervisorStats {
    pub accepted_connections: u64,
    pub reaped_workers: u64,
    pub timed_out_workers: u64,
    pub poll_iterations: u64,
}

/// Narrow seam invoked inside each disposable forked worker process.
///
/// The supervisor invokes `handle_connection` strictly inside the forked child (after closing
/// supervisor FDs and resetting signal state). [`fork_process`] then terminates the child with the
/// returned code, or `127` on panic. Taking `&mut self` lets production workers drop owned
/// privileged FDs (such as `allow_root_fds`) inside the child before calling `setns`.
pub trait WorkerHandler {
    fn handle_connection(&mut self, client_fd: OwnedFd) -> i32;
}

impl<F> WorkerHandler for F
where
    F: FnMut(OwnedFd) -> i32,
{
    fn handle_connection(&mut self, client_fd: OwnedFd) -> i32 {
        self(client_fd)
    }
}

struct ActiveWorker {
    pid: Pid,
    /// When to kill the worker, or to try again if that failed.
    deadline: Instant,
    /// Nothing is left to do but wait for the worker to be reaped.
    killed: bool,
}

/// RAII cleanup guard for a self-bound socket, explicitly disarmed inside forked children.
///
/// Must be dropped before the listening socket, as [`BoundSocketEntry::unlink_if_unchanged`]
/// requires.
struct BoundSocketGuard(Option<BoundSocketEntry>);

impl BoundSocketGuard {
    /// Closes the descriptor of the directory without unlinking the socket.
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for BoundSocketGuard {
    fn drop(&mut self) {
        if let Some(entry) = &self.0 {
            entry.unlink_if_unchanged();
        }
    }
}

fn reap_exited_workers(
    active_workers: &mut Vec<ActiveWorker>,
    stats: &mut SupervisorStats,
) -> io::Result<()> {
    loop {
        match waitpid(None, WaitOptions::NOHANG) {
            Ok(Some((pid, _status))) => {
                if let Some(pos) = active_workers.iter().position(|w| w.pid == pid) {
                    active_workers.swap_remove(pos);
                    stats.reaped_workers += 1;
                }
            }
            Ok(None) | Err(Errno::CHILD) => return Ok(()),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Returns the time `timeout` after `now`, or `now` itself if that time cannot be represented.
///
/// An absurdly long timeout therefore expires at once, instead of panicking or never expiring.
fn deadline_after(now: Instant, timeout: Duration) -> Instant {
    now.checked_add(timeout).unwrap_or(now)
}

/// Pauses accepting connections for increasing times while accepting or forking keeps failing.
///
/// A failed `accept4` can leave the connection queued. Without a pause, `poll()` would report the
/// listener as ready again at once, and the supervisor would spin.
struct AcceptBackoff {
    next_delay: Duration,
    retry_at: Option<Instant>,
}

impl AcceptBackoff {
    fn new() -> Self {
        Self {
            next_delay: INITIAL_ACCEPT_BACKOFF,
            retry_at: None,
        }
    }

    /// Starts a pause at `now`, twice as long as the previous one up to [`MAX_ACCEPT_BACKOFF`].
    fn record_failure(&mut self, now: Instant) {
        self.retry_at = Some(deadline_after(now, self.next_delay));
        self.next_delay = (self.next_delay * 2).min(MAX_ACCEPT_BACKOFF);
    }

    /// Ends the pause and makes the next one short again.
    fn reset(&mut self) {
        *self = Self::new();
    }

    /// Returns when the current pause ends, or `None` if there is none at `now`.
    fn active_until(&self, now: Instant) -> Option<Instant> {
        self.retry_at.filter(|&retry_at| now < retry_at)
    }
}

/// Whether the supervisor currently waits for new connections.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum AcceptState {
    Accepting,
    /// Not before the given time, because accepting or forking failed.
    PausedUntil(Instant),
    /// Not until a worker exits, or never again because of a shutdown.
    Stopped,
}

impl AcceptState {
    fn new(can_accept: bool, backoff: &AcceptBackoff, now: Instant) -> Self {
        if !can_accept {
            Self::Stopped
        } else if let Some(retry_at) = backoff.active_until(now) {
            Self::PausedUntil(retry_at)
        } else {
            Self::Accepting
        }
    }
}

/// Returns whether the supervisor should try again after `accept4` failed with `err`: resources
/// may become available, or only that one connection was affected.
fn is_recoverable_accept_error(err: Errno) -> bool {
    matches!(
        err,
        Errno::MFILE
            | Errno::NFILE
            | Errno::NOMEM
            | Errno::NOBUFS
            | Errno::CONNRESET
            | Errno::CONNABORTED
            | Errno::PROTO
            | Errno::PERM
    )
}

/// Token bucket that allows [`LOG_BURST`] messages at once and one per second after that.
struct LogRateLimiter {
    tokens: u64,
    /// When the last token was added. Always the time of the last call while the bucket is full.
    last_refill: Instant,
    suppressed: u64,
}

impl LogRateLimiter {
    fn new(now: Instant) -> Self {
        Self {
            tokens: LOG_BURST,
            last_refill: now,
            suppressed: 0,
        }
    }

    /// Decides about one message at `now`. Returns `None` if it must be dropped, and otherwise the
    /// number of messages dropped since the last one that was allowed.
    fn allow(&mut self, now: Instant) -> Option<u64> {
        let refill = now.saturating_duration_since(self.last_refill).as_secs();
        self.tokens = self.tokens.saturating_add(refill).min(LOG_BURST);
        self.last_refill = if self.tokens == LOG_BURST {
            self.last_refill.max(now)
        } else {
            // Keep the rest of the current second for the next token.
            deadline_after(self.last_refill, Duration::from_secs(refill))
        };

        if self.tokens == 0 {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        self.tokens -= 1;
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// Formats the log line for a recoverable failure of `action`, with a final newline.
fn format_failure_log_line(action: &str, err: Errno, suppressed: u64) -> String {
    let note = match suppressed {
        0 => String::new(),
        n => format!(" ({n} earlier messages suppressed)"),
    };
    format!("idmap-overlayd: failed to {action}: {err}{note}\n")
}

/// Logs a recoverable failure of `action` to stderr, unless `limiter` drops the message.
fn log_failure(limiter: &mut LogRateLimiter, now: Instant, action: &str, err: Errno) {
    if let Some(suppressed) = limiter.allow(now) {
        let line = format_failure_log_line(action, err, suppressed);
        // There is nowhere to report a failure, and `eprintln!` would panic on it.
        let _ = std::io::stderr().write_all(line.as_bytes());
    }
}

/// Records the `result` of sending `SIGKILL` to `worker` at `now`.
///
/// Returns the error if the worker may still be running. Its deadline is then moved to
/// [`KILL_RETRY_DELAY`] after `now`, so that [`enforce_deadlines`] tries again.
fn apply_watchdog_kill_result(
    worker: &mut ActiveWorker,
    result: io::Result<()>,
    now: Instant,
) -> Option<Errno> {
    match result {
        Ok(()) | Err(Errno::SRCH) => {
            worker.killed = true;
            None
        }
        Err(err) => {
            worker.deadline = deadline_after(now, KILL_RETRY_DELAY);
            Some(err)
        }
    }
}

/// Sends `SIGKILL` to `worker` with `kill`, and logs a failure.
///
/// The entry must stay in `active_workers` until `waitpid` reaps it, so that zombies cannot leak
/// and `SIGKILL` is never sent to a recycled PID.
fn kill_worker(
    worker: &mut ActiveWorker,
    now: Instant,
    log_limiter: &mut LogRateLimiter,
    kill: impl FnOnce(Pid) -> io::Result<()>,
) {
    let result = kill(worker.pid);
    if let Some(err) = apply_watchdog_kill_result(worker, result, now) {
        let action = format!("kill worker {}", worker.pid.as_raw_nonzero());
        log_failure(log_limiter, now, &action, err);
    }
}

/// Kills every worker whose deadline has passed. If that fails, tries again on a later call.
fn enforce_deadlines(
    active_workers: &mut [ActiveWorker],
    now: Instant,
    stats: &mut SupervisorStats,
    log_limiter: &mut LogRateLimiter,
    mut kill: impl FnMut(Pid) -> io::Result<()>,
) {
    for worker in active_workers {
        if !worker.killed && now >= worker.deadline {
            kill_worker(worker, now, log_limiter, &mut kill);
            if worker.killed {
                stats.timed_out_workers += 1;
            }
        }
    }
}

/// Kills all remaining workers once `shutdown_deadline` has passed, and clears it.
///
/// This happens only once, because [`enforce_deadlines`] tries again to kill a worker for which it
/// failed. A deadline left in the past would make `poll()` return at once every time.
fn enforce_shutdown_deadline(
    active_workers: &mut [ActiveWorker],
    shutdown_deadline: &mut Option<Instant>,
    now: Instant,
    log_limiter: &mut LogRateLimiter,
    mut kill: impl FnMut(Pid) -> io::Result<()>,
) {
    if shutdown_deadline
        .take_if(|deadline| now >= *deadline)
        .is_some()
    {
        for worker in active_workers.iter_mut().filter(|worker| !worker.killed) {
            kill_worker(worker, now, log_limiter, &mut kill);
        }
    }
}

fn compute_poll_timeout(
    active_workers: &[ActiveWorker],
    shutdown_deadline: Option<Instant>,
    accept_state: AcceptState,
    now: Instant,
) -> Option<Timespec> {
    let mut earliest: Option<Instant> = None;

    for worker in active_workers {
        if !worker.killed {
            earliest = Some(match earliest {
                Some(cur) => cur.min(worker.deadline),
                None => worker.deadline,
            });
        }
    }

    if let Some(sd) = shutdown_deadline
        && active_workers.iter().any(|w| !w.killed)
    {
        earliest = Some(match earliest {
            Some(cur) => cur.min(sd),
            None => sd,
        });
    }

    if let AcceptState::PausedUntil(retry_at) = accept_state {
        earliest = Some(match earliest {
            Some(cur) => cur.min(retry_at),
            None => retry_at,
        });
    }

    let deadline = earliest?;
    let remaining = deadline.saturating_duration_since(now);
    Some(Timespec {
        tv_sec: i64::try_from(remaining.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(remaining.subsec_nanos()),
    })
}

fn poll_supervisor(
    signal_fd: BorrowedFd<'_>,
    listen_fd: Option<BorrowedFd<'_>>,
    timeout: Option<Timespec>,
) -> io::Result<(bool, bool)> {
    loop {
        let mut fds_two;
        let mut fds_one;
        let slice: &mut [PollFd<'_>] = if let Some(ref lfd) = listen_fd {
            fds_two = [
                PollFd::new(&signal_fd, PollFlags::IN),
                PollFd::new(lfd, PollFlags::IN),
            ];
            &mut fds_two
        } else {
            fds_one = [PollFd::new(&signal_fd, PollFlags::IN)];
            &mut fds_one
        };

        match poll(slice, timeout.as_ref()) {
            Ok(_) => {
                let sig_revents = slice[0].revents();
                if sig_revents.contains(PollFlags::NVAL) {
                    return Err(Errno::BADF);
                }
                if sig_revents.contains(PollFlags::ERR) {
                    return Err(Errno::IO);
                }
                let sig_ready = sig_revents.contains(PollFlags::IN);

                let listen_ready = if let Some(listen_pfd) = slice.get(1) {
                    let revents = listen_pfd.revents();
                    if revents.contains(PollFlags::NVAL) {
                        return Err(Errno::BADF);
                    }
                    if revents.contains(PollFlags::ERR) {
                        return Err(Errno::IO);
                    }
                    revents.intersects(PollFlags::IN | PollFlags::HUP)
                } else {
                    false
                };
                return Ok((sig_ready, listen_ready));
            }
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Runs the strictly single-threaded daemon accept/reap/watchdog loop until `SIGTERM` or
/// `SIGINT` arrives and all active workers have been reaped.
///
/// # Preconditions
///
/// Must be called from a strictly single-threaded process.
pub fn run_supervisor(
    listener: ListenerSocket,
    opts: SupervisorOptions,
    handler: &mut impl WorkerHandler,
) -> io::Result<SupervisorStats> {
    if opts.max_workers == 0 {
        return Err(Errno::INVAL);
    }

    let (listen_fd, entry) = match listener {
        ListenerSocket::Systemd(fd) => (fd, None),
        ListenerSocket::Bound { fd, entry, .. } => (fd, Some(entry)),
    };
    // Each forked worker takes and closes these FDs. The parent always keeps them. The guard is
    // declared after `listener`, so that an early return drops it first.
    let mut listener = Some(listen_fd);
    let mut unlink_guard = BoundSocketGuard(entry);
    ignore_sigpipe()?;
    let mut signal_fd = Some(SignalFd::new_supervisor()?);

    let mut active_workers: Vec<ActiveWorker> = Vec::with_capacity(opts.max_workers);
    let mut stats = SupervisorStats::default();
    let mut shutting_down = false;
    let mut shutdown_deadline: Option<Instant> = None;
    let mut backoff = AcceptBackoff::new();
    let mut log_limiter = LogRateLimiter::new(Instant::now());
    let sigkill = |pid| kill_process(pid, Signal::KILL);

    loop {
        let (Some(signals), Some(listen_socket)) = (&signal_fd, &listener) else {
            return Err(Errno::BADF);
        };
        reap_exited_workers(&mut active_workers, &mut stats)?;

        let now = Instant::now();
        enforce_deadlines(
            &mut active_workers,
            now,
            &mut stats,
            &mut log_limiter,
            sigkill,
        );

        if shutting_down {
            if active_workers.is_empty() {
                break;
            }
            enforce_shutdown_deadline(
                &mut active_workers,
                &mut shutdown_deadline,
                now,
                &mut log_limiter,
                sigkill,
            );
        }

        let can_accept = !shutting_down && active_workers.len() < opts.max_workers;
        let accept_state = AcceptState::new(can_accept, &backoff, now);
        let timeout = compute_poll_timeout(&active_workers, shutdown_deadline, accept_state, now);
        // Omit `listen_fd` from `poll()` while saturated (`active_workers.len() >= max_workers`) or
        // backing off, to avoid level-triggered POLLIN busy-spin and apply clean kernel
        // listen-backlog pressure.
        let poll_listen_fd = match accept_state {
            AcceptState::Accepting => Some(listen_socket.as_fd()),
            AcceptState::PausedUntil(_) | AcceptState::Stopped => None,
        };

        stats.poll_iterations += 1;
        let (sig_ready, listen_ready) = poll_supervisor(signals.as_fd(), poll_listen_fd, timeout)?;

        if sig_ready {
            for sig in signals.drain_signals()? {
                match sig {
                    Signal::CHILD => {
                        reap_exited_workers(&mut active_workers, &mut stats)?;
                    }
                    Signal::TERM | Signal::INT if !shutting_down => {
                        shutting_down = true;
                        shutdown_deadline =
                            Some(deadline_after(Instant::now(), opts.shutdown_grace));
                    }
                    _ => {}
                }
            }
        }

        if listen_ready && !shutting_down {
            while active_workers.len() < opts.max_workers
                && let Some(listen_socket) = &listener
            {
                // Explicitly omit SOCK_NONBLOCK on accepted `cfd` so blocking SO_RCVTIMEO /
                // SO_SNDTIMEO work cleanly inside the disposable worker.
                match accept_with(listen_socket.as_fd(), SocketFlags::CLOEXEC) {
                    Ok(cfd) => {
                        stats.accepted_connections += 1;
                        // `cfd` moves into the closure, so `fork_process` closes the parent's copy
                        // on both success and failure.
                        let forked = fork_process(|| {
                            unlink_guard.disarm();
                            drop(listener.take());
                            if let Some(signal_fd) = signal_fd.take() {
                                signal_fd.close_without_restoring_mask();
                            }
                            if reset_signals_for_worker().is_err() {
                                return 126;
                            }
                            handler.handle_connection(cfd)
                        });
                        match forked {
                            Ok(pid) => {
                                backoff.reset();
                                active_workers.push(ActiveWorker {
                                    pid,
                                    deadline: deadline_after(Instant::now(), opts.worker_timeout),
                                    killed: false,
                                });
                            }
                            Err(e) => {
                                let now = Instant::now();
                                backoff.record_failure(now);
                                log_failure(&mut log_limiter, now, "start a worker", e);
                                break;
                            }
                        }
                    }
                    Err(Errno::AGAIN) => break,
                    Err(Errno::INTR) => continue,
                    Err(e) if is_recoverable_accept_error(e) => {
                        let now = Instant::now();
                        backoff.record_failure(now);
                        log_failure(&mut log_limiter, now, "accept a connection", e);
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }

    // `signal_fd` still blocks signals here, so another `SIGTERM` cannot end the process before the
    // socket is unlinked.
    drop(unlink_guard);
    drop(listener);
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn deadline_after_expires_at_once_on_overflow() {
        let now = Instant::now();
        let timeout = Duration::from_millis(250);
        assert_eq!(deadline_after(now, timeout).duration_since(now), timeout);
        assert_eq!(deadline_after(now, Duration::ZERO), now);
        assert_eq!(deadline_after(now, Duration::MAX), now);
    }

    #[test]
    fn compute_poll_timeout_picks_earliest_unkilled_deadline() {
        let now = Instant::now();
        let dummy_pid = rustix::process::getpid();

        // No active workers -> infinite wait (None).
        assert!(compute_poll_timeout(&[], None, AcceptState::Accepting, now).is_none());

        // Only killed workers -> None (waiting purely for SIGCHLD on signalfd).
        let killed_only = [ActiveWorker {
            pid: dummy_pid,
            deadline: now + Duration::from_millis(50),
            killed: true,
        }];
        assert!(compute_poll_timeout(&killed_only, None, AcceptState::Stopped, now).is_none());

        // Picks earliest live worker deadline.
        let workers = [
            ActiveWorker {
                pid: dummy_pid,
                deadline: now + Duration::from_secs(5),
                killed: false,
            },
            ActiveWorker {
                pid: dummy_pid,
                deadline: now + Duration::from_millis(250),
                killed: false,
            },
        ];
        let ts = compute_poll_timeout(&workers, None, AcceptState::Accepting, now).unwrap();
        assert_eq!(ts.tv_sec, 0);
        assert_eq!(ts.tv_nsec, 250_000_000);

        // Shutdown grace earlier than worker deadline wins.
        let ts_sd = compute_poll_timeout(
            &workers,
            Some(now + Duration::from_millis(50)),
            AcceptState::Stopped,
            now,
        )
        .unwrap();
        assert_eq!(ts_sd.tv_sec, 0);
        assert_eq!(ts_sd.tv_nsec, 50_000_000);
    }

    /// Creates a worker that has not been killed. Its PID is that of the test process, so it must
    /// never be passed to a real `kill`.
    fn live_worker(deadline: Instant) -> ActiveWorker {
        ActiveWorker {
            pid: rustix::process::getpid(),
            deadline,
            killed: false,
        }
    }

    #[test]
    fn apply_watchdog_kill_result_retries_unless_worker_is_gone() {
        let long_past = Instant::now();
        let now = long_past + Duration::from_secs(60);
        for result in [Ok(()), Err(Errno::SRCH)] {
            let mut worker = live_worker(long_past);
            assert_eq!(apply_watchdog_kill_result(&mut worker, result, now), None);
            assert!(worker.killed, "{result:?}");
        }
        for err in [Errno::PERM, Errno::NOMEM] {
            let mut worker = live_worker(long_past);
            assert_eq!(
                apply_watchdog_kill_result(&mut worker, Err(err), now),
                Some(err)
            );
            assert!(!worker.killed, "{err:?}");
            // Counted from `now`, not from the old deadline, which would still be in the past.
            assert_eq!(worker.deadline, now + Duration::from_secs(1), "{err:?}");
        }
    }

    #[test]
    fn enforce_deadlines_retries_each_second_until_worker_is_killed() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        for last_result in [Ok(()), Err(Errno::SRCH)] {
            let mut workers = [live_worker(start), live_worker(at(60_000))];
            let mut stats = SupervisorStats::default();
            let mut limiter = LogRateLimiter::new(start);
            // Returns how often `enforce_deadlines` tried to kill a worker.
            let mut enforce = |workers: &mut [ActiveWorker], now, result| {
                let mut attempts = 0;
                enforce_deadlines(workers, now, &mut stats, &mut limiter, |_| {
                    attempts += 1;
                    result
                });
                (attempts, stats.timed_out_workers)
            };

            assert_eq!(enforce(&mut workers, at(0), Err(Errno::PERM)), (1, 0));
            assert_eq!(enforce(&mut workers, at(999), Err(Errno::PERM)), (0, 0));
            let ts = compute_poll_timeout(&workers, None, AcceptState::Stopped, at(0)).unwrap();
            assert_eq!((ts.tv_sec, ts.tv_nsec), (1, 0));
            assert_eq!(enforce(&mut workers, at(1000), Err(Errno::PERM)), (1, 0));
            assert_eq!(enforce(&mut workers, at(2000), last_result), (1, 1));
            assert_eq!(enforce(&mut workers, at(10_000), Err(Errno::PERM)), (0, 1));
            assert_eq!(workers.map(|worker| worker.killed), [true, false]);
        }
    }

    #[test]
    fn enforce_shutdown_deadline_leaves_failed_kills_to_the_watchdog() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut workers = [live_worker(at(60_000)), live_worker(at(60_000))];
        workers[0].killed = true;
        let mut shutdown_deadline = Some(at(2000));
        let mut stats = SupervisorStats::default();
        let mut limiter = LogRateLimiter::new(start);
        let mut attempts = 0;
        let mut kill = |_| {
            attempts += 1;
            if attempts == 1 {
                Err(Errno::PERM)
            } else {
                Ok(())
            }
        };

        for (now, want_deadline) in [(at(1999), Some(at(2000))), (at(2000), None)] {
            enforce_shutdown_deadline(
                &mut workers,
                &mut shutdown_deadline,
                now,
                &mut limiter,
                &mut kill,
            );
            assert_eq!(shutdown_deadline, want_deadline);
        }
        assert!(!workers[1].killed);
        // Sleeps until the next attempt instead of spinning.
        let ts = compute_poll_timeout(&workers, shutdown_deadline, AcceptState::Stopped, at(2000))
            .unwrap();
        assert_eq!((ts.tv_sec, ts.tv_nsec), (1, 0));

        enforce_deadlines(&mut workers, at(3000), &mut stats, &mut limiter, &mut kill);
        assert!(workers[1].killed);
        assert_eq!(attempts, 2);
    }

    #[test]
    fn compute_poll_timeout_wakes_up_when_accept_pause_ends() {
        let now = Instant::now();
        let ms = Duration::from_millis;
        let worker = |deadline, killed| ActiveWorker {
            pid: rustix::process::getpid(),
            deadline,
            killed,
        };
        let timeout = |workers: &[ActiveWorker], shutdown_deadline, accept_state| {
            compute_poll_timeout(workers, shutdown_deadline, accept_state, now)
                .map(|ts| Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32))
        };
        let paused = AcceptState::PausedUntil(now + ms(20));

        assert_eq!(timeout(&[], None, paused), Some(ms(20)));
        assert_eq!(timeout(&[worker(now, true)], None, paused), Some(ms(20)));
        assert_eq!(
            timeout(&[worker(now + ms(30), false)], None, paused),
            Some(ms(20))
        );
        assert_eq!(
            timeout(&[worker(now + ms(10), false)], None, paused),
            Some(ms(10))
        );
        // Less than a millisecond is not rounded to a zero timeout.
        let short = AcceptState::PausedUntil(now + Duration::from_nanos(1));
        assert_eq!(timeout(&[], None, short), Some(Duration::from_nanos(1)));
        for state in [AcceptState::Accepting, AcceptState::Stopped] {
            assert_eq!(timeout(&[], None, state), None, "{state:?}");
        }
    }

    #[test]
    fn accept_state_depends_on_capacity_and_active_backoff() {
        let now = Instant::now();
        let mut backoff = AcceptBackoff::new();
        assert_eq!(
            AcceptState::new(true, &backoff, now),
            AcceptState::Accepting
        );

        backoff.record_failure(now);
        let retry_at = now + INITIAL_ACCEPT_BACKOFF;
        assert_eq!(
            AcceptState::new(true, &backoff, now),
            AcceptState::PausedUntil(retry_at)
        );
        assert_eq!(
            AcceptState::new(true, &backoff, retry_at),
            AcceptState::Accepting
        );
        // Shutting down or at capacity: the end of a pause is no reason to wake up.
        assert_eq!(AcceptState::new(false, &backoff, now), AcceptState::Stopped);
    }

    #[test]
    fn accept_backoff_doubles_up_to_the_maximum_until_reset() {
        let start = Instant::now();
        let mut backoff = AcceptBackoff::new();
        assert_eq!(backoff.active_until(start), None);

        let mut now = start;
        for delay_ms in [10, 20, 40, 80, 160, 320, 500, 500] {
            backoff.record_failure(now);
            let retry_at = now + Duration::from_millis(delay_ms);
            assert_eq!(backoff.active_until(now), Some(retry_at), "{delay_ms} ms");
            let just_before = retry_at - Duration::from_nanos(1);
            assert_eq!(backoff.active_until(just_before), Some(retry_at));
            assert_eq!(backoff.active_until(retry_at), None);
            // The next failure comes long after the pause, which must not shorten the next one.
            now = retry_at + Duration::from_secs(60);
        }

        backoff.record_failure(now);
        backoff.reset();
        assert_eq!(backoff.active_until(now), None);
        backoff.record_failure(now);
        assert_eq!(
            backoff.active_until(now),
            Some(now + INITIAL_ACCEPT_BACKOFF)
        );
    }

    #[test]
    fn is_recoverable_accept_error_excludes_broken_listeners() {
        for err in [
            Errno::MFILE,
            Errno::NFILE,
            Errno::NOMEM,
            Errno::NOBUFS,
            Errno::CONNRESET,
            Errno::CONNABORTED,
            Errno::PROTO,
            Errno::PERM,
        ] {
            assert!(is_recoverable_accept_error(err), "{err:?}");
        }
        for err in [
            Errno::BADF,
            Errno::INVAL,
            Errno::NOTSOCK,
            Errno::OPNOTSUPP,
            Errno::FAULT,
        ] {
            assert!(!is_recoverable_accept_error(err), "{err:?}");
        }
    }

    /// Uses up all tokens of `limiter` at `now`.
    fn drain_burst(limiter: &mut LogRateLimiter, now: Instant) {
        for i in 0..16 {
            assert_eq!(limiter.allow(now), Some(0), "message {i}");
        }
        assert_eq!(limiter.allow(now), None);
    }

    #[test]
    fn log_rate_limiter_allows_burst_then_one_message_per_second() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut limiter = LogRateLimiter::new(start);
        drain_burst(&mut limiter, start);

        assert_eq!(limiter.allow(at(999)), None);
        // Reports the two dropped messages once.
        assert_eq!(limiter.allow(at(1000)), Some(2));
        assert_eq!(limiter.allow(at(1000)), None);
        // The 700 ms left over at 2700 ms count towards the token at 3000 ms.
        assert_eq!(limiter.allow(at(2700)), Some(1));
        assert_eq!(limiter.allow(at(2999)), None);
        assert_eq!(limiter.allow(at(3000)), Some(1));
        // Several seconds add several tokens.
        assert_eq!(limiter.allow(at(5000)), Some(0));
        assert_eq!(limiter.allow(at(5000)), Some(0));
        assert_eq!(limiter.allow(at(5000)), None);
    }

    #[test]
    fn log_rate_limiter_never_saves_up_more_than_one_burst() {
        let start = Instant::now();
        let mut limiter = LogRateLimiter::new(start);
        // Time spent with a full bucket must not count towards the next token.
        let first = start + Duration::from_millis(900);
        drain_burst(&mut limiter, first);
        assert_eq!(limiter.allow(start + Duration::from_millis(1100)), None);

        // The two dropped messages are reported after a long quiet period, then a burst is left.
        let later = start + Duration::from_secs(3600);
        assert_eq!(limiter.allow(later), Some(2));
        for i in 1..16 {
            assert_eq!(limiter.allow(later), Some(0), "message {i}");
        }
        assert_eq!(limiter.allow(later), None);

        // An earlier time neither panics nor adds tokens.
        assert_eq!(limiter.allow(start), None);
        assert_eq!(limiter.allow(later + Duration::from_secs(1)), Some(2));
    }

    #[test]
    fn failure_log_line_mentions_suppressed_messages_only_if_there_are_any() {
        let err = Errno::MFILE;
        assert_eq!(
            format_failure_log_line("accept a connection", err, 0),
            format!("idmap-overlayd: failed to accept a connection: {err}\n")
        );
        assert_eq!(
            format_failure_log_line("start a worker", err, 3),
            format!(
                "idmap-overlayd: failed to start a worker: {err} (3 earlier messages suppressed)\n"
            )
        );
    }
}
