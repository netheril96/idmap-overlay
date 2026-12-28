//! Strictly single-threaded `poll()` + `SignalFd` daemon supervisor with bounded disposable
//! per-connection `fork()` workers and monotonic `SIGKILL` watchdog deadlines.

use std::fs;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, chmod};
use rustix::io::{self, Errno};
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind, listen, socket_with,
};
use rustix::process::{Pid, Signal, WaitOptions, kill_process, umask, waitpid};

use crate::sys::ns::fork_process;
use crate::sys::sock::{SignalFd, ignore_sigpipe, reset_signals_for_worker};

const LISTEN_BACKLOG: i32 = 64;

/// Listening Unix `SOCK_SEQPACKET` socket managed by the supervisor.
pub enum ListenerSocket {
    /// Inherited via systemd socket activation (FD `3`); MUST NOT be unlinked on shutdown.
    Systemd(OwnedFd),
    /// Bound directly by this daemon process; unlinked on graceful shutdown.
    Bound { fd: OwnedFd, path: PathBuf },
}

impl ListenerSocket {
    /// Returns a borrowed descriptor to the underlying listening socket.
    #[must_use]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            Self::Systemd(fd) | Self::Bound { fd, .. } => fd.as_fd(),
        }
    }

    /// Returns the filesystem path to unlink on shutdown if this socket was bound directly.
    #[must_use]
    pub fn bound_path(&self) -> Option<&Path> {
        match self {
            Self::Systemd(_) => None,
            Self::Bound { path, .. } => Some(path.as_path()),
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

/// Binds a non-blocking, close-on-exec `AF_UNIX` `SOCK_SEQPACKET` listening socket at `path`
/// and applies `mode` (e.g. `0o666`).
///
/// Creates the socket with mode `0o000` (via a scoped `umask(0o777)` RAII guard) and calls
/// `listen()` **before** widening permissions via `chmod(path, mode)`, eliminating both the
/// permissive-window race and the pre-listen `ECONNREFUSED` race.
///
/// If an existing socket file is present at `path`, unlinks it before binding. Refuses to unlink
/// non-socket entries (regular files, directories, symlinks), failing closed with `EEXIST`.
///
/// # Preconditions
///
/// Must be called from a single-threaded process because `umask(2)` is process-global.
pub fn bind_seqpacket_listener(path: &Path, mode: u32) -> io::Result<ListenerSocket> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(Errno::EXIST);
            }
            fs::remove_file(path).map_err(io_error_to_errno)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_error_to_errno(e)),
    }

    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )?;
    let addr = SocketAddrUnix::new(path)?;
    {
        let _umask_guard = UmaskGuard::set(Mode::from_raw_mode(0o777));
        bind(&fd, &addr)?;
    }

    if let Err(err) =
        listen(&fd, LISTEN_BACKLOG).and_then(|()| chmod(path, Mode::from_raw_mode(mode)))
    {
        let _ = fs::remove_file(path);
        return Err(err);
    }

    Ok(ListenerSocket::Bound {
        fd,
        path: path.to_path_buf(),
    })
}

fn io_error_to_errno(err: std::io::Error) -> Errno {
    err.raw_os_error()
        .map_or(Errno::IO, Errno::from_raw_os_error)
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
    deadline: Instant,
    killed: bool,
}

/// RAII cleanup guard for self-bound socket paths, explicitly disarmed inside forked children.
struct BoundSocketGuard(Option<PathBuf>);

impl BoundSocketGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for BoundSocketGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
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

fn enforce_deadlines(
    active_workers: &mut [ActiveWorker],
    now: Instant,
    stats: &mut SupervisorStats,
) {
    for worker in active_workers {
        if !worker.killed && now >= worker.deadline {
            // Send SIGKILL but keep the entry in `active_workers` until `waitpid` reaps it so
            // zombies cannot leak and SIGKILL is never sent twice or to a recycled PID.
            let _ = kill_process(worker.pid, Signal::KILL);
            worker.killed = true;
            stats.timed_out_workers += 1;
        }
    }
}

fn compute_poll_timeout(
    active_workers: &[ActiveWorker],
    shutdown_deadline: Option<Instant>,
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

    let mut unlink_guard = BoundSocketGuard(listener.bound_path().map(Path::to_path_buf));
    ignore_sigpipe()?;
    // Each forked worker takes and closes these two FDs. The parent always keeps them.
    let mut signal_fd = Some(SignalFd::new_supervisor()?);
    let mut listener = Some(listener);

    let mut active_workers: Vec<ActiveWorker> = Vec::with_capacity(opts.max_workers);
    let mut stats = SupervisorStats::default();
    let mut shutting_down = false;
    let mut shutdown_deadline: Option<Instant> = None;

    loop {
        let (Some(signals), Some(listen_socket)) = (&signal_fd, &listener) else {
            return Err(Errno::BADF);
        };
        reap_exited_workers(&mut active_workers, &mut stats)?;

        let now = Instant::now();
        enforce_deadlines(&mut active_workers, now, &mut stats);

        if shutting_down {
            if active_workers.is_empty() {
                break;
            }
            if let Some(sd) = shutdown_deadline
                && now >= sd
            {
                for worker in &mut active_workers {
                    if !worker.killed {
                        let _ = kill_process(worker.pid, Signal::KILL);
                        worker.killed = true;
                    }
                }
            }
        }

        let timeout = compute_poll_timeout(&active_workers, shutdown_deadline, now);
        // Omit `listen_fd` from `poll()` while saturated (`active_workers.len() >= max_workers`)
        // to avoid level-triggered POLLIN busy-spin and apply clean kernel listen-backlog pressure.
        let poll_listen_fd = if !shutting_down && active_workers.len() < opts.max_workers {
            Some(listen_socket.as_fd())
        } else {
            None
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
                            Ok(pid) => active_workers.push(ActiveWorker {
                                pid,
                                deadline: deadline_after(Instant::now(), opts.worker_timeout),
                                killed: false,
                            }),
                            Err(_) => break,
                        }
                    }
                    Err(Errno::AGAIN | Errno::CONNABORTED | Errno::PROTO) => break,
                    Err(Errno::INTR) => continue,
                    Err(e) => return Err(e),
                }
            }
        }
    }

    drop(listener);
    drop(unlink_guard);
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(compute_poll_timeout(&[], None, now).is_none());

        // Only killed workers -> None (waiting purely for SIGCHLD on signalfd).
        let killed_only = [ActiveWorker {
            pid: dummy_pid,
            deadline: now + Duration::from_millis(50),
            killed: true,
        }];
        assert!(compute_poll_timeout(&killed_only, None, now).is_none());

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
        let ts = compute_poll_timeout(&workers, None, now).unwrap();
        assert_eq!(ts.tv_sec, 0);
        assert_eq!(ts.tv_nsec, 250_000_000);

        // Shutdown grace earlier than worker deadline wins.
        let ts_sd =
            compute_poll_timeout(&workers, Some(now + Duration::from_millis(50)), now).unwrap();
        assert_eq!(ts_sd.tv_sec, 0);
        assert_eq!(ts_sd.tv_nsec, 50_000_000);
    }
}
