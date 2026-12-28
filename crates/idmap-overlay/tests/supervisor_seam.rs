#![forbid(unsafe_code)]

//! Strictly single-threaded (`harness = false`) integration tests for the `idmap-overlayd`
//! supervisor (`fork()`, `poll()`, `SignalFd`, `max_workers` backpressure, `SIGCHLD` coalescing,
//! `CLOCK_MONOTONIC` `SIGKILL` watchdog, and graceful `SIGTERM` shutdown).
//!
//! Because this binary runs with `harness = false`, `main()` executes on the sole process thread
//! (zero background libtest threads), upholding the single-threaded precondition for `fork()` and
//! ensuring process-directed `SIGTERM` / `SIGCHLD` signals are delivered strictly through
//! `SignalFd`. Only tests that wait for a spawned `idmap-overlayd` binary sleep, between bounded
//! retries.

use std::fs;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread::sleep;
use std::time::{Duration, Instant};

use idmap_overlay::backend::{LayerConfigBackend, MountError, WorkerPauseCreds};
use idmap_overlay::daemon::supervisor::{
    ListenerSocket, SupervisorOptions, SupervisorStats, WorkerHandler, bind_seqpacket_listener,
    run_supervisor,
};
use idmap_overlay::daemon::worker::MountWorker;
use idmap_overlay::sys::mount::fstatfs_magic;
use idmap_overlay::sys::ns::{fork_process, lookup_username_by_uid_isolated};
use idmap_overlay::sys::sock::{SockRecvError, recv_with_fds, send_with_fds, set_socket_timeouts};
use idmap_overlay_core::ids::{HostGid, HostUid};
use idmap_overlay_core::mount_policy::{PropagatedMountFlags, is_allowed_fs_magic};
use idmap_overlay_core::path_policy::ValidatedRelativeLayers;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{self, Errno, FdFlags, fcntl_setfd};
use rustix::net::{
    AddressFamily, Shutdown, SocketAddrUnix, SocketFlags, SocketType, bind, connect, listen,
    shutdown, socket_with, socketpair,
};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{
    DumpableBehavior, Pid, Resource, Rlimit, Signal, WaitOptions, WaitStatus, dumpable_behavior,
    getgid, getpid, getrlimit, getuid, kill_process, setrlimit, waitpid,
};
use rustix::thread::{CapabilitySet, capabilities};
use tempfile::TempDir;

/// Creates a temporary directory that only its owner can write to, whatever the umask is.
/// [`bind_seqpacket_listener`] refuses any other directory.
fn private_temp_dir() -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn read_exact(fd: impl AsFd, buf: &mut [u8]) {
    let fd = fd.as_fd();
    let mut off = 0;
    while off < buf.len() {
        match io::read(fd, &mut buf[off..]) {
            Ok(0) => panic!(
                "unexpected EOF while reading pipe (got {off}/{} bytes)",
                buf.len()
            ),
            Ok(n) => off += n,
            Err(Errno::INTR) => continue,
            Err(e) => panic!("pipe read failed: {e}"),
        }
    }
}

fn write_all(fd: impl AsFd, data: &[u8]) {
    let fd = fd.as_fd();
    let mut off = 0;
    while off < data.len() {
        match io::write(fd, &data[off..]) {
            Ok(0) => panic!("unexpected zero-byte pipe write"),
            Ok(n) => off += n,
            Err(Errno::INTR) => continue,
            Err(e) => panic!("pipe write failed: {e}"),
        }
    }
}

fn encode_stats(stats: SupervisorStats) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&stats.accepted_connections.to_le_bytes());
    out[8..16].copy_from_slice(&stats.reaped_workers.to_le_bytes());
    out[16..24].copy_from_slice(&stats.timed_out_workers.to_le_bytes());
    out[24..32].copy_from_slice(&stats.poll_iterations.to_le_bytes());
    out
}

fn decode_stats(bytes: [u8; 32]) -> SupervisorStats {
    SupervisorStats {
        accepted_connections: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        reaped_workers: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        timed_out_workers: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        poll_iterations: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
    }
}

fn try_connect_seqpacket(sock_path: &Path) -> io::Result<OwnedFd> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    set_socket_timeouts(&fd, Duration::from_secs(5)).unwrap();
    let addr = SocketAddrUnix::new(sock_path).unwrap();
    connect(&fd, &addr)?;
    Ok(fd)
}

fn connect_seqpacket(sock_path: &Path) -> OwnedFd {
    try_connect_seqpacket(sock_path).unwrap()
}

/// Calls `attempt` until it returns a value, and panics if that takes more than 10 seconds.
fn retry_until<T>(what: &str, mut attempt: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(value) = attempt() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        sleep(Duration::from_millis(10));
    }
}

/// Kills and reaps a child process that is still running when a test ends or fails.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        // Does nothing if the child has been reaped already.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_child(pid: Pid) -> WaitStatus {
    loop {
        match waitpid(Some(pid), WaitOptions::empty()) {
            Ok(Some((_, status))) => return status,
            Ok(None) => panic!("blocking waitpid returned None"),
            Err(Errno::INTR) => continue,
            Err(e) => panic!("waitpid failed: {e}"),
        }
    }
}

fn wait_child_success(pid: Pid) {
    let status = wait_child(pid);
    assert!(
        status.exited() && status.exit_status() == Some(0),
        "supervisor child exited abnormally: {status:?}"
    );
}

struct RemoveFileOnDrop<'a>(&'a Path);

impl Drop for RemoveFileOnDrop<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0);
    }
}

fn test_fork_process_confines_child_to_closure() {
    let tmp = TempDir::new().unwrap();
    let marker = tmp.path().join("parent-guard");
    fs::write(&marker, b"").unwrap();
    let parent_guard = RemoveFileOnDrop(&marker);

    let panicking = fork_process(|| {
        std::panic::set_hook(Box::new(|_| {}));
        panic!("simulated child panic");
    })
    .unwrap();
    assert_eq!(wait_child(panicking).exit_status(), Some(127));
    assert!(
        marker.exists(),
        "child panic unwound into the parent's frame"
    );

    let (r, w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let returning = fork_process(move || {
        write_all(&w, b"C");
        42
    })
    .unwrap();
    assert_eq!(wait_child(returning).exit_status(), Some(42));
    assert!(marker.exists(), "child ran the parent's destructors");

    // One byte, then EOF: only the child ran the closure, and the parent's copy of `w` is closed.
    let mut buf = [0u8; 8];
    assert_eq!(io::read(&r, &mut buf), Ok(1));
    assert_eq!(io::read(&r, &mut buf), Ok(0));

    drop(parent_guard);
    assert!(!marker.exists());
}

/// Overwrites `errno` with `ENOENT` and removes its file when dropped.
struct ClobberErrnoOnDrop<'a>(&'a Path);

impl Drop for ClobberErrnoOnDrop<'_> {
    fn drop(&mut self) {
        fs::remove_file(self.0).unwrap();
        fs::remove_file(self.0).unwrap_err();
    }
}

fn test_fork_process_failure_drops_closure_and_keeps_fork_errno() {
    if getuid().is_root() {
        eprintln!("supervisor_seam: skipping fork failure test (RLIMIT_NPROC does not bind root)");
        return;
    }
    let tmp = TempDir::new().unwrap();
    let marker = tmp.path().join("closure-capture");
    fs::write(&marker, b"").unwrap();
    let capture = ClobberErrnoOnDrop(&marker);

    let saved = getrlimit(Resource::Nproc);
    setrlimit(
        Resource::Nproc,
        Rlimit {
            current: Some(0),
            maximum: saved.maximum,
        },
    )
    .unwrap();
    let result = fork_process(move || {
        let _capture = capture;
        0
    });
    setrlimit(Resource::Nproc, saved).unwrap();

    if let Ok(pid) = result {
        wait_child(pid);
    }
    assert_eq!(result, Err(Errno::AGAIN));
    assert!(!marker.exists(), "failed fork must drop the closure");
}

fn test_isolated_username_lookup_requires_privileges_and_reaps_child() {
    let effective = capabilities(None).unwrap().effective;
    if effective.contains(CapabilitySet::SETGID) {
        eprintln!("supervisor_seam: skipping unprivileged username lookup test (has CAP_SETGID)");
        return;
    }
    let uid = HostUid(getuid().as_raw());
    let gid = HostGid(getgid().as_raw());
    // The child cannot clear its supplementary groups, and must report that instead of running the
    // lookup with them.
    assert_eq!(
        lookup_username_by_uid_isolated(uid, uid, gid),
        Err(Errno::PERM)
    );
    assert_eq!(
        waitpid(None, WaitOptions::NOHANG).unwrap_err(),
        Errno::CHILD,
        "the helper child must already be reaped"
    );
}

fn test_backpressure_max_workers_saturation() {
    let tmp = private_temp_dir();
    let sock_path = tmp.path().join("backpressure.sock");
    let listener = bind_seqpacket_listener(&sock_path, 0o600).unwrap();

    let (entered_r, entered_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let (release_r, release_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let (stats_r, stats_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();

    let mut parent_ends = Some((entered_r, release_w, stats_r));
    let sup_pid = fork_process(|| {
        let (entered_w, release_r, stats_w) = (entered_w, release_r, stats_w);
        drop(parent_ends.take());
        let opts = SupervisorOptions {
            max_workers: 2,
            worker_timeout: Duration::from_secs(5),
            shutdown_grace: Duration::from_secs(2),
        };
        let mut handler = |cfd: OwnedFd| -> i32 {
            write_all(&entered_w, b"E");
            let mut token = [0u8; 1];
            read_exact(&release_r, &mut token);
            send_with_fds(&cfd, b"ok", &[]).unwrap();
            0
        };
        let stats = run_supervisor(listener, opts, &mut handler).unwrap();
        write_all(&stats_w, &encode_stats(stats));
        0
    })
    .unwrap();
    let (entered_r, release_w, stats_r) = parent_ends.unwrap();

    // Connect 3 clients while max_workers = 2.
    let c1 = connect_seqpacket(&sock_path);
    let c2 = connect_seqpacket(&sock_path);
    let c3 = connect_seqpacket(&sock_path);

    // First 2 workers enter concurrently.
    let mut entered = [0u8; 2];
    read_exact(&entered_r, &mut entered);
    assert_eq!(&entered, b"EE");

    // 3rd client must remain queued in the kernel backlog while saturated (not accepted yet).
    let mut pfd = [PollFd::new(&entered_r, PollFlags::IN)];
    let wait = Timespec {
        tv_sec: 0,
        tv_nsec: 40_000_000, // 40ms
    };
    let ready = poll(&mut pfd, Some(&wait)).unwrap();
    assert_eq!(
        ready, 0,
        "3rd worker must not be spawned while active_workers == max_workers"
    );

    // Release 1 worker -> slot frees -> 3rd client is immediately accepted!
    write_all(&release_w, b"R");
    let mut third = [0u8; 1];
    read_exact(&entered_r, &mut third);
    assert_eq!(&third, b"E");

    // Release remaining 2 workers and verify all 3 clients receive their reply.
    write_all(&release_w, b"RR");
    for client in [&c1, &c2, &c3] {
        let (payload, fds) = recv_with_fds(client, 64, 0).unwrap();
        assert_eq!(payload, b"ok");
        assert!(fds.is_empty());
    }

    // Graceful shutdown via SIGTERM.
    kill_process(sup_pid, Signal::TERM).unwrap();
    wait_child_success(sup_pid);

    let mut raw_stats = [0u8; 32];
    read_exact(&stats_r, &mut raw_stats);
    let stats = decode_stats(raw_stats);
    assert_eq!(stats.accepted_connections, 3);
    assert_eq!(stats.reaped_workers, 3);
    assert_eq!(stats.timed_out_workers, 0);
    assert!(
        stats.poll_iterations < 50,
        "supervisor busy-spun while saturated: {} poll iterations",
        stats.poll_iterations
    );
    assert!(!sock_path.exists(), "self-bound socket must be unlinked");
}

fn test_sigchld_coalescing_and_zero_zombies() {
    let tmp = private_temp_dir();
    let sock_path = tmp.path().join("coalesce.sock");
    let listener = bind_seqpacket_listener(&sock_path, 0o600).unwrap();
    let (stats_r, stats_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();

    let mut parent_end = Some(stats_r);
    let sup_pid = fork_process(|| {
        let stats_w = stats_w;
        drop(parent_end.take());
        let opts = SupervisorOptions {
            max_workers: 8,
            worker_timeout: Duration::from_secs(5),
            shutdown_grace: Duration::from_secs(2),
        };
        let mut handler = |cfd: OwnedFd| -> i32 {
            send_with_fds(&cfd, b"fast", &[]).unwrap();
            0
        };
        let stats = run_supervisor(listener, opts, &mut handler).unwrap();
        write_all(&stats_w, &encode_stats(stats));
        0
    })
    .unwrap();
    let stats_r = parent_end.unwrap();

    // Burst 3 waves of 8 concurrent connections (24 total) to trigger SIGCHLD coalescing.
    for _wave in 0..3 {
        let clients: Vec<OwnedFd> = (0..8).map(|_| connect_seqpacket(&sock_path)).collect();
        for c in &clients {
            let (payload, fds) = recv_with_fds(c, 64, 0).unwrap();
            assert_eq!(payload, b"fast");
            assert!(fds.is_empty());
        }
    }

    kill_process(sup_pid, Signal::TERM).unwrap();
    wait_child_success(sup_pid);

    let mut raw_stats = [0u8; 32];
    read_exact(&stats_r, &mut raw_stats);
    let stats = decode_stats(raw_stats);
    assert_eq!(stats.accepted_connections, 24);
    assert_eq!(stats.reaped_workers, 24);
    assert_eq!(stats.timed_out_workers, 0);
    assert!(!sock_path.exists());
}

fn test_stalled_worker_sigkill_watchdog() {
    let tmp = private_temp_dir();
    let sock_path = tmp.path().join("watchdog.sock");
    let listener = bind_seqpacket_listener(&sock_path, 0o600).unwrap();

    let (stalled_pid_r, stalled_pid_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let (never_close_r, _never_close_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let (stats_r, stats_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();

    let mut parent_ends = Some((stalled_pid_r, _never_close_w, stats_r));
    let sup_pid = fork_process(|| {
        let (stalled_pid_w, never_close_r, stats_w) = (stalled_pid_w, never_close_r, stats_w);
        drop(parent_ends.take());
        let opts = SupervisorOptions {
            max_workers: 1,
            worker_timeout: Duration::from_millis(150),
            shutdown_grace: Duration::from_secs(2),
        };
        let mut handler = |cfd: OwnedFd| -> i32 {
            let (req, _) = recv_with_fds(&cfd, 64, 0).unwrap();
            if req == b"stall" {
                let my_pid = getpid().as_raw_nonzero().get();
                write_all(&stalled_pid_w, &my_pid.to_le_bytes());
                // Block forever until supervisor's monotonic watchdog sends SIGKILL.
                let mut buf = [0u8; 1];
                let _ = io::read(&never_close_r, &mut buf);
                0
            } else {
                send_with_fds(&cfd, b"pong", &[]).unwrap();
                0
            }
        };
        let stats = run_supervisor(listener, opts, &mut handler).unwrap();
        write_all(&stats_w, &encode_stats(stats));
        0
    })
    .unwrap();
    let (stalled_pid_r, _never_close_w, stats_r) = parent_ends.unwrap();

    // Launch stalled worker.
    let c_stall = connect_seqpacket(&sock_path);
    send_with_fds(&c_stall, b"stall", &[]).unwrap();

    // Confirm stalled worker entered handler and is blocked.
    let mut pid_bytes = [0u8; 4];
    read_exact(&stalled_pid_r, &mut pid_bytes);
    let stalled_pid = i32::from_le_bytes(pid_bytes);
    assert!(stalled_pid > 0);

    // Watchdog kills stalled worker on deadline -> client sees PeerClosed.
    let err = recv_with_fds(&c_stall, 64, 0).unwrap_err();
    assert_eq!(err, SockRecvError::PeerClosed);

    // Immediately connect another client; with max_workers = 1, succeeding proves the killed
    // worker was reaped and its slot was freed (no zombie leak).
    let c_ok = connect_seqpacket(&sock_path);
    send_with_fds(&c_ok, b"ping", &[]).unwrap();
    let (reply, _) = recv_with_fds(&c_ok, 64, 0).unwrap();
    assert_eq!(reply, b"pong");

    kill_process(sup_pid, Signal::TERM).unwrap();
    wait_child_success(sup_pid);

    let mut raw_stats = [0u8; 32];
    read_exact(&stats_r, &mut raw_stats);
    let stats = decode_stats(raw_stats);
    assert_eq!(stats.accepted_connections, 2);
    assert_eq!(stats.reaped_workers, 2);
    assert_eq!(stats.timed_out_workers, 1);
    assert!(!sock_path.exists());
}

fn test_graceful_shutdown_sigterm_and_panic_isolation() {
    let tmp = private_temp_dir();

    // Case A: Self-bound socket is unlinked on SIGTERM, and a worker panic stays in the worker.
    let bound_path = tmp.path().join("bound.sock");
    let bound_listener = bind_seqpacket_listener(&bound_path, 0o600).unwrap();

    let sup_bound = fork_process(|| {
        let opts = SupervisorOptions {
            max_workers: 2,
            worker_timeout: Duration::from_secs(5),
            shutdown_grace: Duration::from_secs(2),
        };
        let mut handler = |cfd: OwnedFd| -> i32 {
            let (req, _) = recv_with_fds(&cfd, 64, 0).unwrap();
            if req == b"panic" {
                std::panic::set_hook(Box::new(|_| {}));
                panic!("simulated worker panic");
            }
            send_with_fds(&cfd, b"ready", &[]).unwrap();
            0
        };
        let _ = run_supervisor(bound_listener, opts, &mut handler).unwrap();
        0
    })
    .unwrap();

    // Panic in worker 1 must not harm supervisor; worker 2 still succeeds immediately.
    let c_panic = connect_seqpacket(&bound_path);
    send_with_fds(&c_panic, b"panic", &[]).unwrap();
    assert_eq!(
        recv_with_fds(&c_panic, 64, 0).unwrap_err(),
        SockRecvError::PeerClosed
    );

    let c_probe = connect_seqpacket(&bound_path);
    send_with_fds(&c_probe, b"hello", &[]).unwrap();
    assert_eq!(recv_with_fds(&c_probe, 64, 0).unwrap().0, b"ready");

    // Supervisor has definitely initialized SignalFd; SIGTERM triggers clean exit + unlink.
    kill_process(sup_bound, Signal::TERM).unwrap();
    wait_child_success(sup_bound);
    assert!(
        !bound_path.exists(),
        "self-bound socket must be unlinked on SIGTERM"
    );

    // Case B: Systemd-activated listener MUST NOT be unlinked on SIGTERM.
    let sd_path = tmp.path().join("systemd.sock");
    let sd_fd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    bind(&sd_fd, &SocketAddrUnix::new(&sd_path).unwrap()).unwrap();
    listen(&sd_fd, 16).unwrap();
    let sd_listener = ListenerSocket::Systemd(sd_fd);

    let sup_sd = fork_process(|| {
        let opts = SupervisorOptions {
            max_workers: 2,
            worker_timeout: Duration::from_secs(5),
            shutdown_grace: Duration::from_secs(2),
        };
        let mut handler = |cfd: OwnedFd| -> i32 {
            send_with_fds(&cfd, b"sd-ok", &[]).unwrap();
            0
        };
        let _ = run_supervisor(sd_listener, opts, &mut handler).unwrap();
        0
    })
    .unwrap();

    let c_sd = connect_seqpacket(&sd_path);
    assert_eq!(recv_with_fds(&c_sd, 64, 0).unwrap().0, b"sd-ok");

    kill_process(sup_sd, Signal::TERM).unwrap();
    wait_child_success(sup_sd);
    assert!(
        sd_path.exists(),
        "systemd-activated socket path must NOT be unlinked by daemon"
    );
}

fn test_bind_seqpacket_listener_modes_stale_unlink_and_umask_restore() {
    let tmp = private_temp_dir();
    let sock_path = tmp.path().join("daemon.sock");

    // Capture current umask cleanly (single-threaded binary) and assert restoration.
    let initial_umask = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let _ = rustix::process::umask(initial_umask);

    let listener = bind_seqpacket_listener(&sock_path, 0o660).unwrap();
    assert_eq!(listener.bound_path(), Some(sock_path.as_path()));
    let mode = fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660);
    let after_umask = rustix::process::umask(initial_umask);
    assert_eq!(
        after_umask, initial_umask,
        "bind_seqpacket_listener must restore previous umask"
    );
    drop(listener);

    // Stale socket file is cleanly unlinked and re-bound.
    let listener2 = bind_seqpacket_listener(&sock_path, 0o600).unwrap();
    let mode2 = fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode2, 0o600);
    drop(listener2);

    // Regular file at target path is NEVER unlinked (fails closed with EEXIST).
    let reg_path = tmp.path().join("important.txt");
    fs::write(&reg_path, b"keep").unwrap();
    assert_eq!(
        bind_seqpacket_listener(&reg_path, 0o666).err(),
        Some(Errno::EXIST)
    );
    assert_eq!(fs::read(&reg_path).unwrap(), b"keep");
}

fn test_bind_seqpacket_listener_rejects_unsafe_parent_and_other_files() {
    let tmp = private_temp_dir();
    let base = tmp.path();

    // Others could replace the socket in these directories, even in the sticky one.
    for mode in [0o777, 0o770, 0o1777] {
        let parent = base.join(format!("{mode:o}"));
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            bind_seqpacket_listener(&parent.join("d.sock"), 0o600).err(),
            Some(Errno::PERM),
            "{mode:o}"
        );
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0, "{mode:o}");
    }

    // A symlink is rejected even if it leads to a stale socket, and nothing is removed.
    let target = base.join("target.sock");
    drop(UnixDatagram::bind(&target).unwrap());
    let link = base.join("link.sock");
    symlink(&target, &link).unwrap();
    let dir = base.join("dir");
    fs::create_dir(&dir).unwrap();
    // With umask 0002, it would be writable by the group.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    for path in [&link, &dir] {
        assert_eq!(
            bind_seqpacket_listener(path, 0o600).err(),
            Some(Errno::EXIST),
            "{path:?}"
        );
    }
    assert_eq!(fs::read_link(&link).unwrap(), target);
    let target_type = fs::symlink_metadata(&target).unwrap().file_type();
    assert!(target_type.is_socket());
    assert!(dir.is_dir());

    // A symlink to the directory is fine.
    let dir_link = base.join("dir_link");
    symlink(&dir, &dir_link).unwrap();
    let _listener = bind_seqpacket_listener(&dir_link.join("d.sock"), 0o640).unwrap();
    let meta = fs::symlink_metadata(dir.join("d.sock")).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
}

/// Returns whether this process has a descriptor open for the directory `dir`.
fn has_open_dir(dir: &Path) -> bool {
    fs::read_dir("/proc/self/fd")
        .unwrap()
        .any(|fd| fs::read_link(fd.unwrap().path()).is_ok_and(|target| target == dir))
}

fn test_supervisor_unlinks_only_the_socket_it_bound() {
    type Replace = fn(&Path);
    let cases: [(&str, Option<Replace>); 3] = [
        ("unchanged", None),
        ("file", Some(|path| fs::write(path, b"keep").unwrap())),
        (
            "socket",
            Some(|path| drop(UnixDatagram::bind(path).unwrap())),
        ),
    ];
    for (name, replace) in cases {
        let tmp = private_temp_dir();
        let dir = fs::canonicalize(tmp.path()).unwrap();
        let sock_path = dir.join("d.sock");
        let listener = bind_seqpacket_listener(&sock_path, 0o600).unwrap();
        assert!(has_open_dir(&dir));

        let sup_pid = fork_process(|| {
            let opts = SupervisorOptions {
                max_workers: 1,
                worker_timeout: Duration::from_secs(5),
                shutdown_grace: Duration::from_secs(2),
            };
            let mut handler = |cfd: OwnedFd| -> i32 {
                let reply: &[u8] = if has_open_dir(&dir) { b"leak" } else { b"ok" };
                send_with_fds(&cfd, reply, &[]).unwrap();
                0
            };
            let _ = run_supervisor(listener, opts, &mut handler).unwrap();
            0
        })
        .unwrap();

        let client = connect_seqpacket(&sock_path);
        let reply = recv_with_fds(&client, 64, 0);

        let replacement = replace.map(|replace| {
            fs::remove_file(&sock_path).unwrap();
            replace(&sock_path);
            fs::symlink_metadata(&sock_path).unwrap().ino()
        });
        kill_process(sup_pid, Signal::TERM).unwrap();
        wait_child_success(sup_pid);
        // Checked only now, because a failure must not leave the supervisor running.
        assert_eq!(reply.unwrap().0, b"ok", "{name}");
        let left = fs::symlink_metadata(&sock_path).ok().map(|meta| meta.ino());
        assert_eq!(left, replacement, "{name}");
    }
}

/// Backend for workers that must stop before mounting.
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

fn test_mount_worker_disables_dumpable_before_first_receive() {
    assert_eq!(dumpable_behavior(), Ok(DumpableBehavior::Dumpable));

    let worker_pid = fork_process(|| {
        // The child inherits the flag, so only the worker can have cleared it below.
        assert_eq!(dumpable_behavior(), Ok(DumpableBehavior::Dumpable));

        let (client, server) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        drop(client);
        let mut worker = MountWorker {
            allow_roots: Vec::new(),
            subuid_path: PathBuf::from("/nonexistent-subuid"),
            subgid_path: PathBuf::from("/nonexistent-subgid"),
            check_nsswitch_subuid: false,
            check_nsswitch_subgid: false,
            io_timeout: Duration::from_secs(2),
            backend: DummyBackend,
        };
        // The peer is already gone, so the worker returns 0 from its first receive.
        assert_eq!(worker.handle_connection(server), 0);
        assert_eq!(dumpable_behavior(), Ok(DumpableBehavior::NotDumpable));
        0
    })
    .unwrap();
    wait_child_success(worker_pid);

    assert_eq!(dumpable_behavior(), Ok(DumpableBehavior::Dumpable));
}

fn test_daemon_binary_cli_fail_fast() {
    let bin = env!("CARGO_BIN_EXE_idmap-overlayd");

    // 1. --version exits 0 with binary name.
    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    let stdout = String::from_utf8_lossy(&ver.stdout);
    assert!(stdout.contains("idmap-overlayd"));

    // 2. Missing --allow-root exits with code 2 and explicit stderr diagnostic.
    let missing = Command::new(bin)
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    let missing_err = String::from_utf8_lossy(&missing.stderr);
    assert!(
        missing_err.contains("--allow-root"),
        "expected --allow-root diagnostic, got: {missing_err}"
    );

    let tmp = TempDir::new().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let allow_dir = tmp.path().join("allow");
    let mp_ok = tmp.path().join("mp_ok");
    let mp_bad = tmp.path().join("mp_bad");
    fs::create_dir(&allow_dir).unwrap();
    fs::create_dir(&mp_ok).unwrap();
    fs::create_dir(&mp_bad).unwrap();
    fs::set_permissions(&mp_ok, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&mp_bad, fs::Permissions::from_mode(0o700)).unwrap();

    // 3. 0700 --priv-mp rejected with 0111 traversal-bit diagnostic.
    let bad_mp = Command::new(bin)
        .args([
            "--allow-root",
            allow_dir.to_str().unwrap(),
            "--priv-mp",
            mp_bad.to_str().unwrap(),
            "--socket",
            tmp.path().join("unused.sock").to_str().unwrap(),
        ])
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .output()
        .unwrap();
    assert_eq!(bad_mp.status.code(), Some(2));
    let bad_mp_err = String::from_utf8_lossy(&bad_mp.stderr);
    assert!(
        bad_mp_err.contains("0111"),
        "expected 0111 traversal-bit diagnostic, got: {bad_mp_err}"
    );
    assert!(
        !tmp.path().join("unused.sock").exists(),
        "failed startup must not leave a bound socket behind"
    );

    // 4. Valid 0755 --allow-root & --priv-mp but neither LISTEN_FDS nor --socket exits 2 with
    //    the exact missing-socket diagnostic (not a priv-mp failure).
    let no_sock = Command::new(bin)
        .args([
            "--allow-root",
            allow_dir.to_str().unwrap(),
            "--priv-mp",
            mp_ok.to_str().unwrap(),
        ])
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .output()
        .unwrap();
    assert_eq!(no_sock.status.code(), Some(2));
    let no_sock_err = String::from_utf8_lossy(&no_sock.stderr);
    assert!(
        no_sock_err.contains("LISTEN_FDS") && no_sock_err.contains("--socket"),
        "expected missing LISTEN_FDS/--socket diagnostic, got: {no_sock_err}"
    );

    // 5. Malformed LISTEN_FDS fails closed with exit code 2 and LISTEN_FDS diagnostic, before the
    //    missing --socket and the bad --priv-mp are noticed.
    let bad_sd = Command::new(bin)
        .args([
            "--allow-root",
            allow_dir.to_str().unwrap(),
            "--priv-mp",
            mp_bad.to_str().unwrap(),
        ])
        .env_remove("LISTEN_PID")
        .env("LISTEN_FDS", "notanumber")
        .output()
        .unwrap();
    assert_eq!(bad_sd.status.code(), Some(2));
    let bad_sd_err = String::from_utf8_lossy(&bad_sd.stderr);
    assert!(
        bad_sd_err.contains("malformed LISTEN_FDS"),
        "expected malformed LISTEN_FDS diagnostic, got: {bad_sd_err}"
    );
}

fn test_daemon_binary_closes_inherited_fds_at_startup() {
    let tmp = TempDir::new().unwrap();
    let magic = fstatfs_magic(fs::File::open(tmp.path()).unwrap()).unwrap();
    if !is_allowed_fs_magic(magic) {
        eprintln!(
            "supervisor_seam: skipping inherited FD test (TMPDIR filesystem {magic:#x} is not allowed)"
        );
        return;
    }
    let allow_dir = tmp.path().join("allow");
    let mp = tmp.path().join("mp");
    fs::create_dir(&allow_dir).unwrap();
    fs::create_dir(&mp).unwrap();
    for dir in [tmp.path(), &mp] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let sock_path = tmp.path().join("daemon.sock");

    let (read_end, write_end) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    // Only the write end is inherited.
    fcntl_setfd(&write_end, FdFlags::empty()).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_idmap-overlayd"))
        .arg("--allow-root")
        .arg(&allow_dir)
        .arg("--priv-mp")
        .arg(&mp)
        .arg("--socket")
        .arg(&sock_path)
        .env_remove("LISTEN_PID")
        .env_remove("LISTEN_FDS")
        .spawn()
        .unwrap();
    let mut daemon = KillOnDrop(child);
    drop(write_end);

    // Fails while the socket does not exist, is not listening, or still has mode 0.
    let client = retry_until("idmap-overlayd to listen", || {
        let status = daemon.0.try_wait().unwrap();
        assert_eq!(status, None, "idmap-overlayd exited during startup");
        try_connect_seqpacket(&sock_path).ok()
    });
    // A worker hangs up on a client that sends nothing. By then, the daemon handles signals.
    shutdown(&client, Shutdown::Write).unwrap();
    assert_eq!(
        recv_with_fds(&client, 64, 0).unwrap_err(),
        SockRecvError::PeerClosed
    );

    // The daemon held the only write end, so EOF means that it was closed.
    let timeout = Timespec {
        tv_sec: 10,
        tv_nsec: 0,
    };
    let ready = poll(&mut [PollFd::new(&read_end, PollFlags::IN)], Some(&timeout)).unwrap();
    assert_eq!(ready, 1, "idmap-overlayd kept an inherited FD open");
    assert_eq!(io::read(&read_end, &mut [0u8; 1]), Ok(0));
    let status = daemon.0.try_wait().unwrap();
    assert_eq!(status, None, "the pipe was closed by the daemon exiting");

    kill_process(Pid::from_child(&daemon.0), Signal::TERM).unwrap();
    let status = retry_until("idmap-overlayd to exit", || daemon.0.try_wait().unwrap());
    assert!(status.success(), "{status}");
    assert!(!sock_path.exists(), "socket must be unlinked on SIGTERM");
}

fn main() {
    test_fork_process_confines_child_to_closure();
    test_fork_process_failure_drops_closure_and_keeps_fork_errno();
    test_isolated_username_lookup_requires_privileges_and_reaps_child();
    test_bind_seqpacket_listener_modes_stale_unlink_and_umask_restore();
    test_bind_seqpacket_listener_rejects_unsafe_parent_and_other_files();
    test_supervisor_unlinks_only_the_socket_it_bound();
    test_backpressure_max_workers_saturation();
    test_sigchld_coalescing_and_zero_zombies();
    test_stalled_worker_sigkill_watchdog();
    test_graceful_shutdown_sigterm_and_panic_isolation();
    test_mount_worker_disables_dumpable_before_first_receive();
    test_daemon_binary_cli_fail_fast();
    test_daemon_binary_closes_inherited_fds_at_startup();
    println!("supervisor_seam: all 13 single-threaded supervisor/daemon tests passed");
}
