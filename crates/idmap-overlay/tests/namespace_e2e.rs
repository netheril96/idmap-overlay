#![deny(unsafe_code)]

//! Unprivileged 3-level namespace end-to-end integration test (`U0/tmpfs -> U1 -> U2`)
//! exercising the REAL compiled `idmap-overlayd` and `idmap-overlay-client` binaries across
//! all functional, security, systemd-activation, concurrency/watchdog, and on-disk invariants.
//!
//! Runs with `harness = false` so the outer process is strictly single-threaded before calling
//! `fork()` and `unshare(CLONE_NEWUSER | CLONE_NEWNS)`.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use idmap_overlay::client::ENV_SOCKET_PATH;
use idmap_overlay::client::whiteout::WHITEOUT_MARKER_XATTR;
use idmap_overlay::sys::mount::{UnmountFlags, make_mount_tree_private, unmount};
use idmap_overlay::sys::ns::{
    ForkResult, exit_immediately, fork_process, lookup_username_by_uid, set_dumpable, set_resgid,
    set_resuid, unshare_mount_ns, unshare_user_ns,
};
use idmap_overlay::sys::sock::{SockRecvError, recv_with_fds, set_socket_timeouts};
use idmap_overlay::sys::systemd::SD_LISTEN_FDS_START;
use idmap_overlay_core::ids::{HostGid, HostUid, PauseGid, PauseUid};
use idmap_overlay_core::proto::MAX_RESPONSE_WIRE_BYTES;
use idmap_overlay_core::subid::parse_subid_ranges;
use rustix::fs::{
    AtFlags, CWD, FileType, Gid, Mode, OFlags, Uid, chmod, chown, chownat, lgetxattr, lstat, openat,
};
use rustix::io::{self, Errno, FdFlags, fcntl_getfd, fcntl_setfd};
use rustix::mount::{MountFlags, mount};
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, connect, listen, socket_with,
};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{
    Pid, Signal, WaitOptions, fchdir, getgid, getpid, getppid, getuid, kill_process,
    set_parent_process_death_signal, waitpid,
};

const DAEMON_BIN: &str = env!("CARGO_BIN_EXE_idmap-overlayd");
const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_idmap-overlay-client");

const ALLOW_ROOT: &str = "/mnt/allowed";
const MAIN_SOCK: &str = "/mnt/run/idmap-overlayd.sock";
const SYSTEMD_SOCK: &str = "/mnt/run/systemd-activated.sock";
const WATCHDOG_SOCK: &str = "/mnt/run/watchdog.sock";

struct HostSubidEnv {
    host_uid: u32,
    host_gid: u32,
    sub_u_start: u32,
    sub_g_start: u32,
}

fn tool_exists(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn discover_subid_env() -> Option<HostSubidEnv> {
    let host_uid = getuid().as_raw();
    let host_gid = getgid().as_raw();
    if host_uid == 0 || host_gid == 0 {
        eprintln!(
            "namespace_e2e: skipping (running as uid/gid 0; unprivileged subid harness requires non-root)"
        );
        return None;
    }
    if !tool_exists("newuidmap") || !tool_exists("newgidmap") {
        eprintln!("namespace_e2e: skipping (newuidmap/newgidmap not found in PATH)");
        return None;
    }

    let username = lookup_username_by_uid(HostUid(host_uid)).ok().flatten();
    let subuid_text = fs::read_to_string("/etc/subuid").ok()?;
    let subgid_text = fs::read_to_string("/etc/subgid").ok()?;

    let allowed_u = parse_subid_ranges(
        HostUid(host_uid),
        username.as_deref(),
        HostUid(host_uid),
        &subuid_text,
    )
    .ok()?;
    let allowed_g = parse_subid_ranges(
        HostUid(host_uid),
        username.as_deref(),
        HostGid(host_gid),
        &subgid_text,
    )
    .ok()?;

    let sub_u = allowed_u
        .ranges()
        .iter()
        .find(|r| r.len() >= 65_536 && r.start().raw() != host_uid)?;
    let sub_g = allowed_g
        .ranges()
        .iter()
        .find(|r| r.len() >= 65_536 && r.start().raw() != host_gid)?;

    Some(HostSubidEnv {
        host_uid,
        host_gid,
        sub_u_start: sub_u.start().raw(),
        sub_g_start: sub_g.start().raw(),
    })
}

fn read_byte(fd: impl AsFd) {
    let fd = fd.as_fd();
    let mut b = [0u8; 1];
    loop {
        match io::read(fd, &mut b) {
            Ok(1) => return,
            Ok(0) => panic!("unexpected EOF on synchronization pipe"),
            Ok(_) => unreachable!(),
            Err(Errno::INTR) => continue,
            Err(e) => panic!("sync pipe read failed: {e}"),
        }
    }
}

fn write_byte(fd: impl AsFd, byte: u8) {
    let fd = fd.as_fd();
    loop {
        match io::write(fd, &[byte]) {
            Ok(1) => return,
            Ok(_) => panic!("short write on synchronization pipe"),
            Err(Errno::INTR) => continue,
            Err(e) => panic!("sync pipe write failed: {e}"),
        }
    }
}

fn reap_pid_best_effort(pid: Pid) {
    loop {
        match waitpid(Some(pid), WaitOptions::empty()) {
            Ok(_) => return,
            Err(Errno::INTR) => continue,
            Err(_) => return,
        }
    }
}

/// RAII guard for forked test child processes: ensures termination (`SIGKILL`) and reaping if a
/// setup assertion fails before [`Self::wait`] is called.
struct ChildGuard(Option<Pid>);

impl ChildGuard {
    fn new(pid: Pid) -> Self {
        Self(Some(pid))
    }

    fn pid(&self) -> Pid {
        self.0.expect("ChildGuard already waited")
    }

    fn wait(mut self) -> i32 {
        let pid = self.0.take().expect("ChildGuard already waited");
        wait_pid_status(pid)
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            let _ = kill_process(pid, Signal::KILL);
            reap_pid_best_effort(pid);
        }
    }
}

/// RAII guard for spawned `idmap-overlayd` daemons: supports graceful [`Self::stop`] (`SIGTERM`
/// + exit-0 assertion) and falls back to `SIGKILL` + reap on unwind so no daemon is ever orphaned.
struct DaemonGuard(Option<Pid>);

impl DaemonGuard {
    fn new(pid: Pid) -> Self {
        Self(Some(pid))
    }

    fn stop(mut self) {
        let pid = self.0.take().expect("DaemonGuard already stopped");
        kill_process(pid, Signal::TERM).unwrap();
        assert_eq!(wait_pid_status(pid), 0, "daemon did not exit 0 on SIGTERM");
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            let _ = kill_process(pid, Signal::KILL);
            reap_pid_best_effort(pid);
        }
    }
}

fn arm_child_pdeathsig(parent_pid: Pid) {
    if set_parent_process_death_signal(Some(Signal::KILL)).is_err() || getppid() != Some(parent_pid)
    {
        exit_immediately(12);
    }
}

fn wait_pid_status(pid: Pid) -> i32 {
    loop {
        match waitpid(Some(pid), WaitOptions::empty()) {
            Ok(Some((_, st))) => {
                if let Some(code) = st.exit_status() {
                    return code;
                }
                panic!("child pid {:?} terminated abnormally: {st:?}", pid);
            }
            Ok(None) => panic!("blocking waitpid returned None"),
            Err(Errno::INTR) => continue,
            Err(e) => panic!("waitpid failed: {e}"),
        }
    }
}

fn write_str(path: impl AsRef<Path>, content: &str) {
    fs::write(path.as_ref(), content)
        .unwrap_or_else(|e| panic!("write '{}' failed: {e}", path.as_ref().display()));
}

fn chown_path(path: impl AsRef<Path>, uid: u32, gid: u32) {
    chown(
        path.as_ref(),
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
    )
    .unwrap_or_else(|e| panic!("chown '{}' failed: {e}", path.as_ref().display()));
}

fn lchown_path(path: impl AsRef<Path>, uid: u32, gid: u32) {
    chownat(
        CWD,
        path.as_ref(),
        Some(Uid::from_raw(uid)),
        Some(Gid::from_raw(gid)),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .unwrap_or_else(|e| panic!("lchown '{}' failed: {e}", path.as_ref().display()));
}

fn mkdir_owned(path: impl AsRef<Path>, mode: u32, uid: u32, gid: u32) {
    let p = path.as_ref();
    fs::create_dir(p).unwrap_or_else(|e| panic!("mkdir '{}' failed: {e}", p.display()));
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("chmod '{}' failed: {e}", p.display()));
    chown_path(p, uid, gid);
}

fn write_owned(path: impl AsRef<Path>, content: &str, uid: u32, gid: u32) {
    write_str(path.as_ref(), content);
    chown_path(path.as_ref(), uid, gid);
}

fn assert_lstat_uid_gid(label: &str, path: impl AsRef<Path>, exp_uid: u32, exp_gid: u32) {
    let p = path.as_ref();
    let st = lstat(p).unwrap_or_else(|e| panic!("{label}: lstat('{}') failed: {e}", p.display()));
    assert_eq!(
        (st.st_uid, st.st_gid),
        (exp_uid, exp_gid),
        "{label}: expected {exp_uid}:{exp_gid} on '{}', got {}:{}",
        p.display(),
        st.st_uid,
        st.st_gid
    );
}

fn assert_opaque_xattr(label: &str, path: impl AsRef<Path>) {
    let p = path.as_ref();
    let mut buf = [0u8; 16];
    let n = lgetxattr(p, "user.overlay.opaque", &mut buf)
        .unwrap_or_else(|e| panic!("{label}: lgetxattr('{}') failed: {e}", p.display()));
    assert_eq!(
        &buf[..n],
        b"y",
        "{label}: expected user.overlay.opaque == \"y\" on '{}'",
        p.display()
    );
}

fn assert_whiteout_chr00(label: &str, path: impl AsRef<Path>, exp_uid: u32, exp_gid: u32) {
    let p = path.as_ref();
    let st = lstat(p).unwrap_or_else(|e| panic!("{label}: lstat('{}') failed: {e}", p.display()));
    assert_eq!(
        FileType::from_raw_mode(st.st_mode),
        FileType::CharacterDevice,
        "{label}: expected S_IFCHR whiteout at '{}'",
        p.display()
    );
    assert_eq!(st.st_rdev, 0, "{label}: expected rdev == 0 whiteout");
    assert_eq!(
        (st.st_uid, st.st_gid),
        (exp_uid, exp_gid),
        "{label}: whiteout owner mismatch"
    );
}

fn setup_podman_like_overlay(root: &str, sub: &str, dir_uid: u32, dir_gid: u32) {
    let base = format!("{root}/{sub}");
    mkdir_owned(&base, 0o755, dir_uid, dir_gid);
    mkdir_owned(format!("{base}/l"), 0o755, dir_uid, dir_gid);

    mkdir_owned(format!("{base}/layer1"), 0o700, dir_uid, dir_gid);
    mkdir_owned(format!("{base}/layer1/diff"), 0o755, dir_uid, dir_gid);
    write_owned(
        format!("{base}/layer1/diff/rootfile"),
        "root\n",
        dir_uid,
        dir_gid,
    );
    write_owned(
        format!("{base}/layer1/diff/u1000file"),
        "u1000\n",
        166_535,
        166_535,
    );
    write_owned(
        format!("{base}/layer1/diff/u1001file"),
        "u1001\n",
        166_536,
        166_536,
    );
    write_owned(
        format!("{base}/layer1/diff/u1000_g1001_file"),
        "asym\n",
        166_535,
        166_536,
    );
    write_owned(
        format!("{base}/layer1/diff/u65534file"),
        "u65534\n",
        231_069,
        231_069,
    );
    write_owned(
        format!("{base}/layer1/diff/host_uid0_file"),
        "host0\n",
        0,
        0,
    );

    mkdir_owned(format!("{base}/layer1/diff/wdir"), 0o755, 166_536, 166_536);
    write_owned(
        format!("{base}/layer1/diff/wdir/todel"),
        "del\n",
        166_536,
        166_536,
    );

    mkdir_owned(
        format!("{base}/layer1/diff/opaqdir"),
        0o755,
        dir_uid,
        dir_gid,
    );
    write_owned(
        format!("{base}/layer1/diff/opaqdir/hidden_lower"),
        "old\n",
        dir_uid,
        dir_gid,
    );

    mkdir_owned(format!("{base}/layer2"), 0o700, dir_uid, dir_gid);
    mkdir_owned(format!("{base}/layer2/diff"), 0o755, dir_uid, dir_gid);
    write_owned(
        format!("{base}/layer2/diff/l2file"),
        "l2\n",
        166_535,
        166_535,
    );

    let l1_sym = format!("{base}/l/L1SHORT");
    symlink("../layer1/diff", &l1_sym).unwrap();
    lchown_path(&l1_sym, dir_uid, dir_gid);
    let l2_sym = format!("{base}/l/L2SHORT");
    symlink("../layer2/diff", &l2_sym).unwrap();
    lchown_path(&l2_sym, dir_uid, dir_gid);

    mkdir_owned(format!("{base}/ctr"), 0o700, dir_uid, dir_gid);
    mkdir_owned(format!("{base}/ctr/diff"), 0o755, dir_uid, dir_gid);
    mkdir_owned(format!("{base}/ctr/work"), 0o700, dir_uid, dir_gid);
    mkdir_owned(format!("{base}/ctr/merged"), 0o700, dir_uid, dir_gid);
}

fn wait_for_socket_ready(sock_path: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let fd = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let addr = SocketAddrUnix::new(sock_path).unwrap();
        match connect(&fd, &addr) {
            Ok(()) => {
                drop(fd);
                return;
            }
            Err(_) if Instant::now() < deadline => {
                std::thread::yield_now();
            }
            Err(e) => panic!("daemon socket '{sock_path}' did not become ready: {e}"),
        }
    }
}

fn run_client<S: AsRef<OsStr>>(sock: &str, cwd: Option<&str>, args: &[S]) -> Output {
    let mut cmd = Command::new("/mnt/bin/idmap-overlay-client");
    cmd.env(ENV_SOCKET_PATH, sock);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(args);
    cmd.output().expect("spawn idmap-overlay-client")
}

struct U2Checks<'a> {
    merged: &'a str,
    u2_umap: &'a str,
    u2_gmap: &'a str,
    test_uid: u32,
    test_gid: u32,
    check_u65534: bool,
    do_asym_check: bool,
    do_copyup_1001: bool,
}

fn verify_in_u2(cfg: &U2Checks<'_>) {
    let mfd = openat(
        CWD,
        cfg.merged,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap_or_else(|e| panic!("open '{}' in U1 failed: {e}", cfg.merged));

    let (p2c_r, p2c_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let (c2p_r, c2p_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();

    let parent_pid = getpid();
    match fork_process().unwrap() {
        ForkResult::Child => {
            arm_child_pdeathsig(parent_pid);
            let ok = catch_unwind(AssertUnwindSafe(|| {
                drop((p2c_w, c2p_r));
                unshare_user_ns().unwrap();
                set_dumpable(true).unwrap();
                write_byte(&c2p_w, b'R');
                read_byte(&p2c_r);
                drop((p2c_r, c2p_w));

                set_resgid(PauseGid(0)).unwrap();
                set_resuid(PauseUid(0)).unwrap();
                fchdir(&mfd).unwrap();

                assert_lstat_uid_gid("U2 rootfile", "rootfile", 0, 0);
                assert_lstat_uid_gid("U2 u1000file", "u1000file", 1000, 1000);
                assert_lstat_uid_gid("U2 u1001file", "u1001file", 1001, 1001);
                assert_lstat_uid_gid("U2 u1000_g1001_file", "u1000_g1001_file", 1000, 1001);
                assert_lstat_uid_gid("U2 l2file", "l2file", 1000, 1000);
                if cfg.check_u65534 {
                    assert_lstat_uid_gid("U2 u65534file", "u65534file", 65534, 65534);
                }
                assert_lstat_uid_gid("U2 host_uid0_file unmapped", "host_uid0_file", 65534, 65534);

                // Unmapped host UID 0 file must be unwritable even by container root.
                let denied = OpenOptions::new().append(true).open("host_uid0_file");
                assert!(denied.is_err(), "host_uid0_file must not be writable in U2");

                // Create and copy-up as container root (0:0).
                write_str("created_by_0", "0\n");
                assert_lstat_uid_gid("U2 created_by_0", "created_by_0", 0, 0);

                {
                    let mut f = OpenOptions::new().append(true).open("rootfile").unwrap();
                    f.write_all(b"+0\n").unwrap();
                }
                assert_lstat_uid_gid("U2 copyup rootfile", "rootfile", 0, 0);

                // Opaque directory: unlink lower file, rmdir, mkdir, confirm lower stays hidden.
                fs::remove_file("opaqdir/hidden_lower").unwrap();
                fs::remove_dir("opaqdir").unwrap();
                fs::create_dir("opaqdir").unwrap();
                assert_eq!(
                    lstat("opaqdir/hidden_lower").unwrap_err(),
                    Errno::NOENT,
                    "opaque dir must hide lower file"
                );
                write_str("opaqdir/fresh_upper", "new\n");
                assert_lstat_uid_gid("U2 opaqdir/fresh_upper", "opaqdir/fresh_upper", 0, 0);

                // Drop to container test_uid:test_gid for non-root write/copy-up/whiteout checks.
                set_resgid(PauseGid(cfg.test_gid)).unwrap();
                set_resuid(PauseUid(cfg.test_uid)).unwrap();

                if cfg.do_asym_check {
                    let mut f = OpenOptions::new()
                        .append(true)
                        .open("u1000_g1001_file")
                        .unwrap();
                    f.write_all(b"+a\n").unwrap();
                    assert_lstat_uid_gid("U2 copyup asym", "u1000_g1001_file", 1000, 1001);
                } else if cfg.do_copyup_1001 {
                    write_str("wdir/new_by_1001", "1001\n");
                    assert_lstat_uid_gid("U2 new_by_1001", "wdir/new_by_1001", 1001, 1001);

                    let mut f = OpenOptions::new().append(true).open("u1001file").unwrap();
                    f.write_all(b"+c\n").unwrap();
                    assert_lstat_uid_gid("U2 copyup u1001file", "u1001file", 1001, 1001);

                    fs::remove_file("wdir/todel").unwrap();
                }

                drop(mfd);
            }))
            .is_ok();
            exit_immediately(if ok { 0 } else { 101 });
        }
        ForkResult::Parent(pid) => {
            let guard = ChildGuard::new(pid);
            drop((mfd, p2c_r, c2p_w));
            read_byte(&c2p_r);
            let raw_pid = guard.pid().as_raw_nonzero().get();
            write_str(format!("/proc/{raw_pid}/uid_map"), cfg.u2_umap);
            write_str(format!("/proc/{raw_pid}/gid_map"), cfg.u2_gmap);
            write_byte(&p2c_w, b'G');
            drop((p2c_w, c2p_r));
            assert_eq!(guard.wait(), 0, "U2 verification failed for {}", cfg.merged);
        }
    }
}

/// Unmounts `merged` after `verify_in_u2`, tolerating only a short-lived `EBUSY`.
///
/// The kernel can keep the mount busy for a few hundred microseconds after the U2 child that did
/// file I/O in it has been reaped. The child's working directory is not the cause, so leaving
/// `merged` before exit does not help. Any other errno, or `EBUSY` outlasting the budget (a real
/// leaked reference), panics.
#[track_caller]
fn unmount_retry_ebusy(merged: &str) {
    const RETRY_INTERVAL: Duration = Duration::from_micros(500);
    const RETRY_BUDGET: Duration = Duration::from_millis(50);

    let start = Instant::now();
    loop {
        match unmount(merged, UnmountFlags::NOFOLLOW) {
            Ok(()) => return,
            Err(Errno::BUSY) if start.elapsed() < RETRY_BUDGET => {
                std::thread::sleep(RETRY_INTERVAL);
            }
            Err(Errno::BUSY) => {
                panic!("unmount '{merged}' still EBUSY after {RETRY_BUDGET:?}: leaked reference?")
            }
            Err(e) => panic!("unmount '{merged}' failed: {e}"),
        }
    }
}

fn run_in_u1(u1_umap: &str, u1_gmap: &str, f: impl FnOnce()) {
    let (p2c_r, p2c_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let (c2p_r, c2p_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let parent_pid = getpid();

    match fork_process().unwrap() {
        ForkResult::Child => {
            arm_child_pdeathsig(parent_pid);
            let ok = catch_unwind(AssertUnwindSafe(|| {
                drop((p2c_w, c2p_r));
                unshare_user_ns().unwrap();
                unshare_mount_ns().unwrap();
                write_byte(&c2p_w, b'R');
                read_byte(&p2c_r);
                drop((p2c_r, c2p_w));

                set_resgid(PauseGid(0)).unwrap();
                set_resuid(PauseUid(0)).unwrap();
                set_dumpable(true).unwrap();

                f();
            }))
            .is_ok();
            exit_immediately(if ok { 0 } else { 101 });
        }
        ForkResult::Parent(pid) => {
            let guard = ChildGuard::new(pid);
            drop((p2c_r, c2p_w));
            read_byte(&c2p_r);
            let raw_pid = guard.pid().as_raw_nonzero().get();
            write_str(format!("/proc/{raw_pid}/uid_map"), u1_umap);
            write_str(format!("/proc/{raw_pid}/gid_map"), u1_gmap);
            write_byte(&p2c_w, b'G');
            drop((p2c_w, c2p_r));
            assert_eq!(guard.wait(), 0, "U1 test child failed");
        }
    }
}

fn spawn_daemon(args: &[&str]) -> DaemonGuard {
    let parent_pid = getpid();
    match fork_process().unwrap() {
        ForkResult::Child => {
            arm_child_pdeathsig(parent_pid);
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let err = Command::new("/mnt/bin/idmap-overlayd")
                    .args(args)
                    .env_remove("LISTEN_PID")
                    .env_remove("LISTEN_FDS")
                    .exec();
                eprintln!("exec idmap-overlayd failed: {err}");
            }));
            exit_immediately(127);
        }
        ForkResult::Parent(pid) => DaemonGuard::new(pid),
    }
}

/// Duplicates `fd` onto `SD_LISTEN_FDS_START` (FD `3`) with `FD_CLOEXEC` cleared so a child
/// process about to `exec` inherits it as a systemd-activated socket.
///
/// Intended strictly for freshly forked single-threaded child processes immediately prior to
/// `exec`.
#[allow(unsafe_code)]
fn dup_to_listen_fd_start(fd: impl AsFd) -> io::Result<()> {
    let raw_src = fd.as_fd().as_raw_fd();
    let target = SD_LISTEN_FDS_START as libc::c_int;
    if raw_src == target {
        let flags = fcntl_getfd(fd.as_fd())?;
        if flags.contains(FdFlags::CLOEXEC) {
            fcntl_setfd(fd.as_fd(), flags - FdFlags::CLOEXEC)?;
        }
        return Ok(());
    }
    // SAFETY: `raw_src` is a live borrowed descriptor. Replacing FD 3 cannot corrupt an `OwnedFd`
    // still in use: the only caller is a freshly forked, single-threaded child that never uses the
    // previous FD 3 and leaves via `exec` or `_exit` without dropping its owner.
    let rc = unsafe { libc::dup2(raw_src, target) };
    if rc < 0 {
        Err(Errno::from_io_error(&std::io::Error::last_os_error()).unwrap_or(Errno::IO))
    } else {
        Ok(())
    }
}

fn spawn_systemd_activated_daemon(sock_path: &str) -> DaemonGuard {
    // Bind and listen BEFORE fork with CLOEXEC; the forked child explicitly duplicates it onto
    // SD_LISTEN_FDS_START (FD 3) without CLOEXEC right before exec.
    let sd_fd: OwnedFd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    bind(&sd_fd, &SocketAddrUnix::new(sock_path).unwrap()).unwrap();
    listen(&sd_fd, 32).unwrap();
    chmod(sock_path, Mode::from_raw_mode(0o666)).unwrap();

    let parent_pid = getpid();
    match fork_process().unwrap() {
        ForkResult::Child => {
            arm_child_pdeathsig(parent_pid);
            let _ = catch_unwind(AssertUnwindSafe(|| {
                dup_to_listen_fd_start(&sd_fd).unwrap();
                let my_pid = getpid().as_raw_nonzero().get().to_string();
                let err = Command::new("/mnt/bin/idmap-overlayd")
                    .args([
                        "--allow-root",
                        ALLOW_ROOT,
                        "--priv-mp",
                        "/mnt/run/priv_mp",
                        "--subuid",
                        "/mnt/etc/subuid",
                        "--subgid",
                        "/mnt/etc/subgid",
                    ])
                    .env("LISTEN_PID", my_pid)
                    .env("LISTEN_FDS", "1")
                    .exec();
                eprintln!("exec systemd-activated idmap-overlayd failed: {err}");
            }));
            exit_immediately(127);
        }
        ForkResult::Parent(pid) => {
            drop(sd_fd);
            DaemonGuard::new(pid)
        }
    }
}

fn run_all_u0_scenarios() {
    set_resgid(HostGid(0)).unwrap();
    set_resuid(HostUid(0)).unwrap();
    make_mount_tree_private().unwrap();
    mount(
        "tmpfs",
        "/mnt",
        "tmpfs",
        MountFlags::empty(),
        Some(c"mode=0755"),
    )
    .unwrap();

    mkdir_owned("/mnt/bin", 0o755, 0, 0);
    mkdir_owned("/mnt/run", 0o755, 0, 0);
    mkdir_owned("/mnt/run/priv_mp", 0o755, 0, 0);
    mkdir_owned("/mnt/etc", 0o755, 0, 0);
    mkdir_owned(ALLOW_ROOT, 0o755, 1001, 1001);
    mkdir_owned("/mnt/outside_user", 0o755, 1001, 1001);
    mkdir_owned(format!("{ALLOW_ROOT}/root_owned_dir"), 0o755, 0, 0);
    mkdir_owned(format!("{ALLOW_ROOT}/escape_box"), 0o755, 1001, 1001);
    symlink("/mnt/outside_user", format!("{ALLOW_ROOT}/escape_box/link")).unwrap();
    lchown_path(format!("{ALLOW_ROOT}/escape_box/link"), 1001, 1001);

    fs::copy(DAEMON_BIN, "/mnt/bin/idmap-overlayd").unwrap();
    fs::set_permissions("/mnt/bin/idmap-overlayd", fs::Permissions::from_mode(0o755)).unwrap();
    fs::copy(CLIENT_BIN, "/mnt/bin/idmap-overlay-client").unwrap();
    fs::set_permissions(
        "/mnt/bin/idmap-overlay-client",
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    // subgid is keyed STRICTLY by UID 1001 (NOT GID 2002) to verify uid!=gid peer lookup!
    write_str("/mnt/etc/subuid", "1001:165536:65535\n");
    write_str("/mnt/etc/subgid", "1001:165536:65534\n");

    setup_podman_like_overlay(ALLOW_ROOT, "t_keepid", 1001, 1001);
    setup_podman_like_overlay(ALLOW_ROOT, "t_asym", 1001, 1001);
    setup_podman_like_overlay(ALLOW_ROOT, "t_uid_only", 1001, 1001);
    setup_podman_like_overlay(ALLOW_ROOT, "t_auto", 1001, 1001);
    setup_podman_like_overlay(ALLOW_ROOT, "t_direct", 1001, 1001);
    setup_podman_like_overlay(ALLOW_ROOT, "t_diffgid", 1001, 2002);
    setup_podman_like_overlay(ALLOW_ROOT, "t_systemd", 1001, 1001);
    setup_podman_like_overlay(ALLOW_ROOT, "my space overlay", 1001, 1001);
    for idx in 0..4 {
        setup_podman_like_overlay(ALLOW_ROOT, &format!("t_conc_{idx}"), 1001, 1001);
    }

    // Scenario 13 fixture: AUFS `.wh.*` whiteouts in layer2 hiding layer1 files on the idmapped keep-id path.
    setup_podman_like_overlay(ALLOW_ROOT, "t_aufs_wh", 1001, 1001);
    mkdir_owned(
        format!("{ALLOW_ROOT}/t_aufs_wh/layer2/diff/wdir"),
        0o755,
        1001,
        1001,
    );
    write_owned(
        format!("{ALLOW_ROOT}/t_aufs_wh/layer2/diff/wdir/.wh.todel"),
        "",
        1001,
        1001,
    );
    mkdir_owned(
        format!("{ALLOW_ROOT}/t_aufs_wh/layer2/diff/opaqdir"),
        0o755,
        1001,
        1001,
    );
    write_owned(
        format!("{ALLOW_ROOT}/t_aufs_wh/layer2/diff/opaqdir/.wh..wh..opq"),
        "",
        1001,
        1001,
    );
    write_owned(
        format!("{ALLOW_ROOT}/t_aufs_wh/layer2/diff/opaqdir/fresh"),
        "fresh\n",
        1001,
        1001,
    );

    // Sibling prefix (l1 vs l10) + RO mount under root-owned parent (`root_parent` is 0:0).
    mkdir_owned(format!("{ALLOW_ROOT}/t_sib"), 0o755, 1001, 1001);
    mkdir_owned(format!("{ALLOW_ROOT}/t_sib/l1"), 0o755, 1001, 1001);
    write_owned(format!("{ALLOW_ROOT}/t_sib/l1/f1"), "1\n", 1001, 1001);
    mkdir_owned(format!("{ALLOW_ROOT}/t_sib/l10"), 0o755, 1001, 1001);
    write_owned(
        format!("{ALLOW_ROOT}/t_sib/l10/f10"),
        "10\n",
        166_536,
        166_536,
    );
    mkdir_owned(format!("{ALLOW_ROOT}/t_sib/merged"), 0o700, 1001, 1001);

    mkdir_owned(format!("{ALLOW_ROOT}/root_parent"), 0o755, 0, 0);
    mkdir_owned(
        format!("{ALLOW_ROOT}/root_parent/layer_box"),
        0o755,
        1001,
        1001,
    );
    mkdir_owned(
        format!("{ALLOW_ROOT}/root_parent/layer_box/diff"),
        0o755,
        1001,
        1001,
    );
    mkdir_owned(
        format!("{ALLOW_ROOT}/root_parent/layer_box/empty"),
        0o755,
        1001,
        1001,
    );
    write_owned(
        format!("{ALLOW_ROOT}/root_parent/layer_box/diff/solo"),
        "solo\n",
        1001,
        1001,
    );
    mkdir_owned(format!("{ALLOW_ROOT}/solo_merged"), 0o700, 1001, 1001);

    // Launch main daemon (self-bound --socket).
    let main_daemon = spawn_daemon(&[
        "--socket",
        MAIN_SOCK,
        "--allow-root",
        ALLOW_ROOT,
        "--priv-mp",
        "/mnt/run/priv_mp",
        "--subuid",
        "/mnt/etc/subuid",
        "--subgid",
        "/mnt/etc/subgid",
    ]);
    wait_for_socket_ready(MAIN_SOCK);

    // Launch systemd-activated daemon (FD 3, NO --socket flag).
    let sd_daemon = spawn_systemd_activated_daemon(SYSTEMD_SOCK);

    // Launch concurrency/watchdog daemon (--max-workers 2 --worker-timeout-ms 400 --io-timeout-ms 300).
    let wd_daemon = spawn_daemon(&[
        "--socket",
        WATCHDOG_SOCK,
        "--allow-root",
        ALLOW_ROOT,
        "--priv-mp",
        "/mnt/run/priv_mp",
        "--subuid",
        "/mnt/etc/subuid",
        "--subgid",
        "/mnt/etc/subgid",
        "--max-workers",
        "2",
        "--worker-timeout-ms",
        "400",
        "--io-timeout-ms",
        "300",
    ]);
    wait_for_socket_ready(WATCHDOG_SOCK);

    let u1_std_map = "0 1001 1\n1 165536 65534\n";
    let keepid_opt = "0:1:1001:1001:0:1:1002:1002:64533";
    let keepid_u2 = "0 1 1001\n1001 0 1\n1002 1002 64533\n";

    // Primary U1 client session (uid=1001, gid=1001) running Scenarios 1..7 and 9..11.
    run_in_u1(u1_std_map, u1_std_map, || {
        // Scenario 1: --userns=keep-id RW 2-layer + relative l/<SHORTID> symlinks + volatile.
        let out = run_client(
            MAIN_SOCK,
            Some(&format!("{ALLOW_ROOT}/t_keepid")),
            &[
                "-o",
                &format!(
                    "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,volatile,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
                "ctr/merged",
            ],
        );
        assert!(
            out.status.success(),
            "Scenario 1 keep-id failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        verify_in_u2(&U2Checks {
            merged: &format!("{ALLOW_ROOT}/t_keepid/ctr/merged"),
            u2_umap: keepid_u2,
            u2_gmap: keepid_u2,
            test_uid: 1001,
            test_gid: 1001,
            check_u65534: true,
            do_asym_check: false,
            do_copyup_1001: true,
        });
        unmount_retry_ebusy(&format!("{ALLOW_ROOT}/t_keepid/ctr/merged"));

        // Scenario 2: Asymmetric uidmapping (keep-id uid=1000) != gidmapping (keep-id gid=1001).
        let out = run_client(
            MAIN_SOCK,
            Some(&format!("{ALLOW_ROOT}/t_asym")),
            &[
                "-o",
                "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,uidmapping=:0:1:1000:1000:0:1:1001:1001:64534,gidmapping=:0:1:1001:1001:0:1:1002:1002:64533",
                "ctr/merged",
            ],
        );
        assert!(
            out.status.success(),
            "Scenario 2 asym failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        verify_in_u2(&U2Checks {
            merged: &format!("{ALLOW_ROOT}/t_asym/ctr/merged"),
            u2_umap: "0 1 1000\n1000 0 1\n1001 1001 64534\n",
            u2_gmap: keepid_u2,
            test_uid: 1000,
            test_gid: 1001,
            check_u65534: true,
            do_asym_check: true,
            do_copyup_1001: false,
        });
        unmount_retry_ebusy(&format!("{ALLOW_ROOT}/t_asym/ctr/merged"));

        // Scenario 3: Single-axis uidmapping-only (omitted gidmapping -> identity over peer_gid_map).
        let out = run_client(
            MAIN_SOCK,
            Some(&format!("{ALLOW_ROOT}/t_uid_only")),
            &[
                "-o",
                &format!(
                    "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,uidmapping=:{keepid_opt}"
                ),
                "ctr/merged",
            ],
        );
        assert!(
            out.status.success(),
            "Scenario 3 uidmapping-only failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Verify directly in U1 that UID shifted (1001->1, 166536->0) while GID stayed identity (1001->0, 166536->1001)!
        assert_lstat_uid_gid(
            "U1 uid-only rootfile",
            format!("{ALLOW_ROOT}/t_uid_only/ctr/merged/rootfile"),
            1,
            0,
        );
        assert_lstat_uid_gid(
            "U1 uid-only u1001file",
            format!("{ALLOW_ROOT}/t_uid_only/ctr/merged/u1001file"),
            0,
            1001,
        );
        verify_in_u2(&U2Checks {
            merged: &format!("{ALLOW_ROOT}/t_uid_only/ctr/merged"),
            u2_umap: keepid_u2,
            // Split at pause GID 0 vs 1..65535 because U1 maps them to non-contiguous host GIDs.
            u2_gmap: "0 0 1\n1 1 65534\n",
            test_uid: 1001,
            test_gid: 1001,
            check_u65534: true,
            do_asym_check: false,
            do_copyup_1001: true,
        });
        unmount_retry_ebusy(&format!("{ALLOW_ROOT}/t_uid_only/ctr/merged"));

        // Scenario 4: --userns=auto style (0:1000:5000, pause UID/GID 0 completely excluded).
        let out = run_client(
            MAIN_SOCK,
            Some(&format!("{ALLOW_ROOT}/t_auto")),
            &[
                "-o",
                "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,uidmapping=:0:1000:5000,gidmapping=:0:1000:5000",
                "ctr/merged",
            ],
        );
        assert!(
            out.status.success(),
            "Scenario 4 auto failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        verify_in_u2(&U2Checks {
            merged: &format!("{ALLOW_ROOT}/t_auto/ctr/merged"),
            u2_umap: "0 1000 5000\n",
            u2_gmap: "0 1000 5000\n",
            test_uid: 1001,
            test_gid: 1001,
            check_u65534: false,
            do_asym_check: false,
            do_copyup_1001: true,
        });
        unmount_retry_ebusy(&format!("{ALLOW_ROOT}/t_auto/ctr/merged"));

        // Scenario 5: Sibling prefixes (l1 vs l10), RO mount under root-owned parent + MOUNT_ATTR_RDONLY (EROFS), and n==1 RO EINVAL.
        let out = run_client(
            MAIN_SOCK,
            None,
            &[
                "-o",
                &format!(
                    "lowerdir={ALLOW_ROOT}/t_sib/l10:{ALLOW_ROOT}/t_sib/l1,ro,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
                &format!("{ALLOW_ROOT}/t_sib/merged"),
            ],
        );
        assert!(
            out.status.success(),
            "Scenario 5 sibling RO failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_lstat_uid_gid("U1 sib f1", format!("{ALLOW_ROOT}/t_sib/merged/f1"), 1, 1);
        assert_lstat_uid_gid("U1 sib f10", format!("{ALLOW_ROOT}/t_sib/merged/f10"), 0, 0);
        // MOUNT_ATTR_RDONLY must reject writes with EROFS!
        let erofs = OpenOptions::new()
            .create(true)
            .write(true)
            .open(format!("{ALLOW_ROOT}/t_sib/merged/nope"))
            .unwrap_err();
        assert_eq!(
            erofs.raw_os_error(),
            Some(Errno::ROFS.raw_os_error()),
            "RO mount must return EROFS on write, got: {erofs}"
        );
        unmount(format!("{ALLOW_ROOT}/t_sib/merged"), UnmountFlags::NOFOLLOW).unwrap();

        let out = run_client(
            MAIN_SOCK,
            None,
            &[
                "-o",
                &format!(
                    "lowerdir={ALLOW_ROOT}/root_parent/layer_box/diff:{ALLOW_ROOT}/root_parent/layer_box/empty,ro,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
                &format!("{ALLOW_ROOT}/solo_merged"),
            ],
        );
        assert!(
            out.status.success(),
            "Scenario 5 root_parent RO failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_lstat_uid_gid("U1 solo", format!("{ALLOW_ROOT}/solo_merged/solo"), 1, 1);
        unmount(format!("{ALLOW_ROOT}/solo_merged"), UnmountFlags::NOFOLLOW).unwrap();

        // n == 1 RO must pass common_base ownership (layer_box, NOT root_parent!) and fail only at kernel overlayfs CMD_CREATE (EINVAL, NOT EPERM).
        let out_n1 = run_client(
            MAIN_SOCK,
            None,
            &[
                "-o",
                &format!(
                    "lowerdir={ALLOW_ROOT}/root_parent/layer_box,ro,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
                &format!("{ALLOW_ROOT}/solo_merged"),
            ],
        );
        assert_eq!(out_n1.status.code(), Some(1));
        let n1_err = String::from_utf8_lossy(&out_n1.stderr);
        assert!(
            n1_err.contains("CMD_CREATE")
                && n1_err.contains(&format!("errno {}", Errno::INVAL.raw_os_error())),
            "expected kernel CMD_CREATE EINVAL (not EPERM on root_parent), got: {n1_err}"
        );

        // Scenario 6: Paths with spaces mounted end-to-end with --userns=keep-id.
        let space_base = format!("{ALLOW_ROOT}/my space overlay");
        let out = run_client(
            MAIN_SOCK,
            Some(&space_base),
            &[
                "-o",
                &format!(
                    "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,volatile,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
                "ctr/merged",
            ],
        );
        assert!(
            out.status.success(),
            "Scenario 6 spaces path failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        verify_in_u2(&U2Checks {
            merged: &format!("{space_base}/ctr/merged"),
            u2_umap: keepid_u2,
            u2_gmap: keepid_u2,
            test_uid: 1001,
            test_gid: 1001,
            check_u65534: true,
            do_asym_check: false,
            do_copyup_1001: true,
        });
        unmount_retry_ebusy(&format!("{space_base}/ctr/merged"));

        // Scenario 7: Direct rootless fast-path (no uidmapping/gidmapping, nonexistent socket proves zero IPC!).
        let out = run_client(
            "/mnt/run/does-not-exist.sock",
            Some(&format!("{ALLOW_ROOT}/t_direct")),
            &[
                "-o",
                "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,volatile",
                "ctr/merged",
            ],
        );
        assert!(
            out.status.success(),
            "Scenario 7 direct fast-path failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_lstat_uid_gid(
            "direct rootfile",
            format!("{ALLOW_ROOT}/t_direct/ctr/merged/rootfile"),
            0,
            0,
        );
        assert_lstat_uid_gid(
            "direct u1001file",
            format!("{ALLOW_ROOT}/t_direct/ctr/merged/u1001file"),
            1001,
            1001,
        );
        write_str(
            format!("{ALLOW_ROOT}/t_direct/ctr/merged/direct_new"),
            "d\n",
        );
        assert_lstat_uid_gid(
            "direct_new",
            format!("{ALLOW_ROOT}/t_direct/ctr/merged/direct_new"),
            0,
            0,
        );
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(format!("{ALLOW_ROOT}/t_direct/ctr/merged/rootfile"))
                .unwrap();
            f.write_all(b"+d\n").unwrap();
        }
        fs::remove_file(format!("{ALLOW_ROOT}/t_direct/ctr/merged/wdir/todel")).unwrap();
        fs::remove_file(format!(
            "{ALLOW_ROOT}/t_direct/ctr/merged/opaqdir/hidden_lower"
        ))
        .unwrap();
        fs::remove_dir(format!("{ALLOW_ROOT}/t_direct/ctr/merged/opaqdir")).unwrap();
        fs::create_dir(format!("{ALLOW_ROOT}/t_direct/ctr/merged/opaqdir")).unwrap();
        unmount(
            format!("{ALLOW_ROOT}/t_direct/ctr/merged"),
            UnmountFlags::NOFOLLOW,
        )
        .unwrap();

        // Scenario 9: Security & fail-closed negative E2E tests against live daemon.
        let eperm_str = format!("errno {}", Errno::PERM.raw_os_error());
        let neg_cases = [
            (
                "forged out-of-range mapping",
                format!("lowerdir={ALLOW_ROOT}/t_sib/l1,uidmapping=:0:99999:1,gidmapping=:0:0:1"),
            ),
            (
                "unauthorized host-root (0:0) dir",
                format!(
                    "lowerdir={ALLOW_ROOT}/root_owned_dir,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
            ),
            (
                "peer-owned dir outside --allow-root",
                format!(
                    "lowerdir=/mnt/outside_user,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
            ),
            (
                "symlink escape out of --allow-root",
                format!(
                    "lowerdir={ALLOW_ROOT}/escape_box/link,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
            ),
        ];
        for (label, opts) in &neg_cases {
            let out = run_client(
                MAIN_SOCK,
                None,
                &["-o", opts, &format!("{ALLOW_ROOT}/t_sib/merged")],
            );
            assert_eq!(
                out.status.code(),
                Some(1),
                "Scenario 9 ({label}) should exit 1, got {:?}",
                out.status
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains(&eperm_str),
                "Scenario 9 ({label}) expected EPERM ({eperm_str}), got: {stderr}"
            );
        }

        // Scenario 10: Systemd socket activation (FD 3, NO --socket flag) real keep-id mount!
        let out = run_client(
            SYSTEMD_SOCK,
            Some(&format!("{ALLOW_ROOT}/t_systemd")),
            &[
                "-o",
                &format!(
                    "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,volatile,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
                "ctr/merged",
            ],
        );
        assert!(
            out.status.success(),
            "Scenario 10 systemd-activated mount failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        verify_in_u2(&U2Checks {
            merged: &format!("{ALLOW_ROOT}/t_systemd/ctr/merged"),
            u2_umap: keepid_u2,
            u2_gmap: keepid_u2,
            test_uid: 1001,
            test_gid: 1001,
            check_u65534: true,
            do_asym_check: false,
            do_copyup_1001: true,
        });
        unmount_retry_ebusy(&format!("{ALLOW_ROOT}/t_systemd/ctr/merged"));

        // Scenario 11: Concurrent saturation + stalled-client watchdog recovery.
        let stalled = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        set_socket_timeouts(&stalled, Duration::from_secs(3)).unwrap();
        connect(&stalled, &SocketAddrUnix::new(WATCHDOG_SOCK).unwrap()).unwrap();

        // Launch 3 concurrent real mounts while stalled client holds 1 of 2 worker slots.
        let mut children = Vec::new();
        for idx in 0..3 {
            let dir = format!("{ALLOW_ROOT}/t_conc_{idx}");
            let child = Command::new("/mnt/bin/idmap-overlay-client")
                .current_dir(&dir)
                .env(ENV_SOCKET_PATH, WATCHDOG_SOCK)
                .args([
                    "-o",
                    &format!(
                        "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,volatile,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                    ),
                    "ctr/merged",
                ])
                .spawn()
                .unwrap();
            children.push((idx, dir, child));
        }

        for (idx, dir, child) in children {
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "Scenario 11 concurrent mount {idx} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_lstat_uid_gid(
                &format!("conc {idx} rootfile"),
                format!("{dir}/ctr/merged/rootfile"),
                1,
                1,
            );
            unmount(format!("{dir}/ctr/merged"), UnmountFlags::NOFOLLOW).unwrap();
        }

        // Stalled client must have been timed out (error reply or PeerClosed).
        match recv_with_fds(&stalled, MAX_RESPONSE_WIRE_BYTES, 1) {
            Ok((bytes, fds)) => {
                assert!(fds.is_empty());
                let resp = idmap_overlay_core::proto::MountResponseWire::decode(&bytes).unwrap();
                assert!(matches!(
                    resp,
                    idmap_overlay_core::proto::MountResponseWire::Err { .. }
                ));
            }
            Err(SockRecvError::PeerClosed) => {}
            Err(other) => panic!("unexpected stalled client recv result: {other}"),
        }
        drop(stalled);

        // Final sequential mount proves full slot recovery after stalled-client timeout.
        let out_after = run_client(
            WATCHDOG_SOCK,
            Some(&format!("{ALLOW_ROOT}/t_conc_3")),
            &[
                "-o",
                &format!(
                    "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,volatile,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
                "ctr/merged",
            ],
        );
        assert!(
            out_after.status.success(),
            "Scenario 11 post-recovery mount failed: {}",
            String::from_utf8_lossy(&out_after.stderr)
        );
        unmount(
            format!("{ALLOW_ROOT}/t_conc_3/ctr/merged"),
            UnmountFlags::NOFOLLOW,
        )
        .unwrap();

        // Scenario 13: AUFS `.wh.*` lower-layer normalization on the idmapped `--userns=keep-id` path.
        let out_wh = run_client(
            MAIN_SOCK,
            Some(&format!("{ALLOW_ROOT}/t_aufs_wh")),
            &[
                "-o",
                &format!(
                    "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,volatile,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                ),
                "ctr/merged",
            ],
        );
        assert!(
            out_wh.status.success(),
            "Scenario 13 AUFS whiteout idmapped mount failed: {}",
            String::from_utf8_lossy(&out_wh.stderr)
        );
        let wh_merged = format!("{ALLOW_ROOT}/t_aufs_wh/ctr/merged");
        assert_eq!(
            lstat(format!("{wh_merged}/wdir/todel")).unwrap_err(),
            Errno::NOENT,
            "AUFS .wh.todel should hide lower wdir/todel on idmapped mount"
        );
        assert_eq!(
            lstat(format!("{wh_merged}/wdir/.wh.todel")).unwrap_err(),
            Errno::NOENT,
            "raw .wh.todel must not be visible after normalization"
        );
        assert_eq!(
            lstat(format!("{wh_merged}/opaqdir/hidden_lower")).unwrap_err(),
            Errno::NOENT,
            "AUFS .wh..wh..opq should hide lower opaqdir/hidden_lower on idmapped mount"
        );
        assert_eq!(
            lstat(format!("{wh_merged}/opaqdir/.wh..wh..opq")).unwrap_err(),
            Errno::NOENT,
            "raw .wh..wh..opq must not be visible after normalization"
        );
        assert_lstat_uid_gid(
            "AUFS wh keep-id opaqdir/fresh",
            format!("{wh_merged}/opaqdir/fresh"),
            1,
            1,
        );
        assert_eq!(
            fs::read_to_string(format!("{wh_merged}/opaqdir/fresh")).unwrap(),
            "fresh\n"
        );
        unmount(&wh_merged, UnmountFlags::NOFOLLOW).unwrap();
    });

    // Scenario 8: Separate U1 peer with uid=1001 != gid=2002 (/mnt/etc/subgid keyed ONLY by UID 1001).
    run_in_u1(
        "0 1001 1\n1 165536 65534\n",
        "0 2002 1\n1 165536 65534\n",
        || {
            let out = run_client(
                MAIN_SOCK,
                Some(&format!("{ALLOW_ROOT}/t_diffgid")),
                &[
                    "-o",
                    &format!(
                        "lowerdir=l/L2SHORT:l/L1SHORT,upperdir=ctr/diff,workdir=ctr/work,uidmapping=:{keepid_opt},gidmapping=:{keepid_opt}"
                    ),
                    "ctr/merged",
                ],
            );
            assert!(
                out.status.success(),
                "Scenario 8 uid!=gid peer mount failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_lstat_uid_gid(
                "U1 diffgid rootfile",
                format!("{ALLOW_ROOT}/t_diffgid/ctr/merged/rootfile"),
                1,
                1,
            );
            unmount(
                format!("{ALLOW_ROOT}/t_diffgid/ctr/merged"),
                UnmountFlags::NOFOLLOW,
            )
            .unwrap();
        },
    );

    // Scenario 12: On-disk (Level-0 U0 tmpfs) reverse-mapped UID:GID, work/work, char 0,0 whiteout & opaque xattr verification!
    for (name, sub) in [
        ("keep-id", "t_keepid"),
        ("spaces", "my space overlay"),
        ("systemd", "t_systemd"),
        ("auto", "t_auto"),
    ] {
        let base = format!("{ALLOW_ROOT}/{sub}");
        assert_lstat_uid_gid(
            &format!("{name} disk created_by_0"),
            format!("{base}/ctr/diff/created_by_0"),
            1001,
            1001,
        );
        assert_lstat_uid_gid(
            &format!("{name} disk rootfile copy-up"),
            format!("{base}/ctr/diff/rootfile"),
            1001,
            1001,
        );
        assert_lstat_uid_gid(
            &format!("{name} disk u1001file copy-up"),
            format!("{base}/ctr/diff/u1001file"),
            166_536,
            166_536,
        );
        assert_lstat_uid_gid(
            &format!("{name} disk new_by_1001"),
            format!("{base}/ctr/diff/wdir/new_by_1001"),
            166_536,
            166_536,
        );
        assert_lstat_uid_gid(
            &format!("{name} disk opaqdir"),
            format!("{base}/ctr/diff/opaqdir"),
            1001,
            1001,
        );
        assert_opaque_xattr(
            &format!("{name} disk opaqdir"),
            format!("{base}/ctr/diff/opaqdir"),
        );
        assert_lstat_uid_gid(
            &format!("{name} disk work/work"),
            format!("{base}/ctr/work/work"),
            1001,
            1001,
        );
        assert_whiteout_chr00(
            &format!("{name} disk whiteout"),
            format!("{base}/ctr/diff/wdir/todel"),
            1001,
            1001,
        );
    }

    // Asymmetric on-disk check (uid=1000 -> 166535, gid=1001 -> 166536).
    assert_lstat_uid_gid(
        "asym disk created_by_0",
        format!("{ALLOW_ROOT}/t_asym/ctr/diff/created_by_0"),
        1001,
        1001,
    );
    assert_lstat_uid_gid(
        "asym disk u1000_g1001 copy-up",
        format!("{ALLOW_ROOT}/t_asym/ctr/diff/u1000_g1001_file"),
        166_535,
        166_536,
    );
    assert_opaque_xattr(
        "asym disk opaqdir",
        format!("{ALLOW_ROOT}/t_asym/ctr/diff/opaqdir"),
    );

    // Single-axis uidmapping-only on-disk check.
    assert_lstat_uid_gid(
        "uid-only disk created_by_0",
        format!("{ALLOW_ROOT}/t_uid_only/ctr/diff/created_by_0"),
        1001,
        1001,
    );
    assert_lstat_uid_gid(
        "uid-only disk new_by_1001",
        format!("{ALLOW_ROOT}/t_uid_only/ctr/diff/wdir/new_by_1001"),
        166_536,
        166_536,
    );
    assert_lstat_uid_gid(
        "uid-only disk work/work",
        format!("{ALLOW_ROOT}/t_uid_only/ctr/work/work"),
        1001,
        1001,
    );
    assert_whiteout_chr00(
        "uid-only disk whiteout",
        format!("{ALLOW_ROOT}/t_uid_only/ctr/diff/wdir/todel"),
        1001,
        1001,
    );
    assert_opaque_xattr(
        "uid-only disk opaqdir",
        format!("{ALLOW_ROOT}/t_uid_only/ctr/diff/opaqdir"),
    );

    // Direct fast-path on-disk check.
    assert_lstat_uid_gid(
        "direct disk direct_new",
        format!("{ALLOW_ROOT}/t_direct/ctr/diff/direct_new"),
        1001,
        1001,
    );
    assert_whiteout_chr00(
        "direct disk whiteout",
        format!("{ALLOW_ROOT}/t_direct/ctr/diff/wdir/todel"),
        1001,
        1001,
    );
    assert_opaque_xattr(
        "direct disk opaqdir",
        format!("{ALLOW_ROOT}/t_direct/ctr/diff/opaqdir"),
    );

    // Scenario 13 on-disk check: lower layer2 normalized to char 0,0 + user.overlay.opaque + wh-v1 marker.
    assert!(
        !Path::new(&format!(
            "{ALLOW_ROOT}/t_aufs_wh/layer2/diff/wdir/.wh.todel"
        ))
        .exists(),
        "normalized lower should have unlinked .wh.todel"
    );
    assert_whiteout_chr00(
        "aufs_wh lower2 disk whiteout",
        format!("{ALLOW_ROOT}/t_aufs_wh/layer2/diff/wdir/todel"),
        1001,
        1001,
    );
    assert!(
        !Path::new(&format!(
            "{ALLOW_ROOT}/t_aufs_wh/layer2/diff/opaqdir/.wh..wh..opq"
        ))
        .exists(),
        "normalized lower should have unlinked .wh..wh..opq"
    );
    assert_opaque_xattr(
        "aufs_wh lower2 disk opaqdir",
        format!("{ALLOW_ROOT}/t_aufs_wh/layer2/diff/opaqdir"),
    );
    let mut marker_buf = [0u8; 16];
    let marker_len = lgetxattr(
        format!("{ALLOW_ROOT}/t_aufs_wh/layer2/diff"),
        WHITEOUT_MARKER_XATTR,
        &mut marker_buf,
    )
    .expect("normalized lower2 should have wh-v1 marker xattr");
    assert_eq!(&marker_buf[..marker_len], b"1");

    // Stop all 3 daemons cleanly and verify socket unlink semantics.
    main_daemon.stop();
    assert!(
        !Path::new(MAIN_SOCK).exists(),
        "main self-bound socket should be unlinked"
    );

    wd_daemon.stop();
    assert!(
        !Path::new(WATCHDOG_SOCK).exists(),
        "watchdog self-bound socket should be unlinked"
    );

    sd_daemon.stop();
    assert!(
        Path::new(SYSTEMD_SOCK).exists(),
        "systemd-activated socket must NOT be unlinked on SIGTERM"
    );
}

fn main() {
    let Some(env) = discover_subid_env() else {
        return;
    };

    let (p2c_r, p2c_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let (c2p_r, c2p_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let parent_pid = getpid();

    match fork_process().unwrap() {
        ForkResult::Child => {
            arm_child_pdeathsig(parent_pid);
            let ok = catch_unwind(AssertUnwindSafe(|| {
                drop((p2c_w, c2p_r));
                unshare_user_ns().unwrap();
                unshare_mount_ns().unwrap();
                write_byte(&c2p_w, b'R');
                read_byte(&p2c_r);
                drop((p2c_r, c2p_w));

                run_all_u0_scenarios();
            }))
            .is_ok();
            exit_immediately(if ok { 0 } else { 101 });
        }
        ForkResult::Parent(u0_pid) => {
            let u0_guard = ChildGuard::new(u0_pid);
            drop((p2c_r, c2p_w));
            read_byte(&c2p_r);
            let pid_s = u0_guard.pid().as_raw_nonzero().get().to_string();

            let u_status = Command::new("newuidmap")
                .args([
                    &pid_s,
                    "0",
                    &env.host_uid.to_string(),
                    "1",
                    "1001",
                    &env.sub_u_start.to_string(),
                    "1",
                    "165536",
                    &(env.sub_u_start + 1).to_string(),
                    "65535",
                ])
                .status()
                .expect("run newuidmap");
            assert!(u_status.success(), "newuidmap for U0 failed");

            let g_status = Command::new("newgidmap")
                .args([
                    &pid_s,
                    "0",
                    &env.host_gid.to_string(),
                    "1",
                    "1001",
                    &env.sub_g_start.to_string(),
                    "1",
                    "2002",
                    &(env.sub_g_start + 1).to_string(),
                    "1",
                    "165536",
                    &(env.sub_g_start + 2).to_string(),
                    "65534",
                ])
                .status()
                .expect("run newgidmap");
            assert!(g_status.success(), "newgidmap for U0 failed");

            write_byte(&p2c_w, b'G');
            drop((p2c_w, c2p_r));

            assert_eq!(u0_guard.wait(), 0, "U0 E2E harness failed");
            println!("namespace_e2e: all 13 3-level namespace E2E scenarios passed");
        }
    }
}
