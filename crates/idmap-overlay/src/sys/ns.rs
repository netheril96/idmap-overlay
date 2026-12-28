//! Linux namespace, credential, capability, and single-threaded process-lifecycle wrappers.
//!
//! Built `rustix`-first (`rustix::thread`, `rustix::process`, `rustix::pipe`), with thin
//! `rustix`-convention `libc` shims only for `fork`, `_exit`, `close_range`, and `getpwuid_r`.

use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::ptr;

use idmap_overlay_core::ids::{GidAxis, HostUid, IdDomain, UidAxis};
use rustix::fs::{CWD, Mode, OFlags, openat};
use rustix::io::{self, Errno};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{
    DumpableBehavior, chdir, getpid, getppid, set_dumpable_behavior,
    set_parent_process_death_signal,
};
pub use rustix::process::{Pid, Signal, WaitOptions, WaitStatus, waitpid};
use rustix::thread::{
    Gid, LinkNameSpaceType, Uid, UnshareFlags, capabilities, move_into_link_name_space,
    set_capabilities, set_keep_capabilities as rustix_set_keep_capabilities, set_thread_groups,
    set_thread_res_gid, set_thread_res_uid, unshare_unsafe,
};

const INITIAL_GETPW_BUF_LEN: usize = 1024;
const MAX_GETPW_BUF_LEN: usize = 1024 * 1024;

/// Typed result of [`fork_process`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ForkResult {
    /// Returned in the parent process with the child's PID.
    Parent(Pid),
    /// Returned in the newly forked child process.
    Child,
}

/// Forks the current process (`fork(2)`).
///
/// # Preconditions
///
/// The calling process **must be strictly single-threaded** (as guaranteed by `idmap-overlayd`
/// and its disposable workers), and the child branch must never unwind past the caller's
/// `fork_process()` boundary (terminate via [`exit_immediately`]).
#[allow(unsafe_code)]
pub fn fork_process() -> io::Result<ForkResult> {
    // SAFETY: Caller guarantees the process is single-threaded and handles child termination
    // via `_exit` without unwinding into parent frames.
    let raw = unsafe { libc::fork() };
    if raw < 0 {
        Err(super::last_os_errno())
    } else if raw == 0 {
        Ok(ForkResult::Child)
    } else {
        let pid = Pid::from_raw(raw).ok_or(Errno::IO)?;
        Ok(ForkResult::Parent(pid))
    }
}

/// Immediately terminates the calling process via `_exit(2)` without flushing stdio buffers
/// or running `atexit`/Rust destructors.
#[allow(unsafe_code)]
pub fn exit_immediately(code: i32) -> ! {
    // SAFETY: `_exit` is always async-signal-safe and never returns.
    unsafe { libc::_exit(code as libc::c_int) }
}

/// Closes every file descriptor except `keep_a` and `keep_b` using Linux `close_range(2)`.
///
/// Intended strictly for freshly forked single-threaded helper children that immediately
/// perform a minimal syscall sequence and terminate via [`exit_immediately`].
#[allow(unsafe_code)]
fn close_all_fds_except(keep_a: BorrowedFd<'_>, keep_b: BorrowedFd<'_>) {
    let a = keep_a.as_raw_fd();
    let b = keep_b.as_raw_fd();
    if a < 0 || b < 0 {
        return;
    }
    let (lo, hi) = if a <= b {
        (a as u32, b as u32)
    } else {
        (b as u32, a as u32)
    };

    let close_span = |first: u32, last: u32| {
        if first <= last {
            // SAFETY: `close_range(first, last, 0)` only closes descriptors outside `{lo, hi}`
            // in a freshly forked helper child that exits via `_exit`. Variadic `syscall` reads
            // register-width arguments, so 32-bit integers are widened explicitly.
            let _ = unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    first as libc::c_ulong,
                    last as libc::c_ulong,
                    0 as libc::c_ulong,
                )
            };
        }
    };

    if lo > 0 {
        close_span(0, lo - 1);
    }
    if lo + 1 < hi {
        close_span(lo + 1, hi - 1);
    }
    if hi < u32::MAX {
        close_span(hi + 1, u32::MAX);
    }
}

/// RAII guard guaranteeing the throwaway `U_map` helper child is always released and reaped
/// even if writing `/proc/<pid>/{uid,gid}_map` or opening `/proc/<pid>/ns/user` fails.
struct UserNsHelperGuard {
    pid: Pid,
    p2c_write: Option<OwnedFd>,
}

impl Drop for UserNsHelperGuard {
    fn drop(&mut self) {
        // Closing the parent write end delivers EOF to the helper's blocking read.
        drop(self.p2c_write.take());
        loop {
            match waitpid(Some(self.pid), WaitOptions::empty()) {
                Ok(_) => break,
                Err(Errno::INTR) => continue,
                Err(_) => break,
            }
        }
    }
}

fn write_proc_map_single(path: &str, content: &str) -> io::Result<()> {
    let fd = openat(CWD, path, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())?;
    let bytes = content.as_bytes();
    loop {
        match io::write(&fd, bytes) {
            Ok(n) if n == bytes.len() => return Ok(()),
            Ok(_) => return Err(Errno::IO),
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        }
    }
}

fn read_exact_or_eof(fd: impl AsFd, buf: &mut [u8]) -> io::Result<usize> {
    let fd = fd.as_fd();
    let mut filled = 0;
    while filled < buf.len() {
        match io::read(fd, &mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(Errno::INTR) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn write_all_best_effort(fd: impl AsFd, mut data: &[u8]) {
    let fd = fd.as_fd();
    while !data.is_empty() {
        match io::write(fd, data) {
            Ok(0) => break,
            Ok(n) => data = &data[n..],
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }
    }
}

/// Creates a throwaway mapping user namespace (`U_map`) configured with `uid_map_text` and
/// `gid_map_text`, returning an `O_RDONLY | O_CLOEXEC` FD to its `/proc/<pid>/ns/user`.
///
/// Uses `fork()` + `unshare(CLONE_NEWUSER)` + `pipe_with(O_CLOEXEC)`. The helper child sets
/// `PR_SET_PDEATHSIG(SIGKILL)` followed by a `getppid()` race check, closes all inherited FDs
/// except its two synchronization pipe ends, unshares `CLONE_NEWUSER`, signals readiness, blocks
/// on pipe EOF, and exits via `_exit(0)`. The parent always reaps the helper before returning.
///
/// # Preconditions
///
/// Must be called from a single-threaded process (e.g. a disposable `idmap-overlayd` worker).
pub fn create_mapping_userns(uid_map_text: &str, gid_map_text: &str) -> io::Result<OwnedFd> {
    if uid_map_text.is_empty() || gid_map_text.is_empty() {
        return Err(Errno::INVAL);
    }

    let parent_pid = getpid();
    let (p2c_read, p2c_write) = pipe_with(PipeFlags::CLOEXEC)?;
    let (c2p_read, c2p_write) = pipe_with(PipeFlags::CLOEXEC)?;

    match fork_process()? {
        ForkResult::Child => {
            if set_parent_process_death_signal(Some(Signal::KILL)).is_err() {
                exit_immediately(12);
            }
            // Race check: parent may have died between fork() and PR_SET_PDEATHSIG.
            if getppid() != Some(parent_pid) {
                exit_immediately(12);
            }

            drop(p2c_write);
            drop(c2p_read);
            close_all_fds_except(p2c_read.as_fd(), c2p_write.as_fd());

            match unshare_user_ns() {
                Ok(()) => {
                    write_all_best_effort(&c2p_write, &0i32.to_le_bytes());
                }
                Err(e) => {
                    write_all_best_effort(&c2p_write, &e.raw_os_error().to_le_bytes());
                    exit_immediately(10);
                }
            }

            // Wait for parent to write maps, open /proc/<pid>/ns/user, and close p2c_write.
            let mut hold = [0u8; 1];
            loop {
                match io::read(&p2c_read, &mut hold) {
                    Ok(0) | Ok(_) => break,
                    Err(Errno::INTR) => continue,
                    Err(_) => break,
                }
            }
            exit_immediately(0);
        }
        ForkResult::Parent(child_pid) => {
            drop(p2c_read);
            drop(c2p_write);

            let guard = UserNsHelperGuard {
                pid: child_pid,
                p2c_write: Some(p2c_write),
            };

            let mut status_bytes = [0u8; 4];
            let got = read_exact_or_eof(&c2p_read, &mut status_bytes)?;
            drop(c2p_read);
            if got != 4 {
                return Err(Errno::IO);
            }
            let child_errno = i32::from_le_bytes(status_bytes);
            if child_errno != 0 {
                return Err(Errno::from_raw_os_error(child_errno));
            }

            let raw_pid = child_pid.as_raw_nonzero().get();
            write_proc_map_single(&format!("/proc/{raw_pid}/uid_map"), uid_map_text)?;
            write_proc_map_single(&format!("/proc/{raw_pid}/gid_map"), gid_map_text)?;

            let ns_fd = openat(
                CWD,
                format!("/proc/{raw_pid}/ns/user"),
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )?;

            // Release and reap helper child before returning the pinned userns FD.
            drop(guard);
            Ok(ns_fd)
        }
    }
}

/// Drops all supplementary groups (`setgroups(0, NULL)`).
pub fn setgroups_empty() -> io::Result<()> {
    set_thread_groups(&[])
}

/// Moves the calling single-threaded process into the user namespace referenced by `userns_fd`
/// (`setns(userns_fd, CLONE_NEWUSER)`).
pub fn setns_user(userns_fd: impl AsFd) -> io::Result<()> {
    move_into_link_name_space(userns_fd.as_fd(), Some(LinkNameSpaceType::User))
}

/// Unshares the mount namespace (`unshare(CLONE_NEWNS)`).
///
/// # Preconditions
///
/// Must be called from a single-threaded process.
#[allow(unsafe_code)]
pub fn unshare_mount_ns() -> io::Result<()> {
    // SAFETY: Caller is single-threaded and we do not pass `UnshareFlags::FILES`.
    unsafe { unshare_unsafe(UnshareFlags::NEWNS) }
}

/// Unshares the user namespace (`unshare(CLONE_NEWUSER)`).
///
/// # Preconditions
///
/// Must be called from a single-threaded process.
#[allow(unsafe_code)]
pub fn unshare_user_ns() -> io::Result<()> {
    // SAFETY: Caller is single-threaded and we do not pass `UnshareFlags::FILES`.
    unsafe { unshare_unsafe(UnshareFlags::NEWUSER) }
}

/// Changes working directory to `"/"`.
pub fn chdir_root() -> io::Result<()> {
    chdir("/")
}

/// Sets real, effective, and saved GID to `gid` (`setresgid(gid, gid, gid)`).
///
/// Constrained at compile time to GID-axis domain types (`HostGid`, `PauseGid`, `ContainerGid`).
pub fn set_resgid(gid: impl IdDomain<Axis = GidAxis>) -> io::Result<()> {
    let raw = gid.raw();
    if raw == u32::MAX {
        return Err(Errno::INVAL);
    }
    let g = Gid::from_raw(raw);
    set_thread_res_gid(g, g, g)
}

/// Sets real, effective, and saved UID to `uid` (`setresuid(uid, uid, uid)`).
///
/// Constrained at compile time to UID-axis domain types (`HostUid`, `PauseUid`, `ContainerUid`).
pub fn set_resuid(uid: impl IdDomain<Axis = UidAxis>) -> io::Result<()> {
    let raw = uid.raw();
    if raw == u32::MAX {
        return Err(Errno::INVAL);
    }
    let u = Uid::from_raw(raw);
    set_thread_res_uid(u, u, u)
}

/// Sets `PR_SET_KEEPCAPS` (`enable = true` -> `1`, `false` -> `0`).
pub fn set_keep_capabilities(enable: bool) -> io::Result<()> {
    rustix_set_keep_capabilities(enable)
}

/// Sets `PR_SET_DUMPABLE` (`dumpable = false` -> `SUID_DUMP_DISABLE`, `true` -> `SUID_DUMP_USER`).
pub fn set_dumpable(dumpable: bool) -> io::Result<()> {
    let behavior = if dumpable {
        DumpableBehavior::Dumpable
    } else {
        DumpableBehavior::NotDumpable
    };
    set_dumpable_behavior(behavior)
}

/// Copies the calling thread's `permitted` capability set into its `effective` capability set
/// via `capget`/`capset` (`_LINUX_CAPABILITY_VERSION_3`).
pub fn raise_effective_caps_to_permitted() -> io::Result<()> {
    let mut caps = capabilities(None)?;
    caps.effective = caps.permitted;
    set_capabilities(None, caps)
}

/// Thread-safe lookup of a login username for `uid` via `getpwuid_r(3)` with an automatically
/// growing buffer on `ERANGE`.
///
/// Returns `Ok(None)` if no `/etc/passwd` entry matches `uid`.
#[allow(unsafe_code)]
pub fn lookup_username_by_uid(uid: HostUid) -> io::Result<Option<String>> {
    let mut buf = vec![0u8; INITIAL_GETPW_BUF_LEN];

    loop {
        let mut pwd = MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = ptr::null_mut();

        // SAFETY: `pwd` and `result` are valid out-pointers, and `buf` provides `buf.len()`
        // writable bytes for `getpwuid_r` string storage.
        let rc = unsafe {
            libc::getpwuid_r(
                uid.raw() as libc::uid_t,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &raw mut result,
            )
        };

        if rc == 0 {
            if result.is_null() {
                return Ok(None);
            }
            // SAFETY: `rc == 0` with non-null `result` guarantees `pwd` is initialized and
            // `pw_name` (if non-null) points to a NUL-terminated string inside `buf`.
            let pw_name = unsafe { (*result).pw_name };
            if pw_name.is_null() {
                return Ok(None);
            }
            // SAFETY: `pw_name` is non-null and NUL-terminated in `buf`, which stays live here.
            let cstr = unsafe { CStr::from_ptr(pw_name) };
            let name = cstr.to_str().map_err(|_| Errno::ILSEQ)?;
            return Ok(Some(name.to_owned()));
        }

        if rc == libc::ENOENT && result.is_null() {
            // Some glibc NSS backends (e.g. nss_systemd / nss_winbind) return ENOENT when an
            // entry is absent rather than 0 + NULL; treat as "not found" per getpwuid_r(3).
            return Ok(None);
        }

        if rc == libc::ERANGE {
            if buf.len() >= MAX_GETPW_BUF_LEN {
                return Err(Errno::RANGE);
            }
            let next_len = buf.len().saturating_mul(2).min(MAX_GETPW_BUF_LEN);
            buf.resize(next_len, 0);
            continue;
        }

        if rc == libc::EINTR {
            continue;
        }

        return Err(Errno::from_raw_os_error(rc));
    }
}

#[cfg(test)]
mod tests {
    use rustix::process::getuid;

    use super::*;

    #[test]
    fn lookup_username_finds_current_user_and_returns_none_for_unused_uid() {
        let current = HostUid(getuid().as_raw());
        let name = lookup_username_by_uid(current).unwrap();
        assert!(
            name.as_deref().is_some_and(|s| !s.is_empty()),
            "expected passwd entry for current uid {current}"
        );

        let missing = lookup_username_by_uid(HostUid(u32::MAX - 1)).unwrap();
        assert_eq!(missing, None);
    }

    #[test]
    fn set_resuid_and_set_resgid_reject_invalid_sentinel() {
        use idmap_overlay_core::ids::{PauseGid, PauseUid};

        assert_eq!(set_resuid(PauseUid(u32::MAX)), Err(Errno::INVAL));
        assert_eq!(set_resgid(PauseGid(u32::MAX)), Err(Errno::INVAL));
    }

    #[test]
    fn create_mapping_userns_rejects_empty_map_text() {
        assert_eq!(
            create_mapping_userns("", "0 1000 1\n").unwrap_err(),
            Errno::INVAL
        );
        assert_eq!(
            create_mapping_userns("0 1000 1\n", "").unwrap_err(),
            Errno::INVAL
        );
    }
}
