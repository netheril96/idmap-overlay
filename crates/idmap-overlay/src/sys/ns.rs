//! Linux namespace, credential, capability, and single-threaded process-lifecycle wrappers.
//!
//! Built `rustix`-first (`rustix::thread`, `rustix::process`, `rustix::pipe`), with thin
//! `rustix`-convention `libc` shims only for `fork`, `_exit`, `close_range`, `getpwuid_r`,
//! `sysconf`, `getauxval`, and the pidfd and mount-namespace `ioctl`s.

use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use idmap_overlay_core::ids::{GidAxis, HostGid, HostUid, IdDomain, UidAxis};
use rustix::fs::{CWD, Mode, OFlags, openat};
use rustix::io::{self, Errno, FdFlags, fcntl_getfd, fcntl_setfd};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{
    DumpableBehavior, getpid, getppid, kill_process, set_dumpable_behavior,
    set_parent_process_death_signal,
};
pub use rustix::process::{Pid, Signal, WaitOptions, WaitStatus, chdir, pivot_root, waitpid};
pub use rustix::thread::set_no_new_privs;
use rustix::thread::{
    CapabilitySet, CapabilitySets, Gid, LinkNameSpaceType, Uid, UnshareFlags, capabilities,
    move_into_link_name_space, set_capabilities,
    set_keep_capabilities as rustix_set_keep_capabilities, set_thread_groups, set_thread_res_gid,
    set_thread_res_uid, unshare_unsafe,
};

const INITIAL_GETPW_BUF_LEN: usize = 1024;
const MAX_GETPW_BUF_LEN: usize = 1024 * 1024;

/// Maximum username length, in bytes, that [`lookup_username_by_uid_isolated`] accepts.
const MAX_NSS_NAME_LEN: usize = 4096;
/// Largest valid reply from its helper: tag, length, and name.
const MAX_NSS_REPLY_LEN: usize = 1 + size_of::<u32>() + MAX_NSS_NAME_LEN;

const NSS_REPLY_FOUND: u8 = b'F';
const NSS_REPLY_NOT_FOUND: u8 = b'N';
const NSS_REPLY_ERROR: u8 = b'E';

/// Forks the current process (`fork(2)`), runs `child` in the new process, and returns the child's
/// PID to the parent.
///
/// The child never returns from this call: it terminates via `_exit` with the code `child` returns,
/// or `127` if `child` panics. It therefore never runs the destructors of the caller's frames, only
/// those of values moved into `child`. The parent drops `child` without running it, whether or not
/// the fork succeeds, so moving a descriptor into `child` closes the parent's copy.
///
/// # Preconditions
///
/// The calling process must be single-threaded. This is checked first: `Errno::BUSY` is returned
/// without forking unless `/proc/self/status` reports exactly one thread, and the call also fails
/// if that file cannot be read or parsed. The check does not detect tasks sharing this address
/// space through `clone(CLONE_VM)` without `CLONE_THREAD`, or a call from an async signal handler;
/// callers must rule those out.
#[allow(unsafe_code)]
pub fn fork_process(child: impl FnOnce() -> i32) -> io::Result<Pid> {
    ensure_single_threaded()?;

    // SAFETY: The check above found no other thread that could hold a lock (e.g. in the allocator)
    // or start a new thread before the fork. The caller rules out `CLONE_VM` tasks and signal
    // handlers. The child cannot return or unwind into the caller's frames: it always reaches
    // `_exit` below.
    let raw = unsafe { libc::fork() };
    if raw < 0 {
        // Read `errno` first: dropping `child` may close descriptors and overwrite it.
        let err = super::last_os_errno();
        drop(child);
        Err(err)
    } else if raw == 0 {
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(child)).unwrap_or_else(
            |payload| {
                // Dropping an arbitrary panic payload could itself panic and unwind past here.
                std::mem::forget(payload);
                127
            },
        );
        exit_immediately(code)
    } else {
        drop(child);
        Pid::from_raw(raw).ok_or(Errno::IO)
    }
}

/// Returns `Ok(())` only if the kernel reports exactly one thread in the calling process.
fn ensure_single_threaded() -> io::Result<()> {
    let status = std::fs::read("/proc/self/status")
        .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))?;
    check_single_threaded(&status)
}

/// Checks raw `/proc/<pid>/status` bytes, returning `Errno::BUSY` unless the thread count is 1 and
/// `Errno::IO` if there is no valid count.
///
/// Decodes lossily because the `Name:` line can hold arbitrary non-UTF-8 bytes.
fn check_single_threaded(status: &[u8]) -> io::Result<()> {
    match parse_proc_thread_count(&String::from_utf8_lossy(status)) {
        Some(1) => Ok(()),
        Some(_) => Err(Errno::BUSY),
        None => Err(Errno::IO),
    }
}

/// Parses the `Threads:` count from `/proc/<pid>/status` text.
///
/// The key is matched exactly at the start of a line. Returns `None` unless there is exactly one
/// such line, holding a single decimal `u32` without a sign or leading zeros.
fn parse_proc_thread_count(content: &str) -> Option<u32> {
    let mut values = content
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter_map(|(key, value)| (key == "Threads").then_some(value));
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }

    let mut fields = value.split_ascii_whitespace();
    let field = fields.next()?;
    if fields.next().is_some() {
        return None;
    }
    let count: u32 = field.parse().ok()?;
    // `u32::from_str` also accepts a leading `+` and leading zeros.
    (count.to_string() == field).then_some(count)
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
/// Stops at the first error, so some other descriptors may then still be open.
///
/// Intended strictly for freshly forked single-threaded helper children that immediately
/// perform a minimal syscall sequence and terminate via [`exit_immediately`].
fn close_all_fds_except(keep_a: BorrowedFd<'_>, keep_b: BorrowedFd<'_>) -> io::Result<()> {
    close_spans_except(keep_a.as_raw_fd(), keep_b.as_raw_fd(), close_range_span)
}

/// Calls `close_span(first, last)` for each non-empty inclusive range of descriptor numbers that
/// excludes `keep_a` and `keep_b`, in ascending order, stopping at the first error.
///
/// `keep_a` and `keep_b` may be equal. Returns `Errno::BADF` if either is negative.
fn close_spans_except(
    keep_a: RawFd,
    keep_b: RawFd,
    mut close_span: impl FnMut(u32, u32) -> io::Result<()>,
) -> io::Result<()> {
    let (Ok(a), Ok(b)) = (u32::try_from(keep_a), u32::try_from(keep_b)) else {
        return Err(Errno::BADF);
    };
    let (lo, hi) = (a.min(b), a.max(b));

    if lo > 0 {
        close_span(0, lo - 1)?;
    }
    if lo + 1 < hi {
        close_span(lo + 1, hi - 1)?;
    }
    // `hi` came from an `i32`, so `hi + 1` cannot overflow.
    close_span(hi + 1, u32::MAX)
}

/// Closes every file descriptor numbered `min_fd` or higher using Linux `close_range(2)`.
///
/// Intended strictly for a single sweep at process startup, before this process owns any descriptor
/// `>= min_fd`. Calling it later would close descriptors behind the back of their owners, which
/// could then close or use an unrelated descriptor that reused the number.
pub(crate) fn close_fds_from(min_fd: u32) -> io::Result<()> {
    close_range_span(min_fd, u32::MAX)
}

/// Closes every file descriptor in the inclusive range `first..=last` (`close_range(2)`).
///
/// Callers must ensure that nothing in this process uses or closes a descriptor in the range
/// afterwards.
#[allow(unsafe_code)]
fn close_range_span(first: u32, last: u32) -> io::Result<()> {
    // SAFETY: `close_range` accesses no user memory, and the caller guarantees that no descriptor
    // in the range is still in use. Variadic `syscall` reads register-width arguments, so 32-bit
    // integers are widened explicitly.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            first as libc::c_ulong,
            last as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc < 0 {
        Err(super::last_os_errno())
    } else {
        Ok(())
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

/// Returns `Errno::INVAL` unless both maps are non-empty and shorter than `page_size` bytes.
fn validate_map_lengths(
    uid_map_text: &str,
    gid_map_text: &str,
    page_size: usize,
) -> io::Result<()> {
    let is_valid = |map: &str| !map.is_empty() && map.len() < page_size;
    if is_valid(uid_map_text) && is_valid(gid_map_text) {
        Ok(())
    } else {
        Err(Errno::INVAL)
    }
}

/// Creates a throwaway mapping user namespace (`U_map`) configured with `uid_map_text` and
/// `gid_map_text`, returning an `O_RDONLY | O_CLOEXEC` FD to its `/proc/<pid>/ns/user`.
///
/// Uses `fork()` + `unshare(CLONE_NEWUSER)` + `pipe_with(O_CLOEXEC)`. The helper child sets
/// `PR_SET_PDEATHSIG(SIGKILL)` followed by a `getppid()` race check, disables `PR_SET_DUMPABLE`,
/// closes all inherited FDs except its two synchronization pipe ends, unshares `CLONE_NEWUSER`,
/// signals readiness, blocks on pipe EOF, and exits via `_exit(0)`. If a step before readiness
/// fails, the helper exits early and an error is returned. The parent always reaps the helper
/// before returning.
///
/// Because the helper is not dumpable, the caller needs `CAP_SYS_PTRACE` in its own user namespace
/// to open the helper's `/proc/<pid>/ns/user`.
///
/// Returns `Errno::INVAL` without forking if either map is empty or is not shorter than one page,
/// which is the limit Linux sets on a single write to `uid_map` or `gid_map`.
///
/// # Preconditions
///
/// Must be called from a single-threaded process (e.g. a disposable `idmap-overlayd` worker).
pub fn create_mapping_userns(uid_map_text: &str, gid_map_text: &str) -> io::Result<OwnedFd> {
    validate_map_lengths(uid_map_text, gid_map_text, page_size()?)?;

    let parent_pid = getpid();
    let (p2c_read, p2c_write) = pipe_with(PipeFlags::CLOEXEC)?;
    let (c2p_read, c2p_write) = pipe_with(PipeFlags::CLOEXEC)?;

    // The child takes and closes the parent's pipe ends; its own ends are moved into the closure.
    let mut parent_ends = Some((p2c_write, c2p_read));

    let child_pid = fork_process(|| {
        let (p2c_read, c2p_write) = (p2c_read, c2p_write);
        if set_parent_process_death_signal(Some(Signal::KILL)).is_err() {
            return 12;
        }
        // Race check: parent may have died between fork() and PR_SET_PDEATHSIG.
        if getppid() != Some(parent_pid) {
            return 12;
        }

        // Keep processes without `CAP_SYS_PTRACE` from tracing the helper.
        if set_dumpable(false).is_err() {
            return 12;
        }

        drop(parent_ends.take());
        if close_all_fds_except(p2c_read.as_fd(), c2p_write.as_fd()).is_err() {
            return 13;
        }

        match unshare_user_ns() {
            Ok(()) => {
                write_all_best_effort(&c2p_write, &0i32.to_le_bytes());
            }
            Err(e) => {
                write_all_best_effort(&c2p_write, &e.raw_os_error().to_le_bytes());
                return 10;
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
        0
    })?;

    // Always `Some` here: only the child, which never returns, takes the parent's ends.
    let (p2c_write, c2p_read) = parent_ends.ok_or(Errno::BADF)?;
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

/// Drops all supplementary groups (`setgroups(0, NULL)`).
pub fn setgroups_empty() -> io::Result<()> {
    set_thread_groups(&[])
}

/// Moves the calling single-threaded process into the user namespace referenced by `userns_fd`
/// (`setns(userns_fd, CLONE_NEWUSER)`).
pub fn setns_user(userns_fd: impl AsFd) -> io::Result<()> {
    move_into_link_name_space(userns_fd.as_fd(), Some(LinkNameSpaceType::User))
}

/// Opens the user namespace of the process referenced by `pidfd` (`PIDFD_GET_USER_NAMESPACE`),
/// guaranteeing `FD_CLOEXEC`.
pub fn pidfd_get_user_ns(pidfd: impl AsFd) -> io::Result<OwnedFd> {
    pidfd_get_ns(pidfd.as_fd(), libc::PIDFD_GET_USER_NAMESPACE)
}

/// Opens the mount namespace of the process referenced by `pidfd` (`PIDFD_GET_MNT_NAMESPACE`),
/// guaranteeing `FD_CLOEXEC`.
pub fn pidfd_get_mnt_ns(pidfd: impl AsFd) -> io::Result<OwnedFd> {
    pidfd_get_ns(pidfd.as_fd(), libc::PIDFD_GET_MNT_NAMESPACE)
}

/// Issues a `PIDFD_GET_*_NAMESPACE` `request` on `pidfd` and returns the new namespace FD.
///
/// `request` must be one of those requests: they take no argument and return an owned FD.
#[allow(unsafe_code)]
fn pidfd_get_ns(pidfd: BorrowedFd<'_>, request: libc::Ioctl) -> io::Result<OwnedFd> {
    // SAFETY: `pidfd` is a live borrowed descriptor and `request` accesses no user memory. The null
    // argument is passed because the C `ioctl` wrapper always reads a third argument.
    let raw = unsafe { libc::ioctl(pidfd.as_raw_fd(), request, ptr::null_mut::<libc::c_void>()) };
    if raw < 0 {
        return Err(super::last_os_errno());
    }

    // SAFETY: The request succeeded and returned a freshly allocated FD owned exclusively by this
    // process.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // Linux sets O_CLOEXEC on namespace FDs it opens, but enforce FD_CLOEXEC defensively.
    let flags = fcntl_getfd(&fd)?;
    if !flags.contains(FdFlags::CLOEXEC) {
        fcntl_setfd(&fd, flags | FdFlags::CLOEXEC)?;
    }
    Ok(fd)
}

/// Returns the kernel's unique ID of the mount namespace `mntns_fd` (`NS_GET_MNTNS_ID`).
///
/// Unlike the namespace file's inode number, the kernel never reuses this ID until reboot.
#[allow(unsafe_code)]
pub fn get_mntns_id(mntns_fd: impl AsFd) -> io::Result<u64> {
    let mut id: u64 = 0;
    // SAFETY: `mntns_fd` is a live borrowed descriptor, and `NS_GET_MNTNS_ID` writes one `u64` to
    // its argument, which points to valid writable storage of that size.
    let rc = unsafe {
        libc::ioctl(
            mntns_fd.as_fd().as_raw_fd(),
            libc::NS_GET_MNTNS_ID,
            (&raw mut id).cast::<libc::c_void>(),
        )
    };
    if rc < 0 {
        Err(super::last_os_errno())
    } else {
        Ok(id)
    }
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

/// Reduces the calling thread's `permitted` capabilities to those also in `mask`, makes all of them
/// `effective`, and clears `inheritable` (which also empties the ambient set).
///
/// Bits in `mask` that are not already permitted are ignored, so `u64::MAX` keeps every permitted
/// capability. A later call cannot restore dropped ones. Only the calling thread is affected.
pub fn set_caps_mask(mask: u64) -> io::Result<()> {
    let current = capabilities(None)?;
    set_capabilities(None, intersect_capability_sets(current, mask))
}

/// Drops all of the calling thread's capabilities. Only the calling thread is affected.
pub fn clear_all_caps() -> io::Result<()> {
    set_caps_mask(0)
}

/// Computes the capability sets that [`set_caps_mask`] applies.
fn intersect_capability_sets(current: CapabilitySets, mask: u64) -> CapabilitySets {
    // Retaining unknown bits is safe: the intersection only keeps bits the kernel reported.
    let keep = current.permitted & CapabilitySet::from_bits_retain(mask);
    CapabilitySets {
        effective: keep,
        permitted: keep,
        inheritable: CapabilitySet::empty(),
    }
}

/// Returns whether the calling thread has `CAP_KILL` in its `effective` capability set.
pub fn has_effective_cap_kill() -> io::Result<bool> {
    Ok(capabilities(None)?.effective.contains(CapabilitySet::KILL))
}

/// Returns the system memory page size in bytes (`sysconf(_SC_PAGESIZE)`).
#[allow(unsafe_code)]
pub fn page_size() -> io::Result<usize> {
    // SAFETY: `sysconf` takes no pointers and has no preconditions.
    parse_page_size(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
}

/// Validates a raw `sysconf(_SC_PAGESIZE)` result, returning `Errno::IO` unless it is a positive
/// power of two.
///
/// `errno` is not consulted, because `sysconf` can return `-1` without setting it.
fn parse_page_size(raw: libc::c_long) -> io::Result<usize> {
    usize::try_from(raw)
        .ok()
        .filter(|size| size.is_power_of_two())
        .ok_or(Errno::IO)
}

/// Returns whether the kernel started this process in secure-execution mode (`AT_SECURE`), for
/// example because the executable is set-user-ID or has file capabilities.
///
/// The environment of such a process may be controlled by a less privileged caller.
#[must_use]
#[allow(unsafe_code)]
pub fn is_at_secure() -> bool {
    // SAFETY: `getauxval` takes no pointers and has no preconditions. It returns 0 for a missing
    // entry, but Linux always provides `AT_SECURE`.
    unsafe { libc::getauxval(libc::AT_SECURE) != 0 }
}

/// Thread-safe lookup of a login username for `uid` via `getpwuid_r(3)` with an automatically
/// growing buffer on `ERANGE`.
///
/// Returns `Ok(None)` if no `/etc/passwd` entry matches `uid`, or if its username is not UTF-8.
/// Callers can then still identify the user by number.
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
            return Ok(decode_pw_name(cstr.to_bytes()));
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

/// Decodes a `pw_name`, returning `None` if it is not valid UTF-8.
fn decode_pw_name(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

/// Like [`lookup_username_by_uid`], but runs the lookup in a short-lived unprivileged child.
///
/// `getpwuid_r` can load NSS modules and run their code. The child therefore first closes every
/// inherited descriptor except its reply pipe, switches to `run_as_uid` and `run_as_gid` without
/// supplementary groups, drops all capabilities, and sets `no_new_privs`. It is not dumpable, and
/// is killed if this process dies.
///
/// This call waits for the child without a time limit, so the caller needs its own watchdog if a
/// lookup may hang.
///
/// Besides the errors of [`lookup_username_by_uid`], returns `Errno::PERM` if the caller may not
/// change its credentials, and `Errno::IO` if the child fails without a valid reply.
///
/// # Preconditions
///
/// The calling process must be single-threaded, as for [`fork_process`], and must not reap this
/// child itself.
pub fn lookup_username_by_uid_isolated(
    target_uid: HostUid,
    run_as_uid: HostUid,
    run_as_gid: HostGid,
) -> io::Result<Option<String>> {
    let parent_pid = getpid();
    let (read_end, write_end) = pipe_with(PipeFlags::CLOEXEC)?;
    let mut read_end = Some(read_end);

    let pid = fork_process(|| {
        let write_end = write_end;
        if die_with_parent(parent_pid).is_err() || set_dumpable(false).is_err() {
            return 12;
        }

        drop(read_end.take());
        if close_all_fds_except(write_end.as_fd(), write_end.as_fd()).is_err() {
            return 13;
        }

        if let Err(e) = drop_all_privileges(run_as_uid, run_as_gid) {
            write_all_best_effort(&write_end, &encode_nss_helper_reply(&Err(e)));
            return 14;
        }

        // The kernel resets both the death signal and the dumpable flag when the UID or GID
        // changes, so set them again before running any NSS code.
        if set_dumpable(false).is_err()
            || die_with_parent(parent_pid).is_err()
            || set_no_new_privs(true).is_err()
        {
            return 12;
        }

        let reply = encode_nss_helper_reply(&lookup_username_by_uid(target_uid));
        write_all_best_effort(&write_end, &reply);
        0
    })?;

    let mut guard = ReapChildGuard {
        pid,
        read_end,
        reached_eof: false,
    };
    // One byte more than the largest valid reply, so a full buffer means the reply is too long.
    let mut buf = vec![0u8; MAX_NSS_REPLY_LEN + 1];
    // Always `Some` here: only the child, which never returns, takes the read end.
    let read_end = guard.read_end.as_ref().ok_or(Errno::BADF)?;
    let len = read_exact_or_eof(read_end, &mut buf)?;
    guard.reached_eof = len < buf.len();
    decode_nss_helper_reply(&buf[..len])
}

/// Arranges for this process to be killed when its parent exits, returning `Errno::SRCH` if the
/// parent is no longer `parent_pid` because it already has.
fn die_with_parent(parent_pid: Pid) -> io::Result<()> {
    set_parent_process_death_signal(Some(Signal::KILL))?;
    if getppid() == Some(parent_pid) {
        Ok(())
    } else {
        Err(Errno::SRCH)
    }
}

/// Permanently switches to `uid` and `gid` with no supplementary groups and no capabilities.
fn drop_all_privileges(uid: HostUid, gid: HostGid) -> io::Result<()> {
    setgroups_empty()?;
    set_resgid(gid)?;
    set_resuid(uid)?;
    clear_all_caps()
}

/// RAII guard that closes the reply pipe of the [`lookup_username_by_uid_isolated`] child and reaps
/// the child, killing it first unless it has already closed its end of the pipe.
struct ReapChildGuard {
    pid: Pid,
    read_end: Option<OwnedFd>,
    reached_eof: bool,
}

impl Drop for ReapChildGuard {
    fn drop(&mut self) {
        drop(self.read_end.take());
        let options = if child_will_exit(self.reached_eof, || kill_process(self.pid, Signal::KILL))
        {
            WaitOptions::empty()
        } else {
            // Never block on a child that may still be running.
            WaitOptions::NOHANG
        };
        while matches!(waitpid(Some(self.pid), options), Err(Errno::INTR)) {}
    }
}

/// Returns whether a child is certain to exit, calling `kill` only if it has not `reached_eof`.
///
/// Killing fails if the child runs as another user and the caller lacks `CAP_KILL`.
fn child_will_exit(reached_eof: bool, kill: impl FnOnce() -> io::Result<()>) -> bool {
    reached_eof || matches!(kill(), Ok(()) | Err(Errno::SRCH))
}

/// Encodes the result of a username lookup for the pipe to the parent process:
/// - Found: `F`, the length as a little-endian `u32`, and the name.
/// - Not found: `N`.
/// - Failed: `E` and the errno as a little-endian `i32`. This includes a name longer than
///   `MAX_NSS_NAME_LEN`.
fn encode_nss_helper_reply(result: &io::Result<Option<String>>) -> Vec<u8> {
    let error = |e: Errno| [&[NSS_REPLY_ERROR][..], &e.raw_os_error().to_le_bytes()].concat();
    match result {
        Ok(Some(name)) => match u32::try_from(name.len()) {
            Ok(len) if name.len() <= MAX_NSS_NAME_LEN => {
                [&[NSS_REPLY_FOUND][..], &len.to_le_bytes(), name.as_bytes()].concat()
            }
            _ => error(Errno::NAMETOOLONG),
        },
        Ok(None) => vec![NSS_REPLY_NOT_FOUND],
        Err(e) => error(*e),
    }
}

/// Decodes a complete reply from [`encode_nss_helper_reply`], returning the error it carries, or
/// `Errno::IO` if it is malformed or empty.
fn decode_nss_helper_reply(reply: &[u8]) -> io::Result<Option<String>> {
    match reply.split_first() {
        Some((&NSS_REPLY_FOUND, rest)) => {
            let (len, name) = rest.split_first_chunk().ok_or(Errno::IO)?;
            let len = u32::from_le_bytes(*len) as usize;
            if len > MAX_NSS_NAME_LEN || len != name.len() {
                return Err(Errno::IO);
            }
            decode_pw_name(name).map(Some).ok_or(Errno::IO)
        }
        Some((&NSS_REPLY_NOT_FOUND, [])) => Ok(None),
        Some((&NSS_REPLY_ERROR, rest)) => {
            let raw = i32::from_le_bytes(rest.try_into().map_err(|_| Errno::IO)?);
            // `Errno::from_raw_os_error` panics outside the range of valid Linux errnos.
            if (1..4096).contains(&raw) {
                Err(Errno::from_raw_os_error(raw))
            } else {
                Err(Errno::IO)
            }
        }
        _ => Err(Errno::IO),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::thread;

    use rustix::fs::fstat;
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    use rustix::process::{getgid, getuid};

    use super::super::sock::peer_pidfd;
    use super::*;

    fn open_self_ns(name: &str) -> OwnedFd {
        openat(
            CWD,
            format!("/proc/self/ns/{name}"),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap()
    }

    /// Returns a pidfd for this process: it is its own peer on a socket pair.
    fn self_pidfd() -> OwnedFd {
        let (sock, _peer) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        peer_pidfd(&sock).unwrap()
    }

    fn file_identity(fd: &OwnedFd) -> (u64, u64) {
        let stat = fstat(fd).unwrap();
        (stat.st_dev, stat.st_ino)
    }

    #[test]
    fn pidfd_get_ns_helpers_open_the_target_process_namespaces() {
        let pidfd = self_pidfd();
        let user_ns = pidfd_get_user_ns(&pidfd).unwrap();
        let mnt_ns = pidfd_get_mnt_ns(&pidfd).unwrap();

        let proc_mnt_ns = open_self_ns("mnt");
        assert_eq!(
            file_identity(&user_ns),
            file_identity(&open_self_ns("user"))
        );
        assert_eq!(file_identity(&mnt_ns), file_identity(&proc_mnt_ns));
        for fd in [&user_ns, &mnt_ns] {
            assert!(fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC));
        }

        let id = get_mntns_id(&mnt_ns).unwrap();
        assert!(id > 0);
        assert_eq!(get_mntns_id(&proc_mnt_ns), Ok(id));
    }

    #[test]
    fn namespace_ioctls_reject_fds_of_the_wrong_kind() {
        let (pipe_read, _pipe_write) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        assert_eq!(pidfd_get_user_ns(&pipe_read).unwrap_err(), Errno::NOTTY);
        assert_eq!(pidfd_get_mnt_ns(&pipe_read).unwrap_err(), Errno::NOTTY);
        assert_eq!(get_mntns_id(&pipe_read), Err(Errno::NOTTY));

        // A namespace FD, but not of a mount namespace.
        assert_eq!(get_mntns_id(open_self_ns("user")), Err(Errno::INVAL));
    }

    #[test]
    fn parse_proc_thread_count_reads_kernel_output() {
        // The process name is attacker-controlled; the kernel escapes newlines in it as `\n`.
        let status = "\
Name:\tThreads:\t99\\nThreads:\t98
Umask:\t0022
State:\tR (running)
Tgid:\t4242
Pid:\t4242
Uid:\t1000\t1000\t1000\t1000
Threads:\t1
SigQ:\t0/127448
Cpus_allowed_list:\t0-7
";
        assert_eq!(parse_proc_thread_count(status), Some(1));

        for (status, expected) in [
            ("Threads:\t0\n", 0),
            ("Threads:\t2\n", 2),
            ("Threads:\t10", 10),
            ("Threads:\t4294967295\n", u32::MAX),
        ] {
            assert_eq!(parse_proc_thread_count(status), Some(expected));
        }
    }

    #[test]
    fn parse_proc_thread_count_rejects_missing_duplicate_and_malformed_lines() {
        for status in [
            // Missing, or not an exact key match.
            "",
            "Name:\tx\nPid:\t1\n",
            "threads:\t1\n",
            " Threads:\t1\n",
            "Threads :\t1\n",
            "Threads\t1\n",
            // Duplicate, even when identical or separated by other lines.
            "Threads:\t1\nThreads:\t1\n",
            "Threads:\t1\nPid:\t1\nThreads:\t2\n",
            "Threads:\t1\nPid:\t1\nThreads:\n",
            // Malformed value.
            "Threads:\n",
            "Threads:\t \n",
            "Threads:\t1 2\n",
            "Threads:\t+1\n",
            "Threads:\t-1\n",
            "Threads:\t01\n",
            "Threads:\t00\n",
            "Threads:\t1:\n",
            "Threads:\t0x1\n",
            "Threads:\t4294967296\n",
        ] {
            assert_eq!(parse_proc_thread_count(status), None, "{status:?}");
        }
    }

    #[test]
    fn check_single_threaded_maps_counts_to_errnos_and_tolerates_non_utf8_name() {
        assert_eq!(
            check_single_threaded(b"Name:\t\xff\xfe\nThreads:\t1\n"),
            Ok(())
        );
        assert_eq!(check_single_threaded(b"Threads:\t0\n"), Err(Errno::BUSY));
        assert_eq!(check_single_threaded(b"Threads:\t2\n"), Err(Errno::BUSY));
        assert_eq!(check_single_threaded(b"Name:\tx\n"), Err(Errno::IO));
    }

    /// Runs `f` while a second thread is alive, so that `fork_process` refuses to fork.
    ///
    /// `f` must not panic, or the second thread would never be released.
    fn with_second_thread<T>(f: impl FnOnce() -> T) -> T {
        let barrier = Barrier::new(2);
        thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                barrier.wait();
            });
            barrier.wait();
            let result = f();
            barrier.wait();
            result
        })
    }

    #[test]
    fn fork_process_refuses_to_fork_while_a_second_thread_is_alive() {
        let result = with_second_thread(|| fork_process(|| 0));
        if let Ok(pid) = result {
            let _ = waitpid(Some(pid), WaitOptions::empty());
        }
        assert_eq!(result, Err(Errno::BUSY));
    }

    #[test]
    fn intersect_capability_sets_keeps_only_permitted_bits_in_mask() {
        // Bit 63 is not a known capability: unknown bits must survive a full mask.
        let permitted = (1 << 63) | 0b1110;
        let current = CapabilitySets {
            effective: CapabilitySet::from_bits_retain(0b0010),
            permitted: CapabilitySet::from_bits_retain(permitted),
            inheritable: CapabilitySet::from_bits_retain(0b0110),
        };
        for (mask, expected) in [
            (0, 0),
            (u64::MAX, permitted),
            // Bit 0 is in the mask but not permitted, so it must not be added.
            (0b0101, 0b0100),
        ] {
            let expected = CapabilitySet::from_bits_retain(expected);
            assert_eq!(
                intersect_capability_sets(current, mask),
                CapabilitySets {
                    effective: expected,
                    permitted: expected,
                    inheritable: CapabilitySet::empty(),
                },
                "mask {mask:#x}"
            );
        }

        // `effective` is raised from `permitted` even when it starts empty.
        let lowered = CapabilitySets {
            effective: CapabilitySet::empty(),
            ..current
        };
        assert_eq!(
            intersect_capability_sets(lowered, u64::MAX).effective,
            current.permitted
        );
    }

    #[test]
    fn capability_helpers_apply_to_the_calling_thread() {
        // Linux `<linux/capability.h>` defines `CAP_KILL` as 5.
        assert_eq!(CapabilitySet::KILL.bits(), 1 << 5);

        // Capabilities are per-thread, so a dedicated thread keeps any the test process has.
        thread::spawn(|| {
            let sets = |caps| CapabilitySets {
                effective: caps,
                permitted: caps,
                inheritable: CapabilitySet::empty(),
            };
            let permitted = capabilities(None).unwrap().permitted;

            set_caps_mask(u64::MAX).unwrap();
            assert_eq!(capabilities(None), Ok(sets(permitted)));
            assert_eq!(
                has_effective_cap_kill(),
                Ok(permitted.contains(CapabilitySet::KILL))
            );

            set_caps_mask(!CapabilitySet::KILL.bits()).unwrap();
            assert_eq!(
                capabilities(None),
                Ok(sets(permitted - CapabilitySet::KILL))
            );
            assert_eq!(has_effective_cap_kill(), Ok(false));

            clear_all_caps().unwrap();
            assert_eq!(capabilities(None), Ok(sets(CapabilitySet::empty())));

            // Dropped capabilities cannot be regained.
            set_caps_mask(u64::MAX).unwrap();
            assert_eq!(capabilities(None), Ok(sets(CapabilitySet::empty())));
        })
        .join()
        .unwrap();
    }

    #[test]
    fn page_size_is_a_power_of_two_of_at_least_4096() {
        let size = page_size().unwrap();
        assert!(size >= 4096 && size.is_power_of_two(), "page size {size}");
    }

    #[test]
    fn parse_page_size_accepts_only_positive_powers_of_two() {
        for (raw, expected) in [(4096, 4096), (16384, 16384), (65536, 65536)] {
            assert_eq!(parse_page_size(raw), Ok(expected));
        }
        for raw in [libc::c_long::MIN, -4096, -1, 0, 3, 4095, 4097] {
            assert_eq!(parse_page_size(raw), Err(Errno::IO), "raw {raw}");
        }
    }

    #[test]
    fn is_at_secure_is_false_in_a_normal_process() {
        assert!(!is_at_secure());

        // The kernel provided an explicit 0, rather than `getauxval` finding no entry.
        const WORD: usize = size_of::<libc::c_ulong>();
        let auxv = std::fs::read("/proc/self/auxv").unwrap();
        let words: Vec<_> = auxv
            .as_chunks::<WORD>()
            .0
            .iter()
            .map(|word| libc::c_ulong::from_ne_bytes(*word))
            .collect();
        let at_secure = words.as_chunks::<2>().0.iter().find(|entry| entry[0] == 23);
        assert_eq!(at_secure, Some(&[23, 0]));
    }

    #[test]
    fn close_spans_except_covers_everything_but_the_kept_fds() {
        type Spans = &'static [(u32, u32)];
        const MAX_FD: u32 = i32::MAX as u32;
        let cases: [(RawFd, RawFd, Spans); 9] = [
            (5, 9, &[(0, 4), (6, 8), (10, u32::MAX)]),
            (9, 5, &[(0, 4), (6, 8), (10, u32::MAX)]),
            // Same FD twice.
            (5, 5, &[(0, 4), (6, u32::MAX)]),
            (0, 0, &[(1, u32::MAX)]),
            // Adjacent FDs, then a gap of one.
            (5, 6, &[(0, 4), (7, u32::MAX)]),
            (5, 7, &[(0, 4), (6, 6), (8, u32::MAX)]),
            // Lowest and highest possible FDs.
            (0, 1, &[(2, u32::MAX)]),
            (
                1,
                i32::MAX,
                &[(0, 0), (2, MAX_FD - 1), (MAX_FD + 1, u32::MAX)],
            ),
            (0, i32::MAX, &[(1, MAX_FD - 1), (MAX_FD + 1, u32::MAX)]),
        ];
        for (keep_a, keep_b, expected) in cases {
            let mut spans = Vec::new();
            let result = close_spans_except(keep_a, keep_b, |first, last| {
                spans.push((first, last));
                Ok(())
            });
            assert_eq!(result, Ok(()));
            assert_eq!(spans, expected, "keep {keep_a} and {keep_b}");
        }
    }

    #[test]
    fn close_spans_except_rejects_negative_fds_and_stops_at_first_error() {
        for (keep_a, keep_b) in [(-1, 5), (5, -1), (i32::MIN, i32::MIN)] {
            let result = close_spans_except(keep_a, keep_b, |_, _| panic!("must not close"));
            assert_eq!(result, Err(Errno::BADF));
        }

        // Keeping 5 and 9 leaves three spans to close.
        for failing_call in 1..=3 {
            let mut calls = 0;
            let result = close_spans_except(5, 9, |_, _| {
                calls += 1;
                if calls == failing_call {
                    Err(Errno::NOSYS)
                } else {
                    Ok(())
                }
            });
            assert_eq!(result, Err(Errno::NOSYS));
            assert_eq!(calls, failing_call);
        }
    }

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
    fn decode_pw_name_returns_none_for_invalid_utf8() {
        for name in ["alice", "zoë-名前", ""] {
            assert_eq!(decode_pw_name(name.as_bytes()).as_deref(), Some(name));
        }
        // A lone invalid byte, a truncated multi-byte sequence, and an invalid byte after ASCII.
        for bytes in [&b"\xff"[..], b"\xe5\x90", b"alice\x80"] {
            assert_eq!(decode_pw_name(bytes), None, "{bytes:?}");
        }
    }

    #[test]
    fn nss_helper_reply_round_trips_every_result() {
        let longest = "x".repeat(4096);
        for result in [
            Ok(Some("alice".to_owned())),
            Ok(Some("zoë-名前".to_owned())),
            Ok(Some(String::new())),
            Ok(Some(longest)),
            Ok(None),
            Err(Errno::PERM),
            Err(Errno::from_raw_os_error(4095)),
        ] {
            let reply = encode_nss_helper_reply(&result);
            assert!(reply.len() <= MAX_NSS_REPLY_LEN);
            assert_eq!(decode_nss_helper_reply(&reply), result);
        }

        let too_long = encode_nss_helper_reply(&Ok(Some("x".repeat(4097))));
        assert_eq!(decode_nss_helper_reply(&too_long), Err(Errno::NAMETOOLONG));
    }

    #[test]
    fn nss_helper_reply_has_the_documented_layout() {
        let found = encode_nss_helper_reply(&Ok(Some("ab".to_owned())));
        assert_eq!(found, b"F\x02\0\0\0ab");
        assert_eq!(encode_nss_helper_reply(&Ok(None)), b"N");
        assert_eq!(encode_nss_helper_reply(&Err(Errno::PERM)), b"E\x01\0\0\0");
    }

    #[test]
    fn decode_nss_helper_reply_rejects_malformed_replies() {
        let too_long = [&b"F\x01\x10\0\0"[..], &[b'x'; 4097]].concat();
        for reply in [
            // Empty (the child exited without replying), and unknown tags.
            &b""[..],
            b"X",
            b"f\0\0\0\0",
            // Found: truncated length, truncated name, trailing byte, invalid UTF-8, too long.
            b"F",
            b"F\x02\0\0",
            b"F\x02\0\0\0a",
            b"F\x02\0\0\0abc",
            b"F\x01\0\0\0\xff",
            b"F\xff\xff\xff\xffa",
            &too_long,
            // Not found: trailing byte.
            b"N\0",
            // Error: truncated, trailing byte, and errnos 0, -1, and 4096.
            b"E",
            b"E\x01\0\0",
            b"E\x01\0\0\0\0",
            b"E\0\0\0\0",
            b"E\xff\xff\xff\xff",
            b"E\0\x10\0\0",
        ] {
            let result = decode_nss_helper_reply(reply);
            assert_eq!(result, Err(Errno::IO), "{:?}", &reply[..reply.len().min(8)]);
        }
    }

    #[test]
    fn child_will_exit_only_after_eof_or_successful_kill() {
        assert!(child_will_exit(true, || panic!("must not kill after EOF")));
        assert!(child_will_exit(false, || Ok(())));
        assert!(child_will_exit(false, || Err(Errno::SRCH)));
        assert!(!child_will_exit(false, || Err(Errno::PERM)));
    }

    #[test]
    fn lookup_username_by_uid_isolated_refuses_to_fork_with_a_second_thread() {
        let uid = HostUid(getuid().as_raw());
        let gid = HostGid(getgid().as_raw());
        let result = with_second_thread(|| lookup_username_by_uid_isolated(uid, uid, gid));
        assert_eq!(result, Err(Errno::BUSY));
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

    #[test]
    fn validate_map_lengths_requires_non_empty_maps_below_page_size() {
        let map = |len| "x".repeat(len);
        for (uid_len, gid_len, expected) in [
            (1, 1, Ok(())),
            (4095, 4095, Ok(())),
            (0, 1, Err(Errno::INVAL)),
            (1, 0, Err(Errno::INVAL)),
            (4096, 1, Err(Errno::INVAL)),
            (1, 4096, Err(Errno::INVAL)),
            (4097, 1, Err(Errno::INVAL)),
            (1, 4097, Err(Errno::INVAL)),
        ] {
            assert_eq!(
                validate_map_lengths(&map(uid_len), &map(gid_len), 4096),
                expected,
                "uid {uid_len} gid {gid_len}"
            );
        }
    }

    #[test]
    fn create_mapping_userns_rejects_page_sized_maps_before_forking() {
        let valid = "0 1000 1\n";
        let too_long = "\n".repeat(page_size().unwrap());
        let longest = &too_long[1..];
        // With a second thread alive, reaching `fork_process` would return `BUSY` instead.
        let create = |uid_map: &str, gid_map: &str| {
            with_second_thread(|| create_mapping_userns(uid_map, gid_map)).map(drop)
        };
        assert_eq!(create(&too_long, valid), Err(Errno::INVAL));
        assert_eq!(create(valid, &too_long), Err(Errno::INVAL));
        assert_eq!(create(longest, longest), Err(Errno::BUSY));
    }
}
