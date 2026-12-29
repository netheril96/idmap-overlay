//! Username lookup through `getpwuid_r(3)`, directly or in a short-lived unprivileged child.

use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::ptr;

use idmap_overlay_core::ids::{HostGid, HostUid};
use rustix::io::{self, Errno};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{
    Pid, Signal, WaitOptions, getpid, getppid, kill_process, set_parent_process_death_signal,
    waitpid,
};
use rustix::thread::set_no_new_privs;

use super::{
    clear_all_caps, close_all_fds_except, fork_process, read_exact_or_eof, set_dumpable,
    set_resgid, set_resuid, setgroups_empty, write_all_best_effort,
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
    use rustix::process::{getgid, getuid};

    use super::super::tests::with_second_thread;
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
}
