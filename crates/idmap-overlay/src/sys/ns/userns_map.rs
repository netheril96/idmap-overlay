//! Creation of the throwaway mapping user namespace (`U_map`) through a short-lived helper child.

use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{CWD, Mode, OFlags, openat};
use rustix::io::{self, Errno};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::{
    Pid, Signal, WaitOptions, getpid, getppid, set_parent_process_death_signal, waitpid,
};

use super::{
    close_all_fds_except, fork_process, page_size, read_exact_or_eof, set_dumpable,
    unshare_user_ns, write_all_best_effort,
};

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

#[cfg(test)]
mod tests {
    use super::super::tests::with_second_thread;
    use super::*;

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
