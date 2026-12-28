//! Linux syscall boundary built `rustix`-first, with thin `rustix`-convention `libc` shims
//! strictly quarantined here.
//!
//! All public functions accept I/O-safe descriptor types (`impl AsFd`, `BorrowedFd<'_>`),
//! return `rustix::io::Result<T>` / `OwnedFd` / strongly typed domain wrappers, and never
//! expose raw `i32` file descriptors in their public APIs.

pub mod mount;
pub mod ns;
pub mod openat2;
pub mod sock;
pub mod statmount;
pub mod systemd;

use rustix::io::Errno;

/// Captures the thread-local `errno` from a failed `libc` call without requiring `unsafe`.
pub(crate) fn last_os_errno() -> Errno {
    std::io::Error::last_os_error()
        .raw_os_error()
        .map_or(Errno::IO, Errno::from_raw_os_error)
}
