#![forbid(unsafe_code)]

//! Narrow kernel-version backend seam isolating `overlayfs` layer configuration and mount
//! creation (e.g. Linux 6.12 `priv_mp` + `FSCONFIG_SET_STRING` vs. future Linux 6.13+
//! `FSCONFIG_SET_FD`).

use std::error::Error;
use std::fmt;
use std::os::fd::OwnedFd;

use idmap_overlay_core::ids::{PauseGid, PauseUid};
use idmap_overlay_core::mount_policy::PropagatedMountFlags;
use idmap_overlay_core::path_policy::ValidatedRelativeLayers;
use rustix::io::Errno;

pub mod priv_mount_612;

/// Pause user namespace (`U1`) credentials adopted by the disposable worker before creating
/// the `overlayfs` superblock.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WorkerPauseCreds {
    pub uid: PauseUid,
    pub gid: PauseGid,
    /// Effective capabilities the peer holds in `U1`. The worker must not keep any others.
    pub caps_mask: u64,
}

/// Structured error returned by a [`LayerConfigBackend`] implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountError {
    step: &'static str,
    errno: Errno,
    detail: String,
}

impl MountError {
    /// Constructs a `MountError` for a failed step with its `Errno`.
    #[must_use]
    pub fn new(step: &'static str, errno: Errno) -> Self {
        Self {
            step,
            errno,
            detail: String::new(),
        }
    }

    /// Constructs a `MountError` with additional kernel diagnostic context (such as `fsfd` log).
    #[must_use]
    pub fn with_detail(step: &'static str, errno: Errno, detail: impl Into<String>) -> Self {
        Self {
            step,
            errno,
            detail: detail.into(),
        }
    }

    /// Name of the syscall or backend phase that failed.
    #[must_use]
    pub const fn step(&self) -> &'static str {
        self.step
    }

    /// Underlying Linux `Errno`.
    #[must_use]
    pub const fn errno(&self) -> Errno {
        self.errno
    }

    /// Optional extra diagnostic detail (may be empty).
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for MountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{}: {}", self.step, self.errno)
        } else {
            write!(f, "{}: {} ({})", self.step, self.errno, self.detail)
        }
    }
}

impl Error for MountError {}

/// Narrow internal seam abstracting `overlayfs` mount construction over a detached idmapped
/// backing tree (`idmap_tfd`) inside the peer's pause user namespace (`peer_uns_fd`).
pub trait LayerConfigBackend {
    /// Transitions the calling disposable worker irreversibly into `peer_uns_fd` (`U1`) with
    /// `worker_creds`, configures `overlayfs` with `layers`, and returns the detached `fsmount`
    /// file descriptor (`ovl_mntfd`). The returned mount carries `propagated_flags`.
    fn configure_and_mount(
        &self,
        idmap_tfd: OwnedFd,
        peer_uns_fd: OwnedFd,
        worker_creds: WorkerPauseCreds,
        layers: &ValidatedRelativeLayers,
        propagated_flags: PropagatedMountFlags,
    ) -> Result<OwnedFd, MountError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_error_formats_with_and_without_detail() {
        let plain = MountError::new("fsopen(overlay)", Errno::PERM);
        assert_eq!(plain.step(), "fsopen(overlay)");
        assert_eq!(plain.errno(), Errno::PERM);
        assert_eq!(plain.detail(), "");
        assert!(plain.to_string().contains("fsopen(overlay)"));

        let detailed = MountError::with_detail(
            "fsconfig(CMD_CREATE)",
            Errno::INVAL,
            "e overlayfs: invalid lowerdir",
        );
        assert_eq!(detailed.step(), "fsconfig(CMD_CREATE)");
        assert_eq!(detailed.errno(), Errno::INVAL);
        assert_eq!(detailed.detail(), "e overlayfs: invalid lowerdir");
        let rendered = detailed.to_string();
        assert!(rendered.contains("fsconfig(CMD_CREATE)"));
        assert!(rendered.contains("e overlayfs: invalid lowerdir"));
    }
}
