#![forbid(unsafe_code)]

//! Unprivileged Podman `mount_program` client (`idmap-overlay-client`).
//!
//! Dispatches unmapped mounts to the zero-IPC direct kernel `overlayfs` fast path (`direct`)
//! and idmapped mounts (`uidmapping=` / `gidmapping=`) to `idmap-overlayd` over `AF_UNIX`
//! `SOCK_SEQPACKET` (`ipc`).

use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use idmap_overlay_core::options::{MappingMode, MountProgramCommand, parse_mount_program_args};

pub mod direct;
pub mod ipc;
pub mod whiteout;

/// Default Unix `SOCK_SEQPACKET` daemon socket path.
pub const DEFAULT_SOCKET_PATH: &str = "/run/idmap-overlayd.sock";

/// Environment variable overriding [`DEFAULT_SOCKET_PATH`] (must be an absolute path if set).
/// Ignored in secure-execution mode, see [`resolve_socket_path`].
pub const ENV_SOCKET_PATH: &str = "IDMAP_OVERLAY_SOCKET";

/// Default client socket receive/send timeout (longer than daemon's 10s watchdog so structured
/// daemon errors or close are observed cleanly).
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Version banner printed for `--version` (probed by `podman info`).
pub const CLIENT_VERSION_LINE: &str = concat!(
    "idmap-overlay-client version ",
    env!("CARGO_PKG_VERSION"),
    " (native kernel overlayfs + MOUNT_ATTR_IDMAP)"
);

/// Injectable client configuration (avoids mutating process-global env in tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientConfig {
    pub socket_path: PathBuf,
    pub io_timeout: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            io_timeout: DEFAULT_IO_TIMEOUT,
        }
    }
}

/// Structured client error separating CLI/usage failures (exit code `2`) from runtime mount or
/// daemon rejections (exit code `1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientError {
    /// Invalid CLI arguments, `-o` options, mappings, or `IDMAP_OVERLAY_SOCKET` env (exit `2`).
    InvalidUsage(String),
    /// Local filesystem, syscall, or IPC transport/protocol failure (exit `1`).
    Runtime(String),
    /// Daemon returned a structured `MountResponseWire::Err` (exit `1`).
    DaemonRejected { errno: i32, message: String },
}

impl ClientError {
    /// Returns the process exit code (`2` for usage/option errors, `1` for runtime/daemon errors).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::InvalidUsage(_) => 2,
            Self::Runtime(_) | Self::DaemonRejected { .. } => 1,
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUsage(msg) | Self::Runtime(msg) => f.write_str(msg),
            Self::DaemonRejected { errno, message } => {
                if message.is_empty() {
                    write!(f, "daemon rejected mount request (errno {errno})")
                } else {
                    write!(
                        f,
                        "daemon rejected mount request (errno {errno}): {message}"
                    )
                }
            }
        }
    }
}

impl Error for ClientError {}

/// Resolves the daemon socket path from an optional `IDMAP_OVERLAY_SOCKET` environment value.
///
/// If `at_secure` is true, ignores `env_val`, even if it is invalid, and returns
/// [`DEFAULT_SOCKET_PATH`]. The kernel sets `AT_SECURE` when executing the program raised its
/// privileges (for example, if it is set-user-ID). The environment then comes from a less
/// privileged user, who must not choose the daemon.
///
/// Otherwise fails fast with [`ClientError::InvalidUsage`] (exit code `2`) if the variable is set
/// to an empty string, contains an embedded NUL byte, or is a relative path. The latter would
/// depend on the current directory, which Podman sets to a directory in its storage.
pub fn resolve_socket_path(
    env_val: Option<&OsStr>,
    at_secure: bool,
) -> Result<PathBuf, ClientError> {
    let Some(val) = env_val.filter(|_| !at_secure) else {
        return Ok(PathBuf::from(DEFAULT_SOCKET_PATH));
    };
    let bytes = val.as_bytes();
    if bytes.is_empty() {
        return Err(ClientError::InvalidUsage(format!(
            "{ENV_SOCKET_PATH} must not be empty when set"
        )));
    }
    if bytes.contains(&0) {
        return Err(ClientError::InvalidUsage(format!(
            "{ENV_SOCKET_PATH} must not contain NUL bytes"
        )));
    }
    let path = PathBuf::from(val);
    if !path.is_absolute() {
        return Err(ClientError::InvalidUsage(format!(
            "{ENV_SOCKET_PATH} must be an absolute path, got {val:?}"
        )));
    }
    Ok(path)
}

/// Executes `idmap-overlay-client` logic for `args` (`argv[1..]`) and `cfg`.
///
/// Returns `Ok(Some(version_line))` for `--version`, or `Ok(None)` after mounting.
pub fn run_client_args<S: AsRef<OsStr>>(
    args: &[S],
    cfg: &ClientConfig,
) -> Result<Option<String>, ClientError> {
    let cmd =
        parse_mount_program_args(args).map_err(|e| ClientError::InvalidUsage(e.to_string()))?;

    match cmd {
        MountProgramCommand::Version => Ok(Some(CLIENT_VERSION_LINE.to_owned())),
        MountProgramCommand::Mount {
            spec,
            mapping,
            target,
        } => match mapping {
            MappingMode::Direct => {
                direct::mount_direct(&spec, &target)?;
                Ok(None)
            }
            MappingMode::Idmapped(idmap_spec) => {
                ipc::mount_via_daemon(&spec, &idmap_spec, &target, cfg)?;
                Ok(None)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    use super::*;

    #[test]
    fn resolve_socket_path_handles_unset_valid_empty_and_nul() {
        assert_eq!(
            resolve_socket_path(None, false).unwrap(),
            PathBuf::from(DEFAULT_SOCKET_PATH)
        );
        assert_eq!(
            resolve_socket_path(Some(OsStr::new("/tmp/custom.sock")), false).unwrap(),
            PathBuf::from("/tmp/custom.sock")
        );

        let empty_err = resolve_socket_path(Some(OsStr::new("")), false).unwrap_err();
        assert_eq!(empty_err.exit_code(), 2);

        let nul_err =
            resolve_socket_path(Some(OsStr::from_bytes(b"/tmp/a\0b.sock")), false).unwrap_err();
        assert_eq!(nul_err.exit_code(), 2);
    }

    #[test]
    fn resolve_socket_path_rejects_relative_paths_and_escapes_them() {
        for (val, shown) in [
            (&b"rel.sock"[..], r#""rel.sock""#),
            (b"./sock", r#""./sock""#),
            (b"../sock", r#""../sock""#),
            (b" /run/a.sock", r#"" /run/a.sock""#),
            (b"a\x1b[31m\n\xff", r#""a\u{1b}[31m\n\xFF""#),
        ] {
            let err = resolve_socket_path(Some(OsStr::from_bytes(val)), false).unwrap_err();
            assert_eq!(
                err,
                ClientError::InvalidUsage(format!(
                    "IDMAP_OVERLAY_SOCKET must be an absolute path, got {shown}"
                ))
            );
            assert_eq!(err.exit_code(), 2);
        }
    }

    #[test]
    fn resolve_socket_path_ignores_any_env_value_when_at_secure() {
        for val in [
            None,
            Some(&b"/tmp/custom.sock"[..]),
            Some(b""),
            Some(b"rel.sock"),
            Some(b"/tmp/a\0b.sock"),
        ] {
            assert_eq!(
                resolve_socket_path(val.map(OsStr::from_bytes), true),
                Ok(PathBuf::from("/run/idmap-overlayd.sock")),
                "{val:?}"
            );
        }
    }

    #[test]
    fn run_client_args_version_and_invalid_usage_exit_codes() {
        let cfg = ClientConfig::default();

        let ver = run_client_args(&["--version"], &cfg).unwrap();
        assert_eq!(ver.as_deref(), Some(CLIENT_VERSION_LINE));

        let err = run_client_args(&["-o", "ro,upperdir=a,workdir=b,lowerdir=c", "/mnt"], &cfg)
            .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}
