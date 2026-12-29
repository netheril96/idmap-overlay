#![forbid(unsafe_code)]

//! Privileged daemon (`idmap-overlayd`) configuration, single-threaded supervisor, and
//! disposable per-connection worker.

use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use idmap_overlay_core::mount_policy::{MountPolicyError, is_allowed_fs_magic};
use idmap_overlay_core::path_policy::parse_clean_abs_components;
use idmap_overlay_core::suid_dumpable::{SuidDumpableError, validate_suid_dumpable};
use rustix::fs::{FileType, fstat};
use rustix::io::Errno;
use rustix::process::geteuid;

use crate::sys::openat2::{
    OverflowUidPolicy, open_dir_opath, readlink_proc_fd, validate_safe_dir_chain,
};
use crate::sys::statmount::{statmount, statx_mnt_id_unique};

pub mod supervisor;
pub mod worker;

/// Sysctl file holding `fs.suid_dumpable`, checked at startup and again for every request.
pub const SUID_DUMPABLE_PATH: &str = "/proc/sys/fs/suid_dumpable";

/// Default private mountpoint directory (`--priv-mp`).
pub const DEFAULT_PRIV_MP: &str = "/run/idmap-overlayd/mp";

/// Default `/etc/subuid` path (`--subuid`).
pub const DEFAULT_SUBUID_PATH: &str = "/etc/subuid";

/// Default `/etc/subgid` path (`--subgid`).
pub const DEFAULT_SUBGID_PATH: &str = "/etc/subgid";

/// Default maximum concurrent disposable worker processes (`--max-workers`).
pub const DEFAULT_MAX_WORKERS: usize = 16;

/// Upper bound on `--max-workers`.
pub const MAX_WORKERS_LIMIT: usize = 256;

/// Default worker watchdog deadline in milliseconds (`--worker-timeout-ms`).
pub const DEFAULT_WORKER_TIMEOUT_MS: u64 = 10_000;

/// Default per-socket `SO_RCVTIMEO` / `SO_SNDTIMEO` in milliseconds (`--io-timeout-ms`).
///
/// Kept short because a client that connects but sends nothing occupies a worker for this long.
pub const DEFAULT_IO_TIMEOUT_MS: u64 = 1_000;

/// Minimum allowed timeout in milliseconds for `--worker-timeout-ms` and `--io-timeout-ms`.
pub const MIN_TIMEOUT_MS: u64 = 100;

/// Maximum allowed timeout in milliseconds (one hour) for `--worker-timeout-ms` and
/// `--io-timeout-ms`.
pub const MAX_TIMEOUT_MS: u64 = 3_600_000;

/// Default octal file mode applied when binding `--socket` directly (`--socket-mode`). Only the
/// daemon's user and group can connect.
pub const DEFAULT_SOCKET_MODE: u32 = 0o660;

/// Default graceful shutdown wait before sending `SIGKILL` to remaining workers.
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Parsed top-level command for `idmap-overlayd`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonCommand {
    Version,
    Help,
    Run(DaemonConfig),
}

/// Validated CLI configuration for `idmap-overlayd`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaemonConfig {
    pub socket: Option<PathBuf>,
    pub allow_roots: Vec<PathBuf>,
    pub priv_mp: PathBuf,
    pub subuid_path: PathBuf,
    pub subgid_path: PathBuf,
    /// Whether `--subuid` was given, even with the default path. If so, the file is used whatever
    /// `/etc/nsswitch.conf` says.
    pub subuid_explicit: bool,
    /// Like `subuid_explicit`, for `--subgid`.
    pub subgid_explicit: bool,
    pub max_workers: usize,
    pub worker_timeout: Duration,
    pub io_timeout: Duration,
    pub socket_mode: u32,
}

/// Error returned while parsing `idmap-overlayd` CLI arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    InvalidUtf8,
    NulByte,
    StandaloneFlagWithExtraArgs(&'static str),
    UnknownFlag(String),
    UnexpectedArgument(String),
    MissingValue(&'static str),
    DuplicateFlag(&'static str),
    EmptyPath(&'static str),
    MissingAllowRoot,
    InvalidMaxWorkers(String),
    InvalidTimeout {
        flag: &'static str,
        value: String,
    },
    /// The watchdog would kill a worker before its socket timeout could expire. Either value may be
    /// a default.
    WorkerTimeoutBelowIoTimeout {
        worker_ms: u64,
        io_ms: u64,
    },
    InvalidSocketMode(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUtf8 => write!(f, "command-line argument is not valid UTF-8"),
            Self::NulByte => write!(f, "command-line argument contains a NUL byte"),
            Self::StandaloneFlagWithExtraArgs(flag) => {
                write!(f, "{flag} cannot be combined with other arguments")
            }
            Self::UnknownFlag(flag) => write!(f, "unknown flag: {flag}"),
            Self::UnexpectedArgument(arg) => write!(f, "unexpected positional argument: {arg}"),
            Self::MissingValue(flag) => write!(f, "flag {flag} requires a value"),
            Self::DuplicateFlag(flag) => write!(f, "flag {flag} specified more than once"),
            Self::EmptyPath(flag) => write!(f, "flag {flag} requires a non-empty path"),
            Self::MissingAllowRoot => {
                write!(f, "at least one --allow-root <dir> is required")
            }
            Self::InvalidMaxWorkers(v) => write!(
                f,
                "invalid --max-workers '{v}' (expected integer in 1..={MAX_WORKERS_LIMIT})"
            ),
            Self::InvalidTimeout { flag, value } => write!(
                f,
                "invalid {flag} '{value}' \
                 (expected integer milliseconds in {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS})"
            ),
            Self::WorkerTimeoutBelowIoTimeout { worker_ms, io_ms } => write!(
                f,
                "--worker-timeout-ms ({worker_ms}) must not be less than --io-timeout-ms ({io_ms})"
            ),
            Self::InvalidSocketMode(v) => {
                write!(
                    f,
                    "invalid --socket-mode '{v}' (expected octal 0000..=0777)"
                )
            }
        }
    }
}

impl Error for ConfigError {}

fn parse_strict_ascii_usize(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<usize>().ok()
}

fn parse_strict_ascii_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn parse_strict_octal_mode(s: &str) -> Option<u32> {
    let digits = s.strip_prefix("0o").unwrap_or(s);
    if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| (b'0'..=b'7').contains(&b))
    {
        return None;
    }
    let val = u32::from_str_radix(digits, 8).ok()?;
    if val <= 0o777 { Some(val) } else { None }
}

impl DaemonConfig {
    /// Parses `idmap-overlayd` CLI arguments (`argv[1..]`, excluding the program name).
    pub fn parse<S: AsRef<OsStr>>(args: &[S]) -> Result<DaemonCommand, ConfigError> {
        let mut str_args = Vec::with_capacity(args.len());
        for arg in args {
            let s = arg.as_ref().to_str().ok_or(ConfigError::InvalidUtf8)?;
            if s.contains('\0') {
                return Err(ConfigError::NulByte);
            }
            str_args.push(s);
        }

        if str_args.contains(&"--version") {
            return if str_args.len() == 1 {
                Ok(DaemonCommand::Version)
            } else {
                Err(ConfigError::StandaloneFlagWithExtraArgs("--version"))
            };
        }
        if str_args.contains(&"--help") || str_args.contains(&"-h") {
            return if str_args.len() == 1 {
                Ok(DaemonCommand::Help)
            } else {
                Err(ConfigError::StandaloneFlagWithExtraArgs("--help"))
            };
        }

        let mut socket: Option<PathBuf> = None;
        let mut allow_roots: Vec<PathBuf> = Vec::new();
        let mut priv_mp: Option<PathBuf> = None;
        let mut subuid_path: Option<PathBuf> = None;
        let mut subgid_path: Option<PathBuf> = None;
        let mut max_workers: Option<usize> = None;
        let mut worker_timeout_ms: Option<u64> = None;
        let mut io_timeout_ms: Option<u64> = None;
        let mut socket_mode: Option<u32> = None;

        let mut i = 0;
        while i < str_args.len() {
            let raw = str_args[i];
            if !raw.starts_with('-') {
                return Err(ConfigError::UnexpectedArgument(raw.to_owned()));
            }

            let (flag, inline_val) = match raw.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (raw, None),
            };

            let next_val =
                |flag_name: &'static str, idx: &mut usize| -> Result<&str, ConfigError> {
                    if let Some(v) = inline_val {
                        *idx += 1;
                        Ok(v)
                    } else {
                        let Some(&v) = str_args.get(*idx + 1) else {
                            return Err(ConfigError::MissingValue(flag_name));
                        };
                        *idx += 2;
                        Ok(v)
                    }
                };

            match flag {
                "--socket" => {
                    if socket.is_some() {
                        return Err(ConfigError::DuplicateFlag("--socket"));
                    }
                    let v = next_val("--socket", &mut i)?;
                    if v.is_empty() {
                        return Err(ConfigError::EmptyPath("--socket"));
                    }
                    socket = Some(PathBuf::from(v));
                }
                "--allow-root" => {
                    let v = next_val("--allow-root", &mut i)?;
                    if v.is_empty() {
                        return Err(ConfigError::EmptyPath("--allow-root"));
                    }
                    allow_roots.push(PathBuf::from(v));
                }
                "--priv-mp" => {
                    if priv_mp.is_some() {
                        return Err(ConfigError::DuplicateFlag("--priv-mp"));
                    }
                    let v = next_val("--priv-mp", &mut i)?;
                    if v.is_empty() {
                        return Err(ConfigError::EmptyPath("--priv-mp"));
                    }
                    priv_mp = Some(PathBuf::from(v));
                }
                "--subuid" => {
                    if subuid_path.is_some() {
                        return Err(ConfigError::DuplicateFlag("--subuid"));
                    }
                    let v = next_val("--subuid", &mut i)?;
                    if v.is_empty() {
                        return Err(ConfigError::EmptyPath("--subuid"));
                    }
                    subuid_path = Some(PathBuf::from(v));
                }
                "--subgid" => {
                    if subgid_path.is_some() {
                        return Err(ConfigError::DuplicateFlag("--subgid"));
                    }
                    let v = next_val("--subgid", &mut i)?;
                    if v.is_empty() {
                        return Err(ConfigError::EmptyPath("--subgid"));
                    }
                    subgid_path = Some(PathBuf::from(v));
                }
                "--max-workers" => {
                    if max_workers.is_some() {
                        return Err(ConfigError::DuplicateFlag("--max-workers"));
                    }
                    let v = next_val("--max-workers", &mut i)?;
                    let parsed = parse_strict_ascii_usize(v)
                        .filter(|&n| (1..=MAX_WORKERS_LIMIT).contains(&n))
                        .ok_or_else(|| ConfigError::InvalidMaxWorkers(v.to_owned()))?;
                    max_workers = Some(parsed);
                }
                "--worker-timeout-ms" => {
                    if worker_timeout_ms.is_some() {
                        return Err(ConfigError::DuplicateFlag("--worker-timeout-ms"));
                    }
                    let v = next_val("--worker-timeout-ms", &mut i)?;
                    let parsed = parse_strict_ascii_u64(v)
                        .filter(|ms| (MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(ms))
                        .ok_or_else(|| ConfigError::InvalidTimeout {
                            flag: "--worker-timeout-ms",
                            value: v.to_owned(),
                        })?;
                    worker_timeout_ms = Some(parsed);
                }
                "--io-timeout-ms" => {
                    if io_timeout_ms.is_some() {
                        return Err(ConfigError::DuplicateFlag("--io-timeout-ms"));
                    }
                    let v = next_val("--io-timeout-ms", &mut i)?;
                    let parsed = parse_strict_ascii_u64(v)
                        .filter(|ms| (MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(ms))
                        .ok_or_else(|| ConfigError::InvalidTimeout {
                            flag: "--io-timeout-ms",
                            value: v.to_owned(),
                        })?;
                    io_timeout_ms = Some(parsed);
                }
                "--socket-mode" => {
                    if socket_mode.is_some() {
                        return Err(ConfigError::DuplicateFlag("--socket-mode"));
                    }
                    let v = next_val("--socket-mode", &mut i)?;
                    let parsed = parse_strict_octal_mode(v)
                        .ok_or_else(|| ConfigError::InvalidSocketMode(v.to_owned()))?;
                    socket_mode = Some(parsed);
                }
                _ => return Err(ConfigError::UnknownFlag(raw.to_owned())),
            }
        }

        if allow_roots.is_empty() {
            return Err(ConfigError::MissingAllowRoot);
        }

        let worker_ms = worker_timeout_ms.unwrap_or(DEFAULT_WORKER_TIMEOUT_MS);
        let io_ms = io_timeout_ms.unwrap_or(DEFAULT_IO_TIMEOUT_MS);
        if worker_ms < io_ms {
            return Err(ConfigError::WorkerTimeoutBelowIoTimeout { worker_ms, io_ms });
        }

        Ok(DaemonCommand::Run(Self {
            socket,
            allow_roots,
            priv_mp: priv_mp.unwrap_or_else(|| PathBuf::from(DEFAULT_PRIV_MP)),
            subuid_explicit: subuid_path.is_some(),
            subgid_explicit: subgid_path.is_some(),
            subuid_path: subuid_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SUBUID_PATH)),
            subgid_path: subgid_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SUBGID_PATH)),
            max_workers: max_workers.unwrap_or(DEFAULT_MAX_WORKERS),
            worker_timeout: Duration::from_millis(worker_ms),
            io_timeout: Duration::from_millis(io_ms),
            socket_mode: socket_mode.unwrap_or(DEFAULT_SOCKET_MODE),
        }))
    }
}

/// Canonicalized `--allow-root` directory pinned open as an `O_PATH | O_DIRECTORY | O_CLOEXEC` FD.
pub struct AllowRoot {
    pub path: PathBuf,
    pub fd: OwnedFd,
}

/// Where the daemon gets its listening socket from.
#[derive(Debug)]
pub enum ListenerSource {
    /// Already listening socket passed by systemd.
    Systemd(OwnedFd),
    /// Path (`--socket`) at which the daemon must bind its own socket.
    Bind(PathBuf),
}

/// Error returned while validating the listener source, the daemon's capabilities, startup
/// filesystem resources (`--allow-root`, `--priv-mp`), or the host's `fs.suid_dumpable` setting.
#[derive(Debug)]
pub enum StartupError {
    ConflictingListeners,
    MissingListener,
    MissingCapKill,
    MissingAllowRoot,
    InvalidAllowRoot { path: PathBuf, reason: String },
    InvalidPrivMp { path: PathBuf, reason: String },
    UnreadableSuidDumpable { path: PathBuf, source: io::Error },
    UnsafeSuidDumpable(SuidDumpableError),
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `Debug` escapes control characters, which a rejected path may contain.
        match self {
            Self::ConflictingListeners => write!(
                f,
                "both systemd socket activation (LISTEN_FDS=1) and --socket <PATH> were supplied"
            ),
            Self::MissingListener => write!(
                f,
                "neither systemd socket activation (LISTEN_FDS=1) nor --socket <PATH> was supplied"
            ),
            Self::MissingCapKill => write!(
                f,
                "running as root without CAP_KILL, which is needed to terminate stuck workers"
            ),
            Self::MissingAllowRoot => {
                write!(f, "at least one --allow-root directory is required")
            }
            Self::InvalidAllowRoot { path, reason } => {
                write!(f, "invalid --allow-root {path:?}: {reason}")
            }
            Self::InvalidPrivMp { path, reason } => {
                write!(f, "invalid --priv-mp {path:?}: {reason}")
            }
            Self::UnreadableSuidDumpable { path, source } => {
                write!(f, "failed to read '{}': {source}", path.display())
            }
            Self::UnsafeSuidDumpable(err) => write!(f, "{err}"),
        }
    }
}

impl Error for StartupError {}

/// Chooses between the socket passed by systemd and `--socket`, requiring exactly one of them.
pub fn resolve_listener_source(
    systemd_fd: Option<OwnedFd>,
    socket: Option<PathBuf>,
) -> Result<ListenerSource, StartupError> {
    match (systemd_fd, socket) {
        (Some(fd), None) => Ok(ListenerSource::Systemd(fd)),
        (None, Some(path)) => Ok(ListenerSource::Bind(path)),
        (Some(_), Some(_)) => Err(StartupError::ConflictingListeners),
        (None, None) => Err(StartupError::MissingListener),
    }
}

/// Checks that a daemon running as root has `CAP_KILL`.
///
/// Workers of such a daemon switch to a UID of their peer. Without the capability, the watchdog
/// could no longer kill them. Any other daemon passes, since its workers normally keep its UID.
pub fn check_required_root_caps(is_root: bool, has_cap_kill: bool) -> Result<(), StartupError> {
    if is_root && !has_cap_kill {
        Err(StartupError::MissingCapKill)
    } else {
        Ok(())
    }
}

/// Checks a canonical `--allow-root` or `--priv-mp` path, returning why it is not acceptable.
///
/// It must not be `/`, and must be accepted by [`parse_clean_abs_components`].
fn check_canonical_path(canon: &Path) -> Result<(), String> {
    if canon == Path::new("/") {
        return Err("must not be the root directory".to_owned());
    }
    parse_clean_abs_components(canon)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Checks that a directory opened by its canonical path `canon` is still at that path, given the
/// `resolved` path of its descriptor.
///
/// They differ if a component of `canon` was replaced, for example by a symlink, before the open.
fn check_opened_path(resolved: &Path, canon: &Path) -> Result<(), String> {
    if resolved == canon {
        Ok(())
    } else {
        Err(format!("path changed while opening it: now {resolved:?}"))
    }
}

/// Canonicalizes each configured `--allow-root`, verifies it is a live directory, deduplicates
/// identical canonical paths, and opens an `O_PATH | O_DIRECTORY | O_CLOEXEC` anchor FD for each.
///
/// The canonical path must not be `/`, and must be accepted by [`parse_clean_abs_components`]. The
/// directory must be on a filesystem that [`is_allowed_fs_magic`] accepts. Workers check that again
/// for every request, but an unsupported filesystem should already fail at startup.
pub fn open_allow_roots(raw_roots: &[PathBuf]) -> Result<Vec<AllowRoot>, StartupError> {
    open_allow_roots_with(raw_roots, |fd| {
        let mount = statmount(statx_mnt_id_unique(fd)?, worker::SELF_MNT_NS_ID)?;
        Ok(mount.sb_magic)
    })
}

/// Implements [`open_allow_roots`] with an injected function that returns the superblock magic of
/// the filesystem an FD is on.
pub(crate) fn open_allow_roots_with(
    raw_roots: &[PathBuf],
    sb_magic_of: impl Fn(BorrowedFd<'_>) -> rustix::io::Result<u64>,
) -> Result<Vec<AllowRoot>, StartupError> {
    if raw_roots.is_empty() {
        return Err(StartupError::MissingAllowRoot);
    }
    let invalid = |path: &Path, reason: String| StartupError::InvalidAllowRoot {
        path: path.to_path_buf(),
        reason,
    };

    let mut opened: Vec<AllowRoot> = Vec::with_capacity(raw_roots.len());
    for raw in raw_roots {
        let canon =
            fs::canonicalize(raw).map_err(|e| invalid(raw, format!("canonicalize failed: {e}")))?;
        check_canonical_path(&canon).map_err(|reason| invalid(&canon, reason))?;
        if opened.iter().any(|existing| existing.path == canon) {
            continue;
        }
        let fd = open_dir_opath(&canon)
            .map_err(|e| invalid(&canon, format!("open O_PATH|O_DIRECTORY failed: {e}")))?;
        let magic = sb_magic_of(fd.as_fd())
            .map_err(|e| invalid(&canon, format!("cannot determine filesystem: {e}")))?;
        if !is_allowed_fs_magic(magic) {
            let err = MountPolicyError::DisallowedFilesystem { magic };
            return Err(invalid(&canon, err.to_string()));
        }
        let st = fstat(&fd).map_err(|e| invalid(&canon, format!("fstat failed: {e}")))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(invalid(&canon, "not a directory".to_owned()));
        }
        if st.st_nlink == 0 {
            return Err(invalid(&canon, "directory is unlinked".to_owned()));
        }
        let resolved = readlink_proc_fd(&fd)
            .map_err(|e| invalid(&canon, format!("readlink of opened directory failed: {e}")))?;
        check_opened_path(&resolved, &canon).map_err(|reason| invalid(&canon, reason))?;
        opened.push(AllowRoot { path: canon, fd });
    }

    Ok(opened)
}

/// Canonical `--priv-mp` directory and the identity of its inode when it was validated.
///
/// Workers open `path` again in their own mount namespace and compare it with `dev` and `ino`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPrivMp {
    pub path: PathBuf,
    pub dev: u64,
    pub ino: u64,
}

/// Canonicalizes `--priv-mp` and verifies that only the daemon's user and root can replace it.
///
/// The directory and its ancestors must pass [`validate_safe_dir_chain`] for the effective UID.
/// The canonical path must not be `/`, and must be accepted by [`parse_clean_abs_components`].
///
/// The directory and every ancestor up to `/` must also have all `+x` (`0o111`) traversal bits set.
/// Workers enter `--priv-mp` before they drop privileges, so they do not depend on these bits; the
/// check is kept as a conservative startup requirement.
pub fn validate_and_canonicalize_priv_mp(priv_mp: &Path) -> Result<ValidatedPrivMp, StartupError> {
    let invalid = |path: &Path, reason: String| StartupError::InvalidPrivMp {
        path: path.to_path_buf(),
        reason,
    };

    let (canon, mp_fd) = validate_safe_dir_chain(
        priv_mp,
        geteuid().as_raw(),
        OverflowUidPolicy::UnmappedAncestorsOnly,
    )
    .map_err(|e| {
        let reason = match e {
            Errno::PERM => "it or an ancestor directory has an untrusted owner or is writable by \
                            group or others"
                .to_owned(),
            e => format!("cannot open directory: {e}"),
        };
        invalid(priv_mp, reason)
    })?;
    check_canonical_path(&canon).map_err(|reason| invalid(&canon, reason))?;

    for dir in canon.ancestors() {
        let meta = fs::metadata(dir).map_err(|e| invalid(dir, format!("stat failed: {e}")))?;
        let mode = meta.permissions().mode();
        if (mode & 0o111) != 0o111 {
            return Err(invalid(
                dir,
                format!(
                    "mode {:04o} lacks required 0111 (+x) traversal bits",
                    mode & 0o7777
                ),
            ));
        }
    }

    let st = fstat(&mp_fd).map_err(|e| invalid(&canon, format!("fstat failed: {e}")))?;
    if st.st_nlink == 0 {
        return Err(invalid(&canon, "directory is unlinked".to_owned()));
    }
    Ok(ValidatedPrivMp {
        path: canon,
        dev: st.st_dev,
        ino: st.st_ino,
    })
}

/// Checks that the `fs.suid_dumpable` sysctl file at `path` holds a safe mode (`0` or `2`).
///
/// In mode `1`, a worker becomes traceable each time it changes credentials, until it clears its
/// dumpable flag again. Fails closed if the file cannot be read or holds anything unexpected.
pub fn check_suid_dumpable_at(path: &Path) -> Result<(), StartupError> {
    let content =
        fs::read_to_string(path).map_err(|source| StartupError::UnreadableSuidDumpable {
            path: path.to_path_buf(),
            source,
        })?;
    validate_suid_dumpable(&content).map_err(StartupError::UnsafeSuidDumpable)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use idmap_overlay_core::path_policy::PathPolicyError;
    use tempfile::TempDir;

    use crate::sys::mount::fstatfs_magic;

    use super::*;

    const EXT4_MAGIC: u64 = 0xEF53;

    #[test]
    fn parse_defaults_and_repeatable_allow_roots() {
        let cmd =
            DaemonConfig::parse(&["--allow-root", "/home", "--allow-root=/ext/home"]).unwrap();

        assert_eq!(
            cmd,
            DaemonCommand::Run(DaemonConfig {
                socket: None,
                allow_roots: vec![PathBuf::from("/home"), PathBuf::from("/ext/home")],
                priv_mp: PathBuf::from(DEFAULT_PRIV_MP),
                subuid_path: PathBuf::from(DEFAULT_SUBUID_PATH),
                subgid_path: PathBuf::from(DEFAULT_SUBGID_PATH),
                subuid_explicit: false,
                subgid_explicit: false,
                max_workers: DEFAULT_MAX_WORKERS,
                worker_timeout: Duration::from_millis(DEFAULT_WORKER_TIMEOUT_MS),
                io_timeout: Duration::from_millis(DEFAULT_IO_TIMEOUT_MS),
                socket_mode: 0o660,
            })
        );
    }

    #[test]
    fn parse_all_explicit_flags_and_standalone_commands() {
        assert_eq!(
            DaemonConfig::parse(&["--version"]).unwrap(),
            DaemonCommand::Version
        );
        assert_eq!(
            DaemonConfig::parse(&["--help"]).unwrap(),
            DaemonCommand::Help
        );
        assert_eq!(DaemonConfig::parse(&["-h"]).unwrap(), DaemonCommand::Help);

        let cmd = DaemonConfig::parse(&[
            "--socket",
            "/run/custom.sock",
            "--allow-root",
            "/var/home",
            "--priv-mp=/tmp/mp",
            "--subuid",
            "/tmp/subuid",
            "--subgid=/tmp/subgid",
            "--max-workers",
            "32",
            "--worker-timeout-ms=2500",
            "--io-timeout-ms",
            "1500",
            "--socket-mode",
            "0640",
        ])
        .unwrap();

        assert_eq!(
            cmd,
            DaemonCommand::Run(DaemonConfig {
                socket: Some(PathBuf::from("/run/custom.sock")),
                allow_roots: vec![PathBuf::from("/var/home")],
                priv_mp: PathBuf::from("/tmp/mp"),
                subuid_path: PathBuf::from("/tmp/subuid"),
                subgid_path: PathBuf::from("/tmp/subgid"),
                subuid_explicit: true,
                subgid_explicit: true,
                max_workers: 32,
                worker_timeout: Duration::from_millis(2500),
                io_timeout: Duration::from_millis(1500),
                socket_mode: 0o640,
            })
        );

        // Also accepts `0o` octal prefix and exact boundaries (1, 256, 100ms, 0777, 0000).
        let boundary = DaemonConfig::parse(&[
            "--allow-root",
            "/home",
            "--max-workers",
            "256",
            "--worker-timeout-ms",
            "100",
            "--io-timeout-ms",
            "100",
            "--socket-mode",
            "0o600",
        ])
        .unwrap();
        let DaemonCommand::Run(cfg) = boundary else {
            panic!("expected Run");
        };
        assert_eq!(cfg.max_workers, 256);
        assert_eq!(cfg.worker_timeout, Duration::from_millis(100));
        assert_eq!(cfg.io_timeout, Duration::from_millis(100));
        assert_eq!(cfg.socket_mode, 0o600);
    }

    #[test]
    fn parse_requires_worker_timeout_of_at_least_io_timeout() {
        // Returns the effective (worker, I/O) timeouts in milliseconds.
        let parse = |flags: &[&str]| {
            let args = [&["--allow-root", "/home"], flags].concat();
            DaemonConfig::parse(&args).map(|command| match command {
                DaemonCommand::Run(cfg) => {
                    (cfg.worker_timeout.as_millis(), cfg.io_timeout.as_millis())
                }
                other => panic!("expected Run, got {other:?}"),
            })
        };
        let too_short =
            |worker_ms, io_ms| Err(ConfigError::WorkerTimeoutBelowIoTimeout { worker_ms, io_ms });

        for (flags, want) in [
            (
                &["--worker-timeout-ms=3600000", "--io-timeout-ms=3600000"][..],
                Ok((3_600_000, 3_600_000)),
            ),
            (
                &["--worker-timeout-ms=301", "--io-timeout-ms=300"],
                Ok((301, 300)),
            ),
            (
                &["--worker-timeout-ms=300", "--io-timeout-ms=300"],
                Ok((300, 300)),
            ),
            (
                &["--worker-timeout-ms=299", "--io-timeout-ms=300"],
                too_short(299, 300),
            ),
            // The default of the other flag counts too.
            (&["--worker-timeout-ms=1000"], Ok((1000, 1000))),
            (&["--worker-timeout-ms=999"], too_short(999, 1000)),
            (&["--io-timeout-ms=10000"], Ok((10_000, 10_000))),
            (&["--io-timeout-ms=10001"], too_short(10_000, 10_001)),
        ] {
            assert_eq!(parse(flags), want, "{flags:?}");
        }
    }

    #[test]
    fn parse_records_which_subid_flags_were_given_even_with_default_paths() {
        for (args, want) in [
            (&[][..], (false, false)),
            (&["--subuid", DEFAULT_SUBUID_PATH], (true, false)),
            (&["--subgid", DEFAULT_SUBGID_PATH], (false, true)),
            (
                &["--subuid=/etc/subuid", "--subgid=/etc/subgid"],
                (true, true),
            ),
        ] {
            let args = [&["--allow-root", "/home"], args].concat();
            let DaemonCommand::Run(cfg) = DaemonConfig::parse(&args).unwrap() else {
                panic!("expected Run");
            };
            assert_eq!((cfg.subuid_explicit, cfg.subgid_explicit), want, "{args:?}");
            assert_eq!(cfg.subuid_path, Path::new(DEFAULT_SUBUID_PATH));
            assert_eq!(cfg.subgid_path, Path::new(DEFAULT_SUBGID_PATH));
        }
    }

    #[test]
    fn parse_rejects_missing_allow_root_unknown_duplicate_and_malformed_values() {
        assert_eq!(
            DaemonConfig::parse(&[] as &[&str]),
            Err(ConfigError::MissingAllowRoot)
        );
        assert_eq!(
            DaemonConfig::parse(&["--socket", "/tmp/a.sock"]),
            Err(ConfigError::MissingAllowRoot)
        );
        assert_eq!(
            DaemonConfig::parse(&["--version", "--allow-root", "/home"]),
            Err(ConfigError::StandaloneFlagWithExtraArgs("--version"))
        );
        assert_eq!(
            DaemonConfig::parse(&["--help", "--allow-root", "/home"]),
            Err(ConfigError::StandaloneFlagWithExtraArgs("--help"))
        );
        assert_eq!(
            DaemonConfig::parse(&["--allow-root", "/home", "--bogus"]),
            Err(ConfigError::UnknownFlag("--bogus".to_owned()))
        );
        assert_eq!(
            DaemonConfig::parse(&["--allow-root", "/home", "extra"]),
            Err(ConfigError::UnexpectedArgument("extra".to_owned()))
        );
        assert_eq!(
            DaemonConfig::parse(&["--allow-root"]),
            Err(ConfigError::MissingValue("--allow-root"))
        );
        assert_eq!(
            DaemonConfig::parse(&["--allow-root="]),
            Err(ConfigError::EmptyPath("--allow-root"))
        );
        assert_eq!(
            DaemonConfig::parse(&["--allow-root", "/home", "--socket", "/a", "--socket", "/b"]),
            Err(ConfigError::DuplicateFlag("--socket"))
        );

        // Invalid max-workers
        for bad in ["0", "257", "-1", "+4", "abc", ""] {
            assert_eq!(
                DaemonConfig::parse(&["--allow-root", "/home", "--max-workers", bad]),
                Err(ConfigError::InvalidMaxWorkers(bad.to_owned()))
            );
        }

        // Invalid timeouts (< 100ms, > 1h, or malformed)
        for bad in ["0", "99", "3600001", "-100", "+100", "10s", ""] {
            assert_eq!(
                DaemonConfig::parse(&["--allow-root", "/home", "--worker-timeout-ms", bad]),
                Err(ConfigError::InvalidTimeout {
                    flag: "--worker-timeout-ms",
                    value: bad.to_owned(),
                })
            );
            assert_eq!(
                DaemonConfig::parse(&["--allow-root", "/home", "--io-timeout-ms", bad]),
                Err(ConfigError::InvalidTimeout {
                    flag: "--io-timeout-ms",
                    value: bad.to_owned(),
                })
            );
        }

        // Invalid octal socket modes
        for bad in ["", "0888", "1000", "4777", "abc", "-666", "+666", "06666"] {
            assert_eq!(
                DaemonConfig::parse(&["--allow-root", "/home", "--socket-mode", bad]),
                Err(ConfigError::InvalidSocketMode(bad.to_owned()))
            );
        }

        // NUL byte & invalid UTF-8
        assert_eq!(
            DaemonConfig::parse(&["--allow-root", "/home\0bad"]),
            Err(ConfigError::NulByte)
        );
        let bad_utf8 = OsString::from(OsStr::from_bytes(b"/home/\xff"));
        assert_eq!(
            DaemonConfig::parse(&[OsString::from("--allow-root"), bad_utf8]),
            Err(ConfigError::InvalidUtf8)
        );
    }

    #[test]
    fn resolve_listener_source_requires_exactly_one_source() {
        // Any descriptor will do, since the function does not inspect it.
        let any_fd = || OwnedFd::from(fs::File::open("/dev/null").unwrap());
        let path = PathBuf::from("/run/custom.sock");

        let fd = any_fd();
        let raw_fd = fd.as_raw_fd();
        assert!(matches!(
            resolve_listener_source(Some(fd), None),
            Ok(ListenerSource::Systemd(fd)) if fd.as_raw_fd() == raw_fd
        ));
        assert!(matches!(
            resolve_listener_source(None, Some(path.clone())),
            Ok(ListenerSource::Bind(bind_path)) if bind_path == path
        ));

        let both = resolve_listener_source(Some(any_fd()), Some(path)).unwrap_err();
        assert!(matches!(both, StartupError::ConflictingListeners));
        let neither = resolve_listener_source(None, None).unwrap_err();
        assert!(matches!(neither, StartupError::MissingListener));
        for (err, first_word) in [(both, "both"), (neither, "neither")] {
            let message = err.to_string();
            assert!(message.starts_with(first_word), "{message}");
            assert!(message.contains("LISTEN_FDS=1"), "{message}");
            assert!(message.contains("--socket"), "{message}");
        }
    }

    #[test]
    fn check_required_root_caps_rejects_only_root_without_cap_kill() {
        for (is_root, has_cap_kill) in [(false, false), (false, true), (true, true)] {
            assert!(
                check_required_root_caps(is_root, has_cap_kill).is_ok(),
                "is_root {is_root}, has_cap_kill {has_cap_kill}"
            );
        }
        let err = check_required_root_caps(true, false).unwrap_err();
        assert!(matches!(err, StartupError::MissingCapKill));
        assert!(err.to_string().contains("CAP_KILL"), "{err}");
    }

    #[test]
    fn startup_validates_allow_roots_and_priv_mp_traversal_bits() {
        let tmp = TempDir::new().unwrap();
        let root_a = tmp.path().join("root_a");
        let file_not_dir = tmp.path().join("not_a_dir");
        fs::create_dir(&root_a).unwrap();
        fs::write(&file_not_dir, b"x").unwrap();

        // Valid allow-root (including duplicate -> deduplicated).
        let open = |roots: &[PathBuf]| open_allow_roots_with(roots, |_| Ok(EXT4_MAGIC));
        let opened = open(&[root_a.clone(), root_a.join(".")]).unwrap();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].path, fs::canonicalize(&root_a).unwrap());

        // File and missing path rejected.
        assert!(open(std::slice::from_ref(&file_not_dir)).is_err());
        assert!(open(&[tmp.path().join("missing")]).is_err());

        // `TempDir` creates the directory with mode `0777 & !umask`. Under a umask of 0077 it would not
        // be traversable, and under 0002 the group could write to it. Either would fail the check.
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();

        // priv_mp with 0755 under 0755 parent passes.
        let parent = tmp.path().join("parent");
        let mp = parent.join("mp");
        fs::create_dir_all(&mp).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&mp, fs::Permissions::from_mode(0o755)).unwrap();
        let meta = fs::metadata(&mp).unwrap();
        let link = tmp.path().join("link");
        symlink(&mp, &link).unwrap();
        for path in [&mp, &link] {
            assert_eq!(
                validate_and_canonicalize_priv_mp(path).unwrap(),
                ValidatedPrivMp {
                    path: fs::canonicalize(&mp).unwrap(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                }
            );
        }

        // 0700 ancestor of a 0755 priv_mp MUST fail closed.
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        let ancestor_err = validate_and_canonicalize_priv_mp(&mp).unwrap_err();
        assert!(ancestor_err.to_string().contains("0111"));
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();

        // priv_mp itself with 0700 fails closed.
        fs::set_permissions(&mp, fs::Permissions::from_mode(0o700)).unwrap();
        let self_err = validate_and_canonicalize_priv_mp(&mp).unwrap_err();
        assert!(self_err.to_string().contains("0111"));
        // Restore perms so TempDir cleanup always succeeds.
        fs::set_permissions(&mp, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(validate_and_canonicalize_priv_mp(&file_not_dir).is_err());
    }

    /// Creates a directory with exactly `mode`, regardless of the umask.
    fn make_dir(path: &Path, mode: u32) {
        fs::create_dir(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Returns why `err` rejected a startup path.
    fn rejection_reason(err: StartupError) -> String {
        match err {
            StartupError::InvalidPrivMp { reason, .. }
            | StartupError::InvalidAllowRoot { reason, .. } => reason,
            other => panic!("expected a rejected path, got {other:?}"),
        }
    }

    /// Validates `path` as `--priv-mp`, which must fail, and returns the reason.
    fn priv_mp_rejection(path: &Path) -> String {
        rejection_reason(validate_and_canonicalize_priv_mp(path).unwrap_err())
    }

    /// Opens `path` as `--allow-root`, which must fail, and returns the error.
    fn allow_root_error(path: &Path) -> StartupError {
        open_allow_roots_with(&[path.to_path_buf()], |_| Ok(EXT4_MAGIC))
            .err()
            .unwrap()
    }

    #[test]
    fn priv_mp_rejects_directories_that_others_can_replace() {
        let tmp = TempDir::new().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        // The last case has a sticky ancestor, which is only accepted if root owns it.
        for (parent_mode, mp_mode) in [
            (0o755, 0o775),
            (0o755, 0o777),
            (0o755, 0o1777),
            (0o777, 0o755),
            (0o1777, 0o755),
        ] {
            let parent = tmp.path().join(format!("{parent_mode:o}_{mp_mode:o}"));
            make_dir(&parent, parent_mode);
            let mp = parent.join("mp");
            make_dir(&mp, mp_mode);
            let reason = priv_mp_rejection(&mp);
            assert!(reason.contains("untrusted owner"), "{mp:?}: {reason}");
        }
    }

    #[test]
    fn priv_mp_rejects_root_directory() {
        // `/` passes the ownership check only if we own it, which depends on the environment.
        let want = if fs::metadata("/").unwrap().uid() == geteuid().as_raw() {
            "must not be the root directory"
        } else {
            "untrusted owner"
        };
        let tmp = TempDir::new().unwrap();
        let link = tmp.path().join("link");
        symlink("/", &link).unwrap();
        for path in [Path::new("/"), &link] {
            let reason = priv_mp_rejection(path);
            assert!(reason.contains(want), "{path:?}: {reason}");
        }
    }

    #[test]
    fn allow_root_rejects_root_directory() {
        let tmp = TempDir::new().unwrap();
        let link = tmp.path().join("link");
        symlink("/", &link).unwrap();
        for path in [Path::new("/"), &link] {
            assert_eq!(
                allow_root_error(path).to_string(),
                "invalid --allow-root \"/\": must not be the root directory"
            );
        }
    }

    #[test]
    fn allow_roots_must_all_be_on_allowed_filesystems() {
        let tmp = TempDir::new().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let roots = ["a", "b"].map(|name| base.join(name));
        for root in &roots {
            make_dir(root, 0o755);
        }
        // Opens both roots, with `magic` as the result for the second one.
        let open = |magic: rustix::io::Result<u64>| {
            open_allow_roots_with(&roots, |fd| {
                if readlink_proc_fd(fd)? == roots[1] {
                    magic
                } else {
                    Ok(EXT4_MAGIC)
                }
            })
        };

        const XFS_MAGIC: u64 = 0x5846_5342;
        let opened = open(Ok(XFS_MAGIC)).unwrap();
        assert!(opened.iter().map(|root| &root.path).eq(&roots));

        const FUSE_MAGIC: u64 = 0x6573_5546;
        const AUTOFS_MAGIC: u64 = 0x0187;
        for (magic, reason) in [
            (
                Ok(FUSE_MAGIC),
                "filesystem is not allowed (magic 0x65735546)".to_owned(),
            ),
            (
                Ok(AUTOFS_MAGIC),
                "filesystem is not allowed (magic 0x187)".to_owned(),
            ),
            (
                Err(Errno::NOSYS),
                format!("cannot determine filesystem: {}", Errno::NOSYS),
            ),
        ] {
            assert_eq!(
                open(magic).err().unwrap().to_string(),
                format!("invalid --allow-root {:?}: {reason}", roots[1])
            );
        }
    }

    #[test]
    fn open_allow_roots_uses_the_real_filesystem() {
        // The filesystem of `TMPDIR` may not be allowed, so derive the expected result from it.
        let tmp = TempDir::new().unwrap();
        let magic = fstatfs_magic(fs::File::open(tmp.path()).unwrap()).unwrap();
        match open_allow_roots(&[tmp.path().to_path_buf()]) {
            Ok(opened) => {
                assert!(is_allowed_fs_magic(magic), "{magic:#x}");
                assert_eq!(opened.len(), 1);
            }
            Err(err) => {
                assert!(!is_allowed_fs_magic(magic), "{magic:#x}: {err}");
                assert!(err.to_string().contains(&format!("{magic:#x}")), "{err}");
            }
        }
    }

    #[test]
    fn startup_paths_reject_forbidden_characters_without_printing_them_raw() {
        let tmp = TempDir::new().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();

        for name in [
            &b"a\\b"[..],
            b"a,b",
            b"a:b",
            b"a\nb",
            b"a\x7fb",
            b"a\xffb", // Not UTF-8.
        ] {
            let dir = base.join(OsStr::from_bytes(name));
            make_dir(&dir, 0o755);
            let want = match dir.to_str().map(str::to_owned) {
                None => PathPolicyError::InvalidUtf8,
                Some(path) if name[1] == b'\\' => PathPolicyError::Backslash(path),
                Some(path) => PathPolicyError::ForbiddenChar {
                    path,
                    ch: char::from(name[1]),
                },
            };
            for (flag, err) in [
                (
                    "--priv-mp",
                    validate_and_canonicalize_priv_mp(&dir).unwrap_err(),
                ),
                ("--allow-root", allow_root_error(&dir)),
            ] {
                let message = err.to_string();
                assert!(
                    message.starts_with(&format!("invalid {flag} \"")),
                    "{message:?}"
                );
                assert!(!message.contains(|c: char| c.is_control()), "{message:?}");
                assert_eq!(rejection_reason(err), want.to_string(), "{flag}");
            }
        }
    }

    #[test]
    fn check_opened_path_requires_the_exact_canonical_path() {
        let canon = Path::new("/srv/store");
        assert_eq!(check_opened_path(canon, canon), Ok(()));
        for resolved in ["/srv/store2", "/srv", "/srv/store/sub", "/srv/a\nb"] {
            let reason = check_opened_path(Path::new(resolved), canon).unwrap_err();
            assert_eq!(
                reason,
                format!("path changed while opening it: now {resolved:?}")
            );
        }
    }

    #[test]
    fn check_suid_dumpable_at_accepts_safe_modes_and_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("suid_dumpable");
        let check = |content: &[u8]| {
            fs::write(&path, content).unwrap();
            check_suid_dumpable_at(&path)
        };

        assert!(check(b"0\n").is_ok());
        assert!(check(b"2\n").is_ok());
        assert!(matches!(
            check(b"1\n"),
            Err(StartupError::UnsafeSuidDumpable(
                SuidDumpableError::InsecureMode
            ))
        ));
        assert!(matches!(
            check(b"bad\n"),
            Err(StartupError::UnsafeSuidDumpable(
                SuidDumpableError::Malformed
            ))
        ));
        assert!(matches!(
            check(b"0\xff\n"),
            Err(StartupError::UnreadableSuidDumpable { source, .. })
                if source.kind() == io::ErrorKind::InvalidData
        ));

        let missing = tmp.path().join("missing");
        assert!(matches!(
            check_suid_dumpable_at(&missing),
            Err(StartupError::UnreadableSuidDumpable { path, source })
                if path == missing && source.kind() == io::ErrorKind::NotFound
        ));
    }
}
