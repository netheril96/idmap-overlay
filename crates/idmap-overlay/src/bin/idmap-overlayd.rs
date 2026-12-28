#![forbid(unsafe_code)]

use std::env;
use std::path::Path;
use std::process::ExitCode;

use idmap_overlay::backend::priv_mount_612::PrivMount612;
use idmap_overlay::daemon::supervisor::{
    ListenerSocket, SupervisorOptions, bind_seqpacket_listener, run_supervisor,
};
use idmap_overlay::daemon::worker::MountWorker;
use idmap_overlay::daemon::{
    DEFAULT_IO_TIMEOUT_MS, DEFAULT_MAX_WORKERS, DEFAULT_PRIV_MP, DEFAULT_SHUTDOWN_GRACE,
    DEFAULT_SOCKET_MODE, DEFAULT_SUBGID_PATH, DEFAULT_SUBUID_PATH, DEFAULT_WORKER_TIMEOUT_MS,
    DaemonCommand, DaemonConfig, ListenerSource, SUID_DUMPABLE_PATH, check_required_root_caps,
    check_suid_dumpable_at, open_allow_roots, resolve_listener_source,
    validate_and_canonicalize_priv_mp,
};
use idmap_overlay::sys::ns::has_effective_cap_kill;
use idmap_overlay::sys::systemd::{SystemdError, claim_systemd_listener_and_sweep_fds};
use rustix::process::geteuid;

fn print_usage() {
    eprintln!(
        "Usage: idmap-overlayd --allow-root <DIR>... [OPTIONS]\n\
         \n\
         Options:\n\
         \x20 --allow-root <DIR>        Allowed backing storage root (required, repeatable)\n\
         \x20 --socket <PATH>           Unix SEQPACKET socket path (exactly one of this or systemd LISTEN_FDS is required)\n\
         \x20 --priv-mp <DIR>           Private mountpoint directory (default: {DEFAULT_PRIV_MP})\n\
         \x20 --subuid <PATH>           Subordinate UID file (default: {DEFAULT_SUBUID_PATH})\n\
         \x20 --subgid <PATH>           Subordinate GID file (default: {DEFAULT_SUBGID_PATH})\n\
         \x20 --max-workers <N>         Maximum concurrent workers, 1..=256 (default: {DEFAULT_MAX_WORKERS})\n\
         \x20 --worker-timeout-ms <MS>  Worker watchdog timeout in ms (default: {DEFAULT_WORKER_TIMEOUT_MS})\n\
         \x20 --io-timeout-ms <MS>      Client socket I/O timeout in ms (default: {DEFAULT_IO_TIMEOUT_MS})\n\
         \x20 --socket-mode <OCTAL>     Socket permissions when self-binding (default: {:04o})\n\
         \x20 --version                 Print version and exit\n\
         \x20 --help, -h                Print this help text and exit",
        DEFAULT_SOCKET_MODE
    );
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let cfg = match DaemonConfig::parse(&args) {
        Ok(DaemonCommand::Version) => {
            println!("idmap-overlayd {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(DaemonCommand::Help) => {
            print_usage();
            return ExitCode::SUCCESS;
        }
        Ok(DaemonCommand::Run(cfg)) => cfg,
        Err(err) => {
            eprintln!("idmap-overlayd: {err}");
            return ExitCode::from(2);
        }
    };

    // This must come before opening any other FD, because it assumes that FD 3 was inherited and
    // closes all others.
    let systemd_fd = match claim_systemd_listener_and_sweep_fds() {
        Ok(fd) => fd,
        Err(err @ SystemdError::Sweep(_)) => {
            eprintln!("idmap-overlayd: {err}");
            return ExitCode::from(2);
        }
        Err(err) => {
            eprintln!("idmap-overlayd: invalid systemd socket activation: {err}");
            return ExitCode::from(2);
        }
    };

    let listener_source = match resolve_listener_source(systemd_fd, cfg.socket) {
        Ok(source) => source,
        Err(err) => {
            eprintln!("idmap-overlayd: {err}");
            return ExitCode::from(2);
        }
    };

    let is_root = geteuid().is_root();
    let has_cap_kill = match is_root.then(has_effective_cap_kill).transpose() {
        Ok(has_cap_kill) => has_cap_kill.unwrap_or(false),
        Err(err) => {
            eprintln!("idmap-overlayd: failed to read own capabilities: {err}");
            return ExitCode::from(2);
        }
    };
    if let Err(err) = check_required_root_caps(is_root, has_cap_kill) {
        eprintln!("idmap-overlayd: {err}");
        return ExitCode::from(2);
    }

    if let Err(err) = check_suid_dumpable_at(Path::new(SUID_DUMPABLE_PATH)) {
        eprintln!("idmap-overlayd: {err}");
        return ExitCode::from(2);
    }

    let priv_mp = match validate_and_canonicalize_priv_mp(&cfg.priv_mp) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("idmap-overlayd: {err}");
            return ExitCode::from(2);
        }
    };

    let backend = match PrivMount612::new(priv_mp.path, priv_mp.dev, priv_mp.ino) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("idmap-overlayd: {err}");
            return ExitCode::from(2);
        }
    };

    let allow_roots = match open_allow_roots(&cfg.allow_roots) {
        Ok(roots) => roots,
        Err(err) => {
            eprintln!("idmap-overlayd: {err}");
            return ExitCode::from(2);
        }
    };

    let listener = match listener_source {
        ListenerSource::Systemd(fd) => ListenerSocket::Systemd(fd),
        ListenerSource::Bind(sock_path) => {
            match bind_seqpacket_listener(&sock_path, cfg.socket_mode) {
                Ok(l) => l,
                Err(err) => {
                    eprintln!(
                        "idmap-overlayd: failed to bind socket '{}': {err}",
                        sock_path.display()
                    );
                    return ExitCode::from(1);
                }
            }
        }
    };

    let mut worker = MountWorker {
        allow_roots,
        subuid_path: cfg.subuid_path,
        subgid_path: cfg.subgid_path,
        check_nsswitch_subuid: !cfg.subuid_explicit,
        check_nsswitch_subgid: !cfg.subgid_explicit,
        io_timeout: cfg.io_timeout,
        backend,
    };

    let opts = SupervisorOptions {
        max_workers: cfg.max_workers,
        worker_timeout: cfg.worker_timeout,
        shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
    };

    match run_supervisor(listener, opts, &mut worker) {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("idmap-overlayd: supervisor error: {err}");
            ExitCode::from(1)
        }
    }
}
