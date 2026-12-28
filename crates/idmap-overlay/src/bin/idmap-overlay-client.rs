#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use idmap_overlay::client::{
    ClientConfig, DEFAULT_IO_TIMEOUT, ENV_SOCKET_PATH, resolve_socket_path, run_client_args,
};
use idmap_overlay::sys::ns::is_at_secure;
use idmap_overlay::sys::sock::ignore_sigpipe;

fn main() -> ExitCode {
    let _ = ignore_sigpipe();

    let socket_path =
        match resolve_socket_path(env::var_os(ENV_SOCKET_PATH).as_deref(), is_at_secure()) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("idmap-overlay-client: {err}");
                return ExitCode::from(err.exit_code());
            }
        };

    let cfg = ClientConfig {
        socket_path,
        io_timeout: DEFAULT_IO_TIMEOUT,
    };

    let args: Vec<_> = env::args_os().skip(1).collect();
    match run_client_args(&args, &cfg) {
        Ok(Some(version_line)) => {
            println!("{version_line}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("idmap-overlay-client: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}
