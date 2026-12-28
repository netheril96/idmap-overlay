//! Daemon IPC path for idmapped mounts (`MappingMode::Idmapped`): canonicalizes Podman
//! `l/<SHORTID>` symlinks, opens layer directories with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
//! (plus `O_RDONLY` for lower layers, which it normalizes first, and `O_PATH` for the others),
//! exchanges `MountRequestWire` / `MountResponseWire` over `AF_UNIX` `SOCK_SEQPACKET`, and attaches
//! the returned `ovl_mntfd` via `move_mount`.

use std::fs;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use idmap_overlay_core::mount_policy::OVERLAYFS_SUPER_MAGIC;
use idmap_overlay_core::options::{IdmapSpec, OverlayMountSpec};
use idmap_overlay_core::proto::{
    MAX_RESPONSE_WIRE_BYTES, MountRequestWire, MountResponseWire, WireOverlayMode,
};
use rustix::fs::{AtFlags, CWD, FileType, statat};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use rustix::process::geteuid;

use crate::client::{ClientConfig, ClientError, whiteout};
use crate::sys::mount::{MoveMountFlags, fstatfs_magic, move_mount};
use crate::sys::openat2::{OverflowUidPolicy, open_dir_opath, validate_safe_dir_chain};
use crate::sys::sock::{recv_with_fds, send_with_fds, set_socket_timeouts, split_socket_path};

fn canonicalize_and_open_dir(path: &Path, label: &str) -> Result<OwnedFd, ClientError> {
    let canon = fs::canonicalize(path).map_err(|e| {
        ClientError::Runtime(format!(
            "failed to canonicalize {label} '{}': {e}",
            path.display()
        ))
    })?;
    open_dir_opath(&canon).map_err(|e| {
        ClientError::Runtime(format!(
            "failed to open {label} directory '{}': {e}",
            canon.display()
        ))
    })
}

/// Returns the address of the daemon socket at `path`, with the canonical path of its directory.
///
/// Refuses a socket that another user may have put there: its directory must pass
/// [`validate_safe_dir_chain`], and the socket itself must not be a symlink. A missing socket is not
/// an error here, so that `connect` reports it.
fn resolve_trusted_socket_addr(path: &Path) -> Result<SocketAddrUnix, ClientError> {
    let (parent, file_name) = split_socket_path(path).map_err(|_| {
        ClientError::InvalidUsage(format!(
            "daemon socket path {path:?} does not end in a file name"
        ))
    })?;
    let (canonical_parent, parent_fd) = validate_safe_dir_chain(
        parent,
        geteuid().as_raw(),
        OverflowUidPolicy::AllowInUnprivilegedUserNs,
    )
    .map_err(|e| {
        let hint = if e == Errno::PERM {
            "; other users must not be able to modify it or a directory above it"
        } else {
            ""
        };
        ClientError::Runtime(format!(
            "refusing daemon socket {path:?} because of its directory: {e}{hint}"
        ))
    })?;

    match statat(&parent_fd, file_name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
            return Err(ClientError::Runtime(format!(
                "refusing daemon socket {path:?} because it is a symlink"
            )));
        }
        Ok(_) | Err(Errno::NOENT) => {}
        Err(e) => {
            return Err(ClientError::Runtime(format!(
                "failed to stat daemon socket {path:?}: {e}"
            )));
        }
    }

    SocketAddrUnix::new(canonical_parent.join(file_name))
        .map_err(|e| ClientError::Runtime(format!("invalid daemon socket path {path:?}: {e}")))
}

/// Opens all layer directories, sends the validated `MountRequestWire` + `SCM_RIGHTS` FDs to
/// `idmap-overlayd`, and returns the detached overlay mount FD (`ovl_mntfd`) on success.
pub(crate) fn request_mount_fd(
    spec: &OverlayMountSpec,
    idmap_spec: &IdmapSpec,
    cfg: &ClientConfig,
) -> Result<OwnedFd, ClientError> {
    // Open all layer FDs locally BEFORE connecting so broken symlinks / non-dirs fail fast
    // without touching the daemon socket.
    let extra = match spec {
        OverlayMountSpec::ReadOnly { .. } => 0,
        OverlayMountSpec::ReadWrite { .. } => 2,
    };
    let mut layer_fds: Vec<OwnedFd> = Vec::with_capacity(spec.lowers().len() + extra);

    for lower in spec.lowers() {
        // Normalize AUFS `.wh.*` whiteouts on lower layers inside the caller's namespace before
        // handing FDs to `idmap-overlayd` (never normalize upperdir or workdir). Send the same FD,
        // so that the daemon mounts the directory that was normalized.
        let (_, fd) = whiteout::normalize_lower_whiteouts(lower)?;
        layer_fds.push(fd);
    }

    let mode = match spec {
        OverlayMountSpec::ReadOnly { .. } => WireOverlayMode::ReadOnly,
        OverlayMountSpec::ReadWrite {
            upper,
            work,
            volatile,
            ..
        } => {
            layer_fds.push(canonicalize_and_open_dir(upper, "upperdir")?);
            layer_fds.push(canonicalize_and_open_dir(work, "workdir")?);
            WireOverlayMode::ReadWrite {
                volatile: *volatile,
            }
        }
    };

    let n_lowers = u16::try_from(spec.lowers().len())
        .map_err(|_| ClientError::InvalidUsage("lowerdir count exceeds u16".to_owned()))?;
    let req = MountRequestWire::new(mode, n_lowers, idmap_spec.clone())
        .map_err(|e| ClientError::InvalidUsage(format!("invalid mount request: {e}")))?;
    let req_bytes = req.encode();

    let sock = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|e| ClientError::Runtime(format!("socket(AF_UNIX, SOCK_SEQPACKET) failed: {e}")))?;

    set_socket_timeouts(&sock, cfg.io_timeout)
        .map_err(|e| ClientError::Runtime(format!("set socket timeouts failed: {e}")))?;

    let addr = resolve_trusted_socket_addr(&cfg.socket_path)?;
    connect(&sock, &addr).map_err(|e| {
        ClientError::Runtime(format!(
            "connect to idmap-overlayd '{}' failed: {e}",
            cfg.socket_path.display()
        ))
    })?;

    let borrowed_fds: Vec<BorrowedFd<'_>> = layer_fds.iter().map(AsFd::as_fd).collect();
    send_with_fds(&sock, &req_bytes, &borrowed_fds)
        .map_err(|e| ClientError::Runtime(format!("send mount request to daemon failed: {e}")))?;
    // Close local layer FDs once the kernel has queued them on the socket.
    drop(layer_fds);

    let (resp_bytes, resp_fds) = recv_with_fds(&sock, MAX_RESPONSE_WIRE_BYTES, 1)
        .map_err(|e| ClientError::Runtime(format!("receive daemon reply failed: {e}")))?;

    let resp = MountResponseWire::decode(&resp_bytes)
        .map_err(|e| ClientError::Runtime(format!("invalid daemon response frame: {e}")))?;

    match resp {
        MountResponseWire::Err { errno, message } => {
            drop(resp_fds);
            Err(ClientError::DaemonRejected { errno, message })
        }
        MountResponseWire::Ok => {
            if resp_fds.len() != 1 {
                drop(resp_fds);
                return Err(ClientError::Runtime(
                    "protocol error: daemon returned Ok without an overlay mount FD".to_owned(),
                ));
            }
            let ovl_mntfd = resp_fds
                .into_iter()
                .next()
                .expect("verified resp_fds.len() == 1");
            Ok(ovl_mntfd)
        }
    }
}

/// Checks that `fd`, received from the daemon, is on an `overlayfs`, so that no other kind of file
/// or mount is attached as the container's root filesystem.
fn verify_overlay_mount_fd(fd: BorrowedFd<'_>) -> Result<(), ClientError> {
    let magic = fstatfs_magic(fd)
        .map_err(|e| ClientError::Runtime(format!("fstatfs(ovl_mntfd) failed: {e}")))?;
    check_overlay_magic(magic)
}

fn check_overlay_magic(magic: u64) -> Result<(), ClientError> {
    if magic == OVERLAYFS_SUPER_MAGIC {
        Ok(())
    } else {
        Err(ClientError::Runtime(format!(
            "protocol error: daemon returned an FD that is not on overlayfs (magic {magic:#x})"
        )))
    }
}

/// Requests an idmapped `overlayfs` mount FD from `idmap-overlayd` and attaches it onto `target`.
pub fn mount_via_daemon(
    spec: &OverlayMountSpec,
    idmap_spec: &IdmapSpec,
    target: &Path,
    cfg: &ClientConfig,
) -> Result<(), ClientError> {
    let ovl_mntfd = request_mount_fd(spec, idmap_spec, cfg)?;
    verify_overlay_mount_fd(ovl_mntfd.as_fd())?;

    move_mount(
        &ovl_mntfd,
        c"",
        CWD,
        target,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
    .map_err(|e| {
        ClientError::Runtime(format!(
            "move_mount(ovl_mntfd -> '{}') failed: {e}",
            target.display()
        ))
    })?;
    drop(ovl_mntfd);

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::thread;
    use std::time::Duration;

    use idmap_overlay_core::ids::{
        ContainerGid, ContainerUid, PauseGid, PauseUid, PodmanMapExtent,
    };
    use idmap_overlay_core::options::{MAX_LOWERS, NonEmptyVec};
    use idmap_overlay_core::proto::MAX_REQUEST_WIRE_BYTES;
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::fs::{OFlags, fcntl_getfl, fstat};
    use rustix::net::{accept_with, bind, listen};
    use rustix::pipe::{PipeFlags, pipe_with};
    use tempfile::TempDir;

    use super::*;

    fn sample_idmap_spec() -> IdmapSpec {
        IdmapSpec::new(
            vec![
                PodmanMapExtent::new(ContainerUid(0), PauseUid(1), 1001).unwrap(),
                PodmanMapExtent::new(ContainerUid(1001), PauseUid(0), 1).unwrap(),
            ],
            vec![PodmanMapExtent::new(ContainerGid(0), PauseGid(1), 1001).unwrap()],
        )
        .unwrap()
    }

    /// Creates a temporary directory that only its owner can write to, whatever the umask is. The
    /// client refuses a daemon socket in any other directory.
    fn private_temp_dir() -> TempDir {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap()
    }

    fn bind_mock_server(sock_path: &Path) -> OwnedFd {
        let lfd = socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        bind(&lfd, &SocketAddrUnix::new(sock_path).unwrap()).unwrap();
        listen(&lfd, 4).unwrap();
        lfd
    }

    #[test]
    fn request_mount_fd_canonicalizes_symlinks_and_receives_fd_on_ok() {
        let tmp = private_temp_dir();
        let sock_path = tmp.path().join("mock.sock");
        let lfd = bind_mock_server(&sock_path);

        let real_l1 = tmp.path().join("layers/l1/diff");
        let real_l2 = tmp.path().join("layers/l2/diff");
        let upper = tmp.path().join("ctr/diff");
        let work = tmp.path().join("ctr/work");
        let links_dir = tmp.path().join("l");
        fs::create_dir_all(&real_l1).unwrap();
        fs::create_dir_all(&real_l2).unwrap();
        fs::create_dir_all(&upper).unwrap();
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&links_dir).unwrap();

        let sym_l1 = links_dir.join("SHORT1");
        let sym_l2 = links_dir.join("SHORT2");
        symlink(&real_l1, &sym_l1).unwrap();
        symlink(&real_l2, &sym_l2).unwrap();

        let expected_ids: Vec<(u64, u64)> = [&real_l1, &real_l2, &upper, &work]
            .iter()
            .map(|p| {
                let st = fstat(open_dir_opath(*p).unwrap()).unwrap();
                (st.st_dev, st.st_ino)
            })
            .collect();

        let idmaps = sample_idmap_spec();
        let expected_idmaps = idmaps.clone();

        let server = thread::spawn(move || {
            let conn = accept_with(&lfd, SocketFlags::CLOEXEC).unwrap();
            let (payload, fds) =
                recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
            let req = MountRequestWire::decode(&payload).unwrap();
            assert_eq!(req.mode(), WireOverlayMode::ReadWrite { volatile: true });
            assert_eq!(req.n_lowers(), 2);
            assert_eq!(req.idmaps(), &expected_idmaps);
            assert_eq!(fds.len(), 4);

            let received_ids: Vec<(u64, u64)> = fds
                .iter()
                .map(|fd| {
                    let st = fstat(fd).unwrap();
                    (st.st_dev, st.st_ino)
                })
                .collect();
            assert_eq!(received_ids, expected_ids);
            // Lower layers arrive on the `O_RDONLY` FDs that were used to normalize them.
            let is_opath: Vec<bool> = fds
                .iter()
                .map(|fd| fcntl_getfl(fd).unwrap().contains(OFlags::PATH))
                .collect();
            assert_eq!(is_opath, [false, false, true, true]);

            // Send back a recognizable pipe read FD as mock `ovl_mntfd`.
            let (r, w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
            rustix::io::write(&w, b"mock-mntfd").unwrap();
            let ok_bytes = MountResponseWire::Ok.encode().unwrap();
            send_with_fds(&conn, &ok_bytes, &[r.as_fd()]).unwrap();
        });

        let spec = OverlayMountSpec::ReadWrite {
            lowers: NonEmptyVec::new(vec![sym_l1, sym_l2]).unwrap(),
            upper,
            work,
            volatile: true,
        };
        let cfg = ClientConfig {
            socket_path: sock_path,
            io_timeout: Duration::from_secs(2),
        };

        let mntfd = request_mount_fd(&spec, &idmaps, &cfg).unwrap();
        let mut buf = [0u8; 16];
        let n = rustix::io::read(&mntfd, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"mock-mntfd");
        server.join().unwrap();
    }

    #[test]
    fn request_mount_fd_rejects_broken_symlink_and_non_dir_before_connecting() {
        let tmp = private_temp_dir();
        let nonexistent_sock = tmp.path().join("does_not_exist.sock");
        let cfg = ClientConfig {
            socket_path: nonexistent_sock,
            io_timeout: Duration::from_secs(2),
        };
        let idmaps = sample_idmap_spec();

        // Broken symlink fails at canonicalize before connect().
        let broken = tmp.path().join("broken_link");
        symlink(tmp.path().join("missing_target"), &broken).unwrap();
        let spec_broken = OverlayMountSpec::ReadOnly {
            lowers: NonEmptyVec::singleton(broken),
        };
        let err = request_mount_fd(&spec_broken, &idmaps, &cfg).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(
            err.to_string().contains("canonicalize"),
            "expected local canonicalize error, got: {err}"
        );

        // Regular file fails at open (ENOTDIR) before connect().
        let file = tmp.path().join("regular_file");
        fs::write(&file, b"hello").unwrap();
        let spec_file = OverlayMountSpec::ReadOnly {
            lowers: NonEmptyVec::singleton(file.clone()),
        };
        let err = request_mount_fd(&spec_file, &idmaps, &cfg).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(
            err.to_string().contains("failed to open lowerdir"),
            "expected local open error, got: {err}"
        );

        // The same applies to upperdir.
        let layer = tmp.path().join("layer");
        fs::create_dir(&layer).unwrap();
        let spec_upper = OverlayMountSpec::ReadWrite {
            lowers: NonEmptyVec::singleton(layer.clone()),
            upper: file,
            work: layer,
            volatile: false,
        };
        let err = request_mount_fd(&spec_upper, &idmaps, &cfg).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(
            err.to_string().contains("failed to open upperdir"),
            "expected local open error, got: {err}"
        );
    }

    /// Sends a request for a valid layer to the socket at `socket_path`.
    fn request_with_socket(socket_path: PathBuf) -> Result<OwnedFd, ClientError> {
        let layers = TempDir::new().unwrap();
        let spec = OverlayMountSpec::ReadOnly {
            lowers: NonEmptyVec::singleton(layers.path().to_owned()),
        };
        let cfg = ClientConfig {
            socket_path,
            io_timeout: Duration::from_secs(2),
        };
        request_mount_fd(&spec, &sample_idmap_spec(), &cfg)
    }

    fn assert_never_connected(listener: &OwnedFd) {
        let no_wait = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut pfd = [PollFd::new(listener, PollFlags::IN)];
        assert_eq!(poll(&mut pfd, Some(&no_wait)), Ok(0));
    }

    #[test]
    fn request_mount_fd_refuses_socket_in_directory_writable_by_others() {
        for mode in [0o777, 0o770, 0o1777] {
            let tmp = private_temp_dir();
            let dir = tmp.path().join("run");
            fs::create_dir(&dir).unwrap();
            let listener = bind_mock_server(&dir.join("d.sock"));
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();

            let err = request_with_socket(dir.join("d.sock")).unwrap_err();

            assert_eq!(err.exit_code(), 1);
            let msg = err.to_string();
            assert!(msg.contains("other users must not"), "{mode:o}: {msg}");
            assert_never_connected(&listener);

            // A broken layer is still reported first.
            let spec = OverlayMountSpec::ReadOnly {
                lowers: NonEmptyVec::singleton(tmp.path().join("missing")),
            };
            let cfg = ClientConfig {
                socket_path: dir.join("d.sock"),
                io_timeout: Duration::from_secs(2),
            };
            let err = request_mount_fd(&spec, &sample_idmap_spec(), &cfg).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("failed to canonicalize lowerdir"), "{msg}");
        }
    }

    #[test]
    fn request_mount_fd_refuses_symlink_to_socket() {
        let tmp = private_temp_dir();
        let listener = bind_mock_server(&tmp.path().join("d.sock"));
        let link = tmp.path().join("link.sock");
        symlink("d.sock", &link).unwrap();

        let err = request_with_socket(link).unwrap_err();

        assert_eq!(err.exit_code(), 1);
        assert!(err.to_string().contains("it is a symlink"), "{err}");
        assert_never_connected(&listener);
    }

    #[test]
    fn request_mount_fd_refuses_socket_path_without_file_name() {
        let tmp = private_temp_dir();
        let listener = bind_mock_server(&tmp.path().join("d.sock"));
        for suffix in ["d.sock/", ".", ".."] {
            let err = request_with_socket(tmp.path().join(suffix)).unwrap_err();
            assert_eq!(err.exit_code(), 2, "{suffix}");
            let msg = err.to_string();
            assert!(msg.contains("does not end in a file name"), "{msg}");
        }
        assert_never_connected(&listener);
    }

    #[test]
    fn request_mount_fd_reports_missing_socket_and_directory() {
        let tmp = private_temp_dir();
        for (name, want) in [
            ("missing.sock", "connect to idmap-overlayd"),
            ("missing/d.sock", "because of its directory"),
        ] {
            let err = request_with_socket(tmp.path().join(name)).unwrap_err();
            assert_eq!(err.exit_code(), 1);
            let msg = err.to_string();
            assert!(msg.contains(want), "{msg}");
            assert!(msg.contains(&Errno::NOENT.to_string()), "{msg}");
            assert!(!msg.contains("other users"), "{msg}");
        }
    }

    #[test]
    fn resolve_trusted_socket_addr_uses_canonical_directory() {
        let tmp = private_temp_dir();
        let run = tmp.path().join("run");
        fs::create_dir(&run).unwrap();
        // With umask 0002, it would be writable by the group.
        fs::set_permissions(&run, fs::Permissions::from_mode(0o755)).unwrap();
        symlink("run", tmp.path().join("link")).unwrap();
        let canonical = fs::canonicalize(tmp.path()).unwrap().join("run/d.sock");

        assert_eq!(
            resolve_trusted_socket_addr(&tmp.path().join("link/d.sock")),
            Ok(SocketAddrUnix::new(canonical).unwrap())
        );
    }

    #[test]
    fn overlay_magic_is_the_only_accepted_one() {
        // `OVERLAYFS_SUPER_MAGIC` from Linux `<linux/magic.h>`.
        assert_eq!(check_overlay_magic(0x794c_7630), Ok(()));
        for magic in [0, 0x794c_762f, 0x794c_7631, 0xffff_ffff_794c_7630] {
            let err = check_overlay_magic(magic).unwrap_err();
            assert_eq!(err.exit_code(), 1);
            assert!(err.to_string().contains(&format!("{magic:#x}")), "{err}");
        }
    }

    #[test]
    fn verify_overlay_mount_fd_rejects_pipe_and_other_filesystem() {
        let (pipe, _w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let proc_dir = open_dir_opath("/proc").unwrap();
        // `PIPEFS_MAGIC` and `PROC_SUPER_MAGIC` from Linux `<linux/magic.h>`.
        for (fd, magic) in [(pipe, "(magic 0x50495045)"), (proc_dir, "(magic 0x9fa0)")] {
            let err = verify_overlay_mount_fd(fd.as_fd()).unwrap_err();
            assert!(err.to_string().contains(magic), "{err}");
        }
    }

    #[test]
    fn mount_via_daemon_verifies_fd_before_attaching_it() {
        let tmp = private_temp_dir();
        let layer = tmp.path().join("layer");
        fs::create_dir(&layer).unwrap();
        let socket_path = tmp.path().join("d.sock");
        let listener = bind_mock_server(&socket_path);
        let server = thread::spawn(move || {
            let conn = accept_with(&listener, SocketFlags::CLOEXEC).unwrap();
            let _ = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
            let proc_dir = open_dir_opath("/proc").unwrap();
            let ok = MountResponseWire::Ok.encode().unwrap();
            send_with_fds(&conn, &ok, &[proc_dir.as_fd()]).unwrap();
        });

        let spec = OverlayMountSpec::ReadOnly {
            lowers: NonEmptyVec::singleton(layer),
        };
        let cfg = ClientConfig {
            socket_path,
            io_timeout: Duration::from_secs(2),
        };
        // The target does not exist, so `move_mount` would fail with another error.
        let target = tmp.path().join("missing");
        let err = mount_via_daemon(&spec, &sample_idmap_spec(), &target, &cfg).unwrap_err();
        assert!(err.to_string().contains("not on overlayfs"), "{err}");
        server.join().unwrap();
    }

    #[test]
    fn request_mount_fd_handles_daemon_err_protocol_violations_and_disconnect() {
        let tmp = private_temp_dir();
        let layer = tmp.path().join("layer");
        fs::create_dir(&layer).unwrap();
        let spec = OverlayMountSpec::ReadOnly {
            lowers: NonEmptyVec::singleton(layer),
        };
        let idmaps = sample_idmap_spec();

        // 1. Daemon returns MountResponseWire::Err { errno: EPERM, message }
        let sock1 = tmp.path().join("err.sock");
        let lfd1 = bind_mock_server(&sock1);
        let t1 = thread::spawn(move || {
            let conn = accept_with(&lfd1, SocketFlags::CLOEXEC).unwrap();
            let _ = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
            let resp =
                MountResponseWire::err_truncated(Errno::PERM.raw_os_error(), "outside allow-root")
                    .encode()
                    .unwrap();
            send_with_fds(&conn, &resp, &[]).unwrap();
        });
        let err1 = request_mount_fd(
            &spec,
            &idmaps,
            &ClientConfig {
                socket_path: sock1,
                io_timeout: Duration::from_secs(2),
            },
        )
        .unwrap_err();
        assert_eq!(
            err1,
            ClientError::DaemonRejected {
                errno: Errno::PERM.raw_os_error(),
                message: "outside allow-root".to_owned(),
            }
        );
        t1.join().unwrap();

        // 2. Protocol violation: daemon returns Ok with 0 FDs
        let sock2 = tmp.path().join("ok_no_fd.sock");
        let lfd2 = bind_mock_server(&sock2);
        let t2 = thread::spawn(move || {
            let conn = accept_with(&lfd2, SocketFlags::CLOEXEC).unwrap();
            let _ = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
            let ok = MountResponseWire::Ok.encode().unwrap();
            send_with_fds(&conn, &ok, &[]).unwrap();
        });
        let err2 = request_mount_fd(
            &spec,
            &idmaps,
            &ClientConfig {
                socket_path: sock2,
                io_timeout: Duration::from_secs(2),
            },
        )
        .unwrap_err();
        assert_eq!(err2.exit_code(), 1);
        assert!(err2.to_string().contains("without an overlay mount FD"));
        t2.join().unwrap();

        // 3. Protocol violation: daemon sends garbage bytes
        let sock3 = tmp.path().join("bad_frame.sock");
        let lfd3 = bind_mock_server(&sock3);
        let t3 = thread::spawn(move || {
            let conn = accept_with(&lfd3, SocketFlags::CLOEXEC).unwrap();
            let _ = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
            send_with_fds(&conn, b"not-a-valid-frame", &[]).unwrap();
        });
        let err3 = request_mount_fd(
            &spec,
            &idmaps,
            &ClientConfig {
                socket_path: sock3,
                io_timeout: Duration::from_secs(2),
            },
        )
        .unwrap_err();
        assert_eq!(err3.exit_code(), 1);
        assert!(err3.to_string().contains("invalid daemon response frame"));
        t3.join().unwrap();

        // 4. Daemon disconnects without replying
        let sock4 = tmp.path().join("eof.sock");
        let lfd4 = bind_mock_server(&sock4);
        let t4 = thread::spawn(move || {
            let conn = accept_with(&lfd4, SocketFlags::CLOEXEC).unwrap();
            let _ = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
            drop(conn);
        });
        let err4 = request_mount_fd(
            &spec,
            &idmaps,
            &ClientConfig {
                socket_path: sock4,
                io_timeout: Duration::from_secs(2),
            },
        )
        .unwrap_err();
        assert_eq!(err4.exit_code(), 1);
        assert!(err4.to_string().contains("peer closed"));
        t4.join().unwrap();

        // 5. Misbehaving daemon sends MountResponseWire::Err WITH an unexpected stray FD ->
        //    client fails closed with DaemonRejected AND closes the stray FD.
        let sock5 = tmp.path().join("err_with_fd.sock");
        let lfd5 = bind_mock_server(&sock5);
        let (stray_r, stray_w) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let t5 = thread::spawn(move || {
            let conn = accept_with(&lfd5, SocketFlags::CLOEXEC).unwrap();
            let _ = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
            let resp =
                MountResponseWire::err_truncated(Errno::ACCESS.raw_os_error(), "err with stray fd")
                    .encode()
                    .unwrap();
            send_with_fds(&conn, &resp, &[stray_w.as_fd()]).unwrap();
            drop(stray_w);
        });
        let err5 = request_mount_fd(
            &spec,
            &idmaps,
            &ClientConfig {
                socket_path: sock5,
                io_timeout: Duration::from_secs(2),
            },
        )
        .unwrap_err();
        assert_eq!(
            err5,
            ClientError::DaemonRejected {
                errno: Errno::ACCESS.raw_os_error(),
                message: "err with stray fd".to_owned(),
            }
        );
        t5.join().unwrap();
        // Once all copies of `stray_w` are closed, `stray_r` reaches EOF (POLLHUP) immediately.
        let wait = rustix::event::Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        let mut pfd = [rustix::event::PollFd::new(
            &stray_r,
            rustix::event::PollFlags::IN,
        )];
        assert_eq!(rustix::event::poll(&mut pfd, Some(&wait)).unwrap(), 1);
        assert!(
            pfd[0].revents().contains(rustix::event::PollFlags::HUP),
            "stray FD received with MountResponseWire::Err was not closed"
        );
        assert_eq!(rustix::io::read(&stray_r, &mut [0u8; 1]).unwrap(), 0);

        // 6. Misbehaving daemon sends MountResponseWire::Ok WITH 2 FDs -> recv_with_fds rejects
        //    TooManyFds and closes BOTH received FDs.
        let sock6 = tmp.path().join("ok_two_fds.sock");
        let lfd6 = bind_mock_server(&sock6);
        let (r_a, w_a) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let (r_b, w_b) = pipe_with(PipeFlags::CLOEXEC).unwrap();
        let t6 = thread::spawn(move || {
            let conn = accept_with(&lfd6, SocketFlags::CLOEXEC).unwrap();
            let _ = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
            let ok = MountResponseWire::Ok.encode().unwrap();
            send_with_fds(&conn, &ok, &[w_a.as_fd(), w_b.as_fd()]).unwrap();
            drop((w_a, w_b));
        });
        let err6 = request_mount_fd(
            &spec,
            &idmaps,
            &ClientConfig {
                socket_path: sock6,
                io_timeout: Duration::from_secs(2),
            },
        )
        .unwrap_err();
        assert_eq!(err6.exit_code(), 1);
        assert!(
            err6.to_string().contains("exceeding maximum 1"),
            "expected TooManyFds error, got: {err6}"
        );
        t6.join().unwrap();
        for r in [&r_a, &r_b] {
            let mut pfd = [rustix::event::PollFd::new(r, rustix::event::PollFlags::IN)];
            assert_eq!(rustix::event::poll(&mut pfd, Some(&wait)).unwrap(), 1);
            assert!(
                pfd[0].revents().contains(rustix::event::PollFlags::HUP),
                "excess FD received with MountResponseWire::Ok was not closed"
            );
            assert_eq!(rustix::io::read(r, &mut [0u8; 1]).unwrap(), 0);
        }
    }
}
