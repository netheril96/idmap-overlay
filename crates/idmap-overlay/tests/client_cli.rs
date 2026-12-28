#![forbid(unsafe_code)]

//! Real-binary CLI and mock-IPC seam tests for `idmap-overlay-client`.

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::Command;
use std::thread;

use idmap_overlay::client::{CLIENT_VERSION_LINE, ENV_SOCKET_PATH};
use idmap_overlay::sys::openat2::open_dir_opath;
use idmap_overlay::sys::sock::{recv_with_fds, send_with_fds};
use idmap_overlay_core::options::MAX_LOWERS;
use idmap_overlay_core::proto::{
    MAX_REQUEST_WIRE_BYTES, MountRequestWire, MountResponseWire, WireOverlayMode,
};
use rustix::fs::fstat;
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind, listen, socket_with,
};
use tempfile::TempDir;

const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_idmap-overlay-client");

/// Creates a temporary directory that only its owner can write to, whatever the umask is. The
/// client refuses a daemon socket in any other directory.
fn private_temp_dir() -> TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn bind_mock_daemon(sock_path: &Path) -> OwnedFd {
    let lfd = socket_with(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    bind(&lfd, &SocketAddrUnix::new(sock_path).unwrap()).unwrap();
    listen(&lfd, 8).unwrap();
    lfd
}

#[test]
fn version_flag_prints_expected_banner_and_exits_zero() {
    let out = Command::new(CLIENT_BIN)
        .arg("--version")
        .env_remove(ENV_SOCKET_PATH)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected exit 0, got {:?}",
        out.status
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), CLIENT_VERSION_LINE);
    assert!(out.stderr.is_empty());
}

#[test]
fn invalid_cli_options_and_env_fail_fast_with_exit_code_2() {
    let cases: &[(&[&str], &str)] = &[
        (&[], "-o"),
        (&["/mnt/target"], "-o"),
        (&["-o", "lowerdir=a:b"], "target"),
        (
            &["-o", "lowerdir=a", "-o", "ro", "/mnt/target"],
            "more than once",
        ),
        (&["-o", "lowerdir=a,lowerdir=b", "/mnt/target"], "duplicate"),
        (
            &[
                "-o",
                "lowerdir=a,upperdir=u1,upperdir=u2,workdir=w",
                "/mnt/target",
            ],
            "duplicate",
        ),
        (
            &[
                "-o",
                "lowerdir=a,uidmapping=:0:1:1,uidmapping=:0:1:1",
                "/mnt/target",
            ],
            "duplicate",
        ),
        (
            &[
                "-o",
                "lowerdir=a,upperdir=u,workdir=w,volatile,volatile",
                "/mnt/target",
            ],
            "duplicate",
        ),
        (&["-o", "lowerdir=a,ro,ro", "/mnt/target"], "duplicate"),
        (
            &["-o", "lowerdir=a,ro,upperdir=u,workdir=w", "/mnt/target"],
            "ro",
        ),
        (&["-o", "lowerdir=a,volatile", "/mnt/target"], "volatile"),
        (&["-o", "lowerdir=a,ro,volatile", "/mnt/target"], "volatile"),
        (
            &[
                "-o",
                "lowerdir=a,context=system_u:object_r:container_file_t:s0",
                "/mnt/target",
            ],
            "unsupported",
        ),
        (
            &["-o", "lowerdir=a,metacopy=on", "/mnt/target"],
            "unsupported",
        ),
        // Unpaired upperdir on direct path
        (
            &["-o", "lowerdir=a,upperdir=u", "/mnt/target"],
            "upperdir and workdir",
        ),
        // Unpaired upperdir on idmap path
        (
            &[
                "-o",
                "lowerdir=a,upperdir=u,uidmapping=:0:1:100",
                "/mnt/target",
            ],
            "upperdir and workdir",
        ),
        // Malformed uidmapping
        (
            &["-o", "lowerdir=a,uidmapping=:0::1:100", "/mnt/target"],
            "uidmapping",
        ),
        (
            &["-o", "lowerdir=a,uidmapping=:+0:1:100", "/mnt/target"],
            "uidmapping",
        ),
        // Escaped separators rejected pre-split
        (&["-o", r"lowerdir=a\,b", "/mnt/target"], "escaped"),
        (&["-o", r"lowerdir=a\:b", "/mnt/target"], "escaped"),
    ];

    for (args, expected_substr) in cases {
        let out = Command::new(CLIENT_BIN)
            .args(*args)
            .env_remove(ENV_SOCKET_PATH)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "args {args:?} should exit 2, got {:?} (stderr: {})",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr
                .to_lowercase()
                .contains(&expected_substr.to_lowercase()),
            "args {args:?}: expected stderr containing '{expected_substr}', got: {stderr}"
        );
    }

    // An empty or relative IDMAP_OVERLAY_SOCKET fails fast with exit code 2 even for --version.
    for (socket, expected) in [
        ("", "IDMAP_OVERLAY_SOCKET must not be empty"),
        ("rel.sock", "IDMAP_OVERLAY_SOCKET must be an absolute path"),
    ] {
        let out = Command::new(CLIENT_BIN)
            .arg("--version")
            .env(ENV_SOCKET_PATH, socket)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{socket:?}: {stderr}");
        assert!(stderr.contains(expected), "{socket:?}: {stderr}");
        assert!(out.stdout.is_empty(), "{socket:?}");
    }
}

#[test]
fn client_binary_ipc_seam_readwrite_readonly_daemon_err_and_protocol_violations() {
    let tmp = private_temp_dir();

    // Podman-like graphroot/overlay layout with relative `l/<SHORTID>` symlinks.
    let real_l1 = tmp.path().join("layer1/diff");
    let real_l2 = tmp.path().join("layer2/diff");
    let upper = tmp.path().join("ctr/diff");
    let work = tmp.path().join("ctr/work");
    let merged = tmp.path().join("ctr/merged");
    let l_dir = tmp.path().join("l");
    for d in [&real_l1, &real_l2, &upper, &work, &merged, &l_dir] {
        fs::create_dir_all(d).unwrap();
    }
    symlink("../layer1/diff", l_dir.join("SHORT1")).unwrap();
    symlink("../layer2/diff", l_dir.join("SHORT2")).unwrap();

    let id_of = |p: &Path| {
        let st = fstat(open_dir_opath(p).unwrap()).unwrap();
        (st.st_dev, st.st_ino)
    };
    let expected_rw_ids = vec![
        id_of(&real_l2),
        id_of(&real_l1),
        id_of(&upper),
        id_of(&work),
    ];
    let expected_ro_ids = vec![id_of(&real_l2), id_of(&real_l1)];

    // 1. ReadWrite + volatile with relative l/SHORT2:l/SHORT1 -> daemon returns EPERM.
    let sock_rw = tmp.path().join("rw.sock");
    let lfd_rw = bind_mock_daemon(&sock_rw);
    let srv_rw = thread::spawn(move || {
        let conn = accept_with(&lfd_rw, SocketFlags::CLOEXEC).unwrap();
        let (payload, fds) = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
        let req = MountRequestWire::decode(&payload).unwrap();
        assert_eq!(req.mode(), WireOverlayMode::ReadWrite { volatile: true });
        assert_eq!(req.n_lowers(), 2);
        assert_eq!(req.uid_maps().len(), 3);
        assert_eq!(req.gid_maps().len(), 3);
        assert_eq!(fds.len(), 4);
        let got_ids: Vec<(u64, u64)> = fds
            .iter()
            .map(|fd| {
                let st = fstat(fd).unwrap();
                (st.st_dev, st.st_ino)
            })
            .collect();
        assert_eq!(got_ids, expected_rw_ids);

        let reply = MountResponseWire::err_truncated(
            Errno::PERM.raw_os_error(),
            "forged mapping rejected by policy",
        )
        .encode()
        .unwrap();
        send_with_fds(&conn, &reply, &[]).unwrap();
    });

    let rw_out = Command::new(CLIENT_BIN)
        .current_dir(tmp.path())
        .env(ENV_SOCKET_PATH, &sock_rw)
        .args([
            "-o",
            "lowerdir=l/SHORT2:l/SHORT1,upperdir=ctr/diff,workdir=ctr/work,volatile,uidmapping=:0:1:1001:1001:0:1:1002:1002:64535,gidmapping=:0:1:1001:1001:0:1:1002:1002:64535",
            "ctr/merged",
        ])
        .output()
        .unwrap();
    srv_rw.join().unwrap();
    assert_eq!(rw_out.status.code(), Some(1));
    let rw_stderr = String::from_utf8_lossy(&rw_out.stderr);
    assert!(
        rw_stderr.contains("forged mapping rejected by policy"),
        "expected daemon error on stderr, got: {rw_stderr}"
    );

    // 2. ReadOnly with relative l/SHORT2:l/SHORT1 + protocol violation (Ok with 0 FDs).
    let sock_ro = tmp.path().join("ro.sock");
    let lfd_ro = bind_mock_daemon(&sock_ro);
    let srv_ro = thread::spawn(move || {
        let conn = accept_with(&lfd_ro, SocketFlags::CLOEXEC).unwrap();
        let (payload, fds) = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
        let req = MountRequestWire::decode(&payload).unwrap();
        assert_eq!(req.mode(), WireOverlayMode::ReadOnly);
        assert_eq!(req.n_lowers(), 2);
        assert_eq!(req.uid_maps().len(), 1);
        assert!(req.gid_maps().is_empty());
        assert_eq!(fds.len(), 2);
        let got_ids: Vec<(u64, u64)> = fds
            .iter()
            .map(|fd| {
                let st = fstat(fd).unwrap();
                (st.st_dev, st.st_ino)
            })
            .collect();
        assert_eq!(got_ids, expected_ro_ids);

        // Protocol violation: Ok without mount FD.
        let ok = MountResponseWire::Ok.encode().unwrap();
        send_with_fds(&conn, &ok, &[]).unwrap();
    });

    let ro_out = Command::new(CLIENT_BIN)
        .current_dir(tmp.path())
        .env(ENV_SOCKET_PATH, &sock_ro)
        .args([
            "-o",
            "lowerdir=l/SHORT2:l/SHORT1,uidmapping=:0:1000:5000",
            "ctr/merged",
        ])
        .output()
        .unwrap();
    srv_ro.join().unwrap();
    assert_eq!(ro_out.status.code(), Some(1));
    let ro_stderr = String::from_utf8_lossy(&ro_out.stderr);
    assert!(
        ro_stderr.contains("without an overlay mount FD"),
        "expected missing-FD protocol violation on stderr, got: {ro_stderr}"
    );

    // 3. Malformed reply frame -> exit 1 cleanly.
    let sock_bad = tmp.path().join("bad.sock");
    let lfd_bad = bind_mock_daemon(&sock_bad);
    let srv_bad = thread::spawn(move || {
        let conn = accept_with(&lfd_bad, SocketFlags::CLOEXEC).unwrap();
        let _ = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
        send_with_fds(&conn, b"corrupt-reply", &[]).unwrap();
    });
    let bad_out = Command::new(CLIENT_BIN)
        .current_dir(tmp.path())
        .env(ENV_SOCKET_PATH, &sock_bad)
        .args(["-o", "lowerdir=l/SHORT1,uidmapping=:0:1:1", "ctr/merged"])
        .output()
        .unwrap();
    srv_bad.join().unwrap();
    assert_eq!(bad_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_out.stderr).contains("invalid daemon response frame"));

    // 4. Daemon disconnects without replying -> exit 1 cleanly.
    let sock_eof = tmp.path().join("eof.sock");
    let lfd_eof = bind_mock_daemon(&sock_eof);
    let srv_eof = thread::spawn(move || {
        let conn = accept_with(&lfd_eof, SocketFlags::CLOEXEC).unwrap();
        let _ = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
        drop(conn);
    });
    let eof_out = Command::new(CLIENT_BIN)
        .current_dir(tmp.path())
        .env(ENV_SOCKET_PATH, &sock_eof)
        .args(["-o", "lowerdir=l/SHORT1,uidmapping=:0:1:1", "ctr/merged"])
        .output()
        .unwrap();
    srv_eof.join().unwrap();
    assert_eq!(eof_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&eof_out.stderr).contains("peer closed"));

    // 5. Paths containing spaces (`layer 1/diff`, `ctr dir/diff`, `ctr dir/work`, `ctr dir/merged`).
    let sp_lower = tmp.path().join("layer 1/diff");
    let sp_upper = tmp.path().join("ctr dir/diff");
    let sp_work = tmp.path().join("ctr dir/work");
    let sp_merged = tmp.path().join("ctr dir/merged");
    for d in [&sp_lower, &sp_upper, &sp_work, &sp_merged] {
        fs::create_dir_all(d).unwrap();
    }
    let expected_sp_ids = vec![id_of(&sp_lower), id_of(&sp_upper), id_of(&sp_work)];
    let sock_sp = tmp.path().join("spaces.sock");
    let lfd_sp = bind_mock_daemon(&sock_sp);
    let srv_sp = thread::spawn(move || {
        let conn = accept_with(&lfd_sp, SocketFlags::CLOEXEC).unwrap();
        let (payload, fds) = recv_with_fds(&conn, MAX_REQUEST_WIRE_BYTES, MAX_LOWERS + 2).unwrap();
        let req = MountRequestWire::decode(&payload).unwrap();
        assert_eq!(req.mode(), WireOverlayMode::ReadWrite { volatile: false });
        assert_eq!(req.n_lowers(), 1);
        assert_eq!(fds.len(), 3);
        let got_ids: Vec<(u64, u64)> = fds
            .iter()
            .map(|fd| {
                let st = fstat(fd).unwrap();
                (st.st_dev, st.st_ino)
            })
            .collect();
        assert_eq!(got_ids, expected_sp_ids);

        let reply =
            MountResponseWire::err_truncated(Errno::PERM.raw_os_error(), "spaces path verified")
                .encode()
                .unwrap();
        send_with_fds(&conn, &reply, &[]).unwrap();
    });

    let sp_out = Command::new(CLIENT_BIN)
        .current_dir(tmp.path())
        .env(ENV_SOCKET_PATH, &sock_sp)
        .args([
            "-o",
            "lowerdir=layer 1/diff,upperdir=ctr dir/diff,workdir=ctr dir/work,uidmapping=:0:1:1",
            "ctr dir/merged",
        ])
        .output()
        .unwrap();
    srv_sp.join().unwrap();
    assert_eq!(sp_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&sp_out.stderr).contains("spaces path verified"),
        "expected spaces-path mock error, got: {}",
        String::from_utf8_lossy(&sp_out.stderr)
    );
}

#[test]
fn client_binary_fails_locally_on_broken_symlink_and_non_directory_before_connecting() {
    let tmp = private_temp_dir();
    let missing_sock = tmp.path().join("never_connected.sock");
    let target = tmp.path().join("merged");
    fs::create_dir(&target).unwrap();

    // Broken symlink fails at local canonicalize(), never attempting connect().
    let broken = tmp.path().join("broken");
    symlink(tmp.path().join("no_such_layer"), &broken).unwrap();
    let out_broken = Command::new(CLIENT_BIN)
        .env(ENV_SOCKET_PATH, &missing_sock)
        .args([
            "-o",
            &format!("lowerdir={},uidmapping=:0:1:1", broken.display()),
            target.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_broken.status.code(), Some(1));
    let stderr_broken = String::from_utf8_lossy(&out_broken.stderr);
    assert!(
        stderr_broken.contains("canonicalize"),
        "expected local canonicalize error before connect, got: {stderr_broken}"
    );

    // Non-directory (regular file) fails at local open(), never attempting connect().
    let file = tmp.path().join("not_a_dir");
    fs::write(&file, b"plain-file").unwrap();
    let out_file = Command::new(CLIENT_BIN)
        .env(ENV_SOCKET_PATH, &missing_sock)
        .args([
            "-o",
            &format!("lowerdir={},uidmapping=:0:1:1", file.display()),
            target.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_file.status.code(), Some(1));
    let stderr_file = String::from_utf8_lossy(&out_file.stderr);
    assert!(
        stderr_file.contains("failed to open lowerdir"),
        "expected local open error before connect, got: {stderr_file}"
    );
}
