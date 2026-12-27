#![forbid(unsafe_code)]

//! Isolated real-Podman contract test exercising `idmap-overlay-client` as Podman's configured
//! `mount_program` on the direct rootless fast path (`--version`, `"Supports shifting": "true"`,
//! single-layer & 2-layer `podman commit` mounts, RW/copy-up/whiteout/opaque ops, and clean
//! `fusermount3 -u` unmount).
//!
//! Uses a completely isolated `TempDir` for `HOME`, `XDG_*`, `CONTAINERS_STORAGE_CONF`,
//! `CONTAINERS_CONF`, `graphroot`, and `runroot`, and cleans up subuid-owned files via
//! `podman unshare` on `Drop` so real user storage is never touched and zero temp files leak.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use idmap_overlay::client::ENV_SOCKET_PATH;
use tempfile::TempDir;

const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_idmap-overlay-client");

const PROBE_C: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void check_uid_gid(const char *path, unsigned uid, unsigned gid) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        fprintf(stderr, "lstat(%s) failed: %s\n", path, strerror(errno));
        exit(10);
    }
    if ((unsigned)st.st_uid != uid || (unsigned)st.st_gid != gid) {
        fprintf(stderr, "%s owner=%u:%u expected=%u:%u\n",
                path, (unsigned)st.st_uid, (unsigned)st.st_gid, uid, gid);
        exit(11);
    }
}

static void check_contains(const char *path, const char *needle) {
    char buf[256];
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "open(%s) failed: %s\n", path, strerror(errno));
        exit(24);
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0) {
        fprintf(stderr, "read(%s) failed: %s\n", path, strerror(errno));
        exit(25);
    }
    buf[n] = '\0';
    if (!strstr(buf, needle)) {
        fprintf(stderr, "%s content '%s' missing '%s'\n", path, buf, needle);
        exit(26);
    }
}

int main(int argc, char **argv) {
    int do_write = (argc > 1 && strcmp(argv[1], "write") == 0);
    int do_verify = (argc > 1 && strcmp(argv[1], "verify") == 0);

    check_uid_gid("/rootfile", 0, 0);
    check_uid_gid("/u1000file", 1000, 1000);

    if (do_write) {
        int fd = open("/created_in_ctr", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) { perror("create /created_in_ctr"); return 12; }
        if (write(fd, "hello\n", 6) != 6) { perror("write /created_in_ctr"); return 13; }
        close(fd);
        check_uid_gid("/created_in_ctr", 0, 0);

        fd = open("/rootfile", O_WRONLY | O_APPEND);
        if (fd < 0) { perror("copyup /rootfile"); return 14; }
        if (write(fd, "+copyup\n", 8) != 8) { perror("write /rootfile"); return 15; }
        close(fd);
        check_uid_gid("/rootfile", 0, 0);

        if (unlink("/wdir/todel") != 0) { perror("unlink /wdir/todel"); return 16; }
        struct stat st;
        if (lstat("/wdir/todel", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "/wdir/todel still exists after unlink\n");
            return 17;
        }

        if (unlink("/opaqdir/hidden_lower") != 0) { perror("unlink hidden_lower"); return 18; }
        if (rmdir("/opaqdir") != 0) { perror("rmdir /opaqdir"); return 19; }
        if (mkdir("/opaqdir", 0755) != 0) { perror("mkdir /opaqdir"); return 20; }
        if (lstat("/opaqdir/hidden_lower", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "/opaqdir/hidden_lower still visible in opaque dir\n");
            return 21;
        }
        fd = open("/opaqdir/fresh", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) { perror("create /opaqdir/fresh"); return 22; }
        if (write(fd, "ok\n", 3) != 3) { perror("write /opaqdir/fresh"); return 23; }
        close(fd);
    }

    if (do_verify) {
        struct stat st;
        check_uid_gid("/created_in_ctr", 0, 0);
        check_contains("/created_in_ctr", "hello\n");
        check_contains("/rootfile", "+copyup\n");
        if (lstat("/wdir/todel", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "committed whiteout /wdir/todel unexpectedly visible\n");
            return 27;
        }
        if (lstat("/wdir/.wh.todel", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "raw AUFS whiteout /wdir/.wh.todel unexpectedly visible\n");
            return 29;
        }
        if (lstat("/opaqdir/hidden_lower", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "committed opaque dir leaked /opaqdir/hidden_lower\n");
            return 28;
        }
        if (lstat("/opaqdir/.wh..wh..opq", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "raw AUFS opaque marker /opaqdir/.wh..wh..opq unexpectedly visible\n");
            return 30;
        }
        check_uid_gid("/opaqdir/fresh", 0, 0);
        check_contains("/opaqdir/fresh", "ok\n");
    }

    puts("PROBE_OK");
    return 0;
}
"#;

fn tool_exists(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .output()
        .is_ok_and(|o| o.status.success())
}

struct IsolatedPodman {
    tmp: TempDir,
    home: PathBuf,
    xdg_config: PathBuf,
    xdg_data: PathBuf,
    xdg_cache: PathBuf,
    xdg_runtime: PathBuf,
    tmpdir: PathBuf,
    graphroot: PathBuf,
    runroot: PathBuf,
    storage_conf: PathBuf,
    containers_conf: PathBuf,
}

impl IsolatedPodman {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path();
        let home = base.join("home");
        let xdg_config = base.join("xdg_config");
        let xdg_data = base.join("xdg_data");
        let xdg_cache = base.join("xdg_cache");
        let xdg_runtime = base.join("xdg_runtime");
        let tmpdir = base.join("tmp");
        let graphroot = base.join("graphroot");
        let runroot = base.join("runroot");
        for d in [
            &home,
            &xdg_config,
            &xdg_data,
            &xdg_cache,
            &xdg_runtime,
            &tmpdir,
            &graphroot,
            &runroot,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::set_permissions(&xdg_runtime, fs::Permissions::from_mode(0o700)).unwrap();

        let storage_conf = base.join("storage.conf");
        fs::write(
            &storage_conf,
            format!(
                "[storage]\n\
                 driver = \"overlay\"\n\
                 runroot = \"{}\"\n\
                 graphroot = \"{}\"\n\
                 rootless_storage_path = \"{}\"\n\
                 \n\
                 [storage.options]\n\
                 [storage.options.overlay]\n\
                 mount_program = \"{CLIENT_BIN}\"\n",
                runroot.display(),
                graphroot.display(),
                graphroot.display(),
            ),
        )
        .unwrap();

        let containers_conf = base.join("containers.conf");
        fs::write(&containers_conf, "[engine]\n").unwrap();

        Self {
            tmp,
            home,
            xdg_config,
            xdg_data,
            xdg_cache,
            xdg_runtime,
            tmpdir,
            graphroot,
            runroot,
            storage_conf,
            containers_conf,
        }
    }

    fn podman(&self, args: &[&str]) -> Output {
        Command::new("podman")
            .args(args)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("XDG_DATA_HOME", &self.xdg_data)
            .env("XDG_CACHE_HOME", &self.xdg_cache)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime)
            .env("TMPDIR", &self.tmpdir)
            .env("CONTAINERS_STORAGE_CONF", &self.storage_conf)
            .env("CONTAINERS_CONF", &self.containers_conf)
            .env_remove("CONTAINER_HOST")
            .env_remove("CONTAINERS_CONF_OVERRIDE")
            .env_remove("STORAGE_DRIVER")
            // Point daemon socket to a nonexistent path to prove direct fast-path never touches daemon.
            .env(ENV_SOCKET_PATH, self.tmp.path().join("no-daemon.sock"))
            .output()
            .expect("failed to execute podman")
    }
}

impl Drop for IsolatedPodman {
    fn drop(&mut self) {
        let _ = self.podman(&["rm", "-af"]);
        let _ = self.podman(&["rmi", "-af"]);
        // Remove subuid-owned directories inside graphroot/runroot cleanly inside podman's userns.
        let gr = self.graphroot.to_string_lossy().into_owned();
        let rr = self.runroot.to_string_lossy().into_owned();
        let _ = self.podman(&["unshare", "rm", "-rf", &gr, &rr]);
    }
}

fn write_tar_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let formatted = format!("{value:0width$o}\0");
    field.copy_from_slice(&formatted.as_bytes()[..field.len()]);
}

fn append_tar_entry(
    out: &mut File,
    name: &str,
    mode: u32,
    uid: u32,
    gid: u32,
    typeflag: u8,
    data: &[u8],
) {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    assert!(name_bytes.len() < 100, "tar entry name too long: {name}");
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    write_tar_octal(&mut header[100..108], u64::from(mode));
    write_tar_octal(&mut header[108..116], u64::from(uid));
    write_tar_octal(&mut header[116..124], u64::from(gid));
    write_tar_octal(&mut header[124..136], data.len() as u64);
    write_tar_octal(&mut header[136..148], 0);
    header[148..156].fill(b' ');
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let chk_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(chk_str.as_bytes());

    out.write_all(&header).unwrap();
    out.write_all(data).unwrap();
    let rem = data.len() % 512;
    if rem != 0 {
        let pad = [0u8; 512];
        out.write_all(&pad[..512 - rem]).unwrap();
    }
}

fn build_probe_rootfs_tar(work_dir: &Path) -> Option<PathBuf> {
    let probe_src = work_dir.join("probe.c");
    let probe_bin = work_dir.join("probe");
    fs::write(&probe_src, PROBE_C).unwrap();

    let cc = Command::new("cc")
        .args(["-static", "-O2", "-Wall", "-o"])
        .arg(&probe_bin)
        .arg(&probe_src)
        .output()
        .ok()?;
    if !cc.status.success() {
        eprintln!(
            "podman_contract: skipping static probe build failure: {}",
            String::from_utf8_lossy(&cc.stderr)
        );
        return None;
    }

    let probe_bytes = fs::read(&probe_bin).unwrap();
    let tar_path = work_dir.join("rootfs.tar");
    let mut tf = File::create(&tar_path).unwrap();
    append_tar_entry(&mut tf, "probe", 0o755, 0, 0, b'0', &probe_bytes);
    append_tar_entry(&mut tf, "rootfile", 0o644, 0, 0, b'0', b"root\n");
    append_tar_entry(&mut tf, "u1000file", 0o644, 1000, 1000, b'0', b"u1000\n");
    append_tar_entry(&mut tf, "wdir/", 0o755, 0, 0, b'5', &[]);
    append_tar_entry(&mut tf, "wdir/todel", 0o644, 0, 0, b'0', b"del\n");
    append_tar_entry(&mut tf, "opaqdir/", 0o755, 0, 0, b'5', &[]);
    append_tar_entry(&mut tf, "opaqdir/hidden_lower", 0o644, 0, 0, b'0', b"old\n");
    // End-of-archive: two 512-byte zero blocks.
    tf.write_all(&[0u8; 1024]).unwrap();
    tf.flush().unwrap();

    Some(tar_path)
}

#[test]
fn podman_direct_fast_path_info_run_commit_and_clean_unmount() {
    if !tool_exists("podman") || !tool_exists("cc") {
        eprintln!("podman_contract: skipping (podman or cc not found in PATH)");
        return;
    }

    let env = IsolatedPodman::new();
    let Some(tar_path) = build_probe_rootfs_tar(env.tmp.path()) else {
        return;
    };

    // 1. Verify `podman info` probes `idmap-overlay-client --version` and enables shifting.
    let info = env.podman(&["info", "--format", "{{json .Store}}"]);
    assert!(
        info.status.success(),
        "podman info failed: {}",
        String::from_utf8_lossy(&info.stderr)
    );
    let info_json = String::from_utf8_lossy(&info.stdout);
    assert!(
        info_json.contains("\"Supports shifting\":\"true\""),
        "expected Supports shifting == true in podman info, got: {info_json}"
    );
    assert!(
        info_json.contains(CLIENT_BIN),
        "expected mount_program path '{CLIENT_BIN}' in podman info, got: {info_json}"
    );

    // 2. Import synthetic rootfs tar (network-free).
    let import = env.podman(&["import", tar_path.to_str().unwrap(), "idmap-test:v1"]);
    assert!(
        import.status.success(),
        "podman import failed: {}",
        String::from_utf8_lossy(&import.stderr)
    );

    // 3. Run single-layer container with full RW/copy-up/whiteout/opaque ops, then commit a 2nd layer.
    let run1 = env.podman(&[
        "run",
        "--network=none",
        "--name",
        "c_commit",
        "idmap-test:v1",
        "/probe",
        "write",
    ]);
    assert!(
        run1.status.success(),
        "podman run v1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run1.stdout),
        String::from_utf8_lossy(&run1.stderr)
    );
    assert!(String::from_utf8_lossy(&run1.stdout).contains("PROBE_OK"));

    let commit = env.podman(&["commit", "c_commit", "idmap-test:v2"]);
    assert!(
        commit.status.success(),
        "podman commit failed: {}",
        String::from_utf8_lossy(&commit.stderr)
    );
    let rm1 = env.podman(&["rm", "c_commit"]);
    assert!(
        rm1.status.success(),
        "podman rm failed: {}",
        String::from_utf8_lossy(&rm1.stderr)
    );

    // 4. Run 2-layer committed image (`--rm`) verifying committed files, copy-up content, whiteouts,
    //    and opaque directory state all survived `podman commit`, plus clean unmount via fusermount3 -u.
    let run2 = env.podman(&[
        "run",
        "--network=none",
        "--rm",
        "idmap-test:v2",
        "/probe",
        "verify",
    ]);
    assert!(
        run2.status.success(),
        "podman run v2 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run2.stdout),
        String::from_utf8_lossy(&run2.stderr)
    );
    assert!(String::from_utf8_lossy(&run2.stdout).contains("PROBE_OK"));

    // 5. Verify `podman save` (`tar-split` image export) still succeeds cleanly after whiteout
    //    normalization converted the committed layer's 0-byte `.wh.*` entries in place.
    let saved_tar = env.tmp.path().join("saved-v2.tar");
    let save = env.podman(&["save", "-o", saved_tar.to_str().unwrap(), "idmap-test:v2"]);
    assert!(
        save.status.success(),
        "podman save idmap-test:v2 failed after whiteout normalization: {}",
        String::from_utf8_lossy(&save.stderr)
    );
    let saved_len = fs::metadata(&saved_tar)
        .expect("saved tar should exist")
        .len();
    assert!(saved_len > 0, "saved image tar should be non-empty");

    // 6. Verify zero stale overlay / merged mounts remain under graphroot in podman's mount
    //    namespace (Podman keeps its own private self-bind mount on `<graphroot>/overlay`).
    let mountinfo = env.podman(&["unshare", "cat", "/proc/self/mountinfo"]);
    assert!(mountinfo.status.success());
    let mi_text = String::from_utf8_lossy(&mountinfo.stdout);
    let gr_str = env.graphroot.to_string_lossy();
    let stale_mounts: Vec<&str> = mi_text
        .lines()
        .filter(|line| {
            line.contains(gr_str.as_ref())
                && (line.contains(" - overlay ") || line.contains("/merged"))
        })
        .collect();
    assert!(
        stale_mounts.is_empty(),
        "stale overlay mounts remained under graphroot after podman --rm: {stale_mounts:?}"
    );
}
