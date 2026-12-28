#!/usr/bin/env bash
# Real-root smoke test for idmap-overlayd + idmap-overlay-client + rootless Podman.
#
# Usage:
#   sudo ./scripts/root_smoke_test.sh <unprivileged-user> [storage-base-dir]
#
# Optional environment overrides:
#   IDMAP_OVERLAYD_BIN        Path to idmap-overlayd (default: /usr/local/bin/idmap-overlayd or ./target/release/idmap-overlayd)
#   IDMAP_OVERLAY_CLIENT_BIN  Path to idmap-overlay-client (default: /usr/local/bin/idmap-overlay-client or ./target/release/idmap-overlay-client)
#   IDMAP_OVERLAY_SOCKET      Existing live daemon socket to test against (if unset, spawns a temporary smoke daemon)
#
# Never touches the target user's real ~/.config/containers or ~/.local/share/containers.

set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: sudo $0 <unprivileged-user> [storage-base-dir]" >&2
    exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: $0 must be run as root (needed for MOUNT_ATTR_IDMAP / idmap-overlayd)." >&2
    exit 1
fi

TARGET_USER="$1"
TARGET_UID="$(id -u "$TARGET_USER")"
TARGET_GID="$(id -g "$TARGET_USER")"
if [[ "$TARGET_UID" -eq 0 ]]; then
    echo "ERROR: target user '$TARGET_USER' must be a non-root user." >&2
    exit 2
fi

TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
STORAGE_BASE="${2:-$TARGET_HOME}"
if [[ ! -d "$STORAGE_BASE" ]]; then
    echo "ERROR: storage-base-dir '$STORAGE_BASE' does not exist or is not a directory." >&2
    exit 2
fi
STORAGE_BASE="$(realpath "$STORAGE_BASE")"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

find_bin() {
    local override="$1"
    local name="$2"
    if [[ -n "$override" ]]; then
        echo "$override"
        return 0
    fi
    if [[ -x "/usr/local/bin/$name" ]]; then
        echo "/usr/local/bin/$name"
        return 0
    fi
    if [[ -x "$REPO_ROOT/target/release/$name" ]]; then
        echo "$REPO_ROOT/target/release/$name"
        return 0
    fi
    if [[ -x "$REPO_ROOT/target/debug/$name" ]]; then
        echo "$REPO_ROOT/target/debug/$name"
        return 0
    fi
    echo "ERROR: could not find $name (build with 'cargo build --release --workspace' or set override env)." >&2
    return 1
}

DAEMON_BIN="$(find_bin "${IDMAP_OVERLAYD_BIN:-}" idmap-overlayd)"
CLIENT_BIN="$(find_bin "${IDMAP_OVERLAY_CLIENT_BIN:-}" idmap-overlay-client)"

for tool in podman cc tar runuser setpriv findmnt; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool '$tool' not found in PATH." >&2
        exit 1
    fi
done

# Create isolated temp workspace under STORAGE_BASE (so user storage falls inside --allow-root),
# while placing DAEMON_WORK under /tmp so --priv-mp always has 0111-traversable ancestors even
# when STORAGE_BASE is a 0700/0750 home directory, and SOCK_PATH stays short (< 108 bytes).
WORK_ROOT="$(mktemp -d "${STORAGE_BASE}/.idmap-overlay-smoke.XXXXXX")"
chmod 0755 "$WORK_ROOT"
USER_WORK="${WORK_ROOT}/user"
DAEMON_WORK="$(mktemp -d /tmp/idmap-overlay-daemon.XXXXXX)"
OUTSIDE_DIR="$(mktemp -d /tmp/idmap-overlay-outside.XXXXXX)"
ROOT_OWNED_DIR="${WORK_ROOT}/root_owned"
SPAWNED_DAEMON_PID=""

mkdir -p "$USER_WORK"/{home,xdg_config,xdg_data,xdg_cache,xdg_runtime,tmp,graphroot,runroot} \
         "$DAEMON_WORK/priv_mp" "$ROOT_OWNED_DIR"
chown -R "${TARGET_UID}:${TARGET_GID}" "$USER_WORK" "$OUTSIDE_DIR"
chmod 0700 "$USER_WORK/xdg_runtime"
chmod 0755 "$DAEMON_WORK" "$DAEMON_WORK/priv_mp" "$ROOT_OWNED_DIR" "$OUTSIDE_DIR"

STORAGE_CONF="${USER_WORK}/storage.conf"
CONTAINERS_CONF="${USER_WORK}/containers.conf"
SOCK_PATH="${IDMAP_OVERLAY_SOCKET:-}"

cleanup() {
    local rc=$?
    set +e
    if [[ -n "$SPAWNED_DAEMON_PID" ]]; then
        kill -TERM "$SPAWNED_DAEMON_PID" 2>/dev/null || true
        wait "$SPAWNED_DAEMON_PID" 2>/dev/null || true
    fi
    run_as_user podman rm -af >/dev/null 2>&1 || true
    run_as_user podman rmi -af >/dev/null 2>&1 || true
    run_as_user podman unshare rm -rf "$USER_WORK/graphroot" "$USER_WORK/runroot" >/dev/null 2>&1 || true
    rm -rf "$WORK_ROOT" "$DAEMON_WORK" "$OUTSIDE_DIR"
    exit "$rc"
}
trap cleanup EXIT

run_as_user() {
    local sock_args=()
    if [[ -n "$SOCK_PATH" ]]; then
        sock_args=(IDMAP_OVERLAY_SOCKET="$SOCK_PATH")
    fi
    runuser -u "$TARGET_USER" -- env \
        -u CONTAINER_HOST \
        -u CONTAINERS_CONF_OVERRIDE \
        -u STORAGE_DRIVER \
        -u IDMAP_OVERLAY_SOCKET \
        HOME="$USER_WORK/home" \
        XDG_CONFIG_HOME="$USER_WORK/xdg_config" \
        XDG_DATA_HOME="$USER_WORK/xdg_data" \
        XDG_CACHE_HOME="$USER_WORK/xdg_cache" \
        XDG_RUNTIME_DIR="$USER_WORK/xdg_runtime" \
        TMPDIR="$USER_WORK/tmp" \
        CONTAINERS_STORAGE_CONF="$STORAGE_CONF" \
        CONTAINERS_CONF="$CONTAINERS_CONF" \
        "${sock_args[@]}" \
        "$@"
}

# 1. Resolve or spawn idmap-overlayd.
if [[ -n "$SOCK_PATH" ]]; then
    if [[ ! -S "$SOCK_PATH" ]]; then
        echo "ERROR: IDMAP_OVERLAY_SOCKET='$SOCK_PATH' is not an existing Unix socket." >&2
        exit 1
    fi
    echo "==> [1/6] Using live daemon socket: $SOCK_PATH"
else
    SOCK_PATH="${DAEMON_WORK}/idmap-overlayd.sock"
    echo "==> [1/6] Spawning temporary idmap-overlayd at $SOCK_PATH (allow-root=$STORAGE_BASE)"
    # The socket gets the daemon's group and mode 0660, so run the daemon with the target user's
    # primary group. This works even if the idmap-overlay group does not exist. UID 0 keeps all
    # capabilities, including CAP_KILL.
    setpriv --reuid=0 --regid="$TARGET_GID" --clear-groups "$DAEMON_BIN" \
        --socket "$SOCK_PATH" \
        --priv-mp "$DAEMON_WORK/priv_mp" \
        --allow-root "$STORAGE_BASE" \
        --max-workers 4 \
        --worker-timeout-ms 1500 \
        --io-timeout-ms 1000 \
        >"${DAEMON_WORK}/daemon.log" 2>&1 &
    SPAWNED_DAEMON_PID=$!

    for _ in $(seq 1 50); do
        [[ -S "$SOCK_PATH" ]] && break
        sleep 0.05
    done
    if [[ ! -S "$SOCK_PATH" ]]; then
        echo "ERROR: spawned idmap-overlayd failed to create socket $SOCK_PATH" >&2
        cat "${DAEMON_WORK}/daemon.log" >&2 || true
        exit 1
    fi
fi

# Note backing filesystem properties (e.g. XFS grpid).
FS_INFO="$(findmnt -no FSTYPE,OPTIONS -T "$STORAGE_BASE" || true)"
HAS_GRPID=0
echo "    Backing filesystem for ${STORAGE_BASE}: ${FS_INFO:-unknown}"
if [[ "$FS_INFO" == *"grpid"* ]]; then
    HAS_GRPID=1
    echo "    NOTE: backing XFS mount has 'grpid' enabled; new files inherit parent dir GID."
fi

cat >"$STORAGE_CONF" <<EOF
[storage]
driver = "overlay"
runroot = "${USER_WORK}/runroot"
graphroot = "${USER_WORK}/graphroot"
rootless_storage_path = "${USER_WORK}/graphroot"

[storage.options]
[storage.options.overlay]
mount_program = "${CLIENT_BIN}"
EOF
printf '[engine]\n' >"$CONTAINERS_CONF"
chown "${TARGET_UID}:${TARGET_GID}" "$STORAGE_CONF" "$CONTAINERS_CONF"

# Build static C probe binary + synthetic rootfs tar (network-free).
cat >"${WORK_ROOT}/probe.c" <<'EOF'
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
    if (fd < 0) { fprintf(stderr, "open(%s): %s\n", path, strerror(errno)); exit(24); }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0) { fprintf(stderr, "read(%s): %s\n", path, strerror(errno)); exit(25); }
    buf[n] = '\0';
    if (!strstr(buf, needle)) {
        fprintf(stderr, "%s content '%s' missing '%s'\n", path, buf, needle);
        exit(26);
    }
}

int main(int argc, char **argv) {
    int do_write = (argc > 1 && strcmp(argv[1], "write") == 0);
    int do_verify = (argc > 1 && strcmp(argv[1], "verify") == 0);
    int grpid = (argc > 2 && strcmp(argv[2], "grpid") == 0);
    unsigned me_uid = (unsigned)getuid();
    unsigned me_gid = (unsigned)getgid();

    check_uid_gid("/rootfile", 0, 0);
    check_uid_gid("/u1000file", 1000, 1000);

    if (do_write) {
        int fd = open("/wdir/created", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) { perror("create /wdir/created"); return 12; }
        if (write(fd, "hello\n", 6) != 6) { perror("write /wdir/created"); return 13; }
        close(fd);
        check_uid_gid("/wdir/created", me_uid, grpid ? 0 : me_gid);

        fd = open("/wdir/copyup_me", O_WRONLY | O_APPEND);
        if (fd < 0) { perror("copyup /wdir/copyup_me"); return 14; }
        if (write(fd, "+copyup\n", 8) != 8) { perror("write /wdir/copyup_me"); return 15; }
        close(fd);

        if (unlink("/wdir/todel") != 0) { perror("unlink /wdir/todel"); return 16; }
        struct stat st;
        if (lstat("/wdir/todel", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "/wdir/todel still exists after unlink\n");
            return 17;
        }

        if (unlink("/wdir/opaqdir/hidden_lower") != 0) { perror("unlink hidden_lower"); return 18; }
        if (rmdir("/wdir/opaqdir") != 0) { perror("rmdir /wdir/opaqdir"); return 19; }
        if (mkdir("/wdir/opaqdir", 0755) != 0) { perror("mkdir /wdir/opaqdir"); return 20; }
        if (lstat("/wdir/opaqdir/hidden_lower", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "/wdir/opaqdir/hidden_lower visible in opaque dir\n");
            return 21;
        }
        fd = open("/wdir/opaqdir/fresh", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd < 0) { perror("create /wdir/opaqdir/fresh"); return 22; }
        if (write(fd, "ok\n", 3) != 3) { perror("write /wdir/opaqdir/fresh"); return 23; }
        close(fd);
    }

    if (do_verify) {
        struct stat st;
        check_contains("/wdir/created", "hello\n");
        check_contains("/wdir/copyup_me", "+copyup\n");
        if (lstat("/wdir/todel", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "committed whiteout /wdir/todel unexpectedly visible\n");
            return 27;
        }
        if (lstat("/wdir/.wh.todel", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "raw AUFS .wh.todel unexpectedly visible\n");
            return 28;
        }
        if (lstat("/wdir/opaqdir/hidden_lower", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "committed opaque dir leaked /wdir/opaqdir/hidden_lower\n");
            return 29;
        }
        if (lstat("/wdir/opaqdir/.wh..wh..opq", &st) == 0 || errno != ENOENT) {
            fprintf(stderr, "raw AUFS .wh..wh..opq unexpectedly visible\n");
            return 30;
        }
        check_contains("/wdir/opaqdir/fresh", "ok\n");
    }

    puts("SMOKE_PROBE_OK");
    return 0;
}
EOF
cc -static -O2 -Wall -o "${WORK_ROOT}/probe" "${WORK_ROOT}/probe.c"

ROOTFS_STAGE="${WORK_ROOT}/rootfs"
mkdir -p "${ROOTFS_STAGE}/wdir/opaqdir"
cp "${WORK_ROOT}/probe" "${ROOTFS_STAGE}/probe"
chmod 0755 "${ROOTFS_STAGE}/probe"
printf 'root\n' >"${ROOTFS_STAGE}/rootfile"
printf 'u1000\n' >"${ROOTFS_STAGE}/u1000file"
printf 'base\n' >"${ROOTFS_STAGE}/wdir/copyup_me"
printf 'del\n' >"${ROOTFS_STAGE}/wdir/todel"
printf 'old\n' >"${ROOTFS_STAGE}/wdir/opaqdir/hidden_lower"
chmod 0777 "${ROOTFS_STAGE}/wdir" "${ROOTFS_STAGE}/wdir/opaqdir"
chmod 0666 "${ROOTFS_STAGE}/wdir/copyup_me" "${ROOTFS_STAGE}/wdir/todel" "${ROOTFS_STAGE}/wdir/opaqdir/hidden_lower"
chown 1000:1000 "${ROOTFS_STAGE}/u1000file"
tar -C "$ROOTFS_STAGE" -cf "${USER_WORK}/rootfs.tar" .
chown "${TARGET_UID}:${TARGET_GID}" "${USER_WORK}/rootfs.tar"

# 2. Verify podman info + import image.
echo "==> [2/6] Verifying podman info (Supports shifting == true) & importing test image"
INFO_JSON="$(run_as_user podman info --format '{{json .Store}}')"
if [[ "$INFO_JSON" != *'"Supports shifting":"true"'* ]]; then
    echo "ERROR: expected 'Supports shifting: true' in podman info, got: $INFO_JSON" >&2
    exit 1
fi
run_as_user podman import "${USER_WORK}/rootfs.tar" idmap-smoke:v1 >/dev/null

count_overlay_layers() {
    run_as_user podman unshare bash -c \
        'find "$1" -mindepth 1 -maxdepth 1 -type d ! -name l | wc -l' \
        _ "${USER_WORK}/graphroot/overlay"
}
LAYERS_BEFORE="$(count_overlay_layers)"

PROBE_WRITE_ARGS=(write)
if [[ "$HAS_GRPID" -eq 1 ]]; then
    PROBE_WRITE_ARGS=(write grpid)
fi

# 3. --userns=keep-id and --userns=keep-id:uid=1000,gid=1000 (zero chowned duplicate layers!).
# Note: --userns=auto is intentionally omitted here because Podman's libpod creates /etc and
# /etc/mtab from pause UID 0 before fchownat, hitting EOVERFLOW when pause UID 0 is excluded
# from U_map's codomain (see README.md "Known Limitations & Scope").
echo "==> [3/6] Running --userns=keep-id and --userns=keep-id:uid=1000,gid=1000"
for flag in "--userns=keep-id" "--userns=keep-id:uid=1000,gid=1000"; do
    echo "    Testing: podman run --network=none --rm ${flag}"
    OUT="$(run_as_user podman run --network=none --rm "${flag}" idmap-smoke:v1 /probe "${PROBE_WRITE_ARGS[@]}")"
    if [[ "$OUT" != *"SMOKE_PROBE_OK"* ]]; then
        echo "ERROR: ${flag} probe failed: $OUT" >&2
        exit 1
    fi
done

LAYERS_AFTER="$(count_overlay_layers)"
if [[ "$LAYERS_AFTER" -ne "$LAYERS_BEFORE" ]]; then
    echo "ERROR: overlay layer count grew from $LAYERS_BEFORE to $LAYERS_AFTER (unexpected chowned duplicate layer!)" >&2
    exit 1
fi
echo "    Verified zero chowned duplicate layers in graphroot/overlay (count=${LAYERS_AFTER})."

# 4. Commit + verify AUFS-to-native whiteout normalization + podman save.
echo "==> [4/6] Testing podman commit + whiteout normalization verify + podman save"
run_as_user podman run --network=none --name smoke_commit --userns=keep-id idmap-smoke:v1 /probe "${PROBE_WRITE_ARGS[@]}" >/dev/null
run_as_user podman commit smoke_commit idmap-smoke:v2 >/dev/null
run_as_user podman rm smoke_commit >/dev/null

OUT_V2="$(run_as_user podman run --network=none --rm --userns=keep-id idmap-smoke:v2 /probe verify)"
if [[ "$OUT_V2" != *"SMOKE_PROBE_OK"* ]]; then
    echo "ERROR: committed image v2 verify failed: $OUT_V2" >&2
    exit 1
fi
run_as_user podman save -o "${USER_WORK}/saved-v2.tar" idmap-smoke:v2
if [[ ! -s "${USER_WORK}/saved-v2.tar" ]]; then
    echo "ERROR: podman save produced empty tar" >&2
    exit 1
fi

# Verify zero stale overlay/merged mounts remain in podman's mount namespace.
STALE_MOUNTS="$(run_as_user podman unshare cat /proc/self/mountinfo | grep -F "${USER_WORK}/graphroot" | grep -E ' - overlay |/merged' || true)"
if [[ -n "$STALE_MOUNTS" ]]; then
    echo "ERROR: stale overlay mounts remained after podman --rm:" >&2
    echo "$STALE_MOUNTS" >&2
    exit 1
fi

# 5. Negative security checks against live daemon inside peer's pause userns (podman unshare).
echo "==> [5/6] Running negative security checks against daemon ($SOCK_PATH)"
SEC_TMP="${USER_WORK}/sec_layer"
SEC_MNT="${USER_WORK}/sec_mnt"
mkdir -p "$SEC_TMP" "$SEC_MNT"
chown "${TARGET_UID}:${TARGET_GID}" "$SEC_TMP" "$SEC_MNT"

expect_eperm() {
    local label="$1"
    local opts="$2"
    local err
    set +e
    err="$(run_as_user podman unshare "$CLIENT_BIN" -o "$opts" "$SEC_MNT" 2>&1)"
    local rc=$?
    set -e
    if [[ "$rc" -ne 1 || "$err" != *"errno 1"* ]]; then
        echo "ERROR: negative check '${label}' expected exit 1 + errno 1 (EPERM), got rc=$rc err='$err'" >&2
        exit 1
    fi
    echo "    PASS (rejected EPERM): ${label}"
}

expect_eperm "forged out-of-range uidmapping" \
    "lowerdir=${SEC_TMP},ro,uidmapping=:0:4000000000:1,gidmapping=:0:0:1"
expect_eperm "unauthorized root-owned (0:0) dir" \
    "lowerdir=${ROOT_OWNED_DIR},ro,uidmapping=:0:0:1,gidmapping=:0:0:1"
if [[ "$OUTSIDE_DIR" != "${STORAGE_BASE}"/* ]]; then
    expect_eperm "peer-owned dir outside --allow-root" \
        "lowerdir=${OUTSIDE_DIR},ro,uidmapping=:0:0:1,gidmapping=:0:0:1"
fi

# 6. Stalled client timeout check (when using our spawned smoke daemon with short 1s/1.5s timeouts).
if [[ -n "$SPAWNED_DAEMON_PID" ]]; then
    echo "==> [6/6] Verifying stalled-client watchdog recovery"
    cat >"${WORK_ROOT}/stalled.c" <<'EOF'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (fd < 0) { perror("socket"); return 3; }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(argv[1]) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "socket path too long: %s\n", argv[1]);
        return 6;
    }
    memcpy(addr.sun_path, argv[1], strlen(argv[1]) + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("connect");
        return 4;
    }
    char buf[64];
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    close(fd);
    /* Either structured Err response (>0) or EOF (0) proves daemon timed out/reaped worker. */
    return (n >= 0) ? 0 : 5;
}
EOF
    cc -O2 -Wall -o "${WORK_ROOT}/stalled" "${WORK_ROOT}/stalled.c"
    chmod 0755 "${WORK_ROOT}/stalled"
    run_as_user "${WORK_ROOT}/stalled" "$SOCK_PATH"
    OUT_AFTER="$(run_as_user podman run --network=none --rm --userns=keep-id idmap-smoke:v2 /probe verify)"
    if [[ "$OUT_AFTER" != *"SMOKE_PROBE_OK"* ]]; then
        echo "ERROR: mount after stalled-client timeout failed: $OUT_AFTER" >&2
        exit 1
    fi
else
    echo "==> [6/6] Skipping stalled-client watchdog check against live systemd daemon (avoids waiting 10s)"
fi

echo "ALL ROOT SMOKE CHECKS PASSED for user '${TARGET_USER}' under '${STORAGE_BASE}'."
