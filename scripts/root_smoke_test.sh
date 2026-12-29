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
# To spawn a daemon, idmap-overlayd must be owned by root and not writable by group or others, because
# it runs as root. Cargo builds in ./target usually are not, so install the binary first.
#
# storage-base-dir (default: the user's home directory) must be writable by the user.
#
# Never touches the target user's real ~/.config/containers or ~/.local/share/containers.
#
# The target user is not trusted, and could replace anything in a directory they own (such as with a
# symlink) while this script runs as root. Root therefore only writes to directories that the user
# cannot write to, and everything in $USER_WORK is created and removed as the user. The one exception
# is create_root_owned_dir.
#
# The user also controls the output of programs that run as them, and may have chosen some names in a
# path. Such text could contain terminal escape sequences, so print it only with printf %q.

set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "Usage: sudo $0 <unprivileged-user> [storage-base-dir]" >&2
    exit 2
fi

if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: $0 must be run as root (needed for MOUNT_ATTR_IDMAP / idmap-overlayd)." >&2
    exit 1
fi

# Exits unless value $2, described by $1, is a plain decimal number.
#
# Bash evaluates the operands of -eq, -ne, and similar operators as arithmetic, which runs commands
# hidden in them, such as 'PATH[$(cmd)]'. Check every number that comes from another program first.
require_decimal() {
    if [[ ! "$2" =~ ^(0|[1-9][0-9]*)$ ]]; then
        printf 'ERROR: %s is not a decimal number: %q\n' "$1" "$2" >&2
        exit 1
    fi
}

# Exits unless path $2, described by $1, can be written between double quotes in a TOML file.
require_safe_toml_path() {
    if [[ "$2" == *[\"\\[:cntrl:]]* ]]; then
        printf 'ERROR: %s must not contain quotes ("), backslashes, or control characters: %q\n' "$1" "$2" >&2
        exit 1
    fi
}

TARGET_USER="$1"
if [[ -z "$TARGET_USER" || "$TARGET_USER" == -* ]]; then
    printf 'ERROR: invalid user name: %q\n' "$TARGET_USER" >&2
    exit 2
fi
TARGET_UID="$(id -u -- "$TARGET_USER")"
TARGET_GID="$(id -g -- "$TARGET_USER")"
require_decimal "UID of '$TARGET_USER'" "$TARGET_UID"
require_decimal "GID of '$TARGET_USER'" "$TARGET_GID"
if [[ "$TARGET_UID" -eq 0 || "$TARGET_GID" -eq 0 ]]; then
    printf "ERROR: target user %q must not be root or have root's group (GID 0) as primary group.\n" "$TARGET_USER" >&2
    exit 2
fi

TARGET_HOME="$(getent passwd -- "$TARGET_USER" | cut -d: -f6)"
STORAGE_BASE="${2:-$TARGET_HOME}"
if [[ ! -d "$STORAGE_BASE" ]]; then
    printf 'ERROR: storage-base-dir %q does not exist or is not a directory.\n' "$STORAGE_BASE" >&2
    exit 2
fi
STORAGE_BASE="$(realpath -- "$STORAGE_BASE")"
require_safe_toml_path "storage-base-dir" "$STORAGE_BASE"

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
require_safe_toml_path "path of idmap-overlay-client" "$CLIENT_BIN"

# Exits unless DAEMON_BIN is an executable file that is owned by root and not writable by others. If it
# is a symlink, root must own that too. Then replaces DAEMON_BIN with the resolved path, so that
# changing the symlink after the check has no effect. The directories above it are not checked.
require_root_owned_daemon_bin() {
    local resolved uid mode reason=""
    if ! resolved="$(realpath -e -- "$DAEMON_BIN" 2>/dev/null)"; then
        reason="it does not exist or is a dangling symlink"
    elif [[ ! -f "$resolved" || ! -x "$resolved" ]]; then
        reason="it is not an executable file"
    elif [[ -L "$DAEMON_BIN" && "$(stat -c %u -- "$DAEMON_BIN")" != 0 ]]; then
        reason="it is a symlink that is not owned by root"
    else
        read -r uid mode < <(stat -c '%u %a' -- "$resolved")
        if [[ "$uid" != 0 ]]; then
            printf -v reason '%q is owned by UID %s instead of root' "$resolved" "$uid"
        elif [[ ! "$mode" =~ ^[0-7]{1,4}$ ]] || (((8#$mode & 8#022) != 0)); then
            printf -v reason '%q is writable by group or others (mode %s)' "$resolved" "$mode"
        fi
    fi
    if [[ -n "$reason" ]]; then
        printf 'ERROR: refusing to run idmap-overlayd binary %q as root: %s.\n' "$DAEMON_BIN" "$reason" >&2
        echo "Install it with 'sudo install -m 0755 <built-binary> /usr/local/bin/idmap-overlayd', or test a running daemon with IDMAP_OVERLAY_SOCKET=/run/idmap-overlayd.sock." >&2
        exit 1
    fi
    DAEMON_BIN="$resolved"
}

for tool in podman cc tar install runuser setpriv findmnt; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool '$tool' not found in PATH." >&2
        exit 1
    fi
done

# Empty until the directories are created below, so that cleanup skips any that were not reached.
USER_WORK=""         # user's; under STORAGE_BASE, so that it is inside --allow-root
OUTSIDE_DIR=""       # user's; outside --allow-root unless STORAGE_BASE contains /tmp
ROOT_OWNED_DIR=""    # root's, empty; under STORAGE_BASE
ROOT_OWNED_MARKER="" # xattr that the client may have set on STORAGE_BASE for ROOT_OWNED_DIR
ROOT_STAGE=""        # root's, 0700
DAEMON_WORK=""       # root's, 0755
SPAWNED_DAEMON_PID=""
SOCK_PATH="${IDMAP_OVERLAY_SOCKET:-}"

if [[ -z "$SOCK_PATH" ]]; then
    require_root_owned_daemon_bin
fi

# Runs a command as the target user, with only the environment variables set here. The arguments may
# start with more NAME=VALUE pairs.
run_as_user() {
    local sock_args=()
    if [[ -n "$SOCK_PATH" ]]; then
        sock_args=(IDMAP_OVERLAY_SOCKET="$SOCK_PATH")
    fi
    runuser -u "$TARGET_USER" -- env -i \
        PATH="$PATH" \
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

# Removes ROOT_OWNED_MARKER from STORAGE_BASE as the user, or prints a note if that fails.
remove_root_owned_marker() {
    local err
    err="$(run_as_user LC_ALL=C setfattr -x "$ROOT_OWNED_MARKER" -- "$STORAGE_BASE" 2>&1)" && return
    case "$err" in
        # The client did not set it, or could not because the user does not own a sticky STORAGE_BASE.
        *"No such attribute"* | *"Operation not permitted"*) ;;
        *) printf 'note: could not remove the harmless xattr %s from %q (is setfattr installed?)\n' "$ROOT_OWNED_MARKER" "$STORAGE_BASE" >&2 ;;
    esac
}

# Succeeds if the spawned daemon is running.
#
# Only looks at background jobs of this shell. After the daemon has exited, its PID may be reused, and
# `kill -0` would then succeed for an unrelated process, which cleanup would terminate as root.
spawned_daemon_is_running() {
    local pid
    for pid in $(jobs -rp); do
        if [[ "$pid" == "$SPAWNED_DAEMON_PID" ]]; then
            return 0
        fi
    done
    return 1
}

cleanup() {
    local rc=$?
    set +e
    if [[ -n "$SPAWNED_DAEMON_PID" ]]; then
        if spawned_daemon_is_running; then
            kill -TERM "$SPAWNED_DAEMON_PID" 2>/dev/null || true
        fi
        wait "$SPAWNED_DAEMON_PID" 2>/dev/null || true
        # The PID may be reused from now on, so never signal it again.
        SPAWNED_DAEMON_PID=""
    fi
    if [[ -n "$ROOT_OWNED_MARKER" ]]; then
        remove_root_owned_marker
    fi
    if [[ -n "$ROOT_OWNED_DIR" ]]; then
        # Like mkdir, rmdir does not follow a symlink at this path. It only removes an empty directory.
        rmdir -- "$ROOT_OWNED_DIR" 2>/dev/null || true
    fi
    if [[ -n "$USER_WORK" ]]; then
        run_as_user podman rm -af >/dev/null 2>&1 || true
        run_as_user podman rmi -af >/dev/null 2>&1 || true
        run_as_user podman unshare rm -rf "$USER_WORK/graphroot" "$USER_WORK/runroot" >/dev/null 2>&1 || true
        run_as_user rm -rf -- "$USER_WORK" || true
    fi
    if [[ -n "$OUTSIDE_DIR" ]]; then
        run_as_user rm -rf -- "$OUTSIDE_DIR" || true
    fi
    if [[ -n "$DAEMON_WORK" ]]; then
        rm -rf -- "$DAEMON_WORK"
    fi
    if [[ -n "$ROOT_STAGE" ]]; then
        rm -rf -- "$ROOT_STAGE"
    fi
    exit "$rc"
}
trap cleanup EXIT

# Writes stdin to a file as the target user, so that root never opens a path the user controls.
write_as_user() {
    run_as_user tee -- "$1" >/dev/null
}

random_suffix() {
    od -An -N8 -tx1 /dev/urandom | tr -d ' \n'
}

# Creates an empty root-owned (0:0) directory in STORAGE_BASE and sets ROOT_OWNED_DIR to its path.
#
# This is the only place where root writes to a directory that the user may own. A negative check
# needs a root-owned layer inside --allow-root, which the user cannot create. The user can rename the
# new directory at any time and put something else in its place, so root must never use its path to
# change anything:
# - No `mkdir -m`: it reopens the path after creating the directory, and may then fchmod whatever the
#   user has put there. Plain mkdir is a single system call, which never follows a symlink at that
#   path, even a dangling one.
# - No chmod or chown, no writing into the directory, and only rmdir to remove it.
#
# If STORAGE_BASE has a default ACL, the kernel ignores the umask, and the user may be able to write
# to the directory. If the user owns a parent of STORAGE_BASE, they can redirect the path. Neither
# gives them more than an empty directory with a random name.
create_root_owned_dir() {
    local candidate err
    for _ in $(seq 1 16); do
        candidate="${STORAGE_BASE}/.idmap-overlay-smoke-root-owned.$(random_suffix)"
        if err="$( (umask 0022; mkdir -- "$candidate") 2>&1)"; then
            ROOT_OWNED_DIR="$candidate"
            return 0
        fi
    done
    printf 'ERROR: could not create a root-owned directory in %q: %q\n' "$STORAGE_BASE" "$err" >&2
    return 1
}

# Create the directories. DAEMON_WORK is under /tmp so --priv-mp always has 0111-traversable
# ancestors even when STORAGE_BASE is a 0700/0750 home directory, and SOCK_PATH stays short (< 108
# bytes). ROOT_STAGE holds files that the user must not be able to read or change.
ROOT_STAGE="$(umask 0077; mktemp -d /tmp/idmap-overlay-smoke-stage.XXXXXX)"
DAEMON_WORK="$(mktemp -d /tmp/idmap-overlay-daemon.XXXXXX)"
chmod 0755 "$DAEMON_WORK"
mkdir -m 0755 "$DAEMON_WORK/priv_mp"

USER_WORK="${STORAGE_BASE}/.idmap-overlay-smoke.$(random_suffix)"
STORAGE_CONF="${USER_WORK}/storage.conf"
CONTAINERS_CONF="${USER_WORK}/containers.conf"
if ! run_as_user mkdir -m 0755 -- "$USER_WORK"; then
    USER_WORK=""
    printf 'ERROR: %q cannot create a directory in storage-base-dir %q.\n' "$TARGET_USER" "$STORAGE_BASE" >&2
    exit 1
fi
run_as_user mkdir -- "$USER_WORK"/{home,xdg_config,xdg_data,xdg_cache,tmp,graphroot,runroot}
run_as_user mkdir -m 0700 -- "$USER_WORK/xdg_runtime"

OUTSIDE_DIR="/tmp/idmap-overlay-outside.$(random_suffix)"
run_as_user mkdir -m 0755 -- "$OUTSIDE_DIR"

create_root_owned_dir

# Succeeds once the spawned daemon accepts connections. It creates the socket with mode 0, and sets the
# final mode only after listen().
spawned_socket_is_ready() {
    local mode
    [[ -S "$SOCK_PATH" && ! -L "$SOCK_PATH" ]] &&
        mode="$(stat -c %a -- "$SOCK_PATH" 2>/dev/null)" &&
        [[ "$mode" != 0 ]]
}

# 1. Resolve or spawn idmap-overlayd.
if [[ -n "$SOCK_PATH" ]]; then
    if [[ ! -S "$SOCK_PATH" ]]; then
        printf 'ERROR: IDMAP_OVERLAY_SOCKET=%q is not an existing Unix socket.\n' "$SOCK_PATH" >&2
        exit 1
    fi
    printf '==> [1/6] Using live daemon socket: %q\n' "$SOCK_PATH"
else
    SOCK_PATH="${DAEMON_WORK}/idmap-overlayd.sock"
    printf '==> [1/6] Spawning temporary idmap-overlayd at %q (allow-root=%q)\n' "$SOCK_PATH" "$STORAGE_BASE"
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
        >"${ROOT_STAGE}/daemon.log" 2>&1 &
    SPAWNED_DAEMON_PID=$!

    for _ in $(seq 1 50); do
        if spawned_socket_is_ready || ! spawned_daemon_is_running; then
            break
        fi
        sleep 0.05
    done
    startup_error=""
    if ! spawned_daemon_is_running; then
        startup_error="exited during startup"
    elif ! spawned_socket_is_ready; then
        startup_error="did not start listening on $SOCK_PATH in time"
    fi
    if [[ -n "$startup_error" ]]; then
        echo "ERROR: spawned idmap-overlayd $startup_error. Its output was:" >&2
        cat "${ROOT_STAGE}/daemon.log" >&2 || true
        exit 1
    fi
fi

# Note backing filesystem properties (e.g. XFS grpid).
FS_INFO="$(findmnt -no FSTYPE,OPTIONS -T "$STORAGE_BASE" || true)"
HAS_GRPID=0
# findmnt has already escaped control characters in FS_INFO.
printf '    Backing filesystem for %q: %s\n' "$STORAGE_BASE" "${FS_INFO:-unknown}"
if [[ "$FS_INFO" == *"grpid"* ]]; then
    HAS_GRPID=1
    echo "    NOTE: backing XFS mount has 'grpid' enabled; new files inherit parent dir GID."
fi

# require_safe_toml_path has checked CLIENT_BIN and STORAGE_BASE, which USER_WORK starts with.
write_as_user "$STORAGE_CONF" <<EOF
[storage]
driver = "overlay"
runroot = "${USER_WORK}/runroot"
graphroot = "${USER_WORK}/graphroot"
rootless_storage_path = "${USER_WORK}/graphroot"

[storage.options]
[storage.options.overlay]
mount_program = "${CLIENT_BIN}"
EOF
printf '[engine]\n' | write_as_user "$CONTAINERS_CONF"

# Build static C probe binary + synthetic rootfs tar (network-free).
cat >"${ROOT_STAGE}/probe.c" <<'EOF'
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
cc -static -O2 -Wall -o "${ROOT_STAGE}/probe" "${ROOT_STAGE}/probe.c"

ROOTFS_STAGE="${ROOT_STAGE}/rootfs"
ROOTFS_TAR="${ROOT_STAGE}/rootfs.tar"
mkdir -p "${ROOTFS_STAGE}/wdir/opaqdir"
cp "${ROOT_STAGE}/probe" "${ROOTFS_STAGE}/probe"
printf 'root\n' >"${ROOTFS_STAGE}/rootfile"
printf 'u1000\n' >"${ROOTFS_STAGE}/u1000file"
printf 'base\n' >"${ROOTFS_STAGE}/wdir/copyup_me"
printf 'del\n' >"${ROOTFS_STAGE}/wdir/todel"
printf 'old\n' >"${ROOTFS_STAGE}/wdir/opaqdir/hidden_lower"

# Adds paths to ROOTFS_TAR with the given owner (UID and GID) and mode. These are set only in the
# archive, so that no file on the host has to be world-writable or owned by another user.
add_to_rootfs() {
    local id="$1" mode="$2"
    shift 2
    tar -C "$ROOTFS_STAGE" -rf "$ROOTFS_TAR" --no-recursion --numeric-owner \
        --owner="$id" --group="$id" --mode="$mode" -- "$@"
}
add_to_rootfs 0 0755 . ./probe
add_to_rootfs 0 0644 ./rootfile
add_to_rootfs 1000 0644 ./u1000file
add_to_rootfs 0 0777 ./wdir ./wdir/opaqdir
add_to_rootfs 0 0666 ./wdir/copyup_me ./wdir/todel ./wdir/opaqdir/hidden_lower
write_as_user "${USER_WORK}/rootfs.tar" <"$ROOTFS_TAR"

# 2. Verify podman info + import image.
echo "==> [2/6] Verifying podman info (Supports shifting == true) & importing test image"
INFO_JSON="$(run_as_user podman info --format '{{json .Store}}')"
if [[ "$INFO_JSON" != *'"Supports shifting":"true"'* ]]; then
    printf "ERROR: expected 'Supports shifting: true' in podman info, got: %q\n" "$INFO_JSON" >&2
    exit 1
fi
run_as_user podman import "${USER_WORK}/rootfs.tar" idmap-smoke:v1 >/dev/null

count_overlay_layers() {
    run_as_user podman unshare bash -c \
        'find "$1" -mindepth 1 -maxdepth 1 -type d ! -name l | wc -l' \
        _ "${USER_WORK}/graphroot/overlay"
}
LAYERS_BEFORE="$(count_overlay_layers)"
require_decimal "overlay layer count" "$LAYERS_BEFORE"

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
        printf 'ERROR: %s probe failed: %q\n' "$flag" "$OUT" >&2
        exit 1
    fi
done

LAYERS_AFTER="$(count_overlay_layers)"
require_decimal "overlay layer count" "$LAYERS_AFTER"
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
    printf 'ERROR: committed image v2 verify failed: %q\n' "$OUT_V2" >&2
    exit 1
fi
run_as_user podman save -o "${USER_WORK}/saved-v2.tar" idmap-smoke:v2
if ! run_as_user test -s "${USER_WORK}/saved-v2.tar"; then
    echo "ERROR: podman save produced empty tar" >&2
    exit 1
fi

# Verify zero stale overlay/merged mounts remain in podman's mount namespace.
STALE_MOUNTS="$(run_as_user podman unshare cat /proc/self/mountinfo | grep -F "${USER_WORK}/graphroot" | grep -E ' - overlay |/merged' || true)"
if [[ -n "$STALE_MOUNTS" ]]; then
    printf 'ERROR: stale overlay mounts remained after podman --rm: %q\n' "$STALE_MOUNTS" >&2
    exit 1
fi

# 5. Negative security checks against live daemon inside peer's pause userns (podman unshare).
printf '==> [5/6] Running negative security checks against daemon (%q)\n' "$SOCK_PATH"
SEC_TMP="${USER_WORK}/sec_layer"
SEC_MNT="${USER_WORK}/sec_mnt"
run_as_user mkdir -- "$SEC_TMP" "$SEC_MNT"

expect_eperm() {
    local label="$1"
    local opts="$2"
    local err
    set +e
    err="$(run_as_user podman unshare "$CLIENT_BIN" -o "$opts" "$SEC_MNT" 2>&1)"
    local rc=$?
    set -e
    if [[ "$rc" -ne 1 || "$err" != *"daemon rejected mount request (errno 1)"* ]]; then
        printf "ERROR: negative check '%s' expected exit 1 + errno 1 (EPERM), got rc=%s err=%q\n" "$label" "$rc" "$err" >&2
        exit 1
    fi
    echo "    PASS (rejected EPERM): ${label}"
}

expect_eperm "forged out-of-range uidmapping" \
    "lowerdir=${SEC_TMP},ro,uidmapping=:0:4000000000:1,gidmapping=:0:0:1"
# Before it contacts the daemon, the client marks this layer as normalized on its parent directory.
ROOT_OWNED_MARKER="user.idmap-overlay.wh-v1.$(printf '%x' "$(stat -c %i -- "$ROOT_OWNED_DIR")")"
expect_eperm "unauthorized root-owned (0:0) dir" \
    "lowerdir=${ROOT_OWNED_DIR},ro,uidmapping=:0:0:1,gidmapping=:0:0:1"
if [[ "$OUTSIDE_DIR" != "${STORAGE_BASE}"/* ]]; then
    expect_eperm "peer-owned dir outside --allow-root" \
        "lowerdir=${OUTSIDE_DIR},ro,uidmapping=:0:0:1,gidmapping=:0:0:1"
fi

# 6. Stalled client timeout check (when using our spawned smoke daemon with short 1s/1.5s timeouts).
if [[ -n "$SPAWNED_DAEMON_PID" ]]; then
    echo "==> [6/6] Verifying stalled-client watchdog recovery"
    cat >"${ROOT_STAGE}/stalled.c" <<'EOF'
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
    cc -O2 -Wall -o "${ROOT_STAGE}/stalled" "${ROOT_STAGE}/stalled.c"
    # The user cannot enter ROOT_STAGE, so give them a copy that they can run but not change.
    install -m 0755 "${ROOT_STAGE}/stalled" "${DAEMON_WORK}/stalled"
    run_as_user "${DAEMON_WORK}/stalled" "$SOCK_PATH"
    OUT_AFTER="$(run_as_user podman run --network=none --rm --userns=keep-id idmap-smoke:v2 /probe verify)"
    if [[ "$OUT_AFTER" != *"SMOKE_PROBE_OK"* ]]; then
        printf 'ERROR: mount after stalled-client timeout failed: %q\n' "$OUT_AFTER" >&2
        exit 1
    fi
else
    echo "==> [6/6] Skipping stalled-client watchdog check against live systemd daemon (avoids waiting 10s)"
fi

printf 'ALL ROOT SMOKE CHECKS PASSED for user %q under %q.\n' "$TARGET_USER" "$STORAGE_BASE"
