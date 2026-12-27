# idmap-overlay

Native kernel `overlayfs` + `MOUNT_ATTR_IDMAP` helper for rootless Podman (`--userns=keep-id`, `--userns=keep-id:uid=...,gid=...`, `--userns=auto`) on Linux 6.12+ without `fuse-overlayfs` and without `chown`ing duplicate image layers.

## Why This Exists

Rootless Podman falls back to copying and `chown`ing entire image layers whenever `--userns=keep-id` or `--userns=auto` is used with native kernel `overlayfs`, because the Linux kernel requires `CAP_SYS_ADMIN` in the backing filesystem's `sb->s_user_ns` (`init_user_ns` for host XFS/ext4/btrfs) to attach an ID-mapped mount (`MOUNT_ATTR_IDMAP`). A `setuid` binary cannot bridge this gap because Podman executes `mount_program` inside an unprivileged user namespace.

`idmap-overlay` solves this cleanly with two tiny Rust binaries:

- **`idmap-overlay-client`** (configured as Podman's `mount_program`):
  - **Zero-IPC fast path** for default rootless containers (no `uidmapping`/`gidmapping`): mounts native kernel `overlayfs` directly via `fsopen`/`fsconfig`/`fsmount`/`move_mount` without contacting the daemon.
  - **Idmapped path** for `--userns=keep-id` / `--userns=auto`: canonicalizes Podman's `l/<SHORTID>` symlinks, opens layer directory FDs, requests a detached idmapped `overlayfs` mount FD from `idmap-overlayd` over `AF_UNIX` `SOCK_SEQPACKET`, and attaches it via `move_mount`.
  - **Lazy one-time AUFS whiteout normalization**: converts Podman's AUFS `.wh.<name>` / `.wh..wh..opq` lower-layer whiteouts to native kernel `char 0,0` nodes and `user.overlay.opaque="y"` xattrs once per layer, caching completion in `user.idmap-overlay.wh-v1="1"`.
- **`idmap-overlayd`** (privileged systemd socket-activated daemon):
  - Authenticates each peer via `SO_PEERCRED` + `SO_PEERPIDFD`, verifies every layer FD is owned by UIDs/GIDs authorized in `/etc/subuid` & `/etc/subgid` under `--allow-root`, composes a strictly bounded throwaway mapping user namespace (`U_map`), attaches `MOUNT_ATTR_IDMAP`, drops irreversibly into the peer's pause user namespace (`U1`) inside a disposable forked worker, mounts native kernel `overlayfs` (`userxattr`), and returns only the detached `ovl_mntfd` over `SCM_RIGHTS`.

## Requirements

- Linux kernel **6.12+** (tested on Debian 13 `6.12.122+deb13-amd64`) with a backing filesystem supporting `MOUNT_ATTR_IDMAP` (`xfs`, `ext4`, `btrfs`, `tmpfs`) and `user.*` xattrs.
- Rootless Podman **5.x** (tested on Podman 5.4.2) with `newuidmap`/`newgidmap` and `fusermount3` (used by Podman to unmount `mount_program` mounts).
- Rust toolchain (**1.85+** / edition 2024).

## Build & Install

```bash
cargo build --release --workspace

sudo install -m 0755 target/release/idmap-overlayd /usr/local/bin/idmap-overlayd
sudo install -m 0755 target/release/idmap-overlay-client /usr/local/bin/idmap-overlay-client
sudo install -D -m 0644 docs/ARCHITECTURE.md /usr/local/share/doc/idmap-overlay/ARCHITECTURE.md
sudo install -D -m 0644 docs/KERNEL_EVOLUTION.md /usr/local/share/doc/idmap-overlay/KERNEL_EVOLUTION.md
sudo install -m 0644 systemd/idmap-overlayd.socket /etc/systemd/system/idmap-overlayd.socket
sudo install -m 0644 systemd/idmap-overlayd.service /etc/systemd/system/idmap-overlayd.service

sudo systemctl daemon-reload
sudo systemctl enable --now idmap-overlayd.socket
```

### Authorizing Custom Storage Roots (`--allow-root`)

By default `systemd/idmap-overlayd.service` authorizes `--allow-root /home`. If users store Podman graphroots under another base directory (such as `/ext/home` or `/var/home`), add a systemd drop-in:

```bash
sudo systemctl edit idmap-overlayd.service
```

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/idmap-overlayd --priv-mp /run/idmap-overlayd/mp --allow-root /home --allow-root /ext/home
```

Then reload and restart:

```bash
sudo systemctl daemon-reload
sudo systemctl restart idmap-overlayd.service
```

> **Note:** `--priv-mp` (default `/run/idmap-overlayd/mp`) and every ancestor directory up to `/` must have world traversal bits (`0111`, e.g. `0755`) so workers can traverse `--priv-mp` after dropping into the peer's pause user namespace. `idmap-overlayd` validates this at startup and fails fast otherwise.

## Configure Rootless Podman

In `~/.config/containers/storage.conf`:

```toml
[storage]
driver = "overlay"

[storage.options]
[storage.options.overlay]
mount_program = "/usr/local/bin/idmap-overlay-client"
```

Verify that Podman sees shifting support:

```bash
podman info --format '{{json .Store.GraphStatus}}'
# Expect: "Supports shifting":"true"
```

Optional environment variable for `idmap-overlay-client`:
- `IDMAP_OVERLAY_SOCKET` — override the default daemon socket path (`/run/idmap-overlayd.sock`). Must be non-empty when set.

## Running Tests

### Unprivileged Unit, Seam, Namespace E2E & Podman Contract Tests

No root privileges are required for the Cargo test suite (the 3-level namespace E2E test runs inside an isolated `U0/tmpfs -> U1 -> U2` user namespace using `newuidmap`/`newgidmap`, and the Podman contract test uses an isolated temporary `HOME`/`graphroot`):

```bash
cargo test --workspace
```

### Real-Root Host Smoke Test

To verify the full stack against the real host kernel, host filesystem, and rootless Podman for a specific non-root user (without touching that user's real `~/.config/containers` or `~/.local/share/containers`):

```bash
# Spawns an isolated temporary idmap-overlayd for the smoke test:
sudo ./scripts/root_smoke_test.sh <username> [storage-base-dir]

# Or test against the live systemd socket-activated daemon:
sudo IDMAP_OVERLAY_SOCKET=/run/idmap-overlayd.sock ./scripts/root_smoke_test.sh <username> [storage-base-dir]
```

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — deep technical reference covering the Podman `mount_program` contract, UID/GID domain composition math, the Linux 6.12 `A_setns` + `PR_SET_KEEPCAPS` syscall sequence, AUFS-to-native whiteout normalization, supervisor/security model, and filesystem notes.
- [docs/KERNEL_EVOLUTION.md](docs/KERNEL_EVOLUTION.md) — upgrade roadmap for Linux 6.13+ (`overlayfs` `FSCONFIG_SET_FD`), Linux 6.15+ (`OPEN_TREE_NAMESPACE` / `systemd-mountfsd`), and eventual retirement once the kernel supports unprivileged `MOUNT_ATTR_IDMAP`.
