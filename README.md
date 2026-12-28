# idmap-overlay

Native kernel `overlayfs` + `MOUNT_ATTR_IDMAP` helper for rootless Podman (`--userns=keep-id`, `--userns=keep-id:uid=...,gid=...`, and default rootless mode) on Linux 6.12+ without `fuse-overlayfs` and without `chown`ing duplicate image layers.

## Why This Exists

Rootless Podman falls back to copying and `chown`ing entire image layers whenever `--userns=keep-id` is used with native kernel `overlayfs`, because the Linux kernel requires `CAP_SYS_ADMIN` in the backing filesystem's `sb->s_user_ns` (`init_user_ns` for host XFS/ext4/btrfs) to attach an ID-mapped mount (`MOUNT_ATTR_IDMAP`). A `setuid` binary cannot bridge this gap because Podman executes `mount_program` inside an unprivileged user namespace.

`idmap-overlay` solves this cleanly with two tiny Rust binaries:

- **`idmap-overlay-client`** (configured as Podman's `mount_program`):
  - **Zero-IPC fast path** for default rootless containers (no `uidmapping`/`gidmapping`): mounts native kernel `overlayfs` directly via `fsopen`/`fsconfig`/`fsmount`/`move_mount` without contacting the daemon.
  - **Idmapped path** for `--userns=keep-id` / `--userns=keep-id:uid=...,gid=...`: canonicalizes Podman's `l/<SHORTID>` symlinks, opens layer directory FDs, requests a detached idmapped `overlayfs` mount FD from `idmap-overlayd` over `AF_UNIX` `SOCK_SEQPACKET`, and attaches it via `move_mount`.
  - **Lazy one-time AUFS whiteout normalization**: converts Podman's AUFS `.wh.<name>` / `.wh..wh..opq` lower-layer whiteouts to native kernel `char 0,0` nodes and `user.overlay.opaque="y"` xattrs once per layer, and records completion in a `user.idmap-overlay.wh-v1.<inode>` xattr on the parent of the layer's `diff/` directory, which image contents cannot set.
    - Upgrading needs no action: each existing layer is scanned once more on its next mount, which also removes the old marker xattr from `diff/`.
    - The marker is tied to the creation time of `diff/`, or to its `ctime` if the filesystem does not report creation times (`STATX_BTIME`). In the `ctime` case, a layer directory that you delete and recreate outside Podman could be skipped by mistake, but only if it gets the same inode number within the same clock tick (a few milliseconds).
- **`idmap-overlayd`** (privileged systemd socket-activated daemon):
  - Authenticates each peer via `SO_PEERCRED` + `SO_PEERPIDFD`, verifies every layer FD is owned by UIDs/GIDs authorized in `/etc/subuid` & `/etc/subgid` under `--allow-root`, composes a strictly bounded throwaway mapping user namespace (`U_map`), attaches `MOUNT_ATTR_IDMAP`, drops irreversibly into the peer's pause user namespace (`U1`) inside a disposable forked worker, mounts native kernel `overlayfs` (`userxattr`), and returns only the detached `ovl_mntfd` over `SCM_RIGHTS`.

## Requirements

- Linux kernel **6.12+** (tested on Debian 13 `6.12.122+deb13-amd64`) with a backing filesystem supporting `MOUNT_ATTR_IDMAP` and `user.*` xattrs: `ext4`, `xfs`, `btrfs`, `tmpfs`, or `zfs` (OpenZFS 2.2 or later, with `xattr=sa` recommended). `idmap-overlayd` rejects layers on any other filesystem, including FUSE filesystems, with `EPERM`. It also exits with code `2` at startup if any `--allow-root` directory is itself on another filesystem (see [below](#authorizing-custom-storage-roots---allow-root)).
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
sudo install -D -m 0644 systemd/idmap-overlayd.sysusers /etc/sysusers.d/idmap-overlayd.conf

# Create the idmap-overlay group. The socket unit cannot start without it.
sudo systemd-sysusers idmap-overlayd.conf

sudo systemctl daemon-reload
sudo systemctl enable --now idmap-overlayd.socket
```

If you are upgrading and `idmap-overlayd.socket` is already running, restart it so that the new socket permissions (`0660`) and `Backlog=64` take effect:

```bash
sudo systemctl stop idmap-overlayd.service idmap-overlayd.socket
sudo systemctl start idmap-overlayd.socket
```

Two older configurations now make `idmap-overlayd` exit with code `2` at startup:

- **No `CAP_KILL`**: a daemon running as root now needs this capability. Install the new `idmap-overlayd.service` together with the new binary, and make sure that any drop-in that resets `CapabilityBoundingSet=` includes `CAP_KILL`.
- **`--socket` together with systemd socket activation**: older versions ignored `--socket` in this case. Remove it from any drop-in for `idmap-overlayd.service`.

### Granting Users Access (`idmap-overlay` Group)

The socket `/run/idmap-overlayd.sock` is `0660` and owned by `root:idmap-overlay`, so only members of the `idmap-overlay` group (and `root`) can connect. Add each user who runs containers with `--userns=keep-id`:

```bash
sudo usermod -aG idmap-overlay <user>
```

Only add users you trust: any member can occupy the daemon's worker slots and so delay or block mounts for the other members, because there is no per-user limit.

Processes that are already running do not get the new group. This includes the user's login sessions and their systemd user manager (`user@<uid>.service`), which starts Podman user services and Quadlets and can outlive a logout. Restart both by rebooting or running the following command, which **kills all of the user's processes, including running containers**:

```bash
sudo loginctl terminate-user <user>
```

After logging in again, `id -nG` must list `idmap-overlay`. Containers in the default rootless mode do not use the daemon and need no group membership.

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

> **Note:** `--priv-mp` (default `/run/idmap-overlayd/mp`) and every ancestor directory up to `/` must have world traversal bits (`0111`, e.g. `0755`), or `idmap-overlayd` refuses to start. This is a conservative startup check: workers enter `--priv-mp` and make it their root (`pivot_root`) before they join the peer's pause user namespace, so they do not depend on these bits.

> **Note:** Every `--allow-root` directory must be on a supported filesystem (see [Requirements](#requirements)). If any of them is not, `idmap-overlayd` exits with code `2` at startup and serves none of them. For example, the default unit cannot start on a host where `/home` is an indirect `autofs` mount. Do not keep container storage under `/usr`, `/boot`, `/efi`, or `/etc`, because the unit makes them read-only for the daemon (`ProtectSystem=full`).

> **Note:** Without systemd socket activation, `--socket <PATH>` makes the daemon create the socket itself. The socket then gets the daemon's own group and mode `0660` (change the mode with `--socket-mode`). Its directory must be owned by the daemon's user and must not be writable by group or others, even if it is sticky, so `--socket /tmp/x.sock` is refused.

> **Note:** The service runs without `CAP_DAC_OVERRIDE`, which the daemon is not known to need. If mounts fail with permission errors that you suspect are caused by this, restore it by adding `CapabilityBoundingSet=CAP_DAC_OVERRIDE` under `[Service]` in the drop-in. This line adds to the unit's capabilities and does not replace them.

### Hosts with Network-Based User Lookup (NIS, LDAP)

The service has no network access (`PrivateNetwork=yes`) and can only open `AF_UNIX` sockets (`RestrictAddressFamilies=AF_UNIX`). This matters only for looking up the caller's user name through the `passwd` sources in `/etc/nsswitch.conf`. Sources that use `/etc/passwd` or a local socket, such as `nscd` and `sssd`, work as they are. If a source connects to the network directly from the calling process, requests from users known only to that source can be rejected. In that case, add this drop-in with `sudo systemctl edit idmap-overlayd.service`, then restart the service:

```ini
[Service]
PrivateNetwork=no
RestrictAddressFamilies=AF_INET AF_INET6
```

`AF_UNIX` stays allowed, because the second line adds to the unit's list. Subordinate IDs are still read only from local files (see [Known Limitations](#known-limitations--scope)).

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
- `IDMAP_OVERLAY_SOCKET` — override the default daemon socket path (`/run/idmap-overlayd.sock`).
  - It must be a non-empty absolute path that ends in a file name. Otherwise the client exits with code `2`.
  - The socket must not be a symlink. Its directory must be owned by you or `root` and must not be writable by group or others, even if it is sticky, so sockets directly in `/tmp` are refused. The directories above it must also be safe from changes by other users.
  - It is silently ignored if the client runs in secure-execution mode (`AT_SECURE`, for example as a set-user-ID program).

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

# Or test against the live systemd socket-activated daemon (the user must be in the idmap-overlay group):
sudo IDMAP_OVERLAY_SOCKET=/run/idmap-overlayd.sock ./scripts/root_smoke_test.sh <username> [storage-base-dir]
```

`storage-base-dir` (default: the user's home directory) must be writable by `<username>`. When the script spawns its own daemon, `/tmp` must not be mounted `noexec`, because the watchdog check runs a program from there.

## Known Limitations & Scope

- **Idmapped bind mounts (`-v /host/path:/ctr/path:idmap`) are not solved**: `idmap-overlay` only mounts the container's `overlayfs` rootfs via `containers/storage`'s `mount_program` hook. Bind-mount `:idmap` is executed by the OCI runtime (`crun`), which still hits the kernel's rootless `EPERM` gate on host filesystems. In practice, `--userns=keep-id` / `--userns=keep-id:uid=X,gid=Y` already aligns your host UID with the container user for plain `-v` bind mounts (and default rootless mode maps your host UID to container `0`), so `:idmap` is only missed if you need two different container-UID views of the same host UID inside one container.
- **`--userns=auto` and custom `--uidmap`/`--gidmap` that exclude host UID (pause UID `0`)**: Although `idmap-overlayd` itself mounts such mappings RW via `PR_SET_KEEPCAPS`, Podman's `libpod` (`makePlatformMtabLink` / rootfs setup) creates `/etc` and `/etc/mtab` as pause UID `0` *before* calling `fchownat` to container root. Because kernel `MOUNT_ATTR_IDMAP` is strictly bijective and pause UID `0` is absent from `U_map`'s codomain, those setup syscalls fail with `EOVERFLOW` (`value too large for defined data type`). `--userns=keep-id`, `--userns=keep-id:uid=X,gid=Y`, and default rootless mode always include or bypass pause UID `0` and are unaffected.
- **Custom `--root` paths outside `--allow-root`**: Idmapped mounts whose storage lies outside the daemon's configured `--allow-root` prefixes (e.g. `podman --root /tmp/...`) are rejected with `EPERM` (and systemd's `PrivateTmp=yes` isolates `/tmp`). Add extra `--allow-root` flags (and `PrivateTmp=no` for `/tmp`) in a systemd drop-in if needed.
- **Subordinate IDs come only from local files**: `idmap-overlayd` reads `/etc/subuid` and `/etc/subgid`, not remote sources such as `sssd`. It rejects every request (`EPERM`) if `/etc/nsswitch.conf` has a `subid:` line whose first source is not `files`, or if that file is malformed. A missing file or `subid:` line means `files`. To use local files whatever `nsswitch.conf` says, pass both `--subuid` and `--subgid`, which may name the default paths. `/etc/subuid`, `/etc/subgid`, and `/etc/nsswitch.conf` may each be at most 1 MiB.
- **`fs.suid_dumpable` must be `0` or `2`**: `idmap-overlayd` refuses to start, and rejects every request with `EPERM`, if this sysctl has any other value. With `1`, a caller could trace a worker while it changes credentials.
- **`noexec` and `nosymfollow` storage**: if any layer is on a mount with one of these flags, the idmapped overlay gets the flag too. On `noexec` storage, binaries in the image therefore cannot be executed by default. This only preserves the default and is not a security boundary: a caller with `CAP_SYS_ADMIN` in its pause user namespace can clear both flags with `mount -o remount,bind,exec,symfollow`.
- **Shared / read-only `additionalimagestores`**: Root-owned or cross-filesystem (`st_dev`) additional image stores are rejected fail-closed (`EPERM`), since `idmap-overlayd` requires all layers to live on one filesystem under `--allow-root` and be owned by the caller's authorized UID/subuid range.
- **Unsupported `overlay` mount options & SELinux `context=`**: `idmap-overlay-client` fails closed (exit `2`) on `metacopy=on`, `force_mask` (`xattr_permissions=2`), `use_composefs`, or SELinux `context=` labels. AppArmor hosts (Debian/Ubuntu) do not pass `context=`; SELinux-enforcing hosts require `--security-opt label=disable` unless `context=` pass-through is added.
- **Do not expose the daemon socket to untrusted sandboxes**: do not bind-mount `/run/idmap-overlayd.sock` into a sandbox whose processes you do not trust. The daemon checks the caller's capabilities and mount namespace (including that no mount hides part of the layers), but these checks are defense in depth, not a sandbox boundary. In particular, on Linux 6.12 an `overlayfs` mount that a sandbox uses to hide a directory *next to* the requested layers is not detected, because the mounts of other running containers look the same.
- **Ownership check of the daemon socket's directory**: inside the rootless user namespace, the kernel shows every unmapped host user, including host `root`, as the same overflow UID (usually `65534`). `idmap-overlay-client` must accept that UID, because it is how the owner of `/run` appears. It therefore cannot detect that `IDMAP_OVERLAY_SOCKET` points into a directory owned by another host user instead of `root`. Directories writable by group or others (such as `/tmp`) and symlinks to sockets are still refused.
- **Mounts inside or above container storage**: a request is rejected with `EPERM` if a mount could hide files that the container would then see. In the daemon's mount namespace, the common parent directory of the layers may itself be a mount point (such as a ZFS dataset for the store), but nothing may be mounted on top of that filesystem or anywhere inside the directory. In the caller's, nothing may be mounted on or inside that directory except the mounts that the layers themselves are on and `overlayfs` mounts next to the layers (other running containers). An `autofs` mount (such as a systemd automount unit) between `--allow-root` and that directory is also rejected, even if an allowed filesystem is mounted on top of it, because the `autofs` mount is still there underneath.
- **Stalled FUSE filesystems**: layers on FUSE are rejected without accessing them, but if a caller passes a file descriptor that was not opened with `O_PATH`, merely closing it (`FUSE_FLUSH`, or writeback on release) can block that worker until the FUSE server responds. A caller can occupy worker slots this way.
- **Layer, extent, and path limits**: Maximum `128` lower layers (`MAX_LOWERS`), maximum `340` userns map extents (Linux kernel limit), and fail-closed rejection of `\`, `,`, `:`, and ASCII control characters in `graphroot`, `--allow-root`, and `--priv-mp` paths. `--allow-root` and `--priv-mp` also must not be `/`.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — deep technical reference covering the Podman `mount_program` contract, UID/GID domain composition math, the Linux 6.12 `A_setns` + `PR_SET_KEEPCAPS` syscall sequence, AUFS-to-native whiteout normalization, supervisor/security model, and filesystem notes.
- [docs/KERNEL_EVOLUTION.md](docs/KERNEL_EVOLUTION.md) — upgrade roadmap for Linux 6.13+ (`overlayfs` `FSCONFIG_SET_FD`), Linux 6.15+ (`OPEN_TREE_NAMESPACE` / `systemd-mountfsd`), and eventual retirement once the kernel supports unprivileged `MOUNT_ATTR_IDMAP`.
