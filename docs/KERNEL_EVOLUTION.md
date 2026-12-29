# Kernel Evolution & Future Retirement Guide

`idmap-overlay` is intentionally architected around narrow, swappable seams so it can adopt cleaner Linux kernel primitives as distributions upgrade beyond Linux 6.12 — and be retired cleanly once upstream kernels and `containers/storage` support unprivileged `MOUNT_ATTR_IDMAP` natively.

---

## 1. Existing Backend Seam (`LayerConfigBackend`)

All Linux 6.12-specific `overlayfs` mount-configuration mechanics are isolated behind a single `#![forbid(unsafe_code)]` trait in `crates/idmap-overlay/src/backend/mod.rs`:

```rust
pub struct WorkerPauseCreds {
    pub uid: PauseUid,
    pub gid: PauseGid,
    pub caps_mask: u64,
}

pub trait LayerConfigBackend {
    fn configure_and_mount(
        &self,
        idmap_tfd: OwnedFd,
        peer_uns_fd: OwnedFd,
        worker_creds: WorkerPauseCreds,
        layers: &ValidatedRelativeLayers,
        propagated_flags: PropagatedMountFlags,
    ) -> Result<OwnedFd, MountError>;
}
```

Everything upstream of this trait — peer authentication (`SO_PEERCRED` + `SO_PEERPIDFD`), `/etc/sub{u,g}id` authorization, piecewise-linear ID composition (`crates/core`), `allow_root_fd` + `openat2` confinement, throwaway `U_map` creation, `open_tree` + `mount_setattr(MOUNT_ATTR_IDMAP)`, the `poll()` + `SignalFd` supervisor, and the `SOCK_SEQPACKET` wire protocol — is completely independent of how `overlayfs` receives its layer paths or descriptors.

Currently, `PrivMount612` (`crates/idmap-overlay/src/backend/priv_mount_612.rs`) is the sole implementation.

---

## 2. Horizon 1 — Linux 6.13+ (`overlayfs` `FSCONFIG_SET_FD`)

Linux **6.13** added `FSCONFIG_SET_FD` support for `overlayfs` layer parameters (`lowerdir+`, `upperdir`, `workdir`). This enables a new `Fd613` backend (`crates/idmap-overlay/src/backend/fd_613.rs`) in two distinct stages:

### Stage A — Guaranteed Hardening (Keep `--priv-mp`, Eliminate `kern_path()` `LOOKUP_FOLLOW`)

Even keeping the temporary `--priv-mp` attachment from `PrivMount612`:

1. Keep steps 1–4 of `PrivMount612::configure_and_mount`:
   - `unshare(CLONE_NEWNS)` + `mount("/", MS_REC | MS_PRIVATE)`
   - Open and verify `priv_mp` as `mp_fd`, then `move_mount(&idmap_tfd, "", &mp_fd, "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH)` + drop `idmap_tfd` and `mp_fd`
   - `chdir(priv_mp)` + `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` + `chdir("/")`, which makes the idmapped tree the worker's `/`
   - Irreversible drop into `U1` (`PR_SET_DUMPABLE=0`, `setgroups(0, NULL)`, `setns(CLONE_NEWUSER)`, `PR_SET_KEEPCAPS=1`, `setresgid`/`setresuid`, `capset`, `PR_SET_KEEPCAPS=0`, second `unshare(CLONE_NEWNS)`, with `PR_SET_DUMPABLE=0` repeated after each of `setns`, `setresgid` and `setresuid`).
2. **After** dropping into `U1`, open `/` as `tree_fd` (`O_PATH | O_DIRECTORY | O_CLOEXEC`), which is now the root of the idmapped tree, and open each layer relative to `tree_fd` using `openat2` with `O_RDONLY | O_DIRECTORY | O_CLOEXEC` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV` (confirm empirically whether Linux 6.13+ also permits `O_PATH` for `FSCONFIG_SET_FD`, or requires `O_RDONLY | O_DIRECTORY`).
3. Pass each opened layer FD via `fsconfig_set_fd(&fsfd, "lowerdir+" | "upperdir" | "workdir", &layer_fd)` instead of `fsconfig_set_string`.
4. **Why Stage A is guaranteed to work & valuable**:
   - Eliminates `kern_path()` `LOOKUP_FOLLOW` symlink-following inside `ovl_parse_param` completely (every layer is resolved with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`).
   - Because layer FDs are opened **after** `setns(U1)` + `setresuid`/`setresgid`, `file->f_cred` is unprivileged `U1` (never `init_user_ns` root), avoiding any credential mismatch or privilege leak.

### Stage B — Optional Retirement of `--priv-mp` & First `unshare(CLONE_NEWNS)` (Empirically Gated!)

In theory, opening layer FDs directly from the detached `idmap_tfd` via `openat2(&idmap_tfd, &rel, ...)` *after* `setns(U1)` could remove `--priv-mp`, `move_mount(..., priv_mp)`, `pivot_root`, and the first `unshare(CLONE_NEWNS)` altogether.

**Gate before implementing Stage B:** Do **not** assume Stage B works without running an empirical kernel probe on the target 6.13+ kernel! Specifically, verify two kernel invariants in `fs/overlayfs/super.c` (`ovl_fill_super` -> `clone_private_mount` / `check_mnt`):
1. Does `ovl_fill_super()` inside `U1` accept `FSCONFIG_SET_FD` descriptors opened via `openat2(&idmap_tfd, ...)` when `idmap_tfd` is still **detached** (`mnt_ns == NULL`) and was created in `init_user_ns` before `setns(U1)`?
2. Does `fsconfig(FSCONFIG_SET_FD)` accept `O_PATH` FDs or strictly require `O_RDONLY | O_DIRECTORY` FDs?

### Implementation & Rollout Checklist for `backend/fd_613.rs`

1. Add a safe `fsconfig_set_fd(fsfd: impl AsFd, key: &str, fd: impl AsFd)` wrapper in `crates/idmap-overlay/src/sys/mount.rs` (backing onto `rustix::mount::fsconfig_set_fd`).
2. Add `crates/idmap-overlay/src/backend/fd_613.rs` (`#![forbid(unsafe_code)]`) implementing `LayerConfigBackend`.
3. Add a startup feature probe (create a throwaway `fsopen("overlay")` + test `fsconfig_set_fd` on an empty `O_TMPFILE`/temp dir or inspect `EINVAL` vs `EBADF`) and an optional `--backend=auto|priv-mount-612|fd-613` flag in `DaemonConfig` (`crates/idmap-overlay/src/daemon/mod.rs`).
4. Run the full unprivileged 3-level test suite (`cargo test --workspace`) and host smoke test (`sudo ./scripts/root_smoke_test.sh <user>`) on Linux 6.13+ verifying all `namespace_e2e` scenarios and `podman_contract` pass with `--backend=fd-613`.

---

## 3. Horizon 2 — Linux 6.15+ (`OPEN_TREE_NAMESPACE`) & `systemd-mountfsd`

### Kernel & Systemd Trajectory

- **Linux 6.15+ (`OPEN_TREE_NAMESPACE`)**: Allows cloning a mount tree directly into a new anonymous mount namespace in a single syscall, reducing mount-namespace boilerplate when preparing isolated backing trees.
- **`systemd-mountfsd` (systemd 257+)**: Systemd already ships a privileged Varlink helper daemon (`systemd-mountfsd`) that creates ID-mapped mounts for unprivileged users (initially targeting loopback disk images / DDIs). As `systemd-mountfsd` expands to support directory bind/idmap trees and `overlayfs` composition, it represents the natural upstream standardization of the `idmap-overlayd` pattern.

### Upstream `containers/storage` Opportunities

Two upstream improvements in `containers/storage` would directly simplify or shrink `idmap-overlay`:
1. **Native whiteout-format option**: Allowing `storage.conf` (or a `mount_program` capability flag) to keep `OverlayWhiteoutFormat` (`char 0,0` + `user.overlay.opaque`) instead of hardcoding `AUFSWhiteoutFormat` whenever `mount_program != ""` would allow retiring `crates/idmap-overlay/src/client/whiteout.rs`.
2. **Native Varlink / helper protocol**: If `containers/storage` adds a built-in client for `systemd-mountfsd` (or an equivalent host idmap daemon), `idmap-overlayd` and `idmap-overlay-client` can be replaced with distro-maintained components.

---

## 4. Horizon 3 — Unprivileged Kernel `MOUNT_ATTR_IDMAP` (Retirement Criteria & Migration)

`idmap-overlay` is a bridge until the Linux kernel allows an unprivileged user namespace (`U1`) to create an ID-mapped mount over backing directories owned by UIDs/GIDs mapped into `U1` (without requiring `CAP_SYS_ADMIN` in `sb->s_user_ns`), and `containers/storage` uses that directly.

### How to Test Whether a Future Kernel + Podman Can Retire `idmap-overlay`

Run these checks on a fresh temporary storage directory **without** `mount_program`:

```bash
TMP_ROOT="$(mktemp -d "${HOME}/.idmap-retire-check.XXXXXX")"
cat >"${TMP_ROOT}/storage.conf" <<EOF
[storage]
driver = "overlay"
runroot = "${TMP_ROOT}/runroot"
graphroot = "${TMP_ROOT}/graphroot"
rootless_storage_path = "${TMP_ROOT}/graphroot"
EOF

# 1. Check whether stock native overlayfs reports shifting support without mount_program:
CONTAINERS_STORAGE_CONF="${TMP_ROOT}/storage.conf" \
  podman info --format '{{json .Store.GraphStatus}}'
# Retirement criterion 1: "Supports shifting":"true" AND "Native Overlay Diff":"true"

# 2. Pull a test image first so the base pull is excluded from the layer-count delta,
#    then run --userns=keep-id and --userns=auto and verify ZERO chowned duplicate layers:
CONTAINERS_STORAGE_CONF="${TMP_ROOT}/storage.conf" podman pull alpine

BEFORE="$(CONTAINERS_STORAGE_CONF="${TMP_ROOT}/storage.conf" podman unshare \
  sh -c "find '${TMP_ROOT}/graphroot/overlay' -mindepth 1 -maxdepth 1 -type d ! -name l | wc -l")"

CONTAINERS_STORAGE_CONF="${TMP_ROOT}/storage.conf" \
  podman run --rm --userns=keep-id alpine id
CONTAINERS_STORAGE_CONF="${TMP_ROOT}/storage.conf" \
  podman run --rm --userns=auto alpine id

AFTER="$(CONTAINERS_STORAGE_CONF="${TMP_ROOT}/storage.conf" podman unshare \
  sh -c "find '${TMP_ROOT}/graphroot/overlay' -mindepth 1 -maxdepth 1 -type d ! -name l | wc -l")"
echo "overlay layers before=${BEFORE} after=${AFTER}"
# Retirement criterion 2: BEFORE == AFTER (no chowned duplicate layers)
```

### Clean Teardown & Migration Checklist

Because `client/whiteout.rs` normalizes lower layers into **native kernel `overlayfs`** format (`char 0,0` whiteouts + `user.overlay.opaque="y"`), existing Podman layers remain directly compatible with stock native kernel `overlayfs` when you remove `idmap-overlay`:

1. Remove `mount_program = "/usr/local/bin/idmap-overlay-client"` from `~/.config/containers/storage.conf`.
2. Stop and disable the systemd units:
   ```bash
   sudo systemctl disable --now idmap-overlayd.socket idmap-overlayd.service
   sudo rm -f /etc/systemd/system/idmap-overlayd.socket /etc/systemd/system/idmap-overlayd.service
   sudo rm -rf /etc/systemd/system/idmap-overlayd.service.d
   sudo systemctl daemon-reload
   ```
3. Remove the `idmap-overlay` group. Delete its `sysusers.d` file first, or `systemd-sysusers` recreates the group at the next boot:
   ```bash
   sudo rm -f /etc/sysusers.d/idmap-overlayd.conf
   sudo groupdel idmap-overlay
   ```
4. Remove the installed binaries and documentation:
   ```bash
   sudo rm -f /usr/local/bin/idmap-overlayd /usr/local/bin/idmap-overlay-client
   sudo rm -rf /usr/local/share/doc/idmap-overlay
   ```
5. (Optional) Existing `user.idmap-overlay.wh-v1.<inode>` xattrs on the parent directories of layer roots (and `user.idmap-overlay.wh-v1` on layer roots last mounted by an older version) are benign `user.*` xattrs ignored by `overlayfs` and `containers/storage` and disappear naturally as old image layers are pruned.
