# idmap-overlay Architecture

This document is the technical reference for `idmap-overlay`: why rootless Podman cannot natively attach `MOUNT_ATTR_IDMAP` mounts on Linux 6.12, how the `A_setns` + `PR_SET_KEEPCAPS` worker pipeline constructs an unprivileged `U1`-owned kernel `overlayfs` over a root-created idmapped backing tree, how AUFS-to-native whiteout normalization bridges `containers/storage`, and how the supervisor, protocol, and Rust crate boundaries enforce security invariants.

---

## 1. Problem Statement

### Why Rootless Podman Falls Back to `chown`

When running rootless Podman with `--userns=keep-id`, `--userns=keep-id:uid=...,gid=...`, or `--userns=auto`, container UIDs/GIDs differ from the UIDs/GIDs stored on disk in `<graphroot>/overlay/<layer>/diff`.

Ideally, `overlayfs` would mount those layers through an ID-mapped mount (`mount_setattr(MOUNT_ATTR_IDMAP)`), shifting ownership in the VFS at zero disk and I/O cost. However, on Linux 6.12, `mount_setattr(MOUNT_ATTR_IDMAP)` requires **`CAP_SYS_ADMIN` in the backing filesystem's `sb->s_user_ns`** (`fs/namespace.c: can_idmap_mount()`). For host filesystems (`xfs`, `ext4`, `btrfs`), `sb->s_user_ns` is always `init_user_ns`.

Because rootless Podman runs inside an unprivileged pause user namespace (`U1`) that lacks `CAP_SYS_ADMIN` in `init_user_ns`, native `MOUNT_ATTR_IDMAP` returns `EPERM`. Podman therefore either:
1. Copies and recursively `chown`s every image layer into a duplicate directory tree (slow and doubles disk usage), or
2. Delegates to `fuse-overlayfs`, paying FUSE user/kernel context-switch overhead on every filesystem operation.

### Why a `setuid` Helper Cannot Work

Podman executes `mount_program` **inside the pause user namespace `U1`**. Even if a helper binary on disk carries the `setuid-root` bit, executing it inside a non-initial user namespace cannot grant capabilities in `init_user_ns` (and `PR_SET_NO_NEW_PRIVS` / userns boundaries block escalation). A separate host-privileged daemon (`idmap-overlayd`) communicating over an `AF_UNIX` `SOCK_SEQPACKET` socket is therefore required to perform the `init_user_ns` `open_tree` + `mount_setattr(MOUNT_ATTR_IDMAP)` step on behalf of authenticated rootless peers.

---

## 2. Podman 5.4.2 `mount_program` & Unmount Contract

Configured in `~/.config/containers/storage.conf`:

```toml
[storage.options.overlay]
mount_program = "/usr/local/bin/idmap-overlay-client"
```

### Namespace Topology

Rootless Podman creates two nested unprivileged user namespaces on top of `init_user_ns` (`U0`):

1. **Pause user namespace (`U1`, `podman unshare`)**:
   - Maps pause UID/GID `0` to the invoking host user (`primary_uid`, `primary_gid`), and pause `1..65535` to the user's `/etc/subuid` and `/etc/subgid` ranges.
   - `containers/storage` extracts image layers inside `U1` and invokes `mount_program` inside `U1` (typically as pause `euid=0`, `egid=0`, with `cwd = <graphroot>/overlay`).
2. **Container user namespace (`U2`)**:
   - Created by the OCI runtime (`crun`/`runc`) as a child of `U1` (or mapped from `U1` IDs) with `--userns=keep-id` or `--userns=auto` mappings.

### Exact CLI & Option Contract (`crates/core/src/options.rs`)

- **Version probe**: `podman info` invokes `idmap-overlay-client --version`. Exiting `0` causes Podman to report `"Supports shifting": "true"`.
- **Mount invocation**: `idmap-overlay-client -o <comma-separated-options> <target>`:
  - `lowerdir=p1:p2:...` (1 to `MAX_LOWERS = 128` colon-separated paths; Podman typically passes relative symlinks `l/<SHORTID>` resolved relative to `cwd = <graphroot>/overlay`).
  - `upperdir=<path>` and `workdir=<path>` (must appear together; mutually exclusive with `ro`).
  - `ro` (read-only mount; Podman passes two lowerdirs `<id>/diff:<id>/empty` for single-layer RO mounts because kernel `overlayfs` requires at least 2 lowerdirs when `upperdir` is absent).
  - `volatile` (only valid with `upperdir`/`workdir`).
  - `uidmapping=[:]<ctr>:<pause>:<len>[:...]` and/or `gidmapping=[:]<ctr>:<pause>:<len>[:...]`:
    - Note Podman's verbatim leading `:` quirk (e.g. `uidmapping=:0:1:1001:1001:0:1:1002:1002:64533`), handled explicitly by `parse_podman_mapping`.
    - Up to `MAX_USERNS_EXTENTS = 340` extents per axis.
    - When **neither** `uidmapping` nor `gidmapping` is present (`MappingMode::Direct`), `idmap-overlay-client` takes the **zero-IPC direct fast path** (`src/client/direct.rs`), mounting native kernel `overlayfs` directly inside `U1` without contacting `idmap-overlayd`.
    - Unsupported options (`context=`, `metacopy=`, `index=`, duplicate keys, etc.) fail closed with exit code `2`.
  - **Forbidden characters** also fail closed with exit code `2`: any `\` anywhere in `-o` (including the escaped separators `\,` and `\:`), and any ASCII control character (`0x00..=0x1F`, `0x7F`) in a layer path. `,` and `:` cannot be part of a layer path: `,` always separates options, and `:` separates `lowerdir` entries and is rejected in `upperdir`/`workdir`. For idmapped mounts, `idmap-overlayd` applies the same character rules to the resolved layer paths and returns `EPERM`.

### Why `fusermount3 -u` Unmounts Native Kernel `overlayfs` Cleanly

When `mount_program` is set, `containers/storage` unmounts `<container>/merged` by invoking `fusermount3 -u` inside `U1`. Inside `U1`, `euid == 0` owns `U1`'s mount namespace (`M1`). `fusermount3 -u` executes `umount2(target, UMOUNT_NOFOLLOW)` inside `M1`, which succeeds cleanly on a native kernel `overlayfs` mount attached to `M1` without needing `fusermount3`'s setuid privilege or FUSE involvement.

---

## 3. UID/GID Domain Model & Composition Math

All ID math lives in the `#![forbid(unsafe_code)]` crate `crates/core` (`ids.rs`, `proc_map.rs`, `subid.rs`, `compose.rs`) using zero-cost domain newtypes (`HostUid`/`HostGid`, `PauseUid`/`PauseGid`, `ContainerUid`/`ContainerGid`) and axis-typed traits (`IdDomain<Axis = UidAxis|GidAxis>`) so UIDs, GIDs, host IDs, pause IDs, and container IDs cannot be mixed at compile time.

### Functions & Composition

For each axis (UID and GID independently):

- **$f_P: \text{Pause} \to \text{Host}$** — parsed from `/proc/<peer_pid>/{uid_map,gid_map}` (the peer's `U1` mapping).
- **$g: \text{Container} \to \text{Pause}$** — parsed from Podman's `uidmapping=` / `gidmapping=` option.
  - If an axis is omitted while the other is present (single-axis idmap), `compose_idmap` handles `req_maps.is_empty()` by composing the identity map over the domain of $f_P$.
- **$A \subseteq \text{Host} \setminus \{0\}$** — the host IDs authorized for this peer:
  - Always includes the peer's own `(cred.uid, cred.gid)` (provided `cred.uid != 0`), plus all ranges from `/etc/subuid` and `/etc/subgid` matching `cred.uid` (by numeric UID, or by the username that `getpwuid_r(cred.uid)` returns in an isolated unprivileged helper process).
    - A numeric key must be the canonical decimal UID (`1001`, not `01001`).
    - A username that is empty, all digits, `root`, or contains `:` is ignored, leaving only the numeric key.
  - These files are used by default only if `/etc/nsswitch.conf` selects them (`nsswitch_allows_subid_files`). Otherwise every request is rejected with `EPERM`, since the files may be stale:
    - `files` must be the **first** source on the only `subid:` line (the name `subid` is case-insensitive). `libsubid` uses a single source rather than a fallback chain, so `subid: sss files` means `sss`.
    - A missing file or `subid:` line means `files`.
    - An unreadable, malformed, or ambiguous file (such as two `subid:` lines) is an error. An empty `subid:` line, or a source whose `libsubid` plugin is not installed, is rejected too. This is deliberately stricter than `libsubid`, which falls back to `files` in the last two cases.
    - `--subuid` and `--subgid` override this, even when set to `/etc/subuid` and `/etc/subgid`. If only one is given, `nsswitch.conf` is still checked for the other.
  - `/etc/subuid`, `/etc/subgid`, and `/etc/nsswitch.conf` may each be at most 1 MiB.
  - **Important**: `/etc/subgid` is keyed by **`cred.uid`** (the user's identity), never by `cred.gid`, matching `shadow-utils` / `newgidmap(1)`.
  - **Host ID `0` is unconditionally stripped and forbidden** on both mapped and identity axes.

### Mapping Direction in `U_map`

On disk, a file extracted for container ID $I$ was written by `containers/storage` inside `U1` as pause ID $I$, so its real host inode UID/GID is **$f_P(I)$**.

When the container runs inside `U2`, `U2` maps container ID $I \mapsto$ pause ID $g(I)$ (which corresponds to host ID **$f_P(g(I))$**). Therefore, `overlayfs` inside `U1` must observe that on-disk file as pause ID **$g(I)$** so that `U2` observes it as container ID $I$.

For a `MOUNT_ATTR_IDMAP` mount whose backing filesystem lives in `init_user_ns`, `U_map`'s `/proc/<pid>/{uid,gid}_map` entries have the form `<inside> <outside> <len>`:

- **`inside` = $f_P(I)$** (the on-disk host ID stored in the backing inode)
- **`outside` = $f_P(g(I))$** (the target host ID corresponding to pause ID $g(I)$ expected by `U1`/`U2`)

Under Linux VFS idmapping (`fs/mnt_idmapping.c`):
- **Reads (`make_vfsuid` — `inside -> outside`)**: an on-disk inode with host ID $f_P(I)$ is translated to `vfsuid` $f_P(g(I))$, which `U1` sees as pause ID $g(I)$ and `U2` sees as container ID $I$.
- **Writes, copy-ups, and whiteouts (`from_vfsuid` — `outside -> inside`)**: a caller with container ID $I$ in `U2` carries pause ID $g(I)$ in `U1` (host `kuid` $f_P(g(I))$), which `U_map` reverse-maps to on-disk host ID $f_P(I)$.
- **Unmapped on-disk IDs** (such as a stray host UID `0` file): have no matching `inside` extent in `U_map`, so reads report `65534` (`nobody` / `INVALID_VFSUID`) and writes fail with `EACCES`/`EOVERFLOW`.

Every composed extent `(inside = f_P(I), outside = f_P(g(I)), len)` must satisfy:
1. Both `inside` and `outside` ranges are strictly contained in $A$ (authorized host IDs, never `0`).
2. Strictly bijective (disjoint on both `inside` and `outside`).
3. Sorted by `inside` and coalesced where adjacent (`inside1 + len1 == inside2 && outside1 + len1 == outside2`).
4. Final coalesced extent count `<= MAX_USERNS_EXTENTS` (`340`, matching the Linux kernel limit).

### Concrete Example (`--userns=keep-id` for user `1001`, subuid `165536..231070`)

| Container ID $I$ | On-disk host ID $f_P(I)$ (`inside`) | Pause ID $g(I)$ | Target host ID $f_P(g(I))$ (`outside`) | Result in `U2` |
|---|---|---|---|---|
| `0` (container root) | `1001` | `1` | `165536` | `0` |
| `1..1000` | `165536..166535` | `2..1001` | `165537..166536` | `1..1000` |
| `1001` (keep-id user) | `166536` | `0` | `1001` | `1001` |
| `1002..65534` | `166537..231069` | `1002..65534` | `166537..231069` | `1002..65534` |

### Choosing Worker Pause Credentials (`choose_worker_pause_id`)

Before calling `fsopen("overlay")`, the worker adopts `(worker_uid, worker_gid)` in `U1` (`crates/core/src/compose.rs: choose_worker_pause_id`):
- **When `req_maps` is non-empty (mapped axis)**: prefers `g(0)` (container root's pause ID), falling back to `req_maps[0].pause_start()` if container `0` is unmapped (never pause `0`), and verifies the chosen pause ID is mapped in `peer_map`.
  - Why: `overlayfs` creates `work/work` and `char 0,0` whiteouts using `ofs->creator_cred` (`worker_uid`/`worker_gid`). Setting `worker_uid = g(0)` ensures `U_map` reverse-maps `f_P(g(0)) -> f_P(0)` (the user's primary host UID), and works cleanly for `--userns=auto` where pause ID `0` is completely excluded from `U_map`.
- **When `req_maps` is empty (omitted identity axis)**: prefers pause ID `0` if mapped in `peer_map`, falling back to `peer_map.first_inside()`.

---

## 4. Linux 6.12 `A_setns` + `PR_SET_KEEPCAPS` Syscall Sequence

Implemented across `crates/idmap-overlay/src/daemon/worker.rs` and `crates/idmap-overlay/src/backend/priv_mount_612.rs`:

### Phase A — Validation & Idmap Attachment (in `init_user_ns`, forked disposable worker)

1. `prctl(PR_SET_DUMPABLE, 0)`, then set `SO_RCVTIMEO` / `SO_SNDTIMEO` (`--io-timeout-ms`, default `1000 ms`) on the accepted client socket `cfd`.
2. Receive `MountRequestWire` + `SCM_RIGHTS` layer FDs via `recv_with_fds` (`RECV_FD_SLOTS = 253`, `MSG_CMSG_CLOEXEC`, rejecting `MSG_TRUNC`, `MSG_CTRUNC`, and excess FDs with zero FD leaks), decode it, and check the FD count.
   - Then refuse the request (`EPERM`) unless `/proc/sys/fs/suid_dumpable` is `0` or `2`. The daemon also checks this at startup. The worker checks it only after receiving, because closing a socket with unread data would reset the connection and lose the reply.
3. Authenticate peer via `SO_PEERCRED` + `SO_PEERPIDFD`:
   - Reject `cred.uid == 0` (`EPERM`).
   - Read `/proc/<pid>/{uid_map,gid_map,status}` between two `pidfd_is_alive(&pidfd)` checks to eliminate PID-reuse races, and between two openings of the peer's user and mount namespaces (`PIDFD_GET_USER_NAMESPACE`, `PIDFD_GET_MNT_NAMESPACE`). Both openings must give the same namespaces (`st_dev`, `st_ino`), so the maps and capabilities belong to the returned `peer_uns_fd`.
   - Reject a peer in the daemon's own user namespace (`/proc/self/ns/user`), whose effective UID is no longer `cred.uid`, or whose `CapEff` lacks any of `REQUIRED_PEER_CAPS` (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_SETGID`, `CAP_SETUID`, `CAP_SYS_ADMIN`). `NoNewPrivs` is allowed, since rootless Podman can run with it.
   - Get the unique ID of the peer's mount namespace (`NS_GET_MNTNS_ID`) for the mount checks below.
   - Look up the username of `cred.uid` with `lookup_username_by_uid_isolated`. `getpwuid_r` can run code of third-party NSS modules, so it runs in a short-lived child that has the peer's UID and GID, no supplementary groups or capabilities, `no_new_privs`, and no inherited FDs except its reply pipe.
   - Check `/etc/nsswitch.conf` unless both `--subuid` and `--subgid` were given, then parse `/etc/subuid` and `/etc/subgid` (keyed by `cred.uid` and, if found, the username), compose `U_map` UID & GID maps, and compute `WorkerPauseCreds { uid, gid, caps_mask }`, where `caps_mask` is the peer's `CapEff`.
4. Validate every received layer FD:
   - Before any other access, look up the mount of **every** FD in the peer's mount namespace (`statx(STATX_MNT_ID_UNIQUE)` + `statmount`), and require `ext4`, `xfs`, `btrfs`, `tmpfs`, or `zfs`. This does not contact a FUSE server. `upperdir` and `workdir` must be on the same mount, and it must not be read-only.
   - `fstat(fd)`: must be `S_ISDIR`, `st_nlink > 0`, same `st_dev` across all layer FDs, and `(st_uid, st_gid) ∈ allowed`.
   - Resolve `/proc/self/fd/<fd>` via `readlink`, reject unlinked/deleted (`st_nlink == 0` or trailing `" (deleted)"`).
   - Compute `common_base = compute_common_ancestor(&paths)` and match against canonicalized `--allow-root` entries (`match_allow_root`).
   - Re-open `base_fd` beneath `allow_root_fd` (`open_common_base`; `O_PATH | O_DIRECTORY | O_CLOEXEC`, `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`) without looking up a path on a filesystem that is not allowed:
     - Check the filesystem of `allow_root_fd`, then try the whole path with `RESOLVE_NO_XDEV`.
     - On `EXDEV`, check all mounts on the path with `listmount` + `statmount`. Then open one component at a time, omitting `RESOLVE_NO_XDEV` only for a component that enters another mount, and check that mount before the next lookup.
   - Verify `fstat(&base_fd)` (`S_ISDIR`, `st_nlink > 0`, `st_dev == common_dev`, `(st_uid, st_gid) ∈ allowed`).
   - Reject any mount that could hide part of the layers, since the overlay would expose what is underneath (`listmount` + `statmount`):
     - In the daemon's mount namespace: any mount on top of `base_fd` or beneath it.
     - In the peer's: any mount at or beneath `common_base` that is at, above, or beneath a layer, and any other mount there that is not `overlayfs`. The layers' own mounts are exempt, such as Podman's bind mount of `<graphroot>/overlay` onto itself. `overlayfs` next to the layers is allowed because other containers' `merged` mounts are there.
   - For each layer path, re-open `check_fd = openat2_dir_beneath(&base_fd, &rel, true)` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`) and verify `(check_st.st_dev, check_st.st_ino) == (recv_st.st_dev, recv_st.st_ino)`.
5. Create throwaway `U_map` via `create_mapping_userns` (`fork()` helper with `PR_SET_PDEATHSIG(SIGKILL)` + `getppid()` check + `unshare(CLONE_NEWUSER)` + pipe handshake; parent writes `/proc/<helper>/{uid,gid}_map`, opens `/proc/<helper>/ns/user`, closes pipe, reaps helper).
6. Create detached idmapped tree directly from `base_fd`:
   - `idmap_tfd = open_tree(&base_fd, "", OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH | AT_NO_AUTOMOUNT)`
   - `mount_setattr_idmap(&idmap_tfd, "", AT_EMPTY_PATH, MOUNT_ATTR_IDMAP | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOSYMFOLLOW, &umap_fd)`
     - `NOSYMFOLLOW` applies to layer path lookups on this mount. Symlinks inside the resulting overlay still work.
   - Drop `umap_fd`, `base_fd`, all `allow_root_fds`, and all `recv_fds` **before** calling `LayerConfigBackend::configure_and_mount`.

### Phase B — `PrivMount612::configure_and_mount` (Irreversible Drop into `U1` + `overlayfs`)

1. **`unshare(CLONE_NEWNS)` + `mount("/", MS_REC | MS_PRIVATE)`**:
   - Isolates the worker's mount table from host `shared` mount propagation (e.g., `shared:157` under systemd) so attaching `idmap_tfd` onto `--priv-mp` is invisible to the rest of the system.
2. **Open and verify `priv_mp`, then `move_mount(&idmap_tfd, "", &mp_fd, "", MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH)` + drop `idmap_tfd` and `mp_fd`**:
   - `mp_fd` is opened relative to `/` with `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`), and its `(st_dev, st_ino)` must match the directory validated at startup. Otherwise the request fails with `EPERM`.
   - It must be opened after `unshare(CLONE_NEWNS)`, because `move_mount` rejects a target in another mount namespace.
   - Required on Linux 6.12 because `overlayfs` does not yet support `FSCONFIG_SET_FD` (calling `FSCONFIG_SET_FD` on `lowerdir+` / `upperdir` / `workdir` returns `EINVAL`; `FSCONFIG_SET_STRING` requires paths reachable in the mount table).
3. **`chdir(priv_mp)` + `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` + `chdir("/")`**:
   - Makes the idmapped tree the worker's root and detaches the host root, so layer paths cannot resolve outside it.
   - Must happen before `setns`: after the second `unshare(CLONE_NEWNS)` below, the inherited mounts are `MNT_LOCKED` and `pivot_root` rejects them.
4. **Irreversible transition into `U1` (`peer_uns_fd`)**:
   - `prctl(PR_SET_DUMPABLE, 0)` (prevents `ptrace` attachment by the peer once we share `U1`).
   - `setgroups(0, NULL)` (drops host supplementary groups).
   - `setns(peer_uns_fd, CLONE_NEWUSER)` + drop `peer_uns_fd` (grants full permitted/effective capabilities **within `U1` only** while permanently shedding all `init_user_ns` capabilities).
   - `prctl(PR_SET_KEEPCAPS, 1)` -> `setresgid(worker_gid)` -> `setresuid(worker_uid)`:
     - Retains `U1` permitted capabilities across switching to non-zero `worker_uid` (critical for `--userns=keep-id` where `worker_uid = g(0) = 1` and `--userns=auto` where `worker_uid = g(0) = 1000`).
   - `prctl(PR_SET_DUMPABLE, 0)` after each of `setns`, `setresgid`, and `setresuid`, because each can reset the flag to `fs.suid_dumpable`. With `fs.suid_dumpable=1`, a process in `U1` could trace the worker between a call and its `prctl`, which is why that mode is refused.
   - `capset`: reduce `permitted` and `effective` to `MINIMAL_OVERLAY_CAPS & caps_mask` and clear `inheritable`. `overlayfs` keeps these `U1`-scoped capabilities in `ofs->creator_cred`. `MINIMAL_OVERLAY_CAPS` is `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_SYS_ADMIN`, `CAP_MKNOD`, and `CAP_SETFCAP`.
   - `prctl(PR_SET_KEEPCAPS, 0)` (clears `SECURE_KEEP_CAPS` before `fsopen` so `ofs->creator_cred` is clean).
   - **Second `unshare(CLONE_NEWNS)` inside `U1`**:
     - Essential! `fsopen("overlay")` + `fsmount()` requires `current->nsproxy->mnt_ns->user_ns == current_user_ns()` (`U1`). Without this second `unshare(CLONE_NEWNS)`, the mount namespace is still owned by `init_user_ns` and `overlayfs` fails or degrades to `EROFS`.
5. **Instantiate `overlayfs` (`sb->s_user_ns == U1`)**:
   - `fsopen("overlay", FSOPEN_CLOEXEC)`
   - `fsconfig_set_string("lowerdir+", "/" + rel)` for each lowerdir (plus `"upperdir"`, `"workdir"`, optional `"volatile"` for `ReadWrite`).
   - `fsconfig_set_flag("userxattr")` — **mandatory** because `trusted.overlay.*` xattrs require `init_user_ns` `CAP_SYS_ADMIN`; `userxattr` uses `user.overlay.*` xattrs, which work unprivileged inside `U1`.
   - `fsconfig_create()` — creates the `overlayfs` superblock with `sb->s_user_ns == U1` and `ofs->creator_cred` at `(worker_uid, worker_gid)` in `U1`. (If mounted in `init_user_ns`, `overlayfs` cannot reconcile `init_user_ns` `ofs->creator_cred` with `U1` callers or silently falls back to `EROFS`.)
   - `fsmount(FSMOUNT_CLOEXEC, MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV [| MOUNT_ATTR_RDONLY] [| MOUNT_ATTR_NOEXEC] [| MOUNT_ATTR_NOSYMFOLLOW])` -> produces a detached mount FD (`ovl_mntfd`) with `mnt_ns == NULL` (`seq_origin == 0`), which Linux allows the peer in `U1` to attach into `U1`'s mount namespace (`M1`) via `move_mount(ovl_mntfd, "", AT_FDCWD, target, MOVE_MOUNT_F_EMPTY_PATH)`!
     - `NOEXEC` and `NOSYMFOLLOW` are each set if any layer's mount in the peer's mount namespace has the flag. On `noexec` storage, binaries in the image therefore cannot be executed by default.
     - This preserves the default flags but does not enforce them. The overlay mount is created inside `U1` without `MNT_LOCK_*` flags, so a peer with `CAP_SYS_ADMIN` in `U1` can clear both with `mount -o remount,bind,exec,symfollow`.
6. Send `MountResponseWire::Ok` + `[ovl_mntfd]` over `cfd` and `_exit(0)` (kernel tears down the ephemeral private mount namespaces and unmounts `priv_mp` automatically when the worker exits).

### Rejected Requests

If a step before the final reply fails, in either phase, the worker replies with `MountResponseWire::Err` and writes one line to stderr (the journal under systemd):

```text
idmap-overlayd: request rejected: peer_uid=<uid> errno=<errno> stage=<stage> detail="<detail>"
```

- `detail` can be more specific than the reply, which must not tell the peer about files it has no access to.
- `detail` may contain text chosen by the peer, so it is escaped (`escape_default`). The line is always printable ASCII and is cut at 512 bytes.
- `peer_uid` is `unknown` if `SO_PEERCRED` could not be read.

In these cases there is no `Err` reply and no such line:

- The peer disconnects without sending a request.
- The final `MountResponseWire::Ok` reply cannot be encoded or sent, for example because the client has already exited.
- A signal kills the worker while it handles the request, such as `SIGKILL` from the supervisor's watchdog.
- The worker panics. It exits with code `127`, and only Rust's own panic message goes to stderr.

---

## 5. AUFS-to-Native Whiteout Normalization (`src/client/whiteout.rs`)

### Why Normalization Is Needed — and Only Once Per Image Layer

Two completely different writers create whiteouts in `<graphroot>/overlay/<layer>/diff/` at different times:

| Writer | When it runs | Whiteout format written | Understood by kernel `overlayfs`? |
| :--- | :--- | :--- | :--- |
| **Linux kernel `overlayfs`** | While a container is running (`rm` / `rmdir` / `rm -rf && mkdir`) | **Native** (`char 0,0` + `user.overlay.opaque="y"`) in the container's `upperdir` | **Yes** (immediately; never needs normalization) |
| **Podman (`containers/storage`)** | When unpacking an OCI image tar (`podman pull`, `podman import`, `podman build`, `podman commit`) | **AUFS** (0-byte `.wh.<name>` / `.wh..wh..opq` regular files) — *only* because `mount_program` is set | **No** (kernel treats them as ordinary hidden files) |

- **Why normalization is required**: In Podman 5.4.2 (`containers/storage/drivers/overlay/overlay.go`), whenever `mount_program != ""` is configured, `(*Driver).getWhiteoutFormat()` unconditionally switches to `AUFSWhiteoutFormat` (assuming the `mount_program` is `fuse-overlayfs` on an environment that cannot call `mknod`) and sets `"Native Overlay Diff": "false"`. As a result, `podman pull`, `podman import`, `podman build`, and `podman commit` extract deletions as 0-byte `.wh.<name>` (mode `0000` or `0644`) and `.wh..wh..opq` regular files into `<graphroot>/overlay/<layer>/diff/`. Because `idmap-overlay-client` mounts **native kernel `overlayfs`** rather than `fuse-overlayfs`, the kernel ignores `.wh.*` files and deleted lower-layer files would reappear unless converted.
- **Why it only runs once per layer (not on later runs)**: Extracted image layers (`lowerdir`s) are immutable once unpacked. On the **first** mount of a new layer, `idmap-overlay-client` finishes the `.wh.*` -> `char 0,0` / `user.overlay.opaque="y"` translation that `containers/storage` skipped and stamps a marker xattr on the parent directory of `diff/`. Every subsequent container start checks that single xattr and skips scanning entirely. Deletions made *inside* a running container are written directly by the Linux kernel in native format into `upperdir`, so they never produce `.wh.*` files and are cleaned up normally by `podman rm`.
- **When normalization becomes obsolete**: If a future Podman adds a `storage.conf` knob to keep `OverlayWhiteoutFormat` with `mount_program`, or a future Linux kernel lets rootless Podman use `MOUNT_ATTR_IDMAP` without `mount_program` (see [KERNEL_EVOLUTION.md](KERNEL_EVOLUTION.md)), `containers/storage` itself will unpack native `char 0,0` whiteouts again.

### Lazy One-Time Conversion Design

Before mounting, `idmap-overlay-client` runs `whiteout::normalize_lower_whiteouts(lower_path)` on every `lowerdir` (never `upperdir` or `workdir`) on **both** the `Direct` and `Idmapped` paths inside `U1`:

1. **Fast path (`O(1)`, lock-free)**:
   - Canonicalizes `lower_path`, opens its parent directory (`parent_fd`), then opens the layer root relative to it (`root_fd`), both with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
   - Reads the marker xattr of this layer from `parent_fd` (see [Marker xattr](#marker-xattr)). If it is valid, returns `Ok(())` immediately (zero `flock`, zero directory walk).
2. **Slow path (runs once per newly pulled/committed layer)**:
   - Acquires an exclusive `flock` on `root_fd` (RAII `FlockGuard`), trying `LOCK_EX | LOCK_NB` every `10 ms` for up to `5 s` while another process holds it, then re-checks the marker (double-checked locking for concurrent container starts).
   - Performs an iterative DFS using `DirFrame { fd: OwnedFd, pending_subdirs: Vec<CString> }` and `rustix::fs::RawDir` (`getdents64`):
     - Holds at most **`O(tree depth)`** simultaneously open FDs (preventing `EMFILE` on wide trees such as `node_modules/` or `/usr/share/doc`).
     - Allows directories to be nested at most `min(soft_nofile / 2, 512)` levels deep, where `soft_nofile` is the client's soft `RLIMIT_NOFILE`. This leaves at least half of the limit for other FDs.
     - Performs **zero `stat()` calls on normal files** (checks `d_type` + `.wh.` prefix; falls back to `statat(SYMLINK_NOFOLLOW)` only for `DT_UNKNOWN`).
     - Never follows symlinks (`O_NOFOLLOW | O_DIRECTORY`).
     - Skips non-empty `.wh.*` files, symlinks, and AUFS internal metadata (`.wh..wh.*` other than `.wh..wh..opq`), while correctly converting dotfiles like `.wh..hidden` -> `.hidden`.
   - Applies conversions after `RawDir` finishes on each directory:
     - `.wh..wh..opq`: `fsetxattr(dir_fd, "user.overlay.opaque", b"y")` then `unlinkat`.
     - `.wh.<name>`: **crash-safe order** — `mknodat(dir_fd, <name>, S_IFCHR, 0, 0)` **first** (if `EEXIST`, verifies existing node is already `S_IFCHR && rdev == 0` for idempotent crash recovery, otherwise fails closed), then `unlinkat(".wh.<name>")`.
     - Restores modified directory `(atime, mtime)` via `futimens`.
   - Fails closed without stamping the marker if the lock is not acquired in time, directories are nested too deeply, or any conversion fails.
   - On completion, removes the legacy marker from `root_fd` (best effort), then stamps the marker on `parent_fd`.

### Marker xattr

The marker is on the parent directory (`<graphroot>/overlay/<layer>/` for Podman) because everything in `diff/`, including `user.*` xattrs on `diff/` itself, can come from an untrusted image. If the marker were there, an image could set it and keep its `.wh.*` files from being converted, so that files deleted by an upper layer would reappear.

- **Name**: `user.idmap-overlay.wh-v1.<ino>`, where `<ino>` is the inode number of the layer root in lowercase hexadecimal. Several layer roots can therefore share a parent.
- **Value**: `v2:b:<sec>.<nsec>` with the creation time of the layer root, or `v2:c:<sec>.<nsec>` with its `ctime` if `statx` does not report `STATX_BTIME`. A marker with any other value is ignored and overwritten after a new scan. This way, a marker left behind by a deleted layer does not apply to a new one that reuses its inode number.
- **Order**: converting whiteouts, restoring times and removing the legacy marker can all change the `ctime` of the layer root, so the value to stamp is computed after them.
- **Legacy marker**: older versions set `user.idmap-overlay.wh-v1="1"` on `diff/` itself. It is never trusted. After an upgrade, each layer is scanned once more, which also removes it.
- **No marker**: if the layer root is `/`, its parent is not readable (`EACCES`/`EPERM`), or its parent is on another filesystem (`st_dev` differs), then every mount takes the slow path and nothing is stamped.
- **Parent cannot store the marker**: `EROFS`, `EACCES`, `EPERM`, `EOPNOTSUPP`, `ENOSPC` and `EDQUOT` from stamping are ignored, even if whiteouts were converted. The layer is already normalized, and the next mount scans it again. Any other error, such as `EIO`, fails the mount.
- **Residual risk**: with a `v2:c` value, a directory that is deleted and recreated with the same inode number, within the same coarse `ctime` tick (a few milliseconds) as the last change to the old one, would match the old marker. Podman does not do this, because each layer has its own parent directory, which is deleted along with it.

### Compatibility with `podman save` / `podman push` (`tar-split`) & Reversibility

- `containers/storage` uses `naiveDiff` (mounting the overlay) when `mount_program != ""`, so `podman diff` / `podman commit` observe native kernel whiteouts accurately.
- `tar-split` (`tar-split/tar/asm/assemble.go`) skips payload reads for 0-byte entries (`if entry.Size == 0 { continue }`), so replacing 0-byte `.wh.*` files with `char 0,0` nodes does not break `podman save` or `podman push` (verified in `tests/podman_contract.rs`).
- Layers normalized to `char 0,0` + `user.overlay.opaque="y"` are already in native kernel `overlayfs` format, making future removal of `mount_program` seamless.

---

## 6. Supervisor Concurrency, Wire Protocol & Security Model

### Single-Threaded `poll()` + `SignalFd` Supervisor (`src/daemon/supervisor.rs`)

- Strictly single-threaded in the parent process (safe for `fork()` without mutex lock poisoning).
- Ignores `SIGPIPE`; captures `SIGCHLD`, `SIGTERM`, `SIGINT` via `signalfd(SFD_NONBLOCK | SFD_CLOEXEC)`.
- At startup, before opening anything else, closes every inherited FD except `0`–`2` and the systemd listener (FD `3`, if passed).
- **Who can connect**: `idmap-overlayd.socket` creates `/run/idmap-overlayd.sock` as `0660 root:idmap-overlay` with `Backlog=64`. Self-bound sockets have the same backlog, and by default also `0660` (`DEFAULT_SOCKET_MODE`) but with the daemon's own group.
  - Group members are trusted not to deny service to each other. There is no per-user limit, so any member can occupy all worker slots (each normally for at most `--worker-timeout-ms`) and delay or block the mounts of other members.
- Self-bound sockets (`--socket`) are protected against other users replacing the socket file:
  - The canonical parent directory must pass `validate_safe_dir_chain` with `UnmappedAncestorsOnly`: owned by the daemon's effective UID, not writable by group or others (even if sticky), and below ancestors that other users cannot tamper with. `--socket /tmp/x.sock` is therefore refused. The parent directory FD stays open, and the socket file is later accessed relative to it.
  - `bind()` runs under an RAII `umask(0o777)` guard. The new entry is then opened with `O_PATH | O_NOFOLLOW` and must be a socket with mode `0`, owned by the effective UID, on the same `st_dev` as the parent.
  - Permissions are widened to `--socket-mode` only after `listen()`, via `chmod("/proc/self/fd/<fd>")` on that verified `O_PATH` FD. This leaves no bind-to-chmod or pre-listen permission race.
  - Cleanup, on shutdown or if `listen()` or `chmod()` fails, calls `unlinkat` only if the entry is still a socket with the same `(st_dev, st_ino)`.
- **Backpressure without busy-spinning**: omits `listen_fd` from `poll()` while `active_workers.len() >= max_workers` (default `16`, limit `1..=256`), letting the kernel `SOCK_SEQPACKET` listen backlog queue callers cleanly.
- **Backoff on failures**: if `accept4` fails with a recoverable error (such as `EMFILE`) or `fork` fails, stops polling `listen_fd` for `10 ms`, doubling up to `500 ms` until a worker is forked successfully. `LogRateLimiter` limits log lines about these failures and failed kills to a burst of `16`, then one per second.
- Accepts `cfd` with `SOCK_CLOEXEC` (explicitly without `SOCK_NONBLOCK` so `SO_RCVTIMEO`/`SO_SNDTIMEO` work in the worker).
- **`CLOCK_MONOTONIC` watchdog**: computes `poll()` timeout from the earliest active worker's `Instant` deadline (`--worker-timeout-ms`, default `10_000 ms`). On expiry, sends `SIGKILL` and keeps tracking the PID until `waitpid(WNOHANG)` reaps it (preventing zombies and PID-reuse kill races). If `kill` fails with anything but `ESRCH`, tries again every `1 s`.
- Fails closed on `POLLERR` / `POLLNVAL` on either polled FD.
- Graceful shutdown on `SIGTERM`/`SIGINT`: stops accepting, waits up to `2 s` grace before `SIGKILL`+reap of remaining workers (failed kills are retried as above), and unlinks `--socket` **only** when self-bound (never when systemd socket-activated via `LISTEN_FDS=1`).

### Binary IPC Protocol (`crates/core/src/proto.rs`)

- Transport: `AF_UNIX`, `SOCK_SEQPACKET`, `MSG_NOSIGNAL`, `MSG_CMSG_CLOEXEC`.
- `MountRequestWire`: 20-byte LE header (`magic = 0x4944_4D50 "IDMP"`, `version = 1`, `flags`, `n_lowers`, `n_uid_maps`, `n_gid_maps`, `reserved = 0`) + 12-byte LE `(ctr_start, pause_start, len)` extents (`MAX_REQUEST_WIRE_BYTES = 8180`). Accompanied by `n_lowers` (RO) or `n_lowers + 2` (RW) `SCM_RIGHTS` directory FDs.
- `MountResponseWire`: 16-byte LE header (`magic`, `version`, `errno`, `msg_len`, `reserved = 0`) + up to `512` UTF-8 bytes (`MAX_RESPONSE_WIRE_BYTES = 528`). Accompanied by `1` FD (`ovl_mntfd`) when `errno == 0`, or `0` FDs on error.

### Unsafe Quarantine & Crate Layout

- **`crates/core` (`idmap-overlay-core`)**: `#![forbid(unsafe_code)]`, zero external runtime dependencies — pure ID domain types, `/proc/<pid>/{uid,gid}_map` and `/proc/<pid>/status` parsers, `/etc/sub{u,g}id` and `nsswitch.conf` `subid:` parsers, `fs.suid_dumpable` validation, piecewise-linear composer, path policy, mount policy (backing-filesystem allowlist, mount flags, submount checks), Podman CLI/option parser, wire codec.
- **`crates/idmap-overlay/src/sys/`**: only production location where `unsafe` is permitted, and `#[doc(hidden)]` because it is not a supported library API; **`rustix`-first** for all standard Linux syscalls (`mount`, `openat2`, `net`, `process`, `thread` — including `rustix::thread::set_thread_groups` for `setgroups` and `rustix::thread::move_into_link_name_space` for `setns` — `event`, `pipe`, `fs`), with thin `rustix`-convention `libc` shims (`AsFd`/`BorrowedFd`/`OwnedFd`, `&CStr`, strongly typed flags, `rustix::io::Result<T>`) solely where `rustix` cannot be used:
  - Calls that `rustix` does not offer, or offers only through its experimental `runtime` feature: `mount_setattr`, `close_range`, `statmount`, `listmount`, `fork`/`_exit`, `getpwuid_r`, `SO_PEERPIDFD`, the `PIDFD_GET_{USER,MNT}_NAMESPACE` and `NS_GET_MNTNS_ID` ioctls, `signalfd`/`sigprocmask`/`sigaction`/`sigemptyset`/`sigaddset`, and `getauxval(AT_SECURE)`.
  - `sysconf(_SC_PAGESIZE)`, because the `rustix` `param` feature is not enabled.
  - `SO_PEERCRED`, because `rustix` 1.1.7 stores the kernel's `pid` directly in a non-zero `Pid`, which is undefined behavior when the kernel reports `pid == 0`.
- **`crates/idmap-overlay/src/{backend,daemon,client,bin}/`** and all integration tests except `tests/namespace_e2e.rs`: **`#![forbid(unsafe_code)]`**. `tests/namespace_e2e.rs` uses `#![deny(unsafe_code)]` with a single scoped `#[allow(unsafe_code)]` for its test-only `dup2` helper.

---

## 7. Operational Filesystem Notes & Known Restrictions

- **XFS `grpid` (BSD group inheritance)**: Some XFS mounts use the `grpid` mount option, causing newly created files in a directory to inherit the directory's GID rather than the process's `fsgid`. Inside container `/tmp` (`0777`, `root:root`) this can affect new files' GIDs identically to stock kernel `overlayfs`; `scripts/root_smoke_test.sh` logs backing filesystem mount options so operators are aware.
- **`shared` mount propagation**: Systemd sets `/` to `MS_SHARED` by default. `PrivMount612` explicitly executes `unshare(CLONE_NEWNS)` + `mount("/", MS_REC | MS_PRIVATE)` before touching `--priv-mp`, preventing any propagation of temporary idmapped mounts into the host namespace.
- **`--priv-mp` permissions**: `idmap-overlayd` validates `--priv-mp` and every ancestor directory up to `/` at startup, and exits with code `2` if a check fails:
  - `--priv-mp` must be owned by the daemon's user and not be writable by group or others. Each ancestor must be owned by that user or root, and may be writable by group or others only if it is owned by root and sticky.
  - All of them must carry `0111` (e.g. `0755`). This is a conservative check: workers enter `--priv-mp` and call `pivot_root` before `setns(CLONE_NEWUSER)`, so they do not depend on these bits.
- **Do not replace `--priv-mp` while the daemon runs**: if the directory is recreated, or something is mounted over it, every request fails with `EPERM` until `idmap-overlayd` is restarted, because workers accept only the inode validated at startup.
- **Systemd `RestrictSUIDSGID=yes` incompatibility**: Do not enable `RestrictSUIDSGID=yes` in `idmap-overlayd.service` — systemd's seccomp filter unconditionally blocks `openat2(2)` with `ENOSYS` (seccomp cannot dereference `struct open_how *`), breaking `RESOLVE_BENEATH` containment.
- **Scope boundary — no `-v ...:idmap` bind mounts**: `idmap-overlay` only integrates at `containers/storage`'s `mount_program` seam (the container's `overlayfs` rootfs). Idmapped bind-mount volumes (`-v /host:/ctr:idmap`) are executed directly by the OCI runtime (`crun`), which hits the same unprivileged `MOUNT_ATTR_IDMAP` `EPERM` gate on host filesystems without a helper hook.
- **Podman `--userns=auto` / mappings excluding pause UID `0`**: While `A_setns` + `PR_SET_KEEPCAPS` mounts `--userns=auto` mappings cleanly RW at the kernel/daemon level (verified in `tests/namespace_e2e.rs`), Podman's `libpod` (`makePlatformMtabLink` and rootfs setup) creates `/etc` and `/etc/mtab` from the pause userns (`U1`, host UID) *before* calling `fchownat` to container root (`g(0)`). Because `MOUNT_ATTR_IDMAP` is strictly bijective and pause UID `0` is absent from `U_map`'s codomain, kernel VFS rejects those pre-`fchownat` creates with `EOVERFLOW`. `--userns=keep-id`, `--userns=keep-id:uid=X,gid=Y`, and default rootless mode are unaffected.
- **Fail-closed policy restrictions**: Storage outside `--allow-root`, root-owned or cross-device `additionalimagestores`, unsupported overlay mount options (`metacopy=on`, `xattr_permissions=2` / `force_mask`, `use_composefs`, SELinux `context=`), `> 128` lower layers, `> 340` map extents, and `\`, `,`, `:`, or ASCII control characters in `graphroot` paths are all rejected fail-closed. `--allow-root` and `--priv-mp` are subject to the same character rules and must not be `/`. `idmap-overlay-client` explains what is wrong with a command line or mount option. `idmap-overlayd` answers every rejected backing directory with the same `EPERM` and "backing directory rejected", whatever the reason, so that a caller cannot use it to learn about files and mounts it has no access to.
