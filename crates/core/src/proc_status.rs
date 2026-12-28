use std::error::Error;
use std::fmt;

use crate::ids::{HostUid, parse_strict_u32};

const UID_KEY: &str = "Uid";
const CAP_EFF_KEY: &str = "CapEff";

// Capability bits from `<linux/capability.h>`.
const CAP_CHOWN: u64 = 1 << 0;
const CAP_DAC_OVERRIDE: u64 = 1 << 1;
const CAP_DAC_READ_SEARCH: u64 = 1 << 2;
const CAP_FOWNER: u64 = 1 << 3;
const CAP_FSETID: u64 = 1 << 4;
const CAP_SETGID: u64 = 1 << 6;
const CAP_SETUID: u64 = 1 << 7;
const CAP_SYS_ADMIN: u64 = 1 << 21;
const CAP_MKNOD: u64 = 1 << 27;
const CAP_SETFCAP: u64 = 1 << 31;

/// Effective capabilities a peer must hold in its own user namespace to use the daemon.
pub const REQUIRED_PEER_CAPS: u64 =
    CAP_CHOWN | CAP_DAC_OVERRIDE | CAP_FOWNER | CAP_SETGID | CAP_SETUID | CAP_SYS_ADMIN;

/// Capabilities the worker may keep in the peer's user namespace while creating the overlay mount.
///
/// Overlayfs records the creating process's credentials and uses them for later file operations.
/// This set is independent of `REQUIRED_PEER_CAPS`: it omits `CAP_SETUID` and `CAP_SETGID`, which
/// overlayfs does not use, and includes `CAP_SETFCAP` so that setting and copying up
/// `security.capability` xattrs works.
pub const MINIMAL_OVERLAY_CAPS: u64 = CAP_CHOWN
    | CAP_DAC_OVERRIDE
    | CAP_DAC_READ_SEARCH
    | CAP_FOWNER
    | CAP_FSETID
    | CAP_SYS_ADMIN
    | CAP_MKNOD
    | CAP_SETFCAP;

/// Error returned while parsing or verifying `/proc/<pid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcStatusError {
    /// A required line was absent.
    MissingField(&'static str),
    /// A required line appeared more than once.
    DuplicateField(&'static str),
    /// A required line did not have the exact format the kernel writes.
    MalformedField(&'static str),
    /// The peer's effective UID was not the expected one.
    EffectiveUidMismatch { expected: HostUid, actual: HostUid },
    /// The peer lacked these `REQUIRED_PEER_CAPS` bits.
    MissingCapabilities { missing: u64 },
}

impl fmt::Display for ProcStatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingField(key) => write!(f, "process status has no '{key}:' line"),
            Self::DuplicateField(key) => {
                write!(f, "process status has more than one '{key}:' line")
            }
            Self::MalformedField(key) => {
                write!(f, "process status has a malformed '{key}:' line")
            }
            Self::EffectiveUidMismatch { expected, actual } => {
                write!(f, "peer effective UID is {actual}, expected {expected}")
            }
            Self::MissingCapabilities { missing } => {
                write!(f, "peer lacks required capabilities (mask {missing:#018x})")
            }
        }
    }
}

impl Error for ProcStatusError {}

/// Error returned when a peer's namespaces fail `verify_ns_bracket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsBracketError {
    /// The peer's user namespace changed between the two readings.
    UserNsChanged,
    /// The peer is in the daemon's own user namespace.
    SameUserNsAsDaemon,
    /// The peer's mount namespace changed between the two readings.
    MountNsChanged,
}

impl fmt::Display for NsBracketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserNsChanged => write!(f, "peer user namespace changed during verification"),
            Self::SameUserNsAsDaemon => write!(f, "peer is in the daemon's own user namespace"),
            Self::MountNsChanged => write!(f, "peer mount namespace changed during verification"),
        }
    }
}

impl Error for NsBracketError {}

/// Credentials of a peer process read from `/proc/<pid>/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerStatus {
    /// Effective UID, as seen from the user namespace `/proc/<pid>/status` was opened in.
    pub effective_uid: HostUid,
    /// Effective capability bitmask (`CapEff`), held in the peer's own user namespace.
    pub effective_caps: u64,
}

/// Parses the effective UID and effective capabilities from `/proc/<pid>/status` text.
///
/// Keys are matched exactly at the start of a line, and all other lines are ignored. Fails closed
/// unless there is exactly one of each of these lines, in the format the kernel writes:
/// - `Uid:` with four decimal UIDs (real, effective, saved, filesystem) without leading zeros.
/// - `CapEff:` with one mask of exactly 16 hex digits.
pub fn parse_proc_status(content: &str) -> Result<PeerStatus, ProcStatusError> {
    let mut effective_uid = None;
    let mut effective_caps = None;

    for line in content.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key {
            UID_KEY => set_once(&mut effective_uid, UID_KEY, parse_effective_uid(value))?,
            CAP_EFF_KEY => set_once(&mut effective_caps, CAP_EFF_KEY, parse_cap_mask(value))?,
            _ => {}
        }
    }

    Ok(PeerStatus {
        effective_uid: effective_uid.ok_or(ProcStatusError::MissingField(UID_KEY))?,
        effective_caps: effective_caps.ok_or(ProcStatusError::MissingField(CAP_EFF_KEY))?,
    })
}

/// Verifies that the peer runs as `expected_uid` and holds every `REQUIRED_PEER_CAPS` bit.
///
/// The UID is checked first. Returns the peer's full effective capability mask.
pub fn verify_peer_status(
    status: PeerStatus,
    expected_uid: HostUid,
) -> Result<u64, ProcStatusError> {
    if status.effective_uid != expected_uid {
        return Err(ProcStatusError::EffectiveUidMismatch {
            expected: expected_uid,
            actual: status.effective_uid,
        });
    }
    let missing = REQUIRED_PEER_CAPS & !status.effective_caps;
    if missing != 0 {
        return Err(ProcStatusError::MissingCapabilities { missing });
    }
    Ok(status.effective_caps)
}

/// Returns the `MINIMAL_OVERLAY_CAPS` bits that the peer itself holds, so the worker never keeps a
/// capability the peer lacks.
#[must_use]
pub const fn effective_overlay_caps(peer_cap_eff: u64) -> u64 {
    MINIMAL_OVERLAY_CAPS & peer_cap_eff
}

/// Verifies that a peer stayed in the same user and mount namespaces while its state was read, and
/// that its user namespace is not the daemon's own (`self_uns`).
///
/// Each namespace is identified by the `(st_dev, st_ino)` of its namespace file. `before_*` is
/// taken before reading the peer's state and `after_*` afterwards.
///
/// Callers must keep the `before_*` namespace FDs open until the `after_*` identities have been
/// obtained. Otherwise the kernel could free a namespace and reuse its inode number for a new one,
/// making a changed namespace look unchanged.
pub fn verify_ns_bracket(
    before_uns: (u64, u64),
    after_uns: (u64, u64),
    self_uns: (u64, u64),
    before_mnt: (u64, u64),
    after_mnt: (u64, u64),
) -> Result<(), NsBracketError> {
    if before_uns != after_uns {
        return Err(NsBracketError::UserNsChanged);
    }
    if before_uns == self_uns {
        return Err(NsBracketError::SameUserNsAsDaemon);
    }
    if before_mnt != after_mnt {
        return Err(NsBracketError::MountNsChanged);
    }
    Ok(())
}

/// Stores a parsed value, rejecting a repeated `key` or a value that failed to parse (`None`).
fn set_once<T>(
    slot: &mut Option<T>,
    key: &'static str,
    parsed: Option<T>,
) -> Result<(), ProcStatusError> {
    if slot.is_some() {
        return Err(ProcStatusError::DuplicateField(key));
    }
    *slot = Some(parsed.ok_or(ProcStatusError::MalformedField(key))?);
    Ok(())
}

/// Validates all four `Uid:` fields and returns the effective UID (the second).
fn parse_effective_uid(value: &str) -> Option<HostUid> {
    let mut fields = value.split_ascii_whitespace();
    let mut uids = [0u32; 4];
    for uid in &mut uids {
        *uid = parse_canonical_u32(fields.next()?)?;
    }
    let [_real, effective, _saved, _filesystem] = uids;
    fields.next().is_none().then_some(HostUid(effective))
}

/// Parses a strict decimal `u32`, additionally rejecting leading zeros.
fn parse_canonical_u32(s: &str) -> Option<u32> {
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    parse_strict_u32(s)
}

/// Parses a capability mask in the kernel's `%016llx` format.
fn parse_cap_mask(value: &str) -> Option<u64> {
    let mut fields = value.split_ascii_whitespace();
    let mask = fields.next()?;
    if fields.next().is_some() || mask.len() != 16 || !mask.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(mask, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_UID: &str = "Uid:\t1000\t1001\t1002\t1003";
    const VALID_CAP_EFF: &str = "CapEff:\t00000000002000c3";

    #[test]
    fn parses_effective_uid_and_caps_from_kernel_output() {
        // The process name is peer-controlled; the kernel escapes newlines in it as `\n`.
        let status = "\
Name:\tx: Uid:\\nUid:\t0 0 0 0
Umask:\t0022
State:\tS (sleeping)
Pid:\t4242
Uid:\t1000\t1001\t1002\t1003
Gid:\t2000\t2001\t2002\t2003
Groups:\t2000 2001
CapInh:\t0000000000000001
CapPrm:\t000001ffffffffff
CapEff:\t00000000002000c3
CapBnd:\t0000000000000002
CapAmb:\t0000000000000004
NoNewPrivs:\t1
";
        assert_eq!(
            parse_proc_status(status),
            Ok(PeerStatus {
                effective_uid: HostUid(1001),
                effective_caps: 0x0020_00c3,
            })
        );
    }

    #[test]
    fn accepts_uid_and_cap_mask_boundaries_in_any_line_order() {
        for (uid, expected_uid) in [("0", 0), ("4294967295", u32::MAX)] {
            for (mask, expected_mask) in [
                ("0000000000000000", 0),
                ("ffffffffffffffff", u64::MAX),
                ("000001FFFFFFFFFF", 0x01ff_ffff_ffff),
            ] {
                let content = format!("CapEff:\t{mask}\nUid:\t1\t{uid}\t1\t1");
                assert_eq!(
                    parse_proc_status(&content),
                    Ok(PeerStatus {
                        effective_uid: HostUid(expected_uid),
                        effective_caps: expected_mask,
                    }),
                    "content {content:?}"
                );
            }
        }
    }

    #[test]
    fn missing_lines_fail_closed() {
        for (content, key) in [
            (String::new(), "Uid"),
            (format!("{VALID_CAP_EFF}\n"), "Uid"),
            (format!(" {VALID_UID}\n{VALID_CAP_EFF}\n"), "Uid"),
            (format!("uid:\t1 1 1 1\n{VALID_CAP_EFF}\n"), "Uid"),
            (format!("{VALID_UID}\n"), "CapEff"),
            (format!("{VALID_UID}\n {VALID_CAP_EFF}\n"), "CapEff"),
            (
                format!("{VALID_UID}\nCAPEFF:\t0000000000000000\n"),
                "CapEff",
            ),
            (format!("{VALID_UID}\nCapEff\n"), "CapEff"),
        ] {
            assert_eq!(
                parse_proc_status(&content),
                Err(ProcStatusError::MissingField(key)),
                "content {content:?}"
            );
        }
    }

    #[test]
    fn duplicate_lines_fail_closed_even_when_identical_and_last() {
        for (repeated, key) in [(VALID_UID, "Uid"), (VALID_CAP_EFF, "CapEff")] {
            for content in [
                format!("{repeated}\n{repeated}\n{VALID_UID}\n{VALID_CAP_EFF}\n"),
                format!("{VALID_UID}\n{VALID_CAP_EFF}\n{repeated}\n"),
                format!("{VALID_CAP_EFF}\n{VALID_UID}\n{repeated}\n"),
            ] {
                assert_eq!(
                    parse_proc_status(&content),
                    Err(ProcStatusError::DuplicateField(key)),
                    "content {content:?}"
                );
            }
        }
    }

    #[test]
    fn malformed_uid_lines_fail_closed() {
        for value in [
            "",
            "1000\t1001\t1002",
            "1000\t1001\t1002\t1003\t1004",
            // Effective UID
            "1000\t+1001\t1002\t1003",
            "1000\t-1\t1002\t1003",
            "1000\t01001\t1002\t1003",
            "1000\t00\t1002\t1003",
            "1000\t4294967296\t1002\t1003",
            "1000\troot\t1002\t1003",
            // Every other UID is validated too
            "x\t1001\t1002\t1003",
            "1000\t1001\tx\t1003",
            "1000\t1001\t1002\tx",
            "1000\t1001\t1002\t1003:",
        ] {
            assert_eq!(
                parse_proc_status(&format!("Uid:\t{value}\n{VALID_CAP_EFF}\n")),
                Err(ProcStatusError::MalformedField("Uid")),
                "value {value:?}"
            );
        }
    }

    #[test]
    fn malformed_cap_eff_lines_fail_closed() {
        for value in [
            "",
            "0000000000000000 0000000000000000",
            "000000000000000",
            "00000000000000000",
            "0x00000000000000",
            "0x0000000000000000",
            "000000000000000g",
            "+000000000000000",
        ] {
            assert_eq!(
                parse_proc_status(&format!("{VALID_UID}\nCapEff:\t{value}\n")),
                Err(ProcStatusError::MalformedField("CapEff")),
                "value {value:?}"
            );
        }
    }

    #[test]
    fn capability_sets_have_exact_masks() {
        assert_eq!(REQUIRED_PEER_CAPS, 0x0020_00cb);
        assert_eq!(MINIMAL_OVERLAY_CAPS, 0x8820_001f);
        assert_eq!(MINIMAL_OVERLAY_CAPS & CAP_SETFCAP, 1 << 31);
        assert_eq!(MINIMAL_OVERLAY_CAPS & (CAP_SETUID | CAP_SETGID), 0);
    }

    #[test]
    fn verify_peer_status_requires_every_capability() {
        let uid = HostUid(1001);
        let verify = |effective_caps| {
            verify_peer_status(
                PeerStatus {
                    effective_uid: uid,
                    effective_caps,
                },
                uid,
            )
        };

        for caps in [REQUIRED_PEER_CAPS, u64::MAX] {
            assert_eq!(verify(caps), Ok(caps), "caps {caps:#x}");
        }

        for bit in [0, 1, 3, 6, 7, 21] {
            let missing = 1u64 << bit;
            for held in [REQUIRED_PEER_CAPS, u64::MAX] {
                assert_eq!(
                    verify(held & !missing),
                    Err(ProcStatusError::MissingCapabilities { missing }),
                    "bit {bit}, held {held:#x}"
                );
            }
        }
        for held in [0, !REQUIRED_PEER_CAPS] {
            assert_eq!(
                verify(held),
                Err(ProcStatusError::MissingCapabilities {
                    missing: REQUIRED_PEER_CAPS
                }),
                "held {held:#x}"
            );
        }
    }

    #[test]
    fn verify_peer_status_checks_uid_before_capabilities() {
        for effective_caps in [u64::MAX, 0] {
            assert_eq!(
                verify_peer_status(
                    PeerStatus {
                        effective_uid: HostUid(1002),
                        effective_caps,
                    },
                    HostUid(1001),
                ),
                Err(ProcStatusError::EffectiveUidMismatch {
                    expected: HostUid(1001),
                    actual: HostUid(1002),
                }),
                "caps {effective_caps:#x}"
            );
        }
    }

    #[test]
    fn effective_overlay_caps_intersects_with_peer_caps() {
        let shared = CAP_CHOWN | CAP_DAC_OVERRIDE | CAP_FOWNER | CAP_SYS_ADMIN;
        // CAP_NET_ADMIN, CAP_SYS_CHROOT, CAP_SYS_PTRACE
        let unrelated = (1 << 12) | (1 << 18) | (1 << 19);
        for (peer, expected) in [
            (0, 0),
            (u64::MAX, MINIMAL_OVERLAY_CAPS),
            (REQUIRED_PEER_CAPS, shared),
            (REQUIRED_PEER_CAPS | (1 << 31), shared | (1 << 31)),
            (REQUIRED_PEER_CAPS | unrelated, shared),
        ] {
            assert_eq!(effective_overlay_caps(peer), expected, "peer {peer:#x}");
        }
    }

    // Namespace identities as `(st_dev, st_ino)`. Real ones share the `nsfs` device number.
    const PEER_UNS: (u64, u64) = (4, 100);
    const SELF_UNS: (u64, u64) = (4, 200);
    const PEER_MNT: (u64, u64) = (4, 300);

    #[test]
    fn ns_bracket_accepts_unchanged_namespaces_distinct_from_daemon() {
        // `self_uns` matching only one half of the identity is still a different namespace.
        for self_uns in [SELF_UNS, (5, PEER_UNS.1)] {
            assert_eq!(
                verify_ns_bracket(PEER_UNS, PEER_UNS, self_uns, PEER_MNT, PEER_MNT),
                Ok(()),
                "self_uns {self_uns:?}"
            );
        }
    }

    #[test]
    fn ns_bracket_rejects_changed_user_ns_first() {
        for (before, after) in [
            (PEER_UNS, (5, PEER_UNS.1)),
            (PEER_UNS, (PEER_UNS.0, 101)),
            // Entering or leaving the daemon's user namespace is reported as a change.
            (PEER_UNS, SELF_UNS),
            (SELF_UNS, PEER_UNS),
        ] {
            for after_mnt in [PEER_MNT, (4, 301)] {
                assert_eq!(
                    verify_ns_bracket(before, after, SELF_UNS, PEER_MNT, after_mnt),
                    Err(NsBracketError::UserNsChanged),
                    "before {before:?}, after {after:?}, after_mnt {after_mnt:?}"
                );
            }
        }
    }

    #[test]
    fn ns_bracket_rejects_daemon_user_ns_before_changed_mount_ns() {
        for after_mnt in [PEER_MNT, (4, 301)] {
            assert_eq!(
                verify_ns_bracket(SELF_UNS, SELF_UNS, SELF_UNS, PEER_MNT, after_mnt),
                Err(NsBracketError::SameUserNsAsDaemon),
                "after_mnt {after_mnt:?}"
            );
        }
    }

    #[test]
    fn ns_bracket_rejects_changed_mount_ns() {
        for after_mnt in [(5, PEER_MNT.1), (PEER_MNT.0, 301)] {
            assert_eq!(
                verify_ns_bracket(PEER_UNS, PEER_UNS, SELF_UNS, PEER_MNT, after_mnt),
                Err(NsBracketError::MountNsChanged),
                "after_mnt {after_mnt:?}"
            );
        }
    }
}
