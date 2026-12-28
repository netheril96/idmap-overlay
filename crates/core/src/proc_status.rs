use std::error::Error;
use std::fmt;

use crate::ids::{HostUid, parse_strict_u32};

const UID_KEY: &str = "Uid";
const CAP_EFF_KEY: &str = "CapEff";

/// Error returned while parsing `/proc/<pid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcStatusError {
    /// A required line was absent.
    MissingField(&'static str),
    /// A required line appeared more than once.
    DuplicateField(&'static str),
    /// A required line did not have the exact format the kernel writes.
    MalformedField(&'static str),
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
        }
    }
}

impl Error for ProcStatusError {}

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
}
