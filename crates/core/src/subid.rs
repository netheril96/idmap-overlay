use std::error::Error;
use std::fmt;

use crate::ids::{HostId, HostUid, IdRange, RangeError, parse_strict_u32};

/// Error returned while parsing `/etc/subuid` or `/etc/subgid`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubidError {
    /// The peer's primary ID was invalid (e.g. `u32::MAX`).
    InvalidPrimaryId { id: u32, source: RangeError },
    /// A line matching the peer in `/etc/subuid` or `/etc/subgid` was malformed.
    MalformedLine { line: usize, reason: SubidLineError },
}

/// Specific reason a peer-matching `/etc/sub{u,g}id` line was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubidLineError {
    /// Line did not have exactly three `:`-separated fields (`name:start:count`).
    WrongFieldCount,
    /// Subordinate range start was not a valid unsigned 32-bit decimal integer.
    InvalidStart,
    /// Subordinate range length was not a valid unsigned 32-bit decimal integer.
    InvalidLength,
    /// Subordinate range violated Linux ID range invariants (`len == 0` or `start + len > u32::MAX`).
    InvalidRange(RangeError),
}

impl fmt::Display for SubidLineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongFieldCount => {
                write!(
                    f,
                    "expected exactly 3 colon-separated fields (user:start:len)"
                )
            }
            Self::InvalidStart => write!(f, "invalid range start"),
            Self::InvalidLength => write!(f, "invalid range length"),
            Self::InvalidRange(err) => write!(f, "{err}"),
        }
    }
}

impl fmt::Display for SubidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrimaryId { id, source } => {
                write!(f, "invalid primary host ID {id}: {source}")
            }
            Self::MalformedLine { line, reason } => {
                write!(f, "malformed subid entry on line {line}: {reason}")
            }
        }
    }
}

impl Error for SubidError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidPrimaryId { source, .. } => Some(source),
            Self::MalformedLine {
                reason: SubidLineError::InvalidRange(err),
                ..
            } => Some(err),
            Self::MalformedLine { .. } => None,
        }
    }
}

/// Normalized set of host ID ranges authorized for an unprivileged peer (`{primary_id, 1}`
/// union all matching `/etc/sub{u,g}id` entries), with host ID `0` unconditionally excluded.
///
/// Invariants enforced at construction:
/// - Host ID `0` is never present in any stored interval (singleton `[0, 1)` is dropped and
///   `[0, len)` with `len > 1` is trimmed to `[1, len)`).
/// - Intervals are stored sorted, pairwise-disjoint, and non-adjacent (adjacent and
///   overlapping entries are coalesced so containment queries across adjacent entries work
///   in `O(log K)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedRanges<D: HostId> {
    ranges: Vec<IdRange<D>>,
}

impl<D: HostId> AllowedRanges<D> {
    /// Builds a normalized `AllowedRanges<D>`, unconditionally stripping host ID `0` and
    /// sorting/merging overlapping or adjacent ranges.
    #[must_use]
    pub fn from_ranges(ranges: Vec<IdRange<D>>) -> Self {
        let mut sanitized: Vec<IdRange<D>> = Vec::with_capacity(ranges.len());
        for range in ranges {
            if range.start().raw() == 0 {
                let len = range.len();
                if len > 1 {
                    // Safe: start=1, len-1 >= 1, and 1 + (len - 1) == len <= u32::MAX.
                    sanitized.push(IdRange::new_validated(D::from_raw(1), len - 1));
                }
            } else {
                sanitized.push(range);
            }
        }
        if sanitized.is_empty() {
            return Self { ranges: sanitized };
        }
        sanitized.sort_unstable_by_key(|r| (r.start().raw(), r.end_exclusive()));
        let mut merged: Vec<IdRange<D>> = Vec::with_capacity(sanitized.len());
        for next in sanitized {
            if let Some(prev) = merged.last_mut()
                && u64::from(next.start().raw()) <= prev.end_exclusive()
            {
                let new_end = prev.end_exclusive().max(next.end_exclusive());
                let new_len = (new_end - u64::from(prev.start().raw())) as u32;
                *prev = IdRange::new_validated(prev.start(), new_len);
                continue;
            }
            merged.push(next);
        }
        Self { ranges: merged }
    }

    /// Returns the sorted, coalesced, non-adjacent allowed intervals.
    #[must_use]
    pub fn ranges(&self) -> &[IdRange<D>] {
        &self.ranges
    }

    /// Returns `true` if `id` is authorized.
    #[must_use]
    pub fn contains(&self, id: D) -> bool {
        let idx = self.ranges.partition_point(|r| r.start() <= id);
        if idx == 0 {
            return false;
        }
        self.ranges[idx - 1].contains(id)
    }

    /// Returns `true` if every ID in `range` is authorized.
    #[must_use]
    pub fn contains_id_range(&self, range: IdRange<D>) -> bool {
        let idx = self.ranges.partition_point(|r| r.start() <= range.start());
        if idx == 0 {
            return false;
        }
        // Because overlapping and adjacent ranges are merged at construction,
        // a contiguous interval is covered by the union iff it is covered by a single
        // merged interval.
        self.ranges[idx - 1].contains_range(range)
    }

    /// Returns `true` if `[start, start + len)` is a valid non-empty ID range completely
    /// covered by the authorized ranges.
    #[must_use]
    pub fn contains_range(&self, start: D, len: u32) -> bool {
        IdRange::new(start, len).is_ok_and(|range| self.contains_id_range(range))
    }
}

/// Returns `true` if `username` may be used as a subid lookup key.
///
/// An all-digit name would be read as another user's UID, `root` must never grant ranges to a
/// peer, and an empty name or one containing `:` cannot be a valid key.
fn is_matchable_username(username: &str) -> bool {
    !username.is_empty()
        && username != "root"
        && !username.contains(':')
        && !username.bytes().all(|b| b.is_ascii_digit())
}

/// Parses `/etc/subuid` or `/etc/subgid` content for a peer identified strictly by `HostUid`.
///
/// Per `subuid(5)` and `subgid(5)`, both files are keyed by the peer's login name or numeric
/// **UID** (never GID). A numeric key must be the canonical decimal UID (`1001`, not `01001`).
/// Empty, all-digit, `root`, and `:`-containing usernames are ignored, leaving only the numeric
/// key. `primary_id` (`cred.uid` for UIDs, `cred.gid` for GIDs) is always included as a singleton
/// range `{primary_id, 1}` alongside any matching subordinate ranges.
///
/// Blank lines and `#` comment lines are ignored. Lines matching other users are skipped.
/// Any malformed line matching the peer fails closed with `SubidError::MalformedLine`.
pub fn parse_subid_ranges<D: HostId>(
    peer_uid: HostUid,
    peer_username: Option<&str>,
    primary_id: D,
    content: &str,
) -> Result<AllowedRanges<D>, SubidError> {
    let primary_range =
        IdRange::single(primary_id).map_err(|source| SubidError::InvalidPrimaryId {
            id: primary_id.raw(),
            source,
        })?;

    let numeric_key = peer_uid.raw().to_string();
    let username_key = peer_username.filter(|name| is_matchable_username(name));

    let mut ranges = vec![primary_range];
    let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let mut parts = line.split(':');
        let key = parts.next().unwrap_or("");
        if key != numeric_key && Some(key) != username_key {
            continue;
        }

        let Some(start_str) = parts.next() else {
            return Err(SubidError::MalformedLine {
                line: line_no,
                reason: SubidLineError::WrongFieldCount,
            });
        };
        let Some(len_str) = parts.next() else {
            return Err(SubidError::MalformedLine {
                line: line_no,
                reason: SubidLineError::WrongFieldCount,
            });
        };
        if parts.next().is_some() {
            return Err(SubidError::MalformedLine {
                line: line_no,
                reason: SubidLineError::WrongFieldCount,
            });
        }

        let start = parse_strict_u32(start_str).ok_or(SubidError::MalformedLine {
            line: line_no,
            reason: SubidLineError::InvalidStart,
        })?;
        let len = parse_strict_u32(len_str).ok_or(SubidError::MalformedLine {
            line: line_no,
            reason: SubidLineError::InvalidLength,
        })?;

        let range =
            IdRange::new(D::from_raw(start), len).map_err(|err| SubidError::MalformedLine {
                line: line_no,
                reason: SubidLineError::InvalidRange(err),
            })?;
        ranges.push(range);
    }

    Ok(AllowedRanges::from_ranges(ranges))
}

/// Returns `true` if `/etc/nsswitch.conf` content permits using `/etc/subuid` and `/etc/subgid`.
///
/// They are permitted when no `subid:` line exists, or when the first service on the only `subid:`
/// line is exactly `files`. Later services are ignored because `libsubid` uses a single source, not
/// a fallback chain: `subid: sss files` means `sss`, so the local files may be stale.
///
/// Everything after `#` is a comment and a leading UTF-8 BOM is ignored. The database name is
/// case-insensitive (as in `libsubid`); the service name is case-sensitive.
///
/// Fails closed (`false`) if any non-blank line of any database lacks a `:`, if `subid:` appears
/// more than once, or if its `[...]` action lists are unclosed, nested, or unmatched.
#[must_use]
pub fn nsswitch_allows_subid_files(content: &str) -> bool {
    let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let mut files_is_source = None;

    for line in content.lines() {
        let line = line.split_once('#').map_or(line, |(before, _)| before);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((database, services)) = line.split_once(':') else {
            return false;
        };
        if !database.trim().eq_ignore_ascii_case("subid") {
            continue;
        }
        if files_is_source.is_some() {
            return false;
        }
        files_is_source = Some(
            has_balanced_action_lists(services)
                && services.split_whitespace().next() == Some("files"),
        );
    }

    files_is_source.unwrap_or(true)
}

/// Returns `true` if every `[` in `services` is closed by a `]` before the next `[`.
fn has_balanced_action_lists(services: &str) -> bool {
    let mut in_action = false;
    for ch in services.chars() {
        match (ch, in_action) {
            ('[', false) => in_action = true,
            (']', true) => in_action = false,
            ('[', true) | (']', false) => return false,
            _ => {}
        }
    }
    !in_action
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::HostGid;

    #[test]
    fn subgid_lookup_keyed_by_host_uid_when_uid_differs_from_gid() {
        // Peer has uid=1001, gid=2002. /etc/subgid is keyed by uid (1001 or "ext"), NOT gid (2002).
        let subgid = "\
2002:900000:65536
1001:165536:65536
";
        let allowed =
            parse_subid_ranges(HostUid(1001), Some("ext"), HostGid(2002), subgid).unwrap();

        // Primary GID 2002 is included
        assert!(allowed.contains(HostGid(2002)));
        assert!(allowed.contains_range(HostGid(2002), 1));
        assert!(!allowed.contains(HostGid(1001)));

        // Subordinate GID range from uid=1001 entry is included
        assert!(allowed.contains_range(HostGid(165536), 65536));

        // Entry keyed by "2002" (peer's GID, not UID) MUST NOT be granted
        assert!(!allowed.contains(HostGid(900000)));
        assert!(!allowed.contains_range(HostGid(900000), 1));
    }

    #[test]
    fn matches_both_username_and_numeric_uid_and_merges_adjacent_ranges() {
        let content = "\
# comment line
   # indented comment

ext:165536:65536\r\n\
other:100000:65536\n\
1001:231072:65536\r\n\
ext:1002:10\n\
";
        let allowed =
            parse_subid_ranges(HostUid(1001), Some("ext"), HostUid(1001), content).unwrap();

        // 1001 (primary) + 1002..1012 merge into [1001, 1012) (len 11)
        assert!(allowed.contains_range(HostUid(1001), 11));
        assert!(!allowed.contains(HostUid(1012)));

        // 165536..231072 + 231072..296608 merge into [165536, 296608) (len 131072)
        assert!(allowed.contains_range(HostUid(165536), 131072));
        // Span crossing the boundary between the two adjacent subid entries works!
        assert!(allowed.contains_range(HostUid(231070), 10));
        assert!(!allowed.contains(HostUid(165535)));
        assert!(!allowed.contains(HostUid(296608)));

        // Unrelated user's range excluded
        assert!(!allowed.contains(HostUid(100000)));

        // Verify normalized merged representation
        assert_eq!(
            allowed.ranges(),
            &[
                IdRange::new(HostUid(1001), 11).unwrap(),
                IdRange::new(HostUid(165536), 131072).unwrap(),
            ]
        );
    }

    #[test]
    fn handles_empty_content_and_utf8_bom() {
        let empty = parse_subid_ranges(HostUid(1001), None, HostUid(1001), "").unwrap();
        assert_eq!(empty.ranges(), &[IdRange::single(HostUid(1001)).unwrap()]);

        let with_bom = "\u{FEFF}ext:165536:65536\n";
        let parsed =
            parse_subid_ranges(HostUid(1001), Some("ext"), HostUid(1001), with_bom).unwrap();
        assert!(parsed.contains_range(HostUid(165536), 65536));
    }

    #[test]
    fn unrelated_malformed_lines_do_not_break_peer() {
        let content = "\
baduser:notanumber:65536
corruptlinewithoutcolons
another:1000:0
overflow:4294967295:10
ext:165536:65536
";
        let allowed =
            parse_subid_ranges(HostUid(1001), Some("ext"), HostUid(1001), content).unwrap();
        assert!(allowed.contains_range(HostUid(165536), 65536));
    }

    #[test]
    fn malformed_lines_matching_peer_fail_closed() {
        let cases = [
            ("ext\n", SubidLineError::WrongFieldCount),
            ("ext:165536\n", SubidLineError::WrongFieldCount),
            ("ext:165536:65536:extra\n", SubidLineError::WrongFieldCount),
            ("ext:165536:65536:\n", SubidLineError::WrongFieldCount),
            ("ext:abc:65536\n", SubidLineError::InvalidStart),
            ("ext:+165536:65536\n", SubidLineError::InvalidStart),
            ("ext:-1:65536\n", SubidLineError::InvalidStart),
            ("ext: 165536:65536\n", SubidLineError::InvalidStart),
            ("ext:165536:abc\n", SubidLineError::InvalidLength),
            ("ext:165536:65536 \n", SubidLineError::InvalidLength),
            (
                "ext:165536:0\n",
                SubidLineError::InvalidRange(RangeError::ZeroLength),
            ),
            (
                "1001:4294967295:1\n",
                SubidLineError::InvalidRange(RangeError::OutOfBounds {
                    start: u32::MAX,
                    len: 1,
                }),
            ),
            (
                "ext:4294967290:10\n",
                SubidLineError::InvalidRange(RangeError::OutOfBounds {
                    start: 4_294_967_290,
                    len: 10,
                }),
            ),
        ];

        for (content, expected) in cases {
            let err = parse_subid_ranges(HostUid(1001), Some("ext"), HostUid(1001), content)
                .expect_err(&format!("expected failure for {content:?}"));
            assert_eq!(
                err,
                SubidError::MalformedLine {
                    line: 1,
                    reason: expected,
                }
            );
        }
    }

    #[test]
    fn boundary_u32_max_subid_entry_and_invalid_primary_id() {
        let content = "ext:4294967294:1\n";
        let allowed =
            parse_subid_ranges(HostUid(1001), Some("ext"), HostUid(1001), content).unwrap();
        assert!(allowed.contains(HostUid(u32::MAX - 1)));
        assert!(!allowed.contains(HostUid(u32::MAX)));
        assert!(!allowed.contains_range(HostUid(u32::MAX - 1), 2));
        assert!(!allowed.contains_range(HostUid(1001), 0));

        assert!(matches!(
            parse_subid_ranges(HostUid(1001), Some("ext"), HostUid(u32::MAX), ""),
            Err(SubidError::InvalidPrimaryId { id: u32::MAX, .. })
        ));
    }

    #[test]
    fn host_zero_is_unconditionally_stripped_from_allowed_ranges() {
        // primary_id == 0 (e.g. cred.gid == 0) with no subids -> empty AllowedRanges
        let only_zero = parse_subid_ranges(HostUid(1001), Some("ext"), HostGid(0), "").unwrap();
        assert!(only_zero.ranges().is_empty());
        assert!(!only_zero.contains(HostGid(0)));
        assert!(!only_zero.contains_range(HostGid(0), 1));

        // subid entry `ext:0:1` dropped cleanly
        let zero_len_one =
            parse_subid_ranges(HostUid(1001), Some("ext"), HostGid(0), "ext:0:1\n").unwrap();
        assert!(zero_len_one.ranges().is_empty());
        assert!(!zero_len_one.contains(HostGid(0)));

        // subid entry `ext:0:1000` trimmed to [1, 1000) (len 999)
        let zero_len_1000 =
            parse_subid_ranges(HostUid(1001), Some("ext"), HostGid(1001), "ext:0:1000\n").unwrap();
        assert!(!zero_len_1000.contains(HostGid(0)));
        assert!(!zero_len_1000.contains_range(HostGid(0), 1000));
        assert!(zero_len_1000.contains_range(HostGid(1), 999));
        assert!(!zero_len_1000.contains(HostGid(1000)));
        assert!(zero_len_1000.contains(HostGid(1001)));
        assert_eq!(
            zero_len_1000.ranges(),
            &[
                IdRange::new(HostGid(1), 999).unwrap(),
                IdRange::single(HostGid(1001)).unwrap(),
            ]
        );

        // Full-range `ext:0:4294967295` (u32::MAX) trimmed to [1, u32::MAX) without overflow/underflow
        let full_from_zero =
            parse_subid_ranges(HostUid(1001), Some("ext"), HostGid(0), "ext:0:4294967295\n")
                .unwrap();
        assert!(!full_from_zero.contains(HostGid(0)));
        assert!(full_from_zero.contains(HostGid(1)));
        assert!(full_from_zero.contains(HostGid(u32::MAX - 1)));
        assert!(!full_from_zero.contains(HostGid(u32::MAX)));
        assert_eq!(
            full_from_zero.ranges(),
            &[IdRange::new(HostGid(1), u32::MAX - 1).unwrap()]
        );
    }

    #[test]
    fn handles_none_and_empty_peer_username() {
        let content = "\
:165536:65536
ext:231072:65536
1001:300000:65536
";
        // peer_username = None: numeric UID matches, username and empty-key lines do not
        let none_user = parse_subid_ranges(HostUid(1001), None, HostUid(1001), content).unwrap();
        assert!(none_user.contains_range(HostUid(300000), 65536));
        assert!(!none_user.contains(HostUid(165536)));
        assert!(!none_user.contains(HostUid(231072)));

        // peer_username = Some(""): empty-key line `:165536:65536` MUST NOT match
        let empty_user =
            parse_subid_ranges(HostUid(1001), Some(""), HostUid(1001), content).unwrap();
        assert!(empty_user.contains_range(HostUid(300000), 65536));
        assert!(!empty_user.contains(HostUid(165536)));
        assert!(!empty_user.contains(HostUid(231072)));
    }

    fn key_grants_range(peer_uid: u32, peer_username: Option<&str>, key: &str) -> bool {
        let content = format!("{key}:300000:10\n");
        parse_subid_ranges(
            HostUid(peer_uid),
            peer_username,
            HostUid(peer_uid),
            &content,
        )
        .unwrap()
        .contains_range(HostUid(300_000), 10)
    }

    #[test]
    fn numeric_key_matches_only_canonical_decimal_uid() {
        let cases = [
            (1001, "1001", true),
            (1001, "01001", false),
            (1001, "+1001", false),
            (1001, "-1001", false),
            (1001, " 1001", false),
            (1001, "4294968297", false), // 2^32 + 1001
            (0, "0", true),
            (0, "00", false),
            (0, "+0", false),
        ];
        for (uid, key, expected) in cases {
            assert_eq!(
                key_grants_range(uid, None, key),
                expected,
                "uid {uid}, key {key:?}"
            );
        }
    }

    #[test]
    fn ambiguous_usernames_never_match_but_numeric_key_still_does() {
        for (uid, username) in [
            (1001, "1002"),
            (1001, "01001"),
            (1001, "root"),
            (0, "root"),
            (1001, "a:b"),
        ] {
            assert!(
                !key_grants_range(uid, Some(username), username),
                "uid {uid}, username {username:?} must not match"
            );
            assert!(
                key_grants_range(uid, Some(username), &uid.to_string()),
                "uid {uid}, username {username:?} must keep the numeric key"
            );
        }

        // Only exact `root` and all-digit names are ambiguous.
        for username in ["1000a", "u1000", "rootless"] {
            assert!(
                key_grants_range(1001, Some(username), username),
                "username {username:?} must match"
            );
        }
    }

    #[test]
    fn from_ranges_merges_overlapping_duplicate_and_nested_intervals() {
        let allowed = AllowedRanges::from_ranges(vec![
            IdRange::new(HostUid(100), 100).unwrap(), // [100, 200)
            IdRange::new(HostUid(120), 30).unwrap(),  // [120, 150) nested
            IdRange::new(HostUid(100), 100).unwrap(), // [100, 200) duplicate
            IdRange::new(HostUid(180), 40).unwrap(),  // [180, 220) overlapping
            IdRange::new(HostUid(0), 10).unwrap(),    // [0, 10) -> trimmed to [1, 10)
            IdRange::new(HostUid(10), 5).unwrap(),    // [10, 15) adjacent to trimmed [1, 10)
        ]);
        assert_eq!(
            allowed.ranges(),
            &[
                IdRange::new(HostUid(1), 14).unwrap(),
                IdRange::new(HostUid(100), 120).unwrap(),
            ]
        );
        assert!(!allowed.contains(HostUid(0)));
        assert!(allowed.contains_range(HostUid(1), 14));
        assert!(allowed.contains_range(HostUid(100), 120));
        assert!(!allowed.contains(HostUid(220)));
    }

    #[test]
    fn nsswitch_allows_files_only_when_subid_is_absent_or_files_is_first() {
        let cases = [
            // Absent `subid:`
            ("", true),
            (
                "passwd: files sss\n\nhosts: dns [!UNAVAIL=return] files\n",
                true,
            ),
            ("passwd: sss\nmysubid: sss\n", true),
            // Single service, spacing, and line endings
            ("subid: files", true),
            ("subid:files\n", true),
            (" subid : \t files \r\n", true),
            ("subid: sss\n", false),
            (" subid : sss\r\n", false),
            ("subid:\n", false),
            ("subid: FILES\n", false),
            // Case-insensitive database name
            ("SUBID: files\n", true),
            ("SUBID: sss\n", false),
            // Comments
            ("# subid: sss\n", true),
            ("# no colon here\n", true),
            ("# subid: files\nsubid: sss\n", false),
            ("subid: sss # files\n", false),
            ("subid: files # sss: [\n", true),
            // Only the first service counts, and action lists are not services
            ("subid: files sss\n", true),
            ("subid: files [SUCCESS=return]\n", true),
            ("subid: sss files\n", false),
            ("subid: sss [NOTFOUND=return] files\n", false),
            ("subid: [NOTFOUND=return] files\n", false),
            ("subid: files[SUCCESS=return]\n", false),
            ("subid: fi[NOTFOUND=return]les\n", false),
            // Lookalike names
            ("subid: myfiles\n", false),
            ("subid: files2\n", false),
            ("mysubid: files\nsubid: sss\n", false),
            // Leading UTF-8 BOM
            ("\u{FEFF}subid: files\n", true),
            ("\u{FEFF}subid: sss\n", false),
        ];
        for (content, expected) in cases {
            assert_eq!(
                nsswitch_allows_subid_files(content),
                expected,
                "content {content:?}"
            );
        }
    }

    #[test]
    fn nsswitch_malformed_or_ambiguous_content_fails_closed() {
        for content in [
            "subid: files\nsubid: sss\n",
            "subid: sss\nsubid: files\n",
            "subid: files\nsubid: files\n",
            "subid: files\nSUBID: sss\n",
            "subid: files\nSUBID: files\n",
            "subid: files [NOTFOUND=return\n",
            "subid: files [NOTFOUND=[return]\n",
            "subid: files ]\n",
            "garbage\nsubid: files\n",
            "subid: files\ngarbage\n",
            "passwd files\n",
        ] {
            assert!(
                !nsswitch_allows_subid_files(content),
                "content {content:?} must fail closed"
            );
        }
    }
}
