use std::error::Error;
use std::fmt;

use crate::ids::{IdDomain, MAX_USERNS_EXTENTS, RangeError, UserNsExtent, parse_strict_u32};

/// Specific reason a line in `/proc/<pid>/{uid,gid}_map` was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcMapLineError {
    /// Line did not contain exactly three whitespace-separated fields (`inside outside len`).
    WrongFieldCount,
    /// `inside` field was not a valid unsigned 32-bit decimal integer.
    InvalidInside,
    /// `outside` field was not a valid unsigned 32-bit decimal integer.
    InvalidOutside,
    /// `len` field was not a valid unsigned 32-bit decimal integer.
    InvalidLength,
    /// Extent violated Linux ID range invariants (`len == 0` or `start + len > u32::MAX`).
    InvalidRange(RangeError),
}

impl fmt::Display for ProcMapLineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongFieldCount => {
                write!(
                    f,
                    "expected exactly 3 whitespace-separated fields (inside outside len)"
                )
            }
            Self::InvalidInside => write!(f, "invalid inside ID"),
            Self::InvalidOutside => write!(f, "invalid outside ID"),
            Self::InvalidLength => write!(f, "invalid extent length"),
            Self::InvalidRange(err) => write!(f, "{err}"),
        }
    }
}

/// Error returned while parsing or validating a `/proc/<pid>/{uid,gid}_map`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcMapError {
    /// Map contained no extents.
    EmptyMap,
    /// Map exceeded Linux's hard limit of `MAX_USERNS_EXTENTS` (340) extents.
    ///
    /// `parse_proc_idmap` stops at the first excess line, so `count` is a lower bound there.
    TooManyExtents { count: usize, max: usize },
    /// A line in the map was malformed.
    MalformedLine {
        line: usize,
        reason: ProcMapLineError,
    },
    /// Two extents overlapped on their `inside` ID intervals.
    OverlappingInside {
        first_start: u32,
        first_len: u32,
        second_start: u32,
        second_len: u32,
    },
    /// Two extents overlapped on their `outside` ID intervals.
    OverlappingOutside {
        first_start: u32,
        first_len: u32,
        second_start: u32,
        second_len: u32,
    },
}

impl fmt::Display for ProcMapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyMap => write!(f, "user namespace ID map is empty"),
            Self::TooManyExtents { count, max } => {
                write!(
                    f,
                    "user namespace ID map has at least {count} extents (max {max})"
                )
            }
            Self::MalformedLine { line, reason } => {
                write!(f, "malformed ID map entry on line {line}: {reason}")
            }
            Self::OverlappingInside {
                first_start,
                first_len,
                second_start,
                second_len,
            } => write!(
                f,
                "overlapping inside intervals [{first_start}, {first_start}+{first_len}) and [{second_start}, {second_start}+{second_len})"
            ),
            Self::OverlappingOutside {
                first_start,
                first_len,
                second_start,
                second_len,
            } => write!(
                f,
                "overlapping outside intervals [{first_start}, {first_start}+{first_len}) and [{second_start}, {second_start}+{second_len})"
            ),
        }
    }
}

impl Error for ProcMapError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::MalformedLine {
                reason: ProcMapLineError::InvalidRange(err),
                ..
            } => Some(err),
            _ => None,
        }
    }
}

/// A validated, non-empty, bijective user namespace ID map parsed from `/proc/<pid>/{uid,gid}_map`.
///
/// Invariants enforced at construction:
/// - `1 <= extents.len() <= MAX_USERNS_EXTENTS` (340)
/// - Every extent has `len > 0` and `start + len <= u32::MAX` on both sides
/// - Extents are canonically sorted by `inside` start
/// - Both `inside` intervals and `outside` intervals are pairwise disjoint
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserNsMap<Inside, Outside>
where
    Inside: IdDomain,
    Outside: IdDomain<Axis = Inside::Axis>,
{
    extents: Vec<UserNsExtent<Inside, Outside>>,
}

impl<Inside, Outside> UserNsMap<Inside, Outside>
where
    Inside: IdDomain,
    Outside: IdDomain<Axis = Inside::Axis>,
{
    /// Constructs a validated `UserNsMap` from extents, enforcing non-emptiness,
    /// kernel extent limit, and disjointness on both `inside` and `outside` intervals.
    pub fn new(mut extents: Vec<UserNsExtent<Inside, Outside>>) -> Result<Self, ProcMapError> {
        if extents.is_empty() {
            return Err(ProcMapError::EmptyMap);
        }
        if extents.len() > MAX_USERNS_EXTENTS {
            return Err(ProcMapError::TooManyExtents {
                count: extents.len(),
                max: MAX_USERNS_EXTENTS,
            });
        }

        // Canonicalize by `inside` start and verify inside disjointness.
        extents.sort_unstable_by_key(|e| (e.inside().raw(), e.len()));
        for pair in extents.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            if a.inside_end_exclusive() > u64::from(b.inside().raw()) {
                return Err(ProcMapError::OverlappingInside {
                    first_start: a.inside().raw(),
                    first_len: a.len(),
                    second_start: b.inside().raw(),
                    second_len: b.len(),
                });
            }
        }

        // Verify outside disjointness.
        let mut by_outside: Vec<UserNsExtent<Inside, Outside>> = extents.clone();
        by_outside.sort_unstable_by_key(|e| (e.outside().raw(), e.len()));
        for pair in by_outside.windows(2) {
            let (a, b) = (pair[0], pair[1]);
            if a.outside_end_exclusive() > u64::from(b.outside().raw()) {
                return Err(ProcMapError::OverlappingOutside {
                    first_start: a.outside().raw(),
                    first_len: a.len(),
                    second_start: b.outside().raw(),
                    second_len: b.len(),
                });
            }
        }

        Ok(Self { extents })
    }

    /// Returns the validated extents sorted by `inside` start.
    #[must_use]
    pub fn extents(&self) -> &[UserNsExtent<Inside, Outside>] {
        &self.extents
    }

    /// Finds the unique extent whose `inside` interval contains `id`, if any.
    #[must_use]
    pub fn find_extent_containing(&self, id: Inside) -> Option<UserNsExtent<Inside, Outside>> {
        let idx = self.extents.partition_point(|e| e.inside() <= id);
        if idx == 0 {
            return None;
        }
        let ext = self.extents[idx - 1];
        if ext.inside_range().contains(id) {
            Some(ext)
        } else {
            None
        }
    }

    /// Translates `id` from `Inside` to `Outside` if mapped.
    #[must_use]
    pub fn translate_inside(&self, id: Inside) -> Option<Outside> {
        self.find_extent_containing(id)
            .and_then(|ext| ext.translate(id))
    }

    /// Reverse-translates `id` from `Outside` to `Inside` if mapped.
    #[must_use]
    pub fn reverse_translate_outside(&self, id: Outside) -> Option<Inside> {
        self.extents
            .iter()
            .find_map(|ext| ext.reverse_translate(id))
    }

    /// Returns `true` if `id` is mapped on the inside of this user namespace map.
    #[must_use]
    pub fn contains_inside(&self, id: Inside) -> bool {
        self.find_extent_containing(id).is_some()
    }

    /// Returns the lowest mapped `inside` ID (guaranteed to exist since maps are non-empty).
    #[must_use]
    pub fn first_inside(&self) -> Inside {
        self.extents[0].inside()
    }
}

/// Parses Linux `/proc/<pid>/uid_map` or `/proc/<pid>/gid_map` text into a validated `UserNsMap`.
///
/// Handles real kernel space-padded lines (e.g. `"         0       1001          1\n"`),
/// validates `len > 0` and `start + len <= u32::MAX` on both sides, rejects empty maps,
/// enforces `<= MAX_USERNS_EXTENTS` (340), and verifies disjointness on both `inside` and
/// `outside` intervals.
///
/// If line `MAX_USERNS_EXTENTS + 1` exists, parsing stops there with `TooManyExtents`, whatever
/// that line contains.
pub fn parse_proc_idmap<Inside, Outside>(
    content: &str,
) -> Result<UserNsMap<Inside, Outside>, ProcMapError>
where
    Inside: IdDomain,
    Outside: IdDomain<Axis = Inside::Axis>,
{
    if content.trim().is_empty() {
        return Err(ProcMapError::EmptyMap);
    }

    let mut extents = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if line_no > MAX_USERNS_EXTENTS {
            return Err(ProcMapError::TooManyExtents {
                count: line_no,
                max: MAX_USERNS_EXTENTS,
            });
        }
        let mut fields = line.split_ascii_whitespace();
        let Some(inside_str) = fields.next() else {
            return Err(ProcMapError::MalformedLine {
                line: line_no,
                reason: ProcMapLineError::WrongFieldCount,
            });
        };
        let Some(outside_str) = fields.next() else {
            return Err(ProcMapError::MalformedLine {
                line: line_no,
                reason: ProcMapLineError::WrongFieldCount,
            });
        };
        let Some(len_str) = fields.next() else {
            return Err(ProcMapError::MalformedLine {
                line: line_no,
                reason: ProcMapLineError::WrongFieldCount,
            });
        };
        if fields.next().is_some() {
            return Err(ProcMapError::MalformedLine {
                line: line_no,
                reason: ProcMapLineError::WrongFieldCount,
            });
        }

        let inside = parse_strict_u32(inside_str).ok_or(ProcMapError::MalformedLine {
            line: line_no,
            reason: ProcMapLineError::InvalidInside,
        })?;
        let outside = parse_strict_u32(outside_str).ok_or(ProcMapError::MalformedLine {
            line: line_no,
            reason: ProcMapLineError::InvalidOutside,
        })?;
        let len = parse_strict_u32(len_str).ok_or(ProcMapError::MalformedLine {
            line: line_no,
            reason: ProcMapLineError::InvalidLength,
        })?;

        let extent = UserNsExtent::new(Inside::from_raw(inside), Outside::from_raw(outside), len)
            .map_err(|err| ProcMapError::MalformedLine {
            line: line_no,
            reason: ProcMapLineError::InvalidRange(err),
        })?;
        extents.push(extent);
    }

    UserNsMap::new(extents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{HostGid, HostUid, PauseGid, PauseUid};

    #[test]
    fn parses_real_kernel_space_padded_proc_uid_map() {
        let kernel_output = "\
         0       1001          1
         1     165536      65536
";
        let map = parse_proc_idmap::<PauseUid, HostUid>(kernel_output).unwrap();
        assert_eq!(map.extents().len(), 2);
        assert_eq!(map.first_inside(), PauseUid(0));
        assert!(map.contains_inside(PauseUid(0)));
        assert!(map.contains_inside(PauseUid(1)));
        assert!(map.contains_inside(PauseUid(65536)));
        assert!(!map.contains_inside(PauseUid(65537)));

        assert_eq!(map.translate_inside(PauseUid(0)), Some(HostUid(1001)));
        assert_eq!(map.translate_inside(PauseUid(1)), Some(HostUid(165536)));
        assert_eq!(map.translate_inside(PauseUid(1001)), Some(HostUid(166536)));
        assert_eq!(map.translate_inside(PauseUid(65536)), Some(HostUid(231071)));
        assert_eq!(map.translate_inside(PauseUid(65537)), None);

        assert_eq!(
            map.reverse_translate_outside(HostUid(1001)),
            Some(PauseUid(0))
        );
        assert_eq!(
            map.reverse_translate_outside(HostUid(166536)),
            Some(PauseUid(1001))
        );
        assert_eq!(map.reverse_translate_outside(HostUid(0)), None);
    }

    #[test]
    fn canonicalizes_unsorted_input_and_handles_crlf() {
        let input = "  100 20000 50\r\n   10 10000 20\r\n";
        let map = parse_proc_idmap::<PauseGid, HostGid>(input).unwrap();
        assert_eq!(map.first_inside(), PauseGid(10));
        assert_eq!(map.extents()[0].inside(), PauseGid(10));
        assert_eq!(map.extents()[1].inside(), PauseGid(100));
        assert_eq!(map.translate_inside(PauseGid(15)), Some(HostGid(10005)));
        assert_eq!(map.translate_inside(PauseGid(149)), Some(HostGid(20049)));
        assert_eq!(map.translate_inside(PauseGid(150)), None);
    }

    #[test]
    fn rejects_empty_and_whitespace_only_maps() {
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>(""),
            Err(ProcMapError::EmptyMap)
        );
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>("   \n\t\n"),
            Err(ProcMapError::EmptyMap)
        );
        assert_eq!(
            UserNsMap::<PauseUid, HostUid>::new(vec![]),
            Err(ProcMapError::EmptyMap)
        );
    }

    #[test]
    fn rejects_overlapping_inside_intervals() {
        // [10, 20) overlaps [19, 25)
        let input = "10 1000 10\n19 2000 6\n";
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>(input),
            Err(ProcMapError::OverlappingInside {
                first_start: 10,
                first_len: 10,
                second_start: 19,
                second_len: 6,
            })
        );

        // Adjacent [10, 20) and [20, 26) succeed
        let adjacent = "10 1000 10\n20 2000 6\n";
        assert!(parse_proc_idmap::<PauseUid, HostUid>(adjacent).is_ok());

        // Nested inside overlap: [10, 50) contains [20, 30)
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>("10 1000 40\n20 2000 10\n"),
            Err(ProcMapError::OverlappingInside {
                first_start: 10,
                first_len: 40,
                second_start: 20,
                second_len: 10,
            })
        );

        // Identical-start inside overlap: [10, 50) and [10, 20)
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>("10 1000 40\n10 2000 10\n"),
            Err(ProcMapError::OverlappingInside {
                first_start: 10,
                first_len: 10,
                second_start: 10,
                second_len: 40,
            })
        );
    }

    #[test]
    fn rejects_overlapping_outside_intervals() {
        // outside [1000, 1010) overlaps [1009, 1015)
        let input = "0 1000 10\n100 1009 6\n";
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>(input),
            Err(ProcMapError::OverlappingOutside {
                first_start: 1000,
                first_len: 10,
                second_start: 1009,
                second_len: 6,
            })
        );

        // Adjacent outside [1000, 1010) and [1010, 1016) succeed
        let adjacent = "0 1000 10\n100 1010 6\n";
        assert!(parse_proc_idmap::<PauseUid, HostUid>(adjacent).is_ok());

        // Nested outside overlap: [1000, 1040) contains [1010, 1020)
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>("0 1000 40\n100 1010 10\n"),
            Err(ProcMapError::OverlappingOutside {
                first_start: 1000,
                first_len: 40,
                second_start: 1010,
                second_len: 10,
            })
        );

        // Identical-start outside overlap: [1000, 1040) and [1000, 1010)
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>("0 1000 40\n100 1000 10\n"),
            Err(ProcMapError::OverlappingOutside {
                first_start: 1000,
                first_len: 10,
                second_start: 1000,
                second_len: 40,
            })
        );
    }

    #[test]
    fn u32_max_boundary_and_malformed_lines() {
        // start + len == u32::MAX passes
        let ok = parse_proc_idmap::<PauseUid, HostUid>("4294967294 1000 1\n").unwrap();
        assert_eq!(
            ok.translate_inside(PauseUid(u32::MAX - 1)),
            Some(HostUid(1000))
        );

        // start + len == u32::MAX + 1 fails on inside
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>("4294967294 1000 2\n"),
            Err(ProcMapError::MalformedLine {
                line: 1,
                reason: ProcMapLineError::InvalidRange(RangeError::OutOfBounds {
                    start: u32::MAX - 1,
                    len: 2,
                }),
            })
        );

        // start + len == u32::MAX + 1 fails on outside
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>("0 4294967295 1\n"),
            Err(ProcMapError::MalformedLine {
                line: 1,
                reason: ProcMapLineError::InvalidRange(RangeError::OutOfBounds {
                    start: u32::MAX,
                    len: 1,
                }),
            })
        );

        // len == 0 fails
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>("0 1000 0\n"),
            Err(ProcMapError::MalformedLine {
                line: 1,
                reason: ProcMapLineError::InvalidRange(RangeError::ZeroLength),
            })
        );

        // Malformed syntax / interior blank line / extra field / signed numbers
        assert!(matches!(
            parse_proc_idmap::<PauseUid, HostUid>("0 1000\n"),
            Err(ProcMapError::MalformedLine {
                line: 1,
                reason: ProcMapLineError::WrongFieldCount
            })
        ));
        assert!(matches!(
            parse_proc_idmap::<PauseUid, HostUid>("0 1000 1 extra\n"),
            Err(ProcMapError::MalformedLine {
                line: 1,
                reason: ProcMapLineError::WrongFieldCount
            })
        ));
        assert!(matches!(
            parse_proc_idmap::<PauseUid, HostUid>("0 1000 1\n\n1 1001 1\n"),
            Err(ProcMapError::MalformedLine {
                line: 2,
                reason: ProcMapLineError::WrongFieldCount
            })
        ));
        assert!(matches!(
            parse_proc_idmap::<PauseUid, HostUid>("+0 1000 1\n"),
            Err(ProcMapError::MalformedLine {
                line: 1,
                reason: ProcMapLineError::InvalidInside
            })
        ));
        assert!(matches!(
            parse_proc_idmap::<PauseUid, HostUid>("0 abc 1\n"),
            Err(ProcMapError::MalformedLine {
                line: 1,
                reason: ProcMapLineError::InvalidOutside
            })
        ));
        assert!(matches!(
            parse_proc_idmap::<PauseUid, HostUid>("0 +1000 1\n"),
            Err(ProcMapError::MalformedLine {
                line: 1,
                reason: ProcMapLineError::InvalidOutside
            })
        ));
        assert!(matches!(
            parse_proc_idmap::<PauseUid, HostUid>("0 1000 abc\n"),
            Err(ProcMapError::MalformedLine {
                line: 1,
                reason: ProcMapLineError::InvalidLength
            })
        ));
        assert!(matches!(
            parse_proc_idmap::<PauseUid, HostUid>("0 1000 -1\n"),
            Err(ProcMapError::MalformedLine {
                line: 1,
                reason: ProcMapLineError::InvalidLength
            })
        ));
    }

    fn map_text(line_count: usize) -> String {
        (0..line_count)
            .map(|i| format!("{} {} 1\n", i * 10, 100_000 + i * 10))
            .collect()
    }

    #[test]
    fn enforces_max_userns_extents_340_boundary() {
        let at_limit = map_text(MAX_USERNS_EXTENTS);
        for content in [at_limit.as_str(), at_limit.trim_end()] {
            let ok = parse_proc_idmap::<PauseUid, HostUid>(content).unwrap();
            assert_eq!(ok.extents().len(), MAX_USERNS_EXTENTS);
        }

        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>(&map_text(MAX_USERNS_EXTENTS + 1)),
            Err(ProcMapError::TooManyExtents {
                count: MAX_USERNS_EXTENTS + 1,
                max: MAX_USERNS_EXTENTS,
            })
        );
    }

    #[test]
    fn stops_at_first_excess_line_without_parsing_it() {
        let at_limit = map_text(MAX_USERNS_EXTENTS);
        for (label, content) in [
            ("malformed line 341", format!("{at_limit}garbage\n")),
            ("blank line 341", format!("{at_limit}\n")),
            ("many excess lines", map_text(MAX_USERNS_EXTENTS * 3)),
        ] {
            assert_eq!(
                parse_proc_idmap::<PauseUid, HostUid>(&content),
                Err(ProcMapError::TooManyExtents {
                    count: MAX_USERNS_EXTENTS + 1,
                    max: MAX_USERNS_EXTENTS,
                }),
                "{label}"
            );
        }

        // A malformed line within the limit is still reported as such.
        let malformed_last = format!("{}garbage\n", map_text(MAX_USERNS_EXTENTS - 1));
        assert_eq!(
            parse_proc_idmap::<PauseUid, HostUid>(&malformed_last),
            Err(ProcMapError::MalformedLine {
                line: MAX_USERNS_EXTENTS,
                reason: ProcMapLineError::WrongFieldCount,
            })
        );
    }
}
