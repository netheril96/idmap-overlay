use std::error::Error;
use std::fmt;
use std::hash::Hash;
use std::num::NonZeroU32;

/// Kernel hard limit on extents in `/proc/<pid>/uid_map` and `/proc/<pid>/gid_map`
/// (`UID_GID_MAP_MAX_EXTENTS` in Linux `kernel/user_namespace.c`).
pub const MAX_USERNS_EXTENTS: usize = 340;

/// Linux kernel sentinel `INVALID_UID` / `INVALID_GID` (`(uid_t)-1`), strictly
/// excluded from all valid ID ranges and user namespace extents.
pub const INVALID_ID: u32 = u32::MAX;

mod sealed {
    pub trait Sealed {}
}

/// Marker trait distinguishing the UID axis from the GID axis at compile time.
pub trait IdAxis: sealed::Sealed + Copy + Eq + Ord + Hash + fmt::Debug {}

/// Marker type for UID domains.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UidAxis;

/// Marker type for GID domains.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GidAxis;

impl sealed::Sealed for UidAxis {}
impl sealed::Sealed for GidAxis {}
impl IdAxis for UidAxis {}
impl IdAxis for GidAxis {}

/// Common interface for strongly typed Linux ID domains.
pub trait IdDomain: sealed::Sealed + Copy + Eq + Ord + Hash + fmt::Debug + fmt::Display {
    /// Whether this domain belongs to the UID or GID axis.
    type Axis: IdAxis;

    /// Returns the underlying raw `u32` numeric ID.
    fn raw(self) -> u32;

    /// Constructs a domain ID from a raw `u32`.
    fn from_raw(raw: u32) -> Self;
}

/// Marker trait for host (`init_user_ns`) ID domains (`HostUid`, `HostGid`).
pub trait HostId: IdDomain {}

/// Marker trait for rootless pause userns (`U1`) ID domains (`PauseUid`, `PauseGid`).
pub trait PauseId: IdDomain {}

/// Marker trait for container userns (`U2`) ID domains (`ContainerUid`, `ContainerGid`).
pub trait ContainerId: IdDomain {}

macro_rules! define_id_type {
    ($name:ident, $doc:expr, $axis:ty, $role:ident) => {
        #[doc = $doc]
        #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub u32);

        impl $name {
            /// Returns the underlying raw `u32` numeric ID.
            #[must_use]
            pub const fn raw(self) -> u32 {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }

        impl sealed::Sealed for $name {}

        impl IdDomain for $name {
            type Axis = $axis;

            fn raw(self) -> u32 {
                self.0
            }

            fn from_raw(raw: u32) -> Self {
                Self(raw)
            }
        }

        impl $role for $name {}
    };
}

define_id_type!(HostUid, "Host (`init_user_ns`) user ID.", UidAxis, HostId);
define_id_type!(HostGid, "Host (`init_user_ns`) group ID.", GidAxis, HostId);
define_id_type!(
    PauseUid,
    "Rootless pause user namespace (`U1`) user ID.",
    UidAxis,
    PauseId
);
define_id_type!(
    PauseGid,
    "Rootless pause user namespace (`U1`) group ID.",
    GidAxis,
    PauseId
);
define_id_type!(
    ContainerUid,
    "Container user namespace (`U2`) user ID.",
    UidAxis,
    ContainerId
);
define_id_type!(
    ContainerGid,
    "Container user namespace (`U2`) group ID.",
    GidAxis,
    ContainerId
);

/// Error returned when constructing an invalid ID range or mapping extent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RangeError {
    /// Extent or range length was zero.
    ZeroLength,
    /// `start + len` exceeded `u32::MAX` (which would include Linux's `INVALID_UID`/`INVALID_GID`
    /// sentinel `u32::MAX` or overflow `u32`).
    OutOfBounds { start: u32, len: u32 },
}

impl fmt::Display for RangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroLength => write!(f, "range length must be greater than zero"),
            Self::OutOfBounds { start, len } => write!(
                f,
                "range [{start}, {start} + {len}) exceeds valid Linux ID bound (u32::MAX)"
            ),
        }
    }
}

impl Error for RangeError {}

pub(crate) fn validate_range(start: u32, len: u32) -> Result<NonZeroU32, RangeError> {
    let nz_len = NonZeroU32::new(len).ok_or(RangeError::ZeroLength)?;
    let end = u64::from(start) + u64::from(len);
    if end > u64::from(INVALID_ID) {
        return Err(RangeError::OutOfBounds { start, len });
    }
    Ok(nz_len)
}

/// Parses a strict unsigned ASCII decimal `u32` (rejects empty strings, whitespace,
/// signs `+`/`-`, non-digits, and values exceeding `u32::MAX`).
pub(crate) fn parse_strict_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

/// A validated, non-empty, half-open Linux ID interval `[start, start + len)`.
///
/// Invariants enforced at construction:
/// - `len > 0`
/// - `(start as u64) + (len as u64) <= u32::MAX as u64` (strictly excluding `u32::MAX`)
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct IdRange<D: IdDomain> {
    start: D,
    len: NonZeroU32,
}

impl<D: IdDomain> IdRange<D> {
    /// Constructs a validated `IdRange<D>`.
    pub fn new(start: D, len: u32) -> Result<Self, RangeError> {
        let len = validate_range(start.raw(), len)?;
        Ok(Self { start, len })
    }

    /// Constructs a singleton range `[id, id + 1)`.
    pub fn single(id: D) -> Result<Self, RangeError> {
        Self::new(id, 1)
    }

    pub(crate) fn new_validated(start: D, len: u32) -> Self {
        let len = validate_range(start.raw(), len).expect("caller upheld IdRange invariants");
        Self { start, len }
    }

    /// Inclusive starting ID of the range.
    #[must_use]
    pub fn start(self) -> D {
        self.start
    }

    /// Number of IDs in the range (guaranteed `>= 1` by invariant).
    #[allow(clippy::len_without_is_empty)]
    #[must_use]
    pub fn len(self) -> u32 {
        self.len.get()
    }

    /// Non-zero count of IDs in the range.
    #[must_use]
    pub fn len_nonzero(self) -> NonZeroU32 {
        self.len
    }

    /// Exclusive upper bound as `u64` (guaranteed `1 <= end <= u32::MAX as u64`).
    #[must_use]
    pub fn end_exclusive(self) -> u64 {
        u64::from(self.start.raw()) + u64::from(self.len.get())
    }

    /// Inclusive last ID in the range (guaranteed `<= u32::MAX - 1`).
    #[must_use]
    pub fn last(self) -> D {
        // Safe: len >= 1 and end_exclusive <= u32::MAX as u64, so end_exclusive - 1 <= u32::MAX - 1.
        D::from_raw((self.end_exclusive() - 1) as u32)
    }

    /// Returns `true` if `id` lies within `[start, start + len)`.
    #[must_use]
    pub fn contains(self, id: D) -> bool {
        let v = u64::from(id.raw());
        v >= u64::from(self.start.raw()) && v < self.end_exclusive()
    }

    /// Returns `true` if every ID in `other` lies within `self`.
    #[must_use]
    pub fn contains_range(self, other: Self) -> bool {
        u64::from(other.start.raw()) >= u64::from(self.start.raw())
            && other.end_exclusive() <= self.end_exclusive()
    }

    /// Returns `true` if `self` and `other` share at least one ID.
    #[must_use]
    pub fn overlaps(self, other: Self) -> bool {
        u64::from(self.start.raw()) < other.end_exclusive()
            && u64::from(other.start.raw()) < self.end_exclusive()
    }

    /// Returns `true` if this range includes numeric ID `0`.
    #[must_use]
    pub fn contains_zero(self) -> bool {
        self.start.raw() == 0
    }
}

/// A validated user namespace mapping extent: `inside -> outside` of length `len`.
///
/// Both `Inside` and `Outside` must share the same `IdAxis` (UID or GID), preventing
/// cross-axis mixing at compile time.
///
/// Invariants enforced at construction:
/// - `len > 0`
/// - `(inside as u64) + (len as u64) <= u32::MAX as u64`
/// - `(outside as u64) + (len as u64) <= u32::MAX as u64`
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct UserNsExtent<Inside, Outside>
where
    Inside: IdDomain,
    Outside: IdDomain<Axis = Inside::Axis>,
{
    inside: Inside,
    outside: Outside,
    len: NonZeroU32,
}

impl<Inside, Outside> UserNsExtent<Inside, Outside>
where
    Inside: IdDomain,
    Outside: IdDomain<Axis = Inside::Axis>,
{
    /// Constructs a validated `UserNsExtent`.
    pub fn new(inside: Inside, outside: Outside, len: u32) -> Result<Self, RangeError> {
        let len = validate_range(inside.raw(), len)?;
        validate_range(outside.raw(), len.get())?;
        Ok(Self {
            inside,
            outside,
            len,
        })
    }

    /// Starting ID on the inside of the user namespace mapping.
    #[must_use]
    pub fn inside(self) -> Inside {
        self.inside
    }

    /// Starting ID on the outside of the user namespace mapping.
    #[must_use]
    pub fn outside(self) -> Outside {
        self.outside
    }

    /// Number of mapped IDs in this extent (guaranteed `>= 1` by invariant).
    #[allow(clippy::len_without_is_empty)]
    #[must_use]
    pub fn len(self) -> u32 {
        self.len.get()
    }

    /// Non-zero count of mapped IDs in this extent.
    #[must_use]
    pub fn len_nonzero(self) -> NonZeroU32 {
        self.len
    }

    /// Inside ID range `[inside, inside + len)`.
    #[must_use]
    pub fn inside_range(self) -> IdRange<Inside> {
        IdRange::new_validated(self.inside, self.len.get())
    }

    /// Outside ID range `[outside, outside + len)`.
    #[must_use]
    pub fn outside_range(self) -> IdRange<Outside> {
        IdRange::new_validated(self.outside, self.len.get())
    }

    /// Exclusive upper bound of the inside interval.
    #[must_use]
    pub fn inside_end_exclusive(self) -> u64 {
        u64::from(self.inside.raw()) + u64::from(self.len.get())
    }

    /// Exclusive upper bound of the outside interval.
    #[must_use]
    pub fn outside_end_exclusive(self) -> u64 {
        u64::from(self.outside.raw()) + u64::from(self.len.get())
    }

    /// Translates `id` from `Inside` to `Outside` if covered by this extent.
    #[must_use]
    pub fn translate(self, id: Inside) -> Option<Outside> {
        let offset = id.raw().checked_sub(self.inside.raw())?;
        if offset < self.len.get() {
            // Safe: outside + offset < outside + len <= u32::MAX.
            Some(Outside::from_raw(self.outside.raw() + offset))
        } else {
            None
        }
    }

    /// Reverse-translates `id` from `Outside` to `Inside` if covered by this extent.
    #[must_use]
    pub fn reverse_translate(self, id: Outside) -> Option<Inside> {
        let offset = id.raw().checked_sub(self.outside.raw())?;
        if offset < self.len.get() {
            // Safe: inside + offset < inside + len <= u32::MAX.
            Some(Inside::from_raw(self.inside.raw() + offset))
        } else {
            None
        }
    }
}

/// A validated Podman `uidmapping=` / `gidmapping=` triple: `ctr_start:pause_start:len`.
///
/// Maps container IDs `[ctr_start, ctr_start + len)` to pause userns IDs
/// `[pause_start, pause_start + len)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PodmanMapExtent<C, P>
where
    C: ContainerId,
    P: PauseId<Axis = C::Axis>,
{
    ctr_start: C,
    pause_start: P,
    len: NonZeroU32,
}

impl<C, P> PodmanMapExtent<C, P>
where
    C: ContainerId,
    P: PauseId<Axis = C::Axis>,
{
    /// Constructs a validated `PodmanMapExtent`.
    pub fn new(ctr_start: C, pause_start: P, len: u32) -> Result<Self, RangeError> {
        let len = validate_range(ctr_start.raw(), len)?;
        validate_range(pause_start.raw(), len.get())?;
        Ok(Self {
            ctr_start,
            pause_start,
            len,
        })
    }

    /// Starting container ID.
    #[must_use]
    pub fn ctr_start(self) -> C {
        self.ctr_start
    }

    /// Starting pause userns ID.
    #[must_use]
    pub fn pause_start(self) -> P {
        self.pause_start
    }

    /// Number of mapped IDs in this triple (guaranteed `>= 1` by invariant).
    #[allow(clippy::len_without_is_empty)]
    #[must_use]
    pub fn len(self) -> u32 {
        self.len.get()
    }

    /// Non-zero count of mapped IDs in this triple.
    #[must_use]
    pub fn len_nonzero(self) -> NonZeroU32 {
        self.len
    }

    /// Container ID range `[ctr_start, ctr_start + len)`.
    #[must_use]
    pub fn ctr_range(self) -> IdRange<C> {
        IdRange::new_validated(self.ctr_start, self.len.get())
    }

    /// Pause ID range `[pause_start, pause_start + len)`.
    #[must_use]
    pub fn pause_range(self) -> IdRange<P> {
        IdRange::new_validated(self.pause_start, self.len.get())
    }

    /// Exclusive upper bound of the container ID interval.
    #[must_use]
    pub fn ctr_end_exclusive(self) -> u64 {
        u64::from(self.ctr_start.raw()) + u64::from(self.len.get())
    }

    /// Exclusive upper bound of the pause ID interval.
    #[must_use]
    pub fn pause_end_exclusive(self) -> u64 {
        u64::from(self.pause_start.raw()) + u64::from(self.len.get())
    }

    /// Translates a container ID `C` to its target pause ID `P` if covered by this extent.
    #[must_use]
    pub fn translate(self, ctr_id: C) -> Option<P> {
        let offset = ctr_id.raw().checked_sub(self.ctr_start.raw())?;
        if offset < self.len.get() {
            // Safe: pause_start + offset < pause_start + len <= u32::MAX.
            Some(P::from_raw(self.pause_start.raw() + offset))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_range_rejects_zero_length() {
        assert_eq!(IdRange::new(HostUid(0), 0), Err(RangeError::ZeroLength));
        assert_eq!(IdRange::new(HostUid(1000), 0), Err(RangeError::ZeroLength));
        assert_eq!(
            IdRange::new(HostUid(u32::MAX), 0),
            Err(RangeError::ZeroLength)
        );
    }

    #[test]
    fn id_range_u32_max_exact_boundaries() {
        // start + len == u32::MAX passes (covers [u32::MAX - 1, u32::MAX - 1], excluding u32::MAX)
        let top_single = IdRange::new(HostUid(u32::MAX - 1), 1).expect("u32::MAX - 1 len 1 valid");
        assert_eq!(top_single.start(), HostUid(u32::MAX - 1));
        assert_eq!(top_single.last(), HostUid(u32::MAX - 1));
        assert_eq!(top_single.end_exclusive(), u64::from(u32::MAX));
        assert!(top_single.contains(HostUid(u32::MAX - 1)));
        assert!(!top_single.contains(HostUid(u32::MAX)));

        // Full valid range [0, u32::MAX) passes
        let full = IdRange::new(HostUid(0), u32::MAX).expect("0 len u32::MAX valid");
        assert_eq!(full.last(), HostUid(u32::MAX - 1));
        assert!(full.contains_zero());
        assert!(full.contains(HostUid(0)));
        assert!(full.contains(HostUid(u32::MAX - 1)));
        assert!(!full.contains(HostUid(u32::MAX)));

        // start + len == u32::MAX + 1 fails
        assert_eq!(
            IdRange::new(HostUid(u32::MAX - 1), 2),
            Err(RangeError::OutOfBounds {
                start: u32::MAX - 1,
                len: 2,
            })
        );
        assert_eq!(
            IdRange::new(HostUid(1), u32::MAX),
            Err(RangeError::OutOfBounds {
                start: 1,
                len: u32::MAX,
            })
        );
        assert_eq!(
            IdRange::new(HostUid(u32::MAX), 1),
            Err(RangeError::OutOfBounds {
                start: u32::MAX,
                len: 1,
            })
        );
        assert_eq!(
            IdRange::single(HostGid(u32::MAX)),
            Err(RangeError::OutOfBounds {
                start: u32::MAX,
                len: 1,
            })
        );

        // Overflow near u32::MAX + u32::MAX fails without arithmetic panic
        assert_eq!(
            IdRange::new(HostUid(u32::MAX), u32::MAX),
            Err(RangeError::OutOfBounds {
                start: u32::MAX,
                len: u32::MAX,
            })
        );
        assert_eq!(
            IdRange::new(HostUid(u32::MAX - 10), 20),
            Err(RangeError::OutOfBounds {
                start: u32::MAX - 10,
                len: 20,
            })
        );
    }

    #[test]
    fn id_range_containment_and_overlap() {
        let a = IdRange::new(HostUid(100), 50).unwrap(); // [100, 150)
        let b = IdRange::new(HostUid(150), 10).unwrap(); // [150, 160) adjacent
        let c = IdRange::new(HostUid(149), 10).unwrap(); // [149, 159) overlapping
        let d = IdRange::new(HostUid(110), 40).unwrap(); // [110, 150) contained

        assert!(!a.overlaps(b));
        assert!(!b.overlaps(a));
        assert!(a.overlaps(c));
        assert!(c.overlaps(a));
        assert!(a.contains_range(d));
        assert!(!d.contains_range(a));
        assert!(a.contains_range(a));
        assert!(!a.contains_zero());
    }

    #[test]
    fn userns_extent_validates_both_sides_and_translates() {
        assert_eq!(
            UserNsExtent::new(PauseUid(0), HostUid(1000), 0),
            Err(RangeError::ZeroLength)
        );
        assert_eq!(
            UserNsExtent::new(PauseUid(u32::MAX - 1), HostUid(1000), 2),
            Err(RangeError::OutOfBounds {
                start: u32::MAX - 1,
                len: 2,
            })
        );
        assert_eq!(
            UserNsExtent::new(PauseUid(0), HostUid(u32::MAX - 1), 2),
            Err(RangeError::OutOfBounds {
                start: u32::MAX - 1,
                len: 2,
            })
        );

        let ext = UserNsExtent::new(PauseUid(u32::MAX - 5), HostUid(100), 5).unwrap();
        assert_eq!(ext.translate(PauseUid(u32::MAX - 5)), Some(HostUid(100)));
        assert_eq!(ext.translate(PauseUid(u32::MAX - 1)), Some(HostUid(104)));
        assert_eq!(ext.translate(PauseUid(u32::MAX)), None);
        assert_eq!(ext.translate(PauseUid(u32::MAX - 6)), None);

        assert_eq!(
            ext.reverse_translate(HostUid(100)),
            Some(PauseUid(u32::MAX - 5))
        );
        assert_eq!(
            ext.reverse_translate(HostUid(104)),
            Some(PauseUid(u32::MAX - 1))
        );
        assert_eq!(ext.reverse_translate(HostUid(105)), None);
        assert_eq!(ext.reverse_translate(HostUid(99)), None);
    }

    #[test]
    fn podman_map_extent_validates_both_sides_and_translates() {
        assert_eq!(
            PodmanMapExtent::new(ContainerGid(0), PauseGid(0), 0),
            Err(RangeError::ZeroLength)
        );
        assert_eq!(
            PodmanMapExtent::new(ContainerGid(u32::MAX - 1), PauseGid(0), 2),
            Err(RangeError::OutOfBounds {
                start: u32::MAX - 1,
                len: 2,
            })
        );
        assert_eq!(
            PodmanMapExtent::new(ContainerGid(0), PauseGid(u32::MAX), 1),
            Err(RangeError::OutOfBounds {
                start: u32::MAX,
                len: 1,
            })
        );

        let ext = PodmanMapExtent::new(ContainerUid(0), PauseUid(1), 1001).unwrap();
        assert_eq!(ext.translate(ContainerUid(0)), Some(PauseUid(1)));
        assert_eq!(ext.translate(ContainerUid(1000)), Some(PauseUid(1001)));
        assert_eq!(ext.translate(ContainerUid(1001)), None);
    }

    #[test]
    fn parse_strict_u32_rejects_signs_whitespace_and_overflow() {
        assert_eq!(parse_strict_u32("0"), Some(0));
        assert_eq!(parse_strict_u32("4294967295"), Some(u32::MAX));
        assert_eq!(parse_strict_u32("4294967296"), None);
        assert_eq!(parse_strict_u32(""), None);
        assert_eq!(parse_strict_u32("+1"), None);
        assert_eq!(parse_strict_u32("-1"), None);
        assert_eq!(parse_strict_u32(" 1"), None);
        assert_eq!(parse_strict_u32("1 "), None);
        assert_eq!(parse_strict_u32("0x10"), None);
    }
}
