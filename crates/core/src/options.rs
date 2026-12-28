use std::error::Error;
use std::ffi::OsStr;
use std::fmt;
use std::num::NonZeroUsize;
use std::path::PathBuf;

use crate::ids::{
    ContainerGid, ContainerId, ContainerUid, MAX_USERNS_EXTENTS, PauseGid, PauseId, PauseUid,
    PodmanMapExtent, RangeError, parse_strict_u32,
};
use crate::path_policy::{OVERLAY_ESCAPE_CHAR, PathPolicyError, reject_forbidden_chars};

/// Maximum number of `lowerdir` layers accepted in a single overlay mount request.
pub const MAX_LOWERS: usize = 128;

/// Validated non-empty vector guaranteeing `len() >= 1` at construction.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NonEmptyVec<T> {
    items: Vec<T>,
}

impl<T> NonEmptyVec<T> {
    /// Constructs a `NonEmptyVec` if `items` is non-empty, or returns `None`.
    #[must_use]
    pub fn new(items: Vec<T>) -> Option<Self> {
        if items.is_empty() {
            None
        } else {
            Some(Self { items })
        }
    }

    /// Constructs a single-element `NonEmptyVec`.
    #[must_use]
    pub fn singleton(item: T) -> Self {
        Self { items: vec![item] }
    }

    /// Returns a reference to the first element (infallible).
    #[must_use]
    pub fn first(&self) -> &T {
        &self.items[0]
    }

    /// Returns the underlying slice.
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.items
    }

    /// Returns an iterator over elements.
    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.items.iter()
    }

    /// Returns the number of elements (guaranteed `>= 1` by invariant).
    #[allow(clippy::len_without_is_empty)]
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns the non-zero element count.
    #[must_use]
    pub fn len_nonzero(&self) -> NonZeroUsize {
        NonZeroUsize::new(self.items.len()).expect("NonEmptyVec invariant guarantees len >= 1")
    }

    /// Consumes the wrapper and returns the inner `Vec<T>`.
    #[must_use]
    pub fn into_vec(self) -> Vec<T> {
        self.items
    }
}

impl<T> AsRef<[T]> for NonEmptyVec<T> {
    fn as_ref(&self) -> &[T] {
        &self.items
    }
}

impl<T> IntoIterator for NonEmptyVec<T> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter()
    }
}

impl<'a, T> IntoIterator for &'a NonEmptyVec<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.iter()
    }
}

/// Which ID axis (`uid` or `gid`) a mapping validation or parse error refers to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MapAxis {
    Uid,
    Gid,
}

impl fmt::Display for MapAxis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uid => write!(f, "uid"),
            Self::Gid => write!(f, "gid"),
        }
    }
}

/// Error returned when validating an `IdmapSpec`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdmapSpecError {
    /// Both `uid_maps` and `gid_maps` were empty.
    BothEmpty,
    /// An axis exceeded `MAX_USERNS_EXTENTS` (340).
    TooManyExtents {
        axis: MapAxis,
        count: usize,
        max: usize,
    },
    /// Two extents on an axis overlapped on their container ID intervals.
    OverlappingContainer {
        axis: MapAxis,
        first_start: u32,
        first_len: u32,
        second_start: u32,
        second_len: u32,
    },
    /// Two extents on an axis overlapped on their pause ID intervals.
    OverlappingPause {
        axis: MapAxis,
        first_start: u32,
        first_len: u32,
        second_start: u32,
        second_len: u32,
    },
}

impl fmt::Display for IdmapSpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BothEmpty => {
                write!(
                    f,
                    "at least one of uidmapping or gidmapping must be non-empty"
                )
            }
            Self::TooManyExtents { axis, count, max } => {
                write!(f, "{axis} mapping has {count} extents (max {max})")
            }
            Self::OverlappingContainer {
                axis,
                first_start,
                first_len,
                second_start,
                second_len,
            } => write!(
                f,
                "overlapping {axis} container intervals [{first_start}, {first_start}+{first_len}) and [{second_start}, {second_start}+{second_len})"
            ),
            Self::OverlappingPause {
                axis,
                first_start,
                first_len,
                second_start,
                second_len,
            } => write!(
                f,
                "overlapping {axis} pause intervals [{first_start}, {first_start}+{first_len}) and [{second_start}, {second_start}+{second_len})"
            ),
        }
    }
}

impl Error for IdmapSpecError {}

fn validate_axis_extents<C, P>(
    axis: MapAxis,
    extents: &[PodmanMapExtent<C, P>],
) -> Result<(), IdmapSpecError>
where
    C: ContainerId,
    P: PauseId<Axis = C::Axis>,
{
    if extents.len() > MAX_USERNS_EXTENTS {
        return Err(IdmapSpecError::TooManyExtents {
            axis,
            count: extents.len(),
            max: MAX_USERNS_EXTENTS,
        });
    }

    let mut by_ctr: Vec<PodmanMapExtent<C, P>> = extents.to_vec();
    by_ctr.sort_unstable_by_key(|e| (e.ctr_start().raw(), e.len()));
    for pair in by_ctr.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if a.ctr_end_exclusive() > u64::from(b.ctr_start().raw()) {
            return Err(IdmapSpecError::OverlappingContainer {
                axis,
                first_start: a.ctr_start().raw(),
                first_len: a.len(),
                second_start: b.ctr_start().raw(),
                second_len: b.len(),
            });
        }
    }

    let mut by_pause: Vec<PodmanMapExtent<C, P>> = extents.to_vec();
    by_pause.sort_unstable_by_key(|e| (e.pause_start().raw(), e.len()));
    for pair in by_pause.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if a.pause_end_exclusive() > u64::from(b.pause_start().raw()) {
            return Err(IdmapSpecError::OverlappingPause {
                axis,
                first_start: a.pause_start().raw(),
                first_len: a.len(),
                second_start: b.pause_start().raw(),
                second_len: b.len(),
            });
        }
    }

    Ok(())
}

/// Validated UID/GID mapping specification for an idmapped mount request.
///
/// Invariants enforced at construction:
/// - `!uid_maps.is_empty() || !gid_maps.is_empty()`
/// - Each axis has `<= MAX_USERNS_EXTENTS` (340) extents
/// - Extents on each axis are pairwise disjoint on both container and pause ID intervals
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdmapSpec {
    uid_maps: Vec<PodmanMapExtent<ContainerUid, PauseUid>>,
    gid_maps: Vec<PodmanMapExtent<ContainerGid, PauseGid>>,
}

impl IdmapSpec {
    /// Constructs a validated `IdmapSpec`.
    pub fn new(
        uid_maps: Vec<PodmanMapExtent<ContainerUid, PauseUid>>,
        gid_maps: Vec<PodmanMapExtent<ContainerGid, PauseGid>>,
    ) -> Result<Self, IdmapSpecError> {
        if uid_maps.is_empty() && gid_maps.is_empty() {
            return Err(IdmapSpecError::BothEmpty);
        }
        validate_axis_extents(MapAxis::Uid, &uid_maps)?;
        validate_axis_extents(MapAxis::Gid, &gid_maps)?;
        Ok(Self { uid_maps, gid_maps })
    }

    /// Requested UID mapping extents (may be empty if `gid_maps` is non-empty).
    #[must_use]
    pub fn uid_maps(&self) -> &[PodmanMapExtent<ContainerUid, PauseUid>] {
        &self.uid_maps
    }

    /// Requested GID mapping extents (may be empty if `uid_maps` is non-empty).
    #[must_use]
    pub fn gid_maps(&self) -> &[PodmanMapExtent<ContainerGid, PauseGid>] {
        &self.gid_maps
    }
}

/// Algebraic specification of overlayfs layer configuration.
///
/// Makes illegal combinations (`ro` + `upperdir`/`workdir`, `volatile` without
/// `upperdir`/`workdir`, unpaired `upperdir`/`workdir`, or zero lowerdirs) unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverlayMountSpec {
    /// Read-only overlay mount (`lowerdir` only; no `upperdir`, `workdir`, or `volatile`).
    ReadOnly { lowers: NonEmptyVec<PathBuf> },
    /// Read-write overlay mount (`lowerdir`, `upperdir`, `workdir`, optional `volatile`).
    ReadWrite {
        lowers: NonEmptyVec<PathBuf>,
        upper: PathBuf,
        work: PathBuf,
        volatile: bool,
    },
}

impl OverlayMountSpec {
    /// Returns the lower layer paths (guaranteed non-empty).
    #[must_use]
    pub fn lowers(&self) -> &NonEmptyVec<PathBuf> {
        match self {
            Self::ReadOnly { lowers } | Self::ReadWrite { lowers, .. } => lowers,
        }
    }
}

/// Whether a mount request uses the direct rootless fast path or daemon-backed `MOUNT_ATTR_IDMAP`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MappingMode {
    /// Neither `uidmapping` nor `gidmapping` was passed -> zero-IPC direct kernel overlayfs.
    Direct,
    /// At least one of `uidmapping` or `gidmapping` was passed -> validated daemon IPC.
    Idmapped(IdmapSpec),
}

/// Parsed command-line invocation of `idmap-overlay-client`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MountProgramCommand {
    /// `--version` probe used by Podman (`podman info`).
    Version,
    /// Mount request (`-o <options> <target>`).
    Mount {
        spec: OverlayMountSpec,
        mapping: MappingMode,
        target: PathBuf,
    },
}

/// Specific reason a `uidmapping=` or `gidmapping=` value failed strict parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MappingParseError {
    /// Mapping value was empty (or only a lone leading `:`).
    Empty,
    /// Colon-separated field count was not a non-zero multiple of 3.
    WrongFieldCount(usize),
    /// A numeric field was empty or not a strict unsigned ASCII decimal `u32`.
    InvalidNumber { field_index: usize },
    /// An extent violated Linux ID range invariants (`len == 0` or `start + len > u32::MAX`).
    InvalidRange {
        extent_index: usize,
        source: RangeError,
    },
}

impl fmt::Display for MappingParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "mapping value must not be empty"),
            Self::WrongFieldCount(n) => {
                write!(
                    f,
                    "mapping has {n} colon-separated fields (must be a multiple of 3)"
                )
            }
            Self::InvalidNumber { field_index } => {
                write!(
                    f,
                    "invalid unsigned 32-bit integer at mapping field {field_index}"
                )
            }
            Self::InvalidRange {
                extent_index,
                source,
            } => write!(f, "invalid mapping extent #{extent_index}: {source}"),
        }
    }
}

impl Error for MappingParseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidRange { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Error returned while parsing `mount_program` CLI arguments and `-o` options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptionsError {
    /// An argument was not valid UTF-8.
    InvalidUtf8,
    /// An argument or option string contained a NUL byte (`\0`).
    NulByte,
    /// `--version` was combined with other arguments.
    VersionWithExtraArgs,
    /// `-o` flag was passed without a following option string.
    MissingOptionsFlagValue,
    /// `-o` flag was passed more than once.
    DuplicateOptionsFlag,
    /// `-o <options>` was omitted.
    MissingOptionsFlag,
    /// Unknown flag argument starting with `-`.
    UnknownFlag(String),
    /// Extra unexpected positional argument beyond `<target>`.
    UnexpectedArgument(String),
    /// Target mountpoint path was omitted or empty.
    MissingTarget,
    /// `-o` option string was empty.
    EmptyOptions,
    /// Backslash (including escaped separators `\,` and `\:`) detected before splitting `-o`.
    BackslashNotSupported,
    /// Empty comma-separated entry in `-o` (leading, trailing, or consecutive `,`).
    EmptyOptionEntry,
    /// Option key appeared more than once in `-o`.
    DuplicateOption(&'static str),
    /// Option key required a value (`key=value`) or had an empty value.
    EmptyOptionValue(&'static str),
    /// Boolean flag option (`ro` or `volatile`) was given a `=value`.
    UnexpectedOptionValue(&'static str),
    /// Unrecognized option inside `-o`.
    UnknownOption(String),
    /// Required `lowerdir=` option was missing.
    MissingLowerdir,
    /// Empty path segment in `lowerdir=` (leading `:`, trailing `:`, or `::`).
    EmptyLowerSegment,
    /// A `lowerdir` segment, `upperdir`, or `workdir` path contained a forbidden character.
    InvalidLayerPath {
        option: &'static str,
        source: PathPolicyError,
    },
    /// `lowerdir=` exceeded `MAX_LOWERS` (128).
    TooManyLowers { count: usize, max: usize },
    /// `ro` was combined with `upperdir` or `workdir`.
    ReadOnlyWithUpperOrWork,
    /// Only one of `upperdir` or `workdir` was specified.
    UnpairedUpperWork,
    /// `volatile` was specified without `upperdir` and `workdir`.
    VolatileWithoutUpperWork,
    /// `uidmapping=` or `gidmapping=` failed parsing.
    InvalidMapping {
        axis: MapAxis,
        source: MappingParseError,
    },
    /// Parsed `uidmapping=` / `gidmapping=` violated `IdmapSpec` invariants (count/overlap).
    InvalidIdmapSpec(IdmapSpecError),
}

impl fmt::Display for OptionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUtf8 => write!(f, "command-line argument is not valid UTF-8"),
            Self::NulByte => write!(f, "command-line argument contains NUL byte"),
            Self::VersionWithExtraArgs => {
                write!(f, "--version cannot be combined with other arguments")
            }
            Self::MissingOptionsFlagValue => write!(f, "-o requires an option string argument"),
            Self::DuplicateOptionsFlag => write!(f, "-o flag specified more than once"),
            Self::MissingOptionsFlag => write!(f, "missing required -o <options> flag"),
            Self::UnknownFlag(flag) => write!(f, "unsupported flag: {flag}"),
            Self::UnexpectedArgument(arg) => write!(f, "unexpected positional argument: {arg}"),
            Self::MissingTarget => write!(f, "missing target mountpoint path"),
            Self::EmptyOptions => write!(f, "-o option string must not be empty"),
            Self::BackslashNotSupported => {
                write!(
                    f,
                    "backslashes and escaped separators (\\, or \\:) in -o are not supported"
                )
            }
            Self::EmptyOptionEntry => write!(f, "empty option entry in -o"),
            Self::DuplicateOption(key) => write!(f, "duplicate -o option: {key}"),
            Self::EmptyOptionValue(key) => {
                write!(f, "-o option '{key}' requires a non-empty value")
            }
            Self::UnexpectedOptionValue(key) => {
                write!(f, "-o flag option '{key}' does not accept a value")
            }
            Self::UnknownOption(opt) => write!(f, "unsupported -o option: {opt}"),
            Self::MissingLowerdir => write!(f, "missing required lowerdir= option"),
            Self::EmptyLowerSegment => write!(f, "lowerdir= contains an empty path segment"),
            Self::InvalidLayerPath { option, source } => {
                write!(f, "invalid {option} path: {source}")
            }
            Self::TooManyLowers { count, max } => {
                write!(f, "lowerdir= has {count} layers (max {max})")
            }
            Self::ReadOnlyWithUpperOrWork => {
                write!(f, "ro cannot be combined with upperdir or workdir")
            }
            Self::UnpairedUpperWork => {
                write!(
                    f,
                    "upperdir and workdir must either both be set or both be omitted"
                )
            }
            Self::VolatileWithoutUpperWork => {
                write!(f, "volatile requires upperdir and workdir")
            }
            Self::InvalidMapping { axis, source } => {
                write!(f, "invalid {axis}mapping: {source}")
            }
            Self::InvalidIdmapSpec(err) => write!(f, "{err}"),
        }
    }
}

impl Error for OptionsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidLayerPath { source, .. } => Some(source),
            Self::InvalidMapping { source, .. } => Some(source),
            Self::InvalidIdmapSpec(err) => Some(err),
            _ => None,
        }
    }
}

fn parse_podman_mapping<C, P>(
    axis: MapAxis,
    val: &str,
) -> Result<Vec<PodmanMapExtent<C, P>>, OptionsError>
where
    C: ContainerId,
    P: PauseId<Axis = C::Axis>,
{
    if val.is_empty() {
        return Err(OptionsError::InvalidMapping {
            axis,
            source: MappingParseError::Empty,
        });
    }

    // Podman 5.4.2 prepends a single leading ':' (e.g. ":0:1:1001:1001:0:1:...").
    let body = val.strip_prefix(':').unwrap_or(val);
    if body.is_empty() {
        return Err(OptionsError::InvalidMapping {
            axis,
            source: MappingParseError::Empty,
        });
    }

    let fields: Vec<&str> = body.split(':').collect();
    let (chunks, rem) = fields.as_chunks::<3>();
    if !rem.is_empty() {
        return Err(OptionsError::InvalidMapping {
            axis,
            source: MappingParseError::WrongFieldCount(fields.len()),
        });
    }

    let extent_count = chunks.len();
    if extent_count > MAX_USERNS_EXTENTS {
        return Err(OptionsError::InvalidIdmapSpec(
            IdmapSpecError::TooManyExtents {
                axis,
                count: extent_count,
                max: MAX_USERNS_EXTENTS,
            },
        ));
    }

    let mut extents = Vec::with_capacity(extent_count);
    for (extent_idx, &[ctr_s, pause_s, len_s]) in chunks.iter().enumerate() {
        let base_field = extent_idx * 3;
        let ctr = parse_strict_u32(ctr_s).ok_or(OptionsError::InvalidMapping {
            axis,
            source: MappingParseError::InvalidNumber {
                field_index: base_field,
            },
        })?;
        let pause = parse_strict_u32(pause_s).ok_or(OptionsError::InvalidMapping {
            axis,
            source: MappingParseError::InvalidNumber {
                field_index: base_field + 1,
            },
        })?;
        let len = parse_strict_u32(len_s).ok_or(OptionsError::InvalidMapping {
            axis,
            source: MappingParseError::InvalidNumber {
                field_index: base_field + 2,
            },
        })?;

        let extent =
            PodmanMapExtent::new(C::from_raw(ctr), P::from_raw(pause), len).map_err(|source| {
                OptionsError::InvalidMapping {
                    axis,
                    source: MappingParseError::InvalidRange {
                        extent_index: extent_idx,
                        source,
                    },
                }
            })?;
        extents.push(extent);
    }

    Ok(extents)
}

/// Parses Podman `mount_program` CLI arguments (`argv[1..]`, excluding the program name).
///
/// Enforces fail-closed validation on all flags, `-o` options, backslashes, NUL bytes,
/// forbidden layer path characters, layer cardinality, mutually exclusive flags, and `uidmapping`/`gidmapping` syntax & disjointness.
pub fn parse_mount_program_args<S: AsRef<OsStr>>(
    args: &[S],
) -> Result<MountProgramCommand, OptionsError> {
    let mut str_args = Vec::with_capacity(args.len());
    for arg in args {
        let s = arg.as_ref().to_str().ok_or(OptionsError::InvalidUtf8)?;
        if s.contains('\0') {
            return Err(OptionsError::NulByte);
        }
        str_args.push(s);
    }

    if str_args.is_empty() {
        return Err(OptionsError::MissingOptionsFlag);
    }

    if str_args.contains(&"--version") {
        if str_args.len() == 1 {
            return Ok(MountProgramCommand::Version);
        }
        return Err(OptionsError::VersionWithExtraArgs);
    }

    let mut opts_str: Option<&str> = None;
    let mut target: Option<PathBuf> = None;
    let mut i = 0;
    while i < str_args.len() {
        let arg = str_args[i];
        if arg == "-o" {
            if opts_str.is_some() {
                return Err(OptionsError::DuplicateOptionsFlag);
            }
            let Some(&val) = str_args.get(i + 1) else {
                return Err(OptionsError::MissingOptionsFlagValue);
            };
            opts_str = Some(val);
            i += 2;
        } else if arg.starts_with('-') {
            return Err(OptionsError::UnknownFlag(arg.to_owned()));
        } else {
            if target.is_some() {
                return Err(OptionsError::UnexpectedArgument(arg.to_owned()));
            }
            if arg.is_empty() {
                return Err(OptionsError::MissingTarget);
            }
            target = Some(PathBuf::from(arg));
            i += 1;
        }
    }

    let opts = opts_str.ok_or(OptionsError::MissingOptionsFlag)?;
    let target = target.ok_or(OptionsError::MissingTarget)?;

    let (spec, mapping) = parse_overlay_options(opts)?;
    Ok(MountProgramCommand::Mount {
        spec,
        mapping,
        target,
    })
}

fn parse_layer_path(option: &'static str, val: &str) -> Result<PathBuf, OptionsError> {
    reject_forbidden_chars(val)
        .map_err(|source| OptionsError::InvalidLayerPath { option, source })?;
    Ok(PathBuf::from(val))
}

fn parse_overlay_options(opts: &str) -> Result<(OverlayMountSpec, MappingMode), OptionsError> {
    if opts.is_empty() {
        return Err(OptionsError::EmptyOptions);
    }
    if opts.contains('\0') {
        return Err(OptionsError::NulByte);
    }
    // Fail fast BEFORE splitting on ',' or ':' so escaped separators are never misparsed.
    if opts.contains(OVERLAY_ESCAPE_CHAR) {
        return Err(OptionsError::BackslashNotSupported);
    }

    let mut lowers: Option<NonEmptyVec<PathBuf>> = None;
    let mut upper: Option<PathBuf> = None;
    let mut work: Option<PathBuf> = None;
    let mut seen_ro = false;
    let mut seen_volatile = false;
    let mut uid_maps: Option<Vec<PodmanMapExtent<ContainerUid, PauseUid>>> = None;
    let mut gid_maps: Option<Vec<PodmanMapExtent<ContainerGid, PauseGid>>> = None;

    for entry in opts.split(',') {
        if entry.is_empty() {
            return Err(OptionsError::EmptyOptionEntry);
        }

        if let Some((key, val)) = entry.split_once('=') {
            match key {
                "lowerdir" => {
                    if lowers.is_some() {
                        return Err(OptionsError::DuplicateOption("lowerdir"));
                    }
                    if val.is_empty() {
                        return Err(OptionsError::EmptyOptionValue("lowerdir"));
                    }
                    let mut parsed_lowers = Vec::new();
                    for seg in val.split(':') {
                        if seg.is_empty() {
                            return Err(OptionsError::EmptyLowerSegment);
                        }
                        parsed_lowers.push(parse_layer_path("lowerdir", seg)?);
                    }
                    if parsed_lowers.len() > MAX_LOWERS {
                        return Err(OptionsError::TooManyLowers {
                            count: parsed_lowers.len(),
                            max: MAX_LOWERS,
                        });
                    }
                    lowers = NonEmptyVec::new(parsed_lowers);
                }
                "upperdir" => {
                    if upper.is_some() {
                        return Err(OptionsError::DuplicateOption("upperdir"));
                    }
                    if val.is_empty() {
                        return Err(OptionsError::EmptyOptionValue("upperdir"));
                    }
                    upper = Some(parse_layer_path("upperdir", val)?);
                }
                "workdir" => {
                    if work.is_some() {
                        return Err(OptionsError::DuplicateOption("workdir"));
                    }
                    if val.is_empty() {
                        return Err(OptionsError::EmptyOptionValue("workdir"));
                    }
                    work = Some(parse_layer_path("workdir", val)?);
                }
                "uidmapping" => {
                    if uid_maps.is_some() {
                        return Err(OptionsError::DuplicateOption("uidmapping"));
                    }
                    uid_maps = Some(parse_podman_mapping(MapAxis::Uid, val)?);
                }
                "gidmapping" => {
                    if gid_maps.is_some() {
                        return Err(OptionsError::DuplicateOption("gidmapping"));
                    }
                    gid_maps = Some(parse_podman_mapping(MapAxis::Gid, val)?);
                }
                "ro" => return Err(OptionsError::UnexpectedOptionValue("ro")),
                "volatile" => return Err(OptionsError::UnexpectedOptionValue("volatile")),
                _ => return Err(OptionsError::UnknownOption(entry.to_owned())),
            }
        } else {
            match entry {
                "ro" => {
                    if seen_ro {
                        return Err(OptionsError::DuplicateOption("ro"));
                    }
                    seen_ro = true;
                }
                "volatile" => {
                    if seen_volatile {
                        return Err(OptionsError::DuplicateOption("volatile"));
                    }
                    seen_volatile = true;
                }
                "lowerdir" => return Err(OptionsError::EmptyOptionValue("lowerdir")),
                "upperdir" => return Err(OptionsError::EmptyOptionValue("upperdir")),
                "workdir" => return Err(OptionsError::EmptyOptionValue("workdir")),
                "uidmapping" => return Err(OptionsError::EmptyOptionValue("uidmapping")),
                "gidmapping" => return Err(OptionsError::EmptyOptionValue("gidmapping")),
                _ => return Err(OptionsError::UnknownOption(entry.to_owned())),
            }
        }
    }

    let lowers = lowers.ok_or(OptionsError::MissingLowerdir)?;
    let spec = match (seen_ro, upper, work, seen_volatile) {
        (true, Some(_), _, _) | (true, _, Some(_), _) => {
            return Err(OptionsError::ReadOnlyWithUpperOrWork);
        }
        (_, Some(_), None, _) | (_, None, Some(_), _) => {
            return Err(OptionsError::UnpairedUpperWork);
        }
        (_, None, None, true) => {
            return Err(OptionsError::VolatileWithoutUpperWork);
        }
        (_, None, None, false) => OverlayMountSpec::ReadOnly { lowers },
        (false, Some(upper), Some(work), volatile) => OverlayMountSpec::ReadWrite {
            lowers,
            upper,
            work,
            volatile,
        },
    };

    let mapping = match (uid_maps, gid_maps) {
        (None, None) => MappingMode::Direct,
        (u, g) => {
            let idmap = IdmapSpec::new(u.unwrap_or_default(), g.unwrap_or_default())
                .map_err(OptionsError::InvalidIdmapSpec)?;
            MappingMode::Idmapped(idmap)
        }
    };

    Ok((spec, mapping))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStrExt;

    use super::*;

    #[test]
    fn parses_podman_542_verbatim_cli_invocations() {
        // 1. --version
        assert_eq!(
            parse_mount_program_args(&["--version"]).unwrap(),
            MountProgramCommand::Version
        );

        // 2. Read-only commit style (no upperdir/workdir)
        let ro_cmd = parse_mount_program_args(&[
            "-o",
            "lowerdir=/ext/home/ext/overlay/id1/diff:/ext/home/ext/overlay/l/SHORTID",
            "/ext/home/ext/overlay/id1/merged",
        ])
        .unwrap();
        assert_eq!(
            ro_cmd,
            MountProgramCommand::Mount {
                spec: OverlayMountSpec::ReadOnly {
                    lowers: NonEmptyVec::new(vec![
                        PathBuf::from("/ext/home/ext/overlay/id1/diff"),
                        PathBuf::from("/ext/home/ext/overlay/l/SHORTID"),
                    ])
                    .unwrap(),
                },
                mapping: MappingMode::Direct,
                target: PathBuf::from("/ext/home/ext/overlay/id1/merged"),
            }
        );

        // Explicit `ro` flag with lowerdir only is also accepted as ReadOnly
        let ro_explicit =
            parse_mount_program_args(&["-o", "ro,lowerdir=/a/l2:/a/l1", "/a/merged"]).unwrap();
        assert!(matches!(
            ro_explicit,
            MountProgramCommand::Mount {
                spec: OverlayMountSpec::ReadOnly { .. },
                mapping: MappingMode::Direct,
                ..
            }
        ));

        // 3. Default rootless RW (no uidmapping/gidmapping -> Direct)
        let rw_direct = parse_mount_program_args(&[
            "-o",
            "lowerdir=/o/l/L2:/o/l/L1,upperdir=/o/ctr/diff,workdir=/o/ctr/work,volatile",
            "/o/ctr/merged",
        ])
        .unwrap();
        assert_eq!(
            rw_direct,
            MountProgramCommand::Mount {
                spec: OverlayMountSpec::ReadWrite {
                    lowers: NonEmptyVec::new(vec![
                        PathBuf::from("/o/l/L2"),
                        PathBuf::from("/o/l/L1"),
                    ])
                    .unwrap(),
                    upper: PathBuf::from("/o/ctr/diff"),
                    work: PathBuf::from("/o/ctr/work"),
                    volatile: true,
                },
                mapping: MappingMode::Direct,
                target: PathBuf::from("/o/ctr/merged"),
            }
        );

        // 4. --userns=keep-id (leading colon in uidmapping and gidmapping)
        let keep_id = parse_mount_program_args(&[
            "-o",
            "lowerdir=/o/l/L2:/o/l/L1,upperdir=/o/ctr/diff,workdir=/o/ctr/work,volatile,uidmapping=:0:1:1001:1001:0:1:1002:1002:64535,gidmapping=:0:1:1001:1001:0:1:1002:1002:64535",
            "/o/ctr/merged",
        ])
        .unwrap();
        let MountProgramCommand::Mount { mapping, .. } = keep_id else {
            panic!("expected Mount");
        };
        let MappingMode::Idmapped(idmaps) = mapping else {
            panic!("expected Idmapped");
        };
        assert_eq!(
            idmaps.uid_maps(),
            &[
                PodmanMapExtent::new(ContainerUid(0), PauseUid(1), 1001).unwrap(),
                PodmanMapExtent::new(ContainerUid(1001), PauseUid(0), 1).unwrap(),
                PodmanMapExtent::new(ContainerUid(1002), PauseUid(1002), 64535).unwrap(),
            ]
        );
        assert_eq!(
            idmaps.gid_maps(),
            &[
                PodmanMapExtent::new(ContainerGid(0), PauseGid(1), 1001).unwrap(),
                PodmanMapExtent::new(ContainerGid(1001), PauseGid(0), 1).unwrap(),
                PodmanMapExtent::new(ContainerGid(1002), PauseGid(1002), 64535).unwrap(),
            ]
        );

        // 5. --userns=keep-id:uid=1000,gid=1000 and single-axis uidmapping-only (without leading ':')
        let keep_id_1000 = parse_mount_program_args(&[
            "-o",
            "lowerdir=/o/l/L1,upperdir=/o/ctr/diff,workdir=/o/ctr/work,uidmapping=0:1:1000:1000:0:1:1001:1001:64536",
            "/o/ctr/merged",
        ])
        .unwrap();
        let MountProgramCommand::Mount { spec, mapping, .. } = keep_id_1000 else {
            panic!("expected Mount");
        };
        assert!(matches!(
            spec,
            OverlayMountSpec::ReadWrite {
                volatile: false,
                ..
            }
        ));
        let MappingMode::Idmapped(idmaps) = mapping else {
            panic!("expected Idmapped");
        };
        assert_eq!(idmaps.uid_maps().len(), 3);
        assert!(idmaps.gid_maps().is_empty());

        // 6. <target> -o <opts> ordering and single-axis gidmapping-only
        let reordered_gid_only = parse_mount_program_args(&[
            "/o/ctr/merged",
            "-o",
            "lowerdir=/o/l/L1,gidmapping=:0:1000:5000",
        ])
        .unwrap();
        let MountProgramCommand::Mount {
            spec,
            mapping,
            target,
        } = reordered_gid_only
        else {
            panic!("expected Mount");
        };
        assert_eq!(target, PathBuf::from("/o/ctr/merged"));
        assert!(matches!(spec, OverlayMountSpec::ReadOnly { .. }));
        let MappingMode::Idmapped(idmaps) = mapping else {
            panic!("expected Idmapped");
        };
        assert!(idmaps.uid_maps().is_empty());
        assert_eq!(
            idmaps.gid_maps(),
            &[PodmanMapExtent::new(ContainerGid(0), PauseGid(1000), 5000).unwrap()]
        );
    }

    #[test]
    fn supports_paths_with_spaces_and_unicode_and_rejects_invalid_utf8_and_nul() {
        let cmd = parse_mount_program_args(&[
            "-o",
            "lowerdir=/home/my user/層 2:/home/my user/層 1,upperdir=/home/my user/上 diff,workdir=/home/my user/work dir",
            "/home/my user/merged 統合",
        ])
        .unwrap();
        assert_eq!(
            cmd,
            MountProgramCommand::Mount {
                spec: OverlayMountSpec::ReadWrite {
                    lowers: NonEmptyVec::new(vec![
                        PathBuf::from("/home/my user/層 2"),
                        PathBuf::from("/home/my user/層 1"),
                    ])
                    .unwrap(),
                    upper: PathBuf::from("/home/my user/上 diff"),
                    work: PathBuf::from("/home/my user/work dir"),
                    volatile: false,
                },
                mapping: MappingMode::Direct,
                target: PathBuf::from("/home/my user/merged 統合"),
            }
        );

        // Raw invalid UTF-8 OsStr fails closed
        let bad_utf8 = OsStr::from_bytes(b"\xff\xfe").to_os_string();
        assert_eq!(
            parse_mount_program_args(&[
                OsString::from("-o"),
                OsString::from("lowerdir=/a"),
                bad_utf8,
            ]),
            Err(OptionsError::InvalidUtf8)
        );

        // NUL bytes in -o or target fail closed
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a\0/b", "/target"]),
            Err(OptionsError::NulByte)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a", "/tar\0get"]),
            Err(OptionsError::NulByte)
        );
    }

    #[test]
    fn rejects_escaped_separators_before_splitting() {
        assert_eq!(
            parse_mount_program_args(&["-o", r"lowerdir=/a\,b:/c", "/t"]),
            Err(OptionsError::BackslashNotSupported)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", r"lowerdir=/a\:b:/c", "/t"]),
            Err(OptionsError::BackslashNotSupported)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", r"lowerdir=/a,upperdir=/u\,x,workdir=/w", "/t"]),
            Err(OptionsError::BackslashNotSupported)
        );
    }

    #[test]
    fn rejects_backslash_anywhere_in_layer_paths() {
        for path in [r"/a/.\.", r"/a/\name", r"/a/\\", r"/a/\.", r"/a\b", r"/a\"] {
            for opts in [
                format!("lowerdir={path}"),
                format!("lowerdir=/l1:{path}:/l2"),
                format!("lowerdir=/l,upperdir={path},workdir=/w"),
                format!("lowerdir=/l,upperdir=/u,workdir={path}"),
            ] {
                assert_eq!(
                    parse_mount_program_args(&["-o", &opts, "/t"]),
                    Err(OptionsError::BackslashNotSupported),
                    "opts {opts:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_control_chars_in_every_layer_path() {
        for ch in ['\x01', '\t', '\n', '\r', '\x1f', '\x7f'] {
            let path = format!("/a{ch}b");
            for (option, opts) in [
                ("lowerdir", format!("lowerdir={path}")),
                ("lowerdir", format!("lowerdir=/l1:{path}:/l2")),
                (
                    "upperdir",
                    format!("lowerdir=/l,upperdir={path},workdir=/w"),
                ),
                ("workdir", format!("lowerdir=/l,upperdir=/u,workdir={path}")),
            ] {
                assert_eq!(
                    parse_mount_program_args(&["-o", &opts, "/t"]),
                    Err(OptionsError::InvalidLayerPath {
                        option,
                        source: PathPolicyError::ForbiddenChar {
                            path: path.clone(),
                            ch
                        },
                    }),
                    "opts {opts:?}"
                );
            }
        }
    }

    #[test]
    fn separators_never_become_part_of_a_layer_path() {
        // ':' separates lowerdir segments but is forbidden in upperdir and workdir.
        for (option, opts) in [
            ("upperdir", "lowerdir=/l,upperdir=/a:b,workdir=/w"),
            ("workdir", "lowerdir=/l,upperdir=/u,workdir=/a:b"),
        ] {
            assert_eq!(
                parse_mount_program_args(&["-o", opts, "/t"]),
                Err(OptionsError::InvalidLayerPath {
                    option,
                    source: PathPolicyError::ForbiddenChar {
                        path: "/a:b".to_owned(),
                        ch: ':'
                    },
                }),
                "opts {opts:?}"
            );
        }

        // ',' always ends the option, so the remainder is parsed as an unknown option.
        for opts in [
            "lowerdir=/a,b",
            "lowerdir=/l,upperdir=/a,b,workdir=/w",
            "lowerdir=/l,upperdir=/u,workdir=/a,b",
        ] {
            assert_eq!(
                parse_mount_program_args(&["-o", opts, "/t"]),
                Err(OptionsError::UnknownOption("b".to_owned())),
                "opts {opts:?}"
            );
        }
    }

    #[test]
    fn accepts_spaces_and_non_ascii_in_layer_paths() {
        let cmd = parse_mount_program_args(&[
            "-o",
            "lowerdir=/my dir/層:/l 2,upperdir=/ü p,workdir=/w 層",
            "/t",
        ])
        .unwrap();
        let MountProgramCommand::Mount { spec, .. } = cmd else {
            panic!("expected Mount");
        };
        assert_eq!(
            spec,
            OverlayMountSpec::ReadWrite {
                lowers: NonEmptyVec::new(vec![PathBuf::from("/my dir/層"), PathBuf::from("/l 2")])
                    .unwrap(),
                upper: PathBuf::from("/ü p"),
                work: PathBuf::from("/w 層"),
                volatile: false,
            }
        );
    }

    #[test]
    fn rejects_invalid_cli_flags_and_structure() {
        assert_eq!(
            parse_mount_program_args::<&str>(&[]),
            Err(OptionsError::MissingOptionsFlag)
        );
        assert_eq!(
            parse_mount_program_args(&["--version", "-o", "lowerdir=/a", "/t"]),
            Err(OptionsError::VersionWithExtraArgs)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a", "-o", "ro", "/t"]),
            Err(OptionsError::DuplicateOptionsFlag)
        );
        assert_eq!(
            parse_mount_program_args(&["-o"]),
            Err(OptionsError::MissingOptionsFlagValue)
        );
        assert_eq!(
            parse_mount_program_args(&["/t"]),
            Err(OptionsError::MissingOptionsFlag)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a"]),
            Err(OptionsError::MissingTarget)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a", ""]),
            Err(OptionsError::MissingTarget)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a", "/t1", "/t2"]),
            Err(OptionsError::UnexpectedArgument("/t2".to_owned()))
        );
        assert_eq!(
            parse_mount_program_args(&["-x", "-o", "lowerdir=/a", "/t"]),
            Err(OptionsError::UnknownFlag("-x".to_owned()))
        );
    }

    #[test]
    fn rejects_duplicate_unknown_and_mutually_exclusive_options() {
        // Duplicate keys
        for (opts, key) in [
            ("lowerdir=/a,lowerdir=/b", "lowerdir"),
            (
                "lowerdir=/a,upperdir=/u1,upperdir=/u2,workdir=/w",
                "upperdir",
            ),
            ("lowerdir=/a,upperdir=/u,workdir=/w1,workdir=/w2", "workdir"),
            ("lowerdir=/a,ro,ro", "ro"),
            (
                "lowerdir=/a,upperdir=/u,workdir=/w,volatile,volatile",
                "volatile",
            ),
            (
                "lowerdir=/a,uidmapping=:0:0:1,uidmapping=:0:0:1",
                "uidmapping",
            ),
            (
                "lowerdir=/a,gidmapping=:0:0:1,gidmapping=:0:0:1",
                "gidmapping",
            ),
        ] {
            assert_eq!(
                parse_mount_program_args(&["-o", opts, "/t"]),
                Err(OptionsError::DuplicateOption(key)),
                "expected DuplicateOption({key}) for {opts}"
            );
        }

        // Unknown options
        for opts in [
            "lowerdir=/a,context=system_u:object_r:container_file_t:s0",
            "lowerdir=/a,metacopy=on",
            "lowerdir=/a,squash_to_root",
            "lowerdir=/a,index=on",
            "lowerdir=/a,xino=on",
        ] {
            assert!(
                matches!(
                    parse_mount_program_args(&["-o", opts, "/t"]),
                    Err(OptionsError::UnknownOption(_))
                ),
                "expected UnknownOption for {opts}"
            );
        }

        // Empty options / empty comma entries / flag with value
        assert_eq!(
            parse_mount_program_args(&["-o", "", "/t"]),
            Err(OptionsError::EmptyOptions)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", ",lowerdir=/a", "/t"]),
            Err(OptionsError::EmptyOptionEntry)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a,", "/t"]),
            Err(OptionsError::EmptyOptionEntry)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a,,ro", "/t"]),
            Err(OptionsError::EmptyOptionEntry)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a,ro=1", "/t"]),
            Err(OptionsError::UnexpectedOptionValue("ro"))
        );
        assert_eq!(
            parse_mount_program_args(&[
                "-o",
                "lowerdir=/a,upperdir=/u,workdir=/w,volatile=1",
                "/t"
            ]),
            Err(OptionsError::UnexpectedOptionValue("volatile"))
        );

        // Mutually exclusive / missing combinations
        assert_eq!(
            parse_mount_program_args(&["-o", "ro", "/t"]),
            Err(OptionsError::MissingLowerdir)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a,upperdir=/u,workdir=/w,ro", "/t"]),
            Err(OptionsError::ReadOnlyWithUpperOrWork)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a,upperdir=/u,ro", "/t"]),
            Err(OptionsError::ReadOnlyWithUpperOrWork)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a,workdir=/w,ro", "/t"]),
            Err(OptionsError::ReadOnlyWithUpperOrWork)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a,upperdir=/u", "/t"]),
            Err(OptionsError::UnpairedUpperWork)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a,workdir=/w", "/t"]),
            Err(OptionsError::UnpairedUpperWork)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a,volatile", "/t"]),
            Err(OptionsError::VolatileWithoutUpperWork)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a,ro,volatile", "/t"]),
            Err(OptionsError::VolatileWithoutUpperWork)
        );

        // Bare key-value options without '=' and empty upperdir=/workdir= values
        for (opts, key) in [
            ("lowerdir", "lowerdir"),
            ("lowerdir=/a,upperdir", "upperdir"),
            ("lowerdir=/a,workdir", "workdir"),
            ("lowerdir=/a,uidmapping", "uidmapping"),
            ("lowerdir=/a,gidmapping", "gidmapping"),
            ("lowerdir=/a,upperdir=,workdir=/w", "upperdir"),
            ("lowerdir=/a,upperdir=/u,workdir=", "workdir"),
        ] {
            assert_eq!(
                parse_mount_program_args(&["-o", opts, "/t"]),
                Err(OptionsError::EmptyOptionValue(key)),
                "expected EmptyOptionValue({key}) for {opts}"
            );
        }
    }

    #[test]
    fn enforces_lowerdir_segments_and_128_vs_129_boundary() {
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=", "/t"]),
            Err(OptionsError::EmptyOptionValue("lowerdir"))
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=:/a", "/t"]),
            Err(OptionsError::EmptyLowerSegment)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a:", "/t"]),
            Err(OptionsError::EmptyLowerSegment)
        );
        assert_eq!(
            parse_mount_program_args(&["-o", "lowerdir=/a::/b", "/t"]),
            Err(OptionsError::EmptyLowerSegment)
        );

        let lowers_128 = (0..MAX_LOWERS)
            .map(|i| format!("/l/{i}"))
            .collect::<Vec<_>>()
            .join(":");
        let ok =
            parse_mount_program_args(&["-o", &format!("lowerdir={lowers_128}"), "/t"]).unwrap();
        let MountProgramCommand::Mount { spec, .. } = ok else {
            panic!("expected Mount");
        };
        assert_eq!(spec.lowers().len(), MAX_LOWERS);

        let lowers_129 = format!("{lowers_128}:/l/128");
        assert_eq!(
            parse_mount_program_args(&["-o", &format!("lowerdir={lowers_129}"), "/t"]),
            Err(OptionsError::TooManyLowers {
                count: MAX_LOWERS + 1,
                max: MAX_LOWERS,
            })
        );
    }

    #[test]
    fn enforces_strict_mapping_syntax_overlaps_and_340_vs_341_boundary() {
        let bad_mappings = [
            "",
            ":",
            "::",
            ":0:1:10:",
            "0:1:10:",
            ":0:1",
            ":0:1:10:20",
            ":0::1:10",
            ":0:1:10::10:0:1",
            ":0:1:10:::10:0:1",
            ": 0:1:10",
            ":+0:1:10",
            ":-1:1:10",
            ":0:+1:10",
            ":0:1:0",
            ":4294967294:0:2",
            ":0:4294967295:1",
            ":4294967296:0:1",
        ];
        for bad in bad_mappings {
            let opt = format!("lowerdir=/a,uidmapping={bad}");
            assert!(
                matches!(
                    parse_mount_program_args(&["-o", &opt, "/t"]),
                    Err(OptionsError::InvalidMapping {
                        axis: MapAxis::Uid,
                        ..
                    })
                ),
                "expected InvalidMapping for uidmapping={bad:?}"
            );
        }

        // Valid u32::MAX boundary: start + len == u32::MAX succeeds
        let top_ok =
            parse_mount_program_args(&["-o", "lowerdir=/a,uidmapping=:4294967294:0:1", "/t"])
                .unwrap();
        assert!(matches!(
            top_ok,
            MountProgramCommand::Mount {
                mapping: MappingMode::Idmapped(_),
                ..
            }
        ));

        // Overlapping container ranges rejected
        assert!(matches!(
            parse_mount_program_args(&["-o", "lowerdir=/a,uidmapping=:0:10:5:4:20:5", "/t"]),
            Err(OptionsError::InvalidIdmapSpec(
                IdmapSpecError::OverlappingContainer {
                    axis: MapAxis::Uid,
                    ..
                }
            ))
        ));

        // Overlapping pause ranges rejected
        assert!(matches!(
            parse_mount_program_args(&["-o", "lowerdir=/a,gidmapping=:0:10:5:10:14:5", "/t"]),
            Err(OptionsError::InvalidIdmapSpec(
                IdmapSpecError::OverlappingPause {
                    axis: MapAxis::Gid,
                    ..
                }
            ))
        ));

        // 340 extents passes; 341 fails
        let triples_340 = (0..MAX_USERNS_EXTENTS)
            .map(|i| {
                let p = (i as u32) * 2;
                format!("{p}:{p}:1")
            })
            .collect::<Vec<_>>()
            .join(":");
        let ok_340 = parse_mount_program_args(&[
            "-o",
            &format!("lowerdir=/a,uidmapping=:{triples_340}"),
            "/t",
        ])
        .unwrap();
        let MountProgramCommand::Mount {
            mapping: MappingMode::Idmapped(idmaps),
            ..
        } = ok_340
        else {
            panic!("expected Idmapped");
        };
        assert_eq!(idmaps.uid_maps().len(), MAX_USERNS_EXTENTS);

        let triples_341 = format!("{triples_340}:680:680:1");
        assert_eq!(
            parse_mount_program_args(&[
                "-o",
                &format!("lowerdir=/a,uidmapping=:{triples_341}"),
                "/t",
            ]),
            Err(OptionsError::InvalidIdmapSpec(
                IdmapSpecError::TooManyExtents {
                    axis: MapAxis::Uid,
                    count: MAX_USERNS_EXTENTS + 1,
                    max: MAX_USERNS_EXTENTS,
                }
            ))
        );
    }

    #[test]
    fn idmap_spec_rejects_both_empty() {
        assert_eq!(
            IdmapSpec::new(vec![], vec![]),
            Err(IdmapSpecError::BothEmpty)
        );
    }
}
