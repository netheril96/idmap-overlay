use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::options::NonEmptyVec;

/// Escape character that overlayfs strips (`ovl_unescape`) from `upperdir`, `workdir` and legacy
/// `lowerdir` values, so the kernel would open a different path than the one validated here
/// (`.\.` becomes `..`).
///
/// `lowerdir+` values are not unescaped, but the character is rejected uniformly in every layer
/// path and anywhere in `-o`.
pub(crate) const OVERLAY_ESCAPE_CHAR: char = '\\';

/// Error returned while validating absolute paths, common ancestors, allow-root containment,
/// or clean relative paths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathPolicyError {
    /// Input path slice was empty.
    EmptyPathList,
    /// No `--allow-root` entries were provided.
    NoAllowRoots,
    /// Path was not valid UTF-8.
    InvalidUtf8,
    /// Path contained an embedded NUL byte (`\0`).
    NulByte,
    /// Path contained a backslash, which overlayfs unescapes in `upperdir`, `workdir` and legacy
    /// `lowerdir` (but not `lowerdir+`). Rejected uniformly in all layer paths.
    Backslash(String),
    /// Path contained an overlay option separator (`,` or `:`) or an ASCII control character.
    ForbiddenChar { path: String, ch: char },
    /// Expected an absolute path starting with `/`.
    NotAbsolute(String),
    /// Expected a clean relative path, but received an absolute or empty path.
    InvalidRelPath(String),
    /// Path contained an empty component (`//`).
    EmptyComponent(String),
    /// Path contained a `.` component.
    CurDirComponent(String),
    /// Path contained a `..` traversal component.
    ParentDirComponent(String),
    /// `common_base` was not beneath any configured `--allow-root`.
    OutsideAllowRoots { path: String },
    /// `target` was not beneath `common_base`.
    NotUnderBase { base: String, target: String },
}

impl fmt::Display for PathPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPathList => write!(f, "path list must not be empty"),
            Self::NoAllowRoots => write!(f, "at least one --allow-root must be configured"),
            Self::InvalidUtf8 => write!(f, "path is not valid UTF-8"),
            Self::NulByte => write!(f, "path contains NUL byte"),
            Self::Backslash(p) => write!(f, "path contains backslash: {p:?}"),
            Self::ForbiddenChar { path, ch } => {
                write!(f, "path contains forbidden character {ch:?}: {path:?}")
            }
            Self::NotAbsolute(p) => write!(f, "path is not absolute: {p}"),
            Self::InvalidRelPath(p) => write!(f, "invalid relative path: {p}"),
            Self::EmptyComponent(p) => write!(f, "path contains empty component: {p}"),
            Self::CurDirComponent(p) => write!(f, "path contains '.' component: {p}"),
            Self::ParentDirComponent(p) => write!(f, "path contains '..' traversal component: {p}"),
            Self::OutsideAllowRoots { path } => {
                write!(
                    f,
                    "path is outside configured --allow-root prefixes: {path}"
                )
            }
            Self::NotUnderBase { base, target } => {
                write!(f, "path '{target}' is not beneath common base '{base}'")
            }
        }
    }
}

impl Error for PathPolicyError {}

/// Validated clean relative path: either `"."` or a normalized relative path with no leading `/`,
/// no trailing `/`, no empty components (`//`), no `.` or `..` components, and no
/// backslashes, `,`, `:`, or ASCII control characters (including NUL).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(String);

impl RelPath {
    /// Returns the identity relative path `"."`.
    #[must_use]
    pub fn dot() -> Self {
        Self(".".to_owned())
    }

    /// Parses and validates a clean relative path string.
    pub fn parse(s: &str) -> Result<Self, PathPolicyError> {
        reject_forbidden_chars(s)?;
        if s == "." {
            return Ok(Self::dot());
        }
        if s.is_empty() || s.starts_with('/') || s.ends_with('/') {
            return Err(PathPolicyError::InvalidRelPath(s.to_owned()));
        }
        for seg in s.split('/') {
            match seg {
                "" => return Err(PathPolicyError::EmptyComponent(s.to_owned())),
                "." => return Err(PathPolicyError::CurDirComponent(s.to_owned())),
                ".." => return Err(PathPolicyError::ParentDirComponent(s.to_owned())),
                _ => {}
            }
        }
        Ok(Self(s.to_owned()))
    }

    fn from_clean_components(comps: &[&str]) -> Self {
        if comps.is_empty() {
            Self::dot()
        } else {
            Self(comps.join("/"))
        }
    }

    /// Returns the relative path as `&str` (`"."` or `"a/b/c"`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the relative path as `&Path`.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    /// Returns `true` if this relative path is `"."`.
    #[must_use]
    pub fn is_dot(&self) -> bool {
        self.0 == "."
    }

    /// Joins this relative path under `base`, returning `base` itself (without appending `/.`)
    /// when `self` is `"."`.
    #[must_use]
    pub fn join_under(&self, base: &Path) -> PathBuf {
        if self.is_dot() {
            base.to_path_buf()
        } else {
            base.join(&self.0)
        }
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<Path> for RelPath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

/// Validated layer paths relative to a verified `common_base` directory, mirroring
/// `OverlayMountSpec` as an algebraic sum type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatedRelativeLayers {
    /// Read-only overlay mount (`lowerdir+` only).
    ReadOnly { lowers: NonEmptyVec<RelPath> },
    /// Read-write overlay mount (`lowerdir+`, `upperdir`, `workdir`, optional `volatile`).
    ReadWrite {
        lowers: NonEmptyVec<RelPath>,
        upper: RelPath,
        work: RelPath,
        volatile: bool,
    },
}

impl ValidatedRelativeLayers {
    /// Returns the relative lower layer paths.
    #[must_use]
    pub fn lowers(&self) -> &NonEmptyVec<RelPath> {
        match self {
            Self::ReadOnly { lowers } | Self::ReadWrite { lowers, .. } => lowers,
        }
    }
}

/// Rejects characters that must not appear anywhere in a layer path: `\`, `,`, `:`, and ASCII
/// control characters (`0x00..=0x1F` and `0x7F`).
pub(crate) fn reject_forbidden_chars(s: &str) -> Result<(), PathPolicyError> {
    if s.contains('\0') {
        return Err(PathPolicyError::NulByte);
    }
    if s.contains(OVERLAY_ESCAPE_CHAR) {
        return Err(PathPolicyError::Backslash(s.to_owned()));
    }
    if let Some(ch) = s
        .chars()
        .find(|c| matches!(c, ',' | ':') || c.is_ascii_control())
    {
        return Err(PathPolicyError::ForbiddenChar {
            path: s.to_owned(),
            ch,
        });
    }
    Ok(())
}

/// Parses a clean absolute path into its components, returning an empty vector for `/`.
///
/// Trailing slashes are ignored. Rejects non-absolute paths and paths containing `.`, `..`, empty
/// components (`//`), backslashes, `,`, `:`, ASCII control characters, or invalid UTF-8.
pub fn parse_clean_abs_components(path: &Path) -> Result<Vec<&str>, PathPolicyError> {
    let s = path.to_str().ok_or(PathPolicyError::InvalidUtf8)?;
    reject_forbidden_chars(s)?;
    if !s.starts_with('/') {
        return Err(PathPolicyError::NotAbsolute(s.to_owned()));
    }
    if s == "/" {
        return Ok(Vec::new());
    }
    if s.starts_with("//") {
        return Err(PathPolicyError::EmptyComponent(s.to_owned()));
    }

    let trimmed = s.trim_end_matches('/');
    let rest = &trimmed[1..];
    let mut comps = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" => return Err(PathPolicyError::EmptyComponent(s.to_owned())),
            "." => return Err(PathPolicyError::CurDirComponent(s.to_owned())),
            ".." => return Err(PathPolicyError::ParentDirComponent(s.to_owned())),
            normal => comps.push(normal),
        }
    }
    Ok(comps)
}

fn build_abs_path(comps: &[&str]) -> PathBuf {
    if comps.is_empty() {
        return PathBuf::from("/");
    }
    let total_len: usize = comps.iter().map(|c| 1 + c.len()).sum();
    let mut out = String::with_capacity(total_len);
    for comp in comps {
        out.push('/');
        out.push_str(comp);
    }
    PathBuf::from(out)
}

/// Computes the deepest common ancestor directory of one or more clean absolute paths.
///
/// - Rejects empty slices, non-absolute paths, and paths containing `.`, `..`, empty
///   interior components (`//`), backslashes, `,`, `:`, ASCII control characters, or invalid
///   UTF-8.
/// - For a single path (`n == 1`), returns that path itself (normalized without trailing `/`,
///   except for root `/`).
/// - Operates strictly on path components so sibling prefixes (`/a/l1` vs `/a/l10`) resolve
///   to `/a`, never `/a/l1`.
pub fn compute_common_ancestor(paths: &[&Path]) -> Result<PathBuf, PathPolicyError> {
    if paths.is_empty() {
        return Err(PathPolicyError::EmptyPathList);
    }

    let mut parsed: Vec<Vec<&str>> = Vec::with_capacity(paths.len());
    for path in paths {
        parsed.push(parse_clean_abs_components(path)?);
    }

    let mut prefix: &[&str] = &parsed[0];
    for comps in &parsed[1..] {
        let common_len = prefix
            .iter()
            .zip(comps.iter())
            .take_while(|(a, b)| a == b)
            .count();
        prefix = &prefix[..common_len];
    }

    Ok(build_abs_path(prefix))
}

/// Matches `common_base` against configured canonicalized `--allow-root` prefixes using strict
/// component-boundary comparison.
///
/// If multiple allow roots match (e.g. `/home` and `/home/ext`), selects the most specific
/// (deepest) matching root, breaking ties by lowest index.
///
/// Returns `(root_index, rel_base)` where `rel_base` is `RelPath(".")` when
/// `common_base == allow_roots[root_index]`.
pub fn match_allow_root(
    common_base: &Path,
    allow_roots: &[&Path],
) -> Result<(usize, RelPath), PathPolicyError> {
    if allow_roots.is_empty() {
        return Err(PathPolicyError::NoAllowRoots);
    }

    let base_comps = parse_clean_abs_components(common_base)?;
    let mut best: Option<(usize, usize)> = None; // (index, root_depth)

    for (idx, root) in allow_roots.iter().enumerate() {
        let root_comps = parse_clean_abs_components(root)?;
        if base_comps.starts_with(&root_comps) {
            let depth = root_comps.len();
            if best.is_none_or(|(_, best_depth)| depth > best_depth) {
                best = Some((idx, depth));
            }
        }
    }

    let Some((root_idx, depth)) = best else {
        return Err(PathPolicyError::OutsideAllowRoots {
            path: build_abs_path(&base_comps).display().to_string(),
        });
    };

    let rel = RelPath::from_clean_components(&base_comps[depth..]);
    Ok((root_idx, rel))
}

/// Computes the clean relative path from `common_base` to `target`.
///
/// Returns `RelPath(".")` when `target == common_base`. Rejects paths outside `common_base`
/// or paths containing `.`, `..`, empty components, backslashes, `,`, `:`, ASCII control
/// characters, or invalid UTF-8.
pub fn relative_to_base(common_base: &Path, target: &Path) -> Result<RelPath, PathPolicyError> {
    let base_comps = parse_clean_abs_components(common_base)?;
    let target_comps = parse_clean_abs_components(target)?;

    if !target_comps.starts_with(&base_comps) {
        return Err(PathPolicyError::NotUnderBase {
            base: build_abs_path(&base_comps).display().to_string(),
            target: build_abs_path(&target_comps).display().to_string(),
        });
    }

    Ok(RelPath::from_clean_components(
        &target_comps[base_comps.len()..],
    ))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    use super::*;

    #[test]
    fn common_ancestor_handles_sibling_prefixes_single_path_root_trailing_slashes_and_unicode() {
        // Sibling prefix: /a/l1 vs /a/l10 -> /a (NOT /a/l1)
        assert_eq!(
            compute_common_ancestor(&[Path::new("/a/l1"), Path::new("/a/l10")]).unwrap(),
            PathBuf::from("/a")
        );

        // n == 1 returns paths[0] itself (normalized without trailing slash)
        assert_eq!(
            compute_common_ancestor(&[Path::new("/mnt/root_parent/layer_box")]).unwrap(),
            PathBuf::from("/mnt/root_parent/layer_box")
        );
        assert_eq!(
            compute_common_ancestor(&[Path::new("/mnt/root_parent/layer_box/")]).unwrap(),
            PathBuf::from("/mnt/root_parent/layer_box")
        );

        // Trailing slashes on multiple paths
        assert_eq!(
            compute_common_ancestor(&[
                Path::new("/home/ext/overlay/l1/diff/"),
                Path::new("/home/ext/overlay/ctr/diff/"),
                Path::new("/home/ext/overlay/ctr/work"),
            ])
            .unwrap(),
            PathBuf::from("/home/ext/overlay")
        );

        // Disjoint top-level directories -> root "/"
        assert_eq!(
            compute_common_ancestor(&[Path::new("/a/b"), Path::new("/c/d")]).unwrap(),
            PathBuf::from("/")
        );
        assert_eq!(
            compute_common_ancestor(&[Path::new("/")]).unwrap(),
            PathBuf::from("/")
        );

        // Spaces and Unicode
        assert_eq!(
            compute_common_ancestor(&[
                Path::new("/home/my user/層 1/diff"),
                Path::new("/home/my user/層 1/work dir"),
            ])
            .unwrap(),
            PathBuf::from("/home/my user/層 1")
        );
    }

    #[test]
    fn common_ancestor_rejects_empty_relative_traversal_dot_double_slash_nul_and_bad_utf8() {
        assert_eq!(
            compute_common_ancestor(&[]),
            Err(PathPolicyError::EmptyPathList)
        );
        assert!(matches!(
            compute_common_ancestor(&[Path::new("relative/path")]),
            Err(PathPolicyError::NotAbsolute(_))
        ));
        assert!(matches!(
            compute_common_ancestor(&[Path::new("/a/b"), Path::new("/a/../b")]),
            Err(PathPolicyError::ParentDirComponent(_))
        ));
        assert!(matches!(
            compute_common_ancestor(&[Path::new("/a/./b")]),
            Err(PathPolicyError::CurDirComponent(_))
        ));
        assert!(matches!(
            compute_common_ancestor(&[Path::new("/a/b/.")]),
            Err(PathPolicyError::CurDirComponent(_))
        ));
        assert!(matches!(
            compute_common_ancestor(&[Path::new("/a//b")]),
            Err(PathPolicyError::EmptyComponent(_))
        ));
        assert!(matches!(
            compute_common_ancestor(&[Path::new("//a")]),
            Err(PathPolicyError::EmptyComponent(_))
        ));
        assert_eq!(
            compute_common_ancestor(&[Path::new("/a\0/b")]),
            Err(PathPolicyError::NulByte)
        );

        let bad_utf8 = Path::new(OsStr::from_bytes(b"/home/\xff"));
        assert_eq!(
            compute_common_ancestor(&[bad_utf8]),
            Err(PathPolicyError::InvalidUtf8)
        );
    }

    #[test]
    fn match_allow_root_enforces_component_boundary_and_trailing_slashes() {
        let roots = [Path::new("/home/ext/"), Path::new("/var/lib/containers")];

        // Exact match (with trailing slash on allow_root) -> RelPath(".")
        let (idx, rel) = match_allow_root(Path::new("/home/ext"), &roots).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(rel, RelPath::dot());
        assert!(rel.is_dot());

        // Descendant match
        let (idx, rel) =
            match_allow_root(Path::new("/home/ext/.local/share/overlay"), &roots).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(rel.as_str(), ".local/share/overlay");

        // Sibling prefix `/home/ext2` MUST NOT match `/home/ext`!
        assert!(matches!(
            match_allow_root(Path::new("/home/ext2/overlay"), &roots),
            Err(PathPolicyError::OutsideAllowRoots { .. })
        ));
        assert!(matches!(
            match_allow_root(Path::new("/home/ext2"), &roots),
            Err(PathPolicyError::OutsideAllowRoots { .. })
        ));

        // Most specific matching allow-root wins
        let nested_roots = [Path::new("/home"), Path::new("/home/ext")];
        let (idx, rel) = match_allow_root(Path::new("/home/ext/storage"), &nested_roots).unwrap();
        assert_eq!(idx, 1);
        assert_eq!(rel.as_str(), "storage");

        // Empty allow_roots fails closed
        assert_eq!(
            match_allow_root(Path::new("/home/ext"), &[]),
            Err(PathPolicyError::NoAllowRoots)
        );

        // Traversal in common_base fails closed
        assert!(matches!(
            match_allow_root(Path::new("/home/ext/../other"), &roots),
            Err(PathPolicyError::ParentDirComponent(_))
        ));

        // Root "/" as allow-root: exact "/" -> ".", descendant -> relative, and specific root wins over "/"
        let root_only = [Path::new("/")];
        let (idx, rel) = match_allow_root(Path::new("/"), &root_only).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(rel, RelPath::dot());
        let (idx, rel) = match_allow_root(Path::new("/home/ext/overlay"), &root_only).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(rel.as_str(), "home/ext/overlay");

        let root_and_specific = [Path::new("/"), Path::new("/home/ext")];
        let (idx, rel) =
            match_allow_root(Path::new("/home/ext/overlay"), &root_and_specific).unwrap();
        assert_eq!(idx, 1);
        assert_eq!(rel.as_str(), "overlay");
        let (idx, rel) = match_allow_root(Path::new("/var/tmp"), &root_and_specific).unwrap();
        assert_eq!(idx, 0);
        assert_eq!(rel.as_str(), "var/tmp");
    }

    #[test]
    fn relative_to_base_and_rel_path_join_under() {
        let base = Path::new("/home/ext/overlay");

        // Same path -> "."
        let same = relative_to_base(base, Path::new("/home/ext/overlay/")).unwrap();
        assert_eq!(same, RelPath::dot());
        assert_eq!(
            same.join_under(Path::new("/run/idmap-overlayd/mp")),
            PathBuf::from("/run/idmap-overlayd/mp")
        );

        // Subpath -> clean relative path
        let sub = relative_to_base(base, Path::new("/home/ext/overlay/ctr 1/diff")).unwrap();
        assert_eq!(sub.as_str(), "ctr 1/diff");
        assert_eq!(
            sub.join_under(Path::new("/run/idmap-overlayd/mp")),
            PathBuf::from("/run/idmap-overlayd/mp/ctr 1/diff")
        );

        // Sibling / escape rejected
        assert!(matches!(
            relative_to_base(base, Path::new("/home/ext/overlay2/diff")),
            Err(PathPolicyError::NotUnderBase { .. })
        ));
        assert!(matches!(
            relative_to_base(base, Path::new("/home/ext/overlay/../escape")),
            Err(PathPolicyError::ParentDirComponent(_))
        ));

        // RelPath::parse rejects bad forms
        assert_eq!(RelPath::parse(".").unwrap(), RelPath::dot());
        assert_eq!(RelPath::parse("a/b").unwrap().as_str(), "a/b");
        assert!(matches!(
            RelPath::parse(""),
            Err(PathPolicyError::InvalidRelPath(_))
        ));
        assert!(matches!(
            RelPath::parse("/abs"),
            Err(PathPolicyError::InvalidRelPath(_))
        ));
        assert!(matches!(
            RelPath::parse("a/b/"),
            Err(PathPolicyError::InvalidRelPath(_))
        ));
        assert!(matches!(
            RelPath::parse("a//b"),
            Err(PathPolicyError::EmptyComponent(_))
        ));
        assert!(matches!(
            RelPath::parse("./a"),
            Err(PathPolicyError::CurDirComponent(_))
        ));
        assert!(matches!(
            RelPath::parse("a/./b"),
            Err(PathPolicyError::CurDirComponent(_))
        ));
        assert!(matches!(
            RelPath::parse("../a"),
            Err(PathPolicyError::ParentDirComponent(_))
        ));
        assert_eq!(RelPath::parse("a\0b"), Err(PathPolicyError::NulByte));
    }

    #[test]
    fn rel_path_parse_rejects_backslash_anywhere() {
        for bad in [
            r"\", r"\\", r"\.", r".\.", r"\name", r"name\", r"a\b", r"a/.\./b", r"\/a",
        ] {
            assert_eq!(
                RelPath::parse(bad),
                Err(PathPolicyError::Backslash(bad.to_owned())),
                "input {bad:?}"
            );
        }
    }

    #[test]
    fn absolute_path_helpers_reject_backslash_in_every_argument() {
        let clean = Path::new("/a");
        for bad in [r"/\", r"/\\", r"/a/\.", r"/a/.\.", r"/a/\name", r"/a\b/c"] {
            let path = Path::new(bad);
            let err = PathPolicyError::Backslash(bad.to_owned());
            assert_eq!(
                compute_common_ancestor(&[clean, path]),
                Err(err.clone()),
                "input {bad:?}"
            );
            assert_eq!(
                match_allow_root(path, &[clean]),
                Err(err.clone()),
                "common_base {bad:?}"
            );
            assert_eq!(
                match_allow_root(clean, &[path]),
                Err(err.clone()),
                "allow_root {bad:?}"
            );
            assert_eq!(
                relative_to_base(path, clean),
                Err(err.clone()),
                "common_base {bad:?}"
            );
            assert_eq!(relative_to_base(clean, path), Err(err), "target {bad:?}");
        }
    }

    const FORBIDDEN_CHARS: [char; 8] = [',', ':', '\x01', '\t', '\n', '\r', '\x1f', '\x7f'];

    #[test]
    fn rel_path_parse_rejects_separators_and_control_chars() {
        for ch in FORBIDDEN_CHARS {
            for bad in [
                format!("{ch}"),
                format!("{ch}a"),
                format!("a{ch}"),
                format!("a/b{ch}c/d"),
            ] {
                assert_eq!(
                    RelPath::parse(&bad),
                    Err(PathPolicyError::ForbiddenChar {
                        path: bad.clone(),
                        ch
                    }),
                    "input {bad:?}"
                );
            }
        }
    }

    #[test]
    fn absolute_path_helpers_reject_separators_and_control_chars_in_every_argument() {
        let clean = Path::new("/a");
        for ch in FORBIDDEN_CHARS {
            let bad = format!("/a/b{ch}c");
            let path = Path::new(&bad);
            let err = PathPolicyError::ForbiddenChar {
                path: bad.clone(),
                ch,
            };
            assert_eq!(
                compute_common_ancestor(&[clean, path]),
                Err(err.clone()),
                "input {bad:?}"
            );
            assert_eq!(
                match_allow_root(path, &[clean]),
                Err(err.clone()),
                "common_base {bad:?}"
            );
            assert_eq!(
                match_allow_root(clean, &[path]),
                Err(err.clone()),
                "allow_root {bad:?}"
            );
            assert_eq!(
                relative_to_base(path, clean),
                Err(err.clone()),
                "common_base {bad:?}"
            );
            assert_eq!(relative_to_base(clean, path), Err(err), "target {bad:?}");
        }
    }

    #[test]
    fn accepts_printable_neighbours_of_forbidden_chars_and_non_ascii() {
        // 0x20 and 0x7E bound the control ranges; '+', '-', '9' and ';' surround ',' and ':'.
        for ok in ["a b", "a~b", "a+b", "a-b", "a9b", "a;b", "層 1", "\u{80}"] {
            assert_eq!(RelPath::parse(ok).unwrap().as_str(), ok);
            let abs = format!("/{ok}");
            assert_eq!(
                compute_common_ancestor(&[Path::new(&abs)]).unwrap(),
                PathBuf::from(&abs)
            );
        }
    }

    #[test]
    fn forbidden_char_errors_do_not_emit_raw_control_chars() {
        for bad in ["a\nb", "a\\\nb"] {
            let msg = RelPath::parse(bad).unwrap_err().to_string();
            assert!(!msg.contains('\n'), "raw newline in {msg:?}");
        }
    }
}
