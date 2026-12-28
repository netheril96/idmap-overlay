use std::error::Error;
use std::fmt;

/// Error returned when `/proc/sys/fs/suid_dumpable` is not a known safe value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuidDumpableError {
    /// Mode `1` (`SUID_DUMP_USER`), which keeps processes user-dumpable after they change
    /// credentials, so an unprivileged user could inspect them through `/proc` or `ptrace`.
    InsecureMode,
    /// The content was not exactly one of the modes `0`, `1`, or `2`.
    Malformed,
}

impl fmt::Display for SuidDumpableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InsecureMode => write!(f, "fs.suid_dumpable is 1 (insecure); set it to 0 or 2"),
            Self::Malformed => write!(f, "fs.suid_dumpable is not a recognized mode (0, 1, or 2)"),
        }
    }
}

impl Error for SuidDumpableError {}

/// Validates the content of `/proc/sys/fs/suid_dumpable`.
///
/// Accepts mode `0` (`SUID_DUMP_DISABLE`) and mode `2` (`SUID_DUMP_ROOT`), ignoring surrounding
/// ASCII whitespace. Fails closed on mode `1` and on any other text, including other spellings of a
/// valid mode such as `00` or `+2`.
pub fn validate_suid_dumpable(content: &str) -> Result<(), SuidDumpableError> {
    match content.trim_ascii() {
        "0" | "2" => Ok(()),
        "1" => Err(SuidDumpableError::InsecureMode),
        _ => Err(SuidDumpableError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_each_mode_ignoring_surrounding_ascii_whitespace() {
        for (mode, expected) in [
            ("0", Ok(())),
            ("1", Err(SuidDumpableError::InsecureMode)),
            ("2", Ok(())),
        ] {
            for content in [
                mode.to_owned(),
                format!("{mode}\n"),
                format!("{mode}\r\n"),
                format!(" \t{mode} \n"),
            ] {
                assert_eq!(
                    validate_suid_dumpable(&content),
                    expected,
                    "content {content:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_anything_but_a_single_canonical_mode() {
        for content in [
            "",
            " \n",
            "3",
            "-1",
            "00",
            "01",
            "02",
            "+0",
            "0 0",
            "0\n1",
            "0\0",
            "bad",
            "suidsafe",
            "\u{00a0}0",
        ] {
            assert_eq!(
                validate_suid_dumpable(content),
                Err(SuidDumpableError::Malformed),
                "content {content:?}"
            );
        }
    }
}
