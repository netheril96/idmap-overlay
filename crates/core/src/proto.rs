use std::error::Error;
use std::fmt;

use crate::ids::{
    ContainerGid, ContainerUid, MAX_USERNS_EXTENTS, PauseGid, PauseUid, PodmanMapExtent, RangeError,
};
use crate::options::{IdmapSpec, IdmapSpecError, MAX_LOWERS, MapAxis};

/// 4-byte wire protocol magic (`"IDMP"`).
pub const PROTO_MAGIC: u32 = 0x4944_4D50;

/// Current binary IPC wire protocol version.
pub const PROTO_VERSION: u32 = 1;

/// Request flag indicating `upperdir` and `workdir` FDs follow the lowerdir FDs.
pub const REQ_FLAG_HAS_UPPER_WORK: u32 = 1 << 0;

/// Request flag indicating `volatile` mount option (valid only with `REQ_FLAG_HAS_UPPER_WORK`).
pub const REQ_FLAG_VOLATILE: u32 = 1 << 1;

const REQ_KNOWN_FLAGS: u32 = REQ_FLAG_HAS_UPPER_WORK | REQ_FLAG_VOLATILE;

/// Fixed byte length of the request wire header (`magic`, `version`, `flags`, `n_lowers`,
/// `n_uid_maps`, `n_gid_maps`, `reserved`).
pub const REQUEST_HEADER_LEN: usize = 20;

/// Fixed byte length of a single encoded `PodmanMapExtent` (`ctr_start`, `pause_start`, `len`).
pub const EXTENT_WIRE_LEN: usize = 12;

/// Exact maximum byte size of a valid `MountRequestWire` datagram.
pub const MAX_REQUEST_WIRE_BYTES: usize =
    REQUEST_HEADER_LEN + 2 * MAX_USERNS_EXTENTS * EXTENT_WIRE_LEN;

/// Fixed byte length of the response wire header (`magic`, `version`, `errno`, `msg_len`, `reserved`).
pub const RESPONSE_HEADER_LEN: usize = 16;

/// Maximum UTF-8 byte length of an error diagnostic message in `MountResponseWire::Err`.
pub const MAX_ERR_MSG_LEN: usize = 512;

/// Exact maximum byte size of a valid `MountResponseWire` datagram.
pub const MAX_RESPONSE_WIRE_BYTES: usize = RESPONSE_HEADER_LEN + MAX_ERR_MSG_LEN;

/// Fallback errno (`EIO`) used by `MountResponseWire::err_truncated` if called with `0`.
const FALLBACK_EIO: i32 = 5;

/// Overlay mode encoded on the IPC wire.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum WireOverlayMode {
    /// Read-only mount (only `n_lowers` FDs sent).
    ReadOnly,
    /// Read-write mount (`n_lowers` lower FDs + `upper` FD + `work` FD sent).
    ReadWrite { volatile: bool },
}

/// Error returned when constructing, encoding, or decoding wire frames.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtoError {
    /// Frame exceeded the protocol's hard maximum byte size.
    FrameTooLarge { len: usize, max: usize },
    /// Frame ended before all header or payload bytes were present.
    TruncatedFrame,
    /// Frame contained unexpected extra bytes after the declared payload.
    TrailingBytes { expected: usize, actual: usize },
    /// Wire magic did not match `PROTO_MAGIC`.
    InvalidMagic(u32),
    /// Wire version did not match `PROTO_VERSION`.
    UnsupportedVersion(u32),
    /// Request header contained unknown or reserved flag bits.
    UnknownFlags(u32),
    /// Request header set `REQ_FLAG_VOLATILE` without `REQ_FLAG_HAS_UPPER_WORK`.
    VolatileWithoutUpperWork,
    /// Reserved header field was non-zero.
    NonZeroReserved(u16),
    /// `n_lowers` was `0` or exceeded `MAX_LOWERS` (128).
    InvalidLowerCount { count: usize, max: usize },
    /// Extent count on an axis exceeded `MAX_USERNS_EXTENTS` (340).
    TooManyExtents {
        axis: MapAxis,
        count: usize,
        max: usize,
    },
    /// Decoded extent violated Linux ID range invariants (`len == 0` or `start + len > u32::MAX`).
    InvalidExtent {
        axis: MapAxis,
        index: usize,
        source: RangeError,
    },
    /// Decoded UID/GID maps violated `IdmapSpec` invariants (both empty or overlapping).
    InvalidIdmapSpec(IdmapSpecError),
    /// Error response carried a non-positive `errno` (`<= 0`, whereas `0` is reserved for `Ok`
    /// and Linux errno values are strictly positive).
    InvalidErrorErrno(i32),
    /// `Ok` response carried a non-empty error message.
    UnexpectedOkMessage { msg_len: usize },
    /// Response error message exceeded `MAX_ERR_MSG_LEN` (512 bytes).
    ErrorMessageTooLong { len: usize, max: usize },
    /// Response error message was not valid UTF-8.
    InvalidUtf8Message,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { len, max } => {
                write!(f, "wire frame size {len} exceeds maximum {max}")
            }
            Self::TruncatedFrame => write!(f, "wire frame is truncated"),
            Self::TrailingBytes { expected, actual } => {
                write!(
                    f,
                    "wire frame has trailing bytes (expected {expected}, got {actual})"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid wire protocol magic: 0x{m:08x}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported wire protocol version: {v}"),
            Self::UnknownFlags(flags) => write!(f, "unknown request flags: 0x{flags:08x}"),
            Self::VolatileWithoutUpperWork => {
                write!(f, "REQ_FLAG_VOLATILE requires REQ_FLAG_HAS_UPPER_WORK")
            }
            Self::NonZeroReserved(r) => write!(f, "non-zero reserved header field: 0x{r:04x}"),
            Self::InvalidLowerCount { count, max } => {
                write!(f, "invalid lower layer count {count} (expected 1..={max})")
            }
            Self::TooManyExtents { axis, count, max } => {
                write!(f, "{axis} mapping has {count} extents (max {max})")
            }
            Self::InvalidExtent {
                axis,
                index,
                source,
            } => write!(f, "invalid {axis} extent #{index}: {source}"),
            Self::InvalidIdmapSpec(err) => write!(f, "{err}"),
            Self::InvalidErrorErrno(e) => {
                write!(f, "error response errno must be positive, got {e}")
            }
            Self::UnexpectedOkMessage { msg_len } => {
                write!(f, "ok response must have msg_len 0, got {msg_len}")
            }
            Self::ErrorMessageTooLong { len, max } => {
                write!(f, "error message length {len} exceeds maximum {max}")
            }
            Self::InvalidUtf8Message => write!(f, "error response message is not valid UTF-8"),
        }
    }
}

impl Error for ProtoError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidExtent { source, .. } => Some(source),
            Self::InvalidIdmapSpec(err) => Some(err),
            _ => None,
        }
    }
}

/// Validated mount request wire frame exchanged over `SOCK_SEQPACKET`.
///
/// Invariants enforced on construction and decoding:
/// - `1 <= n_lowers <= MAX_LOWERS` (128)
/// - `idmaps` satisfies `IdmapSpec` (`!uid_maps.is_empty() || !gid_maps.is_empty()`,
///   `<= 340` extents per axis, disjoint container & pause intervals)
/// - `volatile` is representable only under `WireOverlayMode::ReadWrite`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountRequestWire {
    mode: WireOverlayMode,
    n_lowers: u16,
    idmaps: IdmapSpec,
}

impl MountRequestWire {
    /// Constructs a validated `MountRequestWire`.
    pub fn new(
        mode: WireOverlayMode,
        n_lowers: u16,
        idmaps: IdmapSpec,
    ) -> Result<Self, ProtoError> {
        let count = usize::from(n_lowers);
        if count == 0 || count > MAX_LOWERS {
            return Err(ProtoError::InvalidLowerCount {
                count,
                max: MAX_LOWERS,
            });
        }
        Ok(Self {
            mode,
            n_lowers,
            idmaps,
        })
    }

    /// Overlay mode (`ReadOnly` or `ReadWrite { volatile }`).
    #[must_use]
    pub fn mode(&self) -> WireOverlayMode {
        self.mode
    }

    /// Number of lower layer FDs expected (`1..=128`).
    #[must_use]
    pub fn n_lowers(&self) -> u16 {
        self.n_lowers
    }

    /// Validated UID/GID mapping specification.
    #[must_use]
    pub fn idmaps(&self) -> &IdmapSpec {
        &self.idmaps
    }

    /// Requested UID mapping extents.
    #[must_use]
    pub fn uid_maps(&self) -> &[PodmanMapExtent<ContainerUid, PauseUid>] {
        self.idmaps.uid_maps()
    }

    /// Requested GID mapping extents.
    #[must_use]
    pub fn gid_maps(&self) -> &[PodmanMapExtent<ContainerGid, PauseGid>] {
        self.idmaps.gid_maps()
    }

    /// Total number of `SCM_RIGHTS` directory FDs that must accompany this request.
    #[must_use]
    pub fn expected_fd_count(&self) -> usize {
        usize::from(self.n_lowers)
            + match self.mode {
                WireOverlayMode::ReadOnly => 0,
                WireOverlayMode::ReadWrite { .. } => 2,
            }
    }

    /// Encodes the request into an explicit fixed little-endian byte frame.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let flags: u32 = match self.mode {
            WireOverlayMode::ReadOnly => 0,
            WireOverlayMode::ReadWrite { volatile: false } => REQ_FLAG_HAS_UPPER_WORK,
            WireOverlayMode::ReadWrite { volatile: true } => {
                REQ_FLAG_HAS_UPPER_WORK | REQ_FLAG_VOLATILE
            }
        };
        let n_uid = self.idmaps.uid_maps().len();
        let n_gid = self.idmaps.gid_maps().len();
        let total = REQUEST_HEADER_LEN + (n_uid + n_gid) * EXTENT_WIRE_LEN;
        let mut buf = Vec::with_capacity(total);

        buf.extend_from_slice(&PROTO_MAGIC.to_le_bytes());
        buf.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        buf.extend_from_slice(&flags.to_le_bytes());
        buf.extend_from_slice(&self.n_lowers.to_le_bytes());
        // Safe: IdmapSpec enforces len <= MAX_USERNS_EXTENTS (340) <= u16::MAX.
        buf.extend_from_slice(&(n_uid as u16).to_le_bytes());
        buf.extend_from_slice(&(n_gid as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());

        for ext in self.idmaps.uid_maps() {
            buf.extend_from_slice(&ext.ctr_start().raw().to_le_bytes());
            buf.extend_from_slice(&ext.pause_start().raw().to_le_bytes());
            buf.extend_from_slice(&ext.len().to_le_bytes());
        }
        for ext in self.idmaps.gid_maps() {
            buf.extend_from_slice(&ext.ctr_start().raw().to_le_bytes());
            buf.extend_from_slice(&ext.pause_start().raw().to_le_bytes());
            buf.extend_from_slice(&ext.len().to_le_bytes());
        }
        buf
    }

    /// Strictly decodes and validates a little-endian request wire frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() > MAX_REQUEST_WIRE_BYTES {
            return Err(ProtoError::FrameTooLarge {
                len: bytes.len(),
                max: MAX_REQUEST_WIRE_BYTES,
            });
        }
        if bytes.len() < REQUEST_HEADER_LEN {
            return Err(ProtoError::TruncatedFrame);
        }

        let magic = read_u32_le(bytes, 0);
        if magic != PROTO_MAGIC {
            return Err(ProtoError::InvalidMagic(magic));
        }
        let version = read_u32_le(bytes, 4);
        if version != PROTO_VERSION {
            return Err(ProtoError::UnsupportedVersion(version));
        }
        let flags = read_u32_le(bytes, 8);
        if (flags & !REQ_KNOWN_FLAGS) != 0 {
            return Err(ProtoError::UnknownFlags(flags));
        }
        let has_upper_work = (flags & REQ_FLAG_HAS_UPPER_WORK) != 0;
        let volatile = (flags & REQ_FLAG_VOLATILE) != 0;
        if volatile && !has_upper_work {
            return Err(ProtoError::VolatileWithoutUpperWork);
        }
        let mode = if has_upper_work {
            WireOverlayMode::ReadWrite { volatile }
        } else {
            WireOverlayMode::ReadOnly
        };

        let n_lowers = read_u16_le(bytes, 12);
        let n_uid_maps = usize::from(read_u16_le(bytes, 14));
        let n_gid_maps = usize::from(read_u16_le(bytes, 16));
        let reserved = read_u16_le(bytes, 18);

        if reserved != 0 {
            return Err(ProtoError::NonZeroReserved(reserved));
        }
        if n_lowers == 0 || usize::from(n_lowers) > MAX_LOWERS {
            return Err(ProtoError::InvalidLowerCount {
                count: usize::from(n_lowers),
                max: MAX_LOWERS,
            });
        }
        if n_uid_maps > MAX_USERNS_EXTENTS {
            return Err(ProtoError::TooManyExtents {
                axis: MapAxis::Uid,
                count: n_uid_maps,
                max: MAX_USERNS_EXTENTS,
            });
        }
        if n_gid_maps > MAX_USERNS_EXTENTS {
            return Err(ProtoError::TooManyExtents {
                axis: MapAxis::Gid,
                count: n_gid_maps,
                max: MAX_USERNS_EXTENTS,
            });
        }

        let expected_len = REQUEST_HEADER_LEN + (n_uid_maps + n_gid_maps) * EXTENT_WIRE_LEN;
        if bytes.len() < expected_len {
            return Err(ProtoError::TruncatedFrame);
        }
        if bytes.len() > expected_len {
            return Err(ProtoError::TrailingBytes {
                expected: expected_len,
                actual: bytes.len(),
            });
        }

        let mut offset = REQUEST_HEADER_LEN;
        let mut uid_maps = Vec::with_capacity(n_uid_maps);
        for idx in 0..n_uid_maps {
            let ctr = read_u32_le(bytes, offset);
            let pause = read_u32_le(bytes, offset + 4);
            let len = read_u32_le(bytes, offset + 8);
            offset += EXTENT_WIRE_LEN;
            let ext = PodmanMapExtent::new(ContainerUid(ctr), PauseUid(pause), len).map_err(
                |source| ProtoError::InvalidExtent {
                    axis: MapAxis::Uid,
                    index: idx,
                    source,
                },
            )?;
            uid_maps.push(ext);
        }

        let mut gid_maps = Vec::with_capacity(n_gid_maps);
        for idx in 0..n_gid_maps {
            let ctr = read_u32_le(bytes, offset);
            let pause = read_u32_le(bytes, offset + 4);
            let len = read_u32_le(bytes, offset + 8);
            offset += EXTENT_WIRE_LEN;
            let ext = PodmanMapExtent::new(ContainerGid(ctr), PauseGid(pause), len).map_err(
                |source| ProtoError::InvalidExtent {
                    axis: MapAxis::Gid,
                    index: idx,
                    source,
                },
            )?;
            gid_maps.push(ext);
        }

        let idmaps = IdmapSpec::new(uid_maps, gid_maps).map_err(ProtoError::InvalidIdmapSpec)?;
        Self::new(mode, n_lowers, idmaps)
    }
}

/// Mount response wire frame sent from `idmap-overlayd` back to `idmap-overlay-client`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MountResponseWire {
    /// Success (`errno == 0`), accompanied by exactly 1 `SCM_RIGHTS` FD (`ovl_mntfd`).
    Ok,
    /// Failure (`errno != 0`), with UTF-8 diagnostic message (`<= MAX_ERR_MSG_LEN` bytes)
    /// and 0 `SCM_RIGHTS` FDs.
    Err { errno: i32, message: String },
}

impl MountResponseWire {
    /// Constructs an `Err` response guaranteed to be encodable: substitutes `EIO` (`5`)
    /// if `errno <= 0`, and truncates `message` cleanly at a UTF-8 character boundary
    /// `<= MAX_ERR_MSG_LEN`.
    #[must_use]
    pub fn err_truncated(errno: i32, message: &str) -> Self {
        let safe_errno = if errno <= 0 { FALLBACK_EIO } else { errno };
        let end = message.floor_char_boundary(MAX_ERR_MSG_LEN);
        Self::Err {
            errno: safe_errno,
            message: message[..end].to_owned(),
        }
    }

    /// Strictly encodes the response into an explicit fixed little-endian byte frame.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let (errno, msg_bytes): (i32, &[u8]) = match self {
            Self::Ok => (0, &[]),
            Self::Err { errno, message } => {
                if *errno <= 0 {
                    return Err(ProtoError::InvalidErrorErrno(*errno));
                }
                if message.len() > MAX_ERR_MSG_LEN {
                    return Err(ProtoError::ErrorMessageTooLong {
                        len: message.len(),
                        max: MAX_ERR_MSG_LEN,
                    });
                }
                (*errno, message.as_bytes())
            }
        };

        let mut buf = Vec::with_capacity(RESPONSE_HEADER_LEN + msg_bytes.len());
        buf.extend_from_slice(&PROTO_MAGIC.to_le_bytes());
        buf.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        buf.extend_from_slice(&errno.to_le_bytes());
        buf.extend_from_slice(&(msg_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(msg_bytes);
        Ok(buf)
    }

    /// Strictly decodes and validates a little-endian response wire frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() > MAX_RESPONSE_WIRE_BYTES {
            return Err(ProtoError::FrameTooLarge {
                len: bytes.len(),
                max: MAX_RESPONSE_WIRE_BYTES,
            });
        }
        if bytes.len() < RESPONSE_HEADER_LEN {
            return Err(ProtoError::TruncatedFrame);
        }

        let magic = read_u32_le(bytes, 0);
        if magic != PROTO_MAGIC {
            return Err(ProtoError::InvalidMagic(magic));
        }
        let version = read_u32_le(bytes, 4);
        if version != PROTO_VERSION {
            return Err(ProtoError::UnsupportedVersion(version));
        }
        let errno = read_i32_le(bytes, 8);
        let msg_len = usize::from(read_u16_le(bytes, 12));
        let reserved = read_u16_le(bytes, 14);

        if reserved != 0 {
            return Err(ProtoError::NonZeroReserved(reserved));
        }
        if msg_len > MAX_ERR_MSG_LEN {
            return Err(ProtoError::ErrorMessageTooLong {
                len: msg_len,
                max: MAX_ERR_MSG_LEN,
            });
        }

        let expected_len = RESPONSE_HEADER_LEN + msg_len;
        if bytes.len() < expected_len {
            return Err(ProtoError::TruncatedFrame);
        }
        if bytes.len() > expected_len {
            return Err(ProtoError::TrailingBytes {
                expected: expected_len,
                actual: bytes.len(),
            });
        }

        if errno == 0 {
            if msg_len != 0 {
                return Err(ProtoError::UnexpectedOkMessage { msg_len });
            }
            return Ok(Self::Ok);
        }
        if errno < 0 {
            return Err(ProtoError::InvalidErrorErrno(errno));
        }

        let msg_slice = &bytes[RESPONSE_HEADER_LEN..expected_len];
        let message = std::str::from_utf8(msg_slice)
            .map_err(|_| ProtoError::InvalidUtf8Message)?
            .to_owned();
        Ok(Self::Err { errno, message })
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_i32_le(bytes: &[u8], offset: usize) -> i32 {
    i32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_uid_maps() -> Vec<PodmanMapExtent<ContainerUid, PauseUid>> {
        vec![
            PodmanMapExtent::new(ContainerUid(0), PauseUid(1), 1001).unwrap(),
            PodmanMapExtent::new(ContainerUid(1001), PauseUid(0), 1).unwrap(),
            PodmanMapExtent::new(ContainerUid(1002), PauseUid(1002), 64535).unwrap(),
        ]
    }

    fn sample_gid_maps() -> Vec<PodmanMapExtent<ContainerGid, PauseGid>> {
        vec![PodmanMapExtent::new(ContainerGid(0), PauseGid(1000), 5000).unwrap()]
    }

    #[test]
    fn request_round_trip_modes_and_single_axis() {
        let cases = [
            (
                WireOverlayMode::ReadOnly,
                2u16,
                IdmapSpec::new(sample_uid_maps(), sample_gid_maps()).unwrap(),
                2usize,
            ),
            (
                WireOverlayMode::ReadWrite { volatile: false },
                1u16,
                IdmapSpec::new(sample_uid_maps(), vec![]).unwrap(),
                3usize,
            ),
            (
                WireOverlayMode::ReadWrite { volatile: true },
                MAX_LOWERS as u16,
                IdmapSpec::new(vec![], sample_gid_maps()).unwrap(),
                MAX_LOWERS + 2,
            ),
        ];

        for (mode, n_lowers, idmaps, expected_fds) in cases {
            let req = MountRequestWire::new(mode, n_lowers, idmaps).unwrap();
            assert_eq!(req.expected_fd_count(), expected_fds);
            let encoded = req.encode();
            let decoded = MountRequestWire::decode(&encoded).unwrap();
            assert_eq!(decoded, req);
        }
    }

    #[test]
    fn request_rejects_malformed_headers_flags_truncation_trailing_and_empty_maps() {
        let valid_req = MountRequestWire::new(
            WireOverlayMode::ReadWrite { volatile: true },
            2,
            IdmapSpec::new(sample_uid_maps(), vec![]).unwrap(),
        )
        .unwrap();
        let valid_bytes = valid_req.encode();

        // Truncated header & truncated body
        assert_eq!(
            MountRequestWire::decode(&valid_bytes[..REQUEST_HEADER_LEN - 1]),
            Err(ProtoError::TruncatedFrame)
        );
        assert_eq!(
            MountRequestWire::decode(&valid_bytes[..valid_bytes.len() - 1]),
            Err(ProtoError::TruncatedFrame)
        );

        // Trailing garbage byte
        let mut with_trailing = valid_bytes.clone();
        with_trailing.push(0xAA);
        assert_eq!(
            MountRequestWire::decode(&with_trailing),
            Err(ProtoError::TrailingBytes {
                expected: valid_bytes.len(),
                actual: valid_bytes.len() + 1,
            })
        );

        // Oversized frame (> MAX_REQUEST_WIRE_BYTES)
        let oversized = vec![0u8; MAX_REQUEST_WIRE_BYTES + 1];
        assert_eq!(
            MountRequestWire::decode(&oversized),
            Err(ProtoError::FrameTooLarge {
                len: MAX_REQUEST_WIRE_BYTES + 1,
                max: MAX_REQUEST_WIRE_BYTES,
            })
        );

        // Wrong magic
        let mut bad_magic = valid_bytes.clone();
        bad_magic[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&bad_magic),
            Err(ProtoError::InvalidMagic(0xDEAD_BEEF))
        );

        // Wrong version
        let mut bad_ver = valid_bytes.clone();
        bad_ver[4..8].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&bad_ver),
            Err(ProtoError::UnsupportedVersion(2))
        );

        // Unknown flags bit
        let mut bad_flags = valid_bytes.clone();
        let unknown_flag = REQ_FLAG_HAS_UPPER_WORK | (1 << 2);
        bad_flags[8..12].copy_from_slice(&unknown_flag.to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&bad_flags),
            Err(ProtoError::UnknownFlags(unknown_flag))
        );

        // Volatile without HAS_UPPER_WORK
        let mut bad_volatile = valid_bytes.clone();
        bad_volatile[8..12].copy_from_slice(&REQ_FLAG_VOLATILE.to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&bad_volatile),
            Err(ProtoError::VolatileWithoutUpperWork)
        );

        // Non-zero reserved field
        let mut bad_reserved = valid_bytes.clone();
        bad_reserved[18..20].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&bad_reserved),
            Err(ProtoError::NonZeroReserved(1))
        );

        // 0 lowers and 129 lowers rejected
        let mut zero_lowers = valid_bytes.clone();
        zero_lowers[12..14].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&zero_lowers),
            Err(ProtoError::InvalidLowerCount {
                count: 0,
                max: MAX_LOWERS,
            })
        );
        let mut too_many_lowers = valid_bytes.clone();
        too_many_lowers[12..14].copy_from_slice(&((MAX_LOWERS + 1) as u16).to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&too_many_lowers),
            Err(ProtoError::InvalidLowerCount {
                count: MAX_LOWERS + 1,
                max: MAX_LOWERS,
            })
        );
        assert_eq!(
            MountRequestWire::new(
                WireOverlayMode::ReadOnly,
                0,
                IdmapSpec::new(sample_uid_maps(), vec![]).unwrap(),
            ),
            Err(ProtoError::InvalidLowerCount {
                count: 0,
                max: MAX_LOWERS,
            })
        );

        // Both uid_maps and gid_maps empty rejected on decode
        let mut empty_maps = Vec::with_capacity(REQUEST_HEADER_LEN);
        empty_maps.extend_from_slice(&PROTO_MAGIC.to_le_bytes());
        empty_maps.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        empty_maps.extend_from_slice(&0u32.to_le_bytes());
        empty_maps.extend_from_slice(&1u16.to_le_bytes());
        empty_maps.extend_from_slice(&0u16.to_le_bytes());
        empty_maps.extend_from_slice(&0u16.to_le_bytes());
        empty_maps.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&empty_maps),
            Err(ProtoError::InvalidIdmapSpec(IdmapSpecError::BothEmpty))
        );

        // Invalid extent (len == 0) in wire body rejected
        let mut zero_len_ext = valid_bytes.clone();
        zero_len_ext[REQUEST_HEADER_LEN + 8..REQUEST_HEADER_LEN + 12]
            .copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&zero_len_ext),
            Err(ProtoError::InvalidExtent {
                axis: MapAxis::Uid,
                index: 0,
                source: RangeError::ZeroLength,
            })
        );

        // Overlapping extents in wire body rejected
        let mut overlap_frame = Vec::new();
        overlap_frame.extend_from_slice(&PROTO_MAGIC.to_le_bytes());
        overlap_frame.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        overlap_frame.extend_from_slice(&0u32.to_le_bytes());
        overlap_frame.extend_from_slice(&1u16.to_le_bytes());
        overlap_frame.extend_from_slice(&2u16.to_le_bytes());
        overlap_frame.extend_from_slice(&0u16.to_le_bytes());
        overlap_frame.extend_from_slice(&0u16.to_le_bytes());
        // extent 0: ctr [0, 10), pause [0, 10)
        overlap_frame.extend_from_slice(&0u32.to_le_bytes());
        overlap_frame.extend_from_slice(&0u32.to_le_bytes());
        overlap_frame.extend_from_slice(&10u32.to_le_bytes());
        // extent 1: ctr [5, 15), pause [20, 30) -> overlaps ctr!
        overlap_frame.extend_from_slice(&5u32.to_le_bytes());
        overlap_frame.extend_from_slice(&20u32.to_le_bytes());
        overlap_frame.extend_from_slice(&10u32.to_le_bytes());
        assert!(matches!(
            MountRequestWire::decode(&overlap_frame),
            Err(ProtoError::InvalidIdmapSpec(
                IdmapSpecError::OverlappingContainer {
                    axis: MapAxis::Uid,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn request_enforces_340_vs_341_extent_boundary() {
        let uids_340: Vec<_> = (0..MAX_USERNS_EXTENTS)
            .map(|i| {
                let p = (i as u32) * 2;
                PodmanMapExtent::new(ContainerUid(p), PauseUid(p), 1).unwrap()
            })
            .collect();
        let gids_340: Vec<_> = (0..MAX_USERNS_EXTENTS)
            .map(|i| {
                let p = (i as u32) * 2;
                PodmanMapExtent::new(ContainerGid(p), PauseGid(p), 1).unwrap()
            })
            .collect();

        // Max-size valid frame (340 UID + 340 GID = exact MAX_REQUEST_WIRE_BYTES)
        let req_max = MountRequestWire::new(
            WireOverlayMode::ReadWrite { volatile: true },
            MAX_LOWERS as u16,
            IdmapSpec::new(uids_340, gids_340).unwrap(),
        )
        .unwrap();
        let encoded = req_max.encode();
        assert_eq!(encoded.len(), MAX_REQUEST_WIRE_BYTES);
        assert_eq!(MountRequestWire::decode(&encoded).unwrap(), req_max);

        // Header claiming 341 UID extents -> rejected
        let mut frame_341 = Vec::with_capacity(REQUEST_HEADER_LEN);
        frame_341.extend_from_slice(&PROTO_MAGIC.to_le_bytes());
        frame_341.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        frame_341.extend_from_slice(&0u32.to_le_bytes());
        frame_341.extend_from_slice(&1u16.to_le_bytes());
        frame_341.extend_from_slice(&((MAX_USERNS_EXTENTS + 1) as u16).to_le_bytes());
        frame_341.extend_from_slice(&0u16.to_le_bytes());
        frame_341.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&frame_341),
            Err(ProtoError::TooManyExtents {
                axis: MapAxis::Uid,
                count: MAX_USERNS_EXTENTS + 1,
                max: MAX_USERNS_EXTENTS,
            })
        );

        // Header claiming 341 GID extents -> rejected
        let mut frame_gid_341 = frame_341;
        frame_gid_341[14..16].copy_from_slice(&0u16.to_le_bytes());
        frame_gid_341[16..18].copy_from_slice(&((MAX_USERNS_EXTENTS + 1) as u16).to_le_bytes());
        assert_eq!(
            MountRequestWire::decode(&frame_gid_341),
            Err(ProtoError::TooManyExtents {
                axis: MapAxis::Gid,
                count: MAX_USERNS_EXTENTS + 1,
                max: MAX_USERNS_EXTENTS,
            })
        );
    }

    #[test]
    fn response_round_trip_and_strict_validation() {
        // Ok round-trip
        let ok_bytes = MountResponseWire::Ok.encode().unwrap();
        assert_eq!(ok_bytes.len(), RESPONSE_HEADER_LEN);
        assert_eq!(
            MountResponseWire::decode(&ok_bytes).unwrap(),
            MountResponseWire::Ok
        );

        // Err round-trip (including Unicode)
        let err_resp = MountResponseWire::Err {
            errno: 1,
            message: "permission denied: 権限なし".to_owned(),
        };
        let err_bytes = err_resp.encode().unwrap();
        assert_eq!(MountResponseWire::decode(&err_bytes).unwrap(), err_resp);

        // err_truncated handles errno <= 0, positive errno, short messages, and multi-byte UTF-8 boundary cleanly
        let short_ok = MountResponseWire::err_truncated(13, "access denied");
        assert_eq!(
            short_ok,
            MountResponseWire::Err {
                errno: 13,
                message: "access denied".to_owned(),
            }
        );

        let neg_norm = MountResponseWire::err_truncated(-1, "neg");
        assert_eq!(
            neg_norm,
            MountResponseWire::Err {
                errno: FALLBACK_EIO,
                message: "neg".to_owned(),
            }
        );

        let long_unicode = "あ".repeat(200); // 600 bytes (> 512)
        let trunc = MountResponseWire::err_truncated(0, &long_unicode);
        let MountResponseWire::Err { errno, ref message } = trunc else {
            panic!("expected Err");
        };
        assert_eq!(errno, FALLBACK_EIO);
        assert!(message.len() <= MAX_ERR_MSG_LEN);
        assert_eq!(message.len() % 3, 0); // clean UTF-8 char boundary
        let trunc_bytes = trunc.encode().unwrap();
        assert_eq!(MountResponseWire::decode(&trunc_bytes).unwrap(), trunc);

        // Encode rejects errno <= 0 on Err variant and > MAX_ERR_MSG_LEN
        assert_eq!(
            MountResponseWire::Err {
                errno: 0,
                message: "bad".to_owned(),
            }
            .encode(),
            Err(ProtoError::InvalidErrorErrno(0))
        );
        assert_eq!(
            MountResponseWire::Err {
                errno: -22,
                message: "bad".to_owned(),
            }
            .encode(),
            Err(ProtoError::InvalidErrorErrno(-22))
        );
        assert_eq!(
            MountResponseWire::Err {
                errno: 22,
                message: "a".repeat(MAX_ERR_MSG_LEN + 1),
            }
            .encode(),
            Err(ProtoError::ErrorMessageTooLong {
                len: MAX_ERR_MSG_LEN + 1,
                max: MAX_ERR_MSG_LEN,
            })
        );

        // Decode rejects negative errno
        let mut neg_errno_frame = Vec::new();
        neg_errno_frame.extend_from_slice(&PROTO_MAGIC.to_le_bytes());
        neg_errno_frame.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        neg_errno_frame.extend_from_slice(&(-1i32).to_le_bytes());
        neg_errno_frame.extend_from_slice(&2u16.to_le_bytes());
        neg_errno_frame.extend_from_slice(&0u16.to_le_bytes());
        neg_errno_frame.extend_from_slice(b"no");
        assert_eq!(
            MountResponseWire::decode(&neg_errno_frame),
            Err(ProtoError::InvalidErrorErrno(-1))
        );

        // Decode rejects invalid UTF-8 in error message
        let mut bad_utf8 = Vec::new();
        bad_utf8.extend_from_slice(&PROTO_MAGIC.to_le_bytes());
        bad_utf8.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        bad_utf8.extend_from_slice(&1i32.to_le_bytes());
        bad_utf8.extend_from_slice(&2u16.to_le_bytes());
        bad_utf8.extend_from_slice(&0u16.to_le_bytes());
        bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        assert_eq!(
            MountResponseWire::decode(&bad_utf8),
            Err(ProtoError::InvalidUtf8Message)
        );

        // Decode rejects Ok response with non-empty message
        let mut ok_with_msg = Vec::new();
        ok_with_msg.extend_from_slice(&PROTO_MAGIC.to_le_bytes());
        ok_with_msg.extend_from_slice(&PROTO_VERSION.to_le_bytes());
        ok_with_msg.extend_from_slice(&0i32.to_le_bytes());
        ok_with_msg.extend_from_slice(&2u16.to_le_bytes());
        ok_with_msg.extend_from_slice(&0u16.to_le_bytes());
        ok_with_msg.extend_from_slice(b"hi");
        assert_eq!(
            MountResponseWire::decode(&ok_with_msg),
            Err(ProtoError::UnexpectedOkMessage { msg_len: 2 })
        );

        // Decode rejects truncated, trailing, oversized, wrong magic/version, non-zero reserved
        assert_eq!(
            MountResponseWire::decode(&ok_bytes[..RESPONSE_HEADER_LEN - 1]),
            Err(ProtoError::TruncatedFrame)
        );
        let mut ok_trailing = ok_bytes.clone();
        ok_trailing.push(0);
        assert_eq!(
            MountResponseWire::decode(&ok_trailing),
            Err(ProtoError::TrailingBytes {
                expected: RESPONSE_HEADER_LEN,
                actual: RESPONSE_HEADER_LEN + 1,
            })
        );
        assert_eq!(
            MountResponseWire::decode(&vec![0u8; MAX_RESPONSE_WIRE_BYTES + 1]),
            Err(ProtoError::FrameTooLarge {
                len: MAX_RESPONSE_WIRE_BYTES + 1,
                max: MAX_RESPONSE_WIRE_BYTES,
            })
        );
        let mut bad_res = ok_bytes.clone();
        bad_res[14..16].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            MountResponseWire::decode(&bad_res),
            Err(ProtoError::NonZeroReserved(1))
        );
        let mut bad_magic = ok_bytes.clone();
        bad_magic[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        assert_eq!(
            MountResponseWire::decode(&bad_magic),
            Err(ProtoError::InvalidMagic(0x1234_5678))
        );
        let mut bad_ver = ok_bytes;
        bad_ver[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(
            MountResponseWire::decode(&bad_ver),
            Err(ProtoError::UnsupportedVersion(99))
        );
    }
}
