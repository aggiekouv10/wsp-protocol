#![no_std]
#![forbid(unsafe_code)]

//! Hardened, zero-allocation `wsp/1` wire framing and compact spread-coupled quote delta codec.
//!
//! Security & Systems Guarantees:
//! - `#![no_std]` + `extern crate alloc;` + `#![forbid(unsafe_code)]` with ZERO third-party dependencies.
//! - 100% zero-copy, zero-allocation borrowed frame parser ([`decode_frame_v1_borrowed`]).
//! - Fail-closed header validation: magic (`0x57 0x53`), version (`0x02`), message type
//!   (`0x01..=0x13`), reserved flag bits (`0xC0`), CRIME/BREACH anti-compression guard on
//!   `Auth` (`0x01`), pre-allocation length-bomb rejection, and exact framing (no trailing bytes).
//! - Spread-coupled quote delta codec (`6.00 B/quote` on constant-spread ticks) and coalesced
//!   N-quote batch payload codec with pre-allocation count-bomb protection and zero panics on
//!   any malformed input slice.

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

use alloc::vec::Vec;
use core::fmt;
use wsp_varint::{
    decode_uleb128, encode_uleb128_slice, uleb128_len, zigzag_decode_i64, zigzag_encode_i64,
    VarintError,
};

/// 2-byte `wsp/1` envelope magic ("WS").
pub const ENVELOPE_MAGIC: [u8; 2] = [0x57, 0x53];

/// `wsp/1` binary wire format version byte.
pub const WIRE_VERSION_V1: u8 = 0x02;

/// Frame header flag: frame carries TLV extension list before payload length.
pub const FLAG_HAS_EXTENSIONS: u8 = 0x01;
/// Frame header flag: payload uses compact binary encoding.
pub const FLAG_BINARY_PAYLOAD: u8 = 0x02;
/// Frame header flag: payload is compressed (forbidden on `MSG_TYPE_AUTH`).
pub const FLAG_COMPRESSED: u8 = 0x04;
/// Frame header flag: payload carries delta-encoded records.
pub const FLAG_DELTA_RECORD: u8 = 0x08;
/// Frame header flag: interactive/control scheduling priority hint.
pub const FLAG_INTERACTIVE_PRIORITY: u8 = 0x10;
/// Frame header flag: 16-byte authentication MAC tag trails the payload.
pub const FLAG_AUTHENTICATED_MAC: u8 = 0x20;
/// Reserved header flag bits (bits 6..7) that must always be zero in `wsp/1`.
pub const V1_RESERVED_FLAGS_MASK: u8 = 0xC0;

/// Length in bytes of the trailing per-frame authentication tag.
pub const FRAME_MAC_TAG_LEN: usize = 16;

/// `Auth` message type codepoint (subject to CRIME/BREACH anti-compression guard).
pub const MSG_TYPE_AUTH: u8 = 0x01;
/// Lowest valid `wsp/1` message type codepoint.
pub const MSG_TYPE_MIN: u8 = 0x01;
/// Highest valid `wsp/1` message type codepoint (`SnapshotChunk`).
pub const MSG_TYPE_MAX: u8 = 0x13;

/// High bit of an extension TLV ID indicating a mandatory-to-understand extension.
pub const EXT_REQUIRED_BIT: u16 = 0x8000;
/// Maximum TLV extensions permitted in a single `wsp/1` frame.
pub const DEFAULT_MAX_EXTENSIONS: usize = 16;
/// Maximum byte length permitted for any single extension TLV value.
pub const DEFAULT_MAX_EXTENSION_VALUE_BYTES: usize = 1_024;

/// Maximum wire size of a single encoded [`QuoteDeltaFields`] delta:
/// 1-byte bitmask + up to 6 fields * 10-byte ULEB128 = 61 bytes.
pub const QUOTE_DELTA_MAX_BYTES: usize = 61;

/// Quote delta bitmask bit: `bid_cents` delta present.
pub const QUOTE_MASK_BID: u8 = 0x01;
/// Quote delta bitmask bit: spread-coupled `ask_cents` delta present.
pub const QUOTE_MASK_ASK_SPREAD: u8 = 0x02;
/// Quote delta bitmask bit: `last_cents` delta present.
pub const QUOTE_MASK_LAST: u8 = 0x04;
/// Quote delta bitmask bit: `volume` delta present.
pub const QUOTE_MASK_VOL: u8 = 0x08;
/// Quote delta bitmask bit: `ts_ms` delta present.
pub const QUOTE_MASK_TS: u8 = 0x10;
/// Quote delta bitmask bit: `seq` delta present.
pub const QUOTE_MASK_SEQ: u8 = 0x20;
/// Reserved quote delta bitmask bits (bits 6..7) that must be zero.
pub const QUOTE_MASK_RESERVED: u8 = 0xC0;

/// Returns `true` iff `msg_type` is one of the 19 valid `wsp/1` message types (`0x01..=0x13`).
#[inline(always)]
pub const fn is_valid_msg_type(msg_type: u8) -> bool {
    msg_type >= MSG_TYPE_MIN && msg_type <= MSG_TYPE_MAX
}

/// Errors produced by `wsp/1` wire framing and compact delta codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WireError {
    /// Envelope did not begin with `ENVELOPE_MAGIC` (`[0x57, 0x53]`).
    BadMagic,
    /// Wire version byte is not `WIRE_VERSION_V1` (`0x02`) or required extension is unsupported.
    UnsupportedVersion,
    /// Message type byte is outside the valid `wsp/1` range (`0x01..=0x13`).
    UnknownMsgType,
    /// Reserved flag or bitmask bits are non-zero (or unsupported flag combination on encode).
    ReservedFlagsSet,
    /// `FLAG_COMPRESSED` was set on an `Auth` (`0x01`) frame (CRIME/BREACH guard).
    CompressedAuthForbidden,
    /// Total frame size exceeds `WireLimits::max_frame_bytes` or extension bounds.
    FrameTooLarge,
    /// Declared payload size or batch element count exceeds `WireLimits::max_payload_bytes` or available bytes.
    PayloadTooLarge,
    /// Caller-supplied destination slice is too small for the encoded output.
    BufferTooSmall,
    /// Input slice ended before all declared bytes could be read.
    Truncated,
    /// Input slice contained unexpected bytes past the end of the declared frame or batch.
    TrailingBytes,
    /// Required frame authentication MAC flag or 16-byte MAC tag is missing.
    MissingMac,
    /// Canonical ULEB128 varint encoding or decoding error.
    Varint(VarintError),
}

impl From<VarintError> for WireError {
    #[inline(always)]
    fn from(err: VarintError) -> Self {
        Self::Varint(err)
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => f.write_str("bad wsp/1 envelope magic"),
            Self::UnsupportedVersion => f.write_str("unsupported wsp wire version or required extension"),
            Self::UnknownMsgType => f.write_str("unknown wsp/1 message type"),
            Self::ReservedFlagsSet => f.write_str("reserved flag or mask bits must be zero"),
            Self::CompressedAuthForbidden => f.write_str("compressed Auth frame is forbidden"),
            Self::FrameTooLarge => f.write_str("frame exceeds max_frame_bytes limit"),
            Self::PayloadTooLarge => f.write_str("payload or batch count exceeds limit"),
            Self::BufferTooSmall => f.write_str("destination buffer too small"),
            Self::Truncated => f.write_str("truncated wsp/1 frame or delta slice"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes after frame or batch"),
            Self::MissingMac => f.write_str("missing required frame authentication MAC"),
            Self::Varint(e) => write!(f, "varint error: {e}"),
        }
    }
}

impl core::error::Error for WireError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Varint(e) => Some(e),
            _ => None,
        }
    }
}

/// Finite frame and payload limits enforced before any slice allocation or processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WireLimits {
    /// Maximum total encoded frame size in bytes (default: 256 KiB).
    pub max_frame_bytes: usize,
    /// Maximum payload size in bytes (default: 256 KiB).
    pub max_payload_bytes: usize,
}

impl WireLimits {
    /// Default maximum encoded frame size (256 KiB).
    pub const DEFAULT_MAX_FRAME_BYTES: usize = 256 * 1024;
    /// Default maximum payload size (256 KiB).
    pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 256 * 1024;

    /// Construct custom wire limits.
    #[inline(always)]
    pub const fn new(max_frame_bytes: usize, max_payload_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            max_payload_bytes,
        }
    }
}

impl Default for WireLimits {
    #[inline(always)]
    fn default() -> Self {
        Self {
            max_frame_bytes: Self::DEFAULT_MAX_FRAME_BYTES,
            max_payload_bytes: Self::DEFAULT_MAX_PAYLOAD_BYTES,
        }
    }
}

/// Zero-copy, zero-allocation borrowed view of a validated `wsp/1` wire frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BorrowedFrameV1<'a> {
    /// Validated `wsp/1` message type (`0x01..=0x13`).
    pub msg_type: u8,
    /// Validated header flags (reserved bits `0xC0` guaranteed zero).
    pub flags: u8,
    /// Canonical stream / operation identifier.
    pub stream_op_id: u64,
    /// Monotonic per-stream epoch sequence number.
    pub epoch_seq: u64,
    /// Borrowed payload slice inside the original input buffer.
    pub payload: &'a [u8],
    /// Optional borrowed 16-byte authentication tag when `FLAG_AUTHENTICATED_MAC` is set.
    pub mac_tag: Option<&'a [u8; FRAME_MAC_TAG_LEN]>,
    /// Exact borrowed header-and-payload byte range (`&src[..header_and_payload_end]`)
    /// authenticated by `mac_tag`.
    pub header_and_payload: &'a [u8],
}

/// Zero-copy, zero-allocation fail-closed `wsp/1` wire frame parser.
///
/// Enforces:
/// - Outer size check (`src.len() <= limits.max_frame_bytes`)
/// - Magic `[0x57, 0x53]` and version `0x02`
/// - Valid `msg_type` in `0x01..=0x13`
/// - Zero reserved flags (`0xC0`)
/// - CRIME/BREACH anti-compression guard on `Auth` (`0x01`)
/// - Optional `require_mac` enforcement (`FLAG_AUTHENTICATED_MAC` must be present)
/// - Bounded TLV extension skipping with required-extension rejection (`0x8000`)
/// - Pre-allocation O(1) length-bomb check (`payload_len <= limits.max_payload_bytes` and
///   total frame length `<= limits.max_frame_bytes`)
/// - Exact framing with zero trailing bytes
#[inline]
pub fn decode_frame_v1_borrowed<'a>(
    src: &'a [u8],
    limits: &WireLimits,
    require_mac: bool,
) -> Result<BorrowedFrameV1<'a>, WireError> {
    if src.len() > limits.max_frame_bytes {
        return Err(WireError::FrameTooLarge);
    }
    if src.len() < 5 {
        return Err(WireError::Truncated);
    }
    if src[0] != ENVELOPE_MAGIC[0] || src[1] != ENVELOPE_MAGIC[1] {
        return Err(WireError::BadMagic);
    }
    if src[2] != WIRE_VERSION_V1 {
        return Err(WireError::UnsupportedVersion);
    }
    let msg_type = src[3];
    if !is_valid_msg_type(msg_type) {
        return Err(WireError::UnknownMsgType);
    }
    let flags = src[4];
    if (flags & V1_RESERVED_FLAGS_MASK) != 0 {
        return Err(WireError::ReservedFlagsSet);
    }
    if msg_type == MSG_TYPE_AUTH && (flags & FLAG_COMPRESSED) != 0 {
        return Err(WireError::CompressedAuthForbidden);
    }
    if require_mac && (flags & FLAG_AUTHENTICATED_MAC) == 0 {
        return Err(WireError::MissingMac);
    }

    let mut pos: usize = 5;
    let (stream_op_id, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
    pos += n;
    let (epoch_seq, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
    pos += n;

    if (flags & FLAG_HAS_EXTENSIONS) != 0 {
        let (ext_count_u64, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
        pos += n;
        let ext_count = usize::try_from(ext_count_u64).map_err(|_| WireError::FrameTooLarge)?;
        if ext_count > DEFAULT_MAX_EXTENSIONS {
            return Err(WireError::FrameTooLarge);
        }
        for _ in 0..ext_count {
            let id_bytes = src
                .get(pos..pos.checked_add(2).ok_or(WireError::Truncated)?)
                .ok_or(WireError::Truncated)?;
            let id = u16::from_be_bytes([id_bytes[0], id_bytes[1]]);
            pos += 2;

            let (ext_len_u64, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
            pos += n;
            let ext_len = usize::try_from(ext_len_u64).map_err(|_| WireError::FrameTooLarge)?;
            if ext_len > DEFAULT_MAX_EXTENSION_VALUE_BYTES {
                return Err(WireError::FrameTooLarge);
            }
            let next_pos = pos.checked_add(ext_len).ok_or(WireError::FrameTooLarge)?;
            if next_pos > src.len() {
                return Err(WireError::Truncated);
            }
            if (id & EXT_REQUIRED_BIT) != 0 {
                return Err(WireError::UnsupportedVersion);
            }
            pos = next_pos;
        }
    }

    // Pre-allocation length-bomb check in O(1) before slicing or touching any payload bytes.
    let (plen_u64, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
    pos += n;
    let plen = usize::try_from(plen_u64).map_err(|_| WireError::PayloadTooLarge)?;
    if plen > limits.max_payload_bytes {
        return Err(WireError::PayloadTooLarge);
    }

    let mac_len = if (flags & FLAG_AUTHENTICATED_MAC) != 0 {
        FRAME_MAC_TAG_LEN
    } else {
        0
    };
    let header_and_payload_end = pos.checked_add(plen).ok_or(WireError::FrameTooLarge)?;
    let expected_total = header_and_payload_end
        .checked_add(mac_len)
        .ok_or(WireError::FrameTooLarge)?;
    if expected_total > limits.max_frame_bytes {
        return Err(WireError::FrameTooLarge);
    }
    if expected_total > src.len() {
        return Err(WireError::Truncated);
    }
    if expected_total < src.len() {
        return Err(WireError::TrailingBytes);
    }

    let header_and_payload = &src[..header_and_payload_end];
    let payload = &src[pos..header_and_payload_end];
    let mac_tag = if mac_len == FRAME_MAC_TAG_LEN {
        let tag_slice = &src[header_and_payload_end..expected_total];
        let arr: &[u8; FRAME_MAC_TAG_LEN] = tag_slice.try_into().map_err(|_| WireError::Truncated)?;
        Some(arr)
    } else {
        None
    };

    Ok(BorrowedFrameV1 {
        msg_type,
        flags,
        stream_op_id,
        epoch_seq,
        payload,
        mac_tag,
        header_and_payload,
    })
}

/// Zero-allocation `wsp/1` wire frame encoder writing directly into `dst`.
///
/// Validates `msg_type`, reserved flags, CRIME/BREACH `Auth` compression guard, and MAC flag
/// consistency upfront, and performs a single upfront capacity check so `dst` is never
/// partially written on [`WireError::BufferTooSmall`].
#[inline]
pub fn encode_frame_v1_into(
    msg_type: u8,
    flags: u8,
    stream_op_id: u64,
    epoch_seq: u64,
    payload: &[u8],
    mac_tag: Option<&[u8; FRAME_MAC_TAG_LEN]>,
    dst: &mut [u8],
) -> Result<usize, WireError> {
    if !is_valid_msg_type(msg_type) {
        return Err(WireError::UnknownMsgType);
    }
    if (flags & V1_RESERVED_FLAGS_MASK) != 0 {
        return Err(WireError::ReservedFlagsSet);
    }
    if (flags & FLAG_HAS_EXTENSIONS) != 0 {
        return Err(WireError::ReservedFlagsSet);
    }
    if msg_type == MSG_TYPE_AUTH && (flags & FLAG_COMPRESSED) != 0 {
        return Err(WireError::CompressedAuthForbidden);
    }
    if mac_tag.is_none() && (flags & FLAG_AUTHENTICATED_MAC) != 0 {
        return Err(WireError::MissingMac);
    }

    let eff_flags = if mac_tag.is_some() {
        flags | FLAG_AUTHENTICATED_MAC
    } else {
        flags
    };
    let mac_len = if mac_tag.is_some() {
        FRAME_MAC_TAG_LEN
    } else {
        0
    };

    let header_len = 5usize
        + uleb128_len(stream_op_id)
        + uleb128_len(epoch_seq)
        + uleb128_len(payload.len() as u64);
    let total = header_len
        .checked_add(payload.len())
        .and_then(|v| v.checked_add(mac_len))
        .ok_or(WireError::FrameTooLarge)?;

    if total > dst.len() {
        return Err(WireError::BufferTooSmall);
    }

    dst[0] = ENVELOPE_MAGIC[0];
    dst[1] = ENVELOPE_MAGIC[1];
    dst[2] = WIRE_VERSION_V1;
    dst[3] = msg_type;
    dst[4] = eff_flags;

    let mut pos: usize = 5;
    pos += encode_uleb128_slice(stream_op_id, &mut dst[pos..]).map_err(map_encode_varint_err)?;
    pos += encode_uleb128_slice(epoch_seq, &mut dst[pos..]).map_err(map_encode_varint_err)?;
    pos += encode_uleb128_slice(payload.len() as u64, &mut dst[pos..])
        .map_err(map_encode_varint_err)?;
    dst[pos..pos + payload.len()].copy_from_slice(payload);
    pos += payload.len();

    if let Some(tag) = mac_tag {
        dst[pos..pos + FRAME_MAC_TAG_LEN].copy_from_slice(tag);
        pos += FRAME_MAC_TAG_LEN;
    }

    Ok(pos)
}

#[inline(always)]
fn map_encode_varint_err(err: VarintError) -> WireError {
    match err {
        VarintError::BufferTooSmall => WireError::BufferTooSmall,
        other => WireError::Varint(other),
    }
}

/// Stack-allocated numeric quote state for zero-allocation spread-coupled delta coding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct QuoteDeltaFields {
    pub bid_cents: i64,
    pub ask_cents: i64,
    pub last_cents: i64,
    pub volume: u64,
    pub ts_ms: u64,
    pub seq: u64,
}

#[inline(always)]
fn encode_quote_delta_into_full_buf(
    prev: &QuoteDeltaFields,
    next: &QuoteDeltaFields,
    dst: &mut [u8],
) -> Result<usize, WireError> {
    let bid_delta = next.bid_cents.wrapping_sub(prev.bid_cents);
    let ask_delta = next.ask_cents.wrapping_sub(prev.ask_cents);
    // Spread-coupled delta: when bid and ask move in lockstep (constant spread),
    // spread_delta == 0 and bit 1 is omitted completely (~6.00 B/quote on active ticks).
    let spread_delta = ask_delta.wrapping_sub(bid_delta);
    let last_delta = next.last_cents.wrapping_sub(prev.last_cents);
    let vol_delta = next.volume.wrapping_sub(prev.volume) as i64;
    let ts_delta = next.ts_ms.wrapping_sub(prev.ts_ms) as i64;
    let seq_delta = next.seq.wrapping_sub(prev.seq) as i64;

    let mut mask: u8 = 0;
    let mut pos: usize = 1;

    if bid_delta != 0 {
        mask |= QUOTE_MASK_BID;
        pos += encode_uleb128_slice(zigzag_encode_i64(bid_delta), &mut dst[pos..])
            .map_err(map_encode_varint_err)?;
    }
    if spread_delta != 0 {
        mask |= QUOTE_MASK_ASK_SPREAD;
        pos += encode_uleb128_slice(zigzag_encode_i64(spread_delta), &mut dst[pos..])
            .map_err(map_encode_varint_err)?;
    }
    if last_delta != 0 {
        mask |= QUOTE_MASK_LAST;
        pos += encode_uleb128_slice(zigzag_encode_i64(last_delta), &mut dst[pos..])
            .map_err(map_encode_varint_err)?;
    }
    if vol_delta != 0 {
        mask |= QUOTE_MASK_VOL;
        pos += encode_uleb128_slice(zigzag_encode_i64(vol_delta), &mut dst[pos..])
            .map_err(map_encode_varint_err)?;
    }
    if ts_delta != 0 {
        mask |= QUOTE_MASK_TS;
        pos += encode_uleb128_slice(zigzag_encode_i64(ts_delta), &mut dst[pos..])
            .map_err(map_encode_varint_err)?;
    }
    if seq_delta != 0 {
        mask |= QUOTE_MASK_SEQ;
        pos += encode_uleb128_slice(zigzag_encode_i64(seq_delta), &mut dst[pos..])
            .map_err(map_encode_varint_err)?;
    }

    dst[0] = mask;
    Ok(pos)
}

/// Zero-allocation spread-coupled quote delta encoder writing into `dst`.
///
/// Wire layout:
/// - Byte 0: 1-byte bitmask (`bit 0`: `bid_delta`, `bit 1`: `spread_delta = ask_delta - bid_delta`,
///   `bit 2`: `last_delta`, `bit 3`: `vol_delta`, `bit 4`: `ts_delta`, `bit 5`: `seq_delta`;
///   bits 6..7 reserved and always 0).
/// - Followed only by canonical ZigZag+ULEB128 deltas for fields whose bit is set.
///
/// Guarantees zero heap allocations, strict bounds checking, and no partial writes on
/// [`WireError::BufferTooSmall`].
#[inline(always)]
pub fn encode_quote_delta_into(
    prev: &QuoteDeltaFields,
    next: &QuoteDeltaFields,
    dst: &mut [u8],
) -> Result<usize, WireError> {
    if dst.len() >= QUOTE_DELTA_MAX_BYTES {
        encode_quote_delta_into_full_buf(prev, next, dst)
    } else {
        let mut tmp = [0u8; QUOTE_DELTA_MAX_BYTES];
        let n = encode_quote_delta_into_full_buf(prev, next, &mut tmp)?;
        if n > dst.len() {
            return Err(WireError::BufferTooSmall);
        }
        dst[..n].copy_from_slice(&tmp[..n]);
        Ok(n)
    }
}

/// Zero-allocation bit-exact spread-coupled quote delta decoder.
///
/// Returns `(decoded_quote, bytes_consumed)`. Strictly bounds-checked with zero panics on
/// any malformed input slice.
#[inline(always)]
pub fn decode_quote_delta_slice(
    prev: &QuoteDeltaFields,
    src: &[u8],
) -> Result<(QuoteDeltaFields, usize), WireError> {
    let Some(&mask) = src.first() else {
        return Err(WireError::Truncated);
    };
    if (mask & QUOTE_MASK_RESERVED) != 0 {
        return Err(WireError::ReservedFlagsSet);
    }

    let mut pos: usize = 1;

    let bid_delta = if (mask & QUOTE_MASK_BID) != 0 {
        let (u, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
        pos += n;
        zigzag_decode_i64(u)
    } else {
        0
    };
    let bid_cents = prev.bid_cents.wrapping_add(bid_delta);

    let spread_delta = if (mask & QUOTE_MASK_ASK_SPREAD) != 0 {
        let (u, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
        pos += n;
        zigzag_decode_i64(u)
    } else {
        0
    };
    let ask_cents = prev
        .ask_cents
        .wrapping_add(bid_delta.wrapping_add(spread_delta));

    let last_cents = if (mask & QUOTE_MASK_LAST) != 0 {
        let (u, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
        pos += n;
        prev.last_cents.wrapping_add(zigzag_decode_i64(u))
    } else {
        prev.last_cents
    };

    let volume = if (mask & QUOTE_MASK_VOL) != 0 {
        let (u, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
        pos += n;
        prev.volume.wrapping_add(zigzag_decode_i64(u) as u64)
    } else {
        prev.volume
    };

    let ts_ms = if (mask & QUOTE_MASK_TS) != 0 {
        let (u, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
        pos += n;
        prev.ts_ms.wrapping_add(zigzag_decode_i64(u) as u64)
    } else {
        prev.ts_ms
    };

    let seq = if (mask & QUOTE_MASK_SEQ) != 0 {
        let (u, n) = decode_uleb128(src.get(pos..).ok_or(WireError::Truncated)?)?;
        pos += n;
        prev.seq.wrapping_add(zigzag_decode_i64(u) as u64)
    } else {
        prev.seq
    };

    Ok((
        QuoteDeltaFields {
            bid_cents,
            ask_cents,
            last_cents,
            volume,
            ts_ms,
            seq,
        },
        pos,
    ))
}

/// Encode a coalesced N-quote delta batch payload directly into `dst` with zero heap allocations.
///
/// Format: canonical ULEB128 `updates.len()`, followed by `N` sequential spread-coupled
/// [`QuoteDeltaFields`] deltas chained starting from `baseline`.
pub fn encode_quote_batch_payload_into(
    baseline: &QuoteDeltaFields,
    updates: &[QuoteDeltaFields],
    dst: &mut [u8],
) -> Result<usize, WireError> {
    let mut pos =
        encode_uleb128_slice(updates.len() as u64, dst).map_err(map_encode_varint_err)?;
    let mut prev = *baseline;
    for next in updates {
        let slice = dst.get_mut(pos..).ok_or(WireError::BufferTooSmall)?;
        let n = encode_quote_delta_into(&prev, next, slice)?;
        pos += n;
        prev = *next;
    }
    Ok(pos)
}

/// Decode a coalesced N-quote delta batch payload into a caller-reused `Vec`
/// (zero heap allocations after warmup).
///
/// Enforces pre-allocation count-bomb protection (`count <= remaining_bytes`) BEFORE reserving
/// capacity, and rejects trailing bytes.
pub fn decode_quote_batch_payload_into(
    baseline: &QuoteDeltaFields,
    payload: &[u8],
    out: &mut Vec<QuoteDeltaFields>,
) -> Result<usize, WireError> {
    out.clear();
    let (count_u64, mut pos) = decode_uleb128(payload)?;
    let count = usize::try_from(count_u64).map_err(|_| WireError::PayloadTooLarge)?;
    let remaining = payload.len().saturating_sub(pos);
    // Every encoded quote delta requires at least 1 byte (its field bitmask).
    // Reject forged count bombs in O(1) BEFORE allocating any Vec capacity.
    if count > remaining {
        return Err(WireError::PayloadTooLarge);
    }

    if out.capacity() < count {
        out.reserve_exact(count - out.len());
    }

    let mut prev = *baseline;
    for _ in 0..count {
        let slice = payload.get(pos..).ok_or(WireError::Truncated)?;
        let (next, used) = decode_quote_delta_slice(&prev, slice)?;
        pos += used;
        out.push(next);
        prev = next;
    }

    if pos != payload.len() {
        return Err(WireError::TrailingBytes);
    }

    Ok(count)
}

/// Decode a coalesced N-quote delta batch payload into a newly allocated `Vec`.
///
/// Enforces pre-allocation count-bomb protection (`count <= remaining_bytes`) BEFORE
/// allocating any memory, and rejects trailing bytes.
pub fn decode_quote_batch_payload(
    baseline: &QuoteDeltaFields,
    payload: &[u8],
) -> Result<Vec<QuoteDeltaFields>, WireError> {
    let mut out = Vec::new();
    decode_quote_batch_payload_into(baseline, payload, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    struct XorShift64(u64);

    impl XorShift64 {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn fill_bytes(&mut self, buf: &mut [u8]) {
            let mut i = 0;
            while i < buf.len() {
                let r = self.next_u64().to_le_bytes();
                let take = (buf.len() - i).min(8);
                buf[i..i + take].copy_from_slice(&r[..take]);
                i += take;
            }
        }
    }

    #[test]
    fn all_19_msg_types_roundtrip_and_reject_unknown() {
        let limits = WireLimits::default();
        let mut buf = [0u8; 128];
        let payload = b"wsp-v1-payload";
        let mac = [0xA5u8; FRAME_MAC_TAG_LEN];

        for msg_type in MSG_TYPE_MIN..=MSG_TYPE_MAX {
            // Unauthenticated roundtrip
            let flags = FLAG_BINARY_PAYLOAD | FLAG_INTERACTIVE_PRIORITY;
            let n = encode_frame_v1_into(
                msg_type,
                flags,
                42 + msg_type as u64,
                1000 + msg_type as u64,
                payload,
                None,
                &mut buf,
            )
            .expect("encode unauthenticated");
            let frame = decode_frame_v1_borrowed(&buf[..n], &limits, false)
                .expect("decode unauthenticated");
            assert_eq!(frame.msg_type, msg_type);
            assert_eq!(frame.flags, flags);
            assert_eq!(frame.stream_op_id, 42 + msg_type as u64);
            assert_eq!(frame.epoch_seq, 1000 + msg_type as u64);
            assert_eq!(frame.payload, payload);
            assert_eq!(frame.mac_tag, None);
            assert_eq!(frame.header_and_payload, &buf[..n]);

            // Requiring MAC on unauthenticated frame must fail with MissingMac
            assert_eq!(
                decode_frame_v1_borrowed(&buf[..n], &limits, true),
                Err(WireError::MissingMac)
            );

            // Authenticated roundtrip
            let n_auth = encode_frame_v1_into(
                msg_type,
                FLAG_BINARY_PAYLOAD,
                7,
                9,
                payload,
                Some(&mac),
                &mut buf,
            )
            .expect("encode authenticated");
            let auth_frame = decode_frame_v1_borrowed(&buf[..n_auth], &limits, true)
                .expect("decode authenticated");
            assert_eq!(auth_frame.msg_type, msg_type);
            assert_eq!(
                auth_frame.flags,
                FLAG_BINARY_PAYLOAD | FLAG_AUTHENTICATED_MAC
            );
            assert_eq!(auth_frame.payload, payload);
            assert_eq!(auth_frame.mac_tag, Some(&mac));
            assert_eq!(
                auth_frame.header_and_payload,
                &buf[..n_auth - FRAME_MAC_TAG_LEN]
            );
        }

        // Invalid message types: 0x00 and 0x14..=0xFF
        for invalid in core::iter::once(0x00u8).chain(0x14u8..=0xFF) {
            assert_eq!(
                encode_frame_v1_into(invalid, 0, 0, 0, &[], None, &mut buf),
                Err(WireError::UnknownMsgType)
            );
            let raw = [ENVELOPE_MAGIC[0], ENVELOPE_MAGIC[1], WIRE_VERSION_V1, invalid, 0, 0, 0, 0];
            assert_eq!(
                decode_frame_v1_borrowed(&raw, &limits, false),
                Err(WireError::UnknownMsgType)
            );
        }
    }

    #[test]
    fn reject_2gib_length_bomb_without_allocating() {
        let limits = WireLimits::default();
        // Header claiming payload_len = 2 GiB (0x8000_0000 = 2_147_483_648) in 12 bytes total.
        let mut bomb = [0u8; 32];
        bomb[0] = ENVELOPE_MAGIC[0];
        bomb[1] = ENVELOPE_MAGIC[1];
        bomb[2] = WIRE_VERSION_V1;
        bomb[3] = 0x05; // Patch
        bomb[4] = FLAG_BINARY_PAYLOAD;
        bomb[5] = 0x01; // stream_op_id = 1
        bomb[6] = 0x01; // epoch_seq = 1
        let len_n = encode_uleb128_slice(2u64 << 30, &mut bomb[7..]).unwrap();
        let total_header = 7 + len_n;

        assert_eq!(
            decode_frame_v1_borrowed(&bomb[..total_header], &limits, false),
            Err(WireError::PayloadTooLarge)
        );

        // Also reject u64::MAX length bomb in O(1)
        let len_max = encode_uleb128_slice(u64::MAX, &mut bomb[7..]).unwrap();
        assert_eq!(
            decode_frame_v1_borrowed(&bomb[..7 + len_max], &limits, false),
            Err(WireError::PayloadTooLarge)
        );

        // Also reject 2 GiB quote batch count bomb in O(1) without allocating
        let mut batch_bomb = [0u8; 16];
        let cn = encode_uleb128_slice(2u64 << 30, &mut batch_bomb).unwrap();
        let baseline = QuoteDeltaFields::default();
        assert_eq!(
            decode_quote_batch_payload(&baseline, &batch_bomb[..cn]),
            Err(WireError::PayloadTooLarge)
        );
    }

    #[test]
    fn crime_breach_compressed_auth_rejected() {
        let limits = WireLimits::default();
        let mut buf = [0u8; 64];
        assert_eq!(
            encode_frame_v1_into(
                MSG_TYPE_AUTH,
                FLAG_COMPRESSED,
                0,
                0,
                b"secret-token",
                None,
                &mut buf
            ),
            Err(WireError::CompressedAuthForbidden)
        );

        let wire = [
            ENVELOPE_MAGIC[0],
            ENVELOPE_MAGIC[1],
            WIRE_VERSION_V1,
            MSG_TYPE_AUTH,
            FLAG_COMPRESSED,
            0x00,
            0x00,
            0x00,
        ];
        assert_eq!(
            decode_frame_v1_borrowed(&wire, &limits, false),
            Err(WireError::CompressedAuthForbidden)
        );
    }

    #[test]
    fn reserved_flags_and_bad_magic_and_version_rejected() {
        let limits = WireLimits::default();
        let mut buf = [0u8; 64];

        for bad_flags in [0x40u8, 0x80, 0xC0, 0x42, 0xFF] {
            assert_eq!(
                encode_frame_v1_into(0x05, bad_flags, 1, 1, b"x", None, &mut buf),
                Err(WireError::ReservedFlagsSet)
            );
            let wire = [
                ENVELOPE_MAGIC[0],
                ENVELOPE_MAGIC[1],
                WIRE_VERSION_V1,
                0x05,
                bad_flags,
                0x00,
                0x00,
                0x00,
            ];
            assert_eq!(
                decode_frame_v1_borrowed(&wire, &limits, false),
                Err(WireError::ReservedFlagsSet)
            );
        }

        // Bad magic
        let bad_magic = [0x57, 0x54, WIRE_VERSION_V1, 0x05, 0, 0, 0, 0];
        assert_eq!(
            decode_frame_v1_borrowed(&bad_magic, &limits, false),
            Err(WireError::BadMagic)
        );

        // Bad version
        let bad_ver = [ENVELOPE_MAGIC[0], ENVELOPE_MAGIC[1], 0x01, 0x05, 0, 0, 0, 0];
        assert_eq!(
            decode_frame_v1_borrowed(&bad_ver, &limits, false),
            Err(WireError::UnsupportedVersion)
        );

        // Missing MAC on encode when FLAG_AUTHENTICATED_MAC is set
        assert_eq!(
            encode_frame_v1_into(0x05, FLAG_AUTHENTICATED_MAC, 0, 0, b"x", None, &mut buf),
            Err(WireError::MissingMac)
        );
    }

    #[test]
    fn trailing_bytes_rejected() {
        let limits = WireLimits::default();
        let mut buf = [0u8; 64];
        let n = encode_frame_v1_into(0x05, FLAG_BINARY_PAYLOAD, 1, 2, b"hello", None, &mut buf)
            .unwrap();
        buf[n] = 0x00;
        assert_eq!(
            decode_frame_v1_borrowed(&buf[..=n], &limits, false),
            Err(WireError::TrailingBytes)
        );

        // Authenticated frame with 1 extra trailing byte
        let mac = [0x11u8; FRAME_MAC_TAG_LEN];
        let na = encode_frame_v1_into(
            0x05,
            FLAG_BINARY_PAYLOAD,
            1,
            2,
            b"hello",
            Some(&mac),
            &mut buf,
        )
        .unwrap();
        buf[na] = 0xFF;
        assert_eq!(
            decode_frame_v1_borrowed(&buf[..=na], &limits, true),
            Err(WireError::TrailingBytes)
        );
    }

    #[test]
    fn optional_extensions_skipped_and_required_extension_rejected() {
        let limits = WireLimits::default();
        // Valid optional extension: id=0x0A0A, len=2, val=[0xDE, 0xAD], payload=b"ok"
        let opt_wire = [
            ENVELOPE_MAGIC[0],
            ENVELOPE_MAGIC[1],
            WIRE_VERSION_V1,
            0x05,
            FLAG_HAS_EXTENSIONS,
            0x01, // stream_op_id
            0x02, // epoch_seq
            0x01, // ext_count = 1
            0x0A,
            0x0A, // optional id
            0x02, // ext_len = 2
            0xDE,
            0xAD, // ext_val
            0x02, // payload_len = 2
            b'o',
            b'k',
        ];
        let frame = decode_frame_v1_borrowed(&opt_wire, &limits, false).expect("optional ext ok");
        assert_eq!(frame.payload, b"ok");

        // Required extension (high bit 0x8000 set) must fail closed
        let mut req_wire = opt_wire;
        req_wire[8] = 0x8A;
        assert_eq!(
            decode_frame_v1_borrowed(&req_wire, &limits, false),
            Err(WireError::UnsupportedVersion)
        );
    }

    #[test]
    fn every_byte_truncation_fuzz() {
        let limits = WireLimits::default();
        let mut buf = [0u8; 128];
        let mac = [0x42u8; FRAME_MAC_TAG_LEN];

        let n_plain = encode_frame_v1_into(
            0x05,
            FLAG_BINARY_PAYLOAD | FLAG_DELTA_RECORD,
            16_385,
            999_999,
            b"0123456789abcdef",
            None,
            &mut buf,
        )
        .unwrap();
        for cut in 0..n_plain {
            assert!(
                decode_frame_v1_borrowed(&buf[..cut], &limits, false).is_err(),
                "plain frame truncated at {cut}/{n_plain} unexpectedly succeeded"
            );
        }

        let n_auth = encode_frame_v1_into(
            0x05,
            FLAG_BINARY_PAYLOAD,
            16_385,
            999_999,
            b"0123456789abcdef",
            Some(&mac),
            &mut buf,
        )
        .unwrap();
        for cut in 0..n_auth {
            assert!(
                decode_frame_v1_borrowed(&buf[..cut], &limits, true).is_err(),
                "auth frame truncated at {cut}/{n_auth} unexpectedly succeeded"
            );
        }
    }

    #[test]
    fn quote_delta_6_bytes_per_quote_and_batch_roundtrip() {
        let baseline = QuoteDeltaFields {
            bid_cents: 100_000,
            ask_cents: 100_005,
            last_cents: 100_002,
            volume: 50_000,
            ts_ms: 1_700_000_000_000,
            seq: 1,
        };

        // Constant-spread tick: bid +1, ask +1 (spread_delta == 0!), last +1, vol +10, ts +10, seq +1
        let next = QuoteDeltaFields {
            bid_cents: 100_001,
            ask_cents: 100_006,
            last_cents: 100_003,
            volume: 50_010,
            ts_ms: 1_700_000_000_010,
            seq: 2,
        };
        let mut delta_buf = [0u8; QUOTE_DELTA_MAX_BYTES];
        let dn = encode_quote_delta_into(&baseline, &next, &mut delta_buf).unwrap();
        assert_eq!(dn, 6, "expected 6.00 B/quote on constant-spread tick");
        let (decoded, consumed) = decode_quote_delta_slice(&baseline, &delta_buf[..dn]).unwrap();
        assert_eq!(consumed, dn);
        assert_eq!(decoded, next);

        // Extreme i64/u64 boundary wraparound delta roundtrip
        let extreme = QuoteDeltaFields {
            bid_cents: i64::MIN,
            ask_cents: i64::MAX,
            last_cents: -1,
            volume: u64::MAX,
            ts_ms: 0,
            seq: u64::MAX - 7,
        };
        let en = encode_quote_delta_into(&baseline, &extreme, &mut delta_buf).unwrap();
        let (dec_ext, used_ext) = decode_quote_delta_slice(&baseline, &delta_buf[..en]).unwrap();
        assert_eq!(used_ext, en);
        assert_eq!(dec_ext, extreme);

        // Every-byte truncation of extreme delta must error
        for cut in 0..en {
            assert!(decode_quote_delta_slice(&baseline, &delta_buf[..cut]).is_err());
        }

        // Batch of 100 constant-spread ticks
        let mut updates = Vec::with_capacity(100);
        let mut cur = baseline;
        for i in 0..100i64 {
            let step = if i % 2 == 0 { 1 } else { -1 };
            cur = QuoteDeltaFields {
                bid_cents: cur.bid_cents + step,
                ask_cents: cur.ask_cents + step,
                last_cents: cur.last_cents + step,
                volume: cur.volume + 15,
                ts_ms: cur.ts_ms + 5,
                seq: cur.seq + 1,
            };
            updates.push(cur);
        }

        let mut batch_buf = vec![0u8; 1024];
        let bn = encode_quote_batch_payload_into(&baseline, &updates, &mut batch_buf).unwrap();
        // 1 byte for count (100 < 128) + 100 * 6 bytes = 601 bytes
        assert_eq!(bn, 601);

        let decoded_batch = decode_quote_batch_payload(&baseline, &batch_buf[..bn]).unwrap();
        assert_eq!(decoded_batch, updates);

        // Trailing byte in batch payload must fail
        batch_buf[bn] = 0x00;
        assert_eq!(
            decode_quote_batch_payload(&baseline, &batch_buf[..=bn]),
            Err(WireError::TrailingBytes)
        );
    }

    #[test]
    fn fuzz_100_000_random_slices_zero_panics() {
        let mut rng = XorShift64(0xDEAD_BEEF_CAFE_BABE);
        let limits = WireLimits::default();
        let baseline = QuoteDeltaFields {
            bid_cents: 12_345,
            ask_cents: 12_350,
            last_cents: 12_347,
            volume: 999,
            ts_ms: 1_700_000_000_000,
            seq: 10,
        };
        let mut buf = [0u8; 96];
        let mut reuse_vec = Vec::new();

        for iter in 0..100_000u32 {
            let len = (rng.next_u64() as usize) % (buf.len() + 1);
            rng.fill_bytes(&mut buf[..len]);

            // Bias 25% of inputs with valid magic + version so deep parser paths are heavily exercised.
            if (iter & 3) == 0 && len >= 3 {
                buf[0] = ENVELOPE_MAGIC[0];
                buf[1] = ENVELOPE_MAGIC[1];
                buf[2] = WIRE_VERSION_V1;
            }

            let slice = &buf[..len];
            let _ = decode_frame_v1_borrowed(slice, &limits, (iter & 1) == 0);
            let _ = decode_quote_delta_slice(&baseline, slice);
            let _ = decode_quote_batch_payload_into(&baseline, slice, &mut reuse_vec);
        }
    }
}
