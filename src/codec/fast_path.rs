//! Zero-allocation fast-path codec for `wsp/1`.
//!
//! Provides stack-oriented, branch-minimized ULEB128/ZigZag primitives,
//! spread-coupled `QuoteDeltaFields` delta encoding (5-7 bytes/quote with zero heap allocs),
//! coalesced N-quote batch delta framing with amortized MAC authentication, and
//! zero-allocation `WireFrameV1` encode/decode directly over caller-owned slices.

use crate::contract::{
    ErrorCode, FrameMacContext, Limits, MsgType, QuoteRecord, WspError, ENVELOPE_MAGIC,
    EXT_REQUIRED_BIT, FLAG_AUTHENTICATED_MAC, FLAG_BINARY_PAYLOAD, FLAG_COMPRESSED,
    FLAG_DELTA_RECORD, FLAG_HAS_EXTENSIONS, FRAME_MAC_TAG_LEN, V1_RESERVED_FLAGS_MASK,
    WIRE_VERSION_V1,
};

/// Maximum wire size of a single encoded `QuoteDeltaFields` delta:
/// 1-byte bitmask + up to 6 fields * 10-byte ULEB128 = 61 bytes.
pub const QUOTE_DELTA_MAX_BYTES: usize = 61;

/// Bitmask bits for `QuoteDeltaFields`.
pub const QUOTE_MASK_BID: u8 = 0x01;
pub const QUOTE_MASK_ASK_SPREAD: u8 = 0x02;
pub const QUOTE_MASK_LAST: u8 = 0x04;
pub const QUOTE_MASK_VOL: u8 = 0x08;
pub const QUOTE_MASK_TS: u8 = 0x10;
pub const QUOTE_MASK_SEQ: u8 = 0x20;
pub const QUOTE_MASK_RESERVED: u8 = 0xC0;

/// Compute the exact canonical ULEB128 encoded length (`1..=10`) of `v` in O(1).
#[inline(always)]
pub fn uleb128_len_fast(v: u64) -> usize {
    if v < 0x80 {
        1
    } else if v < 0x4000 {
        2
    } else {
        ((63 - v.leading_zeros() as usize) / 7) + 1
    }
}

/// Zero-allocation fast-path canonical ULEB128 encoder (`1..=10` bytes).
///
/// Uses 1-byte (`< 128`) and 2-byte (`< 16384`) fast paths writing straight into `dst`.
/// Caller must ensure `dst.len() >= uleb128_len_fast(v)` (at most 10 bytes).
#[inline(always)]
pub fn encode_uleb128_fast(mut v: u64, dst: &mut [u8]) -> usize {
    if v < 0x80 {
        dst[0] = v as u8;
        return 1;
    }
    if v < 0x4000 {
        dst[0] = (v as u8) | 0x80;
        dst[1] = (v >> 7) as u8;
        return 2;
    }
    let mut i = 0usize;
    while v >= 0x80 {
        dst[i] = (v as u8) | 0x80;
        v >>= 7;
        i += 1;
    }
    dst[i] = v as u8;
    i + 1
}

/// Zero-allocation fast-path canonical ULEB128 decoder.
///
/// Single-branch fast path for `< 0x80`, while strictly enforcing:
/// - Empty / truncated rejection
/// - Non-minimal (overlong trailing `0x00`) rejection
/// - Maximum 10-byte length and 10th-byte `> 0x01` `u64` overflow rejection
#[inline(always)]
pub fn decode_uleb128_fast(src: &[u8]) -> Result<(u64, usize), WspError> {
    let Some(&b0) = src.first() else {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "truncated uleb128 encoding",
        ));
    };
    if b0 < 0x80 {
        return Ok((b0 as u64, 1));
    }
    decode_uleb128_multibyte(src, b0)
}

#[inline]
fn decode_uleb128_multibyte(src: &[u8], b0: u8) -> Result<(u64, usize), WspError> {
    let Some(&b1) = src.get(1) else {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "truncated uleb128 encoding",
        ));
    };
    if b1 < 0x80 {
        if b1 == 0 {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "non-minimal (overlong) uleb128 encoding",
            ));
        }
        let val = ((b0 & 0x7F) as u64) | ((b1 as u64) << 7);
        return Ok((val, 2));
    }

    let mut result: u64 = ((b0 & 0x7F) as u64) | (((b1 & 0x7F) as u64) << 7);
    let mut shift: u32 = 14;
    let mut idx: usize = 2;

    while idx < src.len() {
        if idx >= 10 {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "uleb128 exceeds maximum 10 bytes",
            ));
        }
        let byte = src[idx];
        if idx == 9 && byte > 0x01 {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "uleb128 overflows u64",
            ));
        }
        if byte == 0x00 {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "non-minimal (overlong) uleb128 encoding",
            ));
        }
        result |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok((result, idx + 1));
        }
        shift += 7;
        idx += 1;
    }

    Err(WspError::new(
        ErrorCode::InvalidFrame,
        "truncated uleb128 encoding",
    ))
}

/// Branchless ZigZag encode (`i64 -> u64`: `0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, ...`).
#[inline(always)]
pub fn zigzag_encode_i64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

/// Branchless ZigZag decode (`u64 -> i64`).
#[inline(always)]
pub fn zigzag_decode_i64(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

/// Stack-allocated numeric quote state for zero-allocation delta encoding/decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuoteDeltaFields {
    pub bid_cents: i64,
    pub ask_cents: i64,
    pub last_cents: i64,
    pub volume: u64,
    pub ts_ms: u64,
    pub seq: u64,
}

impl From<&QuoteRecord> for QuoteDeltaFields {
    #[inline(always)]
    fn from(q: &QuoteRecord) -> Self {
        Self {
            bid_cents: q.bid_cents,
            ask_cents: q.ask_cents,
            last_cents: q.last_cents,
            volume: q.volume,
            ts_ms: q.ts_ms,
            seq: q.seq,
        }
    }
}

#[inline(always)]
fn encode_quote_delta_unchecked_cap(
    prev: &QuoteDeltaFields,
    next: &QuoteDeltaFields,
    out: &mut [u8],
) -> usize {
    let bid_delta = next.bid_cents.wrapping_sub(prev.bid_cents);
    let ask_delta = next.ask_cents.wrapping_sub(prev.ask_cents);
    // Spread-coupled delta: when bid and ask move in lockstep (constant spread),
    // spread_delta == 0 and bit1 is cleared, omitting ask from the wire completely.
    let spread_delta = ask_delta.wrapping_sub(bid_delta);
    let last_delta = next.last_cents.wrapping_sub(prev.last_cents);
    let vol_delta = next.volume.wrapping_sub(prev.volume) as i64;
    let ts_delta = next.ts_ms.wrapping_sub(prev.ts_ms) as i64;
    let seq_delta = next.seq.wrapping_sub(prev.seq) as i64;

    let mut mask: u8 = 0;
    let mut pos: usize = 1;

    if bid_delta != 0 {
        mask |= QUOTE_MASK_BID;
        pos += encode_uleb128_fast(zigzag_encode_i64(bid_delta), &mut out[pos..]);
    }
    if spread_delta != 0 {
        mask |= QUOTE_MASK_ASK_SPREAD;
        pos += encode_uleb128_fast(zigzag_encode_i64(spread_delta), &mut out[pos..]);
    }
    if last_delta != 0 {
        mask |= QUOTE_MASK_LAST;
        pos += encode_uleb128_fast(zigzag_encode_i64(last_delta), &mut out[pos..]);
    }
    if vol_delta != 0 {
        mask |= QUOTE_MASK_VOL;
        pos += encode_uleb128_fast(zigzag_encode_i64(vol_delta), &mut out[pos..]);
    }
    if ts_delta != 0 {
        mask |= QUOTE_MASK_TS;
        pos += encode_uleb128_fast(zigzag_encode_i64(ts_delta), &mut out[pos..]);
    }
    if seq_delta != 0 {
        mask |= QUOTE_MASK_SEQ;
        pos += encode_uleb128_fast(zigzag_encode_i64(seq_delta), &mut out[pos..]);
    }

    out[0] = mask;
    pos
}

/// Zero-allocation stack quote delta encoder.
///
/// Wire layout:
/// - Byte 0: 1-byte changed-field bitmask:
///   - `bit 0 (0x01)`: `bid_delta = next.bid_cents - prev.bid_cents`
///   - `bit 1 (0x02)`: `spread_delta = (next.ask_cents - prev.ask_cents) - bid_delta`
///   - `bit 2 (0x04)`: `last_delta = next.last_cents - prev.last_cents`
///   - `bit 3 (0x08)`: `vol_delta = next.volume - prev.volume` (signed ZigZag)
///   - `bit 4 (0x10)`: `ts_delta = next.ts_ms - prev.ts_ms` (signed ZigZag)
///   - `bit 5 (0x20)`: `seq_delta = next.seq - prev.seq` (signed ZigZag)
///   - `bits 6..7`: reserved (must be 0)
/// - Followed ONLY by canonical ZigZag+ULEB128 deltas for fields whose bit is set.
#[inline(always)]
pub fn encode_quote_delta_into(
    prev: &QuoteDeltaFields,
    next: &QuoteDeltaFields,
    out: &mut [u8],
) -> Result<usize, WspError> {
    if out.len() >= QUOTE_DELTA_MAX_BYTES {
        Ok(encode_quote_delta_unchecked_cap(prev, next, out))
    } else {
        let mut tmp = [0u8; QUOTE_DELTA_MAX_BYTES];
        let n = encode_quote_delta_unchecked_cap(prev, next, &mut tmp);
        if n > out.len() {
            return Err(WspError::new(
                ErrorCode::FrameTooLarge,
                format!("quote delta requires {n} bytes, output slice has {}", out.len()),
            ));
        }
        out[..n].copy_from_slice(&tmp[..n]);
        Ok(n)
    }
}

/// Zero-allocation bit-exact quote delta decoder.
///
/// Returns `(decoded_quote_fields, bytes_consumed)`. Rejects empty input,
/// non-zero reserved mask bits (`0xC0`), and truncated/overlong/overflow varints.
#[inline(always)]
pub fn decode_quote_delta_slice(
    prev: &QuoteDeltaFields,
    src: &[u8],
) -> Result<(QuoteDeltaFields, usize), WspError> {
    let Some(&mask) = src.first() else {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "empty quote delta slice",
        ));
    };
    if (mask & QUOTE_MASK_RESERVED) != 0 {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "reserved quote delta mask bits must be zero",
        ));
    }

    let mut pos: usize = 1;

    let bid_delta = if (mask & QUOTE_MASK_BID) != 0 {
        let (u, n) = decode_uleb128_fast(&src[pos..])?;
        pos += n;
        zigzag_decode_i64(u)
    } else {
        0
    };
    let bid_cents = prev.bid_cents.wrapping_add(bid_delta);

    let spread_delta = if (mask & QUOTE_MASK_ASK_SPREAD) != 0 {
        let (u, n) = decode_uleb128_fast(&src[pos..])?;
        pos += n;
        zigzag_decode_i64(u)
    } else {
        0
    };
    let ask_cents = prev
        .ask_cents
        .wrapping_add(bid_delta.wrapping_add(spread_delta));

    let last_cents = if (mask & QUOTE_MASK_LAST) != 0 {
        let (u, n) = decode_uleb128_fast(&src[pos..])?;
        pos += n;
        prev.last_cents.wrapping_add(zigzag_decode_i64(u))
    } else {
        prev.last_cents
    };

    let volume = if (mask & QUOTE_MASK_VOL) != 0 {
        let (u, n) = decode_uleb128_fast(&src[pos..])?;
        pos += n;
        prev.volume.wrapping_add(zigzag_decode_i64(u) as u64)
    } else {
        prev.volume
    };

    let ts_ms = if (mask & QUOTE_MASK_TS) != 0 {
        let (u, n) = decode_uleb128_fast(&src[pos..])?;
        pos += n;
        prev.ts_ms.wrapping_add(zigzag_decode_i64(u) as u64)
    } else {
        prev.ts_ms
    };

    let seq = if (mask & QUOTE_MASK_SEQ) != 0 {
        let (u, n) = decode_uleb128_fast(&src[pos..])?;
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

/// Zero-allocation `WireFrameV1` encoder writing directly into a caller-owned slice.
///
/// Produces byte-for-byte identical output to `WireFrameV1::encode_with_mac` (for frames
/// without extensions), with zero heap allocations.
#[inline]
pub fn encode_frame_v1_into(
    msg_type: MsgType,
    flags: u8,
    stream_op_id: u64,
    epoch_seq: u64,
    payload: &[u8],
    mac_ctx: Option<&FrameMacContext>,
    out: &mut [u8],
) -> Result<usize, WspError> {
    if (flags & V1_RESERVED_FLAGS_MASK) != 0 {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "reserved v1 header flag bits must be zero",
        ));
    }
    if (flags & FLAG_HAS_EXTENSIONS) != 0 {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "encode_frame_v1_into does not carry extensions; clear FLAG_HAS_EXTENSIONS",
        ));
    }
    if msg_type == MsgType::Auth && (flags & FLAG_COMPRESSED) != 0 {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "Auth frames must never be compressed",
        ));
    }
    if mac_ctx.is_none() && (flags & FLAG_AUTHENTICATED_MAC) != 0 {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "FLAG_AUTHENTICATED_MAC set without FrameMacContext",
        ));
    }

    let eff_flags = if mac_ctx.is_some() {
        flags | FLAG_AUTHENTICATED_MAC
    } else {
        flags
    };
    let mac_len = if mac_ctx.is_some() {
        FRAME_MAC_TAG_LEN
    } else {
        0
    };
    let hdr_and_payload_len = 5
        + uleb128_len_fast(stream_op_id)
        + uleb128_len_fast(epoch_seq)
        + uleb128_len_fast(payload.len() as u64)
        + payload.len();
    let total = hdr_and_payload_len + mac_len;

    if total > out.len() {
        return Err(WspError::new(
            ErrorCode::FrameTooLarge,
            format!("output buffer {} smaller than required frame {}", out.len(), total),
        ));
    }

    out[0] = ENVELOPE_MAGIC[0];
    out[1] = ENVELOPE_MAGIC[1];
    out[2] = WIRE_VERSION_V1;
    out[3] = msg_type as u8;
    out[4] = eff_flags;

    let mut pos = 5usize;
    pos += encode_uleb128_fast(stream_op_id, &mut out[pos..]);
    pos += encode_uleb128_fast(epoch_seq, &mut out[pos..]);
    pos += encode_uleb128_fast(payload.len() as u64, &mut out[pos..]);
    out[pos..pos + payload.len()].copy_from_slice(payload);
    pos += payload.len();

    if let Some(ctx) = mac_ctx {
        let tag = ctx.compute_tag(&out[..pos]);
        out[pos..pos + FRAME_MAC_TAG_LEN].copy_from_slice(&tag);
        pos += FRAME_MAC_TAG_LEN;
    }

    Ok(pos)
}

/// Zero-allocation borrowed view of a validated `WireFrameV1` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BorrowedFrameV1<'a> {
    pub version: u8,
    pub msg_type: MsgType,
    pub flags: u8,
    pub stream_op_id: u64,
    pub epoch_seq: u64,
    pub payload: &'a [u8],
    pub mac_tag: Option<&'a [u8; FRAME_MAC_TAG_LEN]>,
}

/// Zero-allocation fail-closed `WireFrameV1` slice decoder.
///
/// Enforces every security invariant of `WireFrameV1::decode_slice_with_mac` (magic,
/// version, msg_type, reserved flags, CRIME/BREACH Auth-compression rejection, required
/// extension bit rejection, bounds checks, exact length, and optional constant-time MAC
/// verification) without allocating a single byte on the heap.
#[inline]
pub fn decode_frame_v1_borrowed<'a>(
    bytes: &'a [u8],
    limits: &Limits,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<BorrowedFrameV1<'a>, WspError> {
    if bytes.len() > limits.max_frame_bytes {
        return Err(WspError::new(
            ErrorCode::FrameTooLarge,
            format!(
                "frame size {} exceeds limit {}",
                bytes.len(),
                limits.max_frame_bytes
            ),
        ));
    }
    if bytes.len() < 5 {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "truncated v1 frame header",
        ));
    }
    if bytes[0] != ENVELOPE_MAGIC[0] || bytes[1] != ENVELOPE_MAGIC[1] {
        return Err(WspError::new(ErrorCode::InvalidFrame, "bad envelope magic"));
    }
    let version = bytes[2];
    if version != WIRE_VERSION_V1 {
        return Err(WspError::new(
            ErrorCode::UnsupportedRequiredFeature,
            format!("unsupported wire version {version}"),
        ));
    }
    let msg_type = MsgType::try_from(bytes[3])?;
    let flags = bytes[4];
    if (flags & V1_RESERVED_FLAGS_MASK) != 0 {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "reserved v1 flag bits set",
        ));
    }
    if msg_type == MsgType::Auth && (flags & FLAG_COMPRESSED) != 0 {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "compressed Auth frame rejected",
        ));
    }
    if mac_ctx.is_some() && (flags & FLAG_AUTHENTICATED_MAC) == 0 {
        return Err(WspError::new(
            ErrorCode::Unauthorized,
            "missing required authenticated frame MAC",
        ));
    }

    let mut pos = 5usize;
    let (stream_op_id, n) = decode_uleb128_fast(&bytes[pos..])?;
    pos += n;
    let (epoch_seq, n) = decode_uleb128_fast(&bytes[pos..])?;
    pos += n;

    if (flags & FLAG_HAS_EXTENSIONS) != 0 {
        let (ext_count_u64, n) = decode_uleb128_fast(&bytes[pos..])?;
        pos += n;
        let ext_count = usize::try_from(ext_count_u64).map_err(|_| {
            WspError::new(ErrorCode::ExtensionLimitExceeded, "ext_count overflow")
        })?;
        if ext_count > limits.max_extensions_per_frame {
            return Err(WspError::new(
                ErrorCode::ExtensionLimitExceeded,
                format!("ext_count {ext_count} exceeds limit"),
            ));
        }
        for _ in 0..ext_count {
            if pos + 2 > bytes.len() {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "truncated extension header",
                ));
            }
            let id = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
            pos += 2;
            let (ext_len_u64, n) = decode_uleb128_fast(&bytes[pos..])?;
            pos += n;
            let ext_len = usize::try_from(ext_len_u64).map_err(|_| {
                WspError::new(ErrorCode::ExtensionLimitExceeded, "ext_len overflow")
            })?;
            if ext_len > limits.max_extension_value_bytes {
                return Err(WspError::new(
                    ErrorCode::ExtensionLimitExceeded,
                    format!("ext value len {ext_len} exceeds limit"),
                ));
            }
            if pos.saturating_add(ext_len) > bytes.len() {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "truncated extension value",
                ));
            }
            if (id & EXT_REQUIRED_BIT) != 0 {
                return Err(WspError::new(
                    ErrorCode::UnsupportedRequiredFeature,
                    format!("unsupported required extension 0x{id:04x}"),
                ));
            }
            pos += ext_len;
        }
    }

    let (plen_u64, n) = decode_uleb128_fast(&bytes[pos..])?;
    pos += n;
    let plen = usize::try_from(plen_u64)
        .map_err(|_| WspError::new(ErrorCode::PayloadTooLarge, "payload_len overflow"))?;
    let mac_len = if (flags & FLAG_AUTHENTICATED_MAC) != 0 {
        FRAME_MAC_TAG_LEN
    } else {
        0
    };
    if plen > limits.max_decoded_bytes {
        return Err(WspError::new(
            ErrorCode::PayloadTooLarge,
            format!("payload len {plen} exceeds limit {}", limits.max_decoded_bytes),
        ));
    }
    if pos.saturating_add(plen).saturating_add(mac_len) > limits.max_frame_bytes {
        return Err(WspError::new(
            ErrorCode::FrameTooLarge,
            "frame exceeds max_frame_bytes",
        ));
    }
    if pos + plen + mac_len != bytes.len() {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "v1 frame length mismatch or trailing bytes",
        ));
    }

    let header_and_payload_end = pos + plen;
    let payload = &bytes[pos..header_and_payload_end];
    let mac_tag = if (flags & FLAG_AUTHENTICATED_MAC) != 0 {
        let tag_slice = &bytes[header_and_payload_end..header_and_payload_end + FRAME_MAC_TAG_LEN];
        if let Some(ctx) = mac_ctx {
            ctx.verify_tag(&bytes[..header_and_payload_end], tag_slice)?;
        }
        let arr: &[u8; FRAME_MAC_TAG_LEN] = tag_slice.try_into().expect("16-byte mac tag");
        Some(arr)
    } else {
        None
    };

    Ok(BorrowedFrameV1 {
        version,
        msg_type,
        flags,
        stream_op_id,
        epoch_seq,
        payload,
        mac_tag,
    })
}

/// Coalesced Batch Quote Delta Frame encoder.
///
/// Packs `N` sequential quote deltas (each encoded relative to the immediately preceding
/// quote starting from `baseline`) into a single reusable `out_frame` buffer (`clear()` + append)
/// wrapped in one `wsp/1` binary frame header and optional single 16-byte HMAC-SHA256 MAC,
/// amortizing framing and MAC overhead across all `N` updates with zero intermediate allocations.
pub fn encode_quote_batch_into(
    baseline: &QuoteDeltaFields,
    updates: &[QuoteDeltaFields],
    stream_op_id: u64,
    epoch_seq: u64,
    mac_ctx: Option<&FrameMacContext>,
    out_frame: &mut Vec<u8>,
) -> Result<usize, WspError> {
    const HDR_SCRATCH: usize = 40; // max header without extensions is 5 + 10 + 10 + 10 = 35 bytes

    out_frame.clear();
    let est_payload = 10 + updates.len().saturating_mul(8);
    let mac_len = if mac_ctx.is_some() {
        FRAME_MAC_TAG_LEN
    } else {
        0
    };
    out_frame.reserve(HDR_SCRATCH + est_payload + mac_len);

    // Reserve leading header space so payload writes directly into out_frame with zero temp allocs.
    out_frame.resize(HDR_SCRATCH, 0);

    let mut count_buf = [0u8; 10];
    let count_n = encode_uleb128_fast(updates.len() as u64, &mut count_buf);
    out_frame.extend_from_slice(&count_buf[..count_n]);

    let mut prev = *baseline;
    let mut delta_buf = [0u8; QUOTE_DELTA_MAX_BYTES];
    for next in updates {
        let dn = encode_quote_delta_unchecked_cap(&prev, next, &mut delta_buf);
        out_frame.extend_from_slice(&delta_buf[..dn]);
        prev = *next;
    }

    let payload_len = out_frame.len() - HDR_SCRATCH;
    let flags = FLAG_BINARY_PAYLOAD
        | FLAG_DELTA_RECORD
        | if mac_ctx.is_some() {
            FLAG_AUTHENTICATED_MAC
        } else {
            0
        };

    let mut hdr_buf = [0u8; HDR_SCRATCH];
    hdr_buf[0] = ENVELOPE_MAGIC[0];
    hdr_buf[1] = ENVELOPE_MAGIC[1];
    hdr_buf[2] = WIRE_VERSION_V1;
    hdr_buf[3] = MsgType::Patch as u8;
    hdr_buf[4] = flags;
    let mut hdr_len = 5usize;
    hdr_len += encode_uleb128_fast(stream_op_id, &mut hdr_buf[hdr_len..]);
    hdr_len += encode_uleb128_fast(epoch_seq, &mut hdr_buf[hdr_len..]);
    hdr_len += encode_uleb128_fast(payload_len as u64, &mut hdr_buf[hdr_len..]);

    // Shift payload left to butt tightly against header (single in-place memmove).
    out_frame[..hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
    out_frame.copy_within(HDR_SCRATCH..HDR_SCRATCH + payload_len, hdr_len);
    out_frame.truncate(hdr_len + payload_len);

    if let Some(ctx) = mac_ctx {
        let tag = ctx.compute_tag(out_frame);
        out_frame.extend_from_slice(&tag);
    }

    Ok(out_frame.len())
}

/// Coalesced Batch Quote Delta Frame decoder.
///
/// Clears and reuses `out_updates` capacity (zero heap allocation after warmup), validates
/// the `wsp/1` frame header and optional 16-byte HMAC-SHA256 MAC, and decodes all `N`
/// sequential quote deltas relative to `baseline`.
pub fn decode_quote_batch_into(
    baseline: &QuoteDeltaFields,
    frame_bytes: &[u8],
    limits: &Limits,
    mac_ctx: Option<&FrameMacContext>,
    out_updates: &mut Vec<QuoteDeltaFields>,
) -> Result<usize, WspError> {
    out_updates.clear();

    let frame = decode_frame_v1_borrowed(frame_bytes, limits, mac_ctx)?;
    if frame.msg_type != MsgType::Patch {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            format!("expected Patch frame for quote batch, got {:?}", frame.msg_type),
        ));
    }

    let payload = frame.payload;
    let (count_u64, mut pos) = decode_uleb128_fast(payload)?;
    let count = usize::try_from(count_u64)
        .map_err(|_| WspError::new(ErrorCode::PayloadTooLarge, "quote batch count overflow"))?;
    // Each delta requires at least 1 byte (bitmask), preventing allocation bombs on forged counts.
    if count > payload.len().saturating_sub(pos) {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "quote batch count exceeds remaining payload bytes",
        ));
    }

    if out_updates.capacity() < count {
        out_updates.reserve(count - out_updates.len());
    }

    let mut prev = *baseline;
    for _ in 0..count {
        let (next, used) = decode_quote_delta_slice(&prev, &payload[pos..])?;
        pos += used;
        out_updates.push(next);
        prev = next;
    }

    if pos != payload.len() {
        return Err(WspError::new(
            ErrorCode::InvalidFrame,
            "trailing bytes in quote batch payload",
        ));
    }

    Ok(count)
}
