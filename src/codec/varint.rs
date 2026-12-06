use crate::contract::{ErrorCode, WspError};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Encode a `u64` as canonical unsigned LEB128 (`1..=10` bytes) via our `#![no_std]` `wsp-varint` crate.
#[inline(always)]
pub fn encode_uleb128(value: u64, out: &mut Vec<u8>) {
    wsp_varint::encode_uleb128_vec(value, out);
}

/// Return the exact encoded byte length of `value` in canonical uleb128 in O(1) (`lzcnt`/`bsr`).
#[inline(always)]
pub fn uleb128_len(value: u64) -> usize {
    wsp_varint::uleb128_len(value)
}

/// Decode a canonical unsigned LEB128 (`u64`) from `buf` via our `#![no_std]` `wsp-varint` crate.
#[inline(always)]
pub fn decode_uleb128(buf: &[u8]) -> Result<(u64, usize), WspError> {
    wsp_varint::decode_uleb128(buf).map_err(|e| {
        let msg = match e {
            wsp_varint::VarintError::Truncated => "truncated uleb128 encoding",
            wsp_varint::VarintError::Overflow => "uleb128 overflows u64",
            wsp_varint::VarintError::NonMinimal => "non-minimal (overlong) uleb128 encoding",
            wsp_varint::VarintError::BufferTooSmall => "uleb128 buffer too small",
        };
        WspError::new(ErrorCode::InvalidFrame, msg)
    })
}

/// Read a canonical unsigned LEB128 (`u64`) from an async reader, appending raw bytes to `transcript`.
/// Returns `Ok(None)` ONLY on clean EOF at the very first byte.
pub async fn read_uleb128_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    transcript: Option<&mut Vec<u8>>,
) -> Result<Option<u64>, WspError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    let mut raw = [0u8; 10];

    for idx in 0..10 {
        let mut b = [0u8; 1];
        match reader.read_exact(&mut b).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                if idx == 0 {
                    return Ok(None);
                }
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "truncated uleb128 in stream",
                ));
            }
            Err(e) => {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("uleb128 read error: {e}"),
                ))
            }
        }
        let byte = b[0];
        raw[idx] = byte;
        if idx == 9 && byte > 0x01 {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "uleb128 overflows u64",
            ));
        }
        if idx > 0 && byte == 0x00 {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "non-minimal (overlong) uleb128 encoding",
            ));
        }
        result |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            if let Some(t) = transcript {
                t.extend_from_slice(&raw[..=idx]);
            }
            return Ok(Some(result));
        }
        shift += 7;
    }

    Err(WspError::new(
        ErrorCode::InvalidFrame,
        "uleb128 exceeds maximum 10 bytes",
    ))
}

/// ZigZag encode a signed 64-bit integer into `u64` (`0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, ...`).
#[inline]
pub fn zigzag_encode(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)) as u64
}

/// ZigZag decode a `u64` back into `i64`.
#[inline]
pub fn zigzag_decode(u: u64) -> i64 {
    ((u >> 1) as i64) ^ (-((u & 1) as i64))
}
