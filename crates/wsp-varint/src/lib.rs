#![no_std]
#![forbid(unsafe_code)]

//! Zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` canonical ULEB128 and
//! branchless ZigZag integer primitives for `wsp/1`.
//!
//! Guarantees:
//! - Strict canonical ULEB128 decoding: rejects truncated inputs, non-minimal (overlong)
//!   encodings with trailing `0x00`, encodings exceeding 10 bytes, and 10th-byte `> 0x01`
//!   `u64` overflows.
//! - O(1) `uleb128_len` using `leading_zeros` (`lzcnt` / `bsr`) with zero loops.
//! - 1-byte (`< 0x80`) and 2-byte (`< 0x4000`) fast paths for both encoding and decoding.
//! - Zero panics on any input slice or buffer length.

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

use core::fmt;

/// Maximum byte length of a canonical unsigned LEB128 encoding of a `u64`.
pub const MAX_ULEB128_BYTES: usize = 10;

/// Errors returned by canonical ULEB128 encoding and decoding routines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VarintError {
    /// Input ended before a terminating byte (`byte & 0x80 == 0`) was encountered.
    Truncated,
    /// Encoded integer overflows `u64` (exceeds 10 bytes or 10th byte `> 0x01`).
    Overflow,
    /// Encoding is not minimal (e.g. multi-byte sequence ending with `0x00`, such as `0x80 0x00`).
    NonMinimal,
    /// Destination buffer does not have enough capacity to hold the encoded varint.
    BufferTooSmall,
}

impl fmt::Display for VarintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated uleb128 encoding"),
            Self::Overflow => f.write_str("uleb128 overflows u64"),
            Self::NonMinimal => f.write_str("non-minimal (overlong) uleb128 encoding"),
            Self::BufferTooSmall => f.write_str("destination buffer too small for uleb128"),
        }
    }
}

impl core::error::Error for VarintError {}

/// Compute the exact canonical ULEB128 encoded length (`1..=10`) of `value` in O(1).
///
/// Uses `leading_zeros()` (`lzcnt` / `bsr`) with zero loops.
#[inline(always)]
pub const fn uleb128_len(value: u64) -> usize {
    if value < 0x80 {
        1
    } else {
        ((63 - value.leading_zeros() as usize) / 7) + 1
    }
}

/// Encode `value` as canonical ULEB128 directly into `dst` with zero heap allocations.
///
/// Uses 1-byte (`< 0x80`) and 2-byte (`< 0x4000`) fast paths and performs strict upfront
/// bounds checking so `dst` is never partially written on [`VarintError::BufferTooSmall`].
#[inline(always)]
pub fn encode_uleb128_slice(value: u64, dst: &mut [u8]) -> Result<usize, VarintError> {
    if value < 0x80 {
        let Some(b0) = dst.first_mut() else {
            return Err(VarintError::BufferTooSmall);
        };
        *b0 = value as u8;
        return Ok(1);
    }
    if value < 0x4000 {
        if dst.len() < 2 {
            return Err(VarintError::BufferTooSmall);
        }
        dst[0] = (value as u8) | 0x80;
        dst[1] = (value >> 7) as u8;
        return Ok(2);
    }
    encode_uleb128_slice_slow(value, dst)
}

#[cold]
fn encode_uleb128_slice_slow(mut value: u64, dst: &mut [u8]) -> Result<usize, VarintError> {
    let needed = uleb128_len(value);
    if dst.len() < needed {
        return Err(VarintError::BufferTooSmall);
    }
    let out = &mut dst[..needed];
    let mut i = 0usize;
    while value >= 0x80 {
        out[i] = (value as u8) | 0x80;
        value >>= 7;
        i += 1;
    }
    out[i] = value as u8;
    Ok(needed)
}

/// Append the canonical ULEB128 encoding of `value` onto an `alloc::vec::Vec<u8>`.
#[cfg(feature = "alloc")]
#[inline(always)]
pub fn encode_uleb128_vec(value: u64, dst: &mut alloc::vec::Vec<u8>) {
    if value < 0x80 {
        dst.push(value as u8);
        return;
    }
    if value < 0x4000 {
        dst.extend_from_slice(&[(value as u8) | 0x80, (value >> 7) as u8]);
        return;
    }
    let mut tmp = [0u8; MAX_ULEB128_BYTES];
    let mut v = value;
    let mut i = 0usize;
    while v >= 0x80 {
        tmp[i] = (v as u8) | 0x80;
        v >>= 7;
        i += 1;
    }
    tmp[i] = v as u8;
    dst.extend_from_slice(&tmp[..=i]);
}

/// Decode a canonical unsigned LEB128 (`u64`) from `src`.
///
/// Returns `(value, bytes_consumed)`. Uses 1-byte and 2-byte fast paths and strictly enforces:
/// - Empty / truncated input -> [`VarintError::Truncated`]
/// - Non-minimal (overlong trailing `0x00`) encoding -> [`VarintError::NonMinimal`]
/// - 10th byte `> 0x01` or more than 10 bytes -> [`VarintError::Overflow`]
#[inline(always)]
pub fn decode_uleb128(src: &[u8]) -> Result<(u64, usize), VarintError> {
    let Some(&b0) = src.first() else {
        return Err(VarintError::Truncated);
    };
    if b0 < 0x80 {
        return Ok((b0 as u64, 1));
    }
    let Some(&b1) = src.get(1) else {
        return Err(VarintError::Truncated);
    };
    if b1 < 0x80 {
        if b1 == 0 {
            return Err(VarintError::NonMinimal);
        }
        let val = ((b0 & 0x7F) as u64) | ((b1 as u64) << 7);
        return Ok((val, 2));
    }
    decode_uleb128_slow(src, b0, b1)
}

#[cold]
fn decode_uleb128_slow(src: &[u8], b0: u8, b1: u8) -> Result<(u64, usize), VarintError> {
    let mut result: u64 = ((b0 & 0x7F) as u64) | (((b1 & 0x7F) as u64) << 7);
    let mut shift: u32 = 14;
    let mut idx: usize = 2;

    while let Some(&byte) = src.get(idx) {
        if idx >= MAX_ULEB128_BYTES {
            return Err(VarintError::Overflow);
        }
        if idx == MAX_ULEB128_BYTES - 1 && byte > 0x01 {
            return Err(VarintError::Overflow);
        }
        // Any multi-byte canonical encoding cannot terminate on 0x00 because the
        // preceding byte could have cleared its continuation bit instead.
        if byte == 0x00 {
            return Err(VarintError::NonMinimal);
        }
        result |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok((result, idx + 1));
        }
        shift += 7;
        idx += 1;
    }

    Err(VarintError::Truncated)
}

/// Branchless ZigZag encode (`i64 -> u64`: `0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, ...`).
#[inline(always)]
pub const fn zigzag_encode_i64(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

/// Branchless ZigZag decode (`u64 -> i64`).
#[inline(always)]
pub const fn zigzag_decode_i64(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_0_to_16384_roundtrip_and_len() {
        let mut buf = [0u8; MAX_ULEB128_BYTES];
        for v in 0u64..=16_384 {
            let expected_len = uleb128_len(v);
            let n = encode_uleb128_slice(v, &mut buf).expect("encode succeeds");
            assert_eq!(n, expected_len, "length mismatch for {v}");
            let (decoded, consumed) = decode_uleb128(&buf[..n]).expect("decode succeeds");
            assert_eq!(decoded, v, "value mismatch for {v}");
            assert_eq!(consumed, n, "consumed mismatch for {v}");

            // Exact-size buffer must succeed; 1 byte shorter must fail with BufferTooSmall.
            let mut exact = [0u8; MAX_ULEB128_BYTES];
            assert_eq!(encode_uleb128_slice(v, &mut exact[..n]), Ok(n));
            assert_eq!(&exact[..n], &buf[..n]);
            assert_eq!(
                encode_uleb128_slice(v, &mut exact[..n - 1]),
                Err(VarintError::BufferTooSmall)
            );
        }
    }

    #[test]
    fn boundary_values_and_powers_of_two() {
        let cases: &[u64] = &[
            0,
            1,
            0x7F,
            0x80,
            0x3FFF,
            0x4000,
            (1u64 << 21) - 1,
            1u64 << 21,
            (1u64 << 28) - 1,
            1u64 << 28,
            (1u64 << 35) - 1,
            1u64 << 35,
            (1u64 << 42) - 1,
            1u64 << 42,
            (1u64 << 49) - 1,
            1u64 << 49,
            (1u64 << 56) - 1,
            1u64 << 56,
            (1u64 << 63) - 1,
            1u64 << 63,
            u64::MAX - 1,
            u64::MAX,
        ];
        let mut buf = [0u8; MAX_ULEB128_BYTES];
        for &v in cases {
            let expected_len = uleb128_len(v);
            let n = encode_uleb128_slice(v, &mut buf).expect("encode boundary");
            assert_eq!(n, expected_len, "len mismatch for 0x{v:x}");
            let (decoded, consumed) = decode_uleb128(&buf[..n]).expect("decode boundary");
            assert_eq!(decoded, v);
            assert_eq!(consumed, n);

            #[cfg(feature = "alloc")]
            {
                let mut vec = alloc::vec::Vec::new();
                encode_uleb128_vec(v, &mut vec);
                assert_eq!(vec.as_slice(), &buf[..n]);
            }
        }
        // Verify u64::MAX exact canonical bytes: 9 bytes of 0xFF followed by 0x01.
        let n = encode_uleb128_slice(u64::MAX, &mut buf).unwrap();
        assert_eq!(n, 10);
        assert_eq!(
            buf,
            [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]
        );
    }

    #[test]
    fn reject_all_128_two_byte_overlong_encodings() {
        for b0 in 0x80u8..=0xFF {
            let input = [b0, 0x00];
            assert_eq!(
                decode_uleb128(&input),
                Err(VarintError::NonMinimal),
                "expected NonMinimal for [0x{b0:02x}, 0x00]"
            );
        }
    }

    #[test]
    fn reject_multibyte_overlong_encodings() {
        for len in 2..=10 {
            let mut input = [0x80u8; 10];
            input[len - 1] = 0x00;
            assert_eq!(
                decode_uleb128(&input[..len]),
                Err(VarintError::NonMinimal),
                "expected NonMinimal for {len}-byte trailing zero"
            );
        }
    }

    #[test]
    fn reject_tenth_byte_overflow_values() {
        for tenth in 0x02u8..=0x7F {
            let mut input = [0x80u8; 10];
            input[9] = tenth;
            assert_eq!(
                decode_uleb128(&input),
                Err(VarintError::Overflow),
                "expected Overflow for 10th byte 0x{tenth:02x}"
            );
        }
        for tenth in 0x80u8..=0xFF {
            let mut input = [0x80u8; 11];
            input[9] = tenth;
            input[10] = 0x01;
            assert_eq!(
                decode_uleb128(&input),
                Err(VarintError::Overflow),
                "expected Overflow for continuation 10th byte 0x{tenth:02x}"
            );
        }
    }

    #[test]
    fn reject_eleven_byte_encodings() {
        let input = [0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
        assert_eq!(decode_uleb128(&input), Err(VarintError::Overflow));
        let all_ff = [0xFFu8; 11];
        assert_eq!(decode_uleb128(&all_ff), Err(VarintError::Overflow));
    }

    #[test]
    fn reject_truncated_inputs() {
        assert_eq!(decode_uleb128(&[]), Err(VarintError::Truncated));
        for len in 1..=9 {
            let input = [0x80u8; 9];
            assert_eq!(
                decode_uleb128(&input[..len]),
                Err(VarintError::Truncated),
                "expected Truncated for {len} continuation bytes"
            );
        }
    }

    #[test]
    fn zigzag_boundaries_and_roundtrip() {
        assert_eq!(zigzag_encode_i64(0), 0);
        assert_eq!(zigzag_encode_i64(-1), 1);
        assert_eq!(zigzag_encode_i64(1), 2);
        assert_eq!(zigzag_encode_i64(-2), 3);
        assert_eq!(zigzag_encode_i64(i64::MAX), u64::MAX - 1);
        assert_eq!(zigzag_encode_i64(i64::MIN), u64::MAX);

        assert_eq!(zigzag_decode_i64(0), 0);
        assert_eq!(zigzag_decode_i64(1), -1);
        assert_eq!(zigzag_decode_i64(2), 1);
        assert_eq!(zigzag_decode_i64(3), -2);
        assert_eq!(zigzag_decode_i64(u64::MAX - 1), i64::MAX);
        assert_eq!(zigzag_decode_i64(u64::MAX), i64::MIN);

        let signed_cases: &[i64] = &[
            i64::MIN,
            i64::MIN + 1,
            -1_000_000_000_000,
            -65_536,
            -128,
            -64,
            -2,
            -1,
            0,
            1,
            2,
            63,
            64,
            127,
            65_535,
            1_000_000_000_000,
            i64::MAX - 1,
            i64::MAX,
        ];
        for &v in signed_cases {
            let z = zigzag_encode_i64(v);
            assert_eq!(zigzag_decode_i64(z), v);
            let mut buf = [0u8; MAX_ULEB128_BYTES];
            let n = encode_uleb128_slice(z, &mut buf).unwrap();
            let (u, consumed) = decode_uleb128(&buf[..n]).unwrap();
            assert_eq!(consumed, n);
            assert_eq!(zigzag_decode_i64(u), v);
        }
    }

    #[test]
    fn trailing_bytes_are_not_consumed() {
        let input = [0x05, 0xAA, 0xBB];
        assert_eq!(decode_uleb128(&input), Ok((5, 1)));
        let input2 = [0x80, 0x01, 0xCC];
        assert_eq!(decode_uleb128(&input2), Ok((128, 2)));
    }
}
