//! Error types for `wsp-compress`.

use core::fmt;

/// Errors returned by RFC 1951 decompression and guarded compression routines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressError {
    /// Decompressed output would exceed the caller-specified `max_output_bytes` cap.
    ///
    /// Triggered *before* allocating or copying any literal, match, or stored block
    /// that would surpass the hard memory limit.
    DecompressionBomb,

    /// The compressed bitstream violates RFC 1951 framing or contains reserved/invalid symbols.
    CorruptStream,

    /// A dynamic Huffman tree header or code-length table is invalid, oversubscribed,
    /// missing the End-Of-Block symbol, or references an unassigned code.
    InvalidHuffmanTable,

    /// An LZ77 back-reference distance is zero, exceeds 32 KiB, or reaches past
    /// the available decoded output and sliding-window history.
    DistanceOutOfBounds,

    /// The compressed input ended unexpectedly before a block or stream terminated.
    UnexpectedEof,

    /// A stored (`BTYPE=00`) block failed its `LEN == !NLEN` integrity check.
    InvalidStoredBlock,

    /// Compression was explicitly attempted on an authentication/secret frame,
    /// which is forbidden to prevent CRIME/BREACH side-channel attacks.
    AuthCompressionForbidden,
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DecompressionBomb => {
                f.write_str("decompressed output exceeds configured max_output_bytes limit")
            }
            Self::CorruptStream => f.write_str("corrupt RFC 1951 deflate bitstream"),
            Self::InvalidHuffmanTable => f.write_str("invalid or oversubscribed Huffman table"),
            Self::DistanceOutOfBounds => {
                f.write_str("LZ77 back-reference distance exceeds available history")
            }
            Self::UnexpectedEof => f.write_str("unexpected end of RFC 1951 deflate stream"),
            Self::InvalidStoredBlock => {
                f.write_str("invalid RFC 1951 stored block (LEN/NLEN mismatch)")
            }
            Self::AuthCompressionForbidden => {
                f.write_str("compression of authentication/secret frames is forbidden (CRIME/BREACH)")
            }
        }
    }
}

impl core::error::Error for CompressError {}
