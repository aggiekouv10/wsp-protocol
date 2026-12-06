//! Pure-Rust RFC 1951 (`deflate-raw`) bounded decompressor supporting Stored (`00`),
//! Fixed Huffman (`01`), and Dynamic Huffman (`10`) blocks with strict pre-copy
//! decompression-bomb protection.

use alloc::vec;
use alloc::vec::Vec;

use crate::bitstream::BitReader;
use crate::error::CompressError;
use crate::huffman::HuffmanTree;
use crate::tables::{CL_ORDER, DIST_BASE, DIST_EXTRA, LEN_BASE, LEN_EXTRA, WINDOW_MASK, WINDOW_SIZE};

/// Copies `match_len` bytes from `out[out.len() - dist..]` onto the end of `out`.
///
/// Caller must guarantee `dist >= 1`, `dist <= out.len()`, and `out.len() + match_len`
/// has already passed the `max_output_bytes` bomb check.
#[inline]
fn copy_from_out(out: &mut Vec<u8>, dist: usize, match_len: usize) {
    if dist == 1 {
        let b = out[out.len() - 1];
        out.resize(out.len() + match_len, b);
    } else if dist >= match_len {
        let start = out.len() - dist;
        out.extend_from_within(start..start + match_len);
    } else {
        let mut rem = match_len;
        while rem > 0 {
            let start = out.len() - dist;
            let step = dist.min(rem);
            out.extend_from_within(start..start + step);
            rem -= step;
        }
    }
}

/// Stateful RFC 1951 (`deflate-raw`) streaming decompressor with a 32 KiB sliding window
/// and continuous pre-copy decompression-bomb protection.
///
/// On any error (`DecompressionBomb`, `CorruptStream`, etc.), the internal 32 KiB history
/// buffer is left completely unchanged (atomic rollback).
#[derive(Clone)]
pub struct DeflateStreamDecoder {
    history: Vec<u8>,
    write_idx: usize,
    history_len: usize,
    fixed_trees: Option<(HuffmanTree, HuffmanTree)>,
}

impl Default for DeflateStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl DeflateStreamDecoder {
    /// Creates a new stateful decoder with an empty 32 KiB sliding window.
    pub fn new() -> Self {
        Self {
            history: vec![0u8; WINDOW_SIZE],
            write_idx: 0,
            history_len: 0,
            fixed_trees: None,
        }
    }

    /// Clears the 32 KiB sliding window history.
    pub fn reset(&mut self) {
        self.history.fill(0);
        self.write_idx = 0;
        self.history_len = 0;
    }

    /// Returns the number of bytes currently available in the 32 KiB sliding window (`0..=32768`).
    #[inline]
    pub fn history_len(&self) -> usize {
        self.history_len
    }

    fn commit_history(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if bytes.len() >= WINDOW_SIZE {
            let tail = &bytes[bytes.len() - WINDOW_SIZE..];
            self.history.copy_from_slice(tail);
            self.write_idx = 0;
            self.history_len = WINDOW_SIZE;
            return;
        }
        let first = (WINDOW_SIZE - self.write_idx).min(bytes.len());
        self.history[self.write_idx..self.write_idx + first].copy_from_slice(&bytes[..first]);
        if first < bytes.len() {
            let rem = bytes.len() - first;
            self.history[..rem].copy_from_slice(&bytes[first..]);
            self.write_idx = rem;
        } else {
            self.write_idx = (self.write_idx + first) & WINDOW_MASK;
        }
        self.history_len = (self.history_len + bytes.len()).min(WINDOW_SIZE);
    }

    /// Decompresses a single `Z_SYNC_FLUSH` (or standalone `BFINAL=1`) RFC 1951 frame.
    ///
    /// Enforces `max_output_bytes` **before** every literal push, match copy, or stored block
    /// allocation so decompression bombs are rejected immediately with bounded memory.
    pub fn decompress_frame(
        &mut self,
        compressed: &[u8],
        max_output_bytes: usize,
    ) -> Result<Vec<u8>, CompressError> {
        let mut br = BitReader::new(compressed);
        // Never pre-allocate max_output_bytes from untrusted input.
        let initial_cap = compressed
            .len()
            .saturating_mul(2)
            .min(max_output_bytes)
            .min(65_536);
        let mut out = Vec::with_capacity(initial_cap);

        loop {
            let bfinal = br.read_bits(1)?;
            let btype = br.read_bits(2)?;

            match btype {
                0 => {
                    let hdr = br.read_aligned_bytes(4)?;
                    let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
                    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                    if (len as u16) != !nlen {
                        return Err(CompressError::InvalidStoredBlock);
                    }
                    if out.len().saturating_add(len) > max_output_bytes {
                        return Err(CompressError::DecompressionBomb);
                    }
                    if len > 0 {
                        let data = br.read_aligned_bytes(len)?;
                        out.extend_from_slice(data);
                    } else if bfinal == 0 && br.is_byte_aligned_at_end() {
                        // Exact Z_SYNC_FLUSH trailer (00 00 FF FF)
                        break;
                    }
                }
                1 => {
                    if self.fixed_trees.is_none() {
                        self.fixed_trees =
                            Some((HuffmanTree::fixed_lit(), HuffmanTree::fixed_dist()));
                    }
                    let (lit_tree, dist_tree) = match self.fixed_trees.as_ref() {
                        Some((l, d)) => (l, d),
                        None => unreachable!(),
                    };
                    Self::decode_huffman_block(
                        &self.history,
                        self.write_idx,
                        self.history_len,
                        lit_tree,
                        dist_tree,
                        &mut br,
                        &mut out,
                        max_output_bytes,
                    )?;
                }
                2 => {
                    let hlit = (br.read_bits(5)? as usize) + 257;
                    let hdist = (br.read_bits(5)? as usize) + 1;
                    let hclen = (br.read_bits(4)? as usize) + 4;
                    if hlit > 286 || hdist > 30 {
                        return Err(CompressError::InvalidHuffmanTable);
                    }

                    let mut cl_lens = [0u8; 19];
                    for &order_idx in &CL_ORDER[..hclen] {
                        cl_lens[order_idx] = br.read_bits(3)? as u8;
                    }
                    let cl_tree = HuffmanTree::from_lengths(&cl_lens)?;

                    let total_codes = hlit + hdist;
                    let mut code_lens = vec![0u8; total_codes];
                    let mut idx = 0usize;
                    while idx < total_codes {
                        let sym = cl_tree.decode(&mut br)? as usize;
                        match sym {
                            0..=15 => {
                                code_lens[idx] = sym as u8;
                                idx += 1;
                            }
                            16 => {
                                if idx == 0 {
                                    return Err(CompressError::InvalidHuffmanTable);
                                }
                                let rep = (br.read_bits(2)? as usize) + 3;
                                let val = code_lens[idx - 1];
                                if idx + rep > total_codes {
                                    return Err(CompressError::InvalidHuffmanTable);
                                }
                                code_lens[idx..idx + rep].fill(val);
                                idx += rep;
                            }
                            17 => {
                                let rep = (br.read_bits(3)? as usize) + 3;
                                if idx + rep > total_codes {
                                    return Err(CompressError::InvalidHuffmanTable);
                                }
                                idx += rep;
                            }
                            18 => {
                                let rep = (br.read_bits(7)? as usize) + 11;
                                if idx + rep > total_codes {
                                    return Err(CompressError::InvalidHuffmanTable);
                                }
                                idx += rep;
                            }
                            _ => return Err(CompressError::InvalidHuffmanTable),
                        }
                    }

                    // RFC 1951: End-Of-Block (symbol 256) must have a non-zero code length.
                    if code_lens[256] == 0 {
                        return Err(CompressError::InvalidHuffmanTable);
                    }

                    let dyn_lit = HuffmanTree::from_lengths(&code_lens[..hlit])?;
                    let dyn_dist = HuffmanTree::from_lengths(&code_lens[hlit..])?;

                    Self::decode_huffman_block(
                        &self.history,
                        self.write_idx,
                        self.history_len,
                        &dyn_lit,
                        &dyn_dist,
                        &mut br,
                        &mut out,
                        max_output_bytes,
                    )?;
                }
                _ => return Err(CompressError::CorruptStream),
            }

            if bfinal == 1 {
                break;
            }
        }

        self.commit_history(&out);
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_huffman_block(
        history: &[u8],
        write_idx: usize,
        history_len: usize,
        lit_tree: &HuffmanTree,
        dist_tree: &HuffmanTree,
        br: &mut BitReader<'_>,
        out: &mut Vec<u8>,
        max_output_bytes: usize,
    ) -> Result<(), CompressError> {
        loop {
            let sym = lit_tree.decode(br)?;
            if sym < 256 {
                if out.len() >= max_output_bytes {
                    return Err(CompressError::DecompressionBomb);
                }
                out.push(sym as u8);
            } else if sym == 256 {
                return Ok(());
            } else {
                let lidx = (sym - 257) as usize;
                if lidx >= LEN_BASE.len() {
                    return Err(CompressError::CorruptStream);
                }
                let extra_len = br.read_bits(LEN_EXTRA[lidx])? as usize;
                let match_len = (LEN_BASE[lidx] as usize) + extra_len;

                // Strict bomb check BEFORE decoding/copying any match bytes.
                if out.len().saturating_add(match_len) > max_output_bytes {
                    return Err(CompressError::DecompressionBomb);
                }

                let dsym = dist_tree.decode(br)? as usize;
                if dsym >= DIST_BASE.len() {
                    return Err(CompressError::CorruptStream);
                }
                let extra_dist = br.read_bits(DIST_EXTRA[dsym])? as usize;
                let dist = (DIST_BASE[dsym] as usize) + extra_dist;

                if dist == 0 || dist > WINDOW_SIZE || dist > out.len().saturating_add(history_len) {
                    return Err(CompressError::DistanceOutOfBounds);
                }

                if dist <= out.len() {
                    copy_from_out(out, dist, match_len);
                } else {
                    let from_hist = (dist - out.len()).min(match_len);
                    let mut hist_back = dist - out.len();
                    for _ in 0..from_hist {
                        if hist_back == 0 || hist_back > history_len {
                            return Err(CompressError::DistanceOutOfBounds);
                        }
                        let idx = (write_idx + WINDOW_SIZE - hist_back) & WINDOW_MASK;
                        out.push(history[idx]);
                        hist_back -= 1;
                    }
                    let rem = match_len - from_hist;
                    if rem > 0 {
                        copy_from_out(out, dist, rem);
                    }
                }
            }
        }
    }
}

/// Stateless RFC 1951 (`deflate-raw`) bounded decompressor.
///
/// Strictly enforces `max_output_bytes` before every literal push, match copy, or stored block
/// copy so decompression bombs (e.g., 100 KB -> 10 GB) fail immediately with
/// `Err(CompressError::DecompressionBomb)` and bounded memory.
pub fn inflate_raw_bounded(
    input: &[u8],
    max_output_bytes: usize,
) -> Result<Vec<u8>, CompressError> {
    let mut dec = DeflateStreamDecoder::new();
    dec.decompress_frame(input, max_output_bytes)
}
