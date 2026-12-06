//! Pure-Rust RFC 1951 LZ77 encoders (stateless `deflate_raw`, guarded frame compression,
//! and stateful 32 KiB sliding-window `DeflateStreamEncoder`).

use alloc::vec;
use alloc::vec::Vec;

use crate::bitstream::BitWriter;
use crate::error::CompressError;
use crate::huffman::encode_optimal_block;
use crate::tables::{MAX_DIST, MAX_MATCH, MIN_MATCH, WINDOW_MASK, WINDOW_SIZE};

const HASH_BITS: usize = 14;
const HASH_SIZE: usize = 1 << HASH_BITS; // 16,384
const HASH_MASK: usize = HASH_SIZE - 1;
const MAX_CHAIN: usize = 32;
const LAZY_THRESHOLD: usize = 32;
const TOO_FAR: usize = 4096;
const BLOCK_TOKEN_LIMIT: usize = 32_768;

/// Compact 4-byte LZ77 token (`dist == 0` => literal byte; `dist > 0` => match).
#[derive(Clone, Copy)]
pub(crate) struct Token {
    lit_or_len: u16,
    dist: u16,
}

impl Token {
    #[inline]
    pub(crate) const fn literal_byte(b: u8) -> Self {
        Self {
            lit_or_len: b as u16,
            dist: 0,
        }
    }

    #[inline]
    pub(crate) const fn match_pair(len: usize, dist: usize) -> Self {
        Self {
            lit_or_len: len as u16,
            dist: dist as u16,
        }
    }

    #[inline]
    pub(crate) const fn is_literal(self) -> bool {
        self.dist == 0
    }

    #[inline]
    pub(crate) const fn literal(self) -> u8 {
        self.lit_or_len as u8
    }

    #[inline]
    pub(crate) const fn match_len(self) -> usize {
        self.lit_or_len as usize
    }

    #[inline]
    pub(crate) const fn match_dist(self) -> usize {
        self.dist as usize
    }
}

#[inline]
fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
    let v = (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16);
    ((v.wrapping_mul(0x1E35_A7BD)) >> (32 - HASH_BITS)) as usize & HASH_MASK
}

struct UndoEntry {
    ring_idx: u16,
    old_byte: u8,
    old_prev: u32,
    hash_idx: u16, // u16::MAX if no hash entry was updated
    old_head: u32,
}

/// Stateful RFC 1951 (`deflate-raw`) streaming compressor with a 32 KiB sliding window,
/// multiplicative hash-chain LZ77 with lazy matching, adaptive Dynamic/Fixed Huffman block
/// selection, `Z_SYNC_FLUSH`, built-in CRIME/BREACH protection, and window-safe bypass.
#[derive(Clone)]
pub struct DeflateStreamEncoder {
    window: Vec<u8>,
    prev: Vec<u32>,
    head: Vec<u32>,
    total_pos: u32, // 0-based byte counter; stored pointers use pos+1 (0 = empty)
}

impl Default for DeflateStreamEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl DeflateStreamEncoder {
    /// Creates a new stateful encoder with an empty 32 KiB sliding window.
    pub fn new() -> Self {
        Self {
            window: vec![0u8; WINDOW_SIZE],
            prev: vec![0u32; WINDOW_SIZE],
            head: vec![0u32; HASH_SIZE],
            total_pos: 0,
        }
    }

    /// Clears the 32 KiB sliding window and all LZ77 hash chains.
    pub fn reset(&mut self) {
        self.window.fill(0);
        self.prev.fill(0);
        self.head.fill(0);
        self.total_pos = 0;
    }

    fn rebase_if_needed(&mut self, incoming_len: usize) {
        if (self.total_pos as u64) + (incoming_len as u64) + 512 >= (u32::MAX as u64) {
            // Safe rebase: clearing encoder hash chains never invalidates the decoder's window.
            self.reset();
        }
    }

    #[inline]
    fn find_match(&self, raw: &[u8], i: usize, base_pos: u32) -> (usize, usize) {
        if i + MIN_MATCH > raw.len() {
            return (0, 0);
        }
        let cur_pos = base_pos + (i as u32);
        let b0 = raw[i];
        let b1 = raw[i + 1];
        let b2 = raw[i + 2];
        let h = hash3(b0, b1, b2);
        let mut chain_ptr = self.head[h];
        let max_len = (raw.len() - i).min(MAX_MATCH);

        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        let mut steps = 0usize;

        while chain_ptr != 0 && steps < MAX_CHAIN {
            let cand_pos = chain_ptr - 1;
            if cand_pos >= cur_pos {
                break;
            }
            let dist = (cur_pos - cand_pos) as usize;
            if dist == 0 || dist > MAX_DIST {
                break;
            }

            // Quick-reject using the byte that would extend best_len, then 3-byte prefix.
            if best_len >= MIN_MATCH && best_len < max_len {
                let probe_pos = cand_pos + (best_len as u32);
                let probe_byte = if probe_pos < cur_pos {
                    self.window[(probe_pos as usize) & WINDOW_MASK]
                } else {
                    raw[(probe_pos - base_pos) as usize]
                };
                if probe_byte != raw[i + best_len] {
                    chain_ptr = self.prev[(cand_pos as usize) & WINDOW_MASK];
                    steps += 1;
                    continue;
                }
            }

            let c0 = self.window[(cand_pos as usize) & WINDOW_MASK];
            if c0 == b0 {
                let p1 = cand_pos + 1;
                let c1 = if p1 < cur_pos {
                    self.window[(p1 as usize) & WINDOW_MASK]
                } else {
                    raw[(p1 - base_pos) as usize]
                };
                let p2 = cand_pos + 2;
                let c2 = if p2 < cur_pos {
                    self.window[(p2 as usize) & WINDOW_MASK]
                } else {
                    raw[(p2 - base_pos) as usize]
                };

                if c1 == b1 && c2 == b2 {
                    let mut mlen = MIN_MATCH;
                    while mlen < max_len {
                        let ref_pos = cand_pos + (mlen as u32);
                        let ref_byte = if ref_pos < cur_pos {
                            self.window[(ref_pos as usize) & WINDOW_MASK]
                        } else {
                            raw[(ref_pos - base_pos) as usize]
                        };
                        if ref_byte != raw[i + mlen] {
                            break;
                        }
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_dist = dist;
                        if best_len == max_len {
                            break;
                        }
                    }
                }
            }

            chain_ptr = self.prev[(cand_pos as usize) & WINDOW_MASK];
            steps += 1;
        }

        if best_len == MIN_MATCH && best_dist > TOO_FAR {
            return (0, 0);
        }

        (best_len, best_dist)
    }

    #[inline]
    fn insert_byte(
        &mut self,
        raw: &[u8],
        idx: usize,
        base_pos: u32,
        undo: Option<&mut Vec<UndoEntry>>,
    ) {
        let pos = base_pos + (idx as u32);
        let r_idx = (pos as usize) & WINDOW_MASK;
        let (h_idx, old_head, old_prev) = if idx + MIN_MATCH <= raw.len() {
            let h = hash3(raw[idx], raw[idx + 1], raw[idx + 2]);
            let oh = self.head[h];
            let op = self.prev[r_idx];
            self.prev[r_idx] = oh;
            self.head[h] = pos + 1;
            (h as u16, oh, op)
        } else {
            let op = self.prev[r_idx];
            self.prev[r_idx] = 0;
            (u16::MAX, 0, op)
        };
        let old_byte = self.window[r_idx];
        self.window[r_idx] = raw[idx];
        if let Some(log) = undo {
            log.push(UndoEntry {
                ring_idx: r_idx as u16,
                old_byte,
                old_prev,
                hash_idx: h_idx,
                old_head,
            });
        }
    }

    /// Compresses `raw` using the persistent 32 KiB sliding window with built-in
    /// CRIME/BREACH protection and window-safe incompressible bypass.
    ///
    /// - If `is_auth_frame` is `true`, **never** compresses and returns `(raw.to_vec(), false)`
    ///   without mutating the sliding window.
    /// - If the compressed frame (including `Z_SYNC_FLUSH`) is `>= raw.len()`, cleanly rolls back
    ///   all sliding-window and hash-chain mutations and returns `(raw.to_vec(), false)`.
    /// - Otherwise commits the window state and returns `(compressed, true)`.
    pub fn compress_frame(&mut self, is_auth_frame: bool, raw: &[u8]) -> (Vec<u8>, bool) {
        if is_auth_frame || raw.is_empty() {
            return (raw.to_vec(), false);
        }
        // Guard against single frames exceeding u32 position arithmetic.
        if (raw.len() as u64) + 512 >= (u32::MAX as u64) {
            return (raw.to_vec(), false);
        }
        self.rebase_if_needed(raw.len());

        let use_snapshot = raw.len() > 8192;
        let snapshot = if use_snapshot {
            Some(self.clone())
        } else {
            None
        };
        let mut undo: Vec<UndoEntry> = if use_snapshot {
            Vec::new()
        } else {
            Vec::with_capacity(raw.len())
        };

        let base_pos = self.total_pos;
        let mut bw = BitWriter::with_capacity(raw.len().min(65_536) + 16);
        let mut tokens: Vec<Token> = Vec::with_capacity(raw.len().min(BLOCK_TOKEN_LIMIT));

        let mut i = 0usize;
        let mut carried: Option<(usize, usize)> = None;

        while i < raw.len() {
            let (best_len, best_dist) = match carried.take() {
                Some(m) => m,
                None => self.find_match(raw, i, base_pos),
            };

            // Byte `i` is always inserted into the window whether emitted as literal or match head.
            self.insert_byte(
                raw,
                i,
                base_pos,
                if use_snapshot { None } else { Some(&mut undo) },
            );

            if best_len >= MIN_MATCH {
                // Lazy match: check if position i + 1 yields a strictly better match.
                if best_len < LAZY_THRESHOLD && i + 1 + MIN_MATCH <= raw.len() {
                    let (next_len, next_dist) = self.find_match(raw, i + 1, base_pos);
                    if next_len > best_len + 1 {
                        tokens.push(Token::literal_byte(raw[i]));
                        carried = Some((next_len, next_dist));
                        i += 1;
                        if tokens.len() >= BLOCK_TOKEN_LIMIT {
                            encode_optimal_block(&mut bw, &tokens, None, false);
                            tokens.clear();
                        }
                        continue;
                    }
                }

                tokens.push(Token::match_pair(best_len, best_dist));
                for k in 1..best_len {
                    self.insert_byte(
                        raw,
                        i + k,
                        base_pos,
                        if use_snapshot { None } else { Some(&mut undo) },
                    );
                }
                i += best_len;
            } else {
                tokens.push(Token::literal_byte(raw[i]));
                i += 1;
            }

            if tokens.len() >= BLOCK_TOKEN_LIMIT {
                encode_optimal_block(&mut bw, &tokens, None, false);
                tokens.clear();
            }
        }

        if !tokens.is_empty() {
            encode_optimal_block(&mut bw, &tokens, None, false);
        }
        let out = bw.finish_sync_flush();

        if out.len() >= raw.len() {
            if let Some(snap) = snapshot {
                *self = snap;
            } else {
                for entry in undo.into_iter().rev() {
                    let r = entry.ring_idx as usize;
                    self.window[r] = entry.old_byte;
                    self.prev[r] = entry.old_prev;
                    if entry.hash_idx != u16::MAX {
                        self.head[entry.hash_idx as usize] = entry.old_head;
                    }
                }
                self.total_pos = base_pos;
            }
            (raw.to_vec(), false)
        } else {
            self.total_pos = base_pos + (raw.len() as u32);
            (out, true)
        }
    }

    /// Strict CRIME/BREACH-enforcing variant of [`Self::compress_frame`].
    ///
    /// Returns `Err(CompressError::AuthCompressionForbidden)` if `is_auth_frame` is `true`.
    pub fn try_compress_frame(
        &mut self,
        is_auth_frame: bool,
        raw: &[u8],
    ) -> Result<(Vec<u8>, bool), CompressError> {
        if is_auth_frame {
            return Err(CompressError::AuthCompressionForbidden);
        }
        Ok(self.compress_frame(false, raw))
    }
}

/// Stateless RFC 1951 (`deflate-raw`) compressor (`BFINAL=1`).
///
/// Automatically selects the smallest RFC 1951 block encoding (Dynamic Huffman, Fixed Huffman,
/// or Stored uncompressed block) per block and is 100% compatible with browser
/// `DecompressionStream('deflate-raw')`, `node:zlib`, and `inflate_raw_bounded`.
pub fn deflate_raw(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        // Canonical 2-byte empty Fixed Huffman stream: BFINAL=1, BTYPE=01, EOB(256)
        return vec![0x03, 0x00];
    }

    let mut head = vec![0u32; HASH_SIZE];
    let mut prev = vec![0u32; WINDOW_SIZE];
    let mut bw = BitWriter::with_capacity(input.len().min(65_536) + 16);
    let mut tokens: Vec<Token> = Vec::with_capacity(input.len().min(BLOCK_TOKEN_LIMIT));

    let mut pos_base = 0usize;
    let mut block_raw_start = 0usize;
    let mut i = 0usize;
    let mut carried: Option<(usize, usize)> = None;

    let find_flat_match = |i: usize, pos_base: usize, head: &[u32], prev: &[u32]| -> (usize, usize) {
        if i + MIN_MATCH > input.len() {
            return (0, 0);
        }
        let rel_i = (i - pos_base) as u32;
        let b0 = input[i];
        let b1 = input[i + 1];
        let b2 = input[i + 2];
        let h = hash3(b0, b1, b2);
        let mut chain_ptr = head[h];
        let max_len = (input.len() - i).min(MAX_MATCH);

        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        let mut steps = 0usize;

        while chain_ptr != 0 && steps < MAX_CHAIN {
            let cand_rel = chain_ptr - 1;
            if cand_rel >= rel_i {
                break;
            }
            let dist = (rel_i - cand_rel) as usize;
            if dist == 0 || dist > MAX_DIST {
                break;
            }
            let cand = pos_base + (cand_rel as usize);

            if best_len >= MIN_MATCH
                && best_len < max_len
                && input[cand + best_len] != input[i + best_len]
            {
                chain_ptr = prev[cand & WINDOW_MASK];
                steps += 1;
                continue;
            }

            if input[cand] == b0 && input[cand + 1] == b1 && input[cand + 2] == b2 {
                let mut mlen = MIN_MATCH;
                while mlen < max_len && input[cand + mlen] == input[i + mlen] {
                    mlen += 1;
                }
                if mlen > best_len {
                    best_len = mlen;
                    best_dist = dist;
                    if best_len == max_len {
                        break;
                    }
                }
            }

            chain_ptr = prev[cand & WINDOW_MASK];
            steps += 1;
        }

        if best_len == MIN_MATCH && best_dist > TOO_FAR {
            return (0, 0);
        }

        (best_len, best_dist)
    };

    while i < input.len() {
        // Rebase hash pointers cleanly if input exceeds 4 GiB.
        if (i - pos_base) >= (u32::MAX as usize) - 512 {
            head.fill(0);
            prev.fill(0);
            pos_base = i;
            carried = None;
        }

        let (best_len, best_dist) = match carried.take() {
            Some(m) => m,
            None => find_flat_match(i, pos_base, &head, &prev),
        };

        if i + MIN_MATCH <= input.len() {
            let h = hash3(input[i], input[i + 1], input[i + 2]);
            prev[i & WINDOW_MASK] = head[h];
            head[h] = ((i - pos_base) as u32) + 1;
        }

        if best_len >= MIN_MATCH {
            if best_len < LAZY_THRESHOLD && i + 1 + MIN_MATCH <= input.len() {
                let (next_len, next_dist) = find_flat_match(i + 1, pos_base, &head, &prev);
                if next_len > best_len + 1 {
                    tokens.push(Token::literal_byte(input[i]));
                    carried = Some((next_len, next_dist));
                    i += 1;
                    if tokens.len() >= BLOCK_TOKEN_LIMIT && i < input.len() {
                        encode_optimal_block(
                            &mut bw,
                            &tokens,
                            Some(&input[block_raw_start..i]),
                            false,
                        );
                        tokens.clear();
                        block_raw_start = i;
                    }
                    continue;
                }
            }

            tokens.push(Token::match_pair(best_len, best_dist));
            for k in 1..best_len {
                let idx = i + k;
                if idx + MIN_MATCH <= input.len() {
                    let h = hash3(input[idx], input[idx + 1], input[idx + 2]);
                    prev[idx & WINDOW_MASK] = head[h];
                    head[h] = ((idx - pos_base) as u32) + 1;
                }
            }
            i += best_len;
        } else {
            tokens.push(Token::literal_byte(input[i]));
            i += 1;
        }

        if tokens.len() >= BLOCK_TOKEN_LIMIT && i < input.len() {
            encode_optimal_block(
                &mut bw,
                &tokens,
                Some(&input[block_raw_start..i]),
                false,
            );
            tokens.clear();
            block_raw_start = i;
        }
    }

    encode_optimal_block(&mut bw, &tokens, Some(&input[block_raw_start..]), true);
    bw.finish_final()
}

/// Stateless per-frame compressor with built-in CRIME/BREACH protection and no-expansion bypass.
///
/// - If `is_auth_frame` is `true`, **never** compresses and immediately returns `(raw.to_vec(), false)`.
/// - If `raw` is empty or the compressed output is `>= raw.len()`, bypasses compression and
///   returns `(raw.to_vec(), false)` so incompressible payloads never expand.
/// - Otherwise returns `(compressed, true)`.
pub fn compress_frame_guarded(is_auth_frame: bool, raw: &[u8]) -> (Vec<u8>, bool) {
    if is_auth_frame || raw.is_empty() {
        return (raw.to_vec(), false);
    }
    let out = deflate_raw(raw);
    if out.len() >= raw.len() {
        (raw.to_vec(), false)
    } else {
        (out, true)
    }
}

/// Strict CRIME/BREACH-enforcing stateless frame compressor.
///
/// Returns `Err(CompressError::AuthCompressionForbidden)` when `is_auth_frame` is `true`;
/// otherwise delegates to [`compress_frame_guarded`].
pub fn try_compress_frame(
    is_auth_frame: bool,
    raw: &[u8],
) -> Result<(Vec<u8>, bool), CompressError> {
    if is_auth_frame {
        return Err(CompressError::AuthCompressionForbidden);
    }
    Ok(compress_frame_guarded(false, raw))
}
