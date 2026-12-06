//! Canonical RFC 1951 Huffman decoder (O(1) 9-bit lookup table + safe canonical fallback)
//! and length-limited Dynamic Huffman encoder.

use alloc::collections::BinaryHeap;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Reverse;

use crate::bitstream::{BitReader, BitWriter};
use crate::error::CompressError;
use crate::lz77::Token;
use crate::tables::{
    dist_code_and_extra, length_code_and_extra, reverse_bits_u16, CL_ORDER, FIXED_DIST_TABLE,
    FIXED_LIT_TABLE,
};

const FAST_BITS: u8 = 9;
const FAST_SIZE: usize = 1 << FAST_BITS; // 512
const FAST_MASK: usize = FAST_SIZE - 1;
const MAX_CODE_BITS: usize = 15;

/// Canonical Huffman decoding table with an O(1) 9-bit LSB lookup table and
/// a panic-free canonical fallback for 10..=15 bit codes and EOF boundaries.
#[derive(Clone)]
pub(crate) struct HuffmanTree {
    /// Packed `(len << 11) | sym` for codes with `1 <= len <= 9`; `0` means slow path / invalid.
    fast: [u16; FAST_SIZE],
    counts: [u16; 16],
    first_code: [u32; 16],
    first_sym: [u16; 16],
    symbols: Vec<u16>,
    max_bits: u8,
}

impl HuffmanTree {
    pub(crate) fn from_lengths(lengths: &[u8]) -> Result<Self, CompressError> {
        let mut counts = [0u16; 16];
        let mut max_bits = 0u8;
        for &len in lengths {
            if len as usize > MAX_CODE_BITS {
                return Err(CompressError::InvalidHuffmanTable);
            }
            if len > 0 {
                counts[len as usize] = counts[len as usize]
                    .checked_add(1)
                    .ok_or(CompressError::InvalidHuffmanTable)?;
                if len > max_bits {
                    max_bits = len;
                }
            }
        }

        if max_bits == 0 {
            return Ok(Self {
                fast: [0u16; FAST_SIZE],
                counts,
                first_code: [0; 16],
                first_sym: [0; 16],
                symbols: Vec::new(),
                max_bits: 0,
            });
        }

        // Verify tree is not oversubscribed (Kraft inequality).
        let mut left = 1i32;
        for &count in &counts[1..=MAX_CODE_BITS] {
            left <<= 1;
            left -= count as i32;
            if left < 0 {
                return Err(CompressError::InvalidHuffmanTable);
            }
        }

        let mut offsets = [0u16; 16];
        let mut first_code = [0u32; 16];
        let mut first_sym = [0u16; 16];
        let mut next_code = [0u32; 16];
        let mut code = 0u32;
        let mut total_syms = 0u16;

        for bits in 1..=MAX_CODE_BITS {
            code = (code + counts[bits - 1] as u32) << 1;
            first_code[bits] = code;
            next_code[bits] = code;
            first_sym[bits] = total_syms;
            offsets[bits] = total_syms;
            total_syms += counts[bits];
        }

        let mut symbols = vec![0u16; total_syms as usize];
        let mut fast = [0u16; FAST_SIZE];

        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let l = len as usize;
            let idx = offsets[l] as usize;
            offsets[l] += 1;
            symbols[idx] = sym as u16;

            let canonical = next_code[l];
            next_code[l] += 1;

            if len <= FAST_BITS {
                let rev = reverse_bits_u16(canonical as u16, len) as usize;
                let step = 1usize << len;
                let entry = ((len as u16) << 11) | (sym as u16);
                let mut slot = rev;
                while slot < FAST_SIZE {
                    fast[slot] = entry;
                    slot += step;
                }
            }
        }

        Ok(Self {
            fast,
            counts,
            first_code,
            first_sym,
            symbols,
            max_bits,
        })
    }

    #[inline]
    pub(crate) fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, CompressError> {
        if self.max_bits == 0 {
            return Err(CompressError::InvalidHuffmanTable);
        }

        // O(1) fast lookup for codes <= 9 bits without ever over-reading past EOF.
        let (bits, avail) = br.peek_available();
        let entry = self.fast[(bits as usize) & FAST_MASK];
        if entry != 0 {
            let len = (entry >> 11) as u8;
            if len <= avail {
                br.consume_bits(len);
                return Ok(entry & 0x07FF);
            }
        }

        // Exact bit-by-bit canonical decode for 10..=15 bit codes, unassigned codes, or EOF.
        let mut code = 0u32;
        for len in 1..=(self.max_bits as usize) {
            code = (code << 1) | br.read_bit()?;
            let count = self.counts[len] as u32;
            let fc = self.first_code[len];
            if code >= fc && (code - fc) < count {
                let idx = (self.first_sym[len] as usize) + ((code - fc) as usize);
                return self
                    .symbols
                    .get(idx)
                    .copied()
                    .ok_or(CompressError::InvalidHuffmanTable);
            }
        }
        Err(CompressError::InvalidHuffmanTable)
    }

    pub(crate) fn fixed_lit() -> Self {
        let mut lengths = [0u8; 288];
        lengths[..=143].fill(8);
        lengths[144..=255].fill(9);
        lengths[256..=279].fill(7);
        lengths[280..=287].fill(8);
        // Fixed RFC 1951 table is statically valid.
        match Self::from_lengths(&lengths) {
            Ok(tree) => tree,
            Err(_) => unreachable!(),
        }
    }

    pub(crate) fn fixed_dist() -> Self {
        let lengths = [5u8; 32];
        match Self::from_lengths(&lengths) {
            Ok(tree) => tree,
            Err(_) => unreachable!(),
        }
    }
}

// ============================================================================
// Length-Limited Dynamic Huffman Encoder (RFC 1951 Section 3.2.7)
// ============================================================================

/// Builds canonical RFC 1951 code lengths bounded by `max_bits` (`<= 15`).
///
/// Guarantees a valid non-oversubscribed Huffman code for any symbol frequencies
/// as long as the number of active symbols is `<= 1 << max_bits`.
pub(crate) fn build_length_limited_codes(freqs: &[u32], max_bits: usize) -> Vec<u8> {
    let mut active: Vec<(u32, usize)> = Vec::new();
    for (sym, &freq) in freqs.iter().enumerate() {
        if freq > 0 {
            active.push((freq, sym));
        }
    }

    let mut lengths = vec![0u8; freqs.len()];
    if active.is_empty() {
        return lengths;
    }
    if active.len() == 1 {
        lengths[active[0].1] = 1;
        return lengths;
    }

    let k = active.len();
    // Build Huffman binary tree non-recursively using a min-heap.
    let mut heap: BinaryHeap<Reverse<(u64, usize)>> = BinaryHeap::with_capacity(k);
    for (idx, &(freq, _)) in active.iter().enumerate() {
        heap.push(Reverse((freq as u64, idx)));
    }

    let mut children: Vec<(usize, usize)> = Vec::with_capacity(k - 1);
    while heap.len() > 1 {
        let Some(Reverse((w1, n1))) = heap.pop() else {
            break;
        };
        let Some(Reverse((w2, n2))) = heap.pop() else {
            break;
        };
        let node_id = k + children.len();
        children.push((n1, n2));
        heap.push(Reverse((w1.saturating_add(w2), node_id)));
    }

    let total_nodes = k + children.len();
    let mut depths = vec![0usize; total_nodes];
    for internal_rev in (0..children.len()).rev() {
        let node_id = k + internal_rev;
        let d = depths[node_id] + 1;
        let (l, r) = children[internal_rev];
        depths[l] = d;
        depths[r] = d;
    }

    // Count bit lengths, clamping any depth > max_bits to max_bits.
    let mut bl_count = [0usize; 16];
    for &d in &depths[..k] {
        let clamped = d.min(max_bits).max(1);
        bl_count[clamped] += 1;
    }

    // Enforce exact Kraft sum == (1 << max_bits) via zlib's tree-balancing step.
    let kraft_target = 1usize << max_bits;
    let mut kraft_sum = 0usize;
    for (b, &cnt) in bl_count.iter().enumerate().take(max_bits + 1).skip(1) {
        kraft_sum += cnt << (max_bits - b);
    }

    while kraft_sum > kraft_target {
        let mut b = max_bits - 1;
        while b > 0 && bl_count[b] == 0 {
            b -= 1;
        }
        if b == 0 {
            break;
        }
        bl_count[b] -= 1;
        bl_count[b + 1] += 2;
        bl_count[max_bits] -= 1;
        kraft_sum -= 1;
    }

    // Assign shortest code lengths to highest-frequency symbols.
    active.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut sym_cursor = 0usize;
    for (bits, &cnt) in bl_count.iter().enumerate().take(max_bits + 1).skip(1) {
        for _ in 0..cnt {
            if sym_cursor < active.len() {
                lengths[active[sym_cursor].1] = bits as u8;
                sym_cursor += 1;
            }
        }
    }

    lengths
}

/// Computes canonical LSB-reversed Huffman codes for writing directly via `write_bits_lsb`.
pub(crate) fn canonical_codes_lsb(lengths: &[u8]) -> Vec<u16> {
    let mut bl_count = [0u16; 16];
    for &len in lengths {
        if len > 0 && (len as usize) <= MAX_CODE_BITS {
            bl_count[len as usize] += 1;
        }
    }

    let mut next_code = [0u32; 16];
    let mut code = 0u32;
    for bits in 1..=MAX_CODE_BITS {
        code = (code + bl_count[bits - 1] as u32) << 1;
        next_code[bits] = code;
    }

    let mut codes = vec![0u16; lengths.len()];
    for (sym, &len) in lengths.iter().enumerate() {
        if len > 0 {
            let c = next_code[len as usize] as u16;
            next_code[len as usize] += 1;
            codes[sym] = reverse_bits_u16(c, len);
        }
    }
    codes
}

/// RLE-encodes combined lit/len + dist code lengths using RFC 1951 code-length symbols `0..=18`.
fn rle_encode_lengths(all_lens: &[u8]) -> Vec<(u8, u8, u8)> {
    let mut rle = Vec::with_capacity(all_lens.len());
    let mut i = 0usize;
    while i < all_lens.len() {
        let val = all_lens[i];
        let mut run = 1usize;
        while i + run < all_lens.len() && all_lens[i + run] == val {
            run += 1;
        }

        if val == 0 {
            let mut rem = run;
            while rem >= 11 {
                let take = rem.min(138);
                rle.push((18, (take - 11) as u8, 7));
                rem -= take;
            }
            if rem >= 3 {
                rle.push((17, (rem - 3) as u8, 3));
                rem = 0;
            }
            while rem > 0 {
                rle.push((0, 0, 0));
                rem -= 1;
            }
        } else {
            rle.push((val, 0, 0));
            let mut rem = run - 1;
            while rem >= 3 {
                let take = rem.min(6);
                rle.push((16, (take - 3) as u8, 2));
                rem -= take;
            }
            while rem > 0 {
                rle.push((val, 0, 0));
                rem -= 1;
            }
        }
        i += run;
    }
    rle
}

/// Encodes a slice of LZ77 `tokens` into `bw`, automatically selecting the smallest
/// RFC 1951 representation among Dynamic Huffman (`BTYPE=10`), Fixed Huffman (`BTYPE=01`),
/// and (when `raw_for_stored` is provided) Stored (`BTYPE=00`).
pub(crate) fn encode_optimal_block(
    bw: &mut BitWriter,
    tokens: &[Token],
    raw_for_stored: Option<&[u8]>,
    bfinal: bool,
) {
    let mut lit_freqs = [0u32; 286];
    let mut dist_freqs = [0u32; 30];
    let mut extra_bits_total = 0usize;

    for &tok in tokens {
        if tok.is_literal() {
            lit_freqs[tok.literal() as usize] += 1;
        } else {
            let (lcode, _, lebits) = length_code_and_extra(tok.match_len());
            let (dcode, _, debits) = dist_code_and_extra(tok.match_dist());
            lit_freqs[lcode as usize] += 1;
            dist_freqs[dcode as usize] += 1;
            extra_bits_total += (lebits as usize) + (debits as usize);
        }
    }
    lit_freqs[256] = 1; // End-Of-Block symbol

    // 1. Exact Fixed Huffman bit cost
    let mut fixed_bits: usize = 3 + extra_bits_total;
    for (sym, &freq) in lit_freqs.iter().enumerate() {
        if freq > 0 {
            fixed_bits += (freq as usize) * (FIXED_LIT_TABLE[sym].1 as usize);
        }
    }
    for &freq in &dist_freqs {
        if freq > 0 {
            fixed_bits += (freq as usize) * 5;
        }
    }

    // 2. Stored block bit cost (when allowed)
    let stored_bits = raw_for_stored.map(|raw| {
        let num_chunks = if raw.is_empty() {
            1
        } else {
            raw.len().div_ceil(65_535)
        };
        let pad_bits = ((8 - ((bw.pending_bits() + 3) & 7)) & 7) as usize;
        // First chunk pays header+pad+4 bytes; subsequent chunks start byte-aligned (5 bytes each)
        3 + pad_bits + 32 + raw.len() * 8 + (num_chunks - 1) * 40
    });

    // 3. Dynamic Huffman plan (only build when block has enough tokens to potentially beat Fixed)
    let dynamic_plan = if tokens.len() >= 16 {
        let lit_lens = build_length_limited_codes(&lit_freqs, MAX_CODE_BITS);
        let mut dist_lens = build_length_limited_codes(&dist_freqs, MAX_CODE_BITS);
        // Ensure at least 1 valid distance code for maximum decoder compatibility.
        if dist_lens.iter().all(|&l| l == 0) {
            dist_lens[0] = 1;
        }

        let mut hlit = 286usize;
        while hlit > 257 && lit_lens[hlit - 1] == 0 {
            hlit -= 1;
        }
        let mut hdist = 30usize;
        while hdist > 1 && dist_lens[hdist - 1] == 0 {
            hdist -= 1;
        }

        let mut combined = Vec::with_capacity(hlit + hdist);
        combined.extend_from_slice(&lit_lens[..hlit]);
        combined.extend_from_slice(&dist_lens[..hdist]);

        let rle = rle_encode_lengths(&combined);
        let mut cl_freqs = [0u32; 19];
        for &(sym, _, _) in &rle {
            cl_freqs[sym as usize] += 1;
        }
        let cl_lens = build_length_limited_codes(&cl_freqs, 7);

        let mut hclen = 19usize;
        while hclen > 4 && cl_lens[CL_ORDER[hclen - 1]] == 0 {
            hclen -= 1;
        }

        let mut dyn_bits = 3 + 5 + 5 + 4 + 3 * hclen + extra_bits_total;
        for &(sym, _, ebits) in &rle {
            dyn_bits += (cl_lens[sym as usize] as usize) + (ebits as usize);
        }
        for (sym, &freq) in lit_freqs.iter().enumerate() {
            if freq > 0 {
                dyn_bits += (freq as usize) * (lit_lens[sym] as usize);
            }
        }
        for (sym, &freq) in dist_freqs.iter().enumerate() {
            if freq > 0 {
                dyn_bits += (freq as usize) * (dist_lens[sym] as usize);
            }
        }

        Some((lit_lens, dist_lens, hlit, hdist, hclen, cl_lens, rle, dyn_bits))
    } else {
        None
    };

    let best_huff_bits = match &dynamic_plan {
        Some(plan) if plan.7 < fixed_bits => plan.7,
        _ => fixed_bits,
    };

    if let (Some(raw), Some(s_bits)) = (raw_for_stored, stored_bits) {
        if s_bits < best_huff_bits {
            bw.write_stored_blocks(raw, bfinal);
            return;
        }
    }

    if let Some((lit_lens, dist_lens, hlit, hdist, hclen, cl_lens, rle, dyn_bits)) = dynamic_plan {
        if dyn_bits < fixed_bits {
            let cl_codes = canonical_codes_lsb(&cl_lens);
            let lit_codes = canonical_codes_lsb(&lit_lens);
            let dist_codes = canonical_codes_lsb(&dist_lens);

            bw.write_bits_lsb(u32::from(bfinal), 1);
            bw.write_bits_lsb(2, 2); // BTYPE = 10 (Dynamic Huffman)
            bw.write_bits_lsb((hlit - 257) as u32, 5);
            bw.write_bits_lsb((hdist - 1) as u32, 5);
            bw.write_bits_lsb((hclen - 4) as u32, 4);

            for &order_idx in &CL_ORDER[..hclen] {
                bw.write_bits_lsb(cl_lens[order_idx] as u32, 3);
            }
            for &(sym, extra_val, extra_bits) in &rle {
                let s = sym as usize;
                bw.write_bits_lsb(cl_codes[s] as u32, cl_lens[s]);
                if extra_bits > 0 {
                    bw.write_bits_lsb(extra_val as u32, extra_bits);
                }
            }
            for &tok in tokens {
                if tok.is_literal() {
                    let s = tok.literal() as usize;
                    bw.write_bits_lsb(lit_codes[s] as u32, lit_lens[s]);
                } else {
                    let (lcode, lextra, lebits) = length_code_and_extra(tok.match_len());
                    let ls = lcode as usize;
                    bw.write_bits_lsb(lit_codes[ls] as u32, lit_lens[ls]);
                    if lebits > 0 {
                        bw.write_bits_lsb(lextra, lebits);
                    }
                    let (dcode, dextra, debits) = dist_code_and_extra(tok.match_dist());
                    let ds = dcode as usize;
                    bw.write_bits_lsb(dist_codes[ds] as u32, dist_lens[ds]);
                    if debits > 0 {
                        bw.write_bits_lsb(dextra, debits);
                    }
                }
            }
            // End-Of-Block (256)
            bw.write_bits_lsb(lit_codes[256] as u32, lit_lens[256]);
            return;
        }
    }

    // Emit Fixed Huffman block (BTYPE = 01)
    bw.write_bits_lsb(u32::from(bfinal), 1);
    bw.write_bits_lsb(1, 2);
    for &tok in tokens {
        if tok.is_literal() {
            let (code, bits) = FIXED_LIT_TABLE[tok.literal() as usize];
            bw.write_bits_lsb(code as u32, bits);
        } else {
            let (lcode, lextra, lebits) = length_code_and_extra(tok.match_len());
            let (code, bits) = FIXED_LIT_TABLE[lcode as usize];
            bw.write_bits_lsb(code as u32, bits);
            if lebits > 0 {
                bw.write_bits_lsb(lextra, lebits);
            }
            let (dcode, dextra, debits) = dist_code_and_extra(tok.match_dist());
            bw.write_bits_lsb(FIXED_DIST_TABLE[dcode as usize] as u32, 5);
            if debits > 0 {
                bw.write_bits_lsb(dextra, debits);
            }
        }
    }
    let (eob_code, eob_bits) = FIXED_LIT_TABLE[256];
    bw.write_bits_lsb(eob_code as u32, eob_bits);
}
