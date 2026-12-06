use crate::contract::{ErrorCode, MsgType, WspError};

const WINDOW_SIZE: usize = 32_768;
const WINDOW_MASK: usize = WINDOW_SIZE - 1;
const MAX_DIST: usize = WINDOW_SIZE - 1; // 32767 prevents ring overwrite collision on k=0
const HASH_BITS: usize = 13;
const HASH_SIZE: usize = 1 << HASH_BITS; // 8192
const HASH_MASK: usize = HASH_SIZE - 1;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const MAX_CHAIN: usize = 16;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct BitWriter {
    out: Vec<u8>,
    bit_buf: u32,
    bit_count: u8,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn write_bits_lsb(&mut self, val: u32, nbits: u8) {
        self.bit_buf |= val << self.bit_count;
        self.bit_count += nbits;
        while self.bit_count >= 8 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    #[inline]
    fn write_bits_msb(&mut self, code: u16, nbits: u8) {
        let mut rev = 0u32;
        for i in 0..nbits {
            if (code >> (nbits - 1 - i)) & 1 != 0 {
                rev |= 1 << i;
            }
        }
        self.write_bits_lsb(rev, nbits);
    }

    fn align_byte(&mut self) {
        if self.bit_count > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf = 0;
            self.bit_count = 0;
        }
    }

    fn finish_sync_flush(mut self) -> Vec<u8> {
        // Empty uncompressed stored block with BFINAL=0, BTYPE=00 -> 00 00 FF FF
        self.write_bits_lsb(0, 1); // BFINAL = 0
        self.write_bits_lsb(0, 2); // BTYPE = 00
        self.align_byte();
        self.out.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
        self.out
    }

    fn finish_final(mut self) -> Vec<u8> {
        self.align_byte();
        self.out
    }
}

#[inline]
fn encode_fixed_lit(bw: &mut BitWriter, sym: u16) {
    if sym <= 143 {
        bw.write_bits_msb(0x30 + sym, 8);
    } else if sym <= 255 {
        bw.write_bits_msb(0x190 + (sym - 144), 9);
    } else if sym <= 279 {
        bw.write_bits_msb(sym - 256, 7);
    } else {
        bw.write_bits_msb(0xC0 + (sym - 280), 8);
    }
}

#[inline]
fn encode_fixed_dist(bw: &mut BitWriter, dist_code: u16) {
    bw.write_bits_msb(dist_code, 5);
}

#[inline]
fn length_code_and_extra(len: usize) -> (u16, u32, u8) {
    // len in 3..=258
    for i in (0..LEN_BASE.len()).rev() {
        let base = LEN_BASE[i] as usize;
        if len >= base {
            return (257 + i as u16, (len - base) as u32, LEN_EXTRA[i]);
        }
    }
    (257, 0, 0)
}

#[inline]
fn dist_code_and_extra(dist: usize) -> (u16, u32, u8) {
    for i in (0..DIST_BASE.len()).rev() {
        let base = DIST_BASE[i] as usize;
        if dist >= base {
            return (i as u16, (dist - base) as u32, DIST_EXTRA[i]);
        }
    }
    (0, 0, 0)
}

#[inline]
fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
    (((b0 as usize) << 10) ^ ((b1 as usize) << 5) ^ (b2 as usize)) & HASH_MASK
}

struct UndoEntry {
    ring_idx: u16,
    old_byte: u8,
    old_prev: u32,
    hash_idx: u16, // u16::MAX if no hash updated
    old_head: u32,
}

/// Stateful RFC 1951 (`deflate-raw`) streaming compressor with 32 KiB sliding window,
/// hash-chain LZ77, Fixed Huffman encoding, `Z_SYNC_FLUSH`, and strict window-safe bypass.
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
    pub fn new() -> Self {
        Self {
            window: vec![0u8; WINDOW_SIZE],
            prev: vec![0u32; WINDOW_SIZE],
            head: vec![0u32; HASH_SIZE],
            total_pos: 0,
        }
    }

    pub fn reset(&mut self) {
        self.window.fill(0);
        self.prev.fill(0);
        self.head.fill(0);
        self.total_pos = 0;
    }

    fn rebase_if_needed(&mut self, incoming_len: usize) {
        if (self.total_pos as usize) + incoming_len + 16 >= (u32::MAX as usize) {
            // Rebase safely by clearing hash chains (preserves window bytes via reset)
            self.reset();
        }
    }

    /// Compress `raw` for `msg_type`.
    ///
    /// Window-safe bypass invariant:
    /// - Never compresses `MsgType::Auth` (CRIME/BREACH protection).
    /// - If compressed output is `>= raw.len()`, rolls back the 32 KiB sliding window
    ///   and hash chains cleanly and returns `(raw.to_vec(), false)`.
    pub fn compress_frame(&mut self, msg_type: MsgType, raw: &[u8]) -> (Vec<u8>, bool) {
        if msg_type == MsgType::Auth || raw.is_empty() {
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
        let mut bw = BitWriter::with_capacity(raw.len() + 16);
        bw.write_bits_lsb(0, 1); // BFINAL = 0
        bw.write_bits_lsb(1, 2); // BTYPE = 01 (Fixed Huffman)

        let mut i = 0usize;
        while i < raw.len() {
            let cur_pos = base_pos + (i as u32);
            let mut best_len = 0usize;
            let mut best_dist = 0usize;

            if i + MIN_MATCH <= raw.len() {
                let h = hash3(raw[i], raw[i + 1], raw[i + 2]);
                let mut chain_ptr = self.head[h];
                let mut chain_steps = 0usize;
                let max_len = (raw.len() - i).min(MAX_MATCH);

                while chain_ptr != 0 && chain_steps < MAX_CHAIN {
                    let cand_pos = chain_ptr - 1;
                    let dist = (cur_pos - cand_pos) as usize;
                    if dist == 0 || dist > MAX_DIST {
                        break;
                    }
                    // Quick 2-byte guard + match compare
                    let mut mlen = 0usize;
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
                    if mlen >= MIN_MATCH && mlen > best_len {
                        best_len = mlen;
                        best_dist = dist;
                        if best_len == max_len {
                            break;
                        }
                    }
                    chain_ptr = self.prev[(cand_pos as usize) & WINDOW_MASK];
                    chain_steps += 1;
                }
            }

            if best_len >= MIN_MATCH {
                let (lcode, lextra, lebits) = length_code_and_extra(best_len);
                encode_fixed_lit(&mut bw, lcode);
                if lebits > 0 {
                    bw.write_bits_lsb(lextra, lebits);
                }
                let (dcode, dextra, debits) = dist_code_and_extra(best_dist);
                encode_fixed_dist(&mut bw, dcode);
                if debits > 0 {
                    bw.write_bits_lsb(dextra, debits);
                }

                // Insert all bytes of the matched run into window & hash chains
                for k in 0..best_len {
                    let idx = i + k;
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
                    if !use_snapshot {
                        undo.push(UndoEntry {
                            ring_idx: r_idx as u16,
                            old_byte,
                            old_prev,
                            hash_idx: h_idx,
                            old_head,
                        });
                    }
                }
                i += best_len;
            } else {
                encode_fixed_lit(&mut bw, raw[i] as u16);
                let pos = base_pos + (i as u32);
                let r_idx = (pos as usize) & WINDOW_MASK;
                let (h_idx, old_head, old_prev) = if i + MIN_MATCH <= raw.len() {
                    let h = hash3(raw[i], raw[i + 1], raw[i + 2]);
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
                self.window[r_idx] = raw[i];
                if !use_snapshot {
                    undo.push(UndoEntry {
                        ring_idx: r_idx as u16,
                        old_byte,
                        old_prev,
                        hash_idx: h_idx,
                        old_head,
                    });
                }
                i += 1;
            }
        }

        encode_fixed_lit(&mut bw, 256); // End-Of-Block
        let out = bw.finish_sync_flush();

        if out.len() >= raw.len() {
            // Window-safe bypass: restore window & hash chains exactly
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
}

/// Stateless per-frame RFC 1951 (`deflate-raw`) compressor (`BFINAL=1`),
/// directly compatible with browser `CompressionStream('deflate-raw')` and `node:zlib`.
pub fn deflate_frame_compress(msg_type: MsgType, raw: &[u8]) -> (Vec<u8>, bool) {
    if msg_type == MsgType::Auth || raw.is_empty() {
        return (raw.to_vec(), false);
    }
    let mut head = vec![0u32; HASH_SIZE];
    let mut prev = vec![0u32; WINDOW_SIZE];
    let mut bw = BitWriter::with_capacity(raw.len() + 16);
    bw.write_bits_lsb(1, 1); // BFINAL = 1
    bw.write_bits_lsb(1, 2); // BTYPE = 01 (Fixed Huffman)

    let mut i = 0usize;
    while i < raw.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + MIN_MATCH <= raw.len() {
            let h = hash3(raw[i], raw[i + 1], raw[i + 2]);
            let mut chain_ptr = head[h];
            let mut steps = 0usize;
            let max_len = (raw.len() - i).min(MAX_MATCH);
            while chain_ptr != 0 && steps < MAX_CHAIN {
                let cand = (chain_ptr - 1) as usize;
                let dist = i - cand;
                if dist == 0 || dist > MAX_DIST {
                    break;
                }
                let mut mlen = 0usize;
                while mlen < max_len && raw[cand + mlen] == raw[i + mlen] {
                    mlen += 1;
                }
                if mlen >= MIN_MATCH && mlen > best_len {
                    best_len = mlen;
                    best_dist = dist;
                    if best_len == max_len {
                        break;
                    }
                }
                chain_ptr = prev[cand & WINDOW_MASK];
                steps += 1;
            }
        }

        if best_len >= MIN_MATCH {
            let (lcode, lextra, lebits) = length_code_and_extra(best_len);
            encode_fixed_lit(&mut bw, lcode);
            if lebits > 0 {
                bw.write_bits_lsb(lextra, lebits);
            }
            let (dcode, dextra, debits) = dist_code_and_extra(best_dist);
            encode_fixed_dist(&mut bw, dcode);
            if debits > 0 {
                bw.write_bits_lsb(dextra, debits);
            }
            for k in 0..best_len {
                let idx = i + k;
                if idx + MIN_MATCH <= raw.len() {
                    let h = hash3(raw[idx], raw[idx + 1], raw[idx + 2]);
                    prev[idx & WINDOW_MASK] = head[h];
                    head[h] = (idx + 1) as u32;
                }
            }
            i += best_len;
        } else {
            encode_fixed_lit(&mut bw, raw[i] as u16);
            if i + MIN_MATCH <= raw.len() {
                let h = hash3(raw[i], raw[i + 1], raw[i + 2]);
                prev[i & WINDOW_MASK] = head[h];
                head[h] = (i + 1) as u32;
            }
            i += 1;
        }
    }

    encode_fixed_lit(&mut bw, 256);
    let out = bw.finish_final();
    if out.len() >= raw.len() {
        (raw.to_vec(), false)
    } else {
        (out, true)
    }
}

// ============================================================================
// Complete RFC 1951 Inflate Decoder (BTYPE=00 Stored, 01 Fixed, 10 Dynamic)
// ============================================================================

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn ensure_bits(&mut self, n: u8) -> Result<(), WspError> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "unexpected EOF in deflate stream",
                ));
            }
            self.bit_buf |= (self.data[self.byte_pos] as u32) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> Result<u32, WspError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let val = self.bit_buf & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    #[inline]
    fn read_bit(&mut self) -> Result<u32, WspError> {
        self.ensure_bits(1)?;
        let val = self.bit_buf & 1;
        self.bit_buf >>= 1;
        self.bit_count -= 1;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let discard = self.bit_count % 8;
        if discard > 0 {
            self.bit_buf >>= discard;
            self.bit_count -= discard;
        }
    }

    fn read_aligned_bytes(&mut self, n: usize) -> Result<&'a [u8], WspError> {
        self.align_byte();
        // Return any whole unread bytes still buffered in bit_buf back to byte_pos
        let buffered_bytes = (self.bit_count / 8) as usize;
        self.byte_pos -= buffered_bytes;
        self.bit_buf = 0;
        self.bit_count = 0;
        if self.byte_pos + n > self.data.len() {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "truncated stored deflate block",
            ));
        }
        let slice = &self.data[self.byte_pos..self.byte_pos + n];
        self.byte_pos += n;
        Ok(slice)
    }

    fn is_byte_aligned_at_end(&self) -> bool {
        let buffered_bytes = (self.bit_count / 8) as usize;
        self.byte_pos - buffered_bytes == self.data.len()
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    first_code: [u32; 16],
    first_sym: [u16; 16],
    symbols: Vec<u16>,
    max_bits: u8,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, WspError> {
        let mut counts = [0u16; 16];
        let mut max_bits = 0u8;
        for &len in lengths {
            if len > 15 {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "huffman code length > 15",
                ));
            }
            if len > 0 {
                counts[len as usize] += 1;
                max_bits = max_bits.max(len);
            }
        }
        if max_bits == 0 {
            return Ok(Self {
                counts,
                first_code: [0; 16],
                first_sym: [0; 16],
                symbols: Vec::new(),
                max_bits: 0,
            });
        }

        let mut left = 1i32;
        for &count in counts.iter().skip(1) {
            left <<= 1;
            left -= count as i32;
            if left < 0 {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "oversubscribed huffman tree",
                ));
            }
        }

        let mut offsets = [0u16; 16];
        let mut first_code = [0u32; 16];
        let mut first_sym = [0u16; 16];
        let mut code = 0u32;
        let mut total_syms = 0u16;
        for bits in 1..=15 {
            code = (code + (counts[bits - 1] as u32)) << 1;
            first_code[bits] = code;
            first_sym[bits] = total_syms;
            offsets[bits] = total_syms;
            total_syms += counts[bits];
        }

        let mut symbols = vec![0u16; total_syms as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize];
                offsets[len as usize] += 1;
                symbols[idx as usize] = sym as u16;
            }
        }

        Ok(Self {
            counts,
            first_code,
            first_sym,
            symbols,
            max_bits,
        })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader) -> Result<u16, WspError> {
        let mut code = 0i32;
        for len in 1..=(self.max_bits as usize) {
            code = (code << 1) | (br.read_bit()? as i32);
            let count = self.counts[len] as i32;
            let fc = self.first_code[len] as i32;
            if code - count < fc {
                let idx = (self.first_sym[len] as i32) + (code - fc);
                return Ok(self.symbols[idx as usize]);
            }
        }
        Err(WspError::new(
            ErrorCode::InvalidFrame,
            "invalid huffman symbol in deflate stream",
        ))
    }

    fn fixed_lit() -> Self {
        let mut lengths = [0u8; 288];
        lengths[..=143].fill(8);
        lengths[144..=255].fill(9);
        lengths[256..=279].fill(7);
        lengths[280..=287].fill(8);
        Self::from_lengths(&lengths).expect("fixed lit tree")
    }

    fn fixed_dist() -> Self {
        let lengths = [5u8; 32];
        Self::from_lengths(&lengths).expect("fixed dist tree")
    }
}

/// Stateful RFC 1951 (`deflate-raw`) streaming decompressor with 32 KiB sliding window
/// and continuous decompression-bomb guard (`max_decoded_bytes`).
#[derive(Clone)]
pub struct DeflateStreamDecoder {
    history: Vec<u8>,
    write_idx: usize,
    history_len: usize,
}

impl Default for DeflateStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl DeflateStreamDecoder {
    pub fn new() -> Self {
        Self {
            history: vec![0u8; WINDOW_SIZE],
            write_idx: 0,
            history_len: 0,
        }
    }

    pub fn reset(&mut self) {
        self.history.fill(0);
        self.write_idx = 0;
        self.history_len = 0;
    }

    #[inline]
    fn history_back(&self, dist_into_history: usize) -> Result<u8, WspError> {
        if dist_into_history == 0 || dist_into_history > self.history_len {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "deflate back-reference exceeds window history",
            ));
        }
        let idx = (self.write_idx + WINDOW_SIZE - dist_into_history) & WINDOW_MASK;
        Ok(self.history[idx])
    }

    fn commit_history(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.history[self.write_idx] = b;
            self.write_idx = (self.write_idx + 1) & WINDOW_MASK;
            if self.history_len < WINDOW_SIZE {
                self.history_len += 1;
            }
        }
    }

    /// Decompress a single `Z_SYNC_FLUSH` (or `BFINAL=1`) RFC 1951 frame.
    /// Continuously enforces `max_decoded_bytes` before allocating/emitting output.
    pub fn decompress_frame(
        &mut self,
        compressed: &[u8],
        max_decoded_bytes: usize,
    ) -> Result<Vec<u8>, WspError> {
        let mut br = BitReader::new(compressed);
        let mut out = Vec::new();
        let fixed_lit = HuffmanTree::fixed_lit();
        let fixed_dist = HuffmanTree::fixed_dist();

        loop {
            let bfinal = br.read_bits(1)?;
            let btype = br.read_bits(2)?;

            match btype {
                0 => {
                    let hdr = br.read_aligned_bytes(4)?;
                    let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
                    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                    if (len as u16) != !nlen {
                        return Err(WspError::new(
                            ErrorCode::InvalidFrame,
                            "stored deflate block LEN/NLEN mismatch",
                        ));
                    }
                    if out.len().saturating_add(len) > max_decoded_bytes {
                        return Err(WspError::new(
                            ErrorCode::PayloadTooLarge,
                            format!(
                                "deflate stored block exceeds max_decoded_bytes {max_decoded_bytes}"
                            ),
                        ));
                    }
                    if len > 0 {
                        let data = br.read_aligned_bytes(len)?;
                        out.extend_from_slice(data);
                    } else if bfinal == 0 && br.is_byte_aligned_at_end() {
                        // Z_SYNC_FLUSH trailer (00 00 FF FF)
                        break;
                    }
                }
                1 | 2 => {
                    let (dyn_lit, dyn_dist);
                    let (lit_tree, dist_tree) = if btype == 1 {
                        (&fixed_lit, &fixed_dist)
                    } else {
                        let hlit = (br.read_bits(5)? as usize) + 257;
                        let hdist = (br.read_bits(5)? as usize) + 1;
                        let hclen = (br.read_bits(4)? as usize) + 4;
                        if hlit > 286 || hdist > 30 {
                            return Err(WspError::new(
                                ErrorCode::InvalidFrame,
                                "invalid dynamic huffman table sizes",
                            ));
                        }
                        let mut cl_lens = [0u8; 19];
                        for i in 0..hclen {
                            cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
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
                                        return Err(WspError::new(
                                            ErrorCode::InvalidFrame,
                                            "repeat code 16 at index 0",
                                        ));
                                    }
                                    let rep = (br.read_bits(2)? as usize) + 3;
                                    let val = code_lens[idx - 1];
                                    if idx + rep > total_codes {
                                        return Err(WspError::new(
                                            ErrorCode::InvalidFrame,
                                            "dynamic huffman repeat overflow",
                                        ));
                                    }
                                    for _ in 0..rep {
                                        code_lens[idx] = val;
                                        idx += 1;
                                    }
                                }
                                17 => {
                                    let rep = (br.read_bits(3)? as usize) + 3;
                                    if idx + rep > total_codes {
                                        return Err(WspError::new(
                                            ErrorCode::InvalidFrame,
                                            "dynamic huffman zero repeat overflow",
                                        ));
                                    }
                                    idx += rep;
                                }
                                18 => {
                                    let rep = (br.read_bits(7)? as usize) + 11;
                                    if idx + rep > total_codes {
                                        return Err(WspError::new(
                                            ErrorCode::InvalidFrame,
                                            "dynamic huffman long zero repeat overflow",
                                        ));
                                    }
                                    idx += rep;
                                }
                                _ => {
                                    return Err(WspError::new(
                                        ErrorCode::InvalidFrame,
                                        "invalid code-length symbol",
                                    ));
                                }
                            }
                        }
                        dyn_lit = HuffmanTree::from_lengths(&code_lens[..hlit])?;
                        dyn_dist = HuffmanTree::from_lengths(&code_lens[hlit..])?;
                        (&dyn_lit, &dyn_dist)
                    };

                    loop {
                        let sym = lit_tree.decode(&mut br)?;
                        if sym < 256 {
                            if out.len() + 1 > max_decoded_bytes {
                                return Err(WspError::new(
                                    ErrorCode::PayloadTooLarge,
                                    format!(
                                        "decompressed size exceeds max_decoded_bytes {max_decoded_bytes}"
                                    ),
                                ));
                            }
                            out.push(sym as u8);
                        } else if sym == 256 {
                            break;
                        } else {
                            let lidx = (sym - 257) as usize;
                            if lidx >= LEN_BASE.len() {
                                return Err(WspError::new(
                                    ErrorCode::InvalidFrame,
                                    "invalid deflate length code",
                                ));
                            }
                            let extra_len = br.read_bits(LEN_EXTRA[lidx])? as usize;
                            let match_len = (LEN_BASE[lidx] as usize) + extra_len;

                            if out.len().saturating_add(match_len) > max_decoded_bytes {
                                return Err(WspError::new(
                                    ErrorCode::PayloadTooLarge,
                                    format!(
                                        "decompressed match exceeds max_decoded_bytes {max_decoded_bytes}"
                                    ),
                                ));
                            }

                            let dsym = dist_tree.decode(&mut br)? as usize;
                            if dsym >= DIST_BASE.len() {
                                return Err(WspError::new(
                                    ErrorCode::InvalidFrame,
                                    "invalid deflate distance code",
                                ));
                            }
                            let extra_dist = br.read_bits(DIST_EXTRA[dsym])? as usize;
                            let dist = (DIST_BASE[dsym] as usize) + extra_dist;
                            if dist == 0 || dist > out.len() + self.history_len {
                                return Err(WspError::new(
                                    ErrorCode::InvalidFrame,
                                    "deflate distance beyond available history",
                                ));
                            }

                            for _ in 0..match_len {
                                let b = if dist <= out.len() {
                                    out[out.len() - dist]
                                } else {
                                    self.history_back(dist - out.len())?
                                };
                                out.push(b);
                            }
                        }
                    }
                }
                _ => {
                    return Err(WspError::new(
                        ErrorCode::InvalidFrame,
                        "reserved deflate block type 11",
                    ));
                }
            }

            if bfinal == 1 {
                break;
            }
            // If a stream ends without BFINAL=1 and without a Z_SYNC_FLUSH block, fail cleanly on next read_bits
        }

        self.commit_history(&out);
        Ok(out)
    }
}

/// Stateless per-frame RFC 1951 (`deflate-raw`) decompressor with continuous `max_decoded_bytes` guard.
pub fn deflate_frame_decompress(
    compressed: &[u8],
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, WspError> {
    let mut dec = DeflateStreamDecoder::new();
    dec.decompress_frame(compressed, max_decoded_bytes)
}
