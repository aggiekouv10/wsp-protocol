//! Safe, zero-`unsafe` LSB-first RFC 1951 bitstream reader and writer.

use alloc::vec::Vec;

use crate::error::CompressError;

/// LSB-first bitstream writer backed by a 64-bit accumulator.
pub(crate) struct BitWriter {
    out: Vec<u8>,
    bit_buf: u64,
    bit_count: u8,
}

impl BitWriter {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    /// Returns the number of bits currently buffered (0..8).
    #[inline]
    pub(crate) fn pending_bits(&self) -> u8 {
        self.bit_count
    }

    /// Writes the lowest `nbits` (0..=32) of `val` LSB-first.
    #[inline]
    pub(crate) fn write_bits_lsb(&mut self, val: u32, nbits: u8) {
        if nbits == 0 {
            return;
        }
        self.bit_buf |= (val as u64) << self.bit_count;
        self.bit_count += nbits;
        while self.bit_count >= 8 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    /// Pads with zero bits to the next byte boundary.
    #[inline]
    pub(crate) fn align_byte(&mut self) {
        if self.bit_count > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf = 0;
            self.bit_count = 0;
        }
    }

    /// Writes one or more RFC 1951 stored (`BTYPE=00`) blocks for `data`.
    pub(crate) fn write_stored_blocks(&mut self, data: &[u8], is_final_block: bool) {
        const MAX_STORED: usize = 65_535;
        if data.is_empty() {
            self.write_bits_lsb(u32::from(is_final_block), 1);
            self.write_bits_lsb(0, 2); // BTYPE = 00
            self.align_byte();
            self.out.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
            return;
        }
        let mut offset = 0usize;
        while offset < data.len() {
            let chunk_len = (data.len() - offset).min(MAX_STORED);
            let last_chunk = offset + chunk_len == data.len();
            let bfinal = u32::from(is_final_block && last_chunk);
            self.write_bits_lsb(bfinal, 1);
            self.write_bits_lsb(0, 2); // BTYPE = 00
            self.align_byte();
            let len16 = chunk_len as u16;
            let nlen16 = !len16;
            self.out.extend_from_slice(&len16.to_le_bytes());
            self.out.extend_from_slice(&nlen16.to_le_bytes());
            self.out.extend_from_slice(&data[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }

    /// Appends a `Z_SYNC_FLUSH` empty stored block (`BFINAL=0, BTYPE=00, 00 00 FF FF`).
    pub(crate) fn finish_sync_flush(mut self) -> Vec<u8> {
        self.write_bits_lsb(0, 1); // BFINAL = 0
        self.write_bits_lsb(0, 2); // BTYPE = 00
        self.align_byte();
        self.out.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
        self.out
    }

    /// Byte-aligns and returns the finished standalone (`BFINAL=1`) stream.
    pub(crate) fn finish_final(mut self) -> Vec<u8> {
        self.align_byte();
        self.out
    }
}

/// Safe LSB-first bitstream reader backed by a 64-bit accumulator.
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    #[inline]
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    /// Refills up to 56 bits from `data` without failing on EOF.
    #[inline]
    pub(crate) fn refill(&mut self) {
        if self.bit_count <= 32 && self.data.len().saturating_sub(self.byte_pos) >= 4 {
            let p = self.byte_pos;
            let word = u32::from_le_bytes([
                self.data[p],
                self.data[p + 1],
                self.data[p + 2],
                self.data[p + 3],
            ]);
            self.bit_buf |= (word as u64) << self.bit_count;
            self.byte_pos += 4;
            self.bit_count += 32;
        }
        while self.bit_count <= 56 && self.byte_pos < self.data.len() {
            self.bit_buf |= (self.data[self.byte_pos] as u64) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
    }

    /// Ensures at least `n` bits (`n <= 32`) are available or returns `UnexpectedEof`.
    #[inline]
    fn ensure_bits(&mut self, n: u8) -> Result<(), CompressError> {
        if self.bit_count < n {
            self.refill();
            if self.bit_count < n {
                return Err(CompressError::UnexpectedEof);
            }
        }
        Ok(())
    }

    /// Refills if fewer than 16 bits are buffered and returns `(bit_buf, available_bit_count)`.
    #[inline]
    pub(crate) fn peek_available(&mut self) -> (u64, u8) {
        if self.bit_count < 16 {
            self.refill();
        }
        (self.bit_buf, self.bit_count)
    }

    /// Consumes `n` bits that the caller has already verified are available (`n <= bit_count`).
    #[inline]
    pub(crate) fn consume_bits(&mut self, n: u8) {
        self.bit_buf >>= n;
        self.bit_count -= n;
    }

    /// Reads `n` bits (`0..=32`) LSB-first.
    #[inline]
    pub(crate) fn read_bits(&mut self, n: u8) -> Result<u32, CompressError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    /// Reads a single bit LSB-first.
    #[inline]
    pub(crate) fn read_bit(&mut self) -> Result<u32, CompressError> {
        self.ensure_bits(1)?;
        let val = (self.bit_buf & 1) as u32;
        self.bit_buf >>= 1;
        self.bit_count -= 1;
        Ok(val)
    }

    #[inline]
    fn align_byte(&mut self) {
        let discard = self.bit_count & 7;
        if discard > 0 {
            self.bit_buf >>= discard;
            self.bit_count -= discard;
        }
    }

    /// Discards padding bits to the next byte boundary and returns the next `n` bytes.
    pub(crate) fn read_aligned_bytes(&mut self, n: usize) -> Result<&'a [u8], CompressError> {
        self.align_byte();
        let buffered_bytes = (self.bit_count >> 3) as usize;
        self.byte_pos = self.byte_pos.saturating_sub(buffered_bytes);
        self.bit_buf = 0;
        self.bit_count = 0;
        if self.data.len().saturating_sub(self.byte_pos) < n {
            return Err(CompressError::UnexpectedEof);
        }
        let slice = &self.data[self.byte_pos..self.byte_pos + n];
        self.byte_pos += n;
        Ok(slice)
    }

    /// Returns true if all unread bytes in `data` have been consumed.
    #[inline]
    pub(crate) fn is_byte_aligned_at_end(&self) -> bool {
        let buffered_bytes = (self.bit_count >> 3) as usize;
        self.byte_pos.saturating_sub(buffered_bytes) == self.data.len()
    }
}
