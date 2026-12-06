//! RFC 1951 static constants and O(1) lookup tables.

/// Sliding window size mandated by RFC 1951 (32 KiB).
pub const WINDOW_SIZE: usize = 32_768;
pub(crate) const WINDOW_MASK: usize = WINDOW_SIZE - 1;
/// Maximum distance in the 32 KiB ring buffer (32,767 avoids ring overwrite collision on k=0).
pub(crate) const MAX_DIST: usize = WINDOW_SIZE - 1;

pub(crate) const MIN_MATCH: usize = 3;
pub(crate) const MAX_MATCH: usize = 258;

pub(crate) const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

pub(crate) const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

pub(crate) const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

pub(crate) const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

pub(crate) const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Reverses the bottom `nbits` of `code` (used to convert MSB-first canonical Huffman codes
/// into LSB-first bitstream order).
#[inline]
pub(crate) const fn reverse_bits_u16(code: u16, nbits: u8) -> u16 {
    if nbits == 0 {
        0
    } else {
        code.reverse_bits() >> (16 - nbits)
    }
}

/// Precomputed length-index table for `len` in `0..=258` (entries `0..3` unused).
const LEN_CODE_IDX: [u8; 259] = {
    let mut table = [0u8; 259];
    let mut len = 3usize;
    while len <= 258 {
        let mut idx = 28usize;
        while idx > 0 {
            if len >= LEN_BASE[idx] as usize {
                break;
            }
            idx -= 1;
        }
        table[len] = idx as u8;
        len += 1;
    }
    table
};

/// Precomputed distance-code table for `dist - 1` in `0..256` (distances `1..=256`).
const DIST_CODE_SMALL: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut d = 1usize;
    while d <= 256 {
        let mut idx = 29usize;
        while idx > 0 {
            if d >= DIST_BASE[idx] as usize {
                break;
            }
            idx -= 1;
        }
        table[d - 1] = idx as u8;
        d += 1;
    }
    table
};

/// Precomputed distance-code table for `(dist - 1) >> 7` in `0..256` (distances `257..=32768`).
const DIST_CODE_LARGE: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut slot = 0usize;
    while slot < 256 {
        let d = (slot << 7) + 1;
        let mut idx = 29usize;
        while idx > 0 {
            if d >= DIST_BASE[idx] as usize {
                break;
            }
            idx -= 1;
        }
        table[slot] = idx as u8;
        slot += 1;
    }
    table
};

/// Precomputed LSB-reversed Fixed Huffman codes for literal/length symbols `0..=287`: `(code, nbits)`.
pub(crate) const FIXED_LIT_TABLE: [(u16, u8); 288] = {
    let mut table = [(0u16, 0u8); 288];
    let mut sym = 0usize;
    while sym < 288 {
        let (code, bits) = if sym <= 143 {
            (0x30 + sym as u16, 8u8)
        } else if sym <= 255 {
            (0x190 + (sym - 144) as u16, 9u8)
        } else if sym <= 279 {
            ((sym - 256) as u16, 7u8)
        } else {
            (0xC0 + (sym - 280) as u16, 8u8)
        };
        table[sym] = (reverse_bits_u16(code, bits), bits);
        sym += 1;
    }
    table
};

/// Precomputed LSB-reversed Fixed Huffman 5-bit codes for distance symbols `0..=29`.
pub(crate) const FIXED_DIST_TABLE: [u16; 30] = {
    let mut table = [0u16; 30];
    let mut d = 0usize;
    while d < 30 {
        table[d] = reverse_bits_u16(d as u16, 5);
        d += 1;
    }
    table
};

/// O(1) lookup of `(length_symbol, extra_value, extra_bits)` for `len` in `3..=258`.
#[inline]
pub(crate) fn length_code_and_extra(len: usize) -> (u16, u32, u8) {
    let clamped = len.clamp(MIN_MATCH, MAX_MATCH);
    let idx = LEN_CODE_IDX[clamped] as usize;
    (
        257 + idx as u16,
        (clamped - LEN_BASE[idx] as usize) as u32,
        LEN_EXTRA[idx],
    )
}

/// O(1) lookup of `(distance_symbol, extra_value, extra_bits)` for `dist` in `1..=32768`.
#[inline]
pub(crate) fn dist_code_and_extra(dist: usize) -> (u16, u32, u8) {
    let clamped = dist.clamp(1, WINDOW_SIZE);
    let idx = if clamped <= 256 {
        DIST_CODE_SMALL[clamped - 1] as usize
    } else {
        DIST_CODE_LARGE[(clamped - 1) >> 7] as usize
    };
    (
        idx as u16,
        (clamped - DIST_BASE[idx] as usize) as u32,
        DIST_EXTRA[idx],
    )
}
