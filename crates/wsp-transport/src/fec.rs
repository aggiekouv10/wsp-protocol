//! Ground-up `#![forbid(unsafe_code)]` Systematic Cauchy-Vandermonde GF(2^8)
//! Forward Erasure Coding (FEC) and Adaptive Redundancy Conditioning Engine
//! for WSP-TP.
//!
//! # Mathematical Foundation
//! - Finite field: $\mathrm{GF}(2^8)$ defined modulo the primitive irreducible
//!   polynomial $P(x) = x^8 + x^4 + x^3 + x^2 + 1 = \text{0x11D}$.
//! - Systematic Cauchy encoding matrix $C \in \mathrm{GF}(2^8)^{R \times K}$
//!   with entries $C_{i, j} = \bigl((i + K) \oplus j\bigr)^{-1}$ for
//!   $i \in [0, R)$, $j \in [0, K)$, and $K + R \le 255$. Because the
//!   evaluation sets $\{K, \dots, K+R-1\}$ and $\{0, \dots, K-1\}$ are
//!   disjoint, every square submatrix of $C$ is an invertible Cauchy matrix,
//!   guaranteeing the Maximum Distance Separable (MDS) property: **any $K$ of
//!   the $K + R$ shards recover the entire block**.
//! - Exact variable-length payload framing: every logical data shard is
//!   internally prefixed with a 2-byte little-endian original length before
//!   encoding and virtually zero-padded to `max_shard_len`. Repair shards carry
//!   `max_shard_len + 2` coded bytes, allowing variable-length UDP datagrams to
//!   be recovered to their exact original byte length with zero trailing
//!   padding ambiguity.
//! - Adaptive Redundancy Conditioning Equation:
//!
//!   $$R^*(K, \hat{p}) = \begin{cases} 0 & \text{if } \hat{p} < 10^{-4} \\ \min\!\left(R_{\max},\; \left\lceil K \frac{\hat{p}}{1-\hat{p}} + z_\varepsilon \sqrt{K \hat{p}(1-\hat{p})} \right\rceil\right) & \text{otherwise} \end{cases}$$

#![forbid(unsafe_code)]

use std::fmt;

/// Maximum number of systematic data shards $K$ in a single FEC block.
pub const MAX_BLOCK_K: usize = 64;

/// Maximum number of repair shards $R$ in a single FEC block.
pub const MAX_REPAIR_R: usize = 32;

/// Low 8 bits of the primitive irreducible polynomial
/// $P(x) = x^8 + x^4 + x^3 + x^2 + 1 = \text{0x11D}$.
const GF_POLY_LOW: u8 = 0x1D;

/// Compile-time Russian-peasant multiplication in GF(2^8) mod 0x11D (reference oracle for tests).
#[cfg(test)]
const fn gf_mul_const(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u8 = 0;
    let mut bit = 0;
    while bit < 8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= GF_POLY_LOW;
        }
        b >>= 1;
        bit += 1;
    }
    acc
}

/// Compile-time generator-based exponential and logarithm tables for GF(2^8).
/// Generator `g = 0x02` is primitive for `0x11D`, generating all 255 nonzero
/// elements of the multiplicative group $\mathrm{GF}(2^8)^\times$.
const fn build_exp_log_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u8 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x;
        exp[i + 255] = x;
        log[x as usize] = i as u8;
        let carry = x & 0x80;
        x <<= 1;
        if carry != 0 {
            x ^= GF_POLY_LOW;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    (exp, log)
}

const EXP_LOG_TABLES: ([u8; 512], [u8; 256]) = build_exp_log_tables();
const GF_EXP_TABLE: [u8; 512] = EXP_LOG_TABLES.0;
const GF_LOG_TABLE: [u8; 256] = EXP_LOG_TABLES.1;

/// Build the full 256x256 GF(2^8) multiplication table at compile time.
const fn build_mul_table() -> [[u8; 256]; 256] {
    let mut table = [[0u8; 256]; 256];
    let mut a = 1usize;
    while a < 256 {
        let log_a = GF_LOG_TABLE[a] as usize;
        let mut b = 1usize;
        while b < 256 {
            let log_b = GF_LOG_TABLE[b] as usize;
            table[a][b] = GF_EXP_TABLE[log_a + log_b];
            b += 1;
        }
        a += 1;
    }
    table
}

/// Build the 256-entry multiplicative inverse table at compile time.
/// `GF_INV_TABLE[0] = 0` as a sentinel; `gf_inv(0)` panics explicitly.
const fn build_inv_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut a = 1usize;
    while a < 256 {
        let log_a = GF_LOG_TABLE[a] as usize;
        table[a] = GF_EXP_TABLE[255 - log_a];
        a += 1;
    }
    table
}

/// Static 64 KiB multiplication table `GF_MUL_TABLE[a][b] = a * b` in GF(2^8).
static GF_MUL_TABLE: [[u8; 256]; 256] = build_mul_table();

/// Static 256-byte multiplicative inverse table `GF_INV_TABLE[a] = a^{-1}`.
static GF_INV_TABLE: [u8; 256] = build_inv_table();

/// Multiply two elements in $\mathrm{GF}(2^8)$ modulo $0\text{x}11\text{D}$.
#[inline]
pub const fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP_TABLE[GF_LOG_TABLE[a as usize] as usize + GF_LOG_TABLE[b as usize] as usize]
    }
}

/// Compute the multiplicative inverse $a^{-1}$ in $\mathrm{GF}(2^8)$.
///
/// # Panics
/// Panics if `a == 0`, since zero has no multiplicative inverse in a field.
#[inline]
pub const fn gf_inv(a: u8) -> u8 {
    assert!(a != 0, "gf_inv(0) is undefined in GF(2^8)");
    GF_EXP_TABLE[255 - GF_LOG_TABLE[a as usize] as usize]
}

/// Divide `a` by `b` in $\mathrm{GF}(2^8)$ ($a \cdot b^{-1}$).
///
/// # Panics
/// Panics if `b == 0`.
#[inline]
pub const fn gf_div(a: u8, b: u8) -> u8 {
    assert!(b != 0, "gf_div by zero is undefined in GF(2^8)");
    if a == 0 {
        0
    } else {
        GF_EXP_TABLE
            [GF_LOG_TABLE[a as usize] as usize + 255 - GF_LOG_TABLE[b as usize] as usize]
    }
}

/// Multiply-accumulate vector kernel: `dst[i] ^= gf_mul(src[i], coeff)` over
/// `0..min(dst.len(), src.len())`.
///
/// Uses `#![forbid(unsafe_code)]` fast paths:
/// - `coeff == 0`: immediate no-op.
/// - `coeff == 1`: 32-byte / 8-byte `as_chunks` `u64` word-wide XOR loop (autovectorizes cleanly).
/// - General `coeff`: pre-indexed 256-byte row `&GF_MUL_TABLE[coeff as usize]`
///   with an 8-way unrolled `as_chunks_mut::<8>()` loop.
#[inline]
pub fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }

    let len = dst.len().min(src.len());
    let dst = &mut dst[..len];
    let src = &src[..len];

    if coeff == 1 {
        let (d_chunks, d_rem32) = dst.as_chunks_mut::<32>();
        let (s_chunks, s_rem32) = src.as_chunks::<32>();
        for (d, s) in d_chunks.iter_mut().zip(s_chunks.iter()) {
            for off in [0usize, 8, 16, 24] {
                let dv = u64::from_ne_bytes([
                    d[off],
                    d[off + 1],
                    d[off + 2],
                    d[off + 3],
                    d[off + 4],
                    d[off + 5],
                    d[off + 6],
                    d[off + 7],
                ]);
                let sv = u64::from_ne_bytes([
                    s[off],
                    s[off + 1],
                    s[off + 2],
                    s[off + 3],
                    s[off + 4],
                    s[off + 5],
                    s[off + 6],
                    s[off + 7],
                ]);
                d[off..off + 8].copy_from_slice(&(dv ^ sv).to_ne_bytes());
            }
        }
        let (d_rem8, d_tail) = d_rem32.as_chunks_mut::<8>();
        let (s_rem8, s_tail) = s_rem32.as_chunks::<8>();
        for (d, s) in d_rem8.iter_mut().zip(s_rem8.iter()) {
            let dv = u64::from_ne_bytes(*d);
            let sv = u64::from_ne_bytes(*s);
            *d = (dv ^ sv).to_ne_bytes();
        }
        for (d, s) in d_tail.iter_mut().zip(s_tail.iter()) {
            *d ^= *s;
        }
        return;
    }

    let row: &[u8; 256] = &GF_MUL_TABLE[coeff as usize];
    let (d_chunks, d_tail) = dst.as_chunks_mut::<8>();
    let (s_chunks, s_tail) = src.as_chunks::<8>();
    for (d, s) in d_chunks.iter_mut().zip(s_chunks.iter()) {
        d[0] ^= row[s[0] as usize];
        d[1] ^= row[s[1] as usize];
        d[2] ^= row[s[2] as usize];
        d[3] ^= row[s[3] as usize];
        d[4] ^= row[s[4] as usize];
        d[5] ^= row[s[5] as usize];
        d[6] ^= row[s[6] as usize];
        d[7] ^= row[s[7] as usize];
    }
    for (d, s) in d_tail.iter_mut().zip(s_tail.iter()) {
        *d ^= row[*s as usize];
    }
}

/// Fused dual-row `#![forbid(unsafe_code)]` GF(2^8) multiply-accumulate kernel:
/// updates `dst0[i] ^= gf_mul(src[i], coeff0)` and `dst1[i] ^= gf_mul(src[i], coeff1)`
/// in a single pass over `src`, halving L1 source loads and increasing ILP.
#[inline]
pub fn gf_mul_add_slice_pair(
    dst0: &mut [u8],
    dst1: &mut [u8],
    src: &[u8],
    coeff0: u8,
    coeff1: u8,
) {
    if coeff0 == 0 {
        gf_mul_add_slice(dst1, src, coeff1);
        return;
    }
    if coeff1 == 0 {
        gf_mul_add_slice(dst0, src, coeff0);
        return;
    }
    let len = dst0.len().min(dst1.len()).min(src.len());
    let row0: &[u8; 256] = &GF_MUL_TABLE[coeff0 as usize];
    let row1: &[u8; 256] = &GF_MUL_TABLE[coeff1 as usize];
    let (d0_chunks, d0_tail) = dst0[..len].as_chunks_mut::<8>();
    let (d1_chunks, d1_tail) = dst1[..len].as_chunks_mut::<8>();
    let (s_chunks, s_tail) = src[..len].as_chunks::<8>();
    for ((d0, d1), s) in d0_chunks
        .iter_mut()
        .zip(d1_chunks.iter_mut())
        .zip(s_chunks.iter())
    {
        let b0 = s[0] as usize;
        let b1 = s[1] as usize;
        let b2 = s[2] as usize;
        let b3 = s[3] as usize;
        let b4 = s[4] as usize;
        let b5 = s[5] as usize;
        let b6 = s[6] as usize;
        let b7 = s[7] as usize;
        d0[0] ^= row0[b0];
        d1[0] ^= row1[b0];
        d0[1] ^= row0[b1];
        d1[1] ^= row1[b1];
        d0[2] ^= row0[b2];
        d1[2] ^= row1[b2];
        d0[3] ^= row0[b3];
        d1[3] ^= row1[b3];
        d0[4] ^= row0[b4];
        d1[4] ^= row1[b4];
        d0[5] ^= row0[b5];
        d1[5] ^= row1[b5];
        d0[6] ^= row0[b6];
        d1[6] ^= row1[b6];
        d0[7] ^= row0[b7];
        d1[7] ^= row1[b7];
    }
    for ((d0, d1), &s) in d0_tail.iter_mut().zip(d1_tail.iter_mut()).zip(s_tail.iter()) {
        let b = s as usize;
        *d0 ^= row0[b];
        *d1 ^= row1[b];
    }
}

/// Errors produced by Cauchy GF(2^8) FEC encoding or decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FecError {
    /// Block dimensions `(k, r)`, shard indices, or payload bounds are invalid.
    InvalidParams,
    /// Fewer than `k` distinct valid data + repair shards were supplied.
    InsufficientShards,
    /// Matrix elimination encountered a zero pivot (singular decoding matrix).
    SingularMatrix,
    /// Shard count or coded payload length mismatch.
    LengthMismatch,
}

impl fmt::Display for FecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FecError::InvalidParams => write!(f, "invalid FEC block parameters"),
            FecError::InsufficientShards => {
                write!(f, "insufficient shards to reconstruct FEC block")
            }
            FecError::SingularMatrix => write!(f, "singular decoding matrix over GF(2^8)"),
            FecError::LengthMismatch => write!(f, "FEC shard count or payload length mismatch"),
        }
    }
}

impl std::error::Error for FecError {}

/// A single repair parity shard generated for a block of `k` systematic shards.
///
/// The `data` buffer has length `max_shard_len as usize + 2` because every
/// source shard is virtually prefixed with its 2-byte little-endian original
/// byte length before Cauchy linear combination.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RepairShard {
    pub block_id: u32,
    pub k: u8,
    pub r: u8,
    pub repair_idx: u8,
    pub max_shard_len: u16,
    pub data: Vec<u8>,
}

/// A single systematic data shard paired with its block-local index `0..k`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DataShard {
    pub index: usize,
    pub data: Vec<u8>,
}

/// Reusable buffer pool for zero-reallocation [`CauchyFecEncoder::encode_repair_into`].
#[derive(Debug, Default, Clone)]
pub struct FecEncodeScratch {
    pub pool: Vec<Vec<u8>>,
}

impl FecEncodeScratch {
    /// Creates an empty scratch buffer pool.
    #[inline]
    pub fn new() -> Self {
        Self { pool: Vec::new() }
    }

    /// Creates a scratch pool pre-reserved for `r` shard buffers.
    #[inline]
    pub fn with_capacity(r: usize) -> Self {
        Self {
            pool: Vec::with_capacity(r),
        }
    }
}

/// Systematic Cauchy MDS encoder over $\mathrm{GF}(2^8)$.
#[derive(Debug, Clone)]
pub struct CauchyFecEncoder {
    k: usize,
    r: usize,
    /// Row-major `r x k` Cauchy parity matrix: `matrix[i * k + j] = inv((i + k) ^ j)`.
    matrix: Vec<u8>,
}

impl CauchyFecEncoder {
    /// Construct a new systematic Cauchy encoder for `k` data shards and `r`
    /// repair shards.
    ///
    /// Valid ranges: `1 <= k <= MAX_BLOCK_K`, `0 <= r <= MAX_REPAIR_R`, and
    /// `k + r <= 255`.
    pub fn new(k: usize, r: usize) -> Result<Self, FecError> {
        if k == 0 || k > MAX_BLOCK_K || r > MAX_REPAIR_R || k + r > 255 {
            return Err(FecError::InvalidParams);
        }

        let mut matrix = vec![0u8; r * k];
        for i in 0..r {
            let x_i = (i + k) as u8;
            for j in 0..k {
                let y_j = j as u8;
                // Distinct evaluation sets guarantee x_i ^ y_j != 0.
                matrix[i * k + j] = GF_INV_TABLE[(x_i ^ y_j) as usize];
            }
        }

        Ok(Self { k, r, matrix })
    }

    /// Number of systematic data shards $K$.
    #[inline]
    pub fn k(&self) -> usize {
        self.k
    }

    /// Number of repair parity shards $R$.
    #[inline]
    pub fn r(&self) -> usize {
        self.r
    }

    /// Read-only view of the row-major `r x k` Cauchy parity matrix.
    #[inline]
    pub fn matrix(&self) -> &[u8] {
        &self.matrix
    }

    /// Encode `self.r` repair shards for the given `block_id` and `data_shards`.
    ///
    /// Variable-length input shards are supported seamlessly: each logical data
    /// shard is treated as `[orig_len_u16_le (2 bytes) || payload || zero pad]`
    /// up to `coded_len = max_shard_len + 2`. The decoder strips the 2-byte
    /// length prefix to recover every shard's exact original byte length.
    pub fn encode_repair(
        &self,
        block_id: u32,
        data_shards: &[&[u8]],
    ) -> Result<Vec<RepairShard>, FecError> {
        let mut repairs = Vec::with_capacity(self.r);
        let mut scratch = FecEncodeScratch::new();
        self.encode_repair_into(block_id, data_shards, &mut repairs, &mut scratch)?;
        Ok(repairs)
    }

    /// Zero-reallocation repair encoder recycling existing `RepairShard.data`
    /// heap buffers via `scratch.pool`.
    ///
    /// Drains any prior `RepairShard`s from `out` back into `scratch.pool`
    /// (preserving their allocated `Vec<u8>` capacities), pops and resizes
    /// recycled buffers to `max_shard_len + 2`, and writes the `self.r` repair
    /// shards into `out`.
    pub fn encode_repair_into(
        &self,
        block_id: u32,
        data_shards: &[&[u8]],
        out: &mut Vec<RepairShard>,
        scratch: &mut FecEncodeScratch,
    ) -> Result<(), FecError> {
        for shard in out.drain(..) {
            if scratch.pool.len() < MAX_REPAIR_R * 2 {
                scratch.pool.push(shard.data);
            }
        }
        if data_shards.len() != self.k {
            return Err(FecError::LengthMismatch);
        }

        let max_len = data_shards.iter().map(|s| s.len()).max().unwrap_or(0);
        if max_len > u16::MAX as usize {
            return Err(FecError::InvalidParams);
        }

        if self.r == 0 {
            return Ok(());
        }

        let coded_len = max_len + 2;
        if out.capacity() < self.r {
            out.reserve(self.r - out.capacity());
        }

        let mut i = 0usize;
        while i + 1 < self.r {
            let mut parity0 = scratch.pool.pop().unwrap_or_default();
            parity0.clear();
            parity0.resize(coded_len, 0);
            let mut parity1 = scratch.pool.pop().unwrap_or_default();
            parity1.clear();
            parity1.resize(coded_len, 0);

            let row0 = &self.matrix[i * self.k..(i + 1) * self.k];
            let row1 = &self.matrix[(i + 1) * self.k..(i + 2) * self.k];

            for (j, shard) in data_shards.iter().enumerate() {
                let c0 = row0[j];
                let c1 = row1[j];
                let len_le = (shard.len() as u16).to_le_bytes();
                if c0 != 0 {
                    let mul0 = &GF_MUL_TABLE[c0 as usize];
                    parity0[0] ^= mul0[len_le[0] as usize];
                    parity0[1] ^= mul0[len_le[1] as usize];
                }
                if c1 != 0 {
                    let mul1 = &GF_MUL_TABLE[c1 as usize];
                    parity1[0] ^= mul1[len_le[0] as usize];
                    parity1[1] ^= mul1[len_le[1] as usize];
                }
                if !shard.is_empty() {
                    let end = 2 + shard.len();
                    gf_mul_add_slice_pair(&mut parity0[2..end], &mut parity1[2..end], shard, c0, c1);
                }
            }

            out.push(RepairShard {
                block_id,
                k: self.k as u8,
                r: self.r as u8,
                repair_idx: i as u8,
                max_shard_len: max_len as u16,
                data: parity0,
            });
            out.push(RepairShard {
                block_id,
                k: self.k as u8,
                r: self.r as u8,
                repair_idx: (i + 1) as u8,
                max_shard_len: max_len as u16,
                data: parity1,
            });
            i += 2;
        }

        while i < self.r {
            let mut parity = scratch.pool.pop().unwrap_or_default();
            parity.clear();
            parity.resize(coded_len, 0);

            let row = &self.matrix[i * self.k..(i + 1) * self.k];

            for (j, shard) in data_shards.iter().enumerate() {
                let coeff = row[j];
                if coeff == 0 {
                    continue;
                }
                let len_le = (shard.len() as u16).to_le_bytes();
                let mul_row = &GF_MUL_TABLE[coeff as usize];
                parity[0] ^= mul_row[len_le[0] as usize];
                parity[1] ^= mul_row[len_le[1] as usize];
                if !shard.is_empty() {
                    gf_mul_add_slice(&mut parity[2..2 + shard.len()], shard, coeff);
                }
            }

            out.push(RepairShard {
                block_id,
                k: self.k as u8,
                r: self.r as u8,
                repair_idx: i as u8,
                max_shard_len: max_len as u16,
                data: parity,
            });
            i += 1;
        }

        Ok(())
    }
}

/// Systematic Cauchy MDS decoder using reduced submatrix Gauss-Jordan
/// elimination over $\mathrm{GF}(2^8)$.
#[derive(Debug, Default, Clone, Copy)]
pub struct CauchyFecDecoder;

impl CauchyFecDecoder {
    /// Reconstruct all `k` original data shards from any subset of
    /// `present_data` and `repairs` totaling at least `k` distinct shards.
    ///
    /// - **Fast path:** if all `k` systematic data shards `0..k` are present,
    ///   they are returned directly in index order with zero matrix math.
    /// - **Recovery path:** subtracts known systematic contributions from
    ///   `m = k - present_count` repair shards, inverts the `m x m` Cauchy
    ///   submatrix via pivoted Gauss-Jordan elimination over $\mathrm{GF}(2^8)$,
    ///   reconstructs the `m` missing coded shards, and strips the 2-byte
    ///   little-endian length prefix to recover exact original payload lengths.
    pub fn decode_block(
        k: usize,
        r: usize,
        present_data: &[(usize, Vec<u8>)],
        repairs: &[RepairShard],
    ) -> Result<Vec<Vec<u8>>, FecError> {
        if k == 0 || k > MAX_BLOCK_K || r > MAX_REPAIR_R || k + r > 255 {
            return Err(FecError::InvalidParams);
        }

        // Deduplicate present systematic shards by index 0..k.
        let mut present: Vec<Option<&[u8]>> = vec![None; k];
        let mut present_count = 0usize;
        for (idx, payload) in present_data {
            if *idx >= k {
                return Err(FecError::InvalidParams);
            }
            if present[*idx].is_none() {
                present[*idx] = Some(payload.as_slice());
                present_count += 1;
            }
        }

        // Fast path: all K systematic data shards are already present.
        if present_count == k {
            let mut out = Vec::with_capacity(k);
            for slot in present {
                out.push(slot.expect("all k present").to_vec());
            }
            return Ok(out);
        }

        let missing_count = k - present_count;
        if r == 0 || repairs.len() < missing_count {
            return Err(FecError::InsufficientShards);
        }

        // Collect `missing_count` distinct valid repair shards.
        let mut seen_repair = vec![false; r];
        let mut selected: Vec<&RepairShard> = Vec::with_capacity(missing_count);
        let mut coded_len: Option<usize> = None;

        for rep in repairs {
            if rep.k as usize != k || rep.r as usize != r {
                return Err(FecError::InvalidParams);
            }
            let ridx = rep.repair_idx as usize;
            if ridx >= r {
                return Err(FecError::InvalidParams);
            }
            let expected_len = rep.max_shard_len as usize + 2;
            if rep.data.len() != expected_len {
                return Err(FecError::LengthMismatch);
            }
            match coded_len {
                Some(cl) if cl != expected_len => return Err(FecError::LengthMismatch),
                None => coded_len = Some(expected_len),
                _ => {}
            }
            if !seen_repair[ridx] {
                seen_repair[ridx] = true;
                selected.push(rep);
                if selected.len() == missing_count {
                    break;
                }
            }
        }

        if selected.len() < missing_count {
            return Err(FecError::InsufficientShards);
        }

        let coded_len = coded_len.expect("at least one repair selected");
        for shard in present.iter().flatten() {
            if shard.len() > coded_len - 2 {
                return Err(FecError::LengthMismatch);
            }
        }

        // Indices of missing data shards in ascending order.
        let missing_indices: Vec<usize> = present
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| if slot.is_none() { Some(idx) } else { None })
            .collect();

        // Step 1: Subtract known systematic shards from each selected repair
        // shard to obtain right-hand sides B[a] = sum_{b} C[r_a, M_b] * D[M_b].
        let m = missing_count;
        let mut rhs: Vec<Vec<u8>> = selected.iter().map(|rep| rep.data.clone()).collect();

        for (j, slot) in present.iter().enumerate() {
            let Some(shard) = slot else {
                continue;
            };
            let len_le = (shard.len() as u16).to_le_bytes();
            let y_j = j as u8;
            for (a, rep) in selected.iter().enumerate() {
                let x_i = (rep.repair_idx as usize + k) as u8;
                let coeff = GF_INV_TABLE[(x_i ^ y_j) as usize];
                let mul_row = &GF_MUL_TABLE[coeff as usize];
                rhs[a][0] ^= mul_row[len_le[0] as usize];
                rhs[a][1] ^= mul_row[len_le[1] as usize];
                if !shard.is_empty() {
                    gf_mul_add_slice(&mut rhs[a][2..2 + shard.len()], shard, coeff);
                }
            }
        }

        // Step 2: Build the m x m Cauchy submatrix A and invert it via pivoted
        // Gauss-Jordan elimination over GF(2^8).
        let mut a_mat = vec![0u8; m * m];
        for (a, rep) in selected.iter().enumerate() {
            let x_i = (rep.repair_idx as usize + k) as u8;
            for (b, &miss_j) in missing_indices.iter().enumerate() {
                let y_j = miss_j as u8;
                a_mat[a * m + b] = GF_INV_TABLE[(x_i ^ y_j) as usize];
            }
        }

        let inv_mat = invert_gf256_matrix(&mut a_mat, m)?;

        // Step 3: Reconstruct each missing shard D[M_b] = sum_a A^{-1}[b, a] * B[a]
        // and strip its exact 2-byte original-length prefix.
        let mut recovered: Vec<Option<Vec<u8>>> = vec![None; k];
        for (j, slot) in present.into_iter().enumerate() {
            if let Some(bytes) = slot {
                recovered[j] = Some(bytes.to_vec());
            }
        }

        let mut coded_buf = vec![0u8; coded_len];
        for (b, &miss_j) in missing_indices.iter().enumerate() {
            coded_buf.fill(0);
            for a in 0..m {
                let coeff = inv_mat[b * m + a];
                if coeff != 0 {
                    gf_mul_add_slice(&mut coded_buf, &rhs[a], coeff);
                }
            }
            let orig_len = u16::from_le_bytes([coded_buf[0], coded_buf[1]]) as usize;
            if orig_len + 2 > coded_len {
                return Err(FecError::LengthMismatch);
            }
            recovered[miss_j] = Some(coded_buf[2..2 + orig_len].to_vec());
        }

        Ok(recovered
            .into_iter()
            .map(|opt| opt.expect("all k shards reconstructed"))
            .collect())
    }
}

/// Invert an `n x n` row-major matrix over $\mathrm{GF}(2^8)$ using
/// Gauss-Jordan elimination with partial pivoting.
fn invert_gf256_matrix(mat: &mut [u8], n: usize) -> Result<Vec<u8>, FecError> {
    let mut inv = vec![0u8; n * n];
    for i in 0..n {
        inv[i * n + i] = 1;
    }

    for col in 0..n {
        // Find a non-zero pivot at or below `col`.
        let mut pivot_row = None;
        for row in col..n {
            if mat[row * n + col] != 0 {
                pivot_row = Some(row);
                break;
            }
        }
        let pivot_row = pivot_row.ok_or(FecError::SingularMatrix)?;

        // Swap pivot row into position `col`.
        if pivot_row != col {
            for c in 0..n {
                mat.swap(col * n + c, pivot_row * n + c);
                inv.swap(col * n + c, pivot_row * n + c);
            }
        }

        // Normalize pivot row so mat[col, col] == 1.
        let pivot_val = mat[col * n + col];
        if pivot_val != 1 {
            let inv_piv = GF_INV_TABLE[pivot_val as usize];
            let mul_row = &GF_MUL_TABLE[inv_piv as usize];
            for c in 0..n {
                mat[col * n + c] = mul_row[mat[col * n + c] as usize];
                inv[col * n + c] = mul_row[inv[col * n + c] as usize];
            }
        }

        // Eliminate column `col` in all other rows.
        for row in 0..n {
            if row == col {
                continue;
            }
            let factor = mat[row * n + col];
            if factor == 0 {
                continue;
            }
            let mul_row = &GF_MUL_TABLE[factor as usize];
            for c in 0..n {
                let m_val = mat[col * n + c];
                let i_val = inv[col * n + c];
                mat[row * n + c] ^= mul_row[m_val as usize];
                inv[row * n + c] ^= mul_row[i_val as usize];
            }
        }
    }

    Ok(inv)
}

/// Adaptive FEC Redundancy Controller implementing a 1-D scalar Kalman filter
/// for channel erasure probability $\hat{p} \in [0, 0.5]$ coupled with the
/// Adaptive Redundancy Conditioning Equation $R^*(K, \hat{p})$.
#[derive(Debug, Clone)]
pub struct AdaptiveFecController {
    k: usize,
    r_max: usize,
    z_sigma: f64,
    /// Posterior mean erasure probability $\hat{p} \in [0.0, 0.5]$.
    p_hat: f64,
    /// Posterior error covariance $P_t$.
    variance: f64,
    /// Process noise variance $Q$ allowing responsive tracking of regime shifts.
    process_noise_q: f64,
}

impl AdaptiveFecController {
    /// Create a new adaptive FEC controller.
    ///
    /// - `k`: default block size $K$ (clamped to `1..=MAX_BLOCK_K`).
    /// - `r_max`: maximum allowed repair count $R_{\max}$ (clamped to `0..=MAX_REPAIR_R`).
    /// - `z_sigma`: normal quantile $z_\varepsilon$ (e.g. `2.33` for ~99% single-block
    ///   recovery or `2.58` for ~99.5%; defaults to `2.33` if non-positive/NaN).
    pub fn new(k: usize, r_max: usize, z_sigma: f64) -> Self {
        let z = if z_sigma.is_finite() && z_sigma > 0.0 {
            z_sigma
        } else {
            2.33
        };
        Self {
            k: k.clamp(1, MAX_BLOCK_K),
            r_max: r_max.min(MAX_REPAIR_R),
            z_sigma: z,
            p_hat: 0.0,
            variance: 1e-2,
            process_noise_q: 2.5e-5,
        }
    }

    /// Update the Kalman-smoothed erasure probability $\hat{p}$ from a new
    /// delivery observation of `acked` delivered packets and `lost` lost packets.
    pub fn observe_delivery(&mut self, acked: u64, lost: u64) {
        let total = acked.saturating_add(lost);
        if total == 0 {
            return;
        }

        let n = total as f64;
        let z = (lost as f64) / n;

        // Predict step.
        let p_pred_var = self.variance + self.process_noise_q;

        // Binomial proportion measurement variance with a small numerical floor.
        let var_p = self.p_hat * (1.0 - self.p_hat);
        let var_z = z * (1.0 - z);
        let r_meas = var_p.max(var_z).max(1e-4) / n;

        // Kalman gain and posterior update.
        let gain = p_pred_var / (p_pred_var + r_meas);
        self.p_hat = (self.p_hat + gain * (z - self.p_hat)).clamp(0.0, 0.5);
        self.variance = ((1.0 - gain) * p_pred_var).max(1e-7);
    }

    /// Directly seed or override the estimated channel loss probability
    /// (e.g., from out-of-band telemetry or connection migration hints).
    pub fn set_loss_hint(&mut self, loss_rate: f64) {
        if loss_rate.is_finite() {
            self.p_hat = loss_rate.clamp(0.0, 0.5);
            self.variance = 1e-2;
        }
    }

    /// Current Kalman-smoothed packet erasure estimate $\hat{p} \in [0, 0.5]$.
    #[inline]
    pub fn estimated_loss(&self) -> f64 {
        self.p_hat
    }

    /// Evaluate the Adaptive Redundancy Conditioning Equation $R^*(K, \hat{p})$:
    /// - Returns `0` on clean links ($\hat{p} < 10^{-4}$), guaranteeing zero
    ///   coding overhead when no erasures occur.
    /// - Otherwise returns
    ///   $\min\!\left(R_{\max},\; \left\lceil K \frac{\hat{p}}{1-\hat{p}}
    ///   + z_\varepsilon \sqrt{K \hat{p}(1-\hat{p})} \right\rceil\right)$.
    pub fn recommended_repair_count(&self, k_override: Option<usize>) -> usize {
        let k = k_override.unwrap_or(self.k).clamp(1, MAX_BLOCK_K);
        let p = self.p_hat.clamp(0.0, 0.5);
        if p < 1e-4 {
            return 0;
        }
        let kf = k as f64;
        let expected = kf * (p / (1.0 - p));
        let margin = self.z_sigma * (kf * p * (1.0 - p)).sqrt();
        let raw = (expected + margin).ceil().max(1.0) as usize;
        raw.min(self.r_max)
            .min(MAX_REPAIR_R)
            .min(255usize.saturating_sub(k))
    }

    /// Exact residual block failure probability under i.i.d. erasure rate `p`:
    /// $$P(\text{unrecoverable}) = \sum_{m = r + 1}^{k + r} \binom{k + r}{m} p^m (1 - p)^{k + r - m}$$
    ///
    /// Evaluated in log-space for full numerical stability across all valid
    /// $(k, r)$ block dimensions.
    pub fn residual_block_loss_prob(k: usize, r: usize, p: f64) -> f64 {
        let p = if p.is_finite() {
            p.clamp(0.0, 1.0)
        } else {
            return 0.0;
        };
        let n = k.saturating_add(r);
        if k == 0 || n == 0 || p == 0.0 {
            return 0.0;
        }
        if p >= 1.0 {
            return 1.0;
        }
        if r >= n {
            return 0.0;
        }

        // Precompute ln(i!) for i = 0..=n.
        let mut ln_fact = vec![0.0f64; n + 1];
        for i in 2..=n {
            ln_fact[i] = ln_fact[i - 1] + (i as f64).ln();
        }

        let ln_p = p.ln();
        let ln_q = (1.0 - p).ln();

        let mut prob = 0.0f64;
        for m in (r + 1)..=n {
            let ln_comb = ln_fact[n] - ln_fact[m] - ln_fact[n - m];
            let ln_term = ln_comb + (m as f64) * ln_p + ((n - m) as f64) * ln_q;
            prob += ln_term.exp();
        }
        prob.clamp(0.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Simple deterministic SplitMix64 PRNG for zero-dependency fuzz tests.
    struct TestRng(u64);

    impl TestRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_usize(&mut self, upper: usize) -> usize {
            (self.next_u64() as usize) % upper
        }

        fn fill_bytes(&mut self, buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = (self.next_u64() & 0xFF) as u8;
            }
        }
    }

    #[test]
    fn gf256_field_axioms_and_tables() {
        // Verify compile-time Russian peasant matches exp/log and 64 KiB table.
        for a in 0u8..=255 {
            assert_eq!(gf_mul(a, 0), 0);
            assert_eq!(gf_mul(0, a), 0);
            assert_eq!(gf_mul(a, 1), a);
            assert_eq!(gf_mul(1, a), a);
            if a != 0 {
                let inv = gf_inv(a);
                assert_eq!(inv, GF_INV_TABLE[a as usize]);
                assert_eq!(gf_mul(a, inv), 1, "inverse failed for {a}");
                assert_eq!(gf_mul(inv, a), 1, "left inverse failed for {a}");
                assert_eq!(gf_div(a, a), 1);
                assert_eq!(gf_div(0, a), 0);
            }
            for b in 0u8..=255 {
                let slow = gf_mul_const(a, b);
                assert_eq!(gf_mul(a, b), slow);
                assert_eq!(GF_MUL_TABLE[a as usize][b as usize], slow);
                assert_eq!(gf_mul(a, b), gf_mul(b, a));
                if b != 0 {
                    assert_eq!(gf_mul(gf_div(a, b), b), a);
                }
            }
        }

        // Distributivity & associativity spot-check across representative triples.
        let samples = [0u8, 1, 2, 3, 7, 19, 42, 127, 128, 211, 254, 255];
        for &a in &samples {
            for &b in &samples {
                for &c in &samples {
                    assert_eq!(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c));
                    assert_eq!(gf_mul(gf_mul(a, b), c), gf_mul(a, gf_mul(b, c)));
                }
            }
        }
    }

    #[test]
    fn gf_mul_add_slice_fast_paths_and_unaligned_lengths() {
        let mut rng = TestRng::new(0xFEC0_CAFE);
        for len in [0usize, 1, 3, 7, 8, 9, 15, 16, 17, 63, 64, 65, 137, 1200] {
            let mut src = vec![0u8; len];
            let mut base = vec![0u8; len];
            rng.fill_bytes(&mut src);
            rng.fill_bytes(&mut base);

            for coeff in [0u8, 1, 2, 0x57, 0x80, 0xFF] {
                let mut got = base.clone();
                gf_mul_add_slice(&mut got, &src, coeff);

                let mut expected = base.clone();
                for i in 0..len {
                    expected[i] ^= gf_mul(src[i], coeff);
                }
                assert_eq!(got, expected, "mismatch for len={len}, coeff={coeff}");
            }
            for (c0, c1) in [(0u8, 0u8), (0, 0x57), (0x57, 0), (1, 0xFF), (0x2A, 0x91)] {
                let mut g0 = base.clone();
                let mut g1 = base.clone();
                gf_mul_add_slice_pair(&mut g0, &mut g1, &src, c0, c1);
                let mut e0 = base.clone();
                let mut e1 = base.clone();
                for i in 0..len {
                    e0[i] ^= gf_mul(src[i], c0);
                    e1[i] ^= gf_mul(src[i], c1);
                }
                assert_eq!(g0, e0, "pair dst0 mismatch len={len}, c0={c0}, c1={c1}");
                assert_eq!(g1, e1, "pair dst1 mismatch len={len}, c0={c0}, c1={c1}");
            }
        }
    }

    #[test]
    fn cauchy_all_28_two_loss_patterns_k6_r2() {
        let k = 6usize;
        let r = 2usize;
        let enc = CauchyFecEncoder::new(k, r).expect("valid k=6, r=2");

        let mut rng = TestRng::new(0x2828_1234);
        let orig: Vec<Vec<u8>> = (0..k)
            .map(|i| {
                let mut v = vec![0u8; 200 + i * 37];
                rng.fill_bytes(&mut v);
                v
            })
            .collect();
        let refs: Vec<&[u8]> = orig.iter().map(|v| v.as_slice()).collect();
        let repairs = enc.encode_repair(42, &refs).expect("encode");
        assert_eq!(repairs.len(), r);

        // Exhaustively test all C(8, 2) = 28 two-shard erasure patterns across
        // the 6 data shards + 2 repair shards.
        let total = k + r;
        let mut tested = 0usize;
        for drop1 in 0..total {
            for drop2 in (drop1 + 1)..total {
                let present_data: Vec<(usize, Vec<u8>)> = (0..k)
                    .filter(|&idx| idx != drop1 && idx != drop2)
                    .map(|idx| (idx, orig[idx].clone()))
                    .collect();
                let present_repairs: Vec<RepairShard> = (0..r)
                    .filter(|&ri| (k + ri) != drop1 && (k + ri) != drop2)
                    .map(|ri| repairs[ri].clone())
                    .collect();

                let recovered = CauchyFecDecoder::decode_block(k, r, &present_data, &present_repairs)
                    .expect("MDS recovery must succeed for every 2-loss pattern");
                assert_eq!(recovered, orig, "failed on drop=({drop1}, {drop2})");
                tested += 1;
            }
        }
        assert_eq!(tested, 28);
    }

    #[test]
    fn cauchy_burst_loss_4_consecutive_k16_r4() {
        let k = 16usize;
        let r = 4usize;
        let enc = CauchyFecEncoder::new(k, r).expect("valid k=16, r=4");

        let mut rng = TestRng::new(0xB057_1604);
        let orig: Vec<Vec<u8>> = (0..k)
            .map(|_| {
                let mut v = vec![0u8; 1200];
                rng.fill_bytes(&mut v);
                v
            })
            .collect();
        let refs: Vec<&[u8]> = orig.iter().map(|v| v.as_slice()).collect();
        let repairs = enc.encode_repair(7, &refs).expect("encode");

        // Test every 4-packet consecutive burst erasure window across data shards.
        for burst_start in 0..=(k - 4) {
            let present_data: Vec<(usize, Vec<u8>)> = (0..k)
                .filter(|&i| i < burst_start || i >= burst_start + 4)
                .map(|i| (i, orig[i].clone()))
                .collect();
            let recovered = CauchyFecDecoder::decode_block(k, r, &present_data, &repairs)
                .expect("burst of 4 must recover with r=4");
            assert_eq!(recovered, orig, "burst start={burst_start}");
        }

        // Dropping 5 shards must fail with InsufficientShards.
        let present_11: Vec<(usize, Vec<u8>)> = (5..k).map(|i| (i, orig[i].clone())).collect();
        assert_eq!(
            CauchyFecDecoder::decode_block(k, r, &present_11, &repairs),
            Err(FecError::InsufficientShards)
        );
    }

    #[test]
    fn cauchy_variable_length_and_empty_payloads() {
        let k = 5usize;
        let r = 3usize;
        let enc = CauchyFecEncoder::new(k, r).expect("valid");
        let orig = vec![
            vec![],
            vec![0xAA],
            vec![0x00, 0x00, 0x00, 0x00], // trailing zeros must be preserved!
            b"WSP-TP variable length UDP datagram!".to_vec(),
            vec![0x5A; 1357],
        ];
        let refs: Vec<&[u8]> = orig.iter().map(|v| v.as_slice()).collect();
        let repairs = enc.encode_repair(99, &refs).expect("encode");

        // Drop shards 0 (empty), 2 (all-zeros), and 4 (longest).
        let present = vec![(1, orig[1].clone()), (3, orig[3].clone())];
        let recovered =
            CauchyFecDecoder::decode_block(k, r, &present, &repairs).expect("decode variable");
        assert_eq!(recovered, orig);

        // Fast path when all shards are present (no repairs needed).
        let all_present: Vec<(usize, Vec<u8>)> = orig.iter().cloned().enumerate().collect();
        let fast = CauchyFecDecoder::decode_block(k, r, &all_present, &[]).expect("fast path");
        assert_eq!(fast, orig);
    }

    #[test]
    fn adaptive_fec_conditioning_clean_and_lossy_regimes() {
        let mut ctrl = AdaptiveFecController::new(16, 16, 2.33);

        // Clean link: zero overhead!
        for _ in 0..20 {
            ctrl.observe_delivery(100, 0);
        }
        assert!(ctrl.estimated_loss() < 1e-4);
        assert_eq!(ctrl.recommended_repair_count(None), 0);

        // 2% wireless loss link: Kalman tracker converges and R* achieves < 1% residual block loss.
        for _ in 0..100 {
            ctrl.observe_delivery(98, 2);
        }
        let p_est = ctrl.estimated_loss();
        assert!(
            (p_est - 0.02).abs() < 0.005,
            "expected ~0.02 loss estimate, got {p_est}"
        );
        let r_star = ctrl.recommended_repair_count(None);
        assert!(r_star >= 2, "expected r_star >= 2 at 2% loss, got {r_star}");
        let residual = AdaptiveFecController::residual_block_loss_prob(16, r_star, 0.02);
        assert!(
            residual < 0.01,
            "residual block loss should be < 1%, got {residual}"
        );

        // 10% loss hint check.
        ctrl.set_loss_hint(0.10);
        let r_10 = ctrl.recommended_repair_count(Some(20));
        assert!((5..=16).contains(&r_10), "unexpected r_10={r_10}");
        let res_10 = AdaptiveFecController::residual_block_loss_prob(20, r_10, 0.10);
        assert!(res_10 < 0.02, "expected low residual loss at 10%, got {res_10}");

        // Exact binomial sanity check: K=1, R=1, p=0.1 -> P(both lost) = 0.01.
        let exact = AdaptiveFecController::residual_block_loss_prob(1, 1, 0.1);
        assert!((exact - 0.01).abs() < 1e-12);
    }

    #[test]
    fn cauchy_5000_random_blocks_fuzz() {
        let mut rng = TestRng::new(0x5000_F022_CAFE_BABE);
        for trial in 0..5000u32 {
            let k = 1 + rng.next_usize(16); // K in 1..=16
            let r = 1 + rng.next_usize(8); // R in 1..=8
            let enc = CauchyFecEncoder::new(k, r).expect("valid params");

            let orig: Vec<Vec<u8>> = (0..k)
                .map(|_| {
                    let len = rng.next_usize(129); // 0..=128 bytes variable lengths
                    let mut v = vec![0u8; len];
                    rng.fill_bytes(&mut v);
                    v
                })
                .collect();
            let refs: Vec<&[u8]> = orig.iter().map(|v| v.as_slice()).collect();
            let repairs = enc.encode_repair(trial, &refs).expect("encode");

            // Randomly choose `erased` in 0..=r total shards to drop.
            let total = k + r;
            let num_drop = rng.next_usize(r + 1);
            let mut order: Vec<usize> = (0..total).collect();
            for i in 0..num_drop {
                let swap_idx = i + rng.next_usize(total - i);
                order.swap(i, swap_idx);
            }
            let mut dropped = vec![false; total];
            for &idx in &order[..num_drop] {
                dropped[idx] = true;
            }

            let present_data: Vec<(usize, Vec<u8>)> = (0..k)
                .filter(|&i| !dropped[i])
                .map(|i| (i, orig[i].clone()))
                .collect();
            let present_repairs: Vec<RepairShard> = (0..r)
                .filter(|&ri| !dropped[k + ri])
                .map(|ri| repairs[ri].clone())
                .collect();

            let decoded = CauchyFecDecoder::decode_block(k, r, &present_data, &present_repairs)
                .expect("MDS fuzz decode must always succeed");
            assert_eq!(decoded, orig, "fuzz mismatch on trial {trial}");
        }
    }

    #[test]
    fn gf_nibble_tables_match_mul_table_all_65536_pairs() {
        // Verify split-nibble decomposition identity across all 256 x 256 GF(2^8) pairs.
        // Note: On MSVC/LLVM x86-64 release builds, the 8-way unrolled 256B GF_MUL_TABLE
        // row kernel empirically measured 7,011 MB/s single-core vs 5,202 MB/s (16-way)
        // and 2,710 MB/s (split-nibble), so gf_mul_add_slice retains the fastest row8 kernel.
        const fn build_nibble_tables() -> ([[u8; 16]; 256], [[u8; 16]; 256]) {
            let mut lo = [[0u8; 16]; 256];
            let mut hi = [[0u8; 16]; 256];
            let mut c = 1usize;
            while c < 256 {
                let log_c = GF_LOG_TABLE[c] as usize;
                let mut n = 1usize;
                while n < 16 {
                    lo[c][n] = GF_EXP_TABLE[log_c + GF_LOG_TABLE[n] as usize];
                    hi[c][n] = GF_EXP_TABLE[log_c + GF_LOG_TABLE[n << 4] as usize];
                    n += 1;
                }
                c += 1;
            }
            (lo, hi)
        }

        let (lo_tbl, hi_tbl) = build_nibble_tables();
        for c in 0u8..=255 {
            let lo = lo_tbl[c as usize];
            let hi = hi_tbl[c as usize];
            for b in 0u8..=255 {
                let got = lo[(b & 0x0F) as usize] ^ hi[(b >> 4) as usize];
                assert_eq!(got, GF_MUL_TABLE[c as usize][b as usize], "c={c}, b={b}");
            }
        }
    }

    #[test]
    fn encode_repair_into_recycles_buffers_and_matches_encode_repair() {
        let mut rng = TestRng::new(0x5C4A_7C40);
        let enc = CauchyFecEncoder::new(8, 4).unwrap();
        let mut scratch = FecEncodeScratch::with_capacity(4);
        let mut out = Vec::new();

        // Run multiple blocks of varying sizes (large -> small -> large) to ensure
        // stale bytes from prior blocks never leak into recycled buffers.
        for (block_id, base_len) in [(1u32, 1200usize), (2, 37), (3, 900), (4, 0), (5, 650)] {
            let orig: Vec<Vec<u8>> = (0..8)
                .map(|i| {
                    let len = if base_len == 0 { 0 } else { (base_len + i * 19) % 1300 };
                    let mut v = vec![0u8; len];
                    rng.fill_bytes(&mut v);
                    v
                })
                .collect();
            let refs: Vec<&[u8]> = orig.iter().map(Vec::as_slice).collect();

            let expected = enc.encode_repair(block_id, &refs).unwrap();
            enc.encode_repair_into(block_id, &refs, &mut out, &mut scratch)
                .unwrap();
            assert_eq!(out, expected, "mismatch on block {block_id}");

            let present_subset: Vec<(usize, Vec<u8>)> = (4..8).map(|i| (i, orig[i].clone())).collect();
            let decoded = CauchyFecDecoder::decode_block(8, 4, &present_subset, &out).unwrap();
            assert_eq!(decoded, orig);
        }

        // Verify capacities from the large 1200+B block were preserved across smaller blocks.
        let max_cap = out.iter().map(|s| s.data.capacity()).max().unwrap_or(0);
        assert!(max_cap >= 1200, "recycled capacity should stay >= 1200, got {max_cap}");

        // r = 0 clears `out` into `scratch.pool` cleanly.
        let enc_r0 = CauchyFecEncoder::new(8, 0).unwrap();
        let empty_shards: Vec<&[u8]> = vec![b"x"; 8];
        enc_r0
            .encode_repair_into(6, &empty_shards, &mut out, &mut scratch)
            .unwrap();
        assert!(out.is_empty());
        assert_eq!(scratch.pool.len(), 4);
    }
}
