//! AI-IDE & Transport Frontier Breakthroughs for WSP-TP (`#![forbid(unsafe_code)]`).
//!
//! This module implements four self-contained, production-grade breakthroughs in
//! 100% safe Rust with zero additional dependencies:
//!
//! 10. **Gear-Hash Content-Defined Chunking + Session KV-Block Wire Cache +
//!     `LzRansSuperCodec` Diffs (`ContextMerkleDeltaCodec`,
//!     `ContextMerkleDeltaSender`, `ContextMerkleDeltaReceiver`)**:
//!     Eliminates multi-turn AI-IDE context re-transmission bloat (32–256 KiB of
//!     open files + AST context sent every turn) via shift-resilient Gear-hash CDC
//!     chunks (`256 B` min, `1024 B` target via mask `0x3FF`, `4096 B` max),
//!     8-byte SHA-256 `BlockId`s, lockstep bounded LRU wire caching (`9 B` hits),
//!     and `LzRansSuperCodec` compressed misses with atomic fail-closed decoding.
//!
//! 11. **Generation-Monotonic Epoch Preemption & $O(1)$ 12-Byte `CancelEpoch`
//!     (`SpeculativeFimEngine`, `CancelEpochFrame`, `SpeculativeFimScheduler`)**:
//!     Eliminates stale-token bandwidth waste during fast FIM tab-autocomplete
//!     keystroke bursts (~120 ms interval) using a fixed 12-byte Lane-0
//!     `CancelEpochFrame`, exponential generation-gated utility decay, $O(1)$
//!     preemptive dropping (`0` wire bytes forwarded), and a comparative
//!     WSP-TP vs HTTP/2 `RST_STREAM` burst simulator.
//!
//! 12. **Closed-Form Joint Optimal Rate + FEC Redundancy Law
//!     (`JointBdpKalmanFecController`)**:
//!     Unifies [`KalmanPadeEstimator`], exact $O((k+r) \cdot r)$ 2-state Markov DP
//!     burst stall probability $P_{\text{stall}}(k, r; p, \beta)$, and BDP queue-aware
//!     pacing to pick $r^*(p, \beta) = 0$ on clean fiber ($p \le 10^{-6}$) and
//!     minimal optimal $r^* > 0$ under bursty loss.
//!
//! 13. **Rank-Remapped Zipf-Varint + 32-Bit rANS LLM Token-ID Stream Packer
//!     (`ZipfBpeRansCodec`)**:
//!     Exploits Zipfian ($\alpha \approx 1.07$) BPE token-ID skew and repeated
//!     code token phrases by rank-remapping top frequent tokens into `0..=254`
//!     with `0xFF` ULEB128 tail escapes, then entropy+LZ77 coding the rank stream
//!     through [`LzRansSuperCodec`], with fail-closed decoding and exact
//!     ProtoBuf / HTTP/3+SSE JSON comparisons.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};

use sha2::{Digest, Sha256};

use crate::frontier::FrontierError;
use crate::hyper_frontier::{KalmanPadeEstimator, LzRansSuperCodec};

// ============================================================================
// Breakthrough 10: ContextMerkleDeltaCodec
//   Gear-Hash CDC + Lockstep Session KV-Block Cache + LzRansSuperCodec Diffs
// ============================================================================

/// Wire frame magic bytes `"WC"` (`0x57, 0x43`) for [`ContextMerkleDeltaCodec`].
pub const CONTEXT_DELTA_MAGIC: [u8; 2] = [0x57, 0x43];
/// Chunk record tag for a 9-byte cache hit (`[0x01][block_id: 8B]`).
const CHUNK_TAG_CACHE_REF: u8 = 0x01;
/// Chunk record tag for a compressed cache miss (`[0x02][block_id: 8B][uleb128 len][wire]`).
const CHUNK_TAG_NEW_BLOCK: u8 = 0x02;

/// Minimum Content-Defined Chunking (CDC) chunk length in bytes.
pub const CDC_MIN_CHUNK: usize = 256;
/// Gear-hash cut mask (`0x3FF` -> 10 zero bits -> ~1024 B average post-min cut distance).
pub const CDC_TARGET_MASK: u64 = 0x3FF;
/// Maximum Content-Defined Chunking (CDC) chunk length in bytes.
pub const CDC_MAX_CHUNK: usize = 4096;
/// Default bounded lockstep cache capacity (4,096 blocks ≈ 4 MiB).
pub const DEFAULT_CONTEXT_CACHE_CAPACITY: usize = 4096;

/// Truncated 64-bit SHA-256 content identifier for a CDC context block.
pub type BlockId = [u8; 8];

/// Const-evaluated SplitMix64 generator for the deterministic 256-entry Gear hash table.
const fn build_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut state: u64 = 0x243F_6A88_85A3_08D3; // fractional bits of pi
    let mut i = 0usize;
    while i < 256 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
}

/// Deterministic 256-entry SplitMix64-derived Gear rolling-hash table.
pub const GEAR_TABLE: [u64; 256] = build_gear_table();

/// Compute the 8-byte content-addressed [`BlockId`] (`Sha256(chunk)[0..8]`).
#[inline]
pub fn compute_block_id(chunk: &[u8]) -> BlockId {
    let digest = Sha256::digest(chunk);
    let mut id = [0u8; 8];
    id.copy_from_slice(&digest[..8]);
    id
}

/// Partition `data` into shift-resilient Gear-hash Content-Defined Chunks.
///
/// Rolling hash recurrence:
/// $$H_i = (H_{i-1} \ll 1).\text{wrapping\_add}(\text{GEAR\_TABLE}[x_i])$$
/// with `min = 256 B`, cut mask `0x3FF` (`~1024 B` target), and `max = 4096 B`.
pub fn gear_cdc_chunks(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut chunks = Vec::with_capacity((data.len() / 1024).max(1));
    let mut start = 0usize;
    let total = data.len();

    while start < total {
        let remaining = total - start;
        if remaining <= CDC_MIN_CHUNK {
            chunks.push(&data[start..total]);
            break;
        }
        let max_end = (start + CDC_MAX_CHUNK).min(total);
        let min_cut_end = start + CDC_MIN_CHUNK;
        let mut hash: u64 = 0;
        let mut cut_end = max_end;

        for (offset, &byte) in data[start..max_end].iter().enumerate() {
            hash = (hash << 1).wrapping_add(GEAR_TABLE[byte as usize]);
            let end_pos = start + offset + 1;
            // Testing the upper 10 bits `(hash >> 54) & 0x3FF == 0` gives a full 64-byte
            // rolling Gear context window (FastCDC) while resynchronizing within 64 bytes
            // after arbitrary insertions/deletions.
            if end_pos >= min_cut_end && ((hash >> 54) & CDC_TARGET_MASK) == 0 {
                cut_end = end_pos;
                break;
            }
        }

        chunks.push(&data[start..cut_end]);
        start = cut_end;
    }

    chunks
}

/// Per-turn wire efficiency telemetry produced by [`ContextMerkleDeltaSender::encode`].
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct DeltaTurnStats {
    pub raw_bytes: usize,
    pub wire_bytes: usize,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub savings_pct: f64,
}

/// Undo operation recorded during transactional decoding so corrupt frames never
/// mutate receiver cache state.
#[derive(Debug)]
enum CacheUndoOp {
    RestoreTick {
        id: BlockId,
        old_tick: u64,
        new_tick: u64,
    },
    RemoveInserted {
        id: BlockId,
        new_tick: u64,
    },
    RestoreOverwrite {
        id: BlockId,
        old_bytes: Vec<u8>,
        old_tick: u64,
        new_tick: u64,
    },
    RestoreEvicted {
        id: BlockId,
        bytes: Vec<u8>,
        old_tick: u64,
    },
}

/// Bounded deterministic LRU block cache kept in lockstep between sender and receiver.
#[derive(Debug, Clone)]
pub struct ContextCache {
    capacity: usize,
    tick: u64,
    entries: HashMap<BlockId, (Vec<u8>, u64)>,
    lru_order: BTreeMap<u64, BlockId>,
}

impl ContextCache {
    /// Create a new bounded [`ContextCache`] holding at most `capacity` CDC blocks.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            tick: 0,
            entries: HashMap::with_capacity(capacity.min(4096)),
            lru_order: BTreeMap::new(),
        }
    }

    /// Create a cache with the default 4,096-block (~4 MiB) bound.
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_CONTEXT_CACHE_CAPACITY)
    }

    /// Current number of cached blocks.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no blocks are cached.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Configured maximum number of cached blocks.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Clear all cached blocks and reset logical LRU clock.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.lru_order.clear();
        self.tick = 0;
    }

    /// Sender-side lookup: returns `true` and promotes the block to MRU iff `id`
    /// is cached and its stored bytes exactly equal `expected`.
    fn touch_if_exact(&mut self, id: BlockId, expected: &[u8]) -> bool {
        let Some((bytes, old_tick_ref)) = self.entries.get_mut(&id) else {
            return false;
        };
        if bytes.as_slice() != expected {
            return false;
        }
        let old_tick = *old_tick_ref;
        self.lru_order.remove(&old_tick);
        self.tick = self.tick.wrapping_add(1);
        *old_tick_ref = self.tick;
        self.lru_order.insert(self.tick, id);
        true
    }

    /// Receiver-side transactional lookup: fetches cached bytes and promotes to MRU,
    /// pushing an undo record for atomic rollback if the enclosing frame fails validation.
    fn get_and_touch_logged(
        &mut self,
        id: BlockId,
        undo: &mut Vec<CacheUndoOp>,
    ) -> Option<Vec<u8>> {
        let (bytes, old_tick_ref) = self.entries.get_mut(&id)?;
        let out = bytes.clone();
        let old_tick = *old_tick_ref;
        self.lru_order.remove(&old_tick);
        self.tick = self.tick.wrapping_add(1);
        let new_tick = self.tick;
        *old_tick_ref = new_tick;
        self.lru_order.insert(new_tick, id);
        undo.push(CacheUndoOp::RestoreTick {
            id,
            old_tick,
            new_tick,
        });
        Some(out)
    }

    /// Insert or update a block, evicting the least-recently-used entry when full.
    fn insert(&mut self, id: BlockId, data: Vec<u8>) {
        let mut dummy = Vec::new();
        self.insert_logged(id, data, &mut dummy, false);
    }

    /// Insert or update a block while optionally recording undo operations for rollback.
    fn insert_logged(
        &mut self,
        id: BlockId,
        data: Vec<u8>,
        undo: &mut Vec<CacheUndoOp>,
        record_undo: bool,
    ) {
        if self.capacity == 0 {
            return;
        }

        if let Some((existing_bytes, old_tick_ref)) = self.entries.get_mut(&id) {
            let old_tick = *old_tick_ref;
            self.lru_order.remove(&old_tick);
            self.tick = self.tick.wrapping_add(1);
            let new_tick = self.tick;
            *old_tick_ref = new_tick;
            let old_bytes = std::mem::replace(existing_bytes, data);
            self.lru_order.insert(new_tick, id);
            if record_undo {
                undo.push(CacheUndoOp::RestoreOverwrite {
                    id,
                    old_bytes,
                    old_tick,
                    new_tick,
                });
            }
            return;
        }

        while self.entries.len() >= self.capacity {
            let Some((old_tick, evicted_id)) = self.lru_order.pop_first() else {
                break;
            };
            if let Some((evicted_bytes, _)) = self.entries.remove(&evicted_id) {
                if record_undo {
                    undo.push(CacheUndoOp::RestoreEvicted {
                        id: evicted_id,
                        bytes: evicted_bytes,
                        old_tick,
                    });
                }
            }
        }

        self.tick = self.tick.wrapping_add(1);
        let new_tick = self.tick;
        self.entries.insert(id, (data, new_tick));
        self.lru_order.insert(new_tick, id);
        if record_undo {
            undo.push(CacheUndoOp::RemoveInserted { id, new_tick });
        }
    }

    /// Roll back recorded transactional operations in reverse order.
    fn rollback(&mut self, saved_tick: u64, mut undo: Vec<CacheUndoOp>) {
        while let Some(op) = undo.pop() {
            match op {
                CacheUndoOp::RestoreTick {
                    id,
                    old_tick,
                    new_tick,
                } => {
                    self.lru_order.remove(&new_tick);
                    if let Some((_, t)) = self.entries.get_mut(&id) {
                        *t = old_tick;
                    }
                    self.lru_order.insert(old_tick, id);
                }
                CacheUndoOp::RemoveInserted { id, new_tick } => {
                    self.lru_order.remove(&new_tick);
                    self.entries.remove(&id);
                }
                CacheUndoOp::RestoreOverwrite {
                    id,
                    old_bytes,
                    old_tick,
                    new_tick,
                } => {
                    self.lru_order.remove(&new_tick);
                    self.entries.insert(id, (old_bytes, old_tick));
                    self.lru_order.insert(old_tick, id);
                }
                CacheUndoOp::RestoreEvicted {
                    id,
                    bytes,
                    old_tick,
                } => {
                    self.entries.insert(id, (bytes, old_tick));
                    self.lru_order.insert(old_tick, id);
                }
            }
        }
        self.tick = saved_tick;
    }
}

/// Stateful sender half of [`ContextMerkleDeltaCodec`].
#[derive(Debug, Clone)]
pub struct ContextMerkleDeltaSender {
    cache: ContextCache,
}

impl ContextMerkleDeltaSender {
    /// Create a sender with a bounded `capacity`-block LRU session cache.
    pub fn new(capacity: usize) -> Self {
        Self {
            cache: ContextCache::new(capacity),
        }
    }

    /// Create a sender using [`DEFAULT_CONTEXT_CACHE_CAPACITY`] (4,096 blocks).
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_CONTEXT_CACHE_CAPACITY)
    }

    /// Current number of cached CDC blocks.
    #[inline]
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Reset the sender's session KV-block cache.
    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }

    /// Encode an IDE context snapshot into a self-delimiting Merkle-delta wire frame:
    /// `[0x57, 0x43][uleb128 orig_len][uleb128 num_chunks][chunks...]`.
    pub fn encode(&mut self, context: &[u8]) -> (Vec<u8>, DeltaTurnStats) {
        let chunks = gear_cdc_chunks(context);
        let mut wire = Vec::with_capacity(16 + chunks.len() * 12);
        wire.extend_from_slice(&CONTEXT_DELTA_MAGIC);
        wsp_varint::encode_uleb128_vec(context.len() as u64, &mut wire);
        wsp_varint::encode_uleb128_vec(chunks.len() as u64, &mut wire);

        let mut cache_hits = 0usize;
        let mut cache_misses = 0usize;

        for chunk in chunks {
            let block_id = compute_block_id(chunk);
            if self.cache.touch_if_exact(block_id, chunk) {
                // 9-byte CacheRef: [0x01][block_id: 8B]
                wire.push(CHUNK_TAG_CACHE_REF);
                wire.extend_from_slice(&block_id);
                cache_hits += 1;
            } else {
                // Compressed miss: [0x02][block_id: 8B][uleb128 wire_len][wire]
                let encoded = LzRansSuperCodec::encode(chunk);
                wire.push(CHUNK_TAG_NEW_BLOCK);
                wire.extend_from_slice(&block_id);
                wsp_varint::encode_uleb128_vec(encoded.wire.len() as u64, &mut wire);
                wire.extend_from_slice(&encoded.wire);
                self.cache.insert(block_id, chunk.to_vec());
                cache_misses += 1;
            }
        }

        let raw_bytes = context.len();
        let wire_bytes = wire.len();
        let savings_pct = if raw_bytes > 0 {
            ((raw_bytes as f64 - wire_bytes as f64) / raw_bytes as f64) * 100.0
        } else {
            0.0
        };

        (
            wire,
            DeltaTurnStats {
                raw_bytes,
                wire_bytes,
                cache_hits,
                cache_misses,
                savings_pct,
            },
        )
    }
}

/// Stateful receiver half of [`ContextMerkleDeltaCodec`].
#[derive(Debug, Clone)]
pub struct ContextMerkleDeltaReceiver {
    cache: ContextCache,
}

impl ContextMerkleDeltaReceiver {
    /// Create a receiver with a bounded `capacity`-block LRU session cache.
    pub fn new(capacity: usize) -> Self {
        Self {
            cache: ContextCache::new(capacity),
        }
    }

    /// Create a receiver using [`DEFAULT_CONTEXT_CACHE_CAPACITY`] (4,096 blocks).
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_CONTEXT_CACHE_CAPACITY)
    }

    /// Current number of cached CDC blocks.
    #[inline]
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Reset the receiver's session KV-block cache.
    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }

    /// Strictly fail-closed, decompression-bomb-proof, transactionally atomic decoder.
    ///
    /// Rejects bad magic, `orig_len > max_out_len` (prior to allocation), unknown
    /// `BlockId`s, corrupted block digests, invalid lengths, and trailing bytes.
    /// On any error, the receiver's session cache is rolled back identically to its
    /// pre-call state.
    pub fn decode(&mut self, wire: &[u8], max_out_len: usize) -> Result<Vec<u8>, FrontierError> {
        if wire.len() < 2 || wire[0..2] != CONTEXT_DELTA_MAGIC {
            return Err(FrontierError::CorruptInput);
        }

        let mut cursor = 2usize;
        let (orig_len_u64, consumed) =
            wsp_varint::decode_uleb128(&wire[cursor..]).map_err(|_| FrontierError::CorruptInput)?;
        cursor += consumed;
        let orig_len = usize::try_from(orig_len_u64).map_err(|_| FrontierError::CorruptInput)?;
        if orig_len > max_out_len {
            return Err(FrontierError::BufferTooSmall);
        }

        let (num_chunks_u64, consumed) =
            wsp_varint::decode_uleb128(&wire[cursor..]).map_err(|_| FrontierError::CorruptInput)?;
        cursor += consumed;
        let num_chunks =
            usize::try_from(num_chunks_u64).map_err(|_| FrontierError::CorruptInput)?;

        // Every CDC chunk is non-empty (>= 1 byte), so num_chunks cannot exceed orig_len
        // nor the minimum 9-byte wire size per chunk.
        if orig_len == 0 {
            if num_chunks != 0 || cursor != wire.len() {
                return Err(FrontierError::CorruptInput);
            }
            return Ok(Vec::new());
        }
        if num_chunks == 0 || num_chunks > orig_len || num_chunks > (wire.len() - cursor) / 9 {
            return Err(FrontierError::CorruptInput);
        }

        let saved_tick = self.cache.tick;
        let mut undo: Vec<CacheUndoOp> = Vec::with_capacity(num_chunks);
        let mut out = Vec::with_capacity(orig_len);

        let decode_result: Result<(), FrontierError> = (|| {
            for _ in 0..num_chunks {
                let Some(&tag) = wire.get(cursor) else {
                    return Err(FrontierError::CorruptInput);
                };
                cursor += 1;
                let id_end = cursor.checked_add(8).ok_or(FrontierError::CorruptInput)?;
                if id_end > wire.len() {
                    return Err(FrontierError::CorruptInput);
                }
                let mut block_id = [0u8; 8];
                block_id.copy_from_slice(&wire[cursor..id_end]);
                cursor = id_end;

                match tag {
                    CHUNK_TAG_CACHE_REF => {
                        let chunk = self
                            .cache
                            .get_and_touch_logged(block_id, &mut undo)
                            .ok_or(FrontierError::CorruptInput)?;
                        let next_len = out
                            .len()
                            .checked_add(chunk.len())
                            .ok_or(FrontierError::CorruptInput)?;
                        if next_len > orig_len {
                            return Err(FrontierError::CorruptInput);
                        }
                        out.extend_from_slice(&chunk);
                    }
                    CHUNK_TAG_NEW_BLOCK => {
                        let (wlen_u64, c) = wsp_varint::decode_uleb128(&wire[cursor..])
                            .map_err(|_| FrontierError::CorruptInput)?;
                        cursor += c;
                        let wlen =
                            usize::try_from(wlen_u64).map_err(|_| FrontierError::CorruptInput)?;
                        let data_end =
                            cursor.checked_add(wlen).ok_or(FrontierError::CorruptInput)?;
                        if data_end > wire.len() {
                            return Err(FrontierError::CorruptInput);
                        }
                        let chunk_wire = &wire[cursor..data_end];
                        cursor = data_end;

                        let remaining = orig_len.saturating_sub(out.len());
                        let chunk = LzRansSuperCodec::decode(chunk_wire, remaining)
                            .map_err(|_| FrontierError::CorruptInput)?;
                        if chunk.is_empty() || compute_block_id(&chunk) != block_id {
                            return Err(FrontierError::CorruptInput);
                        }
                        out.extend_from_slice(&chunk);
                        self.cache.insert_logged(block_id, chunk, &mut undo, true);
                    }
                    _ => return Err(FrontierError::CorruptInput),
                }
            }

            if cursor != wire.len() || out.len() != orig_len {
                return Err(FrontierError::CorruptInput);
            }
            Ok(())
        })();

        match decode_result {
            Ok(()) => Ok(out),
            Err(err) => {
                self.cache.rollback(saved_tick, undo);
                Err(err)
            }
        }
    }
}

/// Namespace and paired-session constructor for Breakthrough 10 (`ContextMerkleDeltaCodec`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ContextMerkleDeltaCodec;

impl ContextMerkleDeltaCodec {
    /// Construct a lockstep `(ContextMerkleDeltaSender, ContextMerkleDeltaReceiver)` pair
    /// with identical bounded `capacity`-block LRU wire caches.
    pub fn pair(capacity: usize) -> (ContextMerkleDeltaSender, ContextMerkleDeltaReceiver) {
        (
            ContextMerkleDeltaSender::new(capacity),
            ContextMerkleDeltaReceiver::new(capacity),
        )
    }

    /// Construct a lockstep sender/receiver pair with [`DEFAULT_CONTEXT_CACHE_CAPACITY`].
    pub fn default_pair() -> (ContextMerkleDeltaSender, ContextMerkleDeltaReceiver) {
        Self::pair(DEFAULT_CONTEXT_CACHE_CAPACITY)
    }

    /// Partition `data` into Gear-hash CDC chunks.
    #[inline]
    pub fn chunk(data: &[u8]) -> Vec<&[u8]> {
        gear_cdc_chunks(data)
    }

    /// Compute the 8-byte SHA-256 [`BlockId`] of a chunk.
    #[inline]
    pub fn block_id(chunk: &[u8]) -> BlockId {
        compute_block_id(chunk)
    }
}

// ============================================================================
// Breakthrough 11: SpeculativeFimEngine
//   Generation-Monotonic Epoch Preemption & O(1) 12-Byte CancelEpoch
// ============================================================================

/// Wire magic bytes `"WE"` (`0x57, 0x45`) for [`CancelEpochFrame`].
pub const CANCEL_EPOCH_MAGIC: [u8; 2] = [0x57, 0x45];
/// Exact fixed wire size of [`CancelEpochFrame`] in bytes.
pub const CANCEL_EPOCH_WIRE_LEN: usize = 12;
/// Flag bit requesting immediate Lane-0 preemptive flush of all prior generations.
pub const CANCEL_EPOCH_FLAG_PREEMPT_LANE0: u16 = 0x0001;

/// Fixed 12-byte Lane-0 preemptive cancellation control frame for speculative FIM streams.
///
/// Layout (big-endian network byte order):
/// `[magic: 2B][stream_id: 4B][new_gen_epoch: 4B][flags: 2B]` = 12 bytes exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CancelEpochFrame {
    pub magic: [u8; 2],
    pub stream_id: u32,
    pub new_gen_epoch: u32,
    pub flags: u16,
}

impl CancelEpochFrame {
    /// Construct a new [`CancelEpochFrame`] with canonical [`CANCEL_EPOCH_MAGIC`].
    #[inline]
    pub const fn new(stream_id: u32, new_gen_epoch: u32, flags: u16) -> Self {
        Self {
            magic: CANCEL_EPOCH_MAGIC,
            stream_id,
            new_gen_epoch,
            flags,
        }
    }

    /// Encode this frame into its exact fixed 12-byte wire representation.
    #[inline]
    pub fn encode(&self) -> [u8; CANCEL_EPOCH_WIRE_LEN] {
        let mut out = [0u8; CANCEL_EPOCH_WIRE_LEN];
        out[0..2].copy_from_slice(&self.magic);
        out[2..6].copy_from_slice(&self.stream_id.to_be_bytes());
        out[6..10].copy_from_slice(&self.new_gen_epoch.to_be_bytes());
        out[10..12].copy_from_slice(&self.flags.to_be_bytes());
        out
    }

    /// Fail-closed decoder requiring exact 12-byte framing and canonical magic.
    #[inline]
    pub fn decode(wire: &[u8]) -> Result<Self, FrontierError> {
        if wire.len() != CANCEL_EPOCH_WIRE_LEN {
            return Err(FrontierError::CorruptInput);
        }
        let magic = [wire[0], wire[1]];
        if magic != CANCEL_EPOCH_MAGIC {
            return Err(FrontierError::CorruptInput);
        }
        let stream_id = u32::from_be_bytes([wire[2], wire[3], wire[4], wire[5]]);
        let new_gen_epoch = u32::from_be_bytes([wire[6], wire[7], wire[8], wire[9]]);
        let flags = u16::from_be_bytes([wire[10], wire[11]]);
        Ok(Self {
            magic,
            stream_id,
            new_gen_epoch,
            flags,
        })
    }
}

/// Generation-gated exponential utility decay for speculative autocomplete tokens:
///
/// $$U(g_{\text{tok}}, g_{\text{cur}}, t, \lambda) = \begin{cases} e^{-\lambda t} & g_{\text{tok}} = g_{\text{cur}} \\ 0 & g_{\text{tok}} \ne g_{\text{cur}} \end{cases}$$
#[inline]
pub fn speculative_utility(
    token_gen: u32,
    current_gen: u32,
    age_ms: f64,
    lambda_per_ms: f64,
) -> f64 {
    if token_gen != current_gen {
        return 0.0;
    }
    let age = if age_ms.is_finite() {
        age_ms.max(0.0)
    } else {
        return 0.0;
    };
    let lambda = if lambda_per_ms.is_finite() {
        lambda_per_ms.max(0.0)
    } else {
        return 0.0;
    };
    (-lambda * age).exp().clamp(0.0, 1.0)
}

/// $O(1)$ generation-monotonic preemptive scheduler for speculative FIM token streams.
#[derive(Debug, Clone)]
pub struct SpeculativeFimScheduler {
    stream_id: u32,
    current_gen: u32,
    preemptions: u64,
    admitted_tokens: u64,
    admitted_bytes: u64,
    dropped_stale_tokens: u64,
    dropped_stale_bytes: u64,
}

impl SpeculativeFimScheduler {
    /// Construct a scheduler for `stream_id` initialized at generation `0`.
    pub fn new(stream_id: u32) -> Self {
        Self {
            stream_id,
            current_gen: 0,
            preemptions: 0,
            admitted_tokens: 0,
            admitted_bytes: 0,
            dropped_stale_tokens: 0,
            dropped_stale_bytes: 0,
        }
    }

    /// Stream identifier bound to this FIM scheduler.
    #[inline]
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    /// Current active monotonic generation epoch.
    #[inline]
    pub fn current_gen(&self) -> u32 {
        self.current_gen
    }

    /// Number of strictly monotonic generation preemptions executed.
    #[inline]
    pub fn preemptions(&self) -> u64 {
        self.preemptions
    }

    /// Total tokens admitted for transmission.
    #[inline]
    pub fn admitted_tokens(&self) -> u64 {
        self.admitted_tokens
    }

    /// Total payload bytes admitted for transmission.
    #[inline]
    pub fn admitted_bytes(&self) -> u64 {
        self.admitted_bytes
    }

    /// Total stale tokens dropped in $O(1)$ before transmission.
    #[inline]
    pub fn dropped_stale_tokens(&self) -> u64 {
        self.dropped_stale_tokens
    }

    /// Total stale payload bytes saved from wire transmission.
    #[inline]
    pub fn dropped_stale_bytes(&self) -> u64 {
        self.dropped_stale_bytes
    }

    /// Preempt all generations `< new_gen` monotonically and emit a 12-byte Lane-0
    /// [`CancelEpochFrame`].
    #[inline]
    pub fn preempt(&mut self, new_gen: u32) -> CancelEpochFrame {
        if new_gen > self.current_gen {
            self.current_gen = new_gen;
            self.preemptions = self.preemptions.saturating_add(1);
        }
        CancelEpochFrame::new(
            self.stream_id,
            self.current_gen,
            CANCEL_EPOCH_FLAG_PREEMPT_LANE0,
        )
    }

    /// Apply an incoming decoded [`CancelEpochFrame`] monotonically.
    #[inline]
    pub fn apply_cancel_frame(&mut self, frame: CancelEpochFrame) -> Result<bool, FrontierError> {
        if frame.magic != CANCEL_EPOCH_MAGIC || frame.stream_id != self.stream_id {
            return Err(FrontierError::InvalidParams);
        }
        if frame.new_gen_epoch > self.current_gen {
            self.current_gen = frame.new_gen_epoch;
            self.preemptions = self.preemptions.saturating_add(1);
            return Ok(true);
        }
        Ok(false)
    }

    /// $O(1)$ admission gate: immediately drops any token with `token_gen < current_gen`
    /// (forwarding `0` wire bytes) and admits `token_gen >= current_gen`.
    #[inline]
    pub fn admit_or_drop(&mut self, token_gen: u32, token_bytes: usize) -> bool {
        if token_gen < self.current_gen {
            self.dropped_stale_tokens = self.dropped_stale_tokens.saturating_add(1);
            self.dropped_stale_bytes = self
                .dropped_stale_bytes
                .saturating_add(token_bytes as u64);
            return false;
        }
        if token_gen > self.current_gen {
            self.current_gen = token_gen;
        }
        self.admitted_tokens = self.admitted_tokens.saturating_add(1);
        self.admitted_bytes = self.admitted_bytes.saturating_add(token_bytes as u64);
        true
    }
}

/// Quantitative comparison of WSP-TP Lane-0 `CancelEpoch` vs HTTP/2 `RST_STREAM`
/// during rapid developer typing bursts.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FimPreemptionReport {
    pub num_keystrokes: usize,
    pub keystroke_interval_ms: f64,
    pub tokens_per_burst: usize,
    pub rtt_ms: f64,
    pub total_generated_tokens: u64,
    pub wsp_forwarded_stale_tokens: u64,
    pub wsp_dropped_stale_tokens: u64,
    pub wsp_cancel_wire_bytes: u64,
    pub wsp_stale_wire_bytes: u64,
    pub http2_forwarded_stale_tokens: u64,
    pub http2_rst_wire_bytes: u64,
    pub http2_stale_wire_bytes: u64,
    pub stale_token_waste_eliminated_pct: f64,
    pub stale_byte_waste_eliminated_pct: f64,
    pub wsp_mean_utility: f64,
    pub http2_mean_utility: f64,
}

/// Simulate a fast developer keystroke burst comparing **WSP-TP Lane-0 `CancelEpoch`**
/// against **HTTP/2 `RST_STREAM` (1-RTT drain + kernel TCP HoL-buffered tokens)**.
///
/// Each keystroke `g` initiates a speculative FIM burst of `tokens_per_burst` tokens.
/// Every keystroke except the final one is superseded after `keystroke_interval_ms`:
/// - **WSP-TP**: Client sends a 12-byte Lane-0 `CancelEpochFrame` bypassing data queues
///   (`0.5 * rtt_ms` one-way). Only tokens already paced onto UDP during that half-RTT
///   escape; all remaining queued tokens are dropped in $O(1)$ by [`SpeculativeFimScheduler::admit_or_drop`].
/// - **HTTP/2 over TCP**: `RST_STREAM` (13 bytes) requires a 1-RTT drain and cannot
///   reclaim speculative tokens already flushed into the HoL-blocked kernel TCP send buffer.
pub fn simulate_keystroke_burst(
    num_keystrokes: usize,
    keystroke_interval_ms: f64,
    tokens_per_burst: usize,
    rtt_ms: f64,
) -> FimPreemptionReport {
    const TOKEN_WIRE_BYTES: usize = 16;
    const HTTP2_RST_STREAM_BYTES: u64 = 13; // 9-byte H2 header + 4-byte error code
    const TOKEN_PACE_MS: f64 = 20.0; // 50 tok/s realistic paced FIM delivery
    const UTILITY_LAMBDA_PER_MS: f64 = 0.005;

    let interval_ms = if keystroke_interval_ms.is_finite() && keystroke_interval_ms > 0.0 {
        keystroke_interval_ms
    } else {
        120.0
    };
    let rtt = if rtt_ms.is_finite() && rtt_ms >= 0.0 {
        rtt_ms
    } else {
        40.0
    };

    if num_keystrokes == 0 || tokens_per_burst == 0 {
        return FimPreemptionReport {
            num_keystrokes,
            keystroke_interval_ms: interval_ms,
            tokens_per_burst,
            rtt_ms: rtt,
            total_generated_tokens: 0,
            wsp_forwarded_stale_tokens: 0,
            wsp_dropped_stale_tokens: 0,
            wsp_cancel_wire_bytes: 0,
            wsp_stale_wire_bytes: 0,
            http2_forwarded_stale_tokens: 0,
            http2_rst_wire_bytes: 0,
            http2_stale_wire_bytes: 0,
            stale_token_waste_eliminated_pct: 0.0,
            stale_byte_waste_eliminated_pct: 0.0,
            wsp_mean_utility: 0.0,
            http2_mean_utility: 0.0,
        };
    }

    let mut scheduler = SpeculativeFimScheduler::new(1);
    let one_way_ms = 0.5 * rtt;
    let wsp_in_flight_per_burst =
        ((one_way_ms / TOKEN_PACE_MS).floor() as usize).min(tokens_per_burst);

    // HTTP/2 + TCP flushes speculative tokens into the kernel TCP send buffer (up to
    // ~64 tokens per burst) and must drain 1 full RTT + HoL-buffered frames on RST_STREAM.
    let h2_tcp_hol_window = 64usize;
    let h2_rtt_drain_tokens = ((rtt / TOKEN_PACE_MS).ceil() as usize).max(1);
    let h2_forwarded_per_superseded = tokens_per_burst
        .min(h2_tcp_hol_window.max(h2_rtt_drain_tokens));

    let mut wsp_forwarded_stale_tokens = 0u64;
    let mut wsp_cancel_wire_bytes = 0u64;
    let mut http2_forwarded_stale_tokens = 0u64;
    let mut http2_rst_wire_bytes = 0u64;

    let mut wsp_utility_sum = 0.0f64;
    let mut wsp_total_forwarded = 0u64;
    let mut h2_utility_sum = 0.0f64;
    let mut h2_total_forwarded = 0u64;

    let final_gen = (num_keystrokes - 1) as u32;

    for k in 0..num_keystrokes {
        let gen = k as u32;
        if k < num_keystrokes - 1 {
            // Tokens already emitted onto UDP during the 0.5-RTT propagation of CancelEpoch.
            for _ in 0..wsp_in_flight_per_burst {
                if scheduler.admit_or_drop(gen, TOKEN_WIRE_BYTES) {
                    wsp_forwarded_stale_tokens += 1;
                    wsp_total_forwarded += 1;
                    // Stale upon arrival after keystroke k+1 -> utility = 0.0.
                    wsp_utility_sum += speculative_utility(gen, gen + 1, one_way_ms, UTILITY_LAMBDA_PER_MS);
                }
            }

            // Lane-0 12-byte CancelEpoch arrives and preempts all remaining queued tokens in O(1).
            let frame = scheduler.preempt(gen + 1);
            let wire = frame.encode();
            debug_assert_eq!(wire.len(), CANCEL_EPOCH_WIRE_LEN);
            wsp_cancel_wire_bytes += wire.len() as u64;

            for _ in wsp_in_flight_per_burst..tokens_per_burst {
                let admitted = scheduler.admit_or_drop(gen, TOKEN_WIRE_BYTES);
                debug_assert!(!admitted);
            }

            // HTTP/2 RST_STREAM: 1-RTT drain + HoL-buffered tokens all hit the wire as stale waste.
            http2_rst_wire_bytes += HTTP2_RST_STREAM_BYTES;
            http2_forwarded_stale_tokens += h2_forwarded_per_superseded as u64;
            h2_total_forwarded += h2_forwarded_per_superseded as u64;
            for _ in 0..h2_forwarded_per_superseded {
                h2_utility_sum += speculative_utility(gen, gen + 1, rtt, UTILITY_LAMBDA_PER_MS);
            }
        } else {
            // Final keystroke survives: all tokens match final_gen and deliver live utility.
            for idx in 0..tokens_per_burst {
                let age_wsp = one_way_ms + (idx as f64) * TOKEN_PACE_MS;
                let age_h2 = rtt + (idx as f64) * TOKEN_PACE_MS;
                if scheduler.admit_or_drop(final_gen, TOKEN_WIRE_BYTES) {
                    wsp_total_forwarded += 1;
                    wsp_utility_sum +=
                        speculative_utility(final_gen, final_gen, age_wsp, UTILITY_LAMBDA_PER_MS);
                }
                h2_total_forwarded += 1;
                h2_utility_sum +=
                    speculative_utility(final_gen, final_gen, age_h2, UTILITY_LAMBDA_PER_MS);
            }
        }
    }

    let total_generated_tokens = (num_keystrokes as u64) * (tokens_per_burst as u64);
    let wsp_dropped_stale_tokens = scheduler.dropped_stale_tokens();
    let wsp_stale_wire_bytes =
        wsp_forwarded_stale_tokens * (TOKEN_WIRE_BYTES as u64) + wsp_cancel_wire_bytes;
    let http2_stale_wire_bytes =
        http2_forwarded_stale_tokens * (TOKEN_WIRE_BYTES as u64) + http2_rst_wire_bytes;

    let stale_token_waste_eliminated_pct = if http2_forwarded_stale_tokens > 0 {
        ((http2_forwarded_stale_tokens as f64 - wsp_forwarded_stale_tokens as f64)
            / http2_forwarded_stale_tokens as f64
            * 100.0)
            .clamp(0.0, 100.0)
    } else {
        0.0
    };
    let stale_byte_waste_eliminated_pct = if http2_stale_wire_bytes > 0 {
        ((http2_stale_wire_bytes as f64 - wsp_stale_wire_bytes as f64)
            / http2_stale_wire_bytes as f64
            * 100.0)
            .clamp(0.0, 100.0)
    } else {
        0.0
    };

    let wsp_mean_utility = if wsp_total_forwarded > 0 {
        wsp_utility_sum / wsp_total_forwarded as f64
    } else {
        0.0
    };
    let http2_mean_utility = if h2_total_forwarded > 0 {
        h2_utility_sum / h2_total_forwarded as f64
    } else {
        0.0
    };

    FimPreemptionReport {
        num_keystrokes,
        keystroke_interval_ms: interval_ms,
        tokens_per_burst,
        rtt_ms: rtt,
        total_generated_tokens,
        wsp_forwarded_stale_tokens,
        wsp_dropped_stale_tokens,
        wsp_cancel_wire_bytes,
        wsp_stale_wire_bytes,
        http2_forwarded_stale_tokens,
        http2_rst_wire_bytes,
        http2_stale_wire_bytes,
        stale_token_waste_eliminated_pct,
        stale_byte_waste_eliminated_pct,
        wsp_mean_utility,
        http2_mean_utility,
    }
}

/// Top-level namespace for Breakthrough 11 (`SpeculativeFimEngine`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SpeculativeFimEngine;

impl SpeculativeFimEngine {
    /// Construct a new [`SpeculativeFimScheduler`] bound to `stream_id`.
    #[inline]
    pub fn scheduler(stream_id: u32) -> SpeculativeFimScheduler {
        SpeculativeFimScheduler::new(stream_id)
    }

    /// Evaluate exponential generation-gated speculative token utility.
    #[inline]
    pub fn utility(token_gen: u32, current_gen: u32, age_ms: f64, lambda_per_ms: f64) -> f64 {
        speculative_utility(token_gen, current_gen, age_ms, lambda_per_ms)
    }

    /// Run the WSP-TP Lane-0 `CancelEpoch` vs HTTP/2 `RST_STREAM` keystroke burst simulator.
    #[inline]
    pub fn simulate_keystroke_burst(
        num_keystrokes: usize,
        keystroke_interval_ms: f64,
        tokens_per_burst: usize,
        rtt_ms: f64,
    ) -> FimPreemptionReport {
        simulate_keystroke_burst(num_keystrokes, keystroke_interval_ms, tokens_per_burst, rtt_ms)
    }
}

// ============================================================================
// Breakthrough 12: JointBdpKalmanFecController
//   Closed-Form Joint Optimal Rate + FEC Redundancy Law
// ============================================================================

/// Clean-fiber loss threshold below which `r*` is strictly guaranteed to be `0`.
pub const CLEAN_FIBER_LOSS_THRESHOLD: f64 = 1e-6;

/// Exact discrete 2-state Markov DP evaluator for burst-loss stall probability
/// $P_{\text{stall}}(k, r; p, \beta) = P(\text{drops in } k+r \text{ packets} > r)$.
///
/// Parameterizes the 2-state Gilbert-Elliott packet-drop Markov chain with exact
/// stationary erasure probability $p = \text{p\_loss} \in [0, 1]$ and lag-1 burst
/// correlation $\beta = \text{burst\_prob} \in [0, 1)$:
/// $$P(\text{drop} \mid \text{drop}) = p + \beta(1 - p), \qquad P(\text{drop} \mid \text{ok}) = p(1 - \beta)$$
/// At $\beta = 0$ this reduces identically to the exact i.i.d. Binomial tail.
/// Time complexity: $O((k + r) \cdot r)$ with zero Monte Carlo noise.
pub fn eval_burst_stall_prob(k: usize, r: usize, p_loss: f64, burst_prob: f64) -> f64 {
    if k == 0 {
        return 0.0;
    }
    let p = if p_loss.is_finite() {
        p_loss.clamp(0.0, 1.0)
    } else {
        0.0
    };
    if p <= 0.0 {
        return 0.0;
    }
    if p >= 1.0 {
        return 1.0;
    }
    let beta = if burst_prob.is_finite() {
        burst_prob.clamp(0.0, 1.0 - 1e-9)
    } else {
        0.0
    };

    let n = k.saturating_add(r);
    let q11 = (p + beta * (1.0 - p)).clamp(0.0, 1.0);
    let q01 = (p * (1.0 - beta)).clamp(0.0, 1.0);
    let q10 = 1.0 - q11;
    let q00 = 1.0 - q01;

    // dp_ok[m]: prob of m drops so far with last packet delivered (in_burst = false).
    // dp_burst[m]: prob of m drops so far with last packet dropped (in_burst = true).
    let mut dp_ok = vec![0.0f64; r + 1];
    let mut dp_burst = vec![0.0f64; r + 1];
    let mut next_ok = vec![0.0f64; r + 1];
    let mut next_burst = vec![0.0f64; r + 1];

    // Step 0 drawn from exact stationary distribution (1 - p, p).
    dp_ok[0] = 1.0 - p;
    if r >= 1 {
        dp_burst[1] = p;
    }

    for _step in 1..n {
        next_ok.fill(0.0);
        next_burst.fill(0.0);

        for m in 0..=r {
            let ok_v = dp_ok[m];
            let bu_v = dp_burst[m];
            if ok_v == 0.0 && bu_v == 0.0 {
                continue;
            }
            next_ok[m] += ok_v * q00 + bu_v * q10;
            if m < r {
                next_burst[m + 1] += ok_v * q01 + bu_v * q11;
            }
        }

        std::mem::swap(&mut dp_ok, &mut next_ok);
        std::mem::swap(&mut dp_burst, &mut next_burst);
    }

    let recoverable: f64 = dp_ok.iter().sum::<f64>() + dp_burst.iter().sum::<f64>();
    (1.0 - recoverable).clamp(0.0, 1.0)
}

/// Closed-form joint optimal FEC redundancy selector:
///
/// $$r^*(p, \beta) = \arg\min_{r \in [0, R_{\max}]} \left\{ \frac{r}{k + r} + \gamma_{\text{tail}} \cdot P_{\text{stall}}(k, r; p, \beta) \cdot \frac{\text{RTT}_{\text{Kalman}}}{\text{RTT}_{\min}} \right\}$$
///
/// Strictly guarantees `r* == 0` when `p_loss <= 1e-6` (0% fiber overhead).
/// Returns `(r_star, min_objective)`.
pub fn select_optimal_fec_r(
    k: usize,
    r_max: usize,
    p_loss: f64,
    burst_prob: f64,
    rtt_kalman_ms: f64,
    rtt_min_ms: f64,
    gamma_tail: f64,
) -> (usize, f64) {
    if k == 0 || r_max == 0 || !p_loss.is_finite() || p_loss <= CLEAN_FIBER_LOSS_THRESHOLD {
        return (0, 0.0);
    }

    let p = p_loss.clamp(0.0, 1.0);
    let beta = if burst_prob.is_finite() {
        burst_prob.clamp(0.0, 1.0 - 1e-9)
    } else {
        0.0
    };
    let rtt_min = if rtt_min_ms.is_finite() && rtt_min_ms > 0.0 {
        rtt_min_ms
    } else {
        1.0
    };
    let rtt_k = if rtt_kalman_ms.is_finite() && rtt_kalman_ms > 0.0 {
        rtt_kalman_ms
    } else {
        rtt_min
    };
    let rtt_ratio = (rtt_k / rtt_min).max(1.0);
    let gamma = if gamma_tail.is_finite() && gamma_tail >= 0.0 {
        gamma_tail
    } else {
        0.0
    };

    let mut best_r = 0usize;
    let mut best_obj = f64::INFINITY;

    for r in 0..=r_max {
        let overhead = (r as f64) / ((k + r) as f64);
        let p_stall = eval_burst_stall_prob(k, r, p, beta);
        let obj = overhead + gamma * p_stall * rtt_ratio;
        if obj + 1e-15 < best_obj {
            best_obj = obj;
            best_r = r;
        }
    }

    (best_r, best_obj)
}

/// Compute joint BDP + FEC-adjusted pacing rate in Mbps.
///
/// Guarantees a strictly positive finite rate bounded above by
/// `bw_est_mbps * k / (k + r_star)`, smoothly backing off when `rtt_kalman_ms`
/// indicates standing queue growth above `rtt_min_ms`.
#[inline]
pub fn compute_joint_rate_mbps(
    bw_est_mbps: f64,
    k: usize,
    r_star: usize,
    rtt_kalman_ms: f64,
    rtt_min_ms: f64,
) -> f64 {
    let bw = if bw_est_mbps.is_finite() && bw_est_mbps > 0.0 {
        bw_est_mbps
    } else {
        1e-3
    };
    let k_eff = k.max(1) as f64;
    let n_eff = k.max(1).saturating_add(r_star) as f64;
    let fec_cap = bw * (k_eff / n_eff);

    let rtt_min = if rtt_min_ms.is_finite() && rtt_min_ms > 0.0 {
        rtt_min_ms
    } else {
        1.0
    };
    let rtt_k = if rtt_kalman_ms.is_finite() && rtt_kalman_ms > 0.0 {
        rtt_kalman_ms
    } else {
        rtt_min
    };
    let queue_gain = (rtt_min / rtt_k.max(rtt_min)).clamp(0.25, 1.0);

    let rate = fec_cap * queue_gain;
    let floor = (fec_cap * 1e-6).max(f64::MIN_POSITIVE);
    rate.clamp(floor, fec_cap)
}

/// Snapshot of a unified rate + FEC control decision from [`JointBdpKalmanFecController`].
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct JointControlDecision {
    pub k: usize,
    pub r_star: usize,
    pub min_objective: f64,
    pub stall_prob: f64,
    pub pacing_rate_mbps: f64,
    pub rtt_kalman_ms: f64,
    pub rtt_min_ms: f64,
    pub estimated_loss: f64,
    pub estimated_burst_prob: f64,
}

/// Stateful unified BDP + Huber-Kalman RTT + Closed-Form Optimal FEC Controller.
#[derive(Debug, Clone)]
pub struct JointBdpKalmanFecController {
    kalman: KalmanPadeEstimator,
    rtt_min_ms: f64,
    bw_est_mbps: f64,
    k: usize,
    r_max: usize,
    gamma_tail: f64,
    est_loss: f64,
    est_burst_prob: f64,
    last_lost: bool,
    observations: u64,
}

impl JointBdpKalmanFecController {
    /// Construct a new joint BDP-Kalman-FEC controller.
    pub fn new(
        initial_rtt_ms: f64,
        initial_bw_mbps: f64,
        k: usize,
        r_max: usize,
        gamma_tail: f64,
    ) -> Self {
        let init_rtt = if initial_rtt_ms.is_finite() && initial_rtt_ms > 0.0 {
            initial_rtt_ms.clamp(0.1, 60_000.0)
        } else {
            25.0
        };
        let init_bw = if initial_bw_mbps.is_finite() && initial_bw_mbps > 0.0 {
            initial_bw_mbps
        } else {
            100.0
        };
        let gamma = if gamma_tail.is_finite() && gamma_tail >= 0.0 {
            gamma_tail
        } else {
            4.0
        };
        Self {
            kalman: KalmanPadeEstimator::new(init_rtt),
            rtt_min_ms: init_rtt,
            bw_est_mbps: init_bw,
            k: k.max(1),
            r_max,
            gamma_tail: gamma,
            est_loss: 0.0,
            est_burst_prob: 0.0,
            last_lost: false,
            observations: 0,
        }
    }

    /// Feed a measured RTT sample into the Huber-robust [`KalmanPadeEstimator`] and
    /// update the propagation floor `rtt_min_ms`.
    pub fn observe_rtt(&mut self, measured_rtt_ms: f64) -> f64 {
        let filtered = self.kalman.observe(measured_rtt_ms);
        if filtered.is_finite() && filtered > 0.0 {
            if filtered < self.rtt_min_ms {
                self.rtt_min_ms = filtered;
            } else if self.kalman.changepoints_detected() > 0 && filtered > self.rtt_min_ms * 2.0 {
                // Allow rtt_min to gently relax upward after confirmed path handoffs.
                self.rtt_min_ms = 0.95 * self.rtt_min_ms + 0.05 * filtered;
            }
        }
        filtered
    }

    /// Feed a packet delivery (`false`) or erasure (`true`) observation to update
    /// online loss rate $p$ and conditional burstiness $\beta$.
    pub fn observe_packet_outcome(&mut self, lost: bool) {
        self.observations = self.observations.saturating_add(1);
        let alpha = (1.0 / (self.observations as f64)).max(0.01);
        let y = if lost { 1.0 } else { 0.0 };
        self.est_loss = ((1.0 - alpha) * self.est_loss + alpha * y).clamp(0.0, 1.0);

        if self.last_lost {
            let cond = if lost { 1.0 } else { 0.0 };
            self.est_burst_prob = (0.9 * self.est_burst_prob + 0.1 * cond).clamp(0.0, 0.99);
        } else if !lost {
            self.est_burst_prob *= 0.995;
        }
        self.last_lost = lost;
    }

    /// Update the estimated bottleneck bandwidth in Mbps.
    pub fn set_bandwidth_mbps(&mut self, bw_mbps: f64) {
        if bw_mbps.is_finite() && bw_mbps > 0.0 {
            self.bw_est_mbps = bw_mbps;
        }
    }

    /// Current Huber-Kalman filtered RTT in milliseconds.
    #[inline]
    pub fn rtt_kalman_ms(&self) -> f64 {
        self.kalman.rtt_ms()
    }

    /// Current tracked minimum propagation RTT in milliseconds.
    #[inline]
    pub fn rtt_min_ms(&self) -> f64 {
        self.rtt_min_ms
    }

    /// Current online estimated loss probability.
    #[inline]
    pub fn estimated_loss(&self) -> f64 {
        self.est_loss
    }

    /// Current online estimated burst continuation probability.
    #[inline]
    pub fn estimated_burst_prob(&self) -> f64 {
        self.est_burst_prob
    }

    /// Compute the current joint optimal FEC redundancy `r*` and BDP pacing rate.
    pub fn decide(&self) -> JointControlDecision {
        let rtt_k = self.kalman.rtt_ms();
        let (r_star, min_objective) = Self::select_optimal_fec_r(
            self.k,
            self.r_max,
            self.est_loss,
            self.est_burst_prob,
            rtt_k,
            self.rtt_min_ms,
            self.gamma_tail,
        );
        let stall_prob =
            Self::eval_burst_stall_prob(self.k, r_star, self.est_loss, self.est_burst_prob);
        let pacing_rate_mbps =
            Self::compute_joint_rate_mbps(self.bw_est_mbps, self.k, r_star, rtt_k, self.rtt_min_ms);

        JointControlDecision {
            k: self.k,
            r_star,
            min_objective,
            stall_prob,
            pacing_rate_mbps,
            rtt_kalman_ms: rtt_k,
            rtt_min_ms: self.rtt_min_ms,
            estimated_loss: self.est_loss,
            estimated_burst_prob: self.est_burst_prob,
        }
    }

    /// Associated wrapper around [`eval_burst_stall_prob`].
    #[inline]
    pub fn eval_burst_stall_prob(k: usize, r: usize, p_loss: f64, burst_prob: f64) -> f64 {
        eval_burst_stall_prob(k, r, p_loss, burst_prob)
    }

    /// Associated wrapper around [`select_optimal_fec_r`].
    #[inline]
    pub fn select_optimal_fec_r(
        k: usize,
        r_max: usize,
        p_loss: f64,
        burst_prob: f64,
        rtt_kalman_ms: f64,
        rtt_min_ms: f64,
        gamma_tail: f64,
    ) -> (usize, f64) {
        select_optimal_fec_r(
            k,
            r_max,
            p_loss,
            burst_prob,
            rtt_kalman_ms,
            rtt_min_ms,
            gamma_tail,
        )
    }

    /// Associated wrapper around [`compute_joint_rate_mbps`].
    #[inline]
    pub fn compute_joint_rate_mbps(
        bw_est_mbps: f64,
        k: usize,
        r_star: usize,
        rtt_kalman_ms: f64,
        rtt_min_ms: f64,
    ) -> f64 {
        compute_joint_rate_mbps(bw_est_mbps, k, r_star, rtt_kalman_ms, rtt_min_ms)
    }
}

// ============================================================================
// Breakthrough 13: ZipfBpeRansCodec
//   Rank-Remapped Zipf-Varint + 32-Bit rANS LLM Token-ID Stream Packer
// ============================================================================

/// Wire magic bytes `"WT"` (`0x57, 0x54`) for [`ZipfBpeRansCodec`].
pub const ZIPF_TOKEN_MAGIC: [u8; 2] = [0x57, 0x54];
/// Escape rank byte signaling a rare tail token stored in the ULEB128 side-stream.
const RANK_ESCAPE: u8 = 0xFF;
/// Maximum number of inline 1-byte ranks (`0..=254`).
const MAX_RANK_DICT_LEN: usize = 255;

/// Quantitative comparison of [`ZipfBpeRansCodec`] against Protobuf UTF-8 and
/// HTTP/3 + SSE JSON streaming on identical LLM token streams.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TokenStreamCodecComparison {
    pub num_tokens: usize,
    pub avg_token_utf8_bytes: usize,
    pub raw_u32_bytes: usize,
    pub wsp_zipf_rans_bytes: usize,
    pub protobuf_utf8_bytes: usize,
    pub http3_sse_json_bytes: usize,
    pub wsp_bytes_per_token: f64,
    pub protobuf_bytes_per_token: f64,
    pub http3_sse_bytes_per_token: f64,
    pub savings_vs_protobuf_pct: f64,
    pub savings_vs_http3_sse_pct: f64,
}

/// Rank-Remapped Zipf-Varint + 32-Bit rANS LLM BPE Token-ID Stream Packer.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZipfBpeRansCodec;

impl ZipfBpeRansCodec {
    /// Losslessly compress a stream of `u32` LLM BPE token IDs (`0..=u32::MAX`).
    ///
    /// Wire format:
    /// - Empty stream: `[0x57, 0x54, 0x00]`
    /// - Non-empty stream:
    ///   `[0x57, 0x54][uleb128 num_tokens][dict_len: u8][dict_uleb128...]`
    ///   `[uleb128 rank_wire_len][LzRansSuperCodec(ranks)][uleb128 tail_len][tail_uleb128...]`
    pub fn encode_token_ids(token_ids: &[u32]) -> Vec<u8> {
        let mut wire = Vec::with_capacity(16 + token_ids.len() * 2);
        wire.extend_from_slice(&ZIPF_TOKEN_MAGIC);
        wsp_varint::encode_uleb128_vec(token_ids.len() as u64, &mut wire);

        if token_ids.is_empty() {
            return wire;
        }

        // 1. Count token frequencies and build a deterministic frequency-ordered
        //    Rank-Remap Table of up to 255 recurring tokens (ranks 0..=254).
        let mut counts: HashMap<u32, usize> = HashMap::new();
        for &tok in token_ids {
            *counts.entry(tok).or_insert(0) += 1;
        }

        // Only promote tokens that occur >= 2 times so singleton tail tokens never
        // waste header bytes; fall back to top tokens if all tokens are frequent.
        let mut freq_list: Vec<(u32, usize)> = counts
            .into_iter()
            .filter(|&(_, c)| c >= 2)
            .collect();
        freq_list.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        freq_list.truncate(MAX_RANK_DICT_LEN);

        let dict: Vec<u32> = freq_list.iter().map(|&(tok, _)| tok).collect();
        let mut tok_to_rank: HashMap<u32, u8> = HashMap::with_capacity(dict.len());
        for (idx, &tok) in dict.iter().enumerate() {
            tok_to_rank.insert(tok, idx as u8);
        }

        // 2. Partition into 1-byte rank stream (0..=254, 0xFF escape) + ULEB128 tail stream.
        let mut ranks = Vec::with_capacity(token_ids.len());
        let mut tail_uleb = Vec::new();
        for &tok in token_ids {
            if let Some(&rank) = tok_to_rank.get(&tok) {
                ranks.push(rank);
            } else {
                ranks.push(RANK_ESCAPE);
                wsp_varint::encode_uleb128_vec(tok as u64, &mut tail_uleb);
            }
        }

        // 3. Entropy + LZ77 code the rank stream through LzRansSuperCodec so both
        //    Zipfian fractional-bit rANS and repeated code token phrases compress.
        let rank_encoded = LzRansSuperCodec::encode(&ranks);

        // 4. Emit self-delimiting wire frame.
        wire.push(dict.len() as u8);
        for &tok in &dict {
            wsp_varint::encode_uleb128_vec(tok as u64, &mut wire);
        }
        wsp_varint::encode_uleb128_vec(rank_encoded.wire.len() as u64, &mut wire);
        wire.extend_from_slice(&rank_encoded.wire);
        wsp_varint::encode_uleb128_vec(tail_uleb.len() as u64, &mut wire);
        wire.extend_from_slice(&tail_uleb);
        wire
    }

    /// Strictly fail-closed, decompression-bomb-proof decoder for [`ZipfBpeRansCodec`].
    ///
    /// Enforces `num_tokens <= max_tokens` BEFORE allocation, validates magic,
    /// dictionary bounds, rank stream length, ULEB128 bounds (`<= u32::MAX`), and
    /// exact consumption of both the outer frame and tail side-stream with zero panics.
    pub fn decode_token_ids(wire: &[u8], max_tokens: usize) -> Result<Vec<u32>, FrontierError> {
        if wire.len() < 3 || wire[0..2] != ZIPF_TOKEN_MAGIC {
            return Err(FrontierError::CorruptInput);
        }

        let mut cursor = 2usize;
        let (num_tokens_u64, consumed) =
            wsp_varint::decode_uleb128(&wire[cursor..]).map_err(|_| FrontierError::CorruptInput)?;
        cursor += consumed;
        let num_tokens =
            usize::try_from(num_tokens_u64).map_err(|_| FrontierError::CorruptInput)?;
        if num_tokens > max_tokens {
            return Err(FrontierError::BufferTooSmall);
        }

        if num_tokens == 0 {
            if cursor != wire.len() {
                return Err(FrontierError::CorruptInput);
            }
            return Ok(Vec::new());
        }

        let Some(&dict_len_u8) = wire.get(cursor) else {
            return Err(FrontierError::CorruptInput);
        };
        cursor += 1;
        let dict_len = dict_len_u8 as usize;

        let mut dict = Vec::with_capacity(dict_len);
        for _ in 0..dict_len {
            let (tok_u64, c) = wsp_varint::decode_uleb128(&wire[cursor..])
                .map_err(|_| FrontierError::CorruptInput)?;
            cursor += c;
            let tok = u32::try_from(tok_u64).map_err(|_| FrontierError::CorruptInput)?;
            dict.push(tok);
        }

        let (rank_wire_len_u64, c) =
            wsp_varint::decode_uleb128(&wire[cursor..]).map_err(|_| FrontierError::CorruptInput)?;
        cursor += c;
        let rank_wire_len =
            usize::try_from(rank_wire_len_u64).map_err(|_| FrontierError::CorruptInput)?;
        let rank_wire_end = cursor
            .checked_add(rank_wire_len)
            .ok_or(FrontierError::CorruptInput)?;
        if rank_wire_end > wire.len() {
            return Err(FrontierError::CorruptInput);
        }
        let rank_wire = &wire[cursor..rank_wire_end];
        cursor = rank_wire_end;

        let (tail_len_u64, c) =
            wsp_varint::decode_uleb128(&wire[cursor..]).map_err(|_| FrontierError::CorruptInput)?;
        cursor += c;
        let tail_len = usize::try_from(tail_len_u64).map_err(|_| FrontierError::CorruptInput)?;
        let tail_end = cursor
            .checked_add(tail_len)
            .ok_or(FrontierError::CorruptInput)?;
        if tail_end != wire.len() {
            return Err(FrontierError::CorruptInput);
        }
        let tail_wire = &wire[cursor..tail_end];

        let ranks = LzRansSuperCodec::decode(rank_wire, num_tokens)
            .map_err(|_| FrontierError::CorruptInput)?;
        if ranks.len() != num_tokens {
            return Err(FrontierError::CorruptInput);
        }

        let mut out = Vec::with_capacity(num_tokens);
        let mut tail_cursor = 0usize;
        for r in ranks {
            if r == RANK_ESCAPE {
                let (tok_u64, c) = wsp_varint::decode_uleb128(&tail_wire[tail_cursor..])
                    .map_err(|_| FrontierError::CorruptInput)?;
                tail_cursor += c;
                let tok = u32::try_from(tok_u64).map_err(|_| FrontierError::CorruptInput)?;
                out.push(tok);
            } else {
                let idx = r as usize;
                let Some(&tok) = dict.get(idx) else {
                    return Err(FrontierError::CorruptInput);
                };
                out.push(tok);
            }
        }

        if tail_cursor != tail_wire.len() {
            return Err(FrontierError::CorruptInput);
        }

        Ok(out)
    }

    /// Measure exact bytes/token of [`ZipfBpeRansCodec`] against minimal Protobuf
    /// length-delimited UTF-8 streaming (`message TokenDelta { uint32 seq = 1; string text = 2; }`)
    /// and minimal HTTP/3 + SSE JSON streaming (`data: {"choices":[{"index":0,"delta":{"content":"..."}}]}\n\n`).
    pub fn benchmark_vs_sse_and_protobuf(
        token_ids: &[u32],
        avg_token_utf8_bytes: usize,
    ) -> TokenStreamCodecComparison {
        let num_tokens = token_ids.len();
        let avg_utf8 = avg_token_utf8_bytes.max(1);
        let raw_u32_bytes = num_tokens * 4;
        let wsp_zipf_rans_bytes = Self::encode_token_ids(token_ids).len();

        // Exact minimal Protobuf length-delimited message size per token:
        // field 1 (seq: uint32) = 1B tag + uleb128(seq)
        // field 2 (text: string) = 1B tag + uleb128(avg_utf8) + avg_utf8
        // outer length delimiter = uleb128(msg_len)
        let text_field_len = 1 + wsp_varint::uleb128_len(avg_utf8 as u64) + avg_utf8;
        let mut protobuf_utf8_bytes = 0usize;
        for seq in 0..num_tokens {
            let seq_field_len = 1 + wsp_varint::uleb128_len(seq as u64);
            let msg_len = seq_field_len + text_field_len;
            protobuf_utf8_bytes += wsp_varint::uleb128_len(msg_len as u64) + msg_len;
        }

        // Minimal OpenAI-compatible SSE JSON envelope (58 bytes) + 2-byte H3 DATA header + UTF-8 text.
        const MIN_SSE_JSON_ENVELOPE_BYTES: usize = 58 + 2;
        let http3_sse_json_bytes = num_tokens * (MIN_SSE_JSON_ENVELOPE_BYTES + avg_utf8);

        let (wsp_bpt, pb_bpt, sse_bpt) = if num_tokens > 0 {
            let n = num_tokens as f64;
            (
                wsp_zipf_rans_bytes as f64 / n,
                protobuf_utf8_bytes as f64 / n,
                http3_sse_json_bytes as f64 / n,
            )
        } else {
            (0.0, 0.0, 0.0)
        };

        let savings_vs_protobuf_pct = if protobuf_utf8_bytes > 0 {
            ((protobuf_utf8_bytes as f64 - wsp_zipf_rans_bytes as f64)
                / protobuf_utf8_bytes as f64)
                * 100.0
        } else {
            0.0
        };
        let savings_vs_http3_sse_pct = if http3_sse_json_bytes > 0 {
            ((http3_sse_json_bytes as f64 - wsp_zipf_rans_bytes as f64)
                / http3_sse_json_bytes as f64)
                * 100.0
        } else {
            0.0
        };

        TokenStreamCodecComparison {
            num_tokens,
            avg_token_utf8_bytes: avg_utf8,
            raw_u32_bytes,
            wsp_zipf_rans_bytes,
            protobuf_utf8_bytes,
            http3_sse_json_bytes,
            wsp_bytes_per_token: wsp_bpt,
            protobuf_bytes_per_token: pb_bpt,
            http3_sse_bytes_per_token: sse_bpt,
            savings_vs_protobuf_pct,
            savings_vs_http3_sse_pct,
        }
    }
}

// ============================================================================
// Unit Tests & 2,000-Input Corrupt Fuzz Harness
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Local deterministic SplitMix64 PRNG for reproducible tests and fuzzing.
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

        fn next_f64(&mut self) -> f64 {
            ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
        }
    }

    fn build_synthetic_ide_context(num_files: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(num_files * 1600);
        for f in 0..num_files {
            out.extend_from_slice(
                format!(
                    "// FILE: crates/wsp-transport/src/module_{f:03}.rs\n\
                     pub struct PipelineStage{f:03} {{\n\
                     \x20   pub epoch: u64,\n\
                     \x20   pub window_bytes: usize,\n\
                     \x20   pub checksum: [u8; 32],\n\
                     }}\n\
                     impl PipelineStage{f:03} {{\n\
                     \x20   pub fn process_frame(&mut self, seq: u64, payload: &[u8]) -> usize {{\n\
                     \x20       let mut acc = self.epoch.wrapping_add(seq ^ {salt:#x});\n\
                     \x20       for (i, &b) in payload.iter().enumerate() {{\n\
                     \x20           acc = acc.rotate_left(7) ^ ((b as u64).wrapping_mul(0x9E37_{f:04X}));\n\
                     \x20           if (i & 63) == 0 {{ self.window_bytes = self.window_bytes.wrapping_add(b as usize); }}\n\
                     \x20       }}\n\
                     \x20       self.epoch = acc;\n\
                     \x20       (acc as usize) & 0xFFFF\n\
                     \x20   }}\n\
                     }}\n\n",
                    salt = 0x1000_0000u64 + (f as u64) * 7919
                )
                .as_bytes(),
            );
        }
        out
    }

    fn exact_binomial_tail(n: usize, r: usize, p: f64) -> f64 {
        let mut prob_le_r = 0.0f64;
        for m in 0..=r.min(n) {
            let mut binom = 1.0f64;
            for i in 0..m {
                binom *= (n - i) as f64 / (i + 1) as f64;
            }
            prob_le_r += binom * p.powi(m as i32) * (1.0 - p).powi((n - m) as i32);
        }
        (1.0 - prob_le_r).clamp(0.0, 1.0)
    }

    // ------------------------------------------------------------------------
    // Breakthrough 10 Tests: ContextMerkleDeltaCodec
    // ------------------------------------------------------------------------

    #[test]
    fn gear_table_is_deterministic_and_unique() {
        let set: HashSet<u64> = GEAR_TABLE.iter().copied().collect();
        assert_eq!(set.len(), 256);
        assert!(GEAR_TABLE.iter().all(|&v| v != 0));
    }

    #[test]
    fn cdc_chunk_bounds_and_insertion_shift_resilience() {
        let base = build_synthetic_ide_context(80); // ~55 KiB
        assert!(base.len() > 40_000);

        let chunks_a = gear_cdc_chunks(&base);
        assert!(chunks_a.len() > 20);
        let mut rebuilt = Vec::new();
        for (i, c) in chunks_a.iter().enumerate() {
            if i + 1 < chunks_a.len() {
                assert!(c.len() >= CDC_MIN_CHUNK, "chunk {i} below min: {}", c.len());
            }
            assert!(c.len() <= CDC_MAX_CHUNK, "chunk {i} above max: {}", c.len());
            rebuilt.extend_from_slice(c);
        }
        assert_eq!(rebuilt, base);

        // Insert 37 bytes in the middle (byte shift breaks fixed-size chunking completely,
        // whereas Gear-hash CDC preserves almost all downstream block IDs).
        let mid = base.len() / 2;
        let mut edited = Vec::with_capacity(base.len() + 37);
        edited.extend_from_slice(&base[..mid]);
        edited.extend_from_slice(b"/* mid-file developer live edit!! */ ");
        edited.extend_from_slice(&base[mid..]);

        let ids_a: HashSet<BlockId> = chunks_a.iter().map(|c| compute_block_id(c)).collect();
        let chunks_b = gear_cdc_chunks(&edited);
        let overlap = chunks_b
            .iter()
            .filter(|c| ids_a.contains(&compute_block_id(c)))
            .count();
        let reuse_ratio = overlap as f64 / chunks_b.len() as f64;
        assert!(
            reuse_ratio > 0.85,
            "expected >85% CDC chunk reuse after mid-file insertion, got {:.2}%",
            reuse_ratio * 100.0
        );
    }

    #[test]
    fn context_merkle_delta_multi_turn_ide_savings_and_lossless_roundtrip() {
        let (mut sender, mut receiver) = ContextMerkleDeltaCodec::default_pair();
        let mut doc = build_synthetic_ide_context(100); // ~68 KiB IDE context

        // Turn 1: Cold cache — all misses, compressed with LzRansSuperCodec.
        let (wire1, stats1) = sender.encode(&doc);
        let dec1 = receiver
            .decode(&wire1, doc.len() + 1024)
            .expect("turn 1 decode succeeds");
        assert_eq!(dec1, doc);
        assert_eq!(stats1.cache_hits, 0);
        assert!(stats1.cache_misses > 20);
        assert!(stats1.wire_bytes < stats1.raw_bytes);

        // Turns 2..=5: Small developer edits each turn -> >90% wire savings.
        for turn in 2..=5usize {
            let edit_pos = (doc.len() / 5) * (turn - 1);
            let patch = format!("// turn {turn} edit: let x = {turn} * 42;\n");
            doc.splice(edit_pos..edit_pos, patch.bytes());

            let (wire, stats) = sender.encode(&doc);
            let decoded = receiver
                .decode(&wire, doc.len() + 1024)
                .expect("multi-turn decode succeeds");
            assert_eq!(decoded, doc);
            assert!(stats.cache_hits > 20);
            assert!(
                stats.savings_pct > 90.0,
                "turn {turn}: expected >90% savings, got {:.2}% ({}B wire vs {}B raw)",
                stats.savings_pct,
                stats.wire_bytes,
                stats.raw_bytes
            );
            assert_eq!(sender.cache_len(), receiver.cache_len());
        }
    }

    #[test]
    fn context_merkle_delta_edge_cases_and_small_cache_eviction_lockstep() {
        let (mut sender, mut receiver) = ContextMerkleDeltaCodec::pair(4);

        // Empty + boundary lengths + repeated identical chunks inside one frame.
        let repeated_chunk = vec![b'A'; 4096];
        let mut double_chunk = Vec::new();
        double_chunk.extend_from_slice(&repeated_chunk);
        double_chunk.extend_from_slice(&repeated_chunk);

        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x42],
            vec![0x11; 255],
            vec![0x22; 256],
            vec![0x33; 4096],
            vec![0x44; 4097],
            double_chunk,
            build_synthetic_ide_context(25), // exceeds 4-block cache within a single frame!
        ];

        for case in &cases {
            let (wire, _) = sender.encode(case);
            let decoded = receiver
                .decode(&wire, case.len().max(1))
                .expect("edge-case decode succeeds");
            assert_eq!(&decoded, case);
            assert_eq!(sender.cache_len(), receiver.cache_len());
            assert!(sender.cache_len() <= 4);
        }
    }

    #[test]
    fn context_merkle_delta_fail_closed_and_atomic_rollback() {
        let (mut sender, mut receiver) = ContextMerkleDeltaCodec::pair(16);
        let doc1 = build_synthetic_ide_context(10);
        let (wire1, _) = sender.encode(&doc1);
        assert_eq!(receiver.decode(&wire1, doc1.len()).unwrap(), doc1);
        let cache_before = receiver.cache_len();

        // BufferTooSmall rejected prior to decode.
        assert_eq!(
            receiver.decode(&wire1, doc1.len() - 1),
            Err(FrontierError::BufferTooSmall)
        );
        assert_eq!(receiver.cache_len(), cache_before);

        // Construct a frame referencing an unknown BlockId -> must fail and rollback.
        let mut bogus = vec![CONTEXT_DELTA_MAGIC[0], CONTEXT_DELTA_MAGIC[1]];
        wsp_varint::encode_uleb128_vec(512, &mut bogus);
        wsp_varint::encode_uleb128_vec(1, &mut bogus);
        bogus.push(CHUNK_TAG_CACHE_REF);
        bogus.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);
        assert_eq!(receiver.decode(&bogus, 4096), Err(FrontierError::CorruptInput));
        assert_eq!(receiver.cache_len(), cache_before);

        // Next valid frame from sender must STILL decode cleanly (lockstep preserved!).
        let doc2 = build_synthetic_ide_context(12);
        let (wire2, _) = sender.encode(&doc2);
        assert_eq!(receiver.decode(&wire2, doc2.len()).unwrap(), doc2);
    }

    // ------------------------------------------------------------------------
    // Breakthrough 11 Tests: SpeculativeFimEngine
    // ------------------------------------------------------------------------

    #[test]
    fn cancel_epoch_frame_exact_12_byte_wire_roundtrip() {
        let frame = CancelEpochFrame::new(0x1122_3344, 0x5566_7788, CANCEL_EPOCH_FLAG_PREEMPT_LANE0);
        let wire = frame.encode();
        assert_eq!(wire.len(), 12);
        assert_eq!(CancelEpochFrame::decode(&wire), Ok(frame));

        // Wrong lengths and bad magic fail closed.
        assert_eq!(CancelEpochFrame::decode(&wire[..11]), Err(FrontierError::CorruptInput));
        let mut too_long = wire.to_vec();
        too_long.push(0);
        assert_eq!(CancelEpochFrame::decode(&too_long), Err(FrontierError::CorruptInput));
        let mut bad_magic = wire;
        bad_magic[0] ^= 0xFF;
        assert_eq!(CancelEpochFrame::decode(&bad_magic), Err(FrontierError::CorruptInput));
    }

    #[test]
    fn speculative_utility_and_scheduler_monotonic_preemption() {
        assert_eq!(speculative_utility(3, 4, 0.0, 0.01), 0.0);
        assert!((speculative_utility(4, 4, 0.0, 0.01) - 1.0).abs() < 1e-12);
        let u50 = speculative_utility(4, 4, 50.0, 0.01);
        let u100 = speculative_utility(4, 4, 100.0, 0.01);
        assert!((u50 - (-0.5f64).exp()).abs() < 1e-12);
        assert!(u100 < u50 && u100 > 0.0);
        assert_eq!(speculative_utility(4, 4, f64::NAN, 0.01), 0.0);

        let mut sched = SpeculativeFimEngine::scheduler(7);
        assert!(sched.admit_or_drop(1, 16));
        assert_eq!(sched.current_gen(), 1);

        let cancel = sched.preempt(5);
        assert_eq!(cancel.stream_id, 7);
        assert_eq!(cancel.new_gen_epoch, 5);
        assert_eq!(sched.current_gen(), 5);

        // Stale generations dropped in O(1) with 0 wire bytes forwarded.
        assert!(!sched.admit_or_drop(4, 24));
        assert!(!sched.admit_or_drop(0, 32));
        assert_eq!(sched.dropped_stale_tokens(), 2);
        assert_eq!(sched.dropped_stale_bytes(), 56);

        // Preempt with older generation is ignored monotonically.
        let stale_cancel = sched.preempt(2);
        assert_eq!(stale_cancel.new_gen_epoch, 5);
        assert!(sched.admit_or_drop(5, 16));
    }

    #[test]
    fn simulate_keystroke_burst_eliminates_over_85_pct_stale_waste() {
        for &(keys, interval, burst, rtt) in &[
            (10usize, 120.0f64, 32usize, 40.0f64),
            (12, 120.0, 24, 60.0),
            (8, 100.0, 32, 80.0),
        ] {
            let report = SpeculativeFimEngine::simulate_keystroke_burst(keys, interval, burst, rtt);
            assert_eq!(report.total_generated_tokens, (keys * burst) as u64);
            assert!(
                report.stale_token_waste_eliminated_pct > 85.0,
                "expected >85% stale-token elimination for rtt={rtt}ms, got {:.2}%",
                report.stale_token_waste_eliminated_pct
            );
            assert!(
                report.stale_byte_waste_eliminated_pct > 85.0,
                "expected >85% stale-byte elimination for rtt={rtt}ms, got {:.2}%",
                report.stale_byte_waste_eliminated_pct
            );
            assert!(report.wsp_mean_utility > report.http2_mean_utility * 3.0);
        }
    }

    // ------------------------------------------------------------------------
    // Breakthrough 12 Tests: JointBdpKalmanFecController
    // ------------------------------------------------------------------------

    #[test]
    fn burst_stall_prob_matches_exact_binomial_at_zero_burst_and_is_monotonic() {
        for &(k, r, p) in &[(8usize, 2usize, 0.03f64), (16, 3, 0.05), (10, 0, 0.02)] {
            let dp = eval_burst_stall_prob(k, r, p, 0.0);
            let exact = exact_binomial_tail(k + r, r, p);
            assert!(
                (dp - exact).abs() < 1e-12,
                "DP {dp} vs exact binomial {exact} for k={k}, r={r}, p={p}"
            );
        }

        // Monotonicity in r (more repair reduces stall probability) and burstiness.
        let p0 = eval_burst_stall_prob(16, 0, 0.03, 0.4);
        let p1 = eval_burst_stall_prob(16, 1, 0.03, 0.4);
        let p2 = eval_burst_stall_prob(16, 2, 0.03, 0.4);
        let p4 = eval_burst_stall_prob(16, 4, 0.03, 0.4);
        assert!(p0 > p1 && p1 > p2 && p2 > p4);

        let iid = eval_burst_stall_prob(16, 2, 0.03, 0.0);
        let bursty = eval_burst_stall_prob(16, 2, 0.03, 0.6);
        assert!(bursty > iid, "bursty channel must have higher stall prob than i.i.d.");

        assert_eq!(eval_burst_stall_prob(16, 2, 0.0, 0.5), 0.0);
        assert_eq!(eval_burst_stall_prob(16, 2, 1.0, 0.5), 1.0);
    }

    #[test]
    fn optimal_fec_zero_on_clean_fiber_and_adaptive_under_burst_loss() {
        // Strictly r* == 0 when p_loss <= 1e-6 (0% fiber overhead!).
        for &p in &[0.0, 1e-12, 1e-7, 1e-6] {
            let (r_star, obj) = select_optimal_fec_r(16, 8, p, 0.4, 20.0, 20.0, 5.0);
            assert_eq!(r_star, 0, "expected r*=0 on clean fiber p={p}");
            assert_eq!(obj, 0.0);
        }

        // Optimal minimal r* > 0 under 1%–5% burst loss.
        let (r_1pct, _) = select_optimal_fec_r(16, 8, 0.01, 0.3, 30.0, 20.0, 5.0);
        let (r_5pct, _) = select_optimal_fec_r(16, 8, 0.05, 0.5, 30.0, 20.0, 5.0);
        assert!((1..=8).contains(&r_1pct));
        assert!(r_5pct >= r_1pct && r_5pct <= 8);
    }

    #[test]
    fn joint_rate_and_stateful_controller_invariants() {
        let bw = 200.0;
        let k = 16;
        let r_star = 2;
        let max_bound = bw * (k as f64) / ((k + r_star) as f64);

        let clean_rate = compute_joint_rate_mbps(bw, k, r_star, 20.0, 20.0);
        assert!(clean_rate.is_finite() && clean_rate > 0.0);
        assert!((clean_rate - max_bound).abs() < 1e-9);

        let queued_rate = compute_joint_rate_mbps(bw, k, r_star, 40.0, 20.0);
        assert!(queued_rate.is_finite() && queued_rate > 0.0);
        assert!(queued_rate < clean_rate && queued_rate <= max_bound);

        // Non-finite / adversarial inputs still yield strictly positive finite rate.
        let adv = compute_joint_rate_mbps(f64::NAN, 0, 4, f64::INFINITY, -5.0);
        assert!(adv.is_finite() && adv > 0.0);

        // Stateful controller integrating KalmanPadeEstimator + online burst loss.
        let mut ctrl = JointBdpKalmanFecController::new(20.0, 100.0, 16, 8, 5.0);
        for _ in 0..30 {
            ctrl.observe_rtt(20.0);
            ctrl.observe_packet_outcome(false);
        }
        let d_clean = ctrl.decide();
        assert_eq!(d_clean.r_star, 0);
        assert!(d_clean.pacing_rate_mbps <= 100.0 && d_clean.pacing_rate_mbps > 0.0);

        // Inject bursty loss regime + mild RTT inflation.
        for i in 0..60 {
            ctrl.observe_rtt(28.0);
            let burst_drop = (i % 20) == 10 || (i % 20) == 11;
            ctrl.observe_packet_outcome(burst_drop);
        }
        let d_lossy = ctrl.decide();
        assert!(d_lossy.r_star > 0, "expected r*>0 under bursty loss");
        let cap = 100.0 * (16.0 / (16.0 + d_lossy.r_star as f64));
        assert!(d_lossy.pacing_rate_mbps > 0.0 && d_lossy.pacing_rate_mbps <= cap + 1e-9);
    }

    // ------------------------------------------------------------------------
    // Breakthrough 13 Tests: ZipfBpeRansCodec
    // ------------------------------------------------------------------------

    #[test]
    fn zipf_bpe_rans_roundtrip_edge_cases() {
        let edge_cases: Vec<Vec<u32>> = vec![
            vec![],
            vec![0],
            vec![250_000],
            vec![u32::MAX, 0, u32::MAX, 128, 16_384, 249_999],
            vec![42; 500],
            (0..600u32).collect(), // all unique (> 255)
        ];

        for tokens in &edge_cases {
            let wire = ZipfBpeRansCodec::encode_token_ids(tokens);
            let decoded = ZipfBpeRansCodec::decode_token_ids(&wire, tokens.len().max(1))
                .expect("edge-case token decode succeeds");
            assert_eq!(&decoded, tokens);
        }
    }

    #[test]
    fn zipf_bpe_rans_compresses_zipfian_code_stream_and_beats_baselines() {
        // Generate 2,000 realistic Zipf(alpha = 1.07) + code-phrase BPE token IDs in 0..=250_000.
        let mut rng = TestRng::new(0x5753_5054_2026_1337);
        let code_phrase: [u32; 8] = [11, 204, 15, 78, 16, 45, 92, 198]; // e.g. `fn foo(x) {\n`
        let mut tokens = Vec::with_capacity(2_000);

        while tokens.len() < 2_000 {
            let u = rng.next_f64();
            if u < 0.25 && tokens.len() + code_phrase.len() <= 2_000 {
                tokens.extend_from_slice(&code_phrase);
            } else {
                // Inverse-CDF approximation to Zipf(alpha = 1.07) over [1..=250_000].
                let z = rng.next_f64().clamp(1e-7, 1.0 - 1e-7);
                let rank = ((1.0 / z).powf(1.0 / 1.07)).floor() as u32;
                let tok = rank.min(250_000);
                tokens.push(tok);
            }
        }

        let wire = ZipfBpeRansCodec::encode_token_ids(&tokens);
        let decoded =
            ZipfBpeRansCodec::decode_token_ids(&wire, tokens.len()).expect("zipf decode succeeds");
        assert_eq!(decoded, tokens);

        let cmp = ZipfBpeRansCodec::benchmark_vs_sse_and_protobuf(&tokens, 4);
        assert!(
            cmp.wsp_bytes_per_token < 2.2,
            "expected <2.2 B/token on Zipf+code stream, got {:.3}",
            cmp.wsp_bytes_per_token
        );
        assert!(
            cmp.savings_vs_protobuf_pct > 70.0,
            "expected >70% savings vs Protobuf UTF-8, got {:.2}%",
            cmp.savings_vs_protobuf_pct
        );
        assert!(
            cmp.savings_vs_http3_sse_pct > 95.0,
            "expected >95% savings vs HTTP/3+SSE JSON, got {:.2}%",
            cmp.savings_vs_http3_sse_pct
        );

        // Decompression bomb guard: rejecting max_tokens < num_tokens cleanly.
        assert_eq!(
            ZipfBpeRansCodec::decode_token_ids(&wire, tokens.len() - 1),
            Err(FrontierError::BufferTooSmall)
        );
    }

    // ------------------------------------------------------------------------
    // 2,000-Input Fail-Closed Corrupt Fuzz Suite (Zero Panics)
    // ------------------------------------------------------------------------

    #[test]
    fn fuzz_2000_corrupt_inputs_zero_panics_across_all_decoders() {
        let mut rng = TestRng::new(0xF00D_CAFE_DEAD_BEEF);

        // Seed valid frames to mutate as well as pure random payloads.
        let (mut sender, mut receiver) = ContextMerkleDeltaCodec::pair(64);
        let sample_ctx = build_synthetic_ide_context(6);
        let (valid_ctx_wire, _) = sender.encode(&sample_ctx);
        assert_eq!(
            receiver.decode(&valid_ctx_wire, sample_ctx.len()).unwrap(),
            sample_ctx
        );

        let valid_cancel_wire = CancelEpochFrame::new(9, 42, CANCEL_EPOCH_FLAG_PREEMPT_LANE0).encode();
        let sample_tokens: Vec<u32> = (0..128).map(|i| (i % 19) * 17 + (i / 32) * 1000).collect();
        let valid_tok_wire = ZipfBpeRansCodec::encode_token_ids(&sample_tokens);

        let initial_cache_len = receiver.cache_len();

        for iter in 0..2_000usize {
            let mode = iter % 4;
            let buf: Vec<u8> = match mode {
                0 => {
                    // Pure random bytes of length 0..=192
                    let len = (rng.next_u64() as usize) % 193;
                    let mut v = vec![0u8; len];
                    for b in &mut v {
                        *b = (rng.next_u64() & 0xFF) as u8;
                    }
                    v
                }
                1 => {
                    // Mutated / truncated ContextMerkleDelta frame
                    let mut v = valid_ctx_wire.clone();
                    let cut = ((rng.next_u64() as usize) % (v.len() + 1)).max(1).min(v.len());
                    v.truncate(cut);
                    let flips = 1 + ((rng.next_u64() as usize) % 4);
                    for _ in 0..flips {
                        let idx = (rng.next_u64() as usize) % v.len();
                        v[idx] ^= ((rng.next_u64() & 0xFF) as u8).max(1);
                    }
                    v
                }
                2 => {
                    // Mutated / truncated ZipfBpeRansCodec frame
                    let mut v = valid_tok_wire.clone();
                    let cut = ((rng.next_u64() as usize) % (v.len() + 1)).max(1).min(v.len());
                    v.truncate(cut);
                    let flips = 1 + ((rng.next_u64() as usize) % 4);
                    for _ in 0..flips {
                        let idx = (rng.next_u64() as usize) % v.len();
                        v[idx] ^= ((rng.next_u64() & 0xFF) as u8).max(1);
                    }
                    v
                }
                _ => {
                    // Mutated CancelEpochFrame or decompression-bomb header
                    if iter % 8 == 3 {
                        let mut v = valid_cancel_wire.to_vec();
                        let idx = (rng.next_u64() as usize) % v.len();
                        v[idx] ^= 0x5A;
                        v
                    } else {
                        // Crafted giant orig_len / num_tokens header bomb
                        let mut v = vec![0x57, if iter % 2 == 0 { 0x43 } else { 0x54 }];
                        wsp_varint::encode_uleb128_vec(u64::MAX / 2, &mut v);
                        wsp_varint::encode_uleb128_vec(1_000_000, &mut v);
                        v
                    }
                }
            };

            let _ = receiver.decode(&buf, 64 * 1024);
            let _ = CancelEpochFrame::decode(&buf);
            let _ = ZipfBpeRansCodec::decode_token_ids(&buf, 16_384);
        }

        // Receiver must remain healthy and bounded after 2,000 hostile fuzz inputs.
        assert!(receiver.cache_len() <= 64);
        assert!(receiver.cache_len() >= initial_cache_len.min(64));
    }
}
