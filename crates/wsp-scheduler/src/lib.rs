//! Standalone, `#![forbid(unsafe_code)]`, zero-dependency 3-lane preemptive
//! anti-Head-of-Line (anti-HOL) priority scheduler for WSP.
//!
//! # Architecture
//! - **3 Strict Preemptive Lanes ([`Lane`])**: `Control` > `Interactive` > `Bulk`.
//! - **Causal Snapshot-Before-Patch Ordering**: While `snapshot_pending` is active
//!   (either automatically via queued [`BoundedPriorityScheduler::push_snapshot_chunk`]
//!   items or explicitly via [`BoundedPriorityScheduler::set_snapshot_pending`]),
//!   subscription `Patch`es never overtake pending `Snapshot` chunks, while
//!   `Control` frames and non-patch `Interactive` RPCs / AI token streams still
//!   preempt `Bulk` immediately in O(1).
//! - **4 KiB Anti-HOL Bulk Slicing**: [`slice_bulk_payload`] (default
//!   [`DEFAULT_BULK_CHUNK_SIZE`] = `4096` bytes) breaks large bulk transfers into
//!   preemptable chunks so bulk traffic cannot monopolize the wire.
//! - **Hard Memory Bound (`max_queued_bytes`)**: Fails closed with
//!   [`QueueError::Overflow`] and clears all lanes immediately on DoS flooding.
//! - **Synchronous Revocation Purge**: [`BoundedPriorityScheduler::revoke_and_purge`]
//!   wipes all lanes atomically and permanently refuses all subsequent enqueues
//!   and dequeues with [`QueueError::Revoked`].
//! - **Contiguous Coalescing**: [`BoundedPriorityScheduler::push_coalescing`]
//!   coalesces back-to-back streaming patches in-place without duplicating
//!   frame headers.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::error::Error;
use std::fmt;

/// Default 4 KiB anti-HOL chunk size for slicing bulk payloads so bulk
/// transfers never block interactive commands or AI token streams.
pub const DEFAULT_BULK_CHUNK_SIZE: usize = 4096;

/// Scheduling priority lane with strict preemptive dequeue precedence:
/// `Control` > `Interactive` > `Bulk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lane {
    /// Highest priority: heartbeats, flow-control credits, auth/revocation,
    /// errors, cancellations, and reset frames.
    Control,
    /// Medium priority: low-latency RPC invocations/responses, AI token
    /// streams, and subscription patches.
    Interactive,
    /// Lowest priority: large snapshots, file transfers, and background bulk
    /// payloads sliced into small anti-HOL chunks.
    Bulk,
}

impl Lane {
    /// Numeric priority rank where a smaller number means higher priority
    /// (`Control` = 0, `Interactive` = 1, `Bulk` = 2).
    #[inline]
    #[must_use]
    pub const fn priority_rank(self) -> u8 {
        match self {
            Lane::Control => 0,
            Lane::Interactive => 1,
            Lane::Bulk => 2,
        }
    }
}

/// Errors returned by [`BoundedPriorityScheduler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueueError {
    /// Enqueueing the item would exceed the hard `max_queued_bytes` memory cap.
    /// All lanes have been cleared fail-closed to prevent unbounded RAM growth.
    Overflow {
        attempted_bytes: usize,
        queued_bytes: usize,
        max_queued_bytes: usize,
    },
    /// The scheduler was synchronously revoked via
    /// [`BoundedPriorityScheduler::revoke_and_purge`]; all further enqueues and
    /// dequeues are permanently refused.
    Revoked,
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QueueError::Overflow {
                attempted_bytes,
                queued_bytes,
                max_queued_bytes,
            } => write!(
                f,
                "scheduler queue overflow: attempted {attempted_bytes}B with {queued_bytes}B queued (max {max_queued_bytes}B)"
            ),
            QueueError::Revoked => {
                f.write_str("scheduler permanently revoked; all lanes purged")
            }
        }
    }
}

impl Error for QueueError {}

/// Outcome of a [`BoundedPriorityScheduler::push_coalescing`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Item was pushed as a distinct entry at the back of the target lane.
    Enqueued,
    /// Item was merged in-place into the contiguous tail entry of the lane.
    Coalesced,
}

/// Live telemetry snapshot of [`BoundedPriorityScheduler`] lane depths, memory
/// accounting, coalescing effectiveness, and terminal fault states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LaneStats {
    pub control_len: usize,
    pub interactive_len: usize,
    pub bulk_len: usize,
    pub queued_bytes: usize,
    pub total_enqueued: u64,
    pub total_dequeued: u64,
    pub total_coalesced: u64,
    pub revoked: bool,
    pub overflowed: bool,
}

impl LaneStats {
    /// Total number of items currently queued across all three lanes.
    #[inline]
    #[must_use]
    pub const fn total_len(&self) -> usize {
        self.control_len + self.interactive_len + self.bulk_len
    }

    /// Fraction of submitted items absorbed via contiguous coalescing in
    /// `[0.0, 1.0]`, computed as `total_coalesced / (total_enqueued + total_coalesced)`.
    #[inline]
    #[must_use]
    pub fn coalescing_ratio(&self) -> f64 {
        let total_submitted = self.total_enqueued.saturating_add(self.total_coalesced);
        if total_submitted == 0 {
            0.0
        } else {
            self.total_coalesced as f64 / total_submitted as f64
        }
    }
}

/// Zero-copy slice metadata emitted by [`slice_bulk_chunks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkChunk<'a> {
    pub chunk_index: usize,
    pub total_chunks: usize,
    pub byte_offset: usize,
    pub is_final: bool,
    pub data: &'a [u8],
}

/// Slices a bulk payload into zero-copy chunks of at most `chunk_size` bytes
/// (defaulting to [`DEFAULT_BULK_CHUNK_SIZE`] = `4096` bytes if `chunk_size == 0`)
/// so bulk transfers can be interleaved between `Control` and `Interactive`
/// frames without inducing Head-of-Line blocking.
#[must_use]
pub fn slice_bulk_payload(payload: &[u8], chunk_size: usize) -> Vec<&[u8]> {
    if payload.is_empty() {
        return Vec::new();
    }
    let effective = if chunk_size == 0 {
        DEFAULT_BULK_CHUNK_SIZE
    } else {
        chunk_size
    };
    payload.chunks(effective).collect()
}

/// Slices a bulk payload into [`BulkChunk`] descriptors carrying chunk index,
/// total chunk count, byte offset, and final-chunk marker.
#[must_use]
pub fn slice_bulk_chunks(payload: &[u8], chunk_size: usize) -> Vec<BulkChunk<'_>> {
    let slices = slice_bulk_payload(payload, chunk_size);
    let total_chunks = slices.len();
    let mut offset = 0usize;
    slices
        .into_iter()
        .enumerate()
        .map(|(idx, data)| {
            let chunk = BulkChunk {
                chunk_index: idx,
                total_chunks,
                byte_offset: offset,
                is_final: idx + 1 == total_chunks,
                data,
            };
            offset += data.len();
            chunk
        })
        .collect()
}

#[derive(Debug, Clone)]
struct QueueEntry<T> {
    item: T,
    byte_len: usize,
    seq: u64,
    is_snapshot_chunk: bool,
}

/// Runtime-agnostic, memory-bounded 3-lane preemptive anti-HOL priority
/// scheduler with causal snapshot-before-patch ordering, contiguous coalescing,
/// and synchronous revocation purge.
#[derive(Debug, Clone)]
pub struct BoundedPriorityScheduler<T> {
    control: VecDeque<QueueEntry<T>>,
    /// Non-patch interactive items (RPCs, AI tokens): ALWAYS preempt `Bulk`,
    /// even while a snapshot is pending.
    interactive_rpc: VecDeque<QueueEntry<T>>,
    /// Subscription patch items: preempt normal `Bulk`, but wait behind
    /// pending `Snapshot` chunks whenever `is_snapshot_pending()` is `true`.
    interactive_patch: VecDeque<QueueEntry<T>>,
    bulk: VecDeque<QueueEntry<T>>,

    max_queued_bytes: usize,
    queued_bytes: usize,
    next_seq: u64,

    pending_snapshot_chunks: usize,
    manual_snapshot_pending: bool,

    total_enqueued: u64,
    total_dequeued: u64,
    total_coalesced: u64,

    revoked: bool,
    overflowed: bool,
}

impl<T> BoundedPriorityScheduler<T> {
    /// Creates a new [`BoundedPriorityScheduler`] enforcing a strict
    /// `max_queued_bytes` memory cap across all three lanes combined.
    #[must_use]
    pub fn new(max_queued_bytes: usize) -> Self {
        Self {
            control: VecDeque::new(),
            interactive_rpc: VecDeque::new(),
            interactive_patch: VecDeque::new(),
            bulk: VecDeque::new(),
            max_queued_bytes,
            queued_bytes: 0,
            next_seq: 0,
            pending_snapshot_chunks: 0,
            manual_snapshot_pending: false,
            total_enqueued: 0,
            total_dequeued: 0,
            total_coalesced: 0,
            revoked: false,
            overflowed: false,
        }
    }

    /// Returns the configured hard maximum queued byte capacity.
    #[inline]
    #[must_use]
    pub const fn max_queued_bytes(&self) -> usize {
        self.max_queued_bytes
    }

    /// Explicitly sets or clears an external `snapshot_pending` causal barrier.
    ///
    /// Note that [`Self::push_snapshot_chunk`] also maintains an automatic
    /// pending-chunk counter; [`Self::is_snapshot_pending`] is `true` whenever
    /// EITHER the manual flag is set OR at least one snapshot chunk remains
    /// queued in `Bulk`.
    #[inline]
    pub fn set_snapshot_pending(&mut self, pending: bool) {
        self.manual_snapshot_pending = pending;
    }

    /// Returns `true` if a snapshot is currently pending (holding subscription
    /// `Patch`es behind `Bulk` snapshot chunks while still allowing `Control`
    /// and non-patch `Interactive` RPCs to preempt `Bulk` immediately).
    #[inline]
    #[must_use]
    pub const fn is_snapshot_pending(&self) -> bool {
        self.manual_snapshot_pending || self.pending_snapshot_chunks > 0
    }

    /// Clears the fail-closed `overflowed` latch after the caller has handled
    /// the slow-consumer error. Has NO effect if the scheduler is permanently
    /// `revoked`.
    pub fn reset_overflow(&mut self) -> Result<(), QueueError> {
        if self.revoked {
            return Err(QueueError::Revoked);
        }
        self.overflowed = false;
        Ok(())
    }

    /// Atomically clears all three lanes and permanently marks the scheduler as
    /// revoked. Every subsequent enqueue and dequeue fails with
    /// [`QueueError::Revoked`].
    ///
    /// Returns the total number of queued items purged.
    pub fn revoke_and_purge(&mut self) -> usize {
        let purged = self.clear_all_lanes();
        self.revoked = true;
        purged
    }

    /// Returns a live [`LaneStats`] telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> LaneStats {
        LaneStats {
            control_len: self.control.len(),
            interactive_len: self.interactive_rpc.len() + self.interactive_patch.len(),
            bulk_len: self.bulk.len(),
            queued_bytes: self.queued_bytes,
            total_enqueued: self.total_enqueued,
            total_dequeued: self.total_dequeued,
            total_coalesced: self.total_coalesced,
            revoked: self.revoked,
            overflowed: self.overflowed,
        }
    }

    /// Returns `true` if all three lanes are empty.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.control.is_empty()
            && self.interactive_rpc.is_empty()
            && self.interactive_patch.is_empty()
            && self.bulk.is_empty()
    }

    /// Enqueues a regular (non-patch, non-snapshot-chunk) item into `lane` with
    /// explicit byte accounting `byte_len`.
    pub fn push(&mut self, lane: Lane, item: T, byte_len: usize) -> Result<(), QueueError> {
        self.push_internal(lane, item, byte_len, false, false)
    }

    /// Enqueues a subscription `Patch` into [`Lane::Interactive`].
    ///
    /// - Preempts normal [`Lane::Bulk`] traffic when no snapshot is pending.
    /// - Never overtakes pending `Snapshot` chunks while
    ///   [`Self::is_snapshot_pending`] is `true`.
    pub fn push_patch(&mut self, item: T, byte_len: usize) -> Result<(), QueueError> {
        self.push_internal(Lane::Interactive, item, byte_len, true, false)
    }

    /// Enqueues a `Snapshot` chunk into [`Lane::Bulk`] and automatically
    /// activates the `snapshot_pending` causal barrier until all queued
    /// snapshot chunks have been dequeued.
    pub fn push_snapshot_chunk(&mut self, item: T, byte_len: usize) -> Result<(), QueueError> {
        self.push_internal(Lane::Bulk, item, byte_len, false, true)
    }

    /// Enqueues an item with a built-in contiguous coalescing hook.
    ///
    /// If the target lane (or patch sub-lane when `is_patch == true`) has a
    /// contiguous tail item, `try_coalesce(&mut tail_item, incoming_item)` is
    /// invoked:
    /// - Return `Ok(new_tail_byte_len)` if the incoming item was coalesced into
    ///   the existing tail item (reporting the new combined byte length so
    ///   deduplicated headers/frames are accurately reflected in
    ///   `queued_bytes`).
    /// - Return `Err(incoming_item)` if the items cannot be coalesced (e.g.,
    ///   different resource/subscription or batch limit reached); the item is
    ///   then enqueued normally at the tail.
    pub fn push_coalescing<F>(
        &mut self,
        lane: Lane,
        item: T,
        byte_len: usize,
        is_patch: bool,
        try_coalesce: F,
    ) -> Result<EnqueueOutcome, QueueError>
    where
        F: FnOnce(&mut T, T) -> Result<usize, T>,
    {
        self.check_accepting(byte_len)?;

        // Locate the contiguous tail entry eligible for coalescing.
        let can_coalesce_tail = match lane {
            Lane::Control => self.control.back_mut(),
            Lane::Interactive => {
                if is_patch {
                    self.interactive_patch.back_mut()
                } else {
                    self.interactive_rpc.back_mut()
                }
            }
            // Never coalesce a regular bulk item into a snapshot chunk.
            Lane::Bulk => self
                .bulk
                .back_mut()
                .filter(|entry| !entry.is_snapshot_chunk),
        };

        let remaining_item = if let Some(tail) = can_coalesce_tail {
            let old_tail_bytes = tail.byte_len;
            match try_coalesce(&mut tail.item, item) {
                Ok(new_tail_bytes) => {
                    let base = self.queued_bytes.saturating_sub(old_tail_bytes);
                    let new_total = base.saturating_add(new_tail_bytes);
                    if new_total > self.max_queued_bytes {
                        let prev_queued = self.queued_bytes;
                        self.trigger_overflow();
                        return Err(QueueError::Overflow {
                            attempted_bytes: new_tail_bytes,
                            queued_bytes: prev_queued,
                            max_queued_bytes: self.max_queued_bytes,
                        });
                    }
                    tail.byte_len = new_tail_bytes;
                    self.queued_bytes = new_total;
                    self.total_coalesced = self.total_coalesced.saturating_add(1);
                    return Ok(EnqueueOutcome::Coalesced);
                }
                Err(unmerged) => unmerged,
            }
        } else {
            item
        };

        let effective_is_patch = matches!(lane, Lane::Interactive) && is_patch;
        self.push_internal(lane, remaining_item, byte_len, effective_is_patch, false)?;
        Ok(EnqueueOutcome::Enqueued)
    }

    /// Convenience wrapper around [`Self::push_coalescing`] for streaming
    /// subscription patches in [`Lane::Interactive`].
    pub fn push_patch_coalescing<F>(
        &mut self,
        item: T,
        byte_len: usize,
        try_coalesce: F,
    ) -> Result<EnqueueOutcome, QueueError>
    where
        F: FnOnce(&mut T, T) -> Result<usize, T>,
    {
        self.push_coalescing(Lane::Interactive, item, byte_len, true, try_coalesce)
    }

    /// Dequeues the next highest-priority ready item, returning `Ok(Some(item))`,
    /// `Ok(None)` if no ready item is available, or `Err(QueueError::Revoked)`
    /// if the scheduler has been revoked.
    pub fn pop(&mut self) -> Result<Option<T>, QueueError> {
        Ok(self.pop_with_lane()?.map(|(_, item)| item))
    }

    /// Dequeues the next highest-priority ready item together with its source
    /// [`Lane`].
    ///
    /// Strict dequeue precedence:
    /// 1. [`Lane::Control`] (always first).
    /// 2. [`Lane::Interactive`] non-patch RPCs/tokens (always preempt `Bulk`).
    ///    When `is_snapshot_pending() == false`, non-patch RPCs and `Patch`es
    ///    drain in exact arrival FIFO order ahead of `Bulk`.
    /// 3. [`Lane::Interactive`] subscription `Patch`es when
    ///    `is_snapshot_pending() == false`.
    /// 4. [`Lane::Bulk`] (including pending `Snapshot` chunks, which therefore
    ///    drain strictly BEFORE waiting subscription `Patch`es!).
    pub fn pop_with_lane(&mut self) -> Result<Option<(Lane, T)>, QueueError> {
        if self.revoked {
            return Err(QueueError::Revoked);
        }

        // 1. Control lane always preempts everything.
        if let Some(entry) = self.control.pop_front() {
            return Ok(Some((Lane::Control, self.finish_pop(entry))));
        }

        let snapshot_pending = self.is_snapshot_pending();

        // 2 & 3. Interactive lane:
        // - If snapshot_pending is FALSE, drain RPCs and Patches in arrival FIFO
        //   order (both ahead of Bulk).
        // - If snapshot_pending is TRUE, ONLY drain non-patch Interactive RPCs
        //   (preempting Bulk immediately), holding Patches behind Bulk snapshots.
        if !snapshot_pending {
            match (self.interactive_rpc.front(), self.interactive_patch.front()) {
                (Some(rpc), Some(patch)) => {
                    let entry = if rpc.seq <= patch.seq {
                        self.interactive_rpc.pop_front().expect("checked Some")
                    } else {
                        self.interactive_patch.pop_front().expect("checked Some")
                    };
                    return Ok(Some((Lane::Interactive, self.finish_pop(entry))));
                }
                (Some(_), None) => {
                    let entry = self.interactive_rpc.pop_front().expect("checked Some");
                    return Ok(Some((Lane::Interactive, self.finish_pop(entry))));
                }
                (None, Some(_)) => {
                    let entry = self.interactive_patch.pop_front().expect("checked Some");
                    return Ok(Some((Lane::Interactive, self.finish_pop(entry))));
                }
                (None, None) => {}
            }
        } else if let Some(entry) = self.interactive_rpc.pop_front() {
            return Ok(Some((Lane::Interactive, self.finish_pop(entry))));
        }

        // 4. Bulk lane (drains pending Snapshot chunks before waiting Patches).
        if let Some(entry) = self.bulk.pop_front() {
            if entry.is_snapshot_chunk {
                self.pending_snapshot_chunks = self.pending_snapshot_chunks.saturating_sub(1);
            }
            return Ok(Some((Lane::Bulk, self.finish_pop(entry))));
        }

        Ok(None)
    }

    fn finish_pop(&mut self, entry: QueueEntry<T>) -> T {
        self.queued_bytes = self.queued_bytes.saturating_sub(entry.byte_len);
        self.total_dequeued = self.total_dequeued.saturating_add(1);
        entry.item
    }

    fn check_accepting(&self, attempted_bytes: usize) -> Result<(), QueueError> {
        if self.revoked {
            return Err(QueueError::Revoked);
        }
        if self.overflowed {
            return Err(QueueError::Overflow {
                attempted_bytes,
                queued_bytes: self.queued_bytes,
                max_queued_bytes: self.max_queued_bytes,
            });
        }
        Ok(())
    }

    fn push_internal(
        &mut self,
        lane: Lane,
        item: T,
        byte_len: usize,
        is_patch: bool,
        is_snapshot_chunk: bool,
    ) -> Result<(), QueueError> {
        self.check_accepting(byte_len)?;

        let Some(new_total) = self.queued_bytes.checked_add(byte_len) else {
            let prev_queued = self.queued_bytes;
            self.trigger_overflow();
            return Err(QueueError::Overflow {
                attempted_bytes: byte_len,
                queued_bytes: prev_queued,
                max_queued_bytes: self.max_queued_bytes,
            });
        };

        if new_total > self.max_queued_bytes {
            let prev_queued = self.queued_bytes;
            self.trigger_overflow();
            return Err(QueueError::Overflow {
                attempted_bytes: byte_len,
                queued_bytes: prev_queued,
                max_queued_bytes: self.max_queued_bytes,
            });
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let entry = QueueEntry {
            item,
            byte_len,
            seq,
            is_snapshot_chunk,
        };

        match lane {
            Lane::Control => self.control.push_back(entry),
            Lane::Interactive => {
                if is_patch {
                    self.interactive_patch.push_back(entry);
                } else {
                    self.interactive_rpc.push_back(entry);
                }
            }
            Lane::Bulk => {
                if is_snapshot_chunk {
                    self.pending_snapshot_chunks = self.pending_snapshot_chunks.saturating_add(1);
                }
                self.bulk.push_back(entry);
            }
        }

        self.queued_bytes = new_total;
        self.total_enqueued = self.total_enqueued.saturating_add(1);
        Ok(())
    }

    fn trigger_overflow(&mut self) {
        self.clear_all_lanes();
        self.overflowed = true;
    }

    fn clear_all_lanes(&mut self) -> usize {
        let count = self.control.len()
            + self.interactive_rpc.len()
            + self.interactive_patch.len()
            + self.bulk.len();
        self.control.clear();
        self.interactive_rpc.clear();
        self.interactive_patch.clear();
        self.bulk.clear();
        self.queued_bytes = 0;
        self.pending_snapshot_chunks = 0;
        count
    }
}

// ============================================================================
// Comprehensive Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_preemption_under_10000_bulk_items() {
        let mut sched: BoundedPriorityScheduler<String> =
            BoundedPriorityScheduler::new(16 * 1024 * 1024);

        // Flood 10,000 bulk items first.
        for i in 0..10_000 {
            sched.push(Lane::Bulk, format!("bulk-{i}"), 64).unwrap();
        }
        assert_eq!(sched.stats().bulk_len, 10_000);

        // Enqueue Interactive RPCs and Control frames AFTER the 10,000 bulk items.
        sched
            .push(Lane::Interactive, "rpc-1".into(), 32)
            .unwrap();
        sched
            .push(Lane::Interactive, "ai-token-2".into(), 32)
            .unwrap();
        sched
            .push(Lane::Control, "heartbeat-1".into(), 16)
            .unwrap();
        sched
            .push(Lane::Control, "flow-credit-2".into(), 16)
            .unwrap();

        // Control MUST dequeue #1 and #2.
        assert_eq!(
            sched.pop_with_lane().unwrap(),
            Some((Lane::Control, "heartbeat-1".into()))
        );
        assert_eq!(
            sched.pop_with_lane().unwrap(),
            Some((Lane::Control, "flow-credit-2".into()))
        );

        // Interactive MUST dequeue #3 and #4 immediately ahead of all 10,000 bulk items.
        assert_eq!(
            sched.pop_with_lane().unwrap(),
            Some((Lane::Interactive, "rpc-1".into()))
        );
        assert_eq!(
            sched.pop_with_lane().unwrap(),
            Some((Lane::Interactive, "ai-token-2".into()))
        );

        // Only now does Bulk start draining in FIFO order.
        assert_eq!(
            sched.pop_with_lane().unwrap(),
            Some((Lane::Bulk, "bulk-0".into()))
        );

        // Mid-bulk preemption: another Control frame jumps straight to front.
        sched
            .push(Lane::Control, "cancel-urgent".into(), 16)
            .unwrap();
        assert_eq!(
            sched.pop_with_lane().unwrap(),
            Some((Lane::Control, "cancel-urgent".into()))
        );
        assert_eq!(
            sched.pop_with_lane().unwrap(),
            Some((Lane::Bulk, "bulk-1".into()))
        );
    }

    #[test]
    fn bulk_4kib_slicing_roundtrip_and_zero_guard() {
        // Empty payload -> 0 chunks.
        assert!(slice_bulk_payload(b"", DEFAULT_BULK_CHUNK_SIZE).is_empty());
        assert!(slice_bulk_chunks(b"", DEFAULT_BULK_CHUNK_SIZE).is_empty());

        // Non-aligned 25 KiB + 137 B payload.
        let payload: Vec<u8> = (0..(25 * 1024 + 137))
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();

        // Default 4 KiB chunking (including chunk_size == 0 safe fallback).
        let chunks = slice_bulk_payload(&payload, DEFAULT_BULK_CHUNK_SIZE);
        let fallback_chunks = slice_bulk_payload(&payload, 0);
        assert_eq!(chunks, fallback_chunks);
        assert_eq!(chunks.len(), 7); // 6 * 4096 + 1161 = 25737
        for &c in &chunks[..6] {
            assert_eq!(c.len(), 4096);
        }
        assert_eq!(chunks[6].len(), payload.len() - 6 * 4096);

        // Exact byte-for-byte roundtrip reassembly.
        let reassembled: Vec<u8> = chunks.into_iter().flatten().copied().collect();
        assert_eq!(reassembled, payload);

        // Metadata descriptors roundtrip.
        let meta_chunks = slice_bulk_chunks(&payload, DEFAULT_BULK_CHUNK_SIZE);
        assert_eq!(meta_chunks.len(), 7);
        let mut rebuilt = Vec::with_capacity(payload.len());
        for (i, ch) in meta_chunks.iter().enumerate() {
            assert_eq!(ch.chunk_index, i);
            assert_eq!(ch.total_chunks, 7);
            assert_eq!(ch.byte_offset, rebuilt.len());
            assert_eq!(ch.is_final, i == 6);
            rebuilt.extend_from_slice(ch.data);
        }
        assert_eq!(rebuilt, payload);
    }

    #[test]
    fn causal_snapshot_before_patch_while_interactive_rpc_preempts_bulk() {
        let mut sched: BoundedPriorityScheduler<&'static str> =
            BoundedPriorityScheduler::new(64 * 1024);

        // Queue 2 snapshot chunks in Bulk, followed by a regular bulk transfer.
        sched.push_snapshot_chunk("snap-chunk-1", 4096).unwrap();
        sched.push_snapshot_chunk("snap-chunk-2", 4096).unwrap();
        sched.push(Lane::Bulk, "file-transfer-1", 4096).unwrap();
        assert!(sched.is_snapshot_pending());

        // Subscription patches arrive while snapshot chunks are still pending.
        sched.push_patch("patch-1", 64).unwrap();
        sched.push_patch("patch-2", 64).unwrap();

        // A non-patch Interactive RPC and a Control frame arrive simultaneously.
        sched.push(Lane::Interactive, "invoke-rpc-ok", 64).unwrap();
        sched.push(Lane::Control, "heartbeat", 16).unwrap();

        // 1. Control dequeues first.
        assert_eq!(sched.pop().unwrap(), Some("heartbeat"));
        // 2. Non-patch Interactive RPC IMMEDIATELY preempts Bulk snapshots!
        assert_eq!(sched.pop().unwrap(), Some("invoke-rpc-ok"));
        // 3 & 4. Snapshot chunks drain BEFORE Patches (causal ordering preserved!).
        assert_eq!(sched.pop().unwrap(), Some("snap-chunk-1"));
        assert!(sched.is_snapshot_pending());
        assert_eq!(sched.pop().unwrap(), Some("snap-chunk-2"));
        assert!(!sched.is_snapshot_pending());
        // 5 & 6. Patches now drain IMMEDIATELY ahead of normal Bulk traffic!
        assert_eq!(sched.pop().unwrap(), Some("patch-1"));
        assert_eq!(sched.pop().unwrap(), Some("patch-2"));
        // 7. Regular Bulk drains last.
        assert_eq!(sched.pop().unwrap(), Some("file-transfer-1"));
        assert_eq!(sched.pop().unwrap(), None);

        // Also test explicit external `set_snapshot_pending(true)` holding patches
        // even when Bulk is currently empty, while Interactive RPC still passes.
        sched.set_snapshot_pending(true);
        sched.push_patch("held-patch", 32).unwrap();
        sched.push(Lane::Interactive, "live-ai-token", 16).unwrap();
        assert_eq!(sched.pop().unwrap(), Some("live-ai-token"));
        assert_eq!(sched.pop().unwrap(), None); // Patch safely held!
        sched.set_snapshot_pending(false);
        assert_eq!(sched.pop().unwrap(), Some("held-patch"));
    }

    #[test]
    fn hard_memory_overflow_dos_protection_clears_all_lanes() {
        let mut sched: BoundedPriorityScheduler<u32> = BoundedPriorityScheduler::new(1024);

        sched.push(Lane::Control, 1, 128).unwrap();
        sched.push(Lane::Interactive, 2, 256).unwrap();
        sched.push_patch(3, 256).unwrap();
        sched.push(Lane::Bulk, 4, 384).unwrap();
        assert_eq!(sched.stats().queued_bytes, 1024);
        assert_eq!(sched.stats().total_len(), 4);

        // Single additional byte triggers fail-closed Overflow and clears ALL lanes.
        let err = sched.push(Lane::Bulk, 5, 1).unwrap_err();
        assert_eq!(
            err,
            QueueError::Overflow {
                attempted_bytes: 1,
                queued_bytes: 1024,
                max_queued_bytes: 1024
            }
        );

        let st = sched.stats();
        assert!(st.overflowed);
        assert!(!st.revoked);
        assert_eq!(st.queued_bytes, 0);
        assert_eq!(st.control_len, 0);
        assert_eq!(st.interactive_len, 0);
        assert_eq!(st.bulk_len, 0);
        assert_eq!(sched.pop().unwrap(), None);

        // Subsequent pushes stay fail-closed until caller explicitly resets.
        assert!(matches!(
            sched.push(Lane::Control, 99, 1),
            Err(QueueError::Overflow { .. })
        ));
        sched.reset_overflow().unwrap();
        assert!(!sched.stats().overflowed);
        sched.push(Lane::Control, 100, 64).unwrap();
        assert_eq!(sched.pop().unwrap(), Some(100));
    }

    #[test]
    fn synchronous_revoke_and_purge_leaks_zero_items() {
        let mut sched: BoundedPriorityScheduler<String> =
            BoundedPriorityScheduler::new(1024 * 1024);

        sched.push(Lane::Control, "ctrl".into(), 32).unwrap();
        sched.push(Lane::Interactive, "rpc".into(), 64).unwrap();
        sched.push_patch("patch".into(), 64).unwrap();
        sched.push_snapshot_chunk("snap".into(), 4096).unwrap();
        sched.push(Lane::Bulk, "bulk".into(), 4096).unwrap();
        assert_eq!(sched.stats().total_len(), 5);

        // Synchronous revocation wipes all 3 lanes atomically.
        let purged = sched.revoke_and_purge();
        assert_eq!(purged, 5);

        let st = sched.stats();
        assert!(st.revoked);
        assert_eq!(st.queued_bytes, 0);
        assert_eq!(st.control_len, 0);
        assert_eq!(st.interactive_len, 0);
        assert_eq!(st.bulk_len, 0);
        assert!(!sched.is_snapshot_pending());

        // ZERO items leak after revoke: both pop and push permanently return Revoked.
        assert_eq!(sched.pop(), Err(QueueError::Revoked));
        assert_eq!(sched.pop_with_lane(), Err(QueueError::Revoked));
        assert_eq!(
            sched.push(Lane::Control, "late-ctrl".into(), 16),
            Err(QueueError::Revoked)
        );
        assert_eq!(
            sched.push_patch("late-patch".into(), 16),
            Err(QueueError::Revoked)
        );
        assert_eq!(
            sched.push_snapshot_chunk("late-snap".into(), 16),
            Err(QueueError::Revoked)
        );
        assert_eq!(sched.reset_overflow(), Err(QueueError::Revoked));
    }

    #[test]
    fn contiguous_patch_coalescing_deduplicates_headers_and_reports_ratio() {
        #[derive(Debug, PartialEq, Eq)]
        struct PatchBatch {
            resource: &'static str,
            updates: Vec<u32>,
        }

        const HEADER_BYTES: usize = 24;
        const UPDATE_BYTES: usize = 8;

        let mut sched: BoundedPriorityScheduler<PatchBatch> =
            BoundedPriorityScheduler::new(64 * 1024);

        // Push 100 updates: 50 contiguous for "quotes", then 50 contiguous for "orders".
        for i in 0..100u32 {
            let resource = if i < 50 { "quotes" } else { "orders" };
            let incoming = PatchBatch {
                resource,
                updates: vec![i],
            };
            let outcome = sched
                .push_patch_coalescing(incoming, HEADER_BYTES + UPDATE_BYTES, |tail, inc| {
                    if tail.resource == inc.resource {
                        tail.updates.extend(inc.updates);
                        // Header is paid ONCE; only payload delta is added!
                        Ok(HEADER_BYTES + tail.updates.len() * UPDATE_BYTES)
                    } else {
                        Err(inc)
                    }
                })
                .unwrap();

            if i == 0 || i == 50 {
                assert_eq!(outcome, EnqueueOutcome::Enqueued);
            } else {
                assert_eq!(outcome, EnqueueOutcome::Coalesced);
            }
        }

        let st = sched.stats();
        // 100 logical updates coalesced into just 2 queued frames!
        assert_eq!(st.interactive_len, 2);
        assert_eq!(st.total_enqueued, 2);
        assert_eq!(st.total_coalesced, 98);
        assert!((st.coalescing_ratio() - 0.98).abs() < 1e-9);
        // Header paid only twice instead of 100 times: 2 * 24 + 100 * 8 = 848B
        // (vs 3200B uncoalesced!).
        assert_eq!(st.queued_bytes, 2 * HEADER_BYTES + 100 * UPDATE_BYTES);

        let first = sched.pop().unwrap().unwrap();
        assert_eq!(first.resource, "quotes");
        assert_eq!(first.updates, (0..50).collect::<Vec<_>>());

        let second = sched.pop().unwrap().unwrap();
        assert_eq!(second.resource, "orders");
        assert_eq!(second.updates, (50..100).collect::<Vec<_>>());

        let drained = sched.stats();
        assert_eq!(drained.queued_bytes, 0);
        assert_eq!(drained.total_dequeued, 2);
        assert!(sched.is_empty());
    }

    #[test]
    fn coalescing_growth_still_enforces_hard_memory_bound() {
        let mut sched: BoundedPriorityScheduler<Vec<u8>> = BoundedPriorityScheduler::new(100);
        assert_eq!(
            sched
                .push_patch_coalescing(vec![1u8; 60], 60, |_, inc| Err(inc))
                .unwrap(),
            EnqueueOutcome::Enqueued
        );
        // Coalescing expands the tail item from 60B to 101B (> 100B cap) -> Overflow!
        let err = sched
            .push_patch_coalescing(vec![2u8; 41], 41, |tail, inc| {
                tail.extend(inc);
                Ok(tail.len())
            })
            .unwrap_err();
        assert_eq!(
            err,
            QueueError::Overflow {
                attempted_bytes: 101,
                queued_bytes: 60,
                max_queued_bytes: 100
            }
        );
        assert!(sched.stats().overflowed);
        assert_eq!(sched.stats().queued_bytes, 0);
        assert!(sched.is_empty());
    }
}
