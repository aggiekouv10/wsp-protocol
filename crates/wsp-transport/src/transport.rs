//! Live async UDP transport engine for **WSP-TP** (`WspTpServer`, `WspTpClient`)
//! plus the fair paired [`UdpImpairmentProxy`] network emulator.

use crate::cc::{GdvcController, GdvcParams};
use crate::hyper_frontier::KalmanPadeEstimator;
use crate::crypto::{
    ClientHandshake0Rtt, ClientHandshake1Rtt, CryptoError, PQ_KEM_NAME, PqHandshakeDiagnostics,
    ResumptionTicket, SERVER_HELLO_WIRE_LEN, ServerCryptoState, SessionKeys, is_client_hello_0rtt,
    is_client_hello_1rtt, verify_server_transcript,
};
use crate::fec::{
    AdaptiveFecController, CauchyFecDecoder, CauchyFecEncoder, FecEncodeScratch, FecError,
    MAX_BLOCK_K, MAX_REPAIR_R, RepairShard,
};
use crate::packet::{
    CipherSuite, Direction, FEC_DATA_TAG_LEN, FEC_REPAIR_HDR_LEN, FLAG_COALESCED,
    FLAG_PIGGYBACK_ACK, FLAG_PRIORITY_HIGH, FecDataTag, FecRepairHeader, HEADER_LEN,
    MAX_COALESCED_DATAGRAM, PACKET_OVERHEAD_LEN, PacketError, PacketHeader, PacketKind,
    SACK_FRAME_LEN, SackFrame, SackTracker, open_in_place, seal_into, unpack_coalesced_messages,
};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// Maximum UDP receive buffer size (64 KiB safe datagram ceiling).
const MAX_UDP_BUF: usize = 65_535;
/// Hard ceiling on concurrent connections tracked by [`WspTpServer`] (OOM DoS guard).
const MAX_SERVER_CONNS: usize = 4096;
/// Idle timeout after which inactive server connections are evicted.
const SERVER_CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum active incomplete FEC reassembly blocks retained per connection (bounded RAM).
const MAX_ACTIVE_FEC_BLOCKS: usize = 256;
/// Maximum completed FEC block IDs retained for duplicate suppression (bounded RAM).
const MAX_COMPLETED_FEC_BLOCKS: usize = 1024;
/// In-memory per-shard FEC metadata prefix: `[flags: u8][stream_id: u8][pkt_seq: u32 BE]`.
const FEC_SHARD_META_LEN: usize = 6;
/// Default MSS used for GDVC congestion control accounting.
const DEFAULT_MSS: usize = 1200;
/// Default initial congestion window in bytes (180 packets = 216 KB — high-BDP single-RTT burst!).
const DEFAULT_INITIAL_CWND_BYTES: usize = 180 * DEFAULT_MSS;
/// Maximum sequence-number span from oldest unacked packet to `next_tx_seq`
/// so EVERY unacked packet + repair shard fits strictly inside our 256-bit SACK bitmask.
const MAX_SACK_SEQ_SPAN: usize = 220;
/// Compact payload marker for an AEAD-authenticated connection migration probe.
const MIGRATION_PROBE_MARKER: &[u8] = b"MIGR";
/// Compact payload marker for a loss-resilient post-rekey ACK probe.
const REKEY_PROBE_MARKER: &[u8] = b"RKEY";
/// Encrypted probe magic on `PacketKind::Handshake` stream 0 requesting the server's
/// FIPS 204 ML-DSA-65 signature over the 1-RTT handshake transcript hash.
const PQ_AUTH_REQ_MAGIC: &[u8] = b"MLDSA65?";
/// Encrypted response chunk magic carrying slices of the 3,309-byte ML-DSA-65 signature.
const PQ_AUTH_RSP_MAGIC: &[u8] = b"MLDSA65!";
/// Maximum signature slice bytes per encrypted MTU chunk (1,103 * 3 = 3,309B -> 3 chunks, each <= 1,140B).
const PQ_AUTH_CHUNK_SIZE: usize = 1103;
/// Maximum datagrams drained per Tokio poll in the server UDP burst loop.
const SERVER_RX_BURST_MAX: usize = 16;

/// Errors returned by [`WspTpClient`] and [`WspTpServer`].
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("UDP I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("cryptographic handshake error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("packet framing or AEAD error: {0}")]
    Packet(#[from] PacketError),

    #[error("FEC coding error: {0}")]
    Fec(#[from] FecError),

    #[error("handshake timed out")]
    HandshakeTimeout,

    #[error("transport operation timed out")]
    Timeout,

    #[error("connection closed")]
    ConnectionClosed,

    #[error("protocol violation: {0}")]
    Protocol(String),
}

/// Boxed async response future returned by a programmable [`WspTpServer`] handler.
pub type ServerHandlerFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Vec<u8>> + Send>>;

/// Async application request handler for programmable [`WspTpServer`] RPC, tunnel, and AI services.
pub type ServerHandler = Arc<dyn Fn(Vec<u8>) -> ServerHandlerFuture + Send + Sync>;

/// Server application handling mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ServerMode {
    /// Echo every received application message back to the sender (RPC & latency benchmarks).
    #[default]
    Echo,
    /// Acknowledge and sink every received message (throughput & burst benchmarks).
    Sink,
    /// Dispatch every received application message to an async [`ServerHandler`] callback.
    Handler,
}

/// Configuration for [`WspTpClient`] and [`WspTpServer`].
#[derive(Debug, Clone)]
pub struct WspTpConfig {
    pub cipher: CipherSuite,
    pub fec_enabled: bool,
    pub adaptive_fec: bool,
    pub fec_k: usize,
    pub fec_r_max: usize,
    pub fec_static_r: usize,
    pub fec_initial_loss_hint: f64,
    pub coalescing: bool,
    pub enable_0rtt: bool,
    pub gdvc_params: GdvcParams,
    pub max_datagram_payload: usize,
    pub server_mode: ServerMode,
    pub handshake_timeout_ms: u64,
    pub op_timeout_ms: u64,
    /// Optional pinned 1,952-byte NIST FIPS 204 ML-DSA-65 server public key for
    /// end-to-end post-quantum server identity authentication against quantum MITM attacks.
    pub pinned_server_mldsa65_pk: Option<Vec<u8>>,
    /// Enable the 2-state Huber-robust [`KalmanPadeEstimator`] for live RTT/RTO estimation
    /// so single-packet OS/Wi-Fi jitter spikes never blow up retransmission timeouts.
    pub use_kalman_rtt: bool,
    /// Optional initial congestion window in bytes for [`GdvcController`].
    /// When `None` (default), uses `DEFAULT_INITIAL_CWND_BYTES` (`180 * DEFAULT_MSS` = 216 KB).
    /// Use [`WspTpConfig::fair_iw10`] for strict RFC 9002 QUIC parity (`10 * DEFAULT_MSS` = 12,000 B).
    pub initial_cwnd_bytes: Option<usize>,
}

impl Default for WspTpConfig {
    fn default() -> Self {
        Self {
            cipher: CipherSuite::Aes256Gcm,
            fec_enabled: true,
            adaptive_fec: true,
            fec_k: 8,
            fec_r_max: 4,
            fec_static_r: 2,
            fec_initial_loss_hint: 0.0,
            coalescing: true,
            enable_0rtt: true,
            gdvc_params: GdvcParams::default(),
            max_datagram_payload: 1160,
            server_mode: ServerMode::Echo,
            handshake_timeout_ms: 5_000,
            op_timeout_ms: 10_000,
            pinned_server_mldsa65_pk: None,
            use_kalman_rtt: true,
            initial_cwnd_bytes: None,
        }
    }
}

impl WspTpConfig {
    /// Returns a [`WspTpConfig`] configured with a strictly RFC 9002-matched initial
    /// congestion window of `IW = 10` packets (`10 * DEFAULT_MSS = 12,000 B`) for
    /// apples-to-apples head-to-head benchmarking against QUIC v1 (`quinn`).
    pub fn fair_iw10() -> Self {
        Self {
            initial_cwnd_bytes: Some(10 * DEFAULT_MSS),
            ..Self::default()
        }
    }
}

/// Live telemetry counters for [`WspTpServer`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerStats {
    pub wire_bytes_rx: u64,
    pub wire_bytes_tx: u64,
    pub app_bytes_rx: u64,
    pub app_bytes_tx: u64,
    pub fec_packets_recovered: u64,
    pub retransmissions: u64,
    pub handshakes_1rtt: u64,
    pub handshakes_0rtt: u64,
    pub replay_rejections: u64,
    pub messages_received: u64,
    pub acks_sent: u64,
    pub migrations_completed: u64,
    pub key_rotations: u64,
}

struct AtomicServerStats {
    wire_bytes_rx: AtomicU64,
    wire_bytes_tx: AtomicU64,
    app_bytes_rx: AtomicU64,
    app_bytes_tx: AtomicU64,
    fec_packets_recovered: AtomicU64,
    retransmissions: AtomicU64,
    handshakes_1rtt: AtomicU64,
    handshakes_0rtt: AtomicU64,
    replay_rejections: AtomicU64,
    messages_received: AtomicU64,
    acks_sent: AtomicU64,
    migrations_completed: AtomicU64,
    key_rotations: AtomicU64,
}

impl AtomicServerStats {
    fn new() -> Self {
        Self {
            wire_bytes_rx: AtomicU64::new(0),
            wire_bytes_tx: AtomicU64::new(0),
            app_bytes_rx: AtomicU64::new(0),
            app_bytes_tx: AtomicU64::new(0),
            fec_packets_recovered: AtomicU64::new(0),
            retransmissions: AtomicU64::new(0),
            handshakes_1rtt: AtomicU64::new(0),
            handshakes_0rtt: AtomicU64::new(0),
            replay_rejections: AtomicU64::new(0),
            messages_received: AtomicU64::new(0),
            acks_sent: AtomicU64::new(0),
            migrations_completed: AtomicU64::new(0),
            key_rotations: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> ServerStats {
        ServerStats {
            wire_bytes_rx: self.wire_bytes_rx.load(Ordering::Relaxed),
            wire_bytes_tx: self.wire_bytes_tx.load(Ordering::Relaxed),
            app_bytes_rx: self.app_bytes_rx.load(Ordering::Relaxed),
            app_bytes_tx: self.app_bytes_tx.load(Ordering::Relaxed),
            fec_packets_recovered: self.fec_packets_recovered.load(Ordering::Relaxed),
            retransmissions: self.retransmissions.load(Ordering::Relaxed),
            handshakes_1rtt: self.handshakes_1rtt.load(Ordering::Relaxed),
            handshakes_0rtt: self.handshakes_0rtt.load(Ordering::Relaxed),
            replay_rejections: self.replay_rejections.load(Ordering::Relaxed),
            messages_received: self.messages_received.load(Ordering::Relaxed),
            acks_sent: self.acks_sent.load(Ordering::Relaxed),
            migrations_completed: self.migrations_completed.load(Ordering::Relaxed),
            key_rotations: self.key_rotations.load(Ordering::Relaxed),
        }
    }
}

/// Live telemetry counters for [`WspTpClient`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransportStats {
    pub wire_bytes_tx: u64,
    pub wire_bytes_rx: u64,
    pub app_bytes_tx: u64,
    pub app_bytes_rx: u64,
    pub fec_repair_sent: u64,
    pub fec_recovered: u64,
    pub arq_retransmits: u64,
    pub acks_sent: u64,
    #[serde(default)]
    pub kalman_rtt_ms: f64,
    #[serde(default)]
    pub kalman_rto_ms: f64,
    #[serde(default)]
    pub kalman_outliers_suppressed: u64,
    #[serde(default)]
    pub kalman_changepoints: u64,
}

/// Alias for [`TransportStats`] representing live client telemetry.
pub type ClientStats = TransportStats;

// ============================================================================
// Shared FEC Block Reassembly Helper (Used by Both Client & Server)
// ============================================================================

#[derive(Debug)]
struct RecoveredDataPacket {
    flags: u8,
    stream_id: u8,
    pkt_seq: u32,
    app_payload: Vec<u8>,
}

fn encode_fec_shard_bytes(flags: u8, stream_id: u8, pkt_seq: u32, app_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FEC_SHARD_META_LEN + app_payload.len());
    out.push(flags);
    out.push(stream_id);
    out.extend_from_slice(&pkt_seq.to_be_bytes());
    out.extend_from_slice(app_payload);
    out
}

fn decode_fec_shard_bytes(shard: &[u8]) -> Option<RecoveredDataPacket> {
    if shard.len() < FEC_SHARD_META_LEN {
        return None;
    }
    let flags = shard[0];
    let stream_id = shard[1];
    let pkt_seq = u32::from_be_bytes([shard[2], shard[3], shard[4], shard[5]]);
    let app_payload = shard[FEC_SHARD_META_LEN..].to_vec();
    Some(RecoveredDataPacket {
        flags,
        stream_id,
        pkt_seq,
        app_payload,
    })
}

struct FecRxBlock {
    k: usize,
    r: usize,
    present_data: HashMap<usize, Vec<u8>>,
    repairs: Vec<RepairShard>,
    /// Exact 64-bit bitmask of delivered systematic shard indices (`0..k`, `k <= 64`).
    delivered_mask: u64,
}

impl FecRxBlock {
    fn new(k: usize) -> Self {
        Self {
            k,
            r: 0,
            present_data: HashMap::new(),
            repairs: Vec::new(),
            delivered_mask: 0,
        }
    }

    #[inline]
    fn is_complete(&self) -> bool {
        (self.delivered_mask.count_ones() as usize) >= self.k
    }

    #[inline]
    fn mark_delivered(&mut self, idx: usize) -> bool {
        if idx >= self.k || idx >= MAX_BLOCK_K {
            return false;
        }
        let bit = 1u64 << idx;
        if (self.delivered_mask & bit) != 0 {
            false
        } else {
            self.delivered_mask |= bit;
            true
        }
    }

    fn try_recover(&mut self) -> Vec<RecoveredDataPacket> {
        if self.is_complete() || self.r == 0 {
            return Vec::new();
        }
        if self.present_data.len() + self.repairs.len() < self.k {
            return Vec::new();
        }

        let present_vec: Vec<(usize, Vec<u8>)> = self
            .present_data
            .iter()
            .map(|(&idx, data)| (idx, data.clone()))
            .collect();

        let Ok(decoded_all) =
            CauchyFecDecoder::decode_block(self.k, self.r, &present_vec, &self.repairs)
        else {
            return Vec::new();
        };

        let mut newly_recovered = Vec::new();
        for (idx, shard_bytes) in decoded_all.into_iter().enumerate() {
            if self.mark_delivered(idx) {
                if let Some(pkt) = decode_fec_shard_bytes(&shard_bytes) {
                    newly_recovered.push(pkt);
                }
            }
        }
        newly_recovered
    }
}

struct FecRxManager {
    /// Active incomplete FEC blocks, strictly capped at `MAX_ACTIVE_FEC_BLOCKS`.
    blocks: HashMap<u32, FecRxBlock>,
    /// FIFO insertion order for bounded active-block eviction.
    active_order: VecDeque<u32>,
    /// Bounded deduplication set of recently completed FEC block IDs.
    completed_set: HashSet<u32>,
    /// FIFO eviction queue keeping `completed_set.len() <= MAX_COMPLETED_FEC_BLOCKS`.
    completed_order: VecDeque<u32>,
}

impl FecRxManager {
    fn new() -> Self {
        Self {
            blocks: HashMap::new(),
            active_order: VecDeque::new(),
            completed_set: HashSet::new(),
            completed_order: VecDeque::new(),
        }
    }

    fn mark_block_completed(&mut self, block_id: u32) {
        self.blocks.remove(&block_id);
        if self.completed_set.insert(block_id) {
            self.completed_order.push_back(block_id);
            while self.completed_order.len() > MAX_COMPLETED_FEC_BLOCKS {
                if let Some(evicted) = self.completed_order.pop_front() {
                    self.completed_set.remove(&evicted);
                }
            }
        }
    }

    fn prune_active_if_needed(&mut self) {
        while self.blocks.len() > MAX_ACTIVE_FEC_BLOCKS {
            if let Some(oldest_id) = self.active_order.pop_front() {
                self.blocks.remove(&oldest_id);
            } else {
                break;
            }
        }
        // Keep active_order itself strictly bounded if completed blocks were removed early.
        if self.active_order.len() > MAX_ACTIVE_FEC_BLOCKS * 2 {
            let blocks = &self.blocks;
            self.active_order.retain(|id| blocks.contains_key(id));
        }
    }

    /// Inserts a systematic data shard. Returns `(is_new_shard, any_fec_recovered_siblings)`.
    fn on_data_shard(
        &mut self,
        tag: FecDataTag,
        flags: u8,
        stream_id: u8,
        pkt_seq: u32,
        app_payload: &[u8],
    ) -> (bool, Vec<RecoveredDataPacket>) {
        let k = tag.block_k as usize;
        let idx = tag.shard_idx as usize;
        if k == 0 || k > MAX_BLOCK_K || idx >= k {
            return (false, Vec::new());
        }
        if self.completed_set.contains(&tag.block_id) {
            return (false, Vec::new());
        }

        // Fast path for single-shard blocks (`k == 1`): never allocate active block buffers!
        if k == 1 {
            self.mark_block_completed(tag.block_id);
            return (true, Vec::new());
        }

        let existed = self.blocks.contains_key(&tag.block_id);
        if !existed {
            self.active_order.push_back(tag.block_id);
        }
        let block = self
            .blocks
            .entry(tag.block_id)
            .or_insert_with(|| FecRxBlock::new(k));
        if block.k != k {
            // Reject inconsistent block_k metadata for an in-flight block.
            return (false, Vec::new());
        }
        let is_new = block.mark_delivered(idx);
        if is_new {
            block
                .present_data
                .entry(idx)
                .or_insert_with(|| encode_fec_shard_bytes(flags, stream_id, pkt_seq, app_payload));
        }
        let recovered = block.try_recover();
        let complete = block.is_complete();
        if complete {
            self.mark_block_completed(tag.block_id);
        } else {
            self.prune_active_if_needed();
        }
        (is_new, recovered)
    }

    /// Inserts a repair shard and returns any newly reconstructed missing data packets.
    fn on_repair_shard(&mut self, shard: RepairShard) -> Vec<RecoveredDataPacket> {
        let k = shard.k as usize;
        let r = shard.r as usize;
        let expected_len = (shard.max_shard_len as usize) + 2;
        if k == 0
            || k > MAX_BLOCK_K
            || r == 0
            || r > MAX_REPAIR_R
            || (shard.repair_idx as usize) >= r
            || shard.data.len() != expected_len
        {
            return Vec::new();
        }
        let block_id = shard.block_id;
        if self.completed_set.contains(&block_id) {
            return Vec::new();
        }

        if !self.blocks.contains_key(&block_id) {
            self.active_order.push_back(block_id);
        }
        let block = self
            .blocks
            .entry(block_id)
            .or_insert_with(|| FecRxBlock::new(k));
        if block.k != k {
            return Vec::new();
        }
        block.r = block.r.max(r);
        if block.repairs.len() < MAX_REPAIR_R
            && !block
                .repairs
                .iter()
                .any(|existing| existing.repair_idx == shard.repair_idx)
        {
            block.repairs.push(shard);
        }
        let recovered = block.try_recover();
        let complete = block.is_complete();
        if complete {
            self.mark_block_completed(block_id);
        } else {
            self.prune_active_if_needed();
        }
        recovered
    }
}

/// Computes the repair shard count `r` for a block of `actual_k` data packets.
fn choose_repair_count(
    config: &WspTpConfig,
    adaptive: &AdaptiveFecController,
    actual_k: usize,
) -> usize {
    if !config.fec_enabled || actual_k == 0 {
        return 0;
    }
    if config.adaptive_fec {
        adaptive.recommended_repair_count(Some(actual_k))
    } else {
        config
            .fec_static_r
            .min(config.fec_r_max)
            .min(255usize.saturating_sub(actual_k))
    }
}

/// Extracts application messages from a payload (unpacked if `FLAG_COALESCED`).
fn extract_messages(flags: u8, app_payload: &[u8]) -> Result<Vec<Vec<u8>>, PacketError> {
    if (flags & FLAG_COALESCED) != 0 {
        unpack_coalesced_messages(app_payload)
    } else {
        Ok(vec![app_payload.to_vec()])
    }
}

// ============================================================================
// WspTpServer — Live Async UDP Server
// ============================================================================

struct ServerConn {
    peer_addr: SocketAddr,
    keys: SessionKeys,
    epoch: u32,
    next_tx_seq: u32,
    next_tx_block_id: u32,
    sack_rx: SackTracker,
    fec_rx: FecRxManager,
    adaptive_fec: AdaptiveFecController,
    fec_recovered_count: u32,
    pending_ack_packets: usize,
    last_rx_at: Instant,
    pq_auth_sig: Option<Vec<u8>>,
    last_handler_reply: Option<(u8, Vec<u8>)>,
}

impl ServerConn {
    /// Allocates a strictly monotonic transmit packet sequence number, failing
    /// closed at `u32::MAX` so an `(epoch, dir, pkt_seq)` AEAD nonce can NEVER wrap or repeat.
    #[inline]
    fn alloc_tx_seq(&mut self) -> Result<u32, TransportError> {
        let seq = self.next_tx_seq;
        if seq == u32::MAX {
            return Err(TransportError::Protocol(
                "server tx packet sequence exhausted; rekey required".into(),
            ));
        }
        self.next_tx_seq = seq + 1;
        Ok(seq)
    }
}

/// Evicts idle connections past `SERVER_CONN_IDLE_TIMEOUT` to keep server RAM bounded.
fn evict_idle_conns(conns: &mut HashMap<u32, ServerConn>, now: Instant) {
    conns.retain(|_, conn| now.saturating_duration_since(conn.last_rx_at) < SERVER_CONN_IDLE_TIMEOUT);
}

/// Async UDP server implementing 1-RTT/0-RTT PQ handshakes, live Cauchy GF(256)
/// erasure recovery, 256-bit SACK ACKs, connection migration, live forward-secret
/// key rotation, and Echo/Sink dispatch.
pub struct WspTpServer {
    local_addr: SocketAddr,
    pq_identity_pk: Vec<u8>,
    stats: Arc<AtomicServerStats>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl WspTpServer {
    /// Binds a live async UDP [`WspTpServer`] using `config.server_mode` (defaults to [`ServerMode::Echo`]).
    pub async fn bind(addr: SocketAddr, config: WspTpConfig) -> io::Result<Self> {
        let mode = config.server_mode;
        Self::bind_with_mode(addr, config, mode).await
    }

    /// Binds a live async UDP [`WspTpServer`] with an explicit [`ServerMode`].
    pub async fn bind_with_mode(
        addr: SocketAddr,
        config: WspTpConfig,
        mode: ServerMode,
    ) -> io::Result<Self> {
        Self::bind_internal(addr, config, mode, None).await
    }

    /// Binds a programmable live async UDP [`WspTpServer`] that dispatches every
    /// authenticated, erasure-recovered application message to `handler` and
    /// returns the handler's response over the same PQ + FEC + GDVC connection.
    pub async fn bind_with_handler(
        addr: SocketAddr,
        config: WspTpConfig,
        handler: ServerHandler,
    ) -> io::Result<Self> {
        Self::bind_internal(addr, config, ServerMode::Handler, Some(handler)).await
    }

    async fn bind_internal(
        addr: SocketAddr,
        mut config: WspTpConfig,
        mode: ServerMode,
        handler: Option<ServerHandler>,
    ) -> io::Result<Self> {
        config.server_mode = mode;
        let crypto_state = ServerCryptoState::new(65_536).map_err(io::Error::other)?;
        let pq_identity_pk = crypto_state.pq_identity_public_key().to_vec();
        let socket = UdpSocket::bind(addr).await?;
        let local_addr = socket.local_addr()?;
        let stats = Arc::new(AtomicServerStats::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let stats_clone = Arc::clone(&stats);
        let task = tokio::spawn(async move {
            run_server_loop(
                socket,
                config,
                crypto_state,
                stats_clone,
                handler,
                shutdown_rx,
            )
            .await;
        });

        Ok(Self {
            local_addr,
            pq_identity_pk,
            stats,
            shutdown_tx,
            task: Some(task),
        })
    }

    /// Returns the bound local UDP socket address.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the server's serialized 1,952-byte **NIST FIPS 204 ML-DSA-65**
    /// post-quantum public identity key for client pinning (`pinned_server_mldsa65_pk`).
    #[inline]
    pub fn pq_identity_public_key(&self) -> Vec<u8> {
        self.pq_identity_pk.clone()
    }

    /// Returns a point-in-time snapshot of [`ServerStats`].
    pub fn stats(&self) -> ServerStats {
        self.stats.snapshot()
    }

    /// Cleanly shuts down the background server task.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for WspTpServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

async fn run_server_loop(
    socket: UdpSocket,
    config: WspTpConfig,
    mut crypto_state: ServerCryptoState,
    stats: Arc<AtomicServerStats>,
    handler: Option<ServerHandler>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut conns: HashMap<u32, ServerConn> = HashMap::new();
    let mut rx_buf = vec![0u8; MAX_UDP_BUF];
    let mut tx_buf = Vec::with_capacity(2048);
    let mut pt_buf = Vec::with_capacity(2048);
    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<(u32, u8, Vec<u8>)>();
    let mut ack_flush_tick = tokio::time::interval(Duration::from_millis(2));
    ack_flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut idle_sweep_tick = tokio::time::interval(Duration::from_secs(1));
    idle_sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            Some((conn_id, stream_id, reply)) = reply_rx.recv() => {
                if let Some(conn) = conns.get_mut(&conn_id) {
                    conn.last_handler_reply = Some((stream_id, reply.clone()));
                    let _ = send_server_echo_reply(
                        &socket,
                        conn,
                        &config,
                        stream_id,
                        &reply,
                        &stats,
                        &mut tx_buf,
                        &mut pt_buf,
                    )
                    .await;
                }
            }
            _ = idle_sweep_tick.tick() => {
                evict_idle_conns(&mut conns, Instant::now());
            }
            _ = ack_flush_tick.tick() => {
                // Flush any pending delayed ACKs in Sink mode so single-packet bursts never stall.
                for conn in conns.values_mut() {
                    if conn.pending_ack_packets > 0 {
                        let _ = send_server_ack(&socket, conn, &stats, &mut tx_buf).await;
                    }
                }
            }
            recv = socket.recv_from(&mut rx_buf) => {
                let Ok(mut current) = recv else {
                    continue;
                };
                // Drain up to 16 immediately ready UDP datagrams per Tokio poll to minimize wakeup overhead.
                for burst_idx in 0..SERVER_RX_BURST_MAX {
                    let (n, peer) = current;
                    process_server_datagram(
                        &socket,
                        &config,
                        &mut crypto_state,
                        &mut conns,
                        &stats,
                        handler.as_ref(),
                        &reply_tx,
                        &mut rx_buf[..n],
                        peer,
                        &mut tx_buf,
                        &mut pt_buf,
                    )
                    .await;
                    if burst_idx + 1 == SERVER_RX_BURST_MAX {
                        break;
                    }
                    match socket.try_recv_from(&mut rx_buf) {
                        Ok(next) => current = next,
                        Err(_) => break,
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_server_datagram(
    socket: &UdpSocket,
    config: &WspTpConfig,
    crypto_state: &mut ServerCryptoState,
    conns: &mut HashMap<u32, ServerConn>,
    stats: &Arc<AtomicServerStats>,
    handler: Option<&ServerHandler>,
    reply_tx: &mpsc::UnboundedSender<(u32, u8, Vec<u8>)>,
    packet: &mut [u8],
    peer: SocketAddr,
    tx_buf: &mut Vec<u8>,
    pt_buf: &mut Vec<u8>,
) {
    stats
        .wire_bytes_rx
        .fetch_add(packet.len() as u64, Ordering::Relaxed);

    // 1. Check 1-RTT PQ ClientHello ("WSTP")
    if is_client_hello_1rtt(packet) {
        let now = Instant::now();
        if conns.len() >= MAX_SERVER_CONNS {
            evict_idle_conns(conns, now);
            if conns.len() >= MAX_SERVER_CONNS {
                return;
            }
        }
        if let Ok((sh_wire, keys)) = crypto_state.handle_client_hello_1rtt(packet) {
            let conn_id = keys.conn_id;
            if conns.contains_key(&conn_id) {
                return;
            }
            let mut afec = AdaptiveFecController::new(config.fec_k, config.fec_r_max, 2.33);
            if config.fec_initial_loss_hint > 0.0 {
                afec.set_loss_hint(config.fec_initial_loss_hint);
            }
            conns.insert(
                conn_id,
                ServerConn {
                    peer_addr: peer,
                    keys,
                    epoch: 0,
                    next_tx_seq: 1,
                    next_tx_block_id: 1,
                    sack_rx: SackTracker::new(),
                    fec_rx: FecRxManager::new(),
                    adaptive_fec: afec,
                    fec_recovered_count: 0,
                    pending_ack_packets: 0,
                    last_rx_at: now,
                    pq_auth_sig: None,
                    last_handler_reply: None,
                },
            );
            if let Ok(sent) = socket.send_to(&sh_wire, peer).await {
                stats.wire_bytes_tx.fetch_add(sent as u64, Ordering::Relaxed);
                stats.handshakes_1rtt.fetch_add(1, Ordering::Relaxed);
            }
        }
        return;
    }

    // 2. Check 0-RTT PQ Resumption ("WSP0")
    if is_client_hello_0rtt(packet) {
        if !config.enable_0rtt {
            return;
        }
        let now = Instant::now();
        if conns.len() >= MAX_SERVER_CONNS {
            evict_idle_conns(conns, now);
            if conns.len() >= MAX_SERVER_CONNS {
                return;
            }
        }
        match crypto_state.handle_client_hello_0rtt(packet) {
            Ok((keys, early_payload, builder)) => {
                let conn_id = keys.conn_id;
                if conns.contains_key(&conn_id) {
                    return;
                }
                let early_reply: Option<Vec<u8>> = if let Some(ref payload) = early_payload {
                    stats
                        .app_bytes_rx
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);
                    stats.messages_received.fetch_add(1, Ordering::Relaxed);
                    match config.server_mode {
                        ServerMode::Echo => {
                            stats
                                .app_bytes_tx
                                .fetch_add(payload.len() as u64, Ordering::Relaxed);
                            Some(payload.clone())
                        }
                        ServerMode::Sink => None,
                        ServerMode::Handler => {
                            if let Some(h) = handler {
                                let resp = (h)(payload.clone()).await;
                                stats
                                    .app_bytes_tx
                                    .fetch_add(resp.len() as u64, Ordering::Relaxed);
                                Some(resp)
                            } else {
                                None
                            }
                        }
                    }
                } else {
                    None
                };
                if let Ok(sh0_wire) = builder.finish(early_reply.as_deref()) {
                    let mut afec = AdaptiveFecController::new(config.fec_k, config.fec_r_max, 2.33);
                    if config.fec_initial_loss_hint > 0.0 {
                        afec.set_loss_hint(config.fec_initial_loss_hint);
                    }
                    conns.insert(
                        conn_id,
                        ServerConn {
                            peer_addr: peer,
                            keys,
                            epoch: 0,
                            next_tx_seq: 1,
                            next_tx_block_id: 1,
                            sack_rx: SackTracker::new(),
                            fec_rx: FecRxManager::new(),
                            adaptive_fec: afec,
                            fec_recovered_count: 0,
                            pending_ack_packets: 0,
                            last_rx_at: now,
                            pq_auth_sig: None,
                            last_handler_reply: None,
                        },
                    );
                    if let Ok(sent) = socket.send_to(&sh0_wire, peer).await {
                        stats.wire_bytes_tx.fetch_add(sent as u64, Ordering::Relaxed);
                        stats.handshakes_0rtt.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            Err(CryptoError::ReplayRejected(_)) => {
                stats.replay_rejections.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {}
        }
        return;
    }

    // 3. Encrypted data / FEC / ACK / Handshake / Close packet — fast O(1) conn_id demux
    if packet.len() < PACKET_OVERHEAD_LEN {
        return;
    }
    let Ok(peek_hdr) = PacketHeader::decode(&packet[..HEADER_LEN]) else {
        return;
    };
    let Some(conn) = conns.get_mut(&peek_hdr.conn_id) else {
        return;
    };
    let Ok((hdr, pt_len)) = open_in_place(
        conn.keys.key_for(Direction::ClientToServer),
        conn.epoch,
        Direction::ClientToServer,
        packet,
    ) else {
        return;
    };
    // Zero-downtime connection migration: ONLY authenticated packets with a
    // strictly advancing pkt_seq can move peer_addr (blocks replay-based hijack!).
    let is_advancing_seq = conn
        .sack_rx
        .largest_received()
        .is_none_or(|largest| hdr.pkt_seq > largest);
    let migrated = peer != conn.peer_addr && is_advancing_seq;
    if migrated {
        conn.peer_addr = peer;
        stats.migrations_completed.fetch_add(1, Ordering::Relaxed);
    } else if peer != conn.peer_addr {
        // Reject replayed/stale packets from a mismatched peer address.
        return;
    }
    conn.last_rx_at = Instant::now();
    let pt = &packet[HEADER_LEN..HEADER_LEN + pt_len];

    match hdr.kind {
        PacketKind::Close => {
            conns.remove(&hdr.conn_id);
        }
        PacketKind::Ack => {
            // Migration probe or post-rekey ACK probe -> acknowledge immediately to peer_addr!
            if migrated || pt == MIGRATION_PROBE_MARKER || pt == REKEY_PROBE_MARKER {
                conn.sack_rx.observe(hdr.pkt_seq);
                let _ = send_server_ack(socket, conn, stats, tx_buf).await;
            } else if pt.len() >= SACK_FRAME_LEN + 4 {
                let _ = SackFrame::decode(&pt[..SACK_FRAME_LEN]);
            }
        }
        PacketKind::KeyUpdate => {
            // Forward-secret live epoch ratchet: authenticate under current epoch,
            // ratchet keys immediately (zeroizing old keys), and ACK under NEW epoch!
            if pt.len() == 4 {
                let requested_epoch = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
                if conn.epoch.checked_add(1) == Some(requested_epoch) {
                    if let Ok(next_keys) = conn.keys.ratchet_next_epoch() {
                        conn.keys = next_keys;
                        conn.epoch = requested_epoch;
                        stats.key_rotations.fetch_add(1, Ordering::Relaxed);
                        conn.sack_rx.observe(hdr.pkt_seq);
                        let _ = send_server_ack(socket, conn, stats, tx_buf).await;
                    }
                }
            }
        }
        PacketKind::Handshake => {
            // Optional post-quantum NIST FIPS 204 ML-DSA-65 server transcript authentication:
            // respond with 3 encrypted MTU-safe chunks (<= 1,140 B each) carrying the 3,309B signature.
            if pt == PQ_AUTH_REQ_MAGIC {
                conn.sack_rx.observe(hdr.pkt_seq);
                if conn.pq_auth_sig.is_none() {
                    if let Ok(sig) = crypto_state.sign_session_transcript(&conn.keys.transcript_hash)
                    {
                        conn.pq_auth_sig = Some(sig);
                    }
                }
                if let Some(sig) = conn.pq_auth_sig.clone() {
                    let total_chunks = sig.len().div_ceil(PQ_AUTH_CHUNK_SIZE);
                    if total_chunks > 0 && total_chunks <= 255 {
                        for (idx, chunk) in sig.chunks(PQ_AUTH_CHUNK_SIZE).enumerate() {
                            pt_buf.clear();
                            pt_buf.extend_from_slice(PQ_AUTH_RSP_MAGIC);
                            pt_buf.push(idx as u8);
                            pt_buf.push(total_chunks as u8);
                            pt_buf.extend_from_slice(chunk);

                            let Ok(seq) = conn.alloc_tx_seq() else {
                                break;
                            };
                            let rsp_hdr = PacketHeader::new(
                                PacketKind::Handshake,
                                FLAG_PRIORITY_HIGH,
                                conn.keys.conn_id,
                                seq,
                                0,
                                0,
                                pt_buf.len() as u16,
                            );
                            if seal_into(
                                conn.keys.key_for(Direction::ServerToClient),
                                conn.epoch,
                                Direction::ServerToClient,
                                &rsp_hdr,
                                pt_buf,
                                tx_buf,
                            )
                            .is_ok()
                            {
                                if let Ok(sent) = socket.send_to(tx_buf, conn.peer_addr).await {
                                    stats.wire_bytes_tx.fetch_add(sent as u64, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            }
        }
        PacketKind::Data | PacketKind::DataFec => {
            let is_new_seq = conn.sack_rx.observe(hdr.pkt_seq);
            let mut offset = 0usize;
            if hdr.has_piggyback_ack() {
                if pt.len() < SACK_FRAME_LEN {
                    return;
                }
                offset += SACK_FRAME_LEN;
            }
            let body = &pt[offset..];
            let mut to_deliver: Vec<(u8, u8, Vec<u8>)> = Vec::new();
            let mut is_last_in_block = false;
            let mut had_recovery = false;

            if hdr.kind == PacketKind::DataFec {
                if let Ok(tag) = FecDataTag::decode(body) {
                    let app_slice = &body[FEC_DATA_TAG_LEN..];
                    is_last_in_block = (tag.shard_idx + 1) == tag.block_k;
                    let (is_new_shard, recovered) = conn.fec_rx.on_data_shard(
                        tag,
                        hdr.flags,
                        hdr.stream_id,
                        hdr.pkt_seq,
                        app_slice,
                    );
                    if is_new_shard {
                        to_deliver.push((hdr.flags, hdr.stream_id, app_slice.to_vec()));
                    } else if !is_new_seq {
                        stats.retransmissions.fetch_add(1, Ordering::Relaxed);
                    }
                    if !recovered.is_empty() {
                        had_recovery = true;
                        for rec in recovered {
                            conn.sack_rx.observe(rec.pkt_seq);
                            conn.fec_recovered_count = conn.fec_recovered_count.saturating_add(1);
                            stats.fec_packets_recovered.fetch_add(1, Ordering::Relaxed);
                            to_deliver.push((rec.flags, rec.stream_id, rec.app_payload));
                        }
                    }
                } else if is_new_seq {
                    // Fallback if sender sent un-tagged data
                    to_deliver.push((hdr.flags, hdr.stream_id, body.to_vec()));
                }
            } else if is_new_seq {
                to_deliver.push((hdr.flags, hdr.stream_id, body.to_vec()));
            } else {
                stats.retransmissions.fetch_add(1, Ordering::Relaxed);
            }

            // Handle delivered payloads according to ServerMode
            let delivered_any = !to_deliver.is_empty();
            for (flags, stream_id, payload) in to_deliver {
                if let Ok(msgs) = extract_messages(flags, &payload) {
                    for msg in msgs {
                        stats
                            .app_bytes_rx
                            .fetch_add(msg.len() as u64, Ordering::Relaxed);
                        stats.messages_received.fetch_add(1, Ordering::Relaxed);
                        match config.server_mode {
                            ServerMode::Echo => {
                                let _ = send_server_echo_reply(
                                    socket, conn, config, stream_id, &msg, stats, tx_buf, pt_buf,
                                )
                                .await;
                            }
                            ServerMode::Handler => {
                                conn.last_handler_reply = None;
                                if let Some(h) = handler {
                                    let h_clone = Arc::clone(h);
                                    let tx_clone = reply_tx.clone();
                                    let cid = conn.keys.conn_id;
                                    tokio::spawn(async move {
                                        let resp = (h_clone)(msg).await;
                                        let _ = tx_clone.send((cid, stream_id, resp));
                                    });
                                }
                            }
                            ServerMode::Sink => {}
                        }
                    }
                }
            }

            // In Sink mode: smart ACK decimation (1 SACK every 8 clean Data packets,
            // or immediately on flight-tail FLAG_PRIORITY_HIGH / FEC block boundary / recovery / duplicate / migration).
            if config.server_mode == ServerMode::Sink {
                conn.pending_ack_packets += 1;
                let priority_high = (hdr.flags & FLAG_PRIORITY_HIGH) != 0;
                let is_clean_data = hdr.kind == PacketKind::Data
                    && is_new_seq
                    && !had_recovery
                    && delivered_any
                    && !priority_high
                    && !migrated;
                let ack_threshold = if is_clean_data { 8 } else { 2 };
                if conn.pending_ack_packets >= ack_threshold
                    || priority_high
                    || is_last_in_block
                    || had_recovery
                    || !is_new_seq
                    || !delivered_any
                    || migrated
                {
                    let _ = send_server_ack(socket, conn, stats, tx_buf).await;
                    conn.pending_ack_packets = 0;
                }
            } else if !delivered_any {
                if config.server_mode == ServerMode::Handler {
                    // Duplicate of the *latest* request in Handler mode: resend cached response if
                    // handler already completed, without re-invoking side-effecting upstream calls
                    // and without re-emitting stale replies for already-superseded older packets!
                    if conn
                        .sack_rx
                        .to_sack_frame(0)
                        .is_some_and(|s| s.largest_acked == hdr.pkt_seq)
                    {
                        if let Some((cached_stream, cached_reply)) = conn.last_handler_reply.clone()
                        {
                            let _ = send_server_echo_reply(
                                socket,
                                conn,
                                config,
                                cached_stream,
                                &cached_reply,
                                stats,
                                tx_buf,
                                pt_buf,
                            )
                            .await;
                        } else {
                            let _ = send_server_ack(socket, conn, stats, tx_buf).await;
                        }
                    }
                } else if conn
                    .sack_rx
                    .to_sack_frame(0)
                    .is_some_and(|s| s.largest_acked == hdr.pkt_seq)
                {
                    // Duplicate of the *latest* request in Echo mode: previous echo reply may have been lost — re-echo without double counting.
                    // Older superseded duplicates (hdr.pkt_seq < largest_acked) are silently ignored so dup storms cannot inject stale echoes!
                    let replay_slice =
                        if hdr.kind == PacketKind::DataFec && body.len() >= FEC_DATA_TAG_LEN {
                            &body[FEC_DATA_TAG_LEN..]
                        } else {
                            body
                        };
                    if let Ok(msgs) = extract_messages(hdr.flags, replay_slice) {
                        for msg in msgs {
                            let _ = send_server_echo_reply(
                                socket,
                                conn,
                                config,
                                hdr.stream_id,
                                &msg,
                                stats,
                                tx_buf,
                                pt_buf,
                            )
                            .await;
                        }
                    } else {
                        let _ = send_server_ack(socket, conn, stats, tx_buf).await;
                    }
                }
            }
        }
        PacketKind::FecRepair => {
            conn.sack_rx.observe(hdr.pkt_seq);
            let Ok(rh) = FecRepairHeader::decode(pt) else {
                return;
            };
            let repair_bytes = pt[FEC_REPAIR_HDR_LEN..].to_vec();
            let shard = RepairShard {
                block_id: rh.block_id,
                k: rh.k,
                r: rh.r,
                repair_idx: rh.repair_idx,
                max_shard_len: rh.max_shard_len,
                data: repair_bytes,
            };
            let recovered = conn.fec_rx.on_repair_shard(shard);
            if !recovered.is_empty() {
                let block_acked = (rh.k as u64).saturating_sub(recovered.len() as u64);
                conn.adaptive_fec
                    .observe_delivery(block_acked, recovered.len() as u64);
                for rec in recovered {
                    // Mark the recovered data packet's exact pkt_seq in SACK tracker!
                    conn.sack_rx.observe(rec.pkt_seq);
                    conn.fec_recovered_count = conn.fec_recovered_count.saturating_add(1);
                    stats.fec_packets_recovered.fetch_add(1, Ordering::Relaxed);
                    if let Ok(msgs) = extract_messages(rec.flags, &rec.app_payload) {
                        for msg in msgs {
                            stats
                                .app_bytes_rx
                                .fetch_add(msg.len() as u64, Ordering::Relaxed);
                            stats.messages_received.fetch_add(1, Ordering::Relaxed);
                            match config.server_mode {
                                ServerMode::Echo => {
                                    let _ = send_server_echo_reply(
                                        socket,
                                        conn,
                                        config,
                                        rec.stream_id,
                                        &msg,
                                        stats,
                                        tx_buf,
                                        pt_buf,
                                    )
                                    .await;
                                }
                                ServerMode::Handler => {
                                    conn.last_handler_reply = None;
                                    if let Some(h) = handler {
                                        let h_clone = Arc::clone(h);
                                        let tx_clone = reply_tx.clone();
                                        let cid = conn.keys.conn_id;
                                        let sid = rec.stream_id;
                                        tokio::spawn(async move {
                                            let resp = (h_clone)(msg).await;
                                            let _ = tx_clone.send((cid, sid, resp));
                                        });
                                    }
                                }
                                ServerMode::Sink => {}
                            }
                        }
                    }
                }
                if config.server_mode == ServerMode::Sink {
                    let _ = send_server_ack(socket, conn, stats, tx_buf).await;
                    conn.pending_ack_packets = 0;
                }
            } else if config.server_mode == ServerMode::Sink
                && conn.pending_ack_packets > 0
                && (hdr.flags & FLAG_PRIORITY_HIGH) != 0
            {
                let _ = send_server_ack(socket, conn, stats, tx_buf).await;
                conn.pending_ack_packets = 0;
            }
        }
        PacketKind::EarlyData0Rtt => {}
    }
}

async fn send_server_ack(
    socket: &UdpSocket,
    conn: &mut ServerConn,
    stats: &Arc<AtomicServerStats>,
    tx_buf: &mut Vec<u8>,
) -> Result<(), TransportError> {
    let sack = conn.sack_rx.to_sack_frame(0).unwrap_or_default();
    let mut payload = [0u8; SACK_FRAME_LEN + 4];
    sack.encode_into((&mut payload[..SACK_FRAME_LEN]).try_into().unwrap());
    payload[SACK_FRAME_LEN..SACK_FRAME_LEN + 4]
        .copy_from_slice(&conn.fec_recovered_count.to_be_bytes());

    let seq = conn.alloc_tx_seq()?;
    let hdr = PacketHeader::new(
        PacketKind::Ack,
        FLAG_PRIORITY_HIGH,
        conn.keys.conn_id,
        seq,
        0,
        0,
        payload.len() as u16,
    );
    seal_into(
        conn.keys.key_for(Direction::ServerToClient),
        conn.epoch,
        Direction::ServerToClient,
        &hdr,
        &payload,
        tx_buf,
    )?;
    let sent = socket.send_to(tx_buf, conn.peer_addr).await?;
    stats.wire_bytes_tx.fetch_add(sent as u64, Ordering::Relaxed);
    stats.acks_sent.fetch_add(1, Ordering::Relaxed);
    conn.pending_ack_packets = 0;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn send_server_echo_reply(
    socket: &UdpSocket,
    conn: &mut ServerConn,
    config: &WspTpConfig,
    stream_id: u8,
    msg: &[u8],
    stats: &Arc<AtomicServerStats>,
    tx_buf: &mut Vec<u8>,
    pt_buf: &mut Vec<u8>,
) -> Result<(), TransportError> {
    let max_msg_len = u16::MAX as usize - SACK_FRAME_LEN - FEC_DATA_TAG_LEN - 16;
    if msg.len() > max_msg_len {
        return Err(TransportError::Packet(PacketError::PayloadTooLarge {
            len: msg.len(),
            max: max_msg_len,
        }));
    }

    let seq = conn.alloc_tx_seq()?;
    let block_id = conn.next_tx_block_id;
    conn.next_tx_block_id = conn.next_tx_block_id.wrapping_add(1).max(1);

    let sack_opt = conn.sack_rx.to_sack_frame(0);
    let flags = if sack_opt.is_some() {
        FLAG_PIGGYBACK_ACK | FLAG_PRIORITY_HIGH
    } else {
        FLAG_PRIORITY_HIGH
    };

    pt_buf.clear();
    if let Some(sack) = sack_opt {
        pt_buf.extend_from_slice(&sack.to_bytes());
    }
    if config.fec_enabled {
        let tag = FecDataTag {
            block_id,
            shard_idx: 0,
            block_k: 1,
        };
        pt_buf.extend_from_slice(&tag.to_bytes());
    }
    pt_buf.extend_from_slice(msg);

    let hdr = PacketHeader::new(
        if config.fec_enabled {
            PacketKind::DataFec
        } else {
            PacketKind::Data
        },
        flags,
        conn.keys.conn_id,
        seq,
        1,
        stream_id,
        pt_buf.len() as u16,
    );
    seal_into(
        conn.keys.key_for(Direction::ServerToClient),
        conn.epoch,
        Direction::ServerToClient,
        &hdr,
        pt_buf,
        tx_buf,
    )?;
    let sent = socket.send_to(tx_buf, conn.peer_addr).await?;
    stats.wire_bytes_tx.fetch_add(sent as u64, Ordering::Relaxed);
    stats.app_bytes_tx.fetch_add(msg.len() as u64, Ordering::Relaxed);
    if sack_opt.is_some() {
        stats.acks_sent.fetch_add(1, Ordering::Relaxed);
        conn.pending_ack_packets = 0;
    }

    // Emit reverse-path FEC repair shard(s) when loss > 0% so echo replies recover in 0 extra RTTs!
    let r = choose_repair_count(config, &conn.adaptive_fec, 1);
    if r > 0 {
        let fec_shard = encode_fec_shard_bytes(flags & !FLAG_PIGGYBACK_ACK, stream_id, seq, msg);
        let encoder = CauchyFecEncoder::new(1, r)?;
        let repairs = encoder.encode_repair(block_id, &[fec_shard.as_slice()])?;
        for rep in repairs {
            let rh = FecRepairHeader {
                block_id: rep.block_id,
                k: rep.k,
                r: rep.r,
                repair_idx: rep.repair_idx,
                max_shard_len: rep.max_shard_len,
            };
            let rh_bytes = rh.to_bytes()?;
            pt_buf.clear();
            pt_buf.extend_from_slice(&rh_bytes);
            pt_buf.extend_from_slice(&rep.data);

            let r_seq = conn.alloc_tx_seq()?;
            let r_hdr = PacketHeader::new(
                PacketKind::FecRepair,
                FLAG_PRIORITY_HIGH,
                conn.keys.conn_id,
                r_seq,
                1,
                stream_id,
                pt_buf.len() as u16,
            );
            seal_into(
                conn.keys.key_for(Direction::ServerToClient),
                conn.epoch,
                Direction::ServerToClient,
                &r_hdr,
                pt_buf,
                tx_buf,
            )?;
            let r_sent = socket.send_to(tx_buf, conn.peer_addr).await?;
            stats.wire_bytes_tx.fetch_add(r_sent as u64, Ordering::Relaxed);
        }
    }
    Ok(())
}

// ============================================================================
// WspTpClient — Live Async UDP Client
// ============================================================================

/// Live async UDP **WSP-TP** client with 1-RTT/0-RTT PQ crypto, Cauchy GF(256)
/// adaptive FEC, coalescing, 64-bit SACK, and GDVC congestion control.
pub struct WspTpClient {
    socket: UdpSocket,
    server_addr: SocketAddr,
    config: WspTpConfig,
    keys: SessionKeys,
    epoch: u32,
    ticket: Option<ResumptionTicket>,
    diagnostics: PqHandshakeDiagnostics,
    stats: TransportStats,
    gdvc: GdvcController,
    kalman_rtt: KalmanPadeEstimator,
    adaptive_fec: AdaptiveFecController,
    sack_rx: SackTracker,
    fec_rx: FecRxManager,
    next_tx_seq: u32,
    next_tx_block_id: u32,
    last_srv_fec_recovered: u32,
    start_instant: Instant,
    tx_buf: Vec<u8>,
    pt_buf: Vec<u8>,
    rx_buf: Vec<u8>,
    cached_fec_encoder: Option<(usize, usize, CauchyFecEncoder)>,
    fec_scratch: FecEncodeScratch,
    fec_repairs_scratch: Vec<RepairShard>,
    ack_seq_scratch: Vec<u32>,
    expired_seq_scratch: Vec<u32>,
    shard_buf_pool: Vec<Vec<u8>>,
}

impl WspTpClient {
    /// Connects to `server_addr` via a 1-RTT hybrid Post-Quantum handshake
    /// (`X25519 + ML-KEM-768` via NIST FIPS 203 `aws-lc-rs`) and stores the
    /// issued 0-RTT resumption ticket.
    pub async fn connect(
        server_addr: SocketAddr,
        config: WspTpConfig,
    ) -> Result<Self, TransportError> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(server_addr).await?;

        let hs_start = Instant::now();
        let (cli_hs, ch_wire) = ClientHandshake1Rtt::initiate(config.cipher)?;
        let deadline = hs_start + Duration::from_millis(config.handshake_timeout_ms);
        let mut rx_buf = vec![0u8; MAX_UDP_BUF];
        let mut wire_tx: u64 = 0;
        let mut wire_rx: u64 = 0;
        let mut retry_ms = 120u64;

        let sh_len = loop {
            let sent = socket.send(&ch_wire).await?;
            wire_tx += sent as u64;

            let now = Instant::now();
            if now >= deadline {
                return Err(TransportError::HandshakeTimeout);
            }
            let wait = Duration::from_millis(retry_ms).min(deadline.saturating_duration_since(now));
            match tokio::time::timeout(wait, socket.recv(&mut rx_buf)).await {
                Ok(Ok(n)) if n == SERVER_HELLO_WIRE_LEN && &rx_buf[..4] == b"WSPS" => {
                    wire_rx += n as u64;
                    break n;
                }
                Ok(Ok(n)) => {
                    wire_rx += n as u64;
                }
                Ok(Err(e)) => return Err(TransportError::Io(e)),
                Err(_) => {
                    retry_ms = (retry_ms * 2).min(500);
                }
            }
        };

        let (keys, ticket, mut hs_wire_bytes) = cli_hs.finish(&rx_buf[..sh_len])?;
        let mut tx_buf = Vec::with_capacity(2048);
        let mut next_tx_seq: u32 = 1;
        let mut pq_server_authenticated = false;

        // Optional end-to-end Post-Quantum server identity authentication (NIST FIPS 204 ML-DSA-65).
        if let Some(expected_pk) = config.pinned_server_mldsa65_pk.as_deref() {
            let mut chunks: Vec<Option<Vec<u8>>> = Vec::new();
            let mut total_chunks_expected: Option<usize> = None;
            let mut received_chunks = 0usize;
            let mut auth_retry_ms = 120u64;

            let sig_bytes: Vec<u8> = loop {
                if next_tx_seq == u32::MAX {
                    return Err(TransportError::Protocol(
                        "client tx sequence exhausted during PQ server auth".into(),
                    ));
                }
                let req_seq = next_tx_seq;
                next_tx_seq += 1;
                let req_hdr = PacketHeader::new(
                    PacketKind::Handshake,
                    FLAG_PRIORITY_HIGH,
                    keys.conn_id,
                    req_seq,
                    0,
                    0,
                    PQ_AUTH_REQ_MAGIC.len() as u16,
                );
                seal_into(
                    keys.key_for(Direction::ClientToServer),
                    0,
                    Direction::ClientToServer,
                    &req_hdr,
                    PQ_AUTH_REQ_MAGIC,
                    &mut tx_buf,
                )?;
                let sent = socket.send(&tx_buf).await?;
                wire_tx += sent as u64;
                hs_wire_bytes += sent;

                let attempt_deadline =
                    (Instant::now() + Duration::from_millis(auth_retry_ms)).min(deadline);
                let mut assembled: Option<Vec<u8>> = None;
                loop {
                    let now = Instant::now();
                    if now >= attempt_deadline {
                        break;
                    }
                    let wait = attempt_deadline.saturating_duration_since(now);
                    match tokio::time::timeout(wait, socket.recv(&mut rx_buf)).await {
                        Ok(Ok(n)) => {
                            wire_rx += n as u64;
                            hs_wire_bytes += n;
                            let packet = &mut rx_buf[..n];
                            if let Ok((hdr, pt_len)) = open_in_place(
                                keys.key_for(Direction::ServerToClient),
                                0,
                                Direction::ServerToClient,
                                packet,
                            ) {
                                if hdr.kind == PacketKind::Handshake {
                                    let pt = &packet[HEADER_LEN..HEADER_LEN + pt_len];
                                    let prefix_len = PQ_AUTH_RSP_MAGIC.len() + 2;
                                    if pt.len() >= prefix_len
                                        && &pt[..PQ_AUTH_RSP_MAGIC.len()] == PQ_AUTH_RSP_MAGIC
                                    {
                                        let chunk_idx = pt[PQ_AUTH_RSP_MAGIC.len()] as usize;
                                        let total_chunks =
                                            pt[PQ_AUTH_RSP_MAGIC.len() + 1] as usize;
                                        if total_chunks > 0
                                            && total_chunks <= 16
                                            && chunk_idx < total_chunks
                                        {
                                            if total_chunks_expected.is_none() {
                                                total_chunks_expected = Some(total_chunks);
                                                chunks.resize(total_chunks, None);
                                            }
                                            if total_chunks_expected == Some(total_chunks)
                                                && chunks[chunk_idx].is_none()
                                            {
                                                chunks[chunk_idx] = Some(pt[prefix_len..].to_vec());
                                                received_chunks += 1;
                                                if received_chunks == total_chunks {
                                                    let total_len: usize = chunks
                                                        .iter()
                                                        .filter_map(|c| c.as_ref().map(Vec::len))
                                                        .sum();
                                                    let mut full = Vec::with_capacity(total_len);
                                                    for part in chunks.iter().flatten() {
                                                        full.extend_from_slice(part);
                                                    }
                                                    assembled = Some(full);
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Ok(Err(e)) => return Err(TransportError::Io(e)),
                        Err(_) => break,
                    }
                }

                if let Some(sig) = assembled {
                    break sig;
                }
                if Instant::now() >= deadline {
                    return Err(TransportError::HandshakeTimeout);
                }
                auth_retry_ms = (auth_retry_ms * 2).min(500);
            };

            // Strictly fail-closed FIPS 204 ML-DSA-65 signature verification!
            verify_server_transcript(expected_pk, &keys.transcript_hash, &sig_bytes)?;
            pq_server_authenticated = true;
        }

        let handshake_us = hs_start.elapsed().as_micros().max(1) as u64;

        let diagnostics = PqHandshakeDiagnostics {
            pq_kem: PQ_KEM_NAME.to_string(),
            cipher: config.cipher.as_str().to_string(),
            is_0rtt: false,
            handshake_wire_bytes: hs_wire_bytes,
            handshake_us,
            pq_server_authenticated,
        };

        let mut adaptive_fec = AdaptiveFecController::new(config.fec_k, config.fec_r_max, 2.33);
        if config.fec_initial_loss_hint > 0.0 {
            adaptive_fec.set_loss_hint(config.fec_initial_loss_hint);
        }
        let mut gdvc = GdvcController::new(
            config.gdvc_params,
            DEFAULT_MSS,
            config
                .initial_cwnd_bytes
                .unwrap_or(DEFAULT_INITIAL_CWND_BYTES),
        );
        gdvc.on_ack(handshake_us, hs_wire_bytes, handshake_us, 0.0);
        let kalman_rtt = KalmanPadeEstimator::new((handshake_us as f64 / 1_000.0).max(0.1));

        let mut stats = TransportStats {
            wire_bytes_tx: wire_tx,
            wire_bytes_rx: wire_rx,
            ..Default::default()
        };
        if config.use_kalman_rtt {
            stats.kalman_rtt_ms = kalman_rtt.rtt_ms();
            stats.kalman_rto_ms = kalman_rtt.rto_ms();
            stats.kalman_outliers_suppressed = kalman_rtt.outliers_suppressed();
            stats.kalman_changepoints = kalman_rtt.changepoints_detected();
        }

        let fec_r_max = config.fec_r_max;
        let fec_k = config.fec_k;

        Ok(Self {
            socket,
            server_addr,
            config,
            keys,
            epoch: 0,
            ticket: Some(ticket),
            diagnostics,
            stats,
            gdvc,
            kalman_rtt,
            adaptive_fec,
            sack_rx: SackTracker::new(),
            fec_rx: FecRxManager::new(),
            next_tx_seq,
            next_tx_block_id: 1,
            last_srv_fec_recovered: 0,
            start_instant: Instant::now(),
            tx_buf,
            pt_buf: Vec::with_capacity(2048),
            rx_buf,
            cached_fec_encoder: None,
            fec_scratch: FecEncodeScratch::with_capacity(fec_r_max),
            fec_repairs_scratch: Vec::with_capacity(fec_r_max),
            ack_seq_scratch: Vec::with_capacity(64),
            expired_seq_scratch: Vec::with_capacity(32),
            shard_buf_pool: Vec::with_capacity(fec_k),
        })
    }

    /// Resumes a connection in true 0-RTT using a previously issued PQ
    /// [`ResumptionTicket`], delivering `early_payload` encrypted in the very
    /// first UDP packet flight (0.5 RTT delivery to server app!).
    pub async fn resume_0rtt(
        server_addr: SocketAddr,
        ticket: ResumptionTicket,
        early_payload: &[u8],
        config: WspTpConfig,
    ) -> Result<(Self, Option<Vec<u8>>), TransportError> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(server_addr).await?;

        let hs_start = Instant::now();
        let deadline = hs_start + Duration::from_millis(config.handshake_timeout_ms);
        let mut rx_buf = vec![0u8; MAX_UDP_BUF];
        let mut wire_tx: u64 = 0;
        let mut wire_rx: u64 = 0;
        let mut retry_ms = 200u64;

        let (keys, new_ticket, early_reply, hs_wire_bytes) = loop {
            let (cli_hs, ch0_wire) = ClientHandshake0Rtt::initiate(&ticket, early_payload)?;
            let sent = socket.send(&ch0_wire).await?;
            wire_tx += sent as u64;

            let now = Instant::now();
            if now >= deadline {
                return Err(TransportError::HandshakeTimeout);
            }
            let wait = Duration::from_millis(retry_ms).min(deadline.saturating_duration_since(now));
            match tokio::time::timeout(wait, socket.recv(&mut rx_buf)).await {
                Ok(Ok(n)) if n >= 4 && &rx_buf[..4] == b"WS0S" => {
                    wire_rx += n as u64;
                    if let Ok(res) = cli_hs.finish(&rx_buf[..n]) {
                        break res;
                    }
                }
                Ok(Ok(n)) => {
                    wire_rx += n as u64;
                }
                Ok(Err(e)) => return Err(TransportError::Io(e)),
                Err(_) => {
                    retry_ms = (retry_ms * 2).min(500);
                }
            }
        };

        let handshake_us = hs_start.elapsed().as_micros().max(1) as u64;
        let diagnostics = PqHandshakeDiagnostics {
            pq_kem: PQ_KEM_NAME.to_string(),
            cipher: ticket.cipher.as_str().to_string(),
            is_0rtt: true,
            handshake_wire_bytes: hs_wire_bytes,
            handshake_us,
            pq_server_authenticated: false,
        };

        let mut adaptive_fec = AdaptiveFecController::new(config.fec_k, config.fec_r_max, 2.33);
        if config.fec_initial_loss_hint > 0.0 {
            adaptive_fec.set_loss_hint(config.fec_initial_loss_hint);
        }
        let mut gdvc = GdvcController::new(
            config.gdvc_params,
            DEFAULT_MSS,
            config
                .initial_cwnd_bytes
                .unwrap_or(DEFAULT_INITIAL_CWND_BYTES),
        );
        gdvc.on_ack(handshake_us, hs_wire_bytes, handshake_us, 0.0);
        let kalman_rtt = KalmanPadeEstimator::new((handshake_us as f64 / 1_000.0).max(0.1));

        let mut stats = TransportStats {
            wire_bytes_tx: wire_tx,
            wire_bytes_rx: wire_rx,
            app_bytes_tx: early_payload.len() as u64,
            ..Default::default()
        };
        if let Some(ref rep) = early_reply {
            stats.app_bytes_rx = rep.len() as u64;
        }
        if config.use_kalman_rtt {
            stats.kalman_rtt_ms = kalman_rtt.rtt_ms();
            stats.kalman_rto_ms = kalman_rtt.rto_ms();
            stats.kalman_outliers_suppressed = kalman_rtt.outliers_suppressed();
            stats.kalman_changepoints = kalman_rtt.changepoints_detected();
        }

        let fec_r_max = config.fec_r_max;
        let fec_k = config.fec_k;

        let client = Self {
            socket,
            server_addr,
            config,
            keys,
            epoch: 0,
            ticket: Some(new_ticket),
            diagnostics,
            stats,
            gdvc,
            kalman_rtt,
            adaptive_fec,
            sack_rx: SackTracker::new(),
            fec_rx: FecRxManager::new(),
            next_tx_seq: 1,
            next_tx_block_id: 1,
            last_srv_fec_recovered: 0,
            start_instant: Instant::now(),
            tx_buf: Vec::with_capacity(2048),
            pt_buf: Vec::with_capacity(2048),
            rx_buf,
            cached_fec_encoder: None,
            fec_scratch: FecEncodeScratch::with_capacity(fec_r_max),
            fec_repairs_scratch: Vec::with_capacity(fec_r_max),
            ack_seq_scratch: Vec::with_capacity(64),
            expired_seq_scratch: Vec::with_capacity(32),
            shard_buf_pool: Vec::with_capacity(fec_k),
        };
        Ok((client, early_reply))
    }

    /// Returns the server's bound address.
    #[inline]
    pub fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }

    /// Returns the client's current local bound UDP socket address.
    #[inline]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Returns the active 32-bit connection ID.
    #[inline]
    pub fn conn_id(&self) -> u32 {
        self.keys.conn_id
    }

    /// Returns the active cryptographic key epoch (`0` initially, incremented on each [`Self::rekey`]).
    #[inline]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Performs zero-downtime live UDP connection migration by binding a brand-new
    /// ephemeral local UDP socket, connecting it to the server, and sending an
    /// AEAD-authenticated migration probe until the server confirms the new 4-tuple.
    pub async fn migrate_local_socket(&mut self) -> Result<SocketAddr, TransportError> {
        let new_socket = UdpSocket::bind("127.0.0.1:0").await?;
        new_socket.connect(self.server_addr).await?;
        let new_local_addr = new_socket.local_addr()?;
        self.socket = new_socket;

        let start = Instant::now();
        let deadline = start + Duration::from_millis(self.config.op_timeout_ms);
        let mut rto_ms = (self.effective_rto_us() / 1_000).clamp(60, 350);
        let mut sent_probe_seqs: Vec<u32> = Vec::with_capacity(4);

        loop {
            let probe_seq = self.alloc_seq()?;
            sent_probe_seqs.push(probe_seq);
            let hdr = PacketHeader::new(
                PacketKind::Ack,
                FLAG_PRIORITY_HIGH,
                self.keys.conn_id,
                probe_seq,
                0,
                0,
                MIGRATION_PROBE_MARKER.len() as u16,
            );
            seal_into(
                self.keys.key_for(Direction::ClientToServer),
                self.epoch,
                Direction::ClientToServer,
                &hdr,
                MIGRATION_PROBE_MARKER,
                &mut self.tx_buf,
            )?;
            let sent = self.socket.send(&self.tx_buf).await?;
            self.stats.wire_bytes_tx += sent as u64;
            self.stats.acks_sent += 1;

            let attempt_deadline = (Instant::now() + Duration::from_millis(rto_ms)).min(deadline);
            loop {
                let now = Instant::now();
                if now >= attempt_deadline {
                    break;
                }
                let wait = attempt_deadline.saturating_duration_since(now);
                match tokio::time::timeout(wait, self.socket.recv(&mut self.rx_buf)).await {
                    Ok(Ok(n)) => {
                        self.stats.wire_bytes_rx += n as u64;
                        if let Some((sack, _)) = self.extract_ack_from_rx(n) {
                            if sent_probe_seqs.iter().any(|&s| sack.is_acked(s)) {
                                return Ok(new_local_addr);
                            }
                        }
                    }
                    Ok(Err(e)) => return Err(TransportError::Io(e)),
                    Err(_) => break,
                }
            }

            if Instant::now() >= deadline {
                return Err(TransportError::Timeout);
            }
            rto_ms = (rto_ms * 2).min(400);
        }
    }

    /// Performs a forward-secret live cryptographic key update (`epoch -> epoch + 1`)
    /// via HKDF-SHA256 key ratcheting, verifying the server's ACK under the new epoch
    /// and zeroizing prior traffic keys on drop. Returns the newly active epoch.
    pub async fn rekey(&mut self) -> Result<u32, TransportError> {
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| TransportError::Protocol("cryptographic epoch overflow".into()))?;
        let next_keys = self.keys.ratchet_next_epoch()?;
        let payload = next_epoch.to_be_bytes();

        let start = Instant::now();
        let deadline = start + Duration::from_millis(self.config.op_timeout_ms);
        let mut rto_ms = (self.effective_rto_us() / 1_000).clamp(60, 350);
        let mut first_attempt = true;
        let mut sent_seqs: Vec<u32> = Vec::with_capacity(6);

        loop {
            // Send AEAD-authenticated KeyUpdate under current epoch
            let ku_seq = self.alloc_seq()?;
            sent_seqs.push(ku_seq);
            let ku_hdr = PacketHeader::new(
                PacketKind::KeyUpdate,
                FLAG_PRIORITY_HIGH,
                self.keys.conn_id,
                ku_seq,
                0,
                0,
                payload.len() as u16,
            );
            seal_into(
                self.keys.key_for(Direction::ClientToServer),
                self.epoch,
                Direction::ClientToServer,
                &ku_hdr,
                &payload,
                &mut self.tx_buf,
            )?;
            let sent = self.socket.send(&self.tx_buf).await?;
            self.stats.wire_bytes_tx += sent as u64;

            // On retries, also send a new-epoch ACK probe in case the server already rotated
            // and its new-epoch ACK was dropped in transit (preserves strict immediate forward secrecy!).
            if !first_attempt {
                let p_seq = self.alloc_seq()?;
                sent_seqs.push(p_seq);
                let p_hdr = PacketHeader::new(
                    PacketKind::Ack,
                    FLAG_PRIORITY_HIGH,
                    next_keys.conn_id,
                    p_seq,
                    0,
                    0,
                    REKEY_PROBE_MARKER.len() as u16,
                );
                seal_into(
                    next_keys.key_for(Direction::ClientToServer),
                    next_epoch,
                    Direction::ClientToServer,
                    &p_hdr,
                    REKEY_PROBE_MARKER,
                    &mut self.tx_buf,
                )?;
                let p_sent = self.socket.send(&self.tx_buf).await?;
                self.stats.wire_bytes_tx += p_sent as u64;
            }
            first_attempt = false;

            let attempt_deadline = (Instant::now() + Duration::from_millis(rto_ms)).min(deadline);
            loop {
                let now = Instant::now();
                if now >= attempt_deadline {
                    break;
                }
                let wait = attempt_deadline.saturating_duration_since(now);
                match tokio::time::timeout(wait, self.socket.recv(&mut self.rx_buf)).await {
                    Ok(Ok(n)) => {
                        self.stats.wire_bytes_rx += n as u64;
                        let packet = &mut self.rx_buf[..n];
                        if let Ok((hdr, pt_len)) = open_in_place(
                            next_keys.key_for(Direction::ServerToClient),
                            next_epoch,
                            Direction::ServerToClient,
                            packet,
                        ) {
                            if hdr.kind == PacketKind::Ack {
                                let pt = &packet[HEADER_LEN..HEADER_LEN + pt_len];
                                if let Ok(sack) = SackFrame::decode(pt) {
                                    if sent_seqs.iter().any(|&s| sack.is_acked(s)) {
                                        // Commit new keys (old SessionKeys dropped & zeroized!)
                                        self.keys = next_keys;
                                        self.epoch = next_epoch;
                                        return Ok(self.epoch);
                                    }
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => return Err(TransportError::Io(e)),
                    Err(_) => break,
                }
            }

            if Instant::now() >= deadline {
                return Err(TransportError::Timeout);
            }
            rto_ms = (rto_ms * 2).min(400);
        }
    }

    /// Returns the stored 0-RTT resumption ticket, if available.
    #[inline]
    pub fn resumption_ticket(&self) -> Option<ResumptionTicket> {
        self.ticket.clone()
    }

    /// Returns honest PQ handshake diagnostics for this connection.
    #[inline]
    pub fn diagnostics(&self) -> PqHandshakeDiagnostics {
        self.diagnostics.clone()
    }

    /// Returns current transport statistics snapshot.
    #[inline]
    pub fn stats(&self) -> TransportStats {
        let mut snapshot = self.stats.clone();
        if self.config.use_kalman_rtt {
            snapshot.kalman_rtt_ms = self.kalman_rtt.rtt_ms();
            snapshot.kalman_rto_ms = self.kalman_rtt.rto_ms();
            snapshot.kalman_outliers_suppressed = self.kalman_rtt.outliers_suppressed();
            snapshot.kalman_changepoints = self.kalman_rtt.changepoints_detected();
        }
        snapshot
    }

    /// Returns a read-only reference to the live 2-state Huber-robust [`KalmanPadeEstimator`].
    #[inline]
    pub fn kalman_rtt(&self) -> &KalmanPadeEstimator {
        &self.kalman_rtt
    }

    /// Feeds a live measured RTT sample (in microseconds) into the Huber-robust
    /// [`KalmanPadeEstimator`] and refreshes client telemetry when enabled.
    #[inline]
    fn observe_rtt_sample(&mut self, rtt_us: u64) {
        let rtt_ms = (rtt_us as f64 / 1_000.0).max(0.1);
        self.kalman_rtt.observe(rtt_ms);
        if self.config.use_kalman_rtt {
            self.stats.kalman_rtt_ms = self.kalman_rtt.rtt_ms();
            self.stats.kalman_rto_ms = self.kalman_rtt.rto_ms();
            self.stats.kalman_outliers_suppressed = self.kalman_rtt.outliers_suppressed();
            self.stats.kalman_changepoints = self.kalman_rtt.changepoints_detected();
        }
    }

    /// Computes live RTO in microseconds, blending GDVC with the Huber-robust
    /// [`KalmanPadeEstimator`] floor/ceiling when `config.use_kalman_rtt` is enabled
    /// so isolated OS/Wi-Fi jitter spikes cannot blow up live RTO.
    #[inline]
    pub fn effective_rto_us(&self) -> u64 {
        let gdvc_rto = self.gdvc.rto_us();
        if self.config.use_kalman_rtt {
            let kalman_rto_us = (self.kalman_rtt.rto_ms() * 1_000.0).round() as u64;
            let min_safe = (self.kalman_rtt.rtt_ms() * 1_500.0).round() as u64;
            let upper_cap = kalman_rto_us.saturating_mul(2).max(min_safe).max(25_000);
            gdvc_rto.min(upper_cap).max(kalman_rto_us)
        } else {
            gdvc_rto
        }
    }

    /// Sends a single application request payload to a [`WspTpServer`] (in Echo or
    /// programmable Handler mode) and returns the response payload.
    pub async fn request(&mut self, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        let (reply, _rtt_us) = self.echo_roundtrip(payload).await?;
        Ok(reply)
    }

    /// Returns the current GDVC congestion window in bytes.
    #[inline]
    pub fn cwnd_bytes(&self) -> usize {
        self.gdvc.cwnd_bytes()
    }

    /// Returns the current adaptive FEC estimated packet loss rate.
    #[inline]
    pub fn estimated_loss(&self) -> f64 {
        self.adaptive_fec.estimated_loss()
    }

    #[inline]
    fn now_us(&self) -> u64 {
        self.start_instant.elapsed().as_micros() as u64
    }

    /// Allocates a strictly monotonic transmit packet sequence number, failing
    /// closed at `u32::MAX` so an `(epoch, dir, pkt_seq)` AEAD nonce can NEVER wrap or repeat.
    #[inline]
    fn alloc_seq(&mut self) -> Result<u32, TransportError> {
        let seq = self.next_tx_seq;
        if seq == u32::MAX {
            return Err(TransportError::Protocol(
                "client tx packet sequence exhausted; rekey or reconnect required".into(),
            ));
        }
        self.next_tx_seq = seq + 1;
        Ok(seq)
    }

    #[inline]
    fn alloc_block_id(&mut self) -> u32 {
        let id = self.next_tx_block_id;
        self.next_tx_block_id = self.next_tx_block_id.wrapping_add(1).max(1);
        id
    }

    async fn send_data_packet(
        &mut self,
        pkt_seq: u32,
        stream_id: u8,
        flags: u8,
        fec_tag: Option<FecDataTag>,
        app_payload: &[u8],
    ) -> Result<usize, TransportError> {
        let lane = if (flags & FLAG_PRIORITY_HIGH) != 0 {
            1
        } else {
            2
        };
        let pt_slice: &[u8] = if let Some(tag) = fec_tag {
            self.pt_buf.clear();
            self.pt_buf.extend_from_slice(&tag.to_bytes());
            self.pt_buf.extend_from_slice(app_payload);
            &self.pt_buf
        } else {
            app_payload
        };

        let hdr = PacketHeader::new(
            if fec_tag.is_some() {
                PacketKind::DataFec
            } else {
                PacketKind::Data
            },
            flags,
            self.keys.conn_id,
            pkt_seq,
            lane,
            stream_id,
            pt_slice.len() as u16,
        );
        let wire_len = seal_into(
            self.keys.key_for(Direction::ClientToServer),
            self.epoch,
            Direction::ClientToServer,
            &hdr,
            pt_slice,
            &mut self.tx_buf,
        )?;
        let sent = self.socket.send(&self.tx_buf).await?;
        self.stats.wire_bytes_tx += sent as u64;
        Ok(wire_len)
    }

    async fn send_repair_shards(
        &mut self,
        stream_id: u8,
        block_id: u32,
        fec_shards: &[Vec<u8>],
        r: usize,
    ) -> Result<(), TransportError> {
        if r == 0 || fec_shards.is_empty() {
            return Ok(());
        }
        let k = fec_shards.len();
        let needs_rebuild =
            !matches!(self.cached_fec_encoder, Some((ck, cr, _)) if ck == k && cr == r);
        if needs_rebuild {
            self.cached_fec_encoder = Some((k, r, CauchyFecEncoder::new(k, r)?));
        }
        let refs: Vec<&[u8]> = fec_shards.iter().map(Vec::as_slice).collect();
        self.cached_fec_encoder
            .as_ref()
            .expect("cached_fec_encoder populated")
            .2
            .encode_repair_into(
                block_id,
                &refs,
                &mut self.fec_repairs_scratch,
                &mut self.fec_scratch,
            )?;

        let repairs = std::mem::take(&mut self.fec_repairs_scratch);
        let send_res: Result<(), TransportError> = async {
            for rep in &repairs {
                let rh = FecRepairHeader {
                    block_id: rep.block_id,
                    k: rep.k,
                    r: rep.r,
                    repair_idx: rep.repair_idx,
                    max_shard_len: rep.max_shard_len,
                };
                let rh_bytes = rh.to_bytes()?;
                self.pt_buf.clear();
                self.pt_buf.extend_from_slice(&rh_bytes);
                self.pt_buf.extend_from_slice(&rep.data);

                let r_seq = self.alloc_seq()?;
                let r_hdr = PacketHeader::new(
                    PacketKind::FecRepair,
                    FLAG_PRIORITY_HIGH,
                    self.keys.conn_id,
                    r_seq,
                    1,
                    stream_id,
                    self.pt_buf.len() as u16,
                );
                seal_into(
                    self.keys.key_for(Direction::ClientToServer),
                    self.epoch,
                    Direction::ClientToServer,
                    &r_hdr,
                    &self.pt_buf,
                    &mut self.tx_buf,
                )?;
                let sent = self.socket.send(&self.tx_buf).await?;
                self.stats.wire_bytes_tx += sent as u64;
                self.stats.fec_repair_sent += 1;
            }
            Ok(())
        }
        .await;
        self.fec_repairs_scratch = repairs;
        send_res
    }

    /// Sends a single encrypted application message (with optional immediate FEC repair).
    pub async fn send_message(
        &mut self,
        stream_id: u8,
        priority_high: bool,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        let flags = if priority_high { FLAG_PRIORITY_HIGH } else { 0 };
        let pkt_seq = self.alloc_seq()?;
        let block_id = self.alloc_block_id();
        let tag = if self.config.fec_enabled {
            Some(FecDataTag {
                block_id,
                shard_idx: 0,
                block_k: 1,
            })
        } else {
            None
        };
        self.send_data_packet(pkt_seq, stream_id, flags, tag, payload)
            .await?;
        self.stats.app_bytes_tx += payload.len() as u64;

        let r = choose_repair_count(&self.config, &self.adaptive_fec, 1);
        if r > 0 {
            let shard = encode_fec_shard_bytes(flags, stream_id, pkt_seq, payload);
            self.send_repair_shards(stream_id, block_id, &[shard], r)
                .await?;
        }
        Ok(())
    }

    /// Sends a single message and awaits the server's echoed reply with FEC + ARQ
    /// resilience, returning `(reply_payload, rtt_microseconds)`.
    pub async fn echo_roundtrip(
        &mut self,
        payload: &[u8],
    ) -> Result<(Vec<u8>, u64), TransportError> {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(self.config.op_timeout_ms);
        let flags = FLAG_PRIORITY_HIGH;
        let stream_id = 1u8;

        let block_id = self.alloc_block_id();
        let mut cur_seq = self.alloc_seq()?;
        let first_req_seq = cur_seq;
        let tag = if self.config.fec_enabled {
            Some(FecDataTag {
                block_id,
                shard_idx: 0,
                block_k: 1,
            })
        } else {
            None
        };
        let wire_len = self
            .send_data_packet(cur_seq, stream_id, flags, tag, payload)
            .await?;
        self.stats.app_bytes_tx += payload.len() as u64;

        let r = choose_repair_count(&self.config, &self.adaptive_fec, 1);
        if r > 0 {
            let shard = encode_fec_shard_bytes(flags, stream_id, cur_seq, payload);
            self.send_repair_shards(stream_id, block_id, &[shard], r)
                .await?;
        }

        let mut last_send = start;
        let mut rto_us = self.effective_rto_us().clamp(25_000, 350_000);

        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(TransportError::Timeout);
            }
            let elapsed_since_send = now.duration_since(last_send);
            let rto_dur = Duration::from_micros(rto_us);
            if elapsed_since_send >= rto_dur {
                // ARQ retransmit with strictly fresh AEAD pkt_seq!
                self.stats.arq_retransmits += 1;
                let now_u = self.now_us();
                self.gdvc.on_loss(now_u, wire_len);
                self.adaptive_fec.observe_delivery(0, 1);

                cur_seq = self.alloc_seq()?;
                self.send_data_packet(cur_seq, stream_id, flags, tag, payload)
                    .await?;
                let retry_r = choose_repair_count(&self.config, &self.adaptive_fec, 1);
                if retry_r > 0 {
                    let shard = encode_fec_shard_bytes(flags, stream_id, cur_seq, payload);
                    self.send_repair_shards(stream_id, block_id, &[shard], retry_r)
                        .await?;
                }
                last_send = Instant::now();
                rto_us = (rto_us.saturating_mul(2)).min(500_000);
                continue;
            }

            let wait = (rto_dur - elapsed_since_send).min(deadline.saturating_duration_since(now));
            match tokio::time::timeout(wait, self.socket.recv(&mut self.rx_buf)).await {
                Ok(Ok(n)) => {
                    self.stats.wire_bytes_rx += n as u64;
                    if let Some(reply) =
                        self.process_incoming_for_echo(n, wire_len, start, first_req_seq)
                    {
                        let rtt_us = start.elapsed().as_micros().max(1) as u64;
                        self.stats.app_bytes_rx += reply.len() as u64;
                        return Ok((reply, rtt_us));
                    }
                }
                Ok(Err(e)) => return Err(TransportError::Io(e)),
                Err(_) => {}
            }
        }
    }

    fn process_incoming_for_echo(
        &mut self,
        n: usize,
        tx_wire_len: usize,
        req_start: Instant,
        min_req_seq: u32,
    ) -> Option<Vec<u8>> {
        let packet = &mut self.rx_buf[..n];
        let Ok((hdr, pt_len)) = open_in_place(
            self.keys.key_for(Direction::ServerToClient),
            self.epoch,
            Direction::ServerToClient,
            packet,
        ) else {
            return None;
        };
        let pt = &packet[HEADER_LEN..HEADER_LEN + pt_len];
        match hdr.kind {
            PacketKind::Data | PacketKind::DataFec => {
                let is_new_seq = self.sack_rx.observe(hdr.pkt_seq);
                let mut offset = 0usize;
                if hdr.has_piggyback_ack() {
                    if pt.len() < SACK_FRAME_LEN {
                        return None;
                    }
                    if let Ok(sack) = SackFrame::decode(&pt[..SACK_FRAME_LEN]) {
                        if sack.largest_acked < min_req_seq {
                            // Stale duplicate reply from an earlier superseded request — drop cleanly!
                            return None;
                        }
                    }
                    offset += SACK_FRAME_LEN;
                }
                let body = &pt[offset..];
                let rtt_us = req_start.elapsed().as_micros().max(1) as u64;
                let now_u = self.start_instant.elapsed().as_micros() as u64;
                self.gdvc.on_ack(now_u, tx_wire_len, rtt_us, 0.0);
                self.kalman_rtt.observe((rtt_us as f64 / 1_000.0).max(0.1));
                if self.config.use_kalman_rtt {
                    self.stats.kalman_rtt_ms = self.kalman_rtt.rtt_ms();
                    self.stats.kalman_rto_ms = self.kalman_rtt.rto_ms();
                    self.stats.kalman_outliers_suppressed = self.kalman_rtt.outliers_suppressed();
                    self.stats.kalman_changepoints = self.kalman_rtt.changepoints_detected();
                }
                self.adaptive_fec.observe_delivery(1, 0);

                if hdr.kind == PacketKind::DataFec {
                    if let Ok(tag) = FecDataTag::decode(body) {
                        let app_slice = &body[FEC_DATA_TAG_LEN..];
                        let (is_new_shard, _rec) = self.fec_rx.on_data_shard(
                            tag,
                            hdr.flags,
                            hdr.stream_id,
                            hdr.pkt_seq,
                            app_slice,
                        );
                        if is_new_shard {
                            return Some(app_slice.to_vec());
                        }
                        return None;
                    }
                }
                if is_new_seq {
                    Some(body.to_vec())
                } else {
                    None
                }
            }
            PacketKind::FecRepair => {
                self.sack_rx.observe(hdr.pkt_seq);
                let Ok(rh) = FecRepairHeader::decode(pt) else {
                    return None;
                };
                let shard = RepairShard {
                    block_id: rh.block_id,
                    k: rh.k,
                    r: rh.r,
                    repair_idx: rh.repair_idx,
                    max_shard_len: rh.max_shard_len,
                    data: pt[FEC_REPAIR_HDR_LEN..].to_vec(),
                };
                let recovered = self.fec_rx.on_repair_shard(shard);
                if let Some(first) = recovered.into_iter().next() {
                    self.sack_rx.observe(first.pkt_seq);
                    self.stats.fec_recovered += 1;
                    self.adaptive_fec.observe_delivery(0, 1);
                    let rtt_us = req_start.elapsed().as_micros().max(1) as u64;
                    let now_u = self.start_instant.elapsed().as_micros() as u64;
                    self.gdvc.on_ack(now_u, tx_wire_len, rtt_us, 0.0);
                    self.observe_rtt_sample(rtt_us);
                    return Some(first.app_payload);
                }
                None
            }
            PacketKind::Ack => {
                if pt.len() >= SACK_FRAME_LEN + 4 {
                    let srv_fec = u32::from_be_bytes([
                        pt[SACK_FRAME_LEN],
                        pt[SACK_FRAME_LEN + 1],
                        pt[SACK_FRAME_LEN + 2],
                        pt[SACK_FRAME_LEN + 3],
                    ]);
                    if srv_fec > self.last_srv_fec_recovered {
                        let delta = (srv_fec - self.last_srv_fec_recovered) as u64;
                        self.last_srv_fec_recovered = srv_fec;
                        self.stats.fec_recovered += delta;
                        self.adaptive_fec.observe_delivery(0, delta);
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Sends a batch of application messages with optional coalescing, adaptive
    /// GF(256) Cauchy FEC, GDVC congestion control, and ARQ fallback, awaiting
    /// confirmation of every message and returning exact per-message delivery
    /// latencies in microseconds.
    pub async fn send_batch_and_await_acks(
        &mut self,
        messages: &[Vec<u8>],
    ) -> Result<Vec<u64>, TransportError> {
        if messages.is_empty() {
            return Ok(Vec::new());
        }

        let max_app = self
            .config
            .max_datagram_payload
            .saturating_sub(if self.config.fec_enabled {
                FEC_DATA_TAG_LEN
            } else {
                0
            })
            .max(64);

        // 1. Build datagram plan (either coalesced or 1-per-message)
        struct PlannedDatagram {
            payload: Vec<u8>,
            flags: u8,
            msg_start: usize,
            msg_end: usize,
            app_bytes: usize,
        }

        let mut plan: Vec<PlannedDatagram> = Vec::new();
        if self.config.coalescing {
            let cap = max_app.min(u16::MAX as usize);
            let mut idx = 0usize;
            while idx < messages.len() {
                let first_len = messages[idx].len();
                let first_entry = 2usize.saturating_add(first_len);
                if first_entry > cap {
                    // Single oversized message sent uncoalesced
                    plan.push(PlannedDatagram {
                        payload: messages[idx].clone(),
                        flags: 0,
                        msg_start: idx,
                        msg_end: idx + 1,
                        app_bytes: first_len,
                    });
                    idx += 1;
                    continue;
                }

                let can_coalesce_next = idx + 1 < messages.len()
                    && first_entry.saturating_add(2usize.saturating_add(messages[idx + 1].len()))
                        <= cap;
                if !can_coalesce_next {
                    // Single message fits alone: skip 2-byte coalesced length header to minimize wire bytes.
                    plan.push(PlannedDatagram {
                        payload: messages[idx].clone(),
                        flags: 0,
                        msg_start: idx,
                        msg_end: idx + 1,
                        app_bytes: first_len,
                    });
                    idx += 1;
                    continue;
                }

                // Single-pass coalesced packing directly into one datagram buffer.
                let start_idx = idx;
                let mut buf = Vec::with_capacity(cap.min(MAX_COALESCED_DATAGRAM));
                let mut app_bytes = 0usize;
                while idx < messages.len() {
                    let msg = &messages[idx];
                    let entry = 2usize.saturating_add(msg.len());
                    if buf.len() + entry > cap || msg.len() > u16::MAX as usize {
                        break;
                    }
                    buf.extend_from_slice(&(msg.len() as u16).to_be_bytes());
                    buf.extend_from_slice(msg);
                    app_bytes += msg.len();
                    idx += 1;
                }
                plan.push(PlannedDatagram {
                    payload: buf,
                    flags: FLAG_COALESCED,
                    msg_start: start_idx,
                    msg_end: idx,
                    app_bytes,
                });
            }
        } else {
            for (i, msg) in messages.iter().enumerate() {
                plan.push(PlannedDatagram {
                    payload: msg.clone(),
                    flags: 0,
                    msg_start: i,
                    msg_end: i + 1,
                    app_bytes: msg.len(),
                });
            }
        }

        // 2. Track per-message latency & in-flight packets
        struct InFlight {
            first_sent_at: Instant,
            last_sent_at: Instant,
            wire_len: usize,
            flags: u8,
            orig_tag: Option<FecDataTag>,
            payload: Vec<u8>,
            msg_start: usize,
            msg_end: usize,
            block_end_seq: u32,
        }

        let mut msg_latencies: Vec<Option<u64>> = vec![None; messages.len()];
        let mut unacked: BTreeMap<u32, InFlight> = BTreeMap::new();
        let mut in_flight_bytes: usize = 0;
        let mut next_plan_idx: usize = 0;
        let mut largest_acked_seq: u32 = 0;
        let mut total_bytes_acked_window: u64 = 0;
        let mut last_ack_rx_at = Instant::now();
        let mut last_tlp_sent_at: Option<Instant> = None;
        let batch_start = Instant::now();
        let batch_deadline = batch_start
            + Duration::from_millis(self.config.op_timeout_ms.max(15_000));
        let k_cfg = self.config.fec_k.clamp(1, 64);
        let stream_id = 1u8;

        while next_plan_idx < plan.len() || !unacked.is_empty() {
            if Instant::now() >= batch_deadline {
                return Err(TransportError::Timeout);
            }

            // A. Send next FEC block(s) while GDVC cwnd & exact 256-bit SACK sequence span allow
            let mut blocks_sent_burst = 0usize;
            while next_plan_idx < plan.len() {
                let seq_span = unacked
                    .keys()
                    .next()
                    .map(|&old| self.next_tx_seq.wrapping_sub(old) as usize)
                    .unwrap_or(0);
                if !unacked.is_empty()
                    && (in_flight_bytes >= self.gdvc.cwnd_bytes() || seq_span >= MAX_SACK_SEQ_SPAN)
                {
                    break;
                }
                let remaining = plan.len() - next_plan_idx;
                let actual_k = remaining.min(k_cfg);
                let r = choose_repair_count(&self.config, &self.adaptive_fec, actual_k);
                let block_seq_cost = actual_k + r;
                if !unacked.is_empty() && seq_span + block_seq_cost > 248 {
                    break;
                }
                let use_fec_block = self.config.fec_enabled && r > 0;
                let block_id = if use_fec_block { self.alloc_block_id() } else { 0 };
                let mut block_shards: Vec<Vec<u8>> = if use_fec_block {
                    Vec::with_capacity(actual_k)
                } else {
                    Vec::new()
                };
                let first_seq = self.next_tx_seq;
                let block_end_seq = first_seq.wrapping_add(actual_k as u32 - 1);

                for shard_idx in 0..actual_k {
                    let item = &plan[next_plan_idx];
                    next_plan_idx += 1;

                    let seq = self.alloc_seq()?;
                    // Zero FEC tag overhead on clean 0%-loss links (when adaptive R*(K, p_hat) == 0)!
                    let tag = if use_fec_block {
                        Some(FecDataTag {
                            block_id,
                            shard_idx: shard_idx as u8,
                            block_k: actual_k as u8,
                        })
                    } else {
                        None
                    };
                    let now = Instant::now();
                    // Zero-byte flight-tail ACK trigger: mark the final packet of the batch OR the
                    // final packet before hitting cwnd / MAX_SACK_SEQ_SPAN pause with FLAG_PRIORITY_HIGH
                    // so the server emits an immediate SACK in 0.0 ms (eliminating the 15.6 ms Windows timer stall!).
                    let is_batch_tail = next_plan_idx == plan.len();
                    let is_block_tail = shard_idx + 1 == actual_k;
                    let will_pause_after_block = if !is_batch_tail && is_block_tail {
                        let projected_wire = item.payload.len()
                            + PACKET_OVERHEAD_LEN
                            + if use_fec_block { FEC_DATA_TAG_LEN } else { 0 };
                        let projected_in_flight = in_flight_bytes + projected_wire;
                        let oldest_seq = unacked.keys().next().copied().unwrap_or(seq);
                        let projected_next_seq = self
                            .next_tx_seq
                            .wrapping_add(if use_fec_block { r as u32 } else { 0 });
                        let projected_span = projected_next_seq.wrapping_sub(oldest_seq) as usize;
                        let next_actual_k = (plan.len() - next_plan_idx).min(k_cfg);
                        let next_r =
                            choose_repair_count(&self.config, &self.adaptive_fec, next_actual_k);
                        projected_in_flight >= self.gdvc.cwnd_bytes()
                            || projected_span >= MAX_SACK_SEQ_SPAN
                            || projected_span + next_actual_k + next_r > 248
                    } else {
                        false
                    };
                    let is_flight_tail = is_batch_tail || will_pause_after_block;
                    let tx_flags = if is_flight_tail {
                        item.flags | FLAG_PRIORITY_HIGH
                    } else {
                        item.flags
                    };

                    let wire_len = self
                        .send_data_packet(seq, stream_id, tx_flags, tag, &item.payload)
                        .await?;
                    self.stats.app_bytes_tx += item.app_bytes as u64;

                    if use_fec_block {
                        let mut shard_buf = self.shard_buf_pool.pop().unwrap_or_default();
                        shard_buf.clear();
                        let needed = FEC_SHARD_META_LEN + item.payload.len();
                        if shard_buf.capacity() < needed {
                            shard_buf.reserve(needed - shard_buf.capacity());
                        }
                        shard_buf.push(tx_flags);
                        shard_buf.push(stream_id);
                        shard_buf.extend_from_slice(&seq.to_be_bytes());
                        shard_buf.extend_from_slice(&item.payload);
                        block_shards.push(shard_buf);
                    }

                    in_flight_bytes += wire_len;
                    unacked.insert(
                        seq,
                        InFlight {
                            first_sent_at: now,
                            last_sent_at: now,
                            wire_len,
                            flags: item.flags,
                            orig_tag: tag,
                            payload: item.payload.clone(),
                            msg_start: item.msg_start,
                            msg_end: item.msg_end,
                            block_end_seq,
                        },
                    );
                }

                // Emit adaptive (or static) Cauchy GF(256) repair shards immediately when r > 0!
                if use_fec_block {
                    let repair_res = self
                        .send_repair_shards(stream_id, block_id, &block_shards, r)
                        .await;
                    for buf in block_shards.drain(..) {
                        if self.shard_buf_pool.len() < MAX_BLOCK_K * 2 {
                            self.shard_buf_pool.push(buf);
                        }
                    }
                    repair_res?;
                }

                // Cooperative yield every 2 blocks so loopback/proxy UDP receive buffers drain smoothly.
                blocks_sent_burst += 1;
                if blocks_sent_burst.is_multiple_of(2) {
                    tokio::task::yield_now().await;
                }
            }

            // B. Receive & drain ACKs / piggybacked SACKs
            let rto_us = self.effective_rto_us().clamp(25_000, 400_000);
            let wait_ms = if next_plan_idx < plan.len() { 2 } else { 5 };
            let wait_dur = Duration::from_millis(wait_ms)
                .min(Duration::from_micros(rto_us))
                .min(batch_deadline.saturating_duration_since(Instant::now()));

            if let Ok(Ok(n)) = tokio::time::timeout(wait_dur, self.socket.recv(&mut self.rx_buf)).await {
                let mut pkt_len = n;
                loop {
                    self.stats.wire_bytes_rx += pkt_len as u64;
                    if let Some((sack, srv_fec_opt)) = self.extract_ack_from_rx(pkt_len) {
                        largest_acked_seq = largest_acked_seq.max(sack.largest_acked);
                        let now = Instant::now();
                        let now_u = self.now_us();

                        self.ack_seq_scratch.clear();
                        self.ack_seq_scratch.extend(
                            unacked
                                .keys()
                                .copied()
                                .filter(|&seq| sack.is_acked(seq)),
                        );

                        let newly_acked_count = self.ack_seq_scratch.len() as u64;
                        let mut bytes_acked_batch = 0usize;
                        let mut sample_rtt_us = 0u64;

                        for &seq in &self.ack_seq_scratch {
                            if let Some(pkt) = unacked.remove(&seq) {
                                in_flight_bytes = in_flight_bytes.saturating_sub(pkt.wire_len);
                                bytes_acked_batch += pkt.wire_len;
                                let lat_us =
                                    now.duration_since(pkt.first_sent_at).as_micros().max(1) as u64;
                                sample_rtt_us = now
                                    .duration_since(pkt.last_sent_at)
                                    .as_micros()
                                    .max(1) as u64;
                                for slot in &mut msg_latencies[pkt.msg_start..pkt.msg_end] {
                                    if slot.is_none() {
                                        *slot = Some(lat_us);
                                    }
                                }
                            }
                        }

                        let mut delta_fec = 0u64;
                        if let Some(srv_fec) = srv_fec_opt {
                            if srv_fec > self.last_srv_fec_recovered {
                                delta_fec = (srv_fec - self.last_srv_fec_recovered) as u64;
                                self.last_srv_fec_recovered = srv_fec;
                                self.stats.fec_recovered += delta_fec;
                            }
                        }

                        if newly_acked_count > 0 || delta_fec > 0 {
                            last_ack_rx_at = now;
                            last_tlp_sent_at = None;
                            let clean_acked = newly_acked_count.saturating_sub(delta_fec);
                            self.adaptive_fec.observe_delivery(clean_acked, delta_fec);
                        }

                        if bytes_acked_batch > 0 {
                            total_bytes_acked_window += bytes_acked_batch as u64;
                            let elapsed_s = batch_start.elapsed().as_secs_f64().max(1e-6);
                            let rate_bps = (total_bytes_acked_window as f64 * 8.0) / elapsed_s;
                            self.gdvc
                                .on_ack(now_u, bytes_acked_batch, sample_rtt_us.max(1), rate_bps);
                            self.observe_rtt_sample(sample_rtt_us.max(1));
                        }
                    }

                    // Drain any immediately ready queued UDP packets non-blockingly
                    match self.socket.try_recv(&mut self.rx_buf) {
                        Ok(next_n) => pkt_len = next_n,
                        Err(_) => break,
                    }
                }
            }

            // C. RFC 8985 Tail-Loss Probe (TLP) + SACK-gap fast-retransmit / RTO fallback
            let now = Instant::now();
            let srtt_us = if self.config.use_kalman_rtt {
                ((self.kalman_rtt.rtt_ms() * 1_000.0).round() as u64).max(self.gdvc.min_rtt_us())
            } else {
                self.gdvc.srtt_us().max(self.gdvc.min_rtt_us())
            };
            let rto_us_safe = self
                .effective_rto_us()
                .max(srtt_us.saturating_mul(2).saturating_add(45_000))
                .clamp(75_000, 600_000);
            let rto_dur = Duration::from_micros(rto_us_safe);
            // Probe timeout (PTO) fires ~1.35 * SRTT + 12ms before full RTO: sending ONE single
            // tail-loss probe solicits an immediate SACK if only the reverse SACK was dropped,
            // avoiding full-flight spurious retransmissions and FEC loss-estimator poisoning!
            let tlp_us = srtt_us
                .saturating_mul(135)
                .saturating_div(100)
                .saturating_add(12_000)
                .clamp(35_000, rto_us_safe.saturating_sub(15_000).max(35_000));
            let tlp_dur = Duration::from_micros(tlp_us);
            let min_fast_retx_age = Duration::from_micros(self.gdvc.min_rtt_us().max(15_000));
            let fast_retx_margin = (self.config.fec_r_max as u32) + 6;
            self.expired_seq_scratch.clear();
            let mut gap_loss_count: u64 = 0;
            let mut rto_loss_count: u64 = 0;
            for (&seq, pkt) in &unacked {
                let age = now.duration_since(pkt.last_sent_at);
                let timed_out = age >= rto_dur;
                let passed_block = largest_acked_seq
                    >= pkt.block_end_seq.saturating_add(fast_retx_margin)
                    && age >= min_fast_retx_age;
                if passed_block {
                    gap_loss_count += 1;
                    self.expired_seq_scratch.push(seq);
                } else if timed_out {
                    rto_loss_count += 1;
                    self.expired_seq_scratch.push(seq);
                }
            }

            // If no full RTO or SACK gap fired yet, check whether the active flight needs 1 TLP probe
            if self.expired_seq_scratch.is_empty() && !unacked.is_empty() {
                if let Some((&tail_seq, tail_pkt)) = unacked.iter().next_back() {
                    let tail_age = now.duration_since(tail_pkt.last_sent_at);
                    let ack_silence = now.duration_since(last_ack_rx_at);
                    let tlp_ready = last_tlp_sent_at
                        .map(|t| now.duration_since(t) >= tlp_dur)
                        .unwrap_or(true);
                    if tail_age >= tlp_dur && ack_silence >= tlp_dur && tlp_ready {
                        if let Some(mut pkt) = unacked.remove(&tail_seq) {
                            in_flight_bytes = in_flight_bytes.saturating_sub(pkt.wire_len);
                            let new_seq = self.alloc_seq()?;
                            let probe_flags = pkt.flags | FLAG_PRIORITY_HIGH;
                            let wire_len = self
                                .send_data_packet(
                                    new_seq,
                                    stream_id,
                                    probe_flags,
                                    pkt.orig_tag,
                                    &pkt.payload,
                                )
                                .await?;
                            let t_now = Instant::now();
                            pkt.last_sent_at = t_now;
                            pkt.wire_len = wire_len;
                            pkt.block_end_seq = new_seq;
                            in_flight_bytes += wire_len;
                            unacked.insert(new_seq, pkt);
                            last_tlp_sent_at = Some(t_now);
                        }
                    }
                }
            }

            if !self.expired_seq_scratch.is_empty() {
                let now_u = self.now_us();
                let mut retx_items: Vec<InFlight> =
                    Vec::with_capacity(self.expired_seq_scratch.len());
                for &old_seq in &self.expired_seq_scratch {
                    if let Some(pkt) = unacked.remove(&old_seq) {
                        in_flight_bytes = in_flight_bytes.saturating_sub(pkt.wire_len);
                        self.stats.arq_retransmits += 1;
                        self.gdvc.on_loss(now_u, pkt.wire_len);
                        retx_items.push(pkt);
                    }
                }
                // Statistically unbiased FEC feedback: report lost packets relative to the
                // active block/window denominator (never `acked = 0`, which feeds a bogus 100%
                // loss rate `z = 1.0` into the Kalman filter and locks FEC at `r = r_max`).
                let fec_loss_signal = gap_loss_count + u64::from(rto_loss_count > 0);
                if fec_loss_signal > 0 {
                    let window_delivered = (k_cfg as u64).max(retx_items.len() as u64);
                    self.adaptive_fec
                        .observe_delivery(window_delivered, fec_loss_signal);
                }
                let retx_count = retx_items.len();
                if retx_count > 0 {
                    let first_new_seq = self.next_tx_seq;
                    let new_block_end = first_new_seq.wrapping_add(retx_count as u32 - 1);
                    for (retx_idx, mut pkt) in retx_items.into_iter().enumerate() {
                        // Preserve original FecDataTag for exact-once server deduplication while
                        // allocating a strictly fresh pkt_seq so AEAD nonces are never reused!
                        let new_seq = self.alloc_seq()?;
                        let retx_flags = if retx_idx + 1 == retx_count {
                            pkt.flags | FLAG_PRIORITY_HIGH
                        } else {
                            pkt.flags
                        };
                        let wire_len = self
                            .send_data_packet(new_seq, stream_id, retx_flags, pkt.orig_tag, &pkt.payload)
                            .await?;
                        pkt.last_sent_at = Instant::now();
                        pkt.wire_len = wire_len;
                        pkt.block_end_seq = new_block_end;
                        in_flight_bytes += wire_len;
                        unacked.insert(new_seq, pkt);
                    }
                    last_tlp_sent_at = Some(Instant::now());
                }
            }
        }

        Ok(msg_latencies
            .into_iter()
            .map(|opt| opt.unwrap_or_else(|| batch_start.elapsed().as_micros() as u64))
            .collect())
    }

    fn extract_ack_from_rx(&mut self, n: usize) -> Option<(SackFrame, Option<u32>)> {
        let packet = &mut self.rx_buf[..n];
        let Ok((hdr, pt_len)) = open_in_place(
            self.keys.key_for(Direction::ServerToClient),
            self.epoch,
            Direction::ServerToClient,
            packet,
        ) else {
            return None;
        };
        let pt = &packet[HEADER_LEN..HEADER_LEN + pt_len];
        match hdr.kind {
            PacketKind::Ack => {
                let sack = SackFrame::decode(pt).ok()?;
                let srv_fec = if pt.len() >= SACK_FRAME_LEN + 4 {
                    Some(u32::from_be_bytes([
                        pt[SACK_FRAME_LEN],
                        pt[SACK_FRAME_LEN + 1],
                        pt[SACK_FRAME_LEN + 2],
                        pt[SACK_FRAME_LEN + 3],
                    ]))
                } else {
                    None
                };
                Some((sack, srv_fec))
            }
            PacketKind::Data | PacketKind::DataFec if hdr.has_piggyback_ack() => {
                let sack = SackFrame::decode(pt).ok()?;
                Some((sack, None))
            }
            _ => None,
        }
    }

    /// Sends a graceful encrypted `PacketKind::Close` datagram to the server.
    pub async fn close(&mut self) {
        let Ok(seq) = self.alloc_seq() else {
            return;
        };
        let hdr = PacketHeader::new(
            PacketKind::Close,
            FLAG_PRIORITY_HIGH,
            self.keys.conn_id,
            seq,
            0,
            0,
            0,
        );
        if seal_into(
            self.keys.key_for(Direction::ClientToServer),
            self.epoch,
            Direction::ClientToServer,
            &hdr,
            &[],
            &mut self.tx_buf,
        )
        .is_ok()
        {
            if let Ok(sent) = self.socket.send(&self.tx_buf).await {
                self.stats.wire_bytes_tx += sent as u64;
            }
        }
    }
}

// ============================================================================
// UdpImpairmentProxy — Fair Paired Network Emulator (WSP-TP & Quinn QUIC v1)
// ============================================================================

/// Configuration for the deterministic paired [`UdpImpairmentProxy`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ImpairmentConfig {
    /// Fixed one-way propagation delay in milliseconds (RTT = 2 * one_way_delay_ms).
    pub one_way_delay_ms: u64,
    /// Additional uniform random one-way jitter in `[0, jitter_ms]` milliseconds.
    pub jitter_ms: u64,
    /// Baseline independent packet loss probability in `[0.0, 1.0]`.
    pub loss_rate: f64,
    /// Gilbert-Elliott burst continuation probability when the prior packet was dropped.
    pub burst_loss_prob: f64,
    /// Deterministic `ChaCha8Rng` seed for 100% reproducible paired comparisons.
    pub seed: u64,
}

impl Default for ImpairmentConfig {
    fn default() -> Self {
        Self {
            one_way_delay_ms: 0,
            jitter_ms: 0,
            loss_rate: 0.0,
            burst_loss_prob: 0.0,
            seed: 0x5753_5054_5031,
        }
    }
}

/// Exact atomic wire byte and packet counters observed by [`UdpImpairmentProxy`].
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ImpairmentStats {
    pub c2s_bytes: u64,
    pub s2c_bytes: u64,
    pub c2s_packets: u64,
    pub s2c_packets: u64,
    pub dropped_packets: u64,
}

struct AtomicImpairmentCounters {
    c2s_bytes: AtomicU64,
    s2c_bytes: AtomicU64,
    c2s_packets: AtomicU64,
    s2c_packets: AtomicU64,
    dropped_packets: AtomicU64,
}

impl AtomicImpairmentCounters {
    fn new() -> Self {
        Self {
            c2s_bytes: AtomicU64::new(0),
            s2c_bytes: AtomicU64::new(0),
            c2s_packets: AtomicU64::new(0),
            s2c_packets: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> ImpairmentStats {
        ImpairmentStats {
            c2s_bytes: self.c2s_bytes.load(Ordering::Relaxed),
            s2c_bytes: self.s2c_bytes.load(Ordering::Relaxed),
            c2s_packets: self.c2s_packets.load(Ordering::Relaxed),
            s2c_packets: self.s2c_packets.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
        }
    }

    fn reset(&self) {
        self.c2s_bytes.store(0, Ordering::Relaxed);
        self.s2c_bytes.store(0, Ordering::Relaxed);
        self.c2s_packets.store(0, Ordering::Relaxed);
        self.s2c_packets.store(0, Ordering::Relaxed);
        self.dropped_packets.store(0, Ordering::Relaxed);
    }
}

struct LossAndDelayModel {
    rng: ChaCha8Rng,
    one_way_delay_ms: u64,
    jitter_ms: u64,
    loss_rate: f64,
    burst_loss_prob: f64,
    in_burst: bool,
}

impl LossAndDelayModel {
    fn new(config: ImpairmentConfig, seed_salt: u64) -> Self {
        Self {
            rng: ChaCha8Rng::seed_from_u64(config.seed ^ seed_salt),
            one_way_delay_ms: config.one_way_delay_ms,
            jitter_ms: config.jitter_ms,
            loss_rate: config.loss_rate.clamp(0.0, 1.0),
            burst_loss_prob: config.burst_loss_prob.clamp(0.0, 1.0),
            in_burst: false,
        }
    }

    fn should_drop(&mut self) -> bool {
        if self.loss_rate <= 0.0 && self.burst_loss_prob <= 0.0 {
            return false;
        }
        let prob = if self.in_burst {
            self.loss_rate.max(self.burst_loss_prob)
        } else {
            self.loss_rate
        };
        let drop = self.rng.gen::<f64>() < prob;
        self.in_burst = drop;
        drop
    }

    fn sample_delay(&mut self) -> Duration {
        let jitter = if self.jitter_ms > 0 {
            self.rng.gen_range(0..=self.jitter_ms)
        } else {
            0
        };
        Duration::from_millis(self.one_way_delay_ms.saturating_add(jitter))
    }
}

struct DelayedDatagram {
    deliver_at: Instant,
    order: u64,
    target: SocketAddr,
    payload: Vec<u8>,
}

impl PartialEq for DelayedDatagram {
    fn eq(&self, other: &Self) -> bool {
        self.deliver_at == other.deliver_at && self.order == other.order
    }
}
impl Eq for DelayedDatagram {}
impl PartialOrd for DelayedDatagram {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for DelayedDatagram {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deliver_at
            .cmp(&other.deliver_at)
            .then_with(|| self.order.cmp(&other.order))
    }
}

fn spawn_delayed_sender(
    sock: Arc<UdpSocket>,
    mut rx: mpsc::UnboundedReceiver<DelayedDatagram>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut heap: BinaryHeap<Reverse<DelayedDatagram>> = BinaryHeap::new();
        loop {
            let now = Instant::now();
            while let Some(Reverse(top)) = heap.peek() {
                if top.deliver_at <= now {
                    let Reverse(pkt) = heap.pop().unwrap();
                    let _ = sock.send_to(&pkt.payload, pkt.target).await;
                } else {
                    break;
                }
            }

            if let Some(Reverse(next)) = heap.peek() {
                let wake = tokio::time::Instant::from_std(next.deliver_at);
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { break; }
                    }
                    _ = tokio::time::sleep_until(wake) => {}
                    maybe = rx.recv() => {
                        match maybe {
                            Some(pkt) => heap.push(Reverse(pkt)),
                            None => break,
                        }
                    }
                }
            } else {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() { break; }
                    }
                    maybe = rx.recv() => {
                        match maybe {
                            Some(pkt) => heap.push(Reverse(pkt)),
                            None => break,
                        }
                    }
                }
            }
        }
    })
}

/// Transparent, deterministic async UDP impairment proxy usable identically for
/// **both** `WSP-TP` and `quinn` QUIC v1 head-to-head benchmarks.
pub struct UdpImpairmentProxy {
    local_addr: SocketAddr,
    counters: Arc<AtomicImpairmentCounters>,
    shutdown_tx: watch::Sender<bool>,
    main_task: Option<JoinHandle<()>>,
}

impl UdpImpairmentProxy {
    /// Starts a new [`UdpImpairmentProxy`] listening on `127.0.0.1:0` and
    /// forwarding impaired UDP traffic to `target_addr`.
    pub async fn start(target_addr: SocketAddr, config: ImpairmentConfig) -> io::Result<Self> {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let local_addr = front.local_addr()?;
        let counters = Arc::new(AtomicImpairmentCounters::new());
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let counters_c2s = Arc::clone(&counters);
        let front_loop = Arc::clone(&front);
        let shutdown_sub = shutdown_rx.clone();

        let main_task = tokio::spawn(async move {
            let mut c2s_model = LossAndDelayModel::new(config, 0);
            let use_delay = config.one_way_delay_ms > 0 || config.jitter_ms > 0;

            let (s2c_delay_tx, s2c_delay_handle) = if use_delay {
                let (tx, rx) = mpsc::unbounded_channel();
                let h = spawn_delayed_sender(Arc::clone(&front_loop), rx, shutdown_sub.clone());
                (Some(tx), Some(h))
            } else {
                (None, None)
            };

            struct ClientUpstream {
                sock: Arc<UdpSocket>,
                c2s_tx: Option<mpsc::UnboundedSender<DelayedDatagram>>,
                tasks: Vec<JoinHandle<()>>,
            }

            let mut clients: HashMap<SocketAddr, ClientUpstream> = HashMap::new();
            let mut buf = vec![0u8; MAX_UDP_BUF];
            let mut seq_order: u64 = 0;

            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    recv = front_loop.recv_from(&mut buf) => {
                        let Ok((n, client_addr)) = recv else {
                            continue;
                        };
                        counters_c2s.c2s_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        counters_c2s.c2s_packets.fetch_add(1, Ordering::Relaxed);

                        // Ensure upstream socket exists for this client_addr
                        if !clients.contains_key(&client_addr) {
                            let Ok(up_raw) = UdpSocket::bind("127.0.0.1:0").await else {
                                continue;
                            };
                            let up = Arc::new(up_raw);
                            let mut tasks = Vec::new();
                            let c2s_tx = if use_delay {
                                let (tx, rx) = mpsc::unbounded_channel();
                                tasks.push(spawn_delayed_sender(
                                    Arc::clone(&up),
                                    rx,
                                    shutdown_sub.clone(),
                                ));
                                Some(tx)
                            } else {
                                None
                            };

                            // Spawn reverse S2C reader for this client's upstream socket
                            let up_rx = Arc::clone(&up);
                            let front_s2c = Arc::clone(&front_loop);
                            let counters_s2c = Arc::clone(&counters_c2s);
                            let s2c_tx_clone = s2c_delay_tx.clone();
                            let mut s2c_shut = shutdown_sub.clone();
                            let s2c_seed_salt = 0x9E37_79B9_7F4A_7C15u64 ^ (clients.len() as u64);

                            tasks.push(tokio::spawn(async move {
                                let mut s2c_model = LossAndDelayModel::new(config, s2c_seed_salt);
                                let mut s_buf = vec![0u8; MAX_UDP_BUF];
                                let mut s_order = 0u64;
                                loop {
                                    tokio::select! {
                                        changed = s2c_shut.changed() => {
                                            if changed.is_err() || *s2c_shut.borrow() {
                                                break;
                                            }
                                        }
                                        res = up_rx.recv_from(&mut s_buf) => {
                                            let Ok((sn, _)) = res else { continue; };
                                            counters_s2c.s2c_bytes.fetch_add(sn as u64, Ordering::Relaxed);
                                            counters_s2c.s2c_packets.fetch_add(1, Ordering::Relaxed);
                                            if s2c_model.should_drop() {
                                                counters_s2c.dropped_packets.fetch_add(1, Ordering::Relaxed);
                                                continue;
                                            }
                                            if let Some(ref tx) = s2c_tx_clone {
                                                let delay = s2c_model.sample_delay();
                                                s_order += 1;
                                                let _ = tx.send(DelayedDatagram {
                                                    deliver_at: Instant::now() + delay,
                                                    order: s_order,
                                                    target: client_addr,
                                                    payload: s_buf[..sn].to_vec(),
                                                });
                                            } else {
                                                let _ = front_s2c.send_to(&s_buf[..sn], client_addr).await;
                                            }
                                        }
                                    }
                                }
                            }));

                            clients.insert(client_addr, ClientUpstream {
                                sock: up,
                                c2s_tx,
                                tasks,
                            });
                        }

                        if c2s_model.should_drop() {
                            counters_c2s.dropped_packets.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        if let Some(entry) = clients.get(&client_addr) {
                            if let Some(ref tx) = entry.c2s_tx {
                                let delay = c2s_model.sample_delay();
                                seq_order += 1;
                                let _ = tx.send(DelayedDatagram {
                                    deliver_at: Instant::now() + delay,
                                    order: seq_order,
                                    target: target_addr,
                                    payload: buf[..n].to_vec(),
                                });
                            } else {
                                let _ = entry.sock.send_to(&buf[..n], target_addr).await;
                            }
                        }
                    }
                }
            }

            for (_, entry) in clients {
                for t in entry.tasks {
                    t.abort();
                }
            }
            if let Some(h) = s2c_delay_handle {
                h.abort();
            }
        });

        Ok(Self {
            local_addr,
            counters,
            shutdown_tx,
            main_task: Some(main_task),
        })
    }

    /// Returns the proxy's local UDP address that clients should connect to.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns an exact atomic snapshot of forwarded bytes, packets, and drops.
    #[inline]
    pub fn stats(&self) -> ImpairmentStats {
        self.counters.snapshot()
    }

    /// Resets all atomic byte/packet/drop counters to zero.
    #[inline]
    pub fn reset_stats(&self) {
        self.counters.reset();
    }

    /// Shuts down the proxy and all forwarding tasks cleanly.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.main_task.take() {
            let _ = h.await;
        }
    }
}

impl Drop for UdpImpairmentProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(h) = self.main_task.take() {
            h.abort();
        }
    }
}

// ============================================================================
// End-to-End Integration Tests (1-RTT PQ, 0-RTT + Replay, Live FEC Recovery)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn live_1rtt_pq_echo_and_0rtt_resumption_and_replay_rejection() {
        let cfg = WspTpConfig::default();
        let server = WspTpServer::bind("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();

        // 1. 1-RTT PQ connection + echo roundtrip
        let mut client = WspTpClient::connect(server.local_addr(), cfg.clone())
            .await
            .unwrap();
        let diag = client.diagnostics();
        assert!(!diag.is_0rtt);
        assert!(diag.pq_kem.contains("ML-KEM-768"));
        assert_eq!(diag.cipher, "AES-256-GCM");

        let (reply, rtt_us) = client.echo_roundtrip(b"hello pq wsp-tp!").await.unwrap();
        assert_eq!(reply, b"hello pq wsp-tp!");
        assert!(rtt_us > 0);

        let ticket = client.resumption_ticket().expect("ticket issued");
        client.close().await;

        // 2. 0-RTT PQ resumption with early data + immediate early reply
        let (mut client0, early_reply) = WspTpClient::resume_0rtt(
            server.local_addr(),
            ticket.clone(),
            b"0rtt-early-rpc",
            cfg.clone(),
        )
        .await
        .unwrap();
        assert!(client0.diagnostics().is_0rtt);
        assert_eq!(early_reply.as_deref(), Some(b"0rtt-early-rpc".as_slice()));

        let (reply2, _) = client0.echo_roundtrip(b"post-0rtt-msg").await.unwrap();
        assert_eq!(reply2, b"post-0rtt-msg");
        client0.close().await;

        // 3. Deliberate 0-RTT wire replay must be rejected by server ReplayGuard!
        let (_, ch0_wire) = ClientHandshake0Rtt::initiate(&ticket, b"replay-me").unwrap();
        let raw_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        raw_sock.connect(server.local_addr()).await.unwrap();
        raw_sock.send(&ch0_wire).await.unwrap();
        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), raw_sock.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..4.min(n)], b"WS0S");

        // Replay exact same datagram -> must be silently dropped and counted!
        raw_sock.send(&ch0_wire).await.unwrap();
        let replay_resp = tokio::time::timeout(Duration::from_millis(120), raw_sock.recv(&mut buf)).await;
        assert!(replay_resp.is_err(), "replayed 0-RTT packet must be rejected");

        let st = server.stats();
        assert_eq!(st.handshakes_1rtt, 1);
        assert_eq!(st.handshakes_0rtt, 2);
        assert_eq!(st.replay_rejections, 1);

        server.shutdown().await;
    }

    #[tokio::test]
    async fn live_lossy_wan_batch_with_cauchy_fec_recovery() {
        let cfg = WspTpConfig {
            server_mode: ServerMode::Sink,
            fec_enabled: true,
            adaptive_fec: true,
            fec_k: 8,
            fec_r_max: 4,
            fec_initial_loss_hint: 0.08,
            coalescing: false,
            ..Default::default()
        };

        let server = WspTpServer::bind_with_mode(
            "127.0.0.1:0".parse().unwrap(),
            cfg.clone(),
            ServerMode::Sink,
        )
        .await
        .unwrap();

        let proxy = UdpImpairmentProxy::start(
            server.local_addr(),
            ImpairmentConfig {
                one_way_delay_ms: 8,
                jitter_ms: 2,
                loss_rate: 0.08,
                burst_loss_prob: 0.0,
                seed: 1337,
            },
        )
        .await
        .unwrap();

        let mut client = WspTpClient::connect(proxy.local_addr(), cfg.clone())
            .await
            .unwrap();

        let msgs: Vec<Vec<u8>> = (0..64)
            .map(|i| format!("wan-packet-{i:04}-payload-data").into_bytes())
            .collect();
        let latencies = client.send_batch_and_await_acks(&msgs).await.unwrap();
        assert_eq!(latencies.len(), 64);

        let pst = proxy.stats();
        let sst = server.stats();
        let cst = client.stats();
        assert!(pst.dropped_packets > 0, "proxy should have dropped packets");
        assert!(
            sst.fec_packets_recovered > 0,
            "Cauchy GF(256) FEC should have recovered dropped packets live"
        );
        assert!(cst.fec_repair_sent > 0);
        assert_eq!(sst.messages_received, 64);

        client.close().await;
        proxy.shutdown().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn live_connection_migration_and_spoof_rejection() {
        let cfg = WspTpConfig::default();
        let server = WspTpServer::bind("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();

        // 1. Connect and verify initial echo
        let mut client = WspTpClient::connect(server.local_addr(), cfg.clone())
            .await
            .unwrap();
        let orig_local = client.local_addr().unwrap();
        let (r1, _) = client.echo_roundtrip(b"before-migration").await.unwrap();
        assert_eq!(r1, b"before-migration");
        assert_eq!(server.stats().migrations_completed, 0);

        // 2. Migrate to a brand-new local UDP socket (new ephemeral port)
        let new_local = client.migrate_local_socket().await.unwrap();
        assert_ne!(new_local, orig_local, "migrated socket must bind a new port");
        assert_eq!(server.stats().migrations_completed, 1);

        // 3. Attacker sends forged/garbage datagrams carrying the valid conn_id from a 3rd socket
        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        attacker.connect(server.local_addr()).await.unwrap();
        let fake_hdr = PacketHeader::new(
            PacketKind::Ack,
            FLAG_PRIORITY_HIGH,
            client.conn_id(),
            9999,
            0,
            0,
            4,
        );
        let mut forged = Vec::with_capacity(PACKET_OVERHEAD_LEN + 4);
        forged.extend_from_slice(&fake_hdr.to_bytes());
        forged.extend_from_slice(b"EVIL");
        forged.extend_from_slice(&[0xDEu8; 16]); // invalid AEAD tag
        for _ in 0..5 {
            attacker.send(&forged).await.unwrap();
        }
        // Brief pause so server processes and rejects the forged packets
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            server.stats().migrations_completed,
            1,
            "spoofed/unauthenticated packets must NEVER trigger migration"
        );

        // 4. Legitimate client still echoes seamlessly on its migrated socket
        let (r2, _) = client.echo_roundtrip(b"after-migration").await.unwrap();
        assert_eq!(r2, b"after-migration");
        assert_eq!(server.stats().migrations_completed, 1);

        client.close().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn live_forward_secret_epoch_key_rotation() {
        let cfg = WspTpConfig::default();
        let server = WspTpServer::bind("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();

        let mut client = WspTpClient::connect(server.local_addr(), cfg.clone())
            .await
            .unwrap();
        assert_eq!(client.epoch(), 0);

        // Epoch 0 echo
        let (r0, _) = client.echo_roundtrip(b"epoch-0-secret").await.unwrap();
        assert_eq!(r0, b"epoch-0-secret");
        assert_eq!(server.stats().key_rotations, 0);

        // Rotate to epoch 1 -> verify echo under new keys
        let e1 = client.rekey().await.unwrap();
        assert_eq!(e1, 1);
        assert_eq!(client.epoch(), 1);
        let (r1, _) = client.echo_roundtrip(b"epoch-1-secret").await.unwrap();
        assert_eq!(r1, b"epoch-1-secret");
        assert_eq!(server.stats().key_rotations, 1);

        // Rotate to epoch 2 -> verify echo under epoch 2 keys
        let e2 = client.rekey().await.unwrap();
        assert_eq!(e2, 2);
        assert_eq!(client.epoch(), 2);
        let (r2, _) = client.echo_roundtrip(b"epoch-2-secret").await.unwrap();
        assert_eq!(r2, b"epoch-2-secret");
        assert_eq!(server.stats().key_rotations, 2);

        client.close().await;
        server.shutdown().await;
    }

    #[test]
    fn fec_rx_manager_enforces_strict_memory_bounds_and_dedup() {
        let mut mgr = FecRxManager::new();

        // 1. Complete 5,000 multi-shard blocks -> active map MUST drain to 0 and completed set capped!
        for block_id in 1u32..=5_000 {
            for shard_idx in 0u8..4 {
                let tag = FecDataTag {
                    block_id,
                    shard_idx,
                    block_k: 4,
                };
                let (is_new, _rec) =
                    mgr.on_data_shard(tag, 0, 1, block_id * 4 + shard_idx as u32, b"payload");
                assert!(is_new);
            }
        }
        assert_eq!(mgr.blocks.len(), 0, "completed blocks must free active buffers");
        assert!(
            mgr.completed_set.len() <= MAX_COMPLETED_FEC_BLOCKS,
            "completed_set must be strictly capped"
        );

        // Late duplicate for a recently completed block is rejected without re-inserting!
        let dup_tag = FecDataTag {
            block_id: 5_000,
            shard_idx: 2,
            block_k: 4,
        };
        let (is_new_dup, _) = mgr.on_data_shard(dup_tag, 0, 1, 99_999, b"payload");
        assert!(!is_new_dup);
        assert_eq!(mgr.blocks.len(), 0);

        // 2. Flood 1,000 incomplete blocks -> active blocks strictly capped at MAX_ACTIVE_FEC_BLOCKS!
        for block_id in 10_000u32..11_000 {
            let tag = FecDataTag {
                block_id,
                shard_idx: 0,
                block_k: 8,
            };
            mgr.on_data_shard(tag, 0, 1, block_id, b"incomplete");
        }
        assert!(
            mgr.blocks.len() <= MAX_ACTIVE_FEC_BLOCKS,
            "incomplete block flood must stay <= MAX_ACTIVE_FEC_BLOCKS"
        );

        // 3. Invalid block_k > MAX_BLOCK_K fails closed!
        let bad_tag = FecDataTag {
            block_id: 999_999,
            shard_idx: 0,
            block_k: 128,
        };
        let (is_new_bad, _) = mgr.on_data_shard(bad_tag, 0, 1, 1, b"bad");
        assert!(!is_new_bad);
    }

    #[test]
    fn server_conn_seq_exhaustion_and_idle_eviction_fail_closed() {
        let mut srv_crypto = ServerCryptoState::new(1024).unwrap();
        let (_cli1, ch1) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
        let (_sh1, keys1) = srv_crypto.handle_client_hello_1rtt(&ch1).unwrap();
        let (_cli2, ch2) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
        let (_sh2, keys2) = srv_crypto.handle_client_hello_1rtt(&ch2).unwrap();

        let now = Instant::now();
        let mut stale_conn = ServerConn {
            peer_addr: "127.0.0.1:40001".parse().unwrap(),
            keys: keys1,
            epoch: 0,
            next_tx_seq: u32::MAX - 1,
            next_tx_block_id: 1,
            sack_rx: SackTracker::new(),
            fec_rx: FecRxManager::new(),
            adaptive_fec: AdaptiveFecController::new(8, 4, 2.33),
            fec_recovered_count: 0,
            pending_ack_packets: 0,
            last_rx_at: now - SERVER_CONN_IDLE_TIMEOUT - Duration::from_secs(1),
            pq_auth_sig: None,
            last_handler_reply: None,
        };
        // Verify server tx sequence fails closed at u32::MAX without wrapping to 1!
        assert_eq!(stale_conn.alloc_tx_seq().unwrap(), u32::MAX - 1);
        assert!(stale_conn.alloc_tx_seq().is_err());

        let active_conn = ServerConn {
            peer_addr: "127.0.0.1:40002".parse().unwrap(),
            keys: keys2,
            epoch: 0,
            next_tx_seq: 1,
            next_tx_block_id: 1,
            sack_rx: SackTracker::new(),
            fec_rx: FecRxManager::new(),
            adaptive_fec: AdaptiveFecController::new(8, 4, 2.33),
            fec_recovered_count: 0,
            pending_ack_packets: 0,
            last_rx_at: now,
            pq_auth_sig: None,
            last_handler_reply: None,
        };

        let stale_id = stale_conn.keys.conn_id;
        let active_id = active_conn.keys.conn_id;
        let mut conns = HashMap::new();
        conns.insert(stale_id, stale_conn);
        conns.insert(active_id, active_conn);
        evict_idle_conns(&mut conns, now);
        assert!(!conns.contains_key(&stale_id));
        assert!(conns.contains_key(&active_id));
    }

    #[tokio::test]
    async fn pkt_seq_exhaustion_fails_closed_no_nonce_wrap() {
        let cfg = WspTpConfig::default();
        let server = WspTpServer::bind("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();
        let mut client = WspTpClient::connect(server.local_addr(), cfg)
            .await
            .unwrap();

        client.next_tx_seq = u32::MAX - 1;
        assert_eq!(client.alloc_seq().unwrap(), u32::MAX - 1);
        assert!(
            client.alloc_seq().is_err(),
            "alloc_seq MUST fail closed at u32::MAX instead of wrapping and reusing AEAD nonces"
        );
        assert!(
            client.send_message(1, false, b"must-not-reuse-nonce").await.is_err(),
            "sending after sequence exhaustion must fail closed"
        );

        server.shutdown().await;
    }

    #[tokio::test]
    async fn replayed_old_packet_cannot_hijack_connection_migration() {
        let cfg = WspTpConfig::default();
        let server = WspTpServer::bind("127.0.0.1:0".parse().unwrap(), cfg.clone())
            .await
            .unwrap();
        let mut client = WspTpClient::connect(server.local_addr(), cfg)
            .await
            .unwrap();

        // Capture a valid authenticated packet at seq=1, then advance client seq past it!
        let old_seq = client.alloc_seq().unwrap();
        let old_hdr = PacketHeader::new(
            PacketKind::Ack,
            FLAG_PRIORITY_HIGH,
            client.conn_id(),
            old_seq,
            0,
            0,
            MIGRATION_PROBE_MARKER.len() as u16,
        );
        let mut recorded_old_pkt = Vec::new();
        seal_into(
            client.keys.key_for(Direction::ClientToServer),
            client.epoch(),
            Direction::ClientToServer,
            &old_hdr,
            MIGRATION_PROBE_MARKER,
            &mut recorded_old_pkt,
        )
        .unwrap();

        // Legitimate client advances server's largest_received via a normal echo.
        let (reply, _) = client.echo_roundtrip(b"advance-seq").await.unwrap();
        assert_eq!(reply, b"advance-seq");
        assert_eq!(server.stats().migrations_completed, 0);

        // Attacker replays the validly-authenticated OLD packet from a different UDP socket!
        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        attacker.connect(server.local_addr()).await.unwrap();
        for _ in 0..5 {
            attacker.send(&recorded_old_pkt).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;

        assert_eq!(
            server.stats().migrations_completed,
            0,
            "replayed old-seq packet from attacker IP MUST NOT hijack peer_addr"
        );

        // Legitimate client still receives replies uninterrupted!
        let (reply2, _) = client.echo_roundtrip(b"still-mine").await.unwrap();
        assert_eq!(reply2, b"still-mine");

        client.close().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn live_end_to_end_pq_mlkem768_plus_mldsa65_and_mitm_rejection() {
        use crate::crypto::{CLIENT_HELLO_WIRE_LEN, MLDSA65_PK_LEN, PqServerIdentity};

        let server_cfg = WspTpConfig::default();
        let server = WspTpServer::bind("127.0.0.1:0".parse().unwrap(), server_cfg)
            .await
            .unwrap();
        let server_pk = server.pq_identity_public_key();
        assert_eq!(server_pk.len(), MLDSA65_PK_LEN);
        assert_eq!(server_pk.len(), 1952);

        // 1. Pinned FIPS 204 ML-DSA-65 + FIPS 203 ML-KEM-768 end-to-end PQ authenticated connection
        let pinned_cfg = WspTpConfig {
            pinned_server_mldsa65_pk: Some(server_pk),
            ..WspTpConfig::default()
        };
        let mut client = WspTpClient::connect(server.local_addr(), pinned_cfg)
            .await
            .unwrap();
        let diag = client.diagnostics();
        assert!(!diag.is_0rtt);
        assert!(diag.pq_kem.contains("ML-KEM-768"));
        assert!(
            diag.pq_server_authenticated,
            "pinned ML-DSA-65 connection must report pq_server_authenticated == true"
        );

        let (reply, _) = client
            .echo_roundtrip(b"quantum-safe-mlkem768-plus-mldsa65")
            .await
            .unwrap();
        assert_eq!(reply, b"quantum-safe-mlkem768-plus-mldsa65");
        client.close().await;

        // 2. Rogue/wrong ML-DSA-65 pinned public key MUST fail closed with ServerIdentityFailed!
        let rogue_identity = PqServerIdentity::generate().unwrap();
        let rogue_cfg = WspTpConfig {
            pinned_server_mldsa65_pk: Some(rogue_identity.public_key_bytes().to_vec()),
            ..WspTpConfig::default()
        };
        let err = match WspTpClient::connect(server.local_addr(), rogue_cfg).await {
            Ok(_) => panic!("connecting with a wrong/rogue ML-DSA-65 public key MUST fail closed"),
            Err(e) => e,
        };
        assert!(
            matches!(err, TransportError::Crypto(CryptoError::ServerIdentityFailed)),
            "expected ServerIdentityFailed, got {err:?}"
        );

        // 3. Unpinned fast mode preserves exact 2,484B 1-RTT handshake with pq_server_authenticated == false
        let mut fast_client = WspTpClient::connect(server.local_addr(), WspTpConfig::default())
            .await
            .unwrap();
        let fast_diag = fast_client.diagnostics();
        assert!(!fast_diag.pq_server_authenticated);
        assert_eq!(
            fast_diag.handshake_wire_bytes,
            CLIENT_HELLO_WIRE_LEN + SERVER_HELLO_WIRE_LEN
        );
        fast_client.close().await;

        server.shutdown().await;
    }

    #[tokio::test]
    async fn live_kalman_rtt_wiring_and_programmable_server_handler() {
        let handler: ServerHandler = Arc::new(|req: Vec<u8>| {
            Box::pin(async move {
                let mut out = b"RPC-OK:".to_vec();
                out.extend_from_slice(&req);
                out
            })
        });

        let cfg = WspTpConfig::default();
        assert!(cfg.use_kalman_rtt);
        let server = WspTpServer::bind_with_handler(
            "127.0.0.1:0".parse().unwrap(),
            cfg.clone(),
            handler,
        )
        .await
        .unwrap();

        let mut client = WspTpClient::connect(server.local_addr(), cfg)
            .await
            .unwrap();

        for i in 0..8u32 {
            let req = format!("ping-{i}");
            let reply = client.request(req.as_bytes()).await.unwrap();
            assert_eq!(reply, format!("RPC-OK:ping-{i}").into_bytes());
        }

        // Verify Kalman telemetry is populated live on TransportStats / ClientStats.
        let st: ClientStats = client.stats();
        assert!(st.kalman_rtt_ms > 0.0 && st.kalman_rtt_ms.is_finite());
        assert!(st.kalman_rto_ms >= st.kalman_rtt_ms);

        // Inject a single 450ms OS/Wi-Fi jitter spike into GDVC + Kalman and verify Huber clipping
        // suppresses the outlier so effective_rto_us() does NOT blow up!
        let rto_before = client.effective_rto_us();
        let now_u = client.now_us();
        client.gdvc.on_ack(now_u, 1200, 450_000, 0.0);
        client.observe_rtt_sample(450_000);
        let st_after = client.stats();
        assert!(
            st_after.kalman_outliers_suppressed >= 1,
            "single-packet 450ms spike must be suppressed by Huber Kalman filter"
        );
        let rto_after = client.effective_rto_us();
        assert!(
            rto_after < 200_000,
            "Huber-robust Kalman RTO blend must prevent 450ms spike from blowing up RTO (before={rto_before}us, after={rto_after}us)"
        );

        client.close().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn fair_iw10_config_wires_rfc9002_initial_cwnd_into_gdvc() {
        let default_cfg = WspTpConfig::default();
        assert_eq!(default_cfg.initial_cwnd_bytes, None);

        let iw10_cfg = WspTpConfig::fair_iw10();
        assert_eq!(iw10_cfg.initial_cwnd_bytes, Some(10 * DEFAULT_MSS));
        assert_eq!(iw10_cfg.initial_cwnd_bytes, Some(12_000));

        let server = WspTpServer::bind("127.0.0.1:0".parse().unwrap(), iw10_cfg.clone())
            .await
            .unwrap();

        let mut iw10_client = WspTpClient::connect(server.local_addr(), iw10_cfg)
            .await
            .unwrap();
        // Right after 1-RTT handshake ACK (~2,484B), IW10 cwnd stays tightly bounded near 12 KB
        // (far below DEFAULT_INITIAL_CWND_BYTES = 216,000 B).
        assert!(
            iw10_client.cwnd_bytes() >= 12_000 && iw10_client.cwnd_bytes() < 20_000,
            "expected fair_iw10 initial cwnd near 12 KB, got {} B",
            iw10_client.cwnd_bytes()
        );
        let (reply, _) = iw10_client.echo_roundtrip(b"iw10-fair-check").await.unwrap();
        assert_eq!(reply, b"iw10-fair-check");
        iw10_client.close().await;

        let mut default_client = WspTpClient::connect(server.local_addr(), default_cfg)
            .await
            .unwrap();
        assert!(
            default_client.cwnd_bytes() >= DEFAULT_INITIAL_CWND_BYTES,
            "default config must preserve DEFAULT_INITIAL_CWND_BYTES"
        );
        default_client.close().await;
        server.shutdown().await;
    }
}
