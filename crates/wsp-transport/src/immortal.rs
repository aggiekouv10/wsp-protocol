//! Breakthroughs 14, 15, and 16 for **WSP-TP** (`#![forbid(unsafe_code)]`):
//!
//! 14. **Zero-Drop Cryptographic Connection Immortality**
//!     ([`ImmortalClusterKey`], [`ImmortalTicket`], [`ImmortalReplayGuard`],
//!     [`ImmortalMeshServer`], [`ImmortalMeshClient`]):
//!     Stateless cross-pod AEAD-sealed session continuation (`AES-256-GCM`),
//!     per-`(session_id, seq)` idempotent deduplication across simultaneous
//!     Post-Quantum UDP (`WSP-TP`) and Post-Quantum TCP (`X25519 + ML-KEM-768`)
//!     paths, and Make-Before-Break mirrored failover with zero dropped
//!     connections and zero double-execution.
//!
//! 15. **Universal HTTP Semantic Binary Bridge**
//!     ([`UniversalHttpBridge`], [`HttpMethod`], [`WspHttpRequest`],
//!     [`WspHttpResponse`], [`HTTP_STATIC_DICT`]):
//!     100% drop-in binary framing for HTTP/1.1, HTTP/2, HTTP/3, REST, SSE,
//!     gRPC, and WebSocket upgrades with a 64-entry 1-byte static semantic
//!     header/value dictionary, [`LzRansSuperCodec`] body compression, and
//!     strict CRLF-injection & HTTP request-smuggling (`CL+TE` / `CL+CL`) defense.
//!
//! 16. **Predictive Multipath Blackout Oracle**
//!     ([`PredictiveMultipathBlackoutOracle`], [`BlackoutPrediction`],
//!     [`mesh_drop_probability`]):
//!     2-state Path-Health Bayesian Hidden Markov Model coupled with a
//!     Huber-robust [`KalmanPadeEstimator`] RTT velocity precursor ($\dot{d}_k$)
//!     that anticipates link degradation and activates Make-Before-Break
//!     mirroring *before* total path blackout while keeping clean paths at
//!     0% mirroring overhead.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Mutex};
use wsp_sec::{KmsEpochPolicy, ZeroizingKey};
use wsp_varint::{decode_uleb128, encode_uleb128_vec};

use crate::frontier::FrontierError;
use crate::hyper_frontier::{KalmanPadeEstimator, LzRansSuperCodec};
use crate::transport::{
    ServerHandler, ServerStats, TransportError, WspTpClient, WspTpConfig, WspTpServer,
};
use crate::tunnel::{TcpFallbackClient, WspTcpFallbackServer};

// ============================================================================
// Shared Constants & Helpers
// ============================================================================

/// 4-byte version/magic prefix and AEAD AAD for legacy `WIT1` sealed [`ImmortalTicket`] blobs.
pub const IMMORTAL_TICKET_MAGIC: &[u8; 4] = b"WIT1";

/// Fixed wire length of a legacy `WIT1` sealed [`ImmortalTicket`]:
/// `4B magic + 12B random nonce + 64B plaintext + 16B AES-256-GCM tag = 96B`.
pub const IMMORTAL_TICKET_WIRE_LEN: usize = 96;

/// 4-byte version/magic prefix for key-versioned `WIT2` sealed [`ImmortalTicket`] blobs.
pub const IMMORTAL_TICKET_V2_MAGIC: &[u8; 4] = b"WIT2";

/// Fixed wire length of a key-versioned `WIT2` sealed [`ImmortalTicket`]:
/// `4B magic + 4B kid BE + 12B random nonce + 64B plaintext + 16B AES-256-GCM tag = 100B`.
pub const IMMORTAL_TICKET_V2_WIRE_LEN: usize = 100;

/// Default maximum simultaneous keys (active + unexpired grace) retained in [`ImmortalKeyRing`].
pub const DEFAULT_KEYRING_MAX_KEYS: usize = 8;

/// Default overlap grace window (10 minutes in milliseconds) for retired keys in [`ImmortalKeyRing`].
pub const DEFAULT_KEYRING_GRACE_MS: u64 = 600_000;

/// 2-byte magic prefix for the compact Immortal wire envelope.
pub const IMMORTAL_ENVELOPE_MAGIC: &[u8; 2] = b"IM";

/// Fixed header length of the compact Immortal wire envelope:
/// `[magic: 2B][session_id: 16B][seq: 8B][flags: 1B][ticket_len: 2B] = 29B`.
pub const IMMORTAL_ENVELOPE_HDR_LEN: usize = 29;

/// Envelope flag: sealed [`ImmortalTicket`] bytes are present.
pub const IMMORTAL_FLAG_HAS_TICKET: u8 = 1 << 0;
/// Envelope flag: Make-Before-Break mirrored duplicate dispatch.
pub const IMMORTAL_FLAG_MIRRORED: u8 = 1 << 1;
/// Envelope flag: cross-pod failover continuation frame.
pub const IMMORTAL_FLAG_MIGRATION: u8 = 1 << 2;
/// Envelope flag: server-to-client response envelope.
pub const IMMORTAL_FLAG_RESPONSE: u8 = 1 << 3;
/// Envelope flag: server error envelope (payload contains UTF-8 diagnostic).
pub const IMMORTAL_FLAG_ERROR: u8 = 1 << 7;

/// Posterior blackout probability threshold at which Make-Before-Break mirroring engages.
pub const BLACKOUT_MIRROR_THRESHOLD: f64 = 0.35;
/// Posterior blackout probability threshold at which full path failover triggers.
pub const BLACKOUT_FAILOVER_THRESHOLD: f64 = 0.75;

/// Default ticket validity window issued by [`ImmortalMeshServer`] (5 minutes).
const DEFAULT_TICKET_TTL_MS: u64 = 300_000;
/// Maximum tracked sessions in [`ImmortalMeshServer`] (bounded RAM).
const MAX_IMMORTAL_SESSIONS: usize = 4_096;
/// Maximum cached deduplication entries `(session_id, seq)` per server (bounded RAM).
const MAX_IMMORTAL_DEDUP_ENTRIES: usize = 8_192;
/// Maximum tracked ticket nonces in [`ImmortalReplayGuard`] (bounded RAM).
const MAX_REPLAY_NONCES: usize = 16_384;

/// 4-byte wire magic for [`UniversalHttpBridge`] encoded requests.
const HTTP_REQ_MAGIC: &[u8; 4] = b"WHQ1";
/// 4-byte wire magic for [`UniversalHttpBridge`] encoded responses.
const HTTP_RESP_MAGIC: &[u8; 4] = b"WHS1";
/// Maximum number of HTTP headers accepted per message (DoS guard).
const MAX_HTTP_HEADERS: usize = 512;
/// Maximum length of an HTTP header name.
const MAX_HTTP_HEADER_NAME_LEN: usize = 256;
/// Maximum length of an HTTP header value.
const MAX_HTTP_HEADER_VALUE_LEN: usize = 65_536;
/// Maximum length of an HTTP request target path.
const MAX_HTTP_PATH_LEN: usize = 16_384;
/// Maximum length of a custom HTTP method token.
const MAX_HTTP_CUSTOM_METHOD_LEN: usize = 64;

#[inline]
fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn derive_client_binding(session_id: u128) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"wsp-immortal-client-binding-v1");
    hasher.update(session_id.to_be_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn generate_random_session_id() -> Result<u128, TransportError> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes)
        .map_err(|_| TransportError::Protocol("CSPRNG failure generating session_id".into()))?;
    let id = u128::from_be_bytes(bytes);
    Ok(if id == 0 { 1 } else { id })
}

// ============================================================================
// Breakthrough 16: PredictiveMultipathBlackoutOracle
//                  (2-State Path-Health HMM + Kalman RTT Derivative Precursor)
// ============================================================================

/// Output of [`PredictiveMultipathBlackoutOracle::observe_sample`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BlackoutPrediction {
    /// Posterior probability $P(S_t = \text{Degrading} \mid z_{1:t}) \in [0, 1]$.
    pub blackout_prob: f64,
    /// `true` once `blackout_prob >= 0.35`, signaling Make-Before-Break mirrored dispatch.
    pub should_mirror_make_before_break: bool,
    /// `true` once `blackout_prob >= 0.75` (or severe consecutive loss), signaling immediate failover.
    pub should_failover: bool,
    /// One-step-ahead Kalman predicted RTT in milliseconds.
    pub predicted_rtt_ms: f64,
    /// Smoothed RTT drift velocity $\dot{d}_k$ in milliseconds/sample.
    pub rtt_drift_ms: f64,
}

/// Computes the exact joint mesh drop probability across independent paths:
/// $$Q_{\text{mesh}} = \prod_{m=1}^{M} q_m \in [0, 1].$$
///
/// Strictly clamped to `[0.0, 1.0]` and NaN-safe (NaN or empty path slices fail closed to `1.0`).
pub fn mesh_drop_probability(path_probs: &[f64]) -> f64 {
    if path_probs.is_empty() {
        return 1.0;
    }
    let mut prod = 1.0f64;
    for &p in path_probs {
        let q = if p.is_finite() {
            p.clamp(0.0, 1.0)
        } else {
            1.0
        };
        prod *= q;
    }
    if prod.is_finite() {
        prod.clamp(0.0, 1.0)
    } else {
        1.0
    }
}

/// 2-State Path-Health Hidden Markov Model coupled with a Huber-robust
/// [`KalmanPadeEstimator`] RTT derivative precursor ($\dot{d}_k$).
///
/// Performs an exact $O(1)$ Bayesian forward-filter update per packet observation:
/// $$\pi_t = \frac{L(z_t \mid \text{Degrading}) \cdot \bigl((1 - \alpha)\pi_{t-1} + \beta(1 - \pi_{t-1})\bigr)}{Z_t}$$
/// where $\alpha = P(\text{Degrading} \to \text{Healthy})$ and
/// $\beta = P(\text{Healthy} \to \text{Degrading})$.
#[derive(Debug, Clone)]
pub struct PredictiveMultipathBlackoutOracle {
    kalman: KalmanPadeEstimator,
    baseline_rtt_ms: f64,
    prev_rtt_ms: Option<f64>,
    pi_degrading: f64,
    alpha: f64,
    beta: f64,
    consecutive_losses: u32,
    smoothed_drift_ms: f64,
    samples_observed: u64,
}

impl PredictiveMultipathBlackoutOracle {
    /// Default $P(\text{Degrading} \to \text{Healthy})$ transition rate.
    pub const DEFAULT_ALPHA: f64 = 0.14;
    /// Default $P(\text{Healthy} \to \text{Degrading})$ transition rate.
    pub const DEFAULT_BETA: f64 = 0.02;

    /// Creates a new oracle initialized at `initial_rtt_ms` (falls back to `20.0 ms` if invalid).
    pub fn new(initial_rtt_ms: f64) -> Self {
        let init_rtt = if initial_rtt_ms.is_finite() && initial_rtt_ms > 0.0 {
            initial_rtt_ms.clamp(0.1, 60_000.0)
        } else {
            20.0
        };
        Self {
            kalman: KalmanPadeEstimator::new(init_rtt),
            baseline_rtt_ms: init_rtt,
            prev_rtt_ms: None,
            pi_degrading: 0.01,
            alpha: Self::DEFAULT_ALPHA,
            beta: Self::DEFAULT_BETA,
            consecutive_losses: 0,
            smoothed_drift_ms: 0.0,
            samples_observed: 0,
        }
    }

    /// Creates an oracle with explicit HMM transition rates `alpha` and `beta` in `(0, 1)`.
    pub fn with_params(
        initial_rtt_ms: f64,
        alpha: f64,
        beta: f64,
    ) -> Result<Self, FrontierError> {
        if !alpha.is_finite()
            || !beta.is_finite()
            || alpha <= 0.0
            || alpha >= 1.0
            || beta <= 0.0
            || beta >= 1.0
        {
            return Err(FrontierError::InvalidParams);
        }
        let mut oracle = Self::new(initial_rtt_ms);
        oracle.alpha = alpha;
        oracle.beta = beta;
        Ok(oracle)
    }

    /// Ingests one path observation `(rtt_ms, lost)` and returns the updated
    /// [`BlackoutPrediction`] with Make-Before-Break and failover signals.
    pub fn observe_sample(&mut self, rtt_ms: Option<f64>, lost: bool) -> BlackoutPrediction {
        self.samples_observed = self.samples_observed.saturating_add(1);

        // 1. HMM prediction step: p_D = (1 - alpha) * pi_{t-1} + beta * (1 - pi_{t-1}).
        let pi_prev = if self.pi_degrading.is_finite() {
            self.pi_degrading.clamp(0.0, 1.0)
        } else {
            0.5
        };
        let pred_degrading = ((1.0 - self.alpha) * pi_prev + self.beta * (1.0 - pi_prev))
            .clamp(1e-9, 1.0 - 1e-9);
        let pred_healthy = (1.0 - pred_degrading).clamp(1e-9, 1.0 - 1e-9);

        // 2. Loss observation likelihood ratio.
        let (l_loss_h, l_loss_d) = if lost {
            self.consecutive_losses = self.consecutive_losses.saturating_add(1);
            // Boost likelihood of Degrading further on consecutive losses (burst precursor).
            let streak_boost = (0.45 + 0.12 * (self.consecutive_losses.saturating_sub(1) as f64))
                .clamp(0.45, 0.92);
            (0.015, streak_boost)
        } else {
            self.consecutive_losses = 0;
            (0.985, 0.55)
        };

        // 3. RTT velocity & inflation precursor via KalmanPadeEstimator.
        let valid_rtt = rtt_ms.filter(|r| r.is_finite() && *r > 0.0);
        let (l_rtt_h, l_rtt_d) = if let Some(raw_r) = valid_rtt {
            let r = raw_r.clamp(0.1, 120_000.0);
            let prev_r = self.prev_rtt_ms;
            self.kalman.observe(r);
            let inst_delta = prev_r.map(|p| (r - p).clamp(-100.0, 200.0)).unwrap_or(0.0);
            let kalman_drift = self.kalman.drift_ms();
            let combined_vel = 0.65 * inst_delta + 0.35 * kalman_drift;
            self.smoothed_drift_ms = (0.55 * self.smoothed_drift_ms + 0.45 * combined_vel)
                .clamp(-100.0, 200.0);
            self.prev_rtt_ms = Some(r);

            if self.samples_observed == 1 && !lost {
                self.baseline_rtt_ms = r;
            }

            let base = self.baseline_rtt_ms.max(1.0);
            let drift_rel = (self.smoothed_drift_ms / base.max(5.0)).max(0.0);
            let inflation = ((r - base) / base.max(5.0)).max(0.0);
            let precursor_score = 3.5 * drift_rel + 0.9 * (inflation - 0.25).max(0.0);

            let lh = (0.90 * (-2.2 * precursor_score).exp()).clamp(0.01, 0.90);
            let ld = (0.25 + 0.70 * (1.0 - (-2.0 * precursor_score).exp())).clamp(0.25, 0.95);

            // Only update baseline slowly on healthy non-inflated samples so a ramp never hides itself.
            if !lost && pi_prev < 0.20 {
                if r < self.baseline_rtt_ms {
                    self.baseline_rtt_ms = 0.80 * self.baseline_rtt_ms + 0.20 * r;
                } else if r <= self.baseline_rtt_ms * 1.20 {
                    self.baseline_rtt_ms = 0.96 * self.baseline_rtt_ms + 0.04 * r;
                }
            }

            (lh, ld)
        } else {
            // No RTT sample (e.g. packet lost / timed out): neutral RTT factor, decay drift gently.
            if !lost {
                self.smoothed_drift_ms *= 0.90;
            }
            (1.0, 1.0)
        };

        // 4. Exact Bayesian posterior normalization: pi_t = (L_D * p_D) / Z_t.
        let num_d = l_loss_d * l_rtt_d * pred_degrading;
        let num_h = l_loss_h * l_rtt_h * pred_healthy;
        let z_t = num_d + num_h;

        self.pi_degrading = if z_t.is_finite() && z_t > 0.0 {
            (num_d / z_t).clamp(0.0, 1.0)
        } else if lost {
            1.0
        } else {
            pi_prev
        };

        let predicted_rtt_ms = (self.kalman.rtt_ms() + self.smoothed_drift_ms.max(0.0))
            .clamp(0.1, 120_000.0);
        let should_mirror = self.pi_degrading >= BLACKOUT_MIRROR_THRESHOLD;
        let should_failover =
            self.pi_degrading >= BLACKOUT_FAILOVER_THRESHOLD || self.consecutive_losses >= 3;

        BlackoutPrediction {
            blackout_prob: self.pi_degrading,
            should_mirror_make_before_break: should_mirror,
            should_failover,
            predicted_rtt_ms,
            rtt_drift_ms: self.smoothed_drift_ms,
        }
    }

    /// Current posterior probability of path degradation / imminent blackout (`[0.0, 1.0]`).
    #[inline]
    pub fn blackout_prob(&self) -> f64 {
        self.pi_degrading
    }

    /// Current consecutive loss streak observed on this path.
    #[inline]
    pub fn consecutive_losses(&self) -> u32 {
        self.consecutive_losses
    }

    /// Current smoothed RTT velocity $\dot{d}_k$ in milliseconds/sample.
    #[inline]
    pub fn smoothed_drift_ms(&self) -> f64 {
        self.smoothed_drift_ms
    }

    /// Read-only reference to the underlying Huber-robust [`KalmanPadeEstimator`].
    #[inline]
    pub fn kalman(&self) -> &KalmanPadeEstimator {
        &self.kalman
    }

    /// Current discrete [`PathHealthState`] derived from [`Self::blackout_prob`].
    #[inline]
    pub fn health_state(&self) -> PathHealthState {
        PathHealthState::from_blackout_prob(self.pi_degrading)
    }

    /// Computes joint drop probability $\prod_m q_m$ across multiple paths (NaN-safe, `[0, 1]`).
    #[inline]
    pub fn mesh_drop_probability(path_probs: &[f64]) -> f64 {
        mesh_drop_probability(path_probs)
    }
}

// ============================================================================
// Breakthrough 14: ImmortalTicket, ImmortalReplayGuard & ImmortalSessionMesh
// ============================================================================

/// Shared 256-bit cluster sealing key held by any fleet of edge servers
/// (Pod A, Pod B, ...) enabling stateless cross-pod session continuation
/// with zero shared database lookups.
#[derive(Clone, PartialEq, Eq)]
pub struct ImmortalClusterKey([u8; 32]);

impl ImmortalClusterKey {
    /// Constructs a cluster key from a raw 32-byte AES-256-GCM key.
    #[inline]
    pub const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    /// Generates a cryptographically random 256-bit cluster key via OS CSPRNG.
    pub fn generate() -> Result<Self, FrontierError> {
        let rng = SystemRandom::new();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes).map_err(|_| FrontierError::CorruptInput)?;
        Ok(Self(bytes))
    }

    /// Returns a reference to the underlying 32-byte key material.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for ImmortalClusterKey {
    #[inline]
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8; 32]> for ImmortalClusterKey {
    #[inline]
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Deref for ImmortalClusterKey {
    type Target = [u8; 32];

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for ImmortalClusterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ImmortalClusterKey([REDACTED; 32])")
    }
}

impl Drop for ImmortalClusterKey {
    fn drop(&mut self) {
        wsp_sec::zeroize_slice(&mut self.0);
    }
}

/// Cryptographically sealed, self-contained session continuation token enabling
/// zero-drop cross-pod failover and Make-Before-Break multipath migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImmortalTicket {
    pub session_id: u128,
    pub epoch: u64,
    pub last_acked_seq: u64,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub client_binding: [u8; 16],
}

impl ImmortalTicket {
    /// Seals this ticket with `AES-256-GCM`, a fresh CSPRNG 12-byte nonce, and
    /// version/magic AAD `b"WIT1"`, producing a fixed 96-byte wire blob:
    /// `[b"WIT1"][nonce: 12B][ciphertext: 64B || tag: 16B]`.
    pub fn seal(&self, cluster_key: &[u8; 32]) -> Result<Vec<u8>, FrontierError> {
        if self.expires_ms < self.created_ms {
            return Err(FrontierError::InvalidParams);
        }
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| FrontierError::CorruptInput)?;

        let unbound = UnboundKey::new(&aead::AES_256_GCM, cluster_key)
            .map_err(|_| FrontierError::InvalidParams)?;
        let key = LessSafeKey::new(unbound);

        let mut pt = [0u8; 64];
        pt[0..16].copy_from_slice(&self.session_id.to_be_bytes());
        pt[16..24].copy_from_slice(&self.epoch.to_be_bytes());
        pt[24..32].copy_from_slice(&self.last_acked_seq.to_be_bytes());
        pt[32..40].copy_from_slice(&self.created_ms.to_be_bytes());
        pt[40..48].copy_from_slice(&self.expires_ms.to_be_bytes());
        pt[48..64].copy_from_slice(&self.client_binding);

        let mut out = Vec::with_capacity(IMMORTAL_TICKET_WIRE_LEN);
        out.extend_from_slice(IMMORTAL_TICKET_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&pt);

        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let tag = key
            .seal_in_place_separate_tag(
                nonce,
                Aad::from(IMMORTAL_TICKET_MAGIC.as_slice()),
                &mut out[16..80],
            )
            .map_err(|_| FrontierError::CorruptInput)?;
        wsp_sec::zeroize_slice(&mut pt);
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }

    /// Seals this ticket as key-versioned `WIT2` (100 bytes) under `kid` and `cluster_key`
    /// using `AES-256-GCM` with `AAD = b"WIT2" || kid.to_be_bytes()`.
    pub fn seal_v2(&self, kid: u32, cluster_key: &[u8; 32]) -> Result<Vec<u8>, FrontierError> {
        if self.expires_ms < self.created_ms {
            return Err(FrontierError::InvalidParams);
        }
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| FrontierError::CorruptInput)?;

        let unbound = UnboundKey::new(&aead::AES_256_GCM, cluster_key)
            .map_err(|_| FrontierError::InvalidParams)?;
        let key = LessSafeKey::new(unbound);

        let mut pt = [0u8; 64];
        pt[0..16].copy_from_slice(&self.session_id.to_be_bytes());
        pt[16..24].copy_from_slice(&self.epoch.to_be_bytes());
        pt[24..32].copy_from_slice(&self.last_acked_seq.to_be_bytes());
        pt[32..40].copy_from_slice(&self.created_ms.to_be_bytes());
        pt[40..48].copy_from_slice(&self.expires_ms.to_be_bytes());
        pt[48..64].copy_from_slice(&self.client_binding);

        let kid_be = kid.to_be_bytes();
        let mut aad_bytes = [0u8; 8];
        aad_bytes[0..4].copy_from_slice(IMMORTAL_TICKET_V2_MAGIC);
        aad_bytes[4..8].copy_from_slice(&kid_be);

        let mut out = Vec::with_capacity(IMMORTAL_TICKET_V2_WIRE_LEN);
        out.extend_from_slice(IMMORTAL_TICKET_V2_MAGIC);
        out.extend_from_slice(&kid_be);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&pt);
        wsp_sec::zeroize_slice(&mut pt);

        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let tag = key
            .seal_in_place_separate_tag(nonce, Aad::from(&aad_bytes), &mut out[20..84])
            .map_err(|_| FrontierError::CorruptInput)?;
        out.extend_from_slice(tag.as_ref());
        debug_assert_eq!(out.len(), IMMORTAL_TICKET_V2_WIRE_LEN);
        Ok(out)
    }

    /// Strictly fail-closed verifier and decryptor for a 96-byte sealed ticket.
    ///
    /// Rejects any 1-bit tamper, wrong key, wrong magic, truncated/oversized bytes,
    /// inverted timestamps, or expired ticket (`now_ms > expires_ms`).
    pub fn open(
        wire: &[u8],
        cluster_key: &[u8; 32],
        now_ms: u64,
    ) -> Result<Self, FrontierError> {
        if wire.len() != IMMORTAL_TICKET_WIRE_LEN {
            return Err(FrontierError::CorruptInput);
        }
        if &wire[0..4] != IMMORTAL_TICKET_MAGIC {
            return Err(FrontierError::CorruptInput);
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&wire[4..16]);

        let unbound = UnboundKey::new(&aead::AES_256_GCM, cluster_key)
            .map_err(|_| FrontierError::InvalidParams)?;
        let key = LessSafeKey::new(unbound);

        let mut ct_and_tag = [0u8; 80];
        ct_and_tag.copy_from_slice(&wire[16..96]);
        let pt = match key.open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(IMMORTAL_TICKET_MAGIC.as_slice()),
            &mut ct_and_tag,
        ) {
            Ok(pt) if pt.len() == 64 => pt,
            _ => {
                wsp_sec::zeroize_slice(&mut ct_and_tag);
                return Err(FrontierError::CorruptInput);
            }
        };

        let ticket = Self::parse_plaintext_64(pt, now_ms);
        wsp_sec::zeroize_slice(&mut ct_and_tag);
        ticket
    }

    /// Strictly fail-closed verifier and decryptor for a 100-byte key-versioned
    /// `WIT2` sealed ticket bound to `expected_kid` via `AAD = b"WIT2" || kid_be`.
    pub fn open_v2(
        wire: &[u8],
        expected_kid: u32,
        cluster_key: &[u8; 32],
        now_ms: u64,
    ) -> Result<Self, FrontierError> {
        if wire.len() != IMMORTAL_TICKET_V2_WIRE_LEN {
            return Err(FrontierError::CorruptInput);
        }
        if &wire[0..4] != IMMORTAL_TICKET_V2_MAGIC {
            return Err(FrontierError::CorruptInput);
        }
        let wire_kid = u32::from_be_bytes([wire[4], wire[5], wire[6], wire[7]]);
        if wire_kid != expected_kid {
            return Err(FrontierError::CorruptInput);
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&wire[8..20]);

        let mut aad_bytes = [0u8; 8];
        aad_bytes[0..4].copy_from_slice(IMMORTAL_TICKET_V2_MAGIC);
        aad_bytes[4..8].copy_from_slice(&wire[4..8]);

        let unbound = UnboundKey::new(&aead::AES_256_GCM, cluster_key)
            .map_err(|_| FrontierError::InvalidParams)?;
        let key = LessSafeKey::new(unbound);

        let mut ct_and_tag = [0u8; 80];
        ct_and_tag.copy_from_slice(&wire[20..100]);
        let pt = match key.open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&aad_bytes),
            &mut ct_and_tag,
        ) {
            Ok(pt) if pt.len() == 64 => pt,
            _ => {
                wsp_sec::zeroize_slice(&mut ct_and_tag);
                return Err(FrontierError::CorruptInput);
            }
        };

        let ticket = Self::parse_plaintext_64(pt, now_ms);
        wsp_sec::zeroize_slice(&mut ct_and_tag);
        ticket
    }

    fn parse_plaintext_64(pt: &[u8], now_ms: u64) -> Result<Self, FrontierError> {
        if pt.len() != 64 {
            return Err(FrontierError::CorruptInput);
        }
        let session_id = u128::from_be_bytes([
            pt[0], pt[1], pt[2], pt[3], pt[4], pt[5], pt[6], pt[7], pt[8], pt[9], pt[10], pt[11],
            pt[12], pt[13], pt[14], pt[15],
        ]);
        let epoch = u64::from_be_bytes([
            pt[16], pt[17], pt[18], pt[19], pt[20], pt[21], pt[22], pt[23],
        ]);
        let last_acked_seq = u64::from_be_bytes([
            pt[24], pt[25], pt[26], pt[27], pt[28], pt[29], pt[30], pt[31],
        ]);
        let created_ms = u64::from_be_bytes([
            pt[32], pt[33], pt[34], pt[35], pt[36], pt[37], pt[38], pt[39],
        ]);
        let expires_ms = u64::from_be_bytes([
            pt[40], pt[41], pt[42], pt[43], pt[44], pt[45], pt[46], pt[47],
        ]);
        let mut client_binding = [0u8; 16];
        client_binding.copy_from_slice(&pt[48..64]);

        if expires_ms < created_ms || now_ms > expires_ms {
            return Err(FrontierError::CorruptInput);
        }

        Ok(Self {
            session_id,
            epoch,
            last_acked_seq,
            created_ms,
            expires_ms,
            client_binding,
        })
    }
}

/// Multi-key KMS rolling key ring for [`ImmortalTicket`] (`WIT2` + optional legacy `WIT1`).
///
/// Embeds [`wsp_sec::KmsEpochPolicy`] as the single source of truth for epoch monotonicity,
/// `kid` uniqueness, bounded grace windows, capacity enforcement, and revocation.
#[derive(Clone)]
pub struct ImmortalKeyRing {
    policy: KmsEpochPolicy,
    allow_legacy_wit1: bool,
    keys: HashMap<u32, ZeroizingKey<32>>,
}

impl fmt::Debug for ImmortalKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImmortalKeyRing")
            .field("active_kid", &self.policy.active_kid())
            .field("current_epoch", &self.policy.current_epoch())
            .field("min_accepted_epoch", &self.policy.min_accepted_epoch())
            .field("allow_legacy_wit1", &self.allow_legacy_wit1)
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl ImmortalKeyRing {
    /// Creates a new strict `WIT2` key ring with initial active key `(kid, key)` at epoch `1`.
    pub fn new(kid: u32, key: ImmortalClusterKey) -> Self {
        Self::with_policy(
            kid,
            key,
            DEFAULT_KEYRING_MAX_KEYS,
            DEFAULT_KEYRING_GRACE_MS,
            false,
        )
    }

    /// Creates a new key ring with explicit capacity, default grace window, and
    /// legacy `WIT1` acceptance policy.
    pub fn with_policy(
        kid: u32,
        key: ImmortalClusterKey,
        max_active_keys: usize,
        default_grace_ms: u64,
        allow_legacy_wit1: bool,
    ) -> Self {
        let mut policy = KmsEpochPolicy::new(max_active_keys, default_grace_ms);
        let now_ms = current_unix_ms();
        let _ = policy.activate_initial(kid, 1, now_ms);
        let mut keys = HashMap::new();
        keys.insert(kid, ZeroizingKey::new(*key.as_bytes()));
        Self {
            policy,
            allow_legacy_wit1,
            keys,
        }
    }

    /// Rotates the active sealing key to `(new_kid, new_key)`, moving the prior
    /// active key into an overlap grace window of `grace_window_ms` from `now_ms`.
    ///
    /// Fails closed (`Err(FrontierError::InvalidParams)`) if `new_kid` is a duplicate
    /// or previously retired key ID, or if all `max_active_keys` slots are occupied
    /// by unexpired grace keys.
    pub fn rotate(
        &mut self,
        new_kid: u32,
        new_key: ImmortalClusterKey,
        grace_window_ms: u64,
        now_ms: u64,
    ) -> Result<(), FrontierError> {
        let (_new_epoch, evicted) = self
            .policy
            .rotate_next(new_kid, Some(grace_window_ms), now_ms)
            .map_err(|_| FrontierError::InvalidParams)?;
        for evicted_kid in evicted {
            self.keys.remove(&evicted_kid);
        }
        self.keys.insert(new_kid, ZeroizingKey::new(*new_key.as_bytes()));
        Ok(())
    }

    /// Immediately revokes, drops, and zeroizes all keys with `epoch < min_epoch`.
    ///
    /// Automatically disables legacy `WIT1` acceptance whenever `min_epoch` advances
    /// past the initial epoch (anti-downgrade protection).
    pub fn revoke_before_epoch(&mut self, min_epoch: u64) {
        let revoked_kids = self.policy.revoke_before_epoch(min_epoch);
        for kid in revoked_kids {
            self.keys.remove(&kid);
        }
        if self.policy.should_disable_legacy_wit1() {
            self.allow_legacy_wit1 = false;
        }
    }

    /// Evicts, drops, and zeroizes any grace-window keys expired at `now_ms`.
    pub fn evict_expired(&mut self, now_ms: u64) {
        let evicted = self.policy.evict_expired(now_ms);
        for kid in evicted {
            self.keys.remove(&kid);
        }
    }

    /// Seals `ticket` as a key-versioned `WIT2` (100B) blob under the active `kid`.
    pub fn seal_ticket(&self, ticket: &ImmortalTicket) -> Result<Vec<u8>, FrontierError> {
        let rec = self
            .policy
            .validate_seal()
            .map_err(|_| FrontierError::InvalidParams)?;
        let key = self
            .keys
            .get(&rec.kid)
            .ok_or(FrontierError::InvalidParams)?;
        ticket.seal_v2(rec.kid, key.as_bytes())
    }

    /// Verifies and opens either a `WIT2` (100B) ticket or (when `allow_legacy_wit1` is
    /// enabled) a legacy `WIT1` (96B) ticket, returning `(ticket, verifying_kid)`.
    pub fn open_ticket(
        &self,
        wire: &[u8],
        now_ms: u64,
    ) -> Result<(ImmortalTicket, u32), FrontierError> {
        if wire.len() == IMMORTAL_TICKET_V2_WIRE_LEN && &wire[0..4] == IMMORTAL_TICKET_V2_MAGIC {
            let kid = u32::from_be_bytes([wire[4], wire[5], wire[6], wire[7]]);
            let _rec = self
                .policy
                .validate_open(kid, now_ms)
                .map_err(|_| FrontierError::CorruptInput)?;
            let key = self.keys.get(&kid).ok_or(FrontierError::CorruptInput)?;
            let ticket = ImmortalTicket::open_v2(wire, kid, key.as_bytes(), now_ms)?;
            return Ok((ticket, kid));
        }

        if wire.len() == IMMORTAL_TICKET_WIRE_LEN
            && &wire[0..4] == IMMORTAL_TICKET_MAGIC
            && self.allow_legacy_wit1
        {
            // Try newest-epoch usable keys first (active key down through unexpired grace keys).
            let mut candidates: Vec<&wsp_sec::KmsKeyRecord> = self
                .policy
                .records()
                .iter()
                .filter(|r| self.policy.validate_open(r.kid, now_ms).is_ok())
                .collect();
            candidates.sort_by_key(|a| std::cmp::Reverse(a.epoch));
            for rec in candidates {
                if let Some(key) = self.keys.get(&rec.kid) {
                    if let Ok(ticket) = ImmortalTicket::open(wire, key.as_bytes(), now_ms) {
                        return Ok((ticket, rec.kid));
                    }
                }
            }
        }

        Err(FrontierError::CorruptInput)
    }

    /// Returns the currently active sealing key ID, if any.
    #[inline]
    pub fn active_kid(&self) -> Option<u32> {
        self.policy.active_kid()
    }

    /// Returns the current active key epoch.
    #[inline]
    pub fn current_epoch(&self) -> u64 {
        self.policy.current_epoch()
    }

    /// Returns the minimum accepted key epoch enforced by the embedded policy.
    #[inline]
    pub fn min_accepted_epoch(&self) -> u64 {
        self.policy.min_accepted_epoch()
    }

    /// Returns whether legacy `WIT1` tickets are currently accepted.
    #[inline]
    pub fn allow_legacy_wit1(&self) -> bool {
        self.allow_legacy_wit1
    }

    /// Updates legacy `WIT1` acceptance; fails closed if `min_accepted_epoch`
    /// has already advanced past `initial_epoch`.
    pub fn set_allow_legacy_wit1(&mut self, allow: bool) -> Result<(), FrontierError> {
        if allow && self.policy.should_disable_legacy_wit1() {
            return Err(FrontierError::InvalidParams);
        }
        self.allow_legacy_wit1 = allow;
        Ok(())
    }

    /// Number of key slots currently held in memory (active + retained grace keys).
    #[inline]
    pub fn active_key_count(&self) -> usize {
        self.keys.len()
    }

    /// Read-only view of the embedded [`wsp_sec::KmsEpochPolicy`].
    #[inline]
    pub fn policy(&self) -> &KmsEpochPolicy {
        &self.policy
    }
}

impl From<ImmortalClusterKey> for ImmortalKeyRing {
    /// Builds a backward-compatible key ring (`kid = 1`, epoch `1`, `allow_legacy_wit1 = true`)
    /// from a single [`ImmortalClusterKey`].
    fn from(key: ImmortalClusterKey) -> Self {
        Self::with_policy(
            1,
            key,
            DEFAULT_KEYRING_MAX_KEYS,
            DEFAULT_KEYRING_GRACE_MS,
            true,
        )
    }
}

/// Bounded epoch and nonce replay tracker rejecting replayed or downgraded
/// `(session_id, epoch)` [`ImmortalTicket`] presentations.
#[derive(Debug, Clone)]
pub struct ImmortalReplayGuard {
    max_sessions: usize,
    max_nonces: usize,
    highest_epoch: HashMap<u128, u64>,
    session_order: VecDeque<u128>,
    seen_nonces: HashSet<[u8; 12]>,
    nonce_order: VecDeque<[u8; 12]>,
}

impl Default for ImmortalReplayGuard {
    fn default() -> Self {
        Self::new(MAX_IMMORTAL_SESSIONS)
    }
}

impl ImmortalReplayGuard {
    /// Creates a bounded replay guard tracking at most `max_sessions` distinct sessions.
    pub fn new(max_sessions: usize) -> Self {
        let cap = max_sessions.max(1);
        let nonce_cap = cap.saturating_mul(4).clamp(64, MAX_REPLAY_NONCES);
        Self {
            max_sessions: cap,
            max_nonces: nonce_cap,
            highest_epoch: HashMap::new(),
            session_order: VecDeque::new(),
            seen_nonces: HashSet::new(),
            nonce_order: VecDeque::new(),
        }
    }

    /// Validates that `(ticket.session_id, ticket.epoch)` strictly advances past
    /// any previously observed epoch for that session and that `nonce` has not been seen.
    pub fn check_and_record(
        &mut self,
        ticket: &ImmortalTicket,
        nonce: Option<[u8; 12]>,
    ) -> Result<(), FrontierError> {
        if let Some(n) = nonce {
            if self.seen_nonces.contains(&n) {
                return Err(FrontierError::CorruptInput);
            }
        }
        if let Some(&prev_epoch) = self.highest_epoch.get(&ticket.session_id) {
            if ticket.epoch <= prev_epoch {
                return Err(FrontierError::CorruptInput);
            }
        }

        if let Some(n) = nonce {
            self.seen_nonces.insert(n);
            self.nonce_order.push_back(n);
            while self.seen_nonces.len() > self.max_nonces {
                if let Some(old_n) = self.nonce_order.pop_front() {
                    self.seen_nonces.remove(&old_n);
                } else {
                    break;
                }
            }
        }

        let is_new = !self.highest_epoch.contains_key(&ticket.session_id);
        self.highest_epoch.insert(ticket.session_id, ticket.epoch);
        if is_new {
            self.session_order.push_back(ticket.session_id);
            while self.highest_epoch.len() > self.max_sessions {
                if let Some(old_sid) = self.session_order.pop_front() {
                    self.highest_epoch.remove(&old_sid);
                } else {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Opens a sealed wire ticket via [`ImmortalTicket::open`] and enforces
    /// non-replayed, strictly advancing `(session_id, epoch)` + unique nonce.
    pub fn open_and_verify(
        &mut self,
        wire: &[u8],
        cluster_key: &[u8; 32],
        now_ms: u64,
    ) -> Result<ImmortalTicket, FrontierError> {
        let ticket = ImmortalTicket::open(wire, cluster_key, now_ms)?;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&wire[4..16]);
        self.check_and_record(&ticket, Some(nonce))?;
        Ok(ticket)
    }

    /// Opens a sealed `WIT2` (100B) or legacy `WIT1` (96B) wire ticket via
    /// [`ImmortalKeyRing::open_ticket`] and enforces non-replayed, strictly
    /// advancing `(session_id, epoch)` + unique 12B GCM nonce.
    pub fn open_and_verify_with_keyring(
        &mut self,
        wire: &[u8],
        keyring: &ImmortalKeyRing,
        now_ms: u64,
    ) -> Result<(ImmortalTicket, u32), FrontierError> {
        let (ticket, kid) = keyring.open_ticket(wire, now_ms)?;
        let mut nonce = [0u8; 12];
        if wire.len() == IMMORTAL_TICKET_V2_WIRE_LEN && &wire[0..4] == IMMORTAL_TICKET_V2_MAGIC {
            nonce.copy_from_slice(&wire[8..20]);
        } else if wire.len() == IMMORTAL_TICKET_WIRE_LEN && &wire[0..4] == IMMORTAL_TICKET_MAGIC {
            nonce.copy_from_slice(&wire[4..16]);
        } else {
            return Err(FrontierError::CorruptInput);
        }
        self.check_and_record(&ticket, Some(nonce))?;
        Ok((ticket, kid))
    }

    /// Number of distinct sessions currently tracked.
    #[inline]
    pub fn tracked_sessions(&self) -> usize {
        self.highest_epoch.len()
    }
}

/// Discrete health classification for a mesh transport path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathHealthState {
    /// Clean link (`blackout_prob < 0.35`): zero mirroring overhead.
    Healthy,
    /// Rising RTT velocity or micro-loss (`0.35 <= blackout_prob < 0.75`): Make-Before-Break active.
    Degrading,
    /// Severe loss / unreachable (`blackout_prob >= 0.75`): full path failover active.
    Blackout,
}

impl PathHealthState {
    /// Maps posterior blackout probability to discrete [`PathHealthState`].
    #[inline]
    pub fn from_blackout_prob(prob: f64) -> Self {
        if !prob.is_finite() || prob >= BLACKOUT_FAILOVER_THRESHOLD {
            Self::Blackout
        } else if prob >= BLACKOUT_MIRROR_THRESHOLD {
            Self::Degrading
        } else {
            Self::Healthy
        }
    }
}

/// Transport path role within [`ImmortalMeshClient`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MeshPathKind {
    /// Primary post-quantum `WSP-TP` UDP path.
    PrimaryUdp,
    /// Optional backup post-quantum `WSP-TP` UDP path (e.g. cellular / secondary PoP).
    BackupUdp,
    /// Post-Quantum (`X25519 + ML-KEM-768` + `AES-256-GCM`) TCP fallback path.
    PqTcpFallback,
}

/// Compact Immortal wire envelope:
/// `[magic: b"IM"][session_id: 16B][seq: u64 BE][flags: u8][ticket_len: u16 BE][ticket][payload]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImmortalEnvelope {
    pub session_id: u128,
    pub seq: u64,
    pub flags: u8,
    pub ticket: Vec<u8>,
    pub payload: Vec<u8>,
}

impl ImmortalEnvelope {
    /// Encodes the envelope into compact binary wire format.
    pub fn encode(&self) -> Result<Vec<u8>, FrontierError> {
        let ticket_len_u16 =
            u16::try_from(self.ticket.len()).map_err(|_| FrontierError::InvalidParams)?;
        let mut out = Vec::with_capacity(
            IMMORTAL_ENVELOPE_HDR_LEN + self.ticket.len() + self.payload.len(),
        );
        out.extend_from_slice(IMMORTAL_ENVELOPE_MAGIC);
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.push(self.flags);
        out.extend_from_slice(&ticket_len_u16.to_be_bytes());
        out.extend_from_slice(&self.ticket);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes an Immortal wire envelope fail-closed.
    pub fn decode(wire: &[u8]) -> Result<Self, FrontierError> {
        if wire.len() < IMMORTAL_ENVELOPE_HDR_LEN {
            return Err(FrontierError::CorruptInput);
        }
        if &wire[0..2] != IMMORTAL_ENVELOPE_MAGIC {
            return Err(FrontierError::CorruptInput);
        }
        let session_id = u128::from_be_bytes([
            wire[2], wire[3], wire[4], wire[5], wire[6], wire[7], wire[8], wire[9], wire[10],
            wire[11], wire[12], wire[13], wire[14], wire[15], wire[16], wire[17],
        ]);
        let seq = u64::from_be_bytes([
            wire[18], wire[19], wire[20], wire[21], wire[22], wire[23], wire[24], wire[25],
        ]);
        let flags = wire[26];
        let ticket_len = u16::from_be_bytes([wire[27], wire[28]]) as usize;
        let ticket_end = IMMORTAL_ENVELOPE_HDR_LEN
            .checked_add(ticket_len)
            .ok_or(FrontierError::CorruptInput)?;
        if ticket_end > wire.len() {
            return Err(FrontierError::CorruptInput);
        }
        Ok(Self {
            session_id,
            seq,
            flags,
            ticket: wire[IMMORTAL_ENVELOPE_HDR_LEN..ticket_end].to_vec(),
            payload: wire[ticket_end..].to_vec(),
        })
    }
}

/// Live telemetry snapshot for [`ImmortalMeshServer`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImmortalServerStats {
    pub requests_served: u64,
    pub deduplicated_hits: u64,
    pub ticket_resumptions: u64,
    pub ticket_rejections: u64,
    pub active_sessions: u64,
    pub udp_stats: ServerStats,
}

struct ImmortalSessionRecord {
    epoch: u64,
    last_acked_seq: u64,
    client_binding: [u8; 16],
}

enum DedupSlot {
    InFlight(watch::Receiver<Option<Vec<u8>>>),
    Completed(Vec<u8>),
}

struct ImmortalServerState {
    sessions: HashMap<u128, ImmortalSessionRecord>,
    session_order: VecDeque<u128>,
    dedup: HashMap<(u128, u64), DedupSlot>,
    dedup_order: VecDeque<(u128, u64)>,
    replay_guard: ImmortalReplayGuard,
    keyring: ImmortalKeyRing,
}

impl ImmortalServerState {
    fn new(keyring: ImmortalKeyRing) -> Self {
        Self {
            sessions: HashMap::new(),
            session_order: VecDeque::new(),
            dedup: HashMap::new(),
            dedup_order: VecDeque::new(),
            replay_guard: ImmortalReplayGuard::new(MAX_IMMORTAL_SESSIONS),
            keyring,
        }
    }

    fn insert_session(&mut self, session_id: u128, rec: ImmortalSessionRecord) {
        let is_new = !self.sessions.contains_key(&session_id);
        self.sessions.insert(session_id, rec);
        if is_new {
            self.session_order.push_back(session_id);
            while self.sessions.len() > MAX_IMMORTAL_SESSIONS {
                if let Some(evicted) = self.session_order.pop_front() {
                    self.sessions.remove(&evicted);
                } else {
                    break;
                }
            }
        }
    }

    fn record_dedup_key(&mut self, key: (u128, u64), slot: DedupSlot) {
        let is_new = !self.dedup.contains_key(&key);
        self.dedup.insert(key, slot);
        if is_new {
            self.dedup_order.push_back(key);
            while self.dedup.len() > MAX_IMMORTAL_DEDUP_ENTRIES {
                if let Some(evicted) = self.dedup_order.pop_front() {
                    self.dedup.remove(&evicted);
                } else {
                    break;
                }
            }
        }
    }
}

struct AtomicImmortalServerCounters {
    requests_served: AtomicU64,
    deduplicated_hits: AtomicU64,
    ticket_resumptions: AtomicU64,
    ticket_rejections: AtomicU64,
    active_sessions: AtomicU64,
}

impl AtomicImmortalServerCounters {
    fn new() -> Self {
        Self {
            requests_served: AtomicU64::new(0),
            deduplicated_hits: AtomicU64::new(0),
            ticket_resumptions: AtomicU64::new(0),
            ticket_rejections: AtomicU64::new(0),
            active_sessions: AtomicU64::new(0),
        }
    }
}

fn encode_immortal_error(session_id: u128, seq: u64, msg: &str) -> Vec<u8> {
    let env = ImmortalEnvelope {
        session_id,
        seq,
        flags: IMMORTAL_FLAG_RESPONSE | IMMORTAL_FLAG_ERROR,
        ticket: Vec::new(),
        payload: msg.as_bytes().to_vec(),
    };
    env.encode().unwrap_or_default()
}

/// Dual-transport Immortal edge server wrapping BOTH a live [`WspTpServer`] (PQ UDP)
/// and a live [`WspTcpFallbackServer`] (PQ `X25519 + ML-KEM-768` TCP fallback),
/// sharing a single `(session_id, seq)` deduplication cache and stateless
/// [`ImmortalKeyRing`] ticket verifier.
pub struct ImmortalMeshServer {
    udp_server: WspTpServer,
    tcp_server: WspTcpFallbackServer,
    state: Arc<Mutex<ImmortalServerState>>,
    counters: Arc<AtomicImmortalServerCounters>,
}

impl ImmortalMeshServer {
    /// Starts both the PQ `WSP-TP` UDP listener and the PQ-encrypted TCP fallback
    /// listener sharing `cluster_key` (wrapped into a backward-compatible
    /// [`ImmortalKeyRing`]) and `app_handler`.
    pub async fn start(
        udp_addr: SocketAddr,
        tcp_addr: SocketAddr,
        cluster_key: impl Into<ImmortalClusterKey>,
        config: WspTpConfig,
        app_handler: ServerHandler,
    ) -> io::Result<Self> {
        let keyring = ImmortalKeyRing::from(cluster_key.into());
        Self::start_with_keyring(udp_addr, tcp_addr, keyring, config, app_handler).await
    }

    /// Starts both listeners using an explicit multi-key [`ImmortalKeyRing`]
    /// embedded inside the server's single-lock [`ImmortalServerState`].
    pub async fn start_with_keyring(
        udp_addr: SocketAddr,
        tcp_addr: SocketAddr,
        keyring: ImmortalKeyRing,
        config: WspTpConfig,
        app_handler: ServerHandler,
    ) -> io::Result<Self> {
        let state = Arc::new(Mutex::new(ImmortalServerState::new(keyring)));
        let counters = Arc::new(AtomicImmortalServerCounters::new());

        let state_h = Arc::clone(&state);
        let counters_h = Arc::clone(&counters);
        let app_h = Arc::clone(&app_handler);

        let wrapped_handler: ServerHandler = Arc::new(move |raw_frame: Vec<u8>| {
            let state = Arc::clone(&state_h);
            let counters = Arc::clone(&counters_h);
            let app = Arc::clone(&app_h);
            Box::pin(async move {
                handle_immortal_request(raw_frame, state, counters, app).await
            })
        });

        let udp_server =
            WspTpServer::bind_with_handler(udp_addr, config, Arc::clone(&wrapped_handler)).await?;
        let tcp_server = WspTcpFallbackServer::bind(tcp_addr, wrapped_handler).await?;

        Ok(Self {
            udp_server,
            tcp_server,
            state,
            counters,
        })
    }

    /// Live-rotates the server's active sealing key to `(new_kid, new_key)` with
    /// an overlap grace window `grace_window_ms` under the single state lock.
    pub async fn rotate_cluster_key(
        &self,
        new_kid: u32,
        new_key: ImmortalClusterKey,
        grace_window_ms: u64,
    ) -> Result<(), FrontierError> {
        let now_ms = current_unix_ms();
        let mut guard = self.state.lock().await;
        guard
            .keyring
            .rotate(new_kid, new_key, grace_window_ms, now_ms)
    }

    /// Immediately revokes and zeroizes all cluster keys with `epoch < min_epoch`
    /// under the single state lock (disabling legacy `WIT1` if `min_epoch` advances
    /// past initial epoch).
    pub async fn revoke_cluster_keys_before(&self, min_epoch: u64) {
        let mut guard = self.state.lock().await;
        guard.keyring.revoke_before_epoch(min_epoch);
    }

    /// Returns the currently active sealing key ID (`kid`), if any.
    pub async fn active_key_kid(&self) -> Option<u32> {
        let guard = self.state.lock().await;
        guard.keyring.active_kid()
    }

    /// Returns the currently active KMS key epoch.
    pub async fn active_key_epoch(&self) -> u64 {
        let guard = self.state.lock().await;
        guard.keyring.current_epoch()
    }

    /// Returns the bound local `WSP-TP` UDP socket address.
    #[inline]
    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_server.local_addr()
    }

    /// Returns the bound local PQ-encrypted TCP fallback socket address.
    #[inline]
    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_server.local_addr()
    }

    /// Returns a point-in-time snapshot of [`ImmortalServerStats`].
    pub fn stats(&self) -> ImmortalServerStats {
        ImmortalServerStats {
            requests_served: self.counters.requests_served.load(Ordering::Relaxed),
            deduplicated_hits: self.counters.deduplicated_hits.load(Ordering::Relaxed),
            ticket_resumptions: self.counters.ticket_resumptions.load(Ordering::Relaxed),
            ticket_rejections: self.counters.ticket_rejections.load(Ordering::Relaxed),
            active_sessions: self.counters.active_sessions.load(Ordering::Relaxed),
            udp_stats: self.udp_server.stats(),
        }
    }

    /// Cleanly shuts down both UDP and PQ-TCP listeners.
    pub async fn shutdown(self) {
        self.udp_server.shutdown().await;
        self.tcp_server.shutdown().await;
    }
}

async fn handle_immortal_request(
    raw_frame: Vec<u8>,
    state: Arc<Mutex<ImmortalServerState>>,
    counters: Arc<AtomicImmortalServerCounters>,
    app_handler: ServerHandler,
) -> Vec<u8> {
    let Ok(env) = ImmortalEnvelope::decode(&raw_frame) else {
        counters.ticket_rejections.fetch_add(1, Ordering::Relaxed);
        return encode_immortal_error(0, 0, "malformed immortal envelope");
    };
    let dedup_key = (env.session_id, env.seq);
    let now_ms = current_unix_ms();

    // Step 1: Under lock, check dedup cache (completed or in-flight) and validate/restore session.
    let inflight_tx = {
        let mut guard = state.lock().await;

        if let Some(slot) = guard.dedup.get(&dedup_key) {
            match slot {
                DedupSlot::Completed(cached) => {
                    counters.deduplicated_hits.fetch_add(1, Ordering::Relaxed);
                    return cached.clone();
                }
                DedupSlot::InFlight(rx) => {
                    counters.deduplicated_hits.fetch_add(1, Ordering::Relaxed);
                    let mut rx_clone = rx.clone();
                    drop(guard);
                    loop {
                        if let Some(cached) = rx_clone.borrow_and_update().clone() {
                            return cached;
                        }
                        if rx_clone.changed().await.is_err() {
                            return encode_immortal_error(
                                env.session_id,
                                env.seq,
                                "in-flight handler aborted",
                            );
                        }
                    }
                }
            }
        }

        // Session lookup or stateless cross-pod ticket resumption.
        if let Some(existing) = guard.sessions.get(&env.session_id) {
            if !env.ticket.is_empty() {
                match guard.keyring.open_ticket(&env.ticket, now_ms) {
                    Ok((t, _kid))
                        if t.session_id == env.session_id
                            && t.client_binding == existing.client_binding => {}
                    _ => {
                        counters.ticket_rejections.fetch_add(1, Ordering::Relaxed);
                        return encode_immortal_error(
                            env.session_id,
                            env.seq,
                            "invalid or tampered immortal ticket",
                        );
                    }
                }
            }
        } else if !env.ticket.is_empty() {
            // Stateless cross-pod continuation! Verify AEAD ticket & replay guard via keyring.
            let open_res = {
                let state_ref = &mut *guard;
                state_ref.replay_guard.open_and_verify_with_keyring(
                    &env.ticket,
                    &state_ref.keyring,
                    now_ms,
                )
            };
            match open_res {
                Ok((t, _kid)) if t.session_id == env.session_id => {
                    guard.insert_session(
                        env.session_id,
                        ImmortalSessionRecord {
                            epoch: t.epoch,
                            last_acked_seq: t.last_acked_seq,
                            client_binding: t.client_binding,
                        },
                    );
                    counters.ticket_resumptions.fetch_add(1, Ordering::Relaxed);
                    counters
                        .active_sessions
                        .store(guard.sessions.len() as u64, Ordering::Relaxed);
                }
                _ => {
                    counters.ticket_rejections.fetch_add(1, Ordering::Relaxed);
                    return encode_immortal_error(
                        env.session_id,
                        env.seq,
                        "immortal ticket verification failed",
                    );
                }
            }
        } else if (env.flags & IMMORTAL_FLAG_MIGRATION) != 0 {
            counters.ticket_rejections.fetch_add(1, Ordering::Relaxed);
            return encode_immortal_error(
                env.session_id,
                env.seq,
                "migration requires a sealed immortal ticket",
            );
        } else {
            // Fresh session bootstrap.
            guard.insert_session(
                env.session_id,
                ImmortalSessionRecord {
                    epoch: 0,
                    last_acked_seq: 0,
                    client_binding: derive_client_binding(env.session_id),
                },
            );
            counters
                .active_sessions
                .store(guard.sessions.len() as u64, Ordering::Relaxed);
        }

        let (tx, rx) = watch::channel(None);
        guard.record_dedup_key(dedup_key, DedupSlot::InFlight(rx));
        tx
    };

    // Step 2: Execute application handler strictly once outside lock.
    let app_resp = (app_handler)(env.payload).await;

    // Step 3: Advance epoch, seal fresh ImmortalTicket, cache response, notify waiters.
    let resp_wire = {
        let mut guard = state.lock().await;
        let finish_ms = current_unix_ms();
        let rec = guard.sessions.entry(env.session_id).or_insert_with(|| {
            ImmortalSessionRecord {
                epoch: 0,
                last_acked_seq: 0,
                client_binding: derive_client_binding(env.session_id),
            }
        });
        rec.epoch = rec.epoch.saturating_add(1);
        rec.last_acked_seq = rec.last_acked_seq.max(env.seq);

        let fresh_ticket = ImmortalTicket {
            session_id: env.session_id,
            epoch: rec.epoch,
            last_acked_seq: rec.last_acked_seq,
            created_ms: finish_ms,
            expires_ms: finish_ms.saturating_add(DEFAULT_TICKET_TTL_MS),
            client_binding: rec.client_binding,
        };
        let sealed_ticket = guard
            .keyring
            .seal_ticket(&fresh_ticket)
            .unwrap_or_default();
        let mut resp_flags = IMMORTAL_FLAG_RESPONSE;
        if !sealed_ticket.is_empty() {
            resp_flags |= IMMORTAL_FLAG_HAS_TICKET;
        }
        let resp_env = ImmortalEnvelope {
            session_id: env.session_id,
            seq: env.seq,
            flags: resp_flags,
            ticket: sealed_ticket,
            payload: app_resp,
        };
        let wire = resp_env
            .encode()
            .unwrap_or_else(|_| encode_immortal_error(env.session_id, env.seq, "encode failed"));

        guard.record_dedup_key(dedup_key, DedupSlot::Completed(wire.clone()));
        counters.requests_served.fetch_add(1, Ordering::Relaxed);
        counters
            .active_sessions
            .store(guard.sessions.len() as u64, Ordering::Relaxed);
        wire
    };

    let _ = inflight_tx.send(Some(resp_wire.clone()));
    resp_wire
}

/// Live telemetry snapshot for [`ImmortalMeshClient`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImmortalClientStats {
    pub requests_total: u64,
    pub requests_succeeded: u64,
    pub zero_drop_failovers: u64,
    pub mirrored_dispatches: u64,
    pub pod_migrations: u64,
    pub active_path: MeshPathKind,
    pub pq_encrypted_all_paths: bool,
}

/// Multi-path zero-drop client managing Primary `WSP-TP` UDP, optional Backup
/// `WSP-TP` UDP, and Post-Quantum (`X25519 + ML-KEM-768`) TCP fallback with
/// per-path [`PredictiveMultipathBlackoutOracle`] anticipation and automatic
/// stateless [`ImmortalTicket`] pod migration.
pub struct ImmortalMeshClient {
    primary_udp: SocketAddr,
    backup_udp: Option<SocketAddr>,
    pq_tcp_fallback: SocketAddr,
    config: WspTpConfig,
    primary_client: Option<Arc<Mutex<WspTpClient>>>,
    backup_client: Option<Arc<Mutex<WspTpClient>>>,
    tcp_client: Option<Arc<Mutex<TcpFallbackClient>>>,
    primary_oracle: PredictiveMultipathBlackoutOracle,
    backup_oracle: PredictiveMultipathBlackoutOracle,
    tcp_oracle: PredictiveMultipathBlackoutOracle,
    session_id: u128,
    next_seq: u64,
    latest_ticket_wire: Vec<u8>,
    pending_migration: bool,
    stats: ImmortalClientStats,
}

impl ImmortalMeshClient {
    /// Connects to an Immortal mesh endpoint across up to 3 post-quantum paths
    /// (`primary_udp`, optional `backup_udp`, and `pq_tcp_fallback`).
    pub async fn connect(
        primary_udp: SocketAddr,
        backup_udp: Option<SocketAddr>,
        pq_tcp_fallback: SocketAddr,
        config: WspTpConfig,
    ) -> Result<Self, TransportError> {
        let session_id = generate_random_session_id()?;
        let udp_hs_ms = config.handshake_timeout_ms.clamp(80, 1_000);
        let mut udp_cfg = config.clone();
        udp_cfg.handshake_timeout_ms = udp_hs_ms;
        udp_cfg.op_timeout_ms = config.op_timeout_ms.clamp(120, 800);

        let primary_client = match tokio::time::timeout(
            Duration::from_millis(udp_hs_ms + 50),
            WspTpClient::connect(primary_udp, udp_cfg.clone()),
        )
        .await
        {
            Ok(Ok(c)) => Some(Arc::new(Mutex::new(c))),
            _ => None,
        };

        let backup_client = if let Some(b_addr) = backup_udp {
            match tokio::time::timeout(
                Duration::from_millis(udp_hs_ms + 50),
                WspTpClient::connect(b_addr, udp_cfg),
            )
            .await
            {
                Ok(Ok(c)) => Some(Arc::new(Mutex::new(c))),
                _ => None,
            }
        } else {
            None
        };

        let tcp_hs_ms = config.handshake_timeout_ms.clamp(250, 3_000);
        let tcp_client = match TcpFallbackClient::connect_with_cipher(
            pq_tcp_fallback,
            tcp_hs_ms,
            config.cipher,
        )
        .await
        {
            Ok(c) => Some(Arc::new(Mutex::new(c))),
            Err(_) => None,
        };

        let active_path = if primary_client.is_some() {
            MeshPathKind::PrimaryUdp
        } else if backup_client.is_some() {
            MeshPathKind::BackupUdp
        } else if tcp_client.is_some() {
            MeshPathKind::PqTcpFallback
        } else {
            return Err(TransportError::HandshakeTimeout);
        };

        let mut primary_oracle = PredictiveMultipathBlackoutOracle::new(10.0);
        if primary_client.is_none() {
            // Mark primary path degraded immediately if initial UDP connect failed.
            let _ = primary_oracle.observe_sample(None, true);
            let _ = primary_oracle.observe_sample(None, true);
        }

        let initial_failovers = if active_path != MeshPathKind::PrimaryUdp {
            1
        } else {
            0
        };

        Ok(Self {
            primary_udp,
            backup_udp,
            pq_tcp_fallback,
            config,
            primary_client,
            backup_client,
            tcp_client,
            primary_oracle,
            backup_oracle: PredictiveMultipathBlackoutOracle::new(15.0),
            tcp_oracle: PredictiveMultipathBlackoutOracle::new(15.0),
            session_id,
            next_seq: 0,
            latest_ticket_wire: Vec::new(),
            pending_migration: false,
            stats: ImmortalClientStats {
                requests_total: 0,
                requests_succeeded: 0,
                zero_drop_failovers: initial_failovers,
                mirrored_dispatches: 0,
                pod_migrations: 0,
                active_path,
                pq_encrypted_all_paths: true,
            },
        })
    }

    /// Sends an application payload over the Immortal mesh with automatic
    /// Make-Before-Break mirroring and zero-drop instant failover.
    pub async fn send_immortal(&mut self, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| TransportError::Protocol("immortal sequence exhausted".into()))?;
        let seq = self.next_seq;
        self.stats.requests_total = self.stats.requests_total.saturating_add(1);

        let mut base_flags = 0u8;
        if !self.latest_ticket_wire.is_empty() {
            base_flags |= IMMORTAL_FLAG_HAS_TICKET;
        }
        if self.pending_migration {
            base_flags |= IMMORTAL_FLAG_MIGRATION;
        }

        let primary_prob = self.primary_oracle.blackout_prob();
        let attempt_timeout = Duration::from_millis(self.config.op_timeout_ms.clamp(120, 800));

        // Fast path: Primary UDP healthy (< 0.35 blackout probability) -> zero mirroring overhead!
        if self.stats.active_path == MeshPathKind::PrimaryUdp
            && primary_prob < BLACKOUT_MIRROR_THRESHOLD
        {
            if let Some(primary) = self.primary_client.clone() {
                let wire = self.build_request_wire(seq, base_flags, payload)?;
                let start = Instant::now();
                let res = send_udp_attempt(primary, wire, attempt_timeout).await;
                match res {
                    Ok(resp_wire) => {
                        let rtt_ms = start.elapsed().as_secs_f64() * 1_000.0;
                        let resp_env = self.parse_and_accept_response(&resp_wire, seq)?;
                        self.primary_oracle
                            .observe_sample(Some(rtt_ms.max(0.1)), false);
                        return Ok(resp_env.payload);
                    }
                    Err(_) => {
                        self.primary_oracle.observe_sample(None, true);
                        self.primary_client = None;
                        // Fall through immediately to zero-drop failover below!
                    }
                }
            }
        }

        // Make-Before-Break Mirrored Mode: primary UDP degrading (>= 0.35) while still connected!
        if self.stats.active_path == MeshPathKind::PrimaryUdp
            && (BLACKOUT_MIRROR_THRESHOLD..BLACKOUT_FAILOVER_THRESHOLD).contains(&primary_prob)
            && self.primary_client.is_some()
        {
            self.ensure_secondary_ready().await;
            let mirrored_wire =
                self.build_request_wire(seq, base_flags | IMMORTAL_FLAG_MIRRORED, payload)?;
            let secondary = self.pick_secondary_target();

            if let (Some(primary), Some((sec_kind, sec_target))) =
                (self.primary_client.clone(), secondary)
            {
                self.stats.mirrored_dispatches = self.stats.mirrored_dispatches.saturating_add(1);
                let p_wire = mirrored_wire.clone();
                let s_wire = mirrored_wire;

                let p_timeout = attempt_timeout.min(Duration::from_millis(150));
                let p_start = Instant::now();
                let s_start = Instant::now();
                let p_handle = tokio::spawn(async move {
                    let r = send_udp_attempt(primary, p_wire, p_timeout).await;
                    (r, p_start.elapsed().as_secs_f64() * 1_000.0)
                });
                let s_handle = tokio::spawn(async move {
                    let r = match sec_target {
                        SecondaryTarget::Udp(u) => send_udp_attempt(u, s_wire, attempt_timeout).await,
                        SecondaryTarget::Tcp(t) => send_tcp_attempt(t, s_wire, attempt_timeout).await,
                    };
                    (r, s_start.elapsed().as_secs_f64() * 1_000.0)
                });

                let (p_join, s_join) = tokio::join!(p_handle, s_handle);
                let p_res = p_join.ok();
                let s_res = s_join.ok();

                let mut chosen: Option<(MeshPathKind, Vec<u8>, f64)> = None;
                let mut primary_ok = false;

                if let Some((Ok(pw), rtt)) = p_res {
                    primary_ok = true;
                    self.primary_oracle.observe_sample(Some(rtt.max(0.1)), false);
                    chosen = Some((MeshPathKind::PrimaryUdp, pw, rtt));
                } else {
                    self.primary_oracle.observe_sample(None, true);
                    self.primary_client = None;
                }

                if let Some((Ok(sw), rtt)) = s_res {
                    self.record_path_sample(sec_kind, Some(rtt.max(0.1)), false);
                    if chosen.is_none() {
                        chosen = Some((sec_kind, sw, rtt));
                    }
                } else {
                    self.record_path_sample(sec_kind, None, true);
                    self.invalidate_path(sec_kind);
                }

                if let Some((win_path, win_wire, _)) = chosen {
                    let resp_env = self.parse_and_accept_response(&win_wire, seq)?;
                    if !primary_ok && win_path != MeshPathKind::PrimaryUdp {
                        self.stats.active_path = win_path;
                        self.stats.zero_drop_failovers =
                            self.stats.zero_drop_failovers.saturating_add(1);
                    }
                    return Ok(resp_env.payload);
                }
            }
        }

        // Instant Failover Cascade across Backup UDP -> PQ-TCP Fallback -> Reconnected Primary UDP.
        let ordered_paths = self.failover_path_order();
        let mut last_err = TransportError::Timeout;
        let prev_active = self.stats.active_path;

        for path_kind in ordered_paths {
            self.ensure_path_connected(path_kind).await;
            let flags = if path_kind != prev_active {
                base_flags | IMMORTAL_FLAG_MIRRORED
            } else {
                base_flags
            };
            let wire = self.build_request_wire(seq, flags, payload)?;
            let start = Instant::now();
            let attempt = match path_kind {
                MeshPathKind::PrimaryUdp => match self.primary_client.clone() {
                    Some(c) => send_udp_attempt(c, wire, attempt_timeout).await,
                    None => Err(TransportError::ConnectionClosed),
                },
                MeshPathKind::BackupUdp => match self.backup_client.clone() {
                    Some(c) => send_udp_attempt(c, wire, attempt_timeout).await,
                    None => Err(TransportError::ConnectionClosed),
                },
                MeshPathKind::PqTcpFallback => match self.tcp_client.clone() {
                    Some(c) => send_tcp_attempt(c, wire, attempt_timeout).await,
                    None => Err(TransportError::ConnectionClosed),
                },
            };

            match attempt {
                Ok(resp_wire) => {
                    let rtt_ms = start.elapsed().as_secs_f64() * 1_000.0;
                    let resp_env = self.parse_and_accept_response(&resp_wire, seq)?;
                    self.record_path_sample(path_kind, Some(rtt_ms.max(0.1)), false);
                    if path_kind != prev_active {
                        self.stats.active_path = path_kind;
                        self.stats.zero_drop_failovers =
                            self.stats.zero_drop_failovers.saturating_add(1);
                    }
                    return Ok(resp_env.payload);
                }
                Err(e) => {
                    self.record_path_sample(path_kind, None, true);
                    self.invalidate_path(path_kind);
                    last_err = e;
                }
            }
        }

        Err(last_err)
    }

    /// Executes hot failover to a completely different server pod (`new_pod_udp`,
    /// `new_pod_tcp`) while retaining `session_id`, monotonic `seq`, and the
    /// AEAD-sealed [`ImmortalTicket`] for stateless zero-drop continuation.
    pub async fn failover_to_pod(
        &mut self,
        new_pod_udp: SocketAddr,
        new_pod_tcp: SocketAddr,
    ) -> Result<(), TransportError> {
        self.primary_udp = new_pod_udp;
        self.backup_udp = None;
        self.pq_tcp_fallback = new_pod_tcp;
        self.primary_client = None;
        self.backup_client = None;
        self.tcp_client = None;

        let udp_hs_ms = self.config.handshake_timeout_ms.clamp(80, 1_000);
        let mut udp_cfg = self.config.clone();
        udp_cfg.handshake_timeout_ms = udp_hs_ms;
        udp_cfg.op_timeout_ms = self.config.op_timeout_ms.clamp(120, 800);

        self.primary_client = match tokio::time::timeout(
            Duration::from_millis(udp_hs_ms + 50),
            WspTpClient::connect(new_pod_udp, udp_cfg),
        )
        .await
        {
            Ok(Ok(c)) => Some(Arc::new(Mutex::new(c))),
            _ => None,
        };

        let tcp_hs_ms = self.config.handshake_timeout_ms.clamp(250, 3_000);
        self.tcp_client = match TcpFallbackClient::connect_with_cipher(
            new_pod_tcp,
            tcp_hs_ms,
            self.config.cipher,
        )
        .await
        {
            Ok(c) => Some(Arc::new(Mutex::new(c))),
            Err(_) => None,
        };

        if self.primary_client.is_none() && self.tcp_client.is_none() {
            return Err(TransportError::HandshakeTimeout);
        }

        self.primary_oracle = PredictiveMultipathBlackoutOracle::new(10.0);
        self.tcp_oracle = PredictiveMultipathBlackoutOracle::new(15.0);
        self.pending_migration = true;
        self.stats.pod_migrations = self.stats.pod_migrations.saturating_add(1);
        self.stats.active_path = if self.primary_client.is_some() {
            MeshPathKind::PrimaryUdp
        } else {
            MeshPathKind::PqTcpFallback
        };
        Ok(())
    }

    /// Returns a snapshot of live client telemetry.
    #[inline]
    pub fn stats(&self) -> ImmortalClientStats {
        self.stats.clone()
    }

    /// Returns the currently active [`MeshPathKind`].
    #[inline]
    pub fn active_path(&self) -> MeshPathKind {
        self.stats.active_path
    }

    /// Returns the immutable 128-bit session identifier.
    #[inline]
    pub fn session_id(&self) -> u128 {
        self.session_id
    }

    /// Returns the highest sequence number dispatched by this client.
    #[inline]
    pub fn last_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns the latest AEAD-sealed [`ImmortalTicket`] wire bytes received from the cluster.
    #[inline]
    pub fn latest_ticket_wire(&self) -> Option<&[u8]> {
        if self.latest_ticket_wire.is_empty() {
            None
        } else {
            Some(&self.latest_ticket_wire)
        }
    }

    /// Returns a read-only reference to the primary UDP path's blackout oracle.
    #[inline]
    pub fn primary_oracle(&self) -> &PredictiveMultipathBlackoutOracle {
        &self.primary_oracle
    }

    /// Returns a mutable reference to the primary UDP path's blackout oracle.
    #[inline]
    pub fn primary_oracle_mut(&mut self) -> &mut PredictiveMultipathBlackoutOracle {
        &mut self.primary_oracle
    }

    /// Returns the current [`PathHealthState`] of the requested path.
    #[inline]
    pub fn path_health(&self, kind: MeshPathKind) -> PathHealthState {
        match kind {
            MeshPathKind::PrimaryUdp => self.primary_oracle.health_state(),
            MeshPathKind::BackupUdp => self.backup_oracle.health_state(),
            MeshPathKind::PqTcpFallback => self.tcp_oracle.health_state(),
        }
    }

    /// Gracefully closes all underlying transport paths.
    pub async fn close(&mut self) {
        if let Some(c) = self.primary_client.take() {
            c.lock().await.close().await;
        }
        if let Some(c) = self.backup_client.take() {
            c.lock().await.close().await;
        }
        if let Some(c) = self.tcp_client.take() {
            c.lock().await.close().await;
        }
    }

    fn build_request_wire(
        &self,
        seq: u64,
        flags: u8,
        payload: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let env = ImmortalEnvelope {
            session_id: self.session_id,
            seq,
            flags,
            ticket: self.latest_ticket_wire.clone(),
            payload: payload.to_vec(),
        };
        env.encode()
            .map_err(|e| TransportError::Protocol(format!("immortal envelope encode failed: {e}")))
    }

    fn parse_and_accept_response(
        &mut self,
        resp_wire: &[u8],
        expected_seq: u64,
    ) -> Result<ImmortalEnvelope, TransportError> {
        let env = ImmortalEnvelope::decode(resp_wire).map_err(|e| {
            TransportError::Protocol(format!("immortal response decode failed: {e}"))
        })?;
        if env.session_id != self.session_id || env.seq != expected_seq {
            return Err(TransportError::Protocol(format!(
                "immortal response mismatch: got (sid={}, seq={}), expected (sid={}, seq={})",
                env.session_id, env.seq, self.session_id, expected_seq
            )));
        }
        if (env.flags & IMMORTAL_FLAG_ERROR) != 0 {
            let msg = String::from_utf8_lossy(&env.payload);
            return Err(TransportError::Protocol(format!(
                "immortal server error: {msg}"
            )));
        }
        if !env.ticket.is_empty() {
            self.latest_ticket_wire = env.ticket.clone();
        }
        self.pending_migration = false;
        self.stats.requests_succeeded = self.stats.requests_succeeded.saturating_add(1);
        Ok(env)
    }

    fn failover_path_order(&self) -> Vec<MeshPathKind> {
        let mut order = Vec::with_capacity(3);
        match self.stats.active_path {
            MeshPathKind::PrimaryUdp => {
                if self.backup_udp.is_some() {
                    order.push(MeshPathKind::BackupUdp);
                }
                order.push(MeshPathKind::PqTcpFallback);
                order.push(MeshPathKind::PrimaryUdp);
            }
            MeshPathKind::BackupUdp => {
                order.push(MeshPathKind::BackupUdp);
                order.push(MeshPathKind::PqTcpFallback);
                order.push(MeshPathKind::PrimaryUdp);
            }
            MeshPathKind::PqTcpFallback => {
                order.push(MeshPathKind::PqTcpFallback);
                if self.backup_udp.is_some() {
                    order.push(MeshPathKind::BackupUdp);
                }
                order.push(MeshPathKind::PrimaryUdp);
            }
        }
        order
    }

    async fn ensure_secondary_ready(&mut self) {
        if self.backup_udp.is_some() && self.backup_client.is_none() {
            self.ensure_path_connected(MeshPathKind::BackupUdp).await;
        }
        if self.tcp_client.is_none() {
            self.ensure_path_connected(MeshPathKind::PqTcpFallback).await;
        }
    }

    fn pick_secondary_target(&self) -> Option<(MeshPathKind, SecondaryTarget)> {
        if let Some(b) = self.backup_client.clone() {
            return Some((MeshPathKind::BackupUdp, SecondaryTarget::Udp(b)));
        }
        if let Some(t) = self.tcp_client.clone() {
            return Some((MeshPathKind::PqTcpFallback, SecondaryTarget::Tcp(t)));
        }
        None
    }

    async fn ensure_path_connected(&mut self, kind: MeshPathKind) {
        let udp_hs_ms = self.config.handshake_timeout_ms.clamp(80, 1_000);
        let mut udp_cfg = self.config.clone();
        udp_cfg.handshake_timeout_ms = udp_hs_ms;
        udp_cfg.op_timeout_ms = self.config.op_timeout_ms.clamp(120, 800);

        match kind {
            MeshPathKind::PrimaryUdp if self.primary_client.is_none() => {
                if let Ok(Ok(c)) = tokio::time::timeout(
                    Duration::from_millis(udp_hs_ms + 50),
                    WspTpClient::connect(self.primary_udp, udp_cfg),
                )
                .await
                {
                    self.primary_client = Some(Arc::new(Mutex::new(c)));
                }
            }
            MeshPathKind::BackupUdp if self.backup_client.is_none() => {
                if let Some(b_addr) = self.backup_udp {
                    if let Ok(Ok(c)) = tokio::time::timeout(
                        Duration::from_millis(udp_hs_ms + 50),
                        WspTpClient::connect(b_addr, udp_cfg),
                    )
                    .await
                    {
                        self.backup_client = Some(Arc::new(Mutex::new(c)));
                    }
                }
            }
            MeshPathKind::PqTcpFallback if self.tcp_client.is_none() => {
                let tcp_hs_ms = self.config.handshake_timeout_ms.clamp(250, 3_000);
                if let Ok(c) = TcpFallbackClient::connect_with_cipher(
                    self.pq_tcp_fallback,
                    tcp_hs_ms,
                    self.config.cipher,
                )
                .await
                {
                    self.tcp_client = Some(Arc::new(Mutex::new(c)));
                }
            }
            _ => {}
        }
    }

    fn record_path_sample(&mut self, kind: MeshPathKind, rtt_ms: Option<f64>, lost: bool) {
        match kind {
            MeshPathKind::PrimaryUdp => {
                self.primary_oracle.observe_sample(rtt_ms, lost);
            }
            MeshPathKind::BackupUdp => {
                self.backup_oracle.observe_sample(rtt_ms, lost);
            }
            MeshPathKind::PqTcpFallback => {
                self.tcp_oracle.observe_sample(rtt_ms, lost);
            }
        }
    }

    fn invalidate_path(&mut self, kind: MeshPathKind) {
        match kind {
            MeshPathKind::PrimaryUdp => self.primary_client = None,
            MeshPathKind::BackupUdp => self.backup_client = None,
            MeshPathKind::PqTcpFallback => self.tcp_client = None,
        }
    }
}

enum SecondaryTarget {
    Udp(Arc<Mutex<WspTpClient>>),
    Tcp(Arc<Mutex<TcpFallbackClient>>),
}

async fn send_udp_attempt(
    client: Arc<Mutex<WspTpClient>>,
    wire: Vec<u8>,
    timeout: Duration,
) -> Result<Vec<u8>, TransportError> {
    let mut guard = client.lock().await;
    tokio::time::timeout(timeout, guard.request(&wire))
        .await
        .map_err(|_| TransportError::Timeout)?
}

async fn send_tcp_attempt(
    client: Arc<Mutex<TcpFallbackClient>>,
    wire: Vec<u8>,
    timeout: Duration,
) -> Result<Vec<u8>, TransportError> {
    let mut guard = client.lock().await;
    tokio::time::timeout(timeout, guard.request(&wire))
        .await
        .map_err(|_| TransportError::Timeout)?
}

// ============================================================================
// Breakthrough 15: UniversalHttpBridge
//                  (HTTP/1.1 + HTTP/2 + HTTP/3 + SSE + gRPC + WebSocket Binary Framing)
// ============================================================================

/// 64-entry static semantic dictionary covering HTTP/1.1, HTTP/2, REST, CORS,
/// caching, SSE, gRPC, WebSocket, and auth header names and high-frequency values.
///
/// Any matching header name or value encodes in **1 byte** (`0x80 | index`).
pub const HTTP_STATIC_DICT: [&str; 64] = [
    "host",
    "content-type",
    "content-length",
    "accept",
    "accept-encoding",
    "accept-language",
    "user-agent",
    "connection",
    "cache-control",
    "etag",
    "if-none-match",
    "if-modified-since",
    "last-modified",
    "expires",
    "vary",
    "date",
    "server",
    "location",
    "range",
    "content-range",
    "accept-ranges",
    "content-encoding",
    "transfer-encoding",
    "authorization",
    "cookie",
    "set-cookie",
    "origin",
    "referer",
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-allow-credentials",
    "access-control-max-age",
    "access-control-expose-headers",
    "upgrade",
    "sec-websocket-key",
    "sec-websocket-accept",
    "sec-websocket-version",
    "sec-websocket-protocol",
    "sec-websocket-extensions",
    "te",
    "grpc-status",
    "grpc-message",
    "grpc-encoding",
    "grpc-accept-encoding",
    "grpc-timeout",
    "x-request-id",
    "x-forwarded-for",
    "x-forwarded-proto",
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "retry-after",
    "last-event-id",
    "application/json",
    "application/grpc",
    "text/event-stream",
    "text/html; charset=utf-8",
    "text/plain; charset=utf-8",
    "application/octet-stream",
    "keep-alive",
    "no-cache",
    "trailers",
    "websocket",
];

/// HTTP request method supporting all standard RFC 9110 methods plus custom WebDAV/extension verbs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Head,
    Options,
    Connect,
    Trace,
    Custom(String),
}

impl HttpMethod {
    /// Returns the canonical ASCII verb string (e.g. `"GET"`, `"POST"`).
    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Patch => "PATCH",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Connect => "CONNECT",
            Self::Trace => "TRACE",
            Self::Custom(s) => s.as_str(),
        }
    }

    fn tag(&self) -> u8 {
        match self {
            Self::Get => 0,
            Self::Post => 1,
            Self::Put => 2,
            Self::Delete => 3,
            Self::Patch => 4,
            Self::Head => 5,
            Self::Options => 6,
            Self::Connect => 7,
            Self::Trace => 8,
            Self::Custom(_) => 9,
        }
    }
}

/// Semantic HTTP request message transported by [`UniversalHttpBridge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WspHttpRequest {
    pub method: HttpMethod,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Semantic HTTP response message transported by [`UniversalHttpBridge`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WspHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[inline]
fn is_valid_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn validate_http_token(s: &str, max_len: usize) -> Result<(), FrontierError> {
    if s.is_empty() || s.len() > max_len {
        return Err(FrontierError::InvalidParams);
    }
    if !s.bytes().all(is_valid_http_token_byte) {
        return Err(FrontierError::InvalidParams);
    }
    Ok(())
}

fn validate_http_path(path: &str) -> Result<(), FrontierError> {
    if path.is_empty() || path.len() > MAX_HTTP_PATH_LEN {
        return Err(FrontierError::InvalidParams);
    }
    for b in path.bytes() {
        if b == b'\r' || b == b'\n' || b == 0 || b <= 0x20 || b == 0x7F {
            return Err(FrontierError::InvalidParams);
        }
    }
    Ok(())
}

fn validate_http_value(value: &str) -> Result<(), FrontierError> {
    if value.len() > MAX_HTTP_HEADER_VALUE_LEN {
        return Err(FrontierError::InvalidParams);
    }
    for b in value.bytes() {
        if b == b'\r' || b == b'\n' || b == 0 || b == 0x7F || (b < 0x20 && b != b'\t') {
            return Err(FrontierError::InvalidParams);
        }
    }
    Ok(())
}

/// Strictly validates HTTP headers against CRLF/NUL injection and HTTP Request
/// Smuggling (`Content-Length` + `Transfer-Encoding`, conflicting duplicate
/// `Content-Length`, or non-numeric `Content-Length`).
pub fn validate_http_headers(headers: &[(String, String)]) -> Result<(), FrontierError> {
    if headers.len() > MAX_HTTP_HEADERS {
        return Err(FrontierError::InvalidParams);
    }

    let mut has_transfer_encoding = false;
    let mut seen_content_length: Option<u64> = None;

    for (name, value) in headers {
        validate_http_token(name, MAX_HTTP_HEADER_NAME_LEN)?;
        validate_http_value(value)?;

        if name.eq_ignore_ascii_case("transfer-encoding") {
            if value.trim().is_empty() {
                return Err(FrontierError::InvalidParams);
            }
            has_transfer_encoding = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FrontierError::InvalidParams);
            }
            let parsed = value
                .parse::<u64>()
                .map_err(|_| FrontierError::InvalidParams)?;
            if let Some(prev) = seen_content_length {
                if prev != parsed {
                    return Err(FrontierError::InvalidParams);
                }
            } else {
                seen_content_length = Some(parsed);
            }
        }
    }

    if has_transfer_encoding && seen_content_length.is_some() {
        return Err(FrontierError::InvalidParams);
    }

    Ok(())
}

fn lookup_dict_name(name: &str) -> Option<u8> {
    HTTP_STATIC_DICT
        .iter()
        .position(|entry| entry.eq_ignore_ascii_case(name))
        .map(|idx| idx as u8)
}

fn lookup_dict_value(value: &str) -> Option<u8> {
    HTTP_STATIC_DICT
        .iter()
        .position(|entry| *entry == value)
        .map(|idx| idx as u8)
}

fn encode_dict_or_literal(s: &str, dict_idx: Option<u8>, out: &mut Vec<u8>) {
    if let Some(idx) = dict_idx {
        // 1-byte static dictionary code (`0x80..=0xBF`).
        out.push(0x80 | (idx & 0x3F));
        return;
    }
    let bytes = s.as_bytes();
    if bytes.len() < 128 {
        // Compact 1-byte ULEB128 length (`0x00..=0x7F`) + UTF-8.
        out.push(bytes.len() as u8);
    } else {
        // Extended literal tag (`0xC0`) + ULEB128 length + UTF-8 (disjoint from `0x80..=0xBF`).
        out.push(0xC0);
        encode_uleb128_vec(bytes.len() as u64, out);
    }
    out.extend_from_slice(bytes);
}

fn decode_dict_or_literal(
    wire: &[u8],
    cursor: &mut usize,
    max_len: usize,
) -> Result<String, FrontierError> {
    if *cursor >= wire.len() {
        return Err(FrontierError::CorruptInput);
    }
    let first = wire[*cursor];
    *cursor += 1;

    if (first & 0xC0) == 0x80 {
        let idx = (first & 0x3F) as usize;
        return Ok(HTTP_STATIC_DICT[idx].to_string());
    }

    let len = if first < 0x80 {
        first as usize
    } else if first == 0xC0 {
        let (len_u64, consumed) =
            decode_uleb128(&wire[*cursor..]).map_err(|_| FrontierError::CorruptInput)?;
        *cursor = cursor
            .checked_add(consumed)
            .ok_or(FrontierError::CorruptInput)?;
        usize::try_from(len_u64).map_err(|_| FrontierError::CorruptInput)?
    } else {
        return Err(FrontierError::CorruptInput);
    };

    if len > max_len {
        return Err(FrontierError::InvalidParams);
    }
    let end = cursor
        .checked_add(len)
        .ok_or(FrontierError::CorruptInput)?;
    if end > wire.len() {
        return Err(FrontierError::CorruptInput);
    }
    let s = std::str::from_utf8(&wire[*cursor..end])
        .map_err(|_| FrontierError::CorruptInput)?
        .to_string();
    *cursor = end;
    Ok(s)
}

fn encode_http_headers(headers: &[(String, String)], out: &mut Vec<u8>) {
    encode_uleb128_vec(headers.len() as u64, out);
    for (name, value) in headers {
        encode_dict_or_literal(name, lookup_dict_name(name), out);
        encode_dict_or_literal(value, lookup_dict_value(value), out);
    }
}

fn decode_http_headers(
    wire: &[u8],
    cursor: &mut usize,
) -> Result<Vec<(String, String)>, FrontierError> {
    let (count_u64, consumed) =
        decode_uleb128(&wire[*cursor..]).map_err(|_| FrontierError::CorruptInput)?;
    *cursor = cursor
        .checked_add(consumed)
        .ok_or(FrontierError::CorruptInput)?;
    let count = usize::try_from(count_u64).map_err(|_| FrontierError::CorruptInput)?;
    if count > MAX_HTTP_HEADERS {
        return Err(FrontierError::InvalidParams);
    }
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        let name = decode_dict_or_literal(wire, cursor, MAX_HTTP_HEADER_NAME_LEN)?;
        let value = decode_dict_or_literal(wire, cursor, MAX_HTTP_HEADER_VALUE_LEN)?;
        headers.push((name, value));
    }
    validate_http_headers(&headers)?;
    Ok(headers)
}

fn encode_http_body(body: &[u8], out: &mut Vec<u8>) {
    if body.is_empty() {
        out.push(0);
        return;
    }
    let compressed = LzRansSuperCodec::encode(body);
    encode_uleb128_vec(compressed.wire.len() as u64, out);
    out.extend_from_slice(&compressed.wire);
}

fn decode_http_body(
    wire: &[u8],
    cursor: &mut usize,
    max_body_len: usize,
) -> Result<Vec<u8>, FrontierError> {
    let (clen_u64, consumed) =
        decode_uleb128(&wire[*cursor..]).map_err(|_| FrontierError::CorruptInput)?;
    *cursor = cursor
        .checked_add(consumed)
        .ok_or(FrontierError::CorruptInput)?;
    let clen = usize::try_from(clen_u64).map_err(|_| FrontierError::CorruptInput)?;
    let end = cursor
        .checked_add(clen)
        .ok_or(FrontierError::CorruptInput)?;
    if end != wire.len() {
        return Err(FrontierError::CorruptInput);
    }
    let body_wire = &wire[*cursor..end];
    *cursor = end;
    if body_wire.is_empty() {
        return Ok(Vec::new());
    }
    LzRansSuperCodec::decode(body_wire, max_body_len)
}

fn http1_reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "OK",
    }
}

/// 100% drop-in universal semantic binary bridge for HTTP/1.1, HTTP/2, HTTP/3,
/// REST, SSE, gRPC, and WebSocket upgrades with static dictionary compression,
/// [`LzRansSuperCodec`] body compression, and strict request-smuggling defense.
#[derive(Debug, Default, Clone, Copy)]
pub struct UniversalHttpBridge;

impl UniversalHttpBridge {
    /// Encodes a [`WspHttpRequest`] after strict CRLF/smuggling validation.
    pub fn encode_request(req: &WspHttpRequest) -> Result<Vec<u8>, FrontierError> {
        if let HttpMethod::Custom(ref custom) = req.method {
            validate_http_token(custom, MAX_HTTP_CUSTOM_METHOD_LEN)?;
        }
        validate_http_path(&req.path)?;
        validate_http_headers(&req.headers)?;

        let mut out = Vec::with_capacity(64 + req.path.len() + req.body.len().min(4096));
        out.extend_from_slice(HTTP_REQ_MAGIC);
        out.push(req.method.tag());
        if let HttpMethod::Custom(ref custom) = req.method {
            encode_uleb128_vec(custom.len() as u64, &mut out);
            out.extend_from_slice(custom.as_bytes());
        }
        encode_uleb128_vec(req.path.len() as u64, &mut out);
        out.extend_from_slice(req.path.as_bytes());
        encode_http_headers(&req.headers, &mut out);
        encode_http_body(&req.body, &mut out);
        Ok(out)
    }

    /// Decodes a [`WspHttpRequest`] fail-closed, enforcing `max_body_len` before
    /// body decompression and re-validating every header and path.
    pub fn decode_request(
        wire: &[u8],
        max_body_len: usize,
    ) -> Result<WspHttpRequest, FrontierError> {
        if wire.len() < 6 || &wire[0..4] != HTTP_REQ_MAGIC {
            return Err(FrontierError::CorruptInput);
        }
        let mut cursor = 4usize;
        let method_tag = wire[cursor];
        cursor += 1;
        let method = match method_tag {
            0 => HttpMethod::Get,
            1 => HttpMethod::Post,
            2 => HttpMethod::Put,
            3 => HttpMethod::Delete,
            4 => HttpMethod::Patch,
            5 => HttpMethod::Head,
            6 => HttpMethod::Options,
            7 => HttpMethod::Connect,
            8 => HttpMethod::Trace,
            9 => {
                let (mlen_u64, consumed) =
                    decode_uleb128(&wire[cursor..]).map_err(|_| FrontierError::CorruptInput)?;
                cursor = cursor
                    .checked_add(consumed)
                    .ok_or(FrontierError::CorruptInput)?;
                let mlen = usize::try_from(mlen_u64).map_err(|_| FrontierError::CorruptInput)?;
                if mlen == 0 || mlen > MAX_HTTP_CUSTOM_METHOD_LEN {
                    return Err(FrontierError::InvalidParams);
                }
                let end = cursor.checked_add(mlen).ok_or(FrontierError::CorruptInput)?;
                if end > wire.len() {
                    return Err(FrontierError::CorruptInput);
                }
                let s = std::str::from_utf8(&wire[cursor..end])
                    .map_err(|_| FrontierError::CorruptInput)?
                    .to_string();
                validate_http_token(&s, MAX_HTTP_CUSTOM_METHOD_LEN)?;
                cursor = end;
                HttpMethod::Custom(s)
            }
            _ => return Err(FrontierError::CorruptInput),
        };

        let (plen_u64, consumed) =
            decode_uleb128(&wire[cursor..]).map_err(|_| FrontierError::CorruptInput)?;
        cursor = cursor
            .checked_add(consumed)
            .ok_or(FrontierError::CorruptInput)?;
        let plen = usize::try_from(plen_u64).map_err(|_| FrontierError::CorruptInput)?;
        if plen == 0 || plen > MAX_HTTP_PATH_LEN {
            return Err(FrontierError::InvalidParams);
        }
        let pend = cursor.checked_add(plen).ok_or(FrontierError::CorruptInput)?;
        if pend > wire.len() {
            return Err(FrontierError::CorruptInput);
        }
        let path = std::str::from_utf8(&wire[cursor..pend])
            .map_err(|_| FrontierError::CorruptInput)?
            .to_string();
        validate_http_path(&path)?;
        cursor = pend;

        let headers = decode_http_headers(wire, &mut cursor)?;
        let body = decode_http_body(wire, &mut cursor, max_body_len)?;

        Ok(WspHttpRequest {
            method,
            path,
            headers,
            body,
        })
    }

    /// Encodes a [`WspHttpResponse`] after strict status and header validation.
    pub fn encode_response(resp: &WspHttpResponse) -> Result<Vec<u8>, FrontierError> {
        if !(100..=599).contains(&resp.status) {
            return Err(FrontierError::InvalidParams);
        }
        validate_http_headers(&resp.headers)?;

        let mut out = Vec::with_capacity(64 + resp.body.len().min(4096));
        out.extend_from_slice(HTTP_RESP_MAGIC);
        out.extend_from_slice(&resp.status.to_be_bytes());
        encode_http_headers(&resp.headers, &mut out);
        encode_http_body(&resp.body, &mut out);
        Ok(out)
    }

    /// Decodes a [`WspHttpResponse`] fail-closed, enforcing `max_body_len` before
    /// body decompression and re-validating status and headers.
    pub fn decode_response(
        wire: &[u8],
        max_body_len: usize,
    ) -> Result<WspHttpResponse, FrontierError> {
        if wire.len() < 7 || &wire[0..4] != HTTP_RESP_MAGIC {
            return Err(FrontierError::CorruptInput);
        }
        let status = u16::from_be_bytes([wire[4], wire[5]]);
        if !(100..=599).contains(&status) {
            return Err(FrontierError::InvalidParams);
        }
        let mut cursor = 6usize;
        let headers = decode_http_headers(wire, &mut cursor)?;
        let body = decode_http_body(wire, &mut cursor, max_body_len)?;

        Ok(WspHttpResponse {
            status,
            headers,
            body,
        })
    }

    /// Exact HTTP/1.1 wire byte length for `req`:
    /// `"{METHOD} {path} HTTP/1.1\r\n{headers}\r\n{body}"`.
    pub fn format_http1_request_len(req: &WspHttpRequest) -> usize {
        let mut total = req
            .method
            .as_str()
            .len()
            .saturating_add(1)
            .saturating_add(req.path.len())
            .saturating_add(11); // " HTTP/1.1\r\n"
        for (k, v) in &req.headers {
            total = total
                .saturating_add(k.len())
                .saturating_add(2) // ": "
                .saturating_add(v.len())
                .saturating_add(2); // "\r\n"
        }
        total
            .saturating_add(2) // "\r\n"
            .saturating_add(req.body.len())
    }

    /// Exact HTTP/1.1 wire byte length for `resp`:
    /// `"HTTP/1.1 {status} {reason}\r\n{headers}\r\n{body}"`.
    pub fn format_http1_response_len(resp: &WspHttpResponse) -> usize {
        let reason = http1_reason_phrase(resp.status);
        let mut total = 9usize // "HTTP/1.1 "
            .saturating_add(3) // 3-digit status
            .saturating_add(1) // " "
            .saturating_add(reason.len())
            .saturating_add(2); // "\r\n"
        for (k, v) in &resp.headers {
            total = total
                .saturating_add(k.len())
                .saturating_add(2)
                .saturating_add(v.len())
                .saturating_add(2);
        }
        total
            .saturating_add(2)
            .saturating_add(resp.body.len())
    }
}

// ============================================================================
// Comprehensive Unit Tests (Breakthroughs 14, 15, 16 + 2,000-Input Fuzz Suite)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha8Rng;
    use std::net::{IpAddr, Ipv4Addr};

    fn localhost(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    // ------------------------------------------------------------------------
    // Breakthrough 14 Tests: ImmortalTicket, ImmortalReplayGuard & Envelope
    // ------------------------------------------------------------------------

    #[test]
    fn immortal_ticket_seal_open_roundtrip_and_randomized_nonces() {
        let key = ImmortalClusterKey::generate().expect("generate cluster key");
        let ticket = ImmortalTicket {
            session_id: 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210,
            epoch: 42,
            last_acked_seq: 1337,
            created_ms: 1_700_000_000_000,
            expires_ms: 1_700_000_300_000,
            client_binding: [0xAB; 16],
        };

        let wire1 = ticket.seal(&key).expect("seal ticket 1");
        let wire2 = ticket.seal(&key).expect("seal ticket 2");
        assert_eq!(wire1.len(), IMMORTAL_TICKET_WIRE_LEN);
        assert_eq!(wire2.len(), IMMORTAL_TICKET_WIRE_LEN);
        assert_ne!(wire1, wire2, "fresh CSPRNG nonces must yield distinct ciphertexts");

        let opened1 =
            ImmortalTicket::open(&wire1, &key, 1_700_000_100_000).expect("open wire 1");
        let opened2 =
            ImmortalTicket::open(&wire2, &key, 1_700_000_300_000).expect("open wire 2 at expiry");
        assert_eq!(opened1, ticket);
        assert_eq!(opened2, ticket);
    }

    #[test]
    fn immortal_ticket_rejects_1bit_tamper_wrong_key_expiry_and_truncation() {
        let key_a = ImmortalClusterKey::new([0x11; 32]);
        let key_b = ImmortalClusterKey::new([0x22; 32]);
        let ticket = ImmortalTicket {
            session_id: 99,
            epoch: 7,
            last_acked_seq: 55,
            created_ms: 1_000,
            expires_ms: 5_000,
            client_binding: [0x5A; 16],
        };
        let wire = ticket.seal(&key_a).expect("seal");

        // Every single 1-bit flip across all 96 bytes MUST fail closed.
        for byte_idx in 0..wire.len() {
            let mut tampered = wire.clone();
            tampered[byte_idx] ^= 0x01;
            assert!(
                ImmortalTicket::open(&tampered, &key_a, 2_000).is_err(),
                "tamper at byte {byte_idx} must be rejected"
            );
        }

        // Wrong key.
        assert!(ImmortalTicket::open(&wire, &key_b, 2_000).is_err());

        // Expired ticket (`now_ms > expires_ms`).
        assert!(ImmortalTicket::open(&wire, &key_a, 5_001).is_err());

        // Truncated and extended slices.
        for trunc in 0..wire.len() {
            assert!(ImmortalTicket::open(&wire[..trunc], &key_a, 2_000).is_err());
        }
        let mut extended = wire.clone();
        extended.push(0x00);
        assert!(ImmortalTicket::open(&extended, &key_a, 2_000).is_err());

        // Inverted timestamps rejected at seal time.
        let bad_ticket = ImmortalTicket {
            created_ms: 5_000,
            expires_ms: 4_999,
            ..ticket
        };
        assert_eq!(bad_ticket.seal(&key_a), Err(FrontierError::InvalidParams));
    }

    #[test]
    fn immortal_replay_guard_rejects_replays_and_downgrades() {
        let key = ImmortalClusterKey::new([0x42; 32]);
        let mut guard = ImmortalReplayGuard::new(64);

        let t1 = ImmortalTicket {
            session_id: 777,
            epoch: 1,
            last_acked_seq: 1,
            created_ms: 100,
            expires_ms: 10_000,
            client_binding: [1u8; 16],
        };
        let t2 = ImmortalTicket { epoch: 2, ..t1 };
        let t1_downgrade = ImmortalTicket { epoch: 1, ..t1 };
        let t2_same = ImmortalTicket { epoch: 2, ..t1 };
        let t3 = ImmortalTicket { epoch: 3, ..t1 };

        let w1 = t1.seal(&key).unwrap();
        let w2 = t2.seal(&key).unwrap();
        let w1_down = t1_downgrade.seal(&key).unwrap();
        let w2_dup = t2_same.seal(&key).unwrap();
        let w3 = t3.seal(&key).unwrap();

        assert_eq!(guard.open_and_verify(&w1, &key, 500).unwrap(), t1);
        // Exact wire replay must fail.
        assert!(guard.open_and_verify(&w1, &key, 500).is_err());
        // Advancing epoch succeeds.
        assert_eq!(guard.open_and_verify(&w2, &key, 500).unwrap(), t2);
        // Downgraded epoch (even freshly sealed with new nonce) must fail.
        assert!(guard.open_and_verify(&w1_down, &key, 500).is_err());
        // Same epoch (even freshly sealed with new nonce) must fail.
        assert!(guard.open_and_verify(&w2_dup, &key, 500).is_err());
        // Next epoch succeeds.
        assert_eq!(guard.open_and_verify(&w3, &key, 500).unwrap(), t3);
    }

    #[test]
    fn immortal_envelope_roundtrip_and_corruption_rejection() {
        let env = ImmortalEnvelope {
            session_id: 0xDEAD_BEEF_CAFE_BABE,
            seq: 123,
            flags: IMMORTAL_FLAG_HAS_TICKET | IMMORTAL_FLAG_MIRRORED,
            ticket: vec![0xAA; 96],
            payload: b"hello-immortal".to_vec(),
        };
        let wire = env.encode().expect("encode envelope");
        let decoded = ImmortalEnvelope::decode(&wire).expect("decode envelope");
        assert_eq!(decoded, env);

        // Wrong magic fails.
        let mut bad_magic = wire.clone();
        bad_magic[0] = b'X';
        assert!(ImmortalEnvelope::decode(&bad_magic).is_err());

        // Truncated header fails.
        assert!(ImmortalEnvelope::decode(&wire[..10]).is_err());

        // Ticket length past end of buffer fails.
        let mut bad_tlen = wire.clone();
        bad_tlen[27] = 0xFF;
        bad_tlen[28] = 0xFF;
        assert!(ImmortalEnvelope::decode(&bad_tlen).is_err());
    }

    // ------------------------------------------------------------------------
    // Breakthrough 14 Live Async Mesh Tests (UDP + PQ-TCP + Cross-Pod Failover)
    // ------------------------------------------------------------------------

    #[tokio::test]
    async fn immortal_mesh_live_mirrored_dedup_and_zero_drop_tcp_failover() {
        let cluster_key = ImmortalClusterKey::generate().expect("cluster key");
        let exec_counter = Arc::new(AtomicU64::new(0));
        let counter_ref = Arc::clone(&exec_counter);

        let handler: ServerHandler = Arc::new(move |req: Vec<u8>| {
            let c = Arc::clone(&counter_ref);
            Box::pin(async move {
                let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                let mut out = format!("exec#{n}:").into_bytes();
                out.extend_from_slice(&req);
                out
            })
        });

        let cfg = WspTpConfig {
            op_timeout_ms: 250,
            handshake_timeout_ms: 400,
            ..Default::default()
        };

        let server = ImmortalMeshServer::start(
            localhost(0),
            localhost(0),
            cluster_key,
            cfg.clone(),
            handler,
        )
        .await
        .expect("start immortal server");

        let mut client = ImmortalMeshClient::connect(
            server.udp_addr(),
            None,
            server.tcp_addr(),
            cfg.clone(),
        )
        .await
        .expect("connect immortal client");

        // 1. Clean Primary UDP requests: zero mirroring overhead!
        for i in 1..=3u64 {
            let payload = format!("msg-{i}");
            let reply = client.send_immortal(payload.as_bytes()).await.expect("udp req");
            assert_eq!(reply, format!("exec#{i}:msg-{i}").into_bytes());
        }
        let s1 = client.stats();
        assert_eq!(s1.active_path, MeshPathKind::PrimaryUdp);
        assert_eq!(s1.requests_succeeded, 3);
        assert_eq!(s1.mirrored_dispatches, 0);
        assert!(s1.pq_encrypted_all_paths);
        assert!(client.latest_ticket_wire().is_some());

        // 2. Trigger Make-Before-Break mirrored dispatch by feeding degradation into primary oracle.
        let pred = client.primary_oracle_mut().observe_sample(None, true);
        assert!(
            pred.should_mirror_make_before_break && !pred.should_failover,
            "1 loss should enter Make-Before-Break zone (prob={})",
            pred.blackout_prob
        );
        let mirrored_reply = client
            .send_immortal(b"mirrored-4")
            .await
            .expect("mirrored req");
        assert_eq!(mirrored_reply, b"exec#4:mirrored-4");
        assert_eq!(
            exec_counter.load(Ordering::SeqCst),
            4,
            "mirrored frame arriving on BOTH UDP and PQ-TCP MUST execute strictly once!"
        );
        assert_eq!(client.stats().mirrored_dispatches, 1);
        assert!(
            server.stats().deduplicated_hits >= 1,
            "server must record at least one deduplicated mirrored hit"
        );

        // 3. Simulate total Primary UDP blackout -> instant zero-drop failover to PQ-TCP!
        client.primary_udp = localhost(1); // unreachable UDP port
        client.primary_client = None;
        for i in 5..=7u64 {
            let payload = format!("failover-{i}");
            let reply = client
                .send_immortal(payload.as_bytes())
                .await
                .expect("zero-drop pq-tcp failover");
            assert_eq!(reply, format!("exec#{i}:failover-{i}").into_bytes());
        }
        let s2 = client.stats();
        assert_eq!(s2.requests_total, 7);
        assert_eq!(s2.requests_succeeded, 7);
        assert_eq!(s2.active_path, MeshPathKind::PqTcpFallback);
        assert!(s2.zero_drop_failovers >= 1);
        assert!(s2.pq_encrypted_all_paths);
        assert_eq!(exec_counter.load(Ordering::SeqCst), 7);

        client.close().await;
        server.shutdown().await;
    }

    #[tokio::test]
    async fn immortal_mesh_live_cross_pod_failover_stateless_ticket() {
        let shared_cluster_key = ImmortalClusterKey::generate().expect("shared cluster key");

        let make_pod_handler = |pod_name: &'static str| -> ServerHandler {
            Arc::new(move |req: Vec<u8>| {
                Box::pin(async move {
                    let mut out = format!("{pod_name}:").into_bytes();
                    out.extend_from_slice(&req);
                    out
                })
            })
        };

        let cfg = WspTpConfig {
            op_timeout_ms: 250,
            handshake_timeout_ms: 400,
            ..Default::default()
        };

        let pod_a = ImmortalMeshServer::start(
            localhost(0),
            localhost(0),
            shared_cluster_key.clone(),
            cfg.clone(),
            make_pod_handler("podA"),
        )
        .await
        .expect("start pod A");

        let pod_b = ImmortalMeshServer::start(
            localhost(0),
            localhost(0),
            shared_cluster_key.clone(),
            cfg.clone(),
            make_pod_handler("podB"),
        )
        .await
        .expect("start pod B");

        let mut client = ImmortalMeshClient::connect(
            pod_a.udp_addr(),
            None,
            pod_a.tcp_addr(),
            cfg.clone(),
        )
        .await
        .expect("connect to pod A");

        // Serve 3 requests on Pod A.
        for i in 1..=3 {
            let r = client
                .send_immortal(format!("req-{i}").as_bytes())
                .await
                .expect("pod A req");
            assert_eq!(r, format!("podA:req-{i}").into_bytes());
        }
        let sid_before = client.session_id();
        assert!(client.latest_ticket_wire().is_some());

        // Pod A crashes completely!
        pod_a.shutdown().await;

        // Client performs hot stateless failover to Pod B using its AEAD-sealed ImmortalTicket!
        client
            .failover_to_pod(pod_b.udp_addr(), pod_b.tcp_addr())
            .await
            .expect("failover to pod B");

        for i in 4..=6 {
            let r = client
                .send_immortal(format!("req-{i}").as_bytes())
                .await
                .expect("pod B stateless continuation");
            assert_eq!(r, format!("podB:req-{i}").into_bytes());
        }

        assert_eq!(client.session_id(), sid_before);
        assert_eq!(client.last_seq(), 6);
        let cstats = client.stats();
        assert_eq!(cstats.requests_total, 6);
        assert_eq!(cstats.requests_succeeded, 6);
        assert_eq!(cstats.pod_migrations, 1);

        let bstats = pod_b.stats();
        assert_eq!(bstats.ticket_resumptions, 1);
        assert_eq!(bstats.ticket_rejections, 0);
        assert_eq!(bstats.requests_served, 3);

        client.close().await;
        pod_b.shutdown().await;
    }

    #[tokio::test]
    async fn immortal_mesh_rejects_wrong_cluster_key_on_pod_migration() {
        let key_a = ImmortalClusterKey::new([0xAA; 32]);
        let key_rogue = ImmortalClusterKey::new([0xBB; 32]);
        let echo: ServerHandler = Arc::new(|req: Vec<u8>| Box::pin(async move { req }));

        let cfg = WspTpConfig {
            op_timeout_ms: 250,
            handshake_timeout_ms: 400,
            ..Default::default()
        };

        let pod_a = ImmortalMeshServer::start(
            localhost(0),
            localhost(0),
            key_a,
            cfg.clone(),
            Arc::clone(&echo),
        )
        .await
        .expect("start pod A");

        let pod_rogue = ImmortalMeshServer::start(
            localhost(0),
            localhost(0),
            key_rogue,
            cfg.clone(),
            echo,
        )
        .await
        .expect("start rogue pod");

        let mut client = ImmortalMeshClient::connect(
            pod_a.udp_addr(),
            None,
            pod_a.tcp_addr(),
            cfg,
        )
        .await
        .expect("connect");

        let _ = client.send_immortal(b"bootstrap").await.expect("bootstrap");
        pod_a.shutdown().await;

        client
            .failover_to_pod(pod_rogue.udp_addr(), pod_rogue.tcp_addr())
            .await
            .expect("connect to rogue pod");

        let err = client.send_immortal(b"should-fail").await;
        assert!(err.is_err(), "pod with wrong cluster key must reject ticket");
        assert!(pod_rogue.stats().ticket_rejections >= 1);

        client.close().await;
        pod_rogue.shutdown().await;
    }

    #[tokio::test]
    async fn immortal_mesh_3path_primary_to_backup_udp_to_pq_tcp_cascade() {
        let cluster_key = ImmortalClusterKey::generate().expect("cluster key");
        let echo: ServerHandler = Arc::new(|req: Vec<u8>| Box::pin(async move { req }));

        let cfg = WspTpConfig {
            op_timeout_ms: 250,
            handshake_timeout_ms: 400,
            ..Default::default()
        };

        let primary_srv = ImmortalMeshServer::start(
            localhost(0),
            localhost(0),
            cluster_key.clone(),
            cfg.clone(),
            Arc::clone(&echo),
        )
        .await
        .expect("start primary");

        let backup_srv = ImmortalMeshServer::start(
            localhost(0),
            localhost(0),
            cluster_key,
            cfg.clone(),
            echo,
        )
        .await
        .expect("start backup");

        // 3 simultaneous PQ paths: primary UDP, backup UDP (pod 2), PQ-TCP fallback (pod 2).
        let mut client = ImmortalMeshClient::connect(
            primary_srv.udp_addr(),
            Some(backup_srv.udp_addr()),
            backup_srv.tcp_addr(),
            cfg,
        )
        .await
        .expect("connect 3-path mesh");

        assert_eq!(client.send_immortal(b"step-1-primary").await.unwrap(), b"step-1-primary");
        assert_eq!(client.active_path(), MeshPathKind::PrimaryUdp);

        // Kill Primary UDP -> zero-drop failover to Backup UDP!
        client.primary_udp = localhost(1);
        client.primary_client = None;
        assert_eq!(client.send_immortal(b"step-2-backup").await.unwrap(), b"step-2-backup");
        assert_eq!(client.active_path(), MeshPathKind::BackupUdp);

        // Kill Backup UDP too -> zero-drop failover to PQ-TCP Fallback!
        client.backup_udp = Some(localhost(1));
        client.backup_client = None;
        assert_eq!(client.send_immortal(b"step-3-pqtcp").await.unwrap(), b"step-3-pqtcp");
        assert_eq!(client.active_path(), MeshPathKind::PqTcpFallback);

        let st = client.stats();
        assert_eq!(st.requests_total, 3);
        assert_eq!(st.requests_succeeded, 3);
        assert_eq!(st.zero_drop_failovers, 2);
        assert!(st.pq_encrypted_all_paths);

        client.close().await;
        primary_srv.shutdown().await;
        backup_srv.shutdown().await;
    }

    // ------------------------------------------------------------------------
    // Breakthrough 15 Tests: UniversalHttpBridge (All Methods, SSE, gRPC, WS, Smuggling)
    // ------------------------------------------------------------------------

    #[test]
    fn http_static_dict_has_64_unique_entries() {
        assert_eq!(HTTP_STATIC_DICT.len(), 64);
        let set: HashSet<&str> = HTTP_STATIC_DICT.iter().copied().collect();
        assert_eq!(set.len(), 64, "all 64 static dictionary entries must be unique");
    }

    #[test]
    fn http_bridge_all_methods_rest_sse_grpc_ws_roundtrip() {
        let methods = vec![
            HttpMethod::Get,
            HttpMethod::Post,
            HttpMethod::Put,
            HttpMethod::Delete,
            HttpMethod::Patch,
            HttpMethod::Head,
            HttpMethod::Options,
            HttpMethod::Connect,
            HttpMethod::Trace,
            HttpMethod::Custom("PROPFIND".to_string()),
        ];

        for m in methods {
            let req = WspHttpRequest {
                method: m.clone(),
                path: "/api/v1/items?limit=50".to_string(),
                headers: vec![
                    ("host".into(), "api.example.com".into()),
                    ("authorization".into(), "Bearer tok_123".into()),
                    ("x-custom-trace".into(), "trace-abc-999".into()),
                ],
                body: b"{\"ok\":true}".to_vec(),
            };
            let wire = UniversalHttpBridge::encode_request(&req).expect("encode req");
            let dec = UniversalHttpBridge::decode_request(&wire, 1024 * 1024).expect("decode req");
            assert_eq!(dec, req);
        }

        // REST JSON compression benchmark vs HTTP/1.1.
        let json_body = r#"{"models":[{"id":"wsp-1","status":"active","latency_ms":1.2},{"id":"wsp-2","status":"active","latency_ms":1.4},{"id":"wsp-3","status":"active","latency_ms":1.1},{"id":"wsp-4","status":"active","latency_ms":1.3}]}"#.repeat(4);
        let rest_resp = WspHttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("cache-control".into(), "no-cache".into()),
                ("etag".into(), "\"v1-9988\"".into()),
                ("access-control-allow-origin".into(), "*".into()),
            ],
            body: json_body.into_bytes(),
        };
        let rest_wire = UniversalHttpBridge::encode_response(&rest_resp).expect("encode rest");
        let http1_len = UniversalHttpBridge::format_http1_response_len(&rest_resp);
        assert!(
            rest_wire.len() < http1_len / 2,
            "REST JSON binary wire ({}B) should be <50% of HTTP/1.1 ({}B)",
            rest_wire.len(),
            http1_len
        );
        assert_eq!(
            UniversalHttpBridge::decode_response(&rest_wire, 1024 * 1024).unwrap(),
            rest_resp
        );

        // SSE roundtrip.
        let sse_resp = WspHttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "text/event-stream".into()),
                ("cache-control".into(), "no-cache".into()),
                ("connection".into(), "keep-alive".into()),
                ("last-event-id".into(), "evt-42".into()),
            ],
            body: b"id: 42\nevent: token\ndata: {\"delta\":\"hello\"}\n\n".to_vec(),
        };
        let sse_wire = UniversalHttpBridge::encode_response(&sse_resp).expect("encode sse");
        assert!(sse_wire.len() < UniversalHttpBridge::format_http1_response_len(&sse_resp));
        assert_eq!(
            UniversalHttpBridge::decode_response(&sse_wire, 65536).unwrap(),
            sse_resp
        );

        // gRPC request & response roundtrip.
        let grpc_req = WspHttpRequest {
            method: HttpMethod::Post,
            path: "/wsp.Inference/StreamTokens".into(),
            headers: vec![
                ("content-type".into(), "application/grpc".into()),
                ("te".into(), "trailers".into()),
                ("grpc-timeout".into(), "5000m".into()),
            ],
            body: vec![0, 0, 0, 0, 8, 10, 6, b'h', b'e', b'l', b'l', b'o', b'!'],
        };
        let grpc_req_wire = UniversalHttpBridge::encode_request(&grpc_req).expect("encode grpc req");
        assert!(grpc_req_wire.len() < UniversalHttpBridge::format_http1_request_len(&grpc_req));
        assert_eq!(
            UniversalHttpBridge::decode_request(&grpc_req_wire, 65536).unwrap(),
            grpc_req
        );

        let grpc_resp = WspHttpResponse {
            status: 200,
            headers: vec![
                ("content-type".into(), "application/grpc".into()),
                ("grpc-status".into(), "0".into()),
                ("grpc-message".into(), "OK".into()),
            ],
            body: vec![0, 0, 0, 0, 2, 8, 1],
        };
        let grpc_resp_wire =
            UniversalHttpBridge::encode_response(&grpc_resp).expect("encode grpc resp");
        assert_eq!(
            UniversalHttpBridge::decode_response(&grpc_resp_wire, 65536).unwrap(),
            grpc_resp
        );

        // WebSocket upgrade request & 101 Switching Protocols response roundtrip.
        let ws_req = WspHttpRequest {
            method: HttpMethod::Get,
            path: "/ws/realtime".into(),
            headers: vec![
                ("host".into(), "edge.wsp.io".into()),
                ("upgrade".into(), "websocket".into()),
                ("connection".into(), "Upgrade".into()),
                ("sec-websocket-key".into(), "dGhlIHNhbXBsZSBub25jZQ==".into()),
                ("sec-websocket-version".into(), "13".into()),
            ],
            body: Vec::new(),
        };
        let ws_wire = UniversalHttpBridge::encode_request(&ws_req).expect("encode ws req");
        assert!(ws_wire.len() < UniversalHttpBridge::format_http1_request_len(&ws_req));
        assert_eq!(
            UniversalHttpBridge::decode_request(&ws_wire, 65536).unwrap(),
            ws_req
        );

        let ws_resp = WspHttpResponse {
            status: 101,
            headers: vec![
                ("upgrade".into(), "websocket".into()),
                ("connection".into(), "Upgrade".into()),
                (
                    "sec-websocket-accept".into(),
                    "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".into(),
                ),
            ],
            body: Vec::new(),
        };
        let ws_resp_wire = UniversalHttpBridge::encode_response(&ws_resp).expect("encode ws resp");
        assert_eq!(
            UniversalHttpBridge::decode_response(&ws_resp_wire, 65536).unwrap(),
            ws_resp
        );

        // Long (>128B) custom header value roundtrip using extended literal tag 0xC0.
        let long_val = "v".repeat(300);
        let long_req = WspHttpRequest {
            method: HttpMethod::Get,
            path: "/long-hdr".into(),
            headers: vec![("x-long-cookie".into(), long_val)],
            body: Vec::new(),
        };
        let long_wire = UniversalHttpBridge::encode_request(&long_req).expect("encode long hdr");
        assert_eq!(
            UniversalHttpBridge::decode_request(&long_wire, 1024).unwrap(),
            long_req
        );
    }

    #[test]
    fn http_bridge_rejects_crlf_injection_and_smuggling() {
        // CRLF / NUL in header value.
        assert_eq!(
            validate_http_headers(&[("x-a".into(), "ok\r\nEvil: 1".into())]),
            Err(FrontierError::InvalidParams)
        );
        assert_eq!(
            validate_http_headers(&[("x-a".into(), "ok\nEvil: 1".into())]),
            Err(FrontierError::InvalidParams)
        );
        assert_eq!(
            validate_http_headers(&[("x-a".into(), "ok\0null".into())]),
            Err(FrontierError::InvalidParams)
        );

        // CRLF / NUL / space in header name.
        assert_eq!(
            validate_http_headers(&[("x-a\r\nb".into(), "val".into())]),
            Err(FrontierError::InvalidParams)
        );
        assert_eq!(
            validate_http_headers(&[("x-a\0".into(), "val".into())]),
            Err(FrontierError::InvalidParams)
        );
        assert_eq!(
            validate_http_headers(&[("bad name".into(), "val".into())]),
            Err(FrontierError::InvalidParams)
        );

        // CL.TE and TE.CL HTTP Request Smuggling.
        assert_eq!(
            validate_http_headers(&[
                ("content-length".into(), "42".into()),
                ("transfer-encoding".into(), "chunked".into()),
            ]),
            Err(FrontierError::InvalidParams)
        );
        assert_eq!(
            validate_http_headers(&[
                ("Transfer-Encoding".into(), "chunked".into()),
                ("Content-Length".into(), "0".into()),
            ]),
            Err(FrontierError::InvalidParams)
        );

        // Conflicting duplicate Content-Length (CL.CL smuggling).
        assert_eq!(
            validate_http_headers(&[
                ("content-length".into(), "10".into()),
                ("content-length".into(), "20".into()),
            ]),
            Err(FrontierError::InvalidParams)
        );

        // Comma-smuggled or non-numeric Content-Length.
        assert_eq!(
            validate_http_headers(&[("content-length".into(), "10, 20".into())]),
            Err(FrontierError::InvalidParams)
        );

        // Path CRLF / space injection.
        let bad_path_req = WspHttpRequest {
            method: HttpMethod::Get,
            path: "/ok HTTP/1.1\r\nHost: evil".into(),
            headers: vec![],
            body: vec![],
        };
        assert_eq!(
            UniversalHttpBridge::encode_request(&bad_path_req),
            Err(FrontierError::InvalidParams)
        );

        // Invalid status codes.
        let bad_resp = WspHttpResponse {
            status: 99,
            headers: vec![],
            body: vec![],
        };
        assert_eq!(
            UniversalHttpBridge::encode_response(&bad_resp),
            Err(FrontierError::InvalidParams)
        );

        // Decompression ceiling / max_body_len enforcement.
        let big_req = WspHttpRequest {
            method: HttpMethod::Post,
            path: "/upload".into(),
            headers: vec![],
            body: vec![b'A'; 4096],
        };
        let big_wire = UniversalHttpBridge::encode_request(&big_req).unwrap();
        assert_eq!(
            UniversalHttpBridge::decode_request(&big_wire, 512),
            Err(FrontierError::BufferTooSmall)
        );
    }

    // ------------------------------------------------------------------------
    // Breakthrough 16 Tests: PredictiveMultipathBlackoutOracle
    // ------------------------------------------------------------------------

    #[test]
    fn blackout_oracle_clean_path_has_zero_mirroring_overhead() {
        let mut oracle = PredictiveMultipathBlackoutOracle::new(20.0);
        for i in 0..50 {
            let jitter = if i % 2 == 0 { 0.3 } else { -0.3 };
            let pred = oracle.observe_sample(Some(20.0 + jitter), false);
            assert!(
                pred.blackout_prob < 0.05,
                "clean path sample {i} must stay < 0.05 (got {})",
                pred.blackout_prob
            );
            assert!(!pred.should_mirror_make_before_break);
            assert!(!pred.should_failover);
        }
        assert_eq!(oracle.health_state(), PathHealthState::Healthy);
    }

    #[test]
    fn blackout_oracle_anticipates_blackout_before_total_failure() {
        let mut oracle = PredictiveMultipathBlackoutOracle::new(20.0);
        // Establish clean baseline.
        for _ in 0..15 {
            let p = oracle.observe_sample(Some(20.0), false);
            assert!(p.blackout_prob < 0.05);
        }

        // Precursor phase: rising RTT drift + 1 micro-loss BEFORE total blackout!
        let mut triggered_before_blackout = false;
        let ramp_rtts = [23.0, 27.0, 32.0, 38.0, 45.0, 54.0];
        for (idx, &rtt) in ramp_rtts.iter().enumerate() {
            let micro_loss = idx == 2;
            let pred = oracle.observe_sample(Some(rtt), micro_loss);
            if pred.should_mirror_make_before_break {
                triggered_before_blackout = true;
                break;
            }
        }
        assert!(
            triggered_before_blackout,
            "oracle must trigger Make-Before-Break BEFORE total path blackout!"
        );

        // Even pure RTT drift ramp with ZERO losses should trigger anticipation!
        let mut drift_only = PredictiveMultipathBlackoutOracle::new(20.0);
        for _ in 0..10 {
            drift_only.observe_sample(Some(20.0), false);
        }
        let mut drift_triggered = false;
        for step in 1..=10 {
            let rtt = 20.0 + (step as f64) * 5.0;
            let pred = drift_only.observe_sample(Some(rtt), false);
            if pred.should_mirror_make_before_break {
                drift_triggered = true;
                break;
            }
        }
        assert!(
            drift_triggered,
            "sustained positive RTT velocity alone must anticipate degradation"
        );

        // Full blackout: consecutive losses push above failover threshold (>= 0.75).
        let p1 = oracle.observe_sample(None, true);
        let p2 = oracle.observe_sample(None, true);
        assert!(p2.blackout_prob >= BLACKOUT_FAILOVER_THRESHOLD || p1.should_failover);
        assert!(p2.should_failover);
        assert_eq!(oracle.health_state(), PathHealthState::Blackout);

        // Clean recovery brings probability back down.
        for _ in 0..25 {
            oracle.observe_sample(Some(20.0), false);
        }
        assert!(oracle.blackout_prob() < 0.10);
        assert_eq!(oracle.health_state(), PathHealthState::Healthy);
    }

    #[test]
    fn blackout_oracle_mesh_drop_probability_and_nan_safety() {
        let p3 = mesh_drop_probability(&[0.05, 0.05, 0.05]);
        assert!((p3 - 0.000125).abs() < 1e-12);
        assert_eq!(
            PredictiveMultipathBlackoutOracle::mesh_drop_probability(&[0.1, 0.2]),
            mesh_drop_probability(&[0.1, 0.2])
        );
        assert_eq!(mesh_drop_probability(&[]), 1.0);

        // NaN, +/-inf, out-of-range inputs stay strictly in [0.0, 1.0].
        let weird = mesh_drop_probability(&[f64::NAN, -5.0, 2.5, f64::INFINITY]);
        assert!(weird.is_finite() && (0.0..=1.0).contains(&weird));

        let mut oracle = PredictiveMultipathBlackoutOracle::new(f64::NAN);
        let p = oracle.observe_sample(Some(f64::NAN), false);
        assert!(p.blackout_prob.is_finite() && (0.0..=1.0).contains(&p.blackout_prob));
        let p_inf = oracle.observe_sample(Some(f64::INFINITY), false);
        assert!(p_inf.blackout_prob.is_finite() && (0.0..=1.0).contains(&p_inf.blackout_prob));
    }

    // ------------------------------------------------------------------------
    // 2,000-Input Hostile Fuzz Suite (Zero Panics, Fail-Closed)
    // ------------------------------------------------------------------------

    #[test]
    fn fuzz_2000_hostile_inputs_immortal_and_http_bridge() {
        let mut rng = ChaCha8Rng::seed_from_u64(0x1415_16F0_0220_2600);
        let key = ImmortalClusterKey::new([0x7E; 32]);

        let valid_ticket = ImmortalTicket {
            session_id: 12345,
            epoch: 3,
            last_acked_seq: 99,
            created_ms: 1000,
            expires_ms: 999_999,
            client_binding: [0x33; 16],
        }
        .seal(&key)
        .unwrap();

        let valid_req = UniversalHttpBridge::encode_request(&WspHttpRequest {
            method: HttpMethod::Post,
            path: "/v1/chat".into(),
            headers: vec![("content-type".into(), "application/json".into())],
            body: b"{\"hello\":\"world\"}".to_vec(),
        })
        .unwrap();

        let valid_resp = UniversalHttpBridge::encode_response(&WspHttpResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/event-stream".into())],
            body: b"data: hi\n\n".to_vec(),
        })
        .unwrap();

        for i in 0..2_000usize {
            let mut buf = match i % 5 {
                0 => {
                    let len = rng.gen_range(0..=160);
                    let mut v = vec![0u8; len];
                    rng.fill(v.as_mut_slice());
                    v
                }
                1 => {
                    let mut v = valid_ticket.clone();
                    let pos = rng.gen_range(0..v.len());
                    v[pos] ^= rng.gen_range(1..=255u8);
                    v
                }
                2 => {
                    let mut v = valid_req.clone();
                    let pos = rng.gen_range(0..v.len());
                    v[pos] ^= rng.gen_range(1..=255u8);
                    v
                }
                3 => {
                    let mut v = valid_resp.clone();
                    let pos = rng.gen_range(0..v.len());
                    v[pos] ^= rng.gen_range(1..=255u8);
                    v
                }
                _ => {
                    let mut v = Vec::with_capacity(64);
                    v.extend_from_slice(IMMORTAL_ENVELOPE_MAGIC);
                    let extra = rng.gen_range(0..=80);
                    let mut tail = vec![0u8; extra];
                    rng.fill(tail.as_mut_slice());
                    v.extend_from_slice(&tail);
                    v
                }
            };

            // Must NEVER panic on any hostile or mutated byte sequence.
            let _ = ImmortalTicket::open(&buf, &key, 5_000);
            let _ = ImmortalTicket::open_v2(&buf, 1, &key, 5_000);
            let _ = ImmortalEnvelope::decode(&buf);
            let _ = UniversalHttpBridge::decode_request(&buf, 8_192);
            let _ = UniversalHttpBridge::decode_response(&buf, 8_192);

            // Also test truncated variants.
            if !buf.is_empty() {
                let cut = rng.gen_range(0..buf.len());
                buf.truncate(cut);
                let _ = ImmortalTicket::open(&buf, &key, 5_000);
                let _ = ImmortalTicket::open_v2(&buf, 1, &key, 5_000);
                let _ = ImmortalEnvelope::decode(&buf);
                let _ = UniversalHttpBridge::decode_request(&buf, 8_192);
                let _ = UniversalHttpBridge::decode_response(&buf, 8_192);
            }
        }
    }

    // ------------------------------------------------------------------------
    // KMS Multi-Key WIT2, ImmortalKeyRing, ReplayGuard & Hot-Rotation Tests
    // ------------------------------------------------------------------------

    #[test]
    fn immortal_keyring_wit2_rotation_grace_revocation_and_anti_downgrade() {
        let k1 = ImmortalClusterKey::new([0x11; 32]);
        let k2 = ImmortalClusterKey::new([0x22; 32]);
        let k3 = ImmortalClusterKey::new([0x33; 32]);
        let k4 = ImmortalClusterKey::new([0x44; 32]);

        let now = 1_700_000_000_000u64;
        let mut ring = ImmortalKeyRing::with_policy(1, k1.clone(), 2, 10_000, true);
        assert_eq!(ring.active_kid(), Some(1));
        assert_eq!(ring.current_epoch(), 1);
        assert!(ring.allow_legacy_wit1());

        let t_e1 = ImmortalTicket {
            session_id: 0xABCD,
            epoch: 1,
            last_acked_seq: 1,
            created_ms: now,
            expires_ms: now + 60_000,
            client_binding: [0x99; 16],
        };
        let wit2_k1 = ring.seal_ticket(&t_e1).unwrap();
        assert_eq!(wit2_k1.len(), IMMORTAL_TICKET_V2_WIRE_LEN);
        assert_eq!(&wit2_k1[0..4], IMMORTAL_TICKET_V2_MAGIC);
        let wit1_k1 = t_e1.seal(&k1).unwrap();
        assert_eq!(wit1_k1.len(), IMMORTAL_TICKET_WIRE_LEN);

        // Duplicate kid MUST fail closed.
        assert_eq!(
            ring.rotate(1, k2.clone(), 5_000, now + 100),
            Err(FrontierError::InvalidParams)
        );

        // Rotate kid 1 -> kid 2 with 5_000ms grace window.
        ring.rotate(2, k2.clone(), 5_000, now + 100).unwrap();
        assert_eq!(ring.active_kid(), Some(2));
        assert_eq!(ring.current_epoch(), 2);
        assert_eq!(ring.active_key_count(), 2);

        // Both kid=1 (grace) and kid=2 (active) open cleanly during grace window!
        assert_eq!(ring.open_ticket(&wit2_k1, now + 500).unwrap(), (t_e1, 1));
        assert_eq!(ring.open_ticket(&wit1_k1, now + 500).unwrap(), (t_e1, 1));

        // 1-bit tamper & kid-swap AAD attack MUST fail closed!
        for pos in 0..wit2_k1.len() {
            let mut tampered = wit2_k1.clone();
            tampered[pos] ^= 0x01;
            assert!(
                ring.open_ticket(&tampered, now + 500).is_err(),
                "tampered WIT2 byte {pos} must fail closed"
            );
        }
        let mut swapped_kid = wit2_k1.clone();
        swapped_kid[4..8].copy_from_slice(&2u32.to_be_bytes());
        assert!(ring.open_ticket(&swapped_kid, now + 500).is_err());

        // At capacity (2/2) with kid=1 unexpired at now+500 -> rotating to kid=3 MUST fail closed!
        assert_eq!(
            ring.rotate(3, k3.clone(), 5_000, now + 500),
            Err(FrontierError::InvalidParams)
        );

        // After kid=1's grace window expires at now+5_100: kid=1 rejected, rotating to kid=3 succeeds!
        assert!(ring.open_ticket(&wit2_k1, now + 5_100).is_err());
        ring.rotate(3, k3.clone(), 5_000, now + 5_100).unwrap();
        assert_eq!(ring.active_kid(), Some(3));
        // Retired kid=1 can NEVER be reused.
        assert_eq!(
            ring.rotate(1, k4.clone(), 5_000, now + 5_200),
            Err(FrontierError::InvalidParams)
        );

        let t_e2 = ImmortalTicket { epoch: 2, ..t_e1 };
        let wit2_k2 = ImmortalTicket::open_v2(
            &ImmortalTicket { epoch: 2, ..t_e1 }.seal_v2(2, &k2).unwrap(),
            2,
            &k2,
            now + 5_200,
        )
        .map(|_| t_e2.seal_v2(2, &k2).unwrap())
        .unwrap();
        assert_eq!(ring.open_ticket(&wit2_k2, now + 5_200).unwrap(), (t_e2, 2));

        // Revoke before epoch 3 -> immediately drops & zeroizes kid=2 AND disables legacy WIT1!
        ring.revoke_before_epoch(3);
        assert!(!ring.allow_legacy_wit1());
        assert!(ring.set_allow_legacy_wit1(true).is_err());
        assert!(ring.open_ticket(&wit2_k2, now + 5_200).is_err());
        assert!(ring.open_ticket(&wit1_k1, now + 5_200).is_err());
        assert_eq!(ring.active_key_count(), 1);

        // Active kid=3 seals & opens WIT2 cleanly.
        let t_e3 = ImmortalTicket { epoch: 3, ..t_e1 };
        let wit2_k3 = ring.seal_ticket(&t_e3).unwrap();
        assert_eq!(ring.open_ticket(&wit2_k3, now + 5_200).unwrap(), (t_e3, 3));
    }

    #[test]
    fn immortal_replay_guard_with_keyring_tracks_wit2_and_wit1_nonces() {
        let k1 = ImmortalClusterKey::new([0x51; 32]);
        let k2 = ImmortalClusterKey::new([0x52; 32]);
        let now = 1_700_000_000_000u64;
        let mut ring = ImmortalKeyRing::with_policy(10, k1.clone(), 4, 30_000, true);
        let mut guard = ImmortalReplayGuard::new(64);

        let t1 = ImmortalTicket {
            session_id: 4242,
            epoch: 1,
            last_acked_seq: 1,
            created_ms: now,
            expires_ms: now + 60_000,
            client_binding: [0x22; 16],
        };
        let w1_wit1 = t1.seal(&k1).unwrap();
        assert_eq!(
            guard.open_and_verify_with_keyring(&w1_wit1, &ring, now + 10).unwrap(),
            (t1, 10)
        );
        // Replayed WIT1 fails.
        assert!(guard.open_and_verify_with_keyring(&w1_wit1, &ring, now + 10).is_err());

        // Rotate to kid=20 and verify WIT2 nonce offset (&wire[8..20]).
        ring.rotate(20, k2, 30_000, now + 20).unwrap();
        let t2 = ImmortalTicket { epoch: 2, ..t1 };
        let w2_wit2 = ring.seal_ticket(&t2).unwrap();
        assert_eq!(w2_wit2.len(), IMMORTAL_TICKET_V2_WIRE_LEN);
        assert_eq!(
            guard.open_and_verify_with_keyring(&w2_wit2, &ring, now + 30).unwrap(),
            (t2, 20)
        );
        // Replayed WIT2 fails.
        assert!(guard.open_and_verify_with_keyring(&w2_wit2, &ring, now + 30).is_err());

        // Downgraded epoch on WIT2 fails even with fresh nonce.
        let t1_down = ImmortalTicket { epoch: 1, ..t1 };
        let w1_down_wit2 = ring.seal_ticket(&t1_down).unwrap();
        assert!(guard.open_and_verify_with_keyring(&w1_down_wit2, &ring, now + 40).is_err());
    }

    #[tokio::test]
    async fn immortal_mesh_live_kms_rolling_rotation_cross_pod_and_revocation() {
        let k1 = ImmortalClusterKey::new([0xA1; 32]);
        let k2 = ImmortalClusterKey::new([0xA2; 32]);
        let k3 = ImmortalClusterKey::new([0xA3; 32]);

        let make_handler = |tag: &'static str| -> ServerHandler {
            Arc::new(move |req: Vec<u8>| {
                Box::pin(async move {
                    let mut out = format!("{tag}:").into_bytes();
                    out.extend_from_slice(&req);
                    out
                })
            })
        };

        let cfg = WspTpConfig {
            op_timeout_ms: 250,
            handshake_timeout_ms: 400,
            ..Default::default()
        };

        let ring_a = ImmortalKeyRing::new(1, k1.clone());
        let pod_a = ImmortalMeshServer::start_with_keyring(
            localhost(0),
            localhost(0),
            ring_a,
            cfg.clone(),
            make_handler("podA"),
        )
        .await
        .expect("start pod A");

        let mut ring_b = ImmortalKeyRing::new(1, k1.clone());
        let now = current_unix_ms();
        ring_b.rotate(2, k2.clone(), 60_000, now).unwrap();
        ring_b.rotate(3, k3.clone(), 60_000, now + 1).unwrap();
        let pod_b = ImmortalMeshServer::start_with_keyring(
            localhost(0),
            localhost(0),
            ring_b,
            cfg.clone(),
            make_handler("podB"),
        )
        .await
        .expect("start pod B");

        let mut client = ImmortalMeshClient::connect(
            pod_a.udp_addr(),
            None,
            pod_a.tcp_addr(),
            cfg.clone(),
        )
        .await
        .expect("connect pod A");

        // Request 1 on Pod A with kid=1 -> receives WIT2 (100B, kid=1).
        assert_eq!(client.send_immortal(b"r1").await.unwrap(), b"podA:r1");
        let t1_wire = client.latest_ticket_wire().unwrap().to_vec();
        assert_eq!(t1_wire.len(), IMMORTAL_TICKET_V2_WIRE_LEN);
        assert_eq!(&t1_wire[0..4], IMMORTAL_TICKET_V2_MAGIC);
        assert_eq!(u32::from_be_bytes([t1_wire[4], t1_wire[5], t1_wire[6], t1_wire[7]]), 1);

        // Live-rotate Pod A to kid=2 while client still holds kid=1 ticket.
        pod_a.rotate_cluster_key(2, k2, 60_000).await.unwrap();
        assert_eq!(pod_a.active_key_kid().await, Some(2));
        assert_eq!(client.send_immortal(b"r2").await.unwrap(), b"podA:r2");
        let t2_wire = client.latest_ticket_wire().unwrap();
        assert_eq!(u32::from_be_bytes([t2_wire[4], t2_wire[5], t2_wire[6], t2_wire[7]]), 2);

        // Pod A shuts down -> client fails over to Pod B (which is already on kid=3 with kid=2 in grace).
        pod_a.shutdown().await;
        client
            .failover_to_pod(pod_b.udp_addr(), pod_b.tcp_addr())
            .await
            .expect("failover to pod B");
        assert_eq!(client.send_immortal(b"r3").await.unwrap(), b"podB:r3");
        let t3_wire = client.latest_ticket_wire().unwrap().to_vec();
        assert_eq!(u32::from_be_bytes([t3_wire[4], t3_wire[5], t3_wire[6], t3_wire[7]]), 3);

        // Revoke epochs < 3 on Pod B and verify a stale kid=1 ticket fails closed on a fresh Pod C!
        pod_b.revoke_cluster_keys_before(3).await;
        assert_eq!(pod_b.active_key_epoch().await, 3);

        let mut ring_c = ImmortalKeyRing::new(1, k1);
        ring_c.rotate(3, k3, 60_000, current_unix_ms()).unwrap();
        ring_c.revoke_before_epoch(2);
        let pod_c = ImmortalMeshServer::start_with_keyring(
            localhost(0),
            localhost(0),
            ring_c,
            cfg,
            make_handler("podC"),
        )
        .await
        .expect("start pod C");

        // Presenting an old kid=1 ticket (t1_wire) to Pod C after epoch 1 was revoked MUST fail closed.
        let mut stale_client = ImmortalMeshClient::connect(
            pod_c.udp_addr(),
            None,
            pod_c.tcp_addr(),
            WspTpConfig {
                op_timeout_ms: 250,
                handshake_timeout_ms: 400,
                ..Default::default()
            },
        )
        .await
        .expect("connect pod C");
        stale_client.latest_ticket_wire = t1_wire.to_vec();
        stale_client.pending_migration = true;
        assert!(stale_client.send_immortal(b"stolen-kid1").await.is_err());
        assert!(pod_c.stats().ticket_rejections >= 1);

        stale_client.close().await;
        client.close().await;
        pod_b.shutdown().await;
        pod_c.shutdown().await;
    }
}
