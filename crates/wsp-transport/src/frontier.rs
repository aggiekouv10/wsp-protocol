//! Frontier Mathematical & Protocol Breakthroughs for WSP-TP (`#![forbid(unsafe_code)]`).
//!
//! This module implements four self-contained, formally grounded transport-layer
//! algorithms in pure safe Rust:
//!
//! 1. **HM-BFEC (`GilbertElliottChannel`, `GilbertElliottHmm`, `BurstInterleavedFec`)**:
//!    Exact $O(1)$ Bayesian Forward-Filter & online Baum-Welch burst-length estimator
//!    for 2-state Gilbert-Elliott bursty wireless channels, coupled with exact
//!    $D$-step Markov chain dynamic programming to choose the optimal matrix
//!    interleaving depth $D^*$ and repair budget $R^*$ over systematic Cauchy
//!    $\mathrm{GF}(2^8)$ FEC blocks.
//!
//! 2. **SW-RLNC (`SlidingWindowRlncEncoder`, `SlidingWindowRlncDecoder`)**:
//!    Continuous sliding-window systematic Random Linear Network Coding over
//!    $\mathrm{GF}(2^8)$ using compact 4-byte SplitMix64 coefficient seeds and
//!    progressive on-the-fly Reduced Row Echelon Form (RREF) Gauss-Jordan
//!    elimination, eliminating fixed-block-boundary recovery stalls.
//!
//! 3. **H-GDVC & KKT Multi-Path Water-Filling (`HamiltonianGdvc`, `MultipathWaterfillScheduler`)**:
//!    Critically-damped 2nd-order Hamiltonian congestion controller
//!    ($s^2 + 2\zeta\omega_n s + \omega_n^2 = 0$, $\zeta = 1.0$) with explicit
//!    Lyapunov energy $V(q_{\text{err}}, \dot{q}) = \frac{1}{2}\omega_n^2 q_{\text{err}}^2 + \frac{1}{2}\dot{q}^2$
//!    and predictive acceleration damping, paired with a strictly concave KKT
//!    Lagrange water-filling scheduler for heterogeneous multi-path bonding.
//!
//! 4. **Adaptive 32-bit rANS (`AdaptiveRansCodec`)**:
//!    Pure safe-Rust 32-bit Range Asymmetric Numeral Systems entropy coder
//!    (`RANS_L = 1 << 16`, 12-bit CDF `SCALE = 4096`) with an automatic Shannon
//!    entropy gate (`H > 7.65 bpb` zero-expansion bypass) and fail-closed,
//!    decompression-bomb-proof decoding.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use crate::fec::{
    gf_inv, gf_mul, gf_mul_add_slice, CauchyFecDecoder, CauchyFecEncoder, MAX_BLOCK_K,
    MAX_REPAIR_R,
};

// ============================================================================
// Common Error Type & Deterministic SplitMix64 PRNG
// ============================================================================

/// Error type for frontier mathematical and coding primitives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontierError {
    /// Invalid coding, window, or channel parameters.
    InvalidParams,
    /// Malformed, truncated, or integrity-violating wire payload.
    CorruptInput,
    /// Linearly dependent / rank-deficient RLNC decoding window.
    SingularWindow,
    /// Decoded output would exceed caller-supplied `max_output_len`.
    BufferTooSmall,
}

impl fmt::Display for FrontierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrontierError::InvalidParams => write!(f, "invalid frontier codec parameters"),
            FrontierError::CorruptInput => write!(f, "corrupt or malformed frontier wire input"),
            FrontierError::SingularWindow => write!(f, "singular RLNC decoding window over GF(2^8)"),
            FrontierError::BufferTooSmall => {
                write!(f, "decoded length exceeds caller maximum buffer size")
            }
        }
    }
}

impl std::error::Error for FrontierError {}

/// Deterministic SplitMix64 PRNG for reproducible channel simulations and benchmarks.
#[derive(Debug, Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    #[inline]
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}

// ============================================================================
// Breakthrough 1: Gilbert-Elliott HMM Burst-Loss Filter + Matrix-Interleaved
//                 Erasure Coding (HM-BFEC)
// ============================================================================

/// Two-state Gilbert-Elliott bursty erasure channel model.
///
/// - State `G` (Good): packet loss probability `loss_g`, transitions to `B` with probability `p_gb`.
/// - State `B` (Bad / Burst): packet loss probability `loss_b`, transitions to `G` with probability `p_bg`.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct GilbertElliottChannel {
    /// Transition probability $P(G \to B) \in [0, 1]$.
    pub p_gb: f64,
    /// Transition probability $P(B \to G) \in (0, 1]$.
    pub p_bg: f64,
    /// Packet erasure probability in Good state $\ell_G \in [0, 1]$.
    pub loss_g: f64,
    /// Packet erasure probability in Bad state $\ell_B \in [0, 1]$.
    pub loss_b: f64,
}

impl GilbertElliottChannel {
    /// Exact steady-state packet erasure probability
    /// $\bar{p} = \pi_G \ell_G + \pi_B \ell_B$ where
    /// $\pi_B = \frac{p_{gb}}{p_{gb} + p_{bg}}$.
    pub fn steady_state_loss(&self) -> f64 {
        let p_gb = sanitize_prob(self.p_gb, 0.0, 1.0);
        let p_bg = sanitize_prob(self.p_bg, 0.0, 1.0);
        let loss_g = sanitize_prob(self.loss_g, 0.0, 1.0);
        let loss_b = sanitize_prob(self.loss_b, 0.0, 1.0);
        let denom = p_gb + p_bg;
        if denom <= 0.0 {
            return loss_g;
        }
        let pi_b = p_gb / denom;
        let pi_g = 1.0 - pi_b;
        (pi_g * loss_g + pi_b * loss_b).clamp(0.0, 1.0)
    }

    /// Mean Bad-state burst dwell length $1 / p_{bg}$.
    pub fn mean_burst_len(&self) -> f64 {
        if self.p_bg.is_finite() && self.p_bg > 0.0 {
            1.0 / self.p_bg
        } else {
            f64::INFINITY
        }
    }

    /// Deterministically sample a length-`len` loss indicator trace (`true` = lost)
    /// initialized from the chain's exact stationary distribution.
    pub fn sample_loss_sequence(&self, len: usize, seed: u64) -> Vec<bool> {
        let p_gb = sanitize_prob(self.p_gb, 0.0, 1.0);
        let p_bg = sanitize_prob(self.p_bg, 0.0, 1.0);
        let loss_g = sanitize_prob(self.loss_g, 0.0, 1.0);
        let loss_b = sanitize_prob(self.loss_b, 0.0, 1.0);

        let denom = p_gb + p_bg;
        let pi_b = if denom > 0.0 { p_gb / denom } else { 0.0 };

        let mut rng = SplitMix64::new(seed);
        let mut in_bad = rng.next_f64() < pi_b;
        let mut trace = Vec::with_capacity(len);

        for _ in 0..len {
            let p_loss = if in_bad { loss_b } else { loss_g };
            let lost = rng.next_f64() < p_loss;
            trace.push(lost);

            let u = rng.next_f64();
            if in_bad {
                if u < p_bg {
                    in_bad = false;
                }
            } else if u < p_gb {
                in_bad = true;
            }
        }
        trace
    }
}

/// Online $O(1)$ Hidden Markov Model (HMM) Bayesian forward filter and
/// recursive Baum-Welch burst-length estimator for Gilbert-Elliott channels.
#[derive(Debug, Clone)]
pub struct GilbertElliottHmm {
    p_gb: f64,
    p_bg: f64,
    loss_g: f64,
    loss_b: f64,
    /// Current Bayesian posterior probability $P(S_t = B \mid y_{1:t}) \in [0, 1]$.
    pi_bad: f64,
    /// Online estimated mean burst length $1 / \hat{p}_{bg}$.
    est_mean_burst_len: f64,
    /// Online smoothed packet loss rate $\hat{p} \in [0, 1]$.
    est_loss_rate: f64,
    /// Discounted sufficient statistic: expected Bad-state occupancy $\sum \gamma_t(B)$.
    stat_occ_b: f64,
    /// Discounted sufficient statistic: expected $B \to G$ transitions $\sum \xi_t(B, G)$.
    stat_trans_bg: f64,
    /// Total observed packet outcomes.
    observed_count: u64,
}

impl GilbertElliottHmm {
    /// Construct a new Gilbert-Elliott HMM filter initialized to the stationary prior.
    pub fn new(p_gb: f64, p_bg: f64, loss_g: f64, loss_b: f64) -> Self {
        let p_gb = sanitize_prob(p_gb, 1e-9, 1.0 - 1e-9);
        let p_bg = sanitize_prob(p_bg, 1e-6, 1.0);
        let loss_g = sanitize_prob(loss_g, 0.0, 1.0);
        let loss_b = sanitize_prob(loss_b, 0.0, 1.0);

        let pi_bad = (p_gb / (p_gb + p_bg)).clamp(0.0, 1.0);
        let est_mean_burst_len = (1.0 / p_bg).clamp(1.0, 10_000.0);
        let est_loss_rate = ((1.0 - pi_bad) * loss_g + pi_bad * loss_b).clamp(0.0, 1.0);

        // Mild prior pseudo-count so early observations blend smoothly without spikes.
        let prior_occ_b = 4.0;
        let prior_trans_bg = prior_occ_b * p_bg;

        Self {
            p_gb,
            p_bg,
            loss_g,
            loss_b,
            pi_bad,
            est_mean_burst_len,
            est_loss_rate,
            stat_occ_b: prior_occ_b,
            stat_trans_bg: prior_trans_bg,
            observed_count: 0,
        }
    }

    /// Exact $O(1)$ Bayesian forward step + online Baum-Welch burst-length update.
    pub fn observe(&mut self, lost: bool) {
        self.observed_count = self.observed_count.saturating_add(1);

        let prev_pi_b = self.pi_bad;
        let prev_pi_g = 1.0 - prev_pi_b;

        // Effective B->G exit probability tracked online.
        let p_bg_eff = (1.0 / self.est_mean_burst_len).clamp(1e-4, 1.0);
        let p_gb_eff = self.p_gb;

        let l_b = if lost { self.loss_b } else { 1.0 - self.loss_b };
        let l_g = if lost { self.loss_g } else { 1.0 - self.loss_g };

        // Exact joint two-slice transition posteriors xi_t(s_{t-1}, s_t).
        let xi_bb = prev_pi_b * (1.0 - p_bg_eff) * l_b;
        let xi_bg = prev_pi_b * p_bg_eff * l_g;
        let xi_gb = prev_pi_g * p_gb_eff * l_b;
        let xi_gg = prev_pi_g * (1.0 - p_gb_eff) * l_g;
        let norm = xi_bb + xi_bg + xi_gb + xi_gg;

        if norm > 0.0 && norm.is_finite() {
            let post_bb = xi_bb / norm;
            let post_bg = xi_bg / norm;
            let post_gb = xi_gb / norm;

            self.pi_bad = (post_bb + post_gb).clamp(0.0, 1.0);

            // Discounted online Baum-Welch accumulation for p_bg = E[B->G] / E[B].
            let decay = 0.9995;
            let occ_step = post_bb + post_bg;
            self.stat_occ_b = self.stat_occ_b * decay + occ_step;
            self.stat_trans_bg = self.stat_trans_bg * decay + post_bg;
            if self.stat_occ_b > 1e-6 {
                let est_p_bg = (self.stat_trans_bg / self.stat_occ_b).clamp(1e-3, 1.0);
                self.est_mean_burst_len = (1.0 / est_p_bg).clamp(1.0, 1_000.0);
            }
        } else {
            // Degenerate zero-likelihood observation: fall back to Chapman-Kolmogorov prediction.
            self.pi_bad = (prev_pi_b * (1.0 - p_bg_eff) + prev_pi_g * p_gb_eff).clamp(0.0, 1.0);
        }

        // Smooth empirical loss estimator with adaptive warmup and long-horizon stability.
        let n = self.observed_count as f64;
        let alpha = (1.0 / n).max(0.0005);
        let y = if lost { 1.0 } else { 0.0 };
        self.est_loss_rate = ((1.0 - alpha) * self.est_loss_rate + alpha * y).clamp(0.0, 1.0);
    }

    /// Current posterior probability $P(S_t = B \mid y_{1:t}) \in [0, 1]$ of being inside a burst.
    #[inline]
    pub fn burst_posterior(&self) -> f64 {
        self.pi_bad
    }

    /// Online estimated mean burst dwell length ($\ge 1.0$).
    #[inline]
    pub fn estimated_mean_burst(&self) -> f64 {
        self.est_mean_burst_len
    }

    /// Online smoothed packet loss probability $\hat{p} \in [0, 1]$.
    #[inline]
    pub fn estimated_loss(&self) -> f64 {
        self.est_loss_rate
    }

    /// Derive effective `(p_gb, p_bg, loss_g, loss_b)` reflecting current online HMM estimates.
    fn effective_channel_params(&self) -> (f64, f64, f64, f64) {
        let p_bg = if self.observed_count == 0 {
            self.p_bg
        } else {
            (1.0 / self.est_mean_burst_len).clamp(1e-4, 1.0)
        };

        let p_gb = if self.observed_count == 0 {
            self.p_gb
        } else {
            let gap = self.loss_b - self.loss_g;
            if gap.abs() > 1e-6 {
                let pi_b = ((self.est_loss_rate - self.loss_g) / gap).clamp(1e-6, 0.95);
                (p_bg * pi_b / (1.0 - pi_b)).clamp(1e-7, 1.0 - 1e-6)
            } else {
                self.p_gb
            }
        };

        (p_gb, p_bg, self.loss_g, self.loss_b)
    }

    /// Exact residual block failure probability $P(\text{erasures} > r)$ for a
    /// single row of a matrix-interleaved `(k, r)` MDS block with interleave depth `d >= 1`.
    ///
    /// Uses the exact $d$-step Markov transition matrix
    /// $P^d = \begin{pmatrix} \pi_G + \pi_B \lambda^d & \pi_B(1-\lambda^d) \\ \pi_G(1-\lambda^d) & \pi_B + \pi_G \lambda^d \end{pmatrix}$
    /// where $\lambda = 1 - p_{gb} - p_{bg}$, evaluated via exact 2-state DP in
    /// $O((k + r) \cdot r)$ time.
    fn interleaved_block_failure_prob(&self, k: usize, r: usize, d: usize) -> f64 {
        let n = k.saturating_add(r);
        if k == 0 || n == 0 {
            return 0.0;
        }
        if r >= n {
            return 0.0;
        }

        let (p_gb, p_bg, loss_g, loss_b) = self.effective_channel_params();
        let denom = p_gb + p_bg;
        if denom <= 0.0 {
            return 0.0;
        }
        let pi_b = (p_gb / denom).clamp(0.0, 1.0);
        let pi_g = 1.0 - pi_b;

        let lambda = (1.0 - p_gb - p_bg).clamp(-1.0, 1.0);
        let lambda_d = lambda.powi(d.max(1).min(i32::MAX as usize) as i32);
        let p_gb_d = (pi_b * (1.0 - lambda_d)).clamp(0.0, 1.0);
        let p_bg_d = (pi_g * (1.0 - lambda_d)).clamp(0.0, 1.0);

        // dp_g[m] / dp_b[m]: probability of being in state G/B with exactly m erasures (0..=r).
        let mut dp_g = vec![0.0f64; r + 1];
        let mut dp_b = vec![0.0f64; r + 1];
        let mut next_g = vec![0.0f64; r + 1];
        let mut next_b = vec![0.0f64; r + 1];

        // First symbol in the row: drawn from stationary distribution.
        dp_g[0] = pi_g * (1.0 - loss_g);
        dp_b[0] = pi_b * (1.0 - loss_b);
        if r >= 1 {
            dp_g[1] = pi_g * loss_g;
            dp_b[1] = pi_b * loss_b;
        }

        // Remaining n - 1 symbols, each separated by d channel steps (transition P^d).
        for _step in 1..n {
            next_g.fill(0.0);
            next_b.fill(0.0);
            for m in 0..=r {
                let g_val = dp_g[m];
                let b_val = dp_b[m];
                if g_val == 0.0 && b_val == 0.0 {
                    continue;
                }
                let pred_g = g_val * (1.0 - p_gb_d) + b_val * p_bg_d;
                let pred_b = g_val * p_gb_d + b_val * (1.0 - p_bg_d);

                next_g[m] += pred_g * (1.0 - loss_g);
                next_b[m] += pred_b * (1.0 - loss_b);
                if m < r {
                    next_g[m + 1] += pred_g * loss_g;
                    next_b[m + 1] += pred_b * loss_b;
                }
            }
            std::mem::swap(&mut dp_g, &mut next_g);
            std::mem::swap(&mut dp_b, &mut next_b);
        }

        let recoverable: f64 = dp_g.iter().sum::<f64>() + dp_b.iter().sum::<f64>();
        (1.0 - recoverable).clamp(0.0, 1.0)
    }

    /// Compute the optimal matrix interleaving depth $D^* \ge 1$ that minimizes
    /// latency while achieving residual block failure probability $\le \text{target\_eps}$
    /// within the superblock latency budget `max_latency_pkts`.
    pub fn optimal_interleave_depth(
        &self,
        k: usize,
        r_budget: usize,
        max_latency_pkts: usize,
        target_eps: f64,
    ) -> usize {
        let k = k.clamp(1, MAX_BLOCK_K);
        let r = r_budget.min(MAX_REPAIR_R).min(255usize.saturating_sub(k));
        let block_span = k.saturating_add(r).max(1);
        let max_d = (max_latency_pkts / block_span).max(1);
        let eps = if target_eps.is_finite() && target_eps > 0.0 {
            target_eps.clamp(1e-12, 1.0)
        } else {
            1e-3
        };

        if self.est_loss_rate < 1e-6 {
            return 1;
        }

        let mut best_d = 1usize;
        let mut best_prob = f64::INFINITY;
        for d in 1..=max_d {
            let fail_prob = self.interleaved_block_failure_prob(k, r, d);
            if fail_prob <= eps {
                return d;
            }
            if fail_prob < best_prob {
                best_prob = fail_prob;
                best_d = d;
            }
        }
        best_d
    }

    /// Recommend the minimum number of repair shards $R^* \in [0, r_{\max}]$ needed
    /// to achieve residual block failure probability $\le \text{target\_eps}$ at
    /// block size `k` and matrix interleave depth `interleave_depth`.
    pub fn recommended_burst_repair(
        &self,
        k: usize,
        interleave_depth: usize,
        r_max: usize,
        target_eps: f64,
    ) -> usize {
        if k == 0 || r_max == 0 || self.est_loss_rate < 1e-6 {
            return 0;
        }
        let k = k.clamp(1, MAX_BLOCK_K);
        let d = interleave_depth.max(1);
        let r_limit = r_max.min(MAX_REPAIR_R).min(255usize.saturating_sub(k));
        let eps = if target_eps.is_finite() && target_eps > 0.0 {
            target_eps.clamp(1e-12, 1.0)
        } else {
            1e-3
        };

        for r in 0..=r_limit {
            if self.interleaved_block_failure_prob(k, r, d) <= eps {
                return r;
            }
        }
        r_limit
    }
}

/// Quantitative comparison between naive row-major Cauchy block FEC and
/// column-major matrix-interleaved Cauchy FEC (`HM-BFEC`) on the exact same
/// Gilbert-Elliott bursty loss trace.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BurstFecComparison {
    pub channel_avg_loss: f64,
    pub channel_mean_burst: f64,
    pub k: usize,
    pub r: usize,
    pub interleave_depth: usize,
    pub total_data_packets: u64,
    pub naive_unrecovered_packets: u64,
    pub interleaved_unrecovered_packets: u64,
    pub naive_residual_loss: f64,
    pub interleaved_residual_loss: f64,
    pub improvement_factor: f64,
}

/// Matrix-Interleaved Cauchy $\mathrm{GF}(2^8)$ Erasure Coding harness (`HM-BFEC`).
#[derive(Debug, Default, Clone, Copy)]
pub struct BurstInterleavedFec;

impl BurstInterleavedFec {
    /// Simulate naive row-major block FEC versus column-major matrix-interleaved
    /// FEC over `num_superblocks` real Gilbert-Elliott loss traces, verifying real
    /// byte-for-byte `CauchyFecEncoder` / `CauchyFecDecoder` MDS reconstruction on
    /// sample superblocks.
    pub fn simulate_vs_naive_block_fec(
        channel: GilbertElliottChannel,
        k: usize,
        r: usize,
        interleave_depth: usize,
        num_superblocks: usize,
        seed: u64,
    ) -> BurstFecComparison {
        let k = k.clamp(1, MAX_BLOCK_K);
        let r = r.min(MAX_REPAIR_R).min(255usize.saturating_sub(k));
        let d = interleave_depth.max(1);
        let num_superblocks = num_superblocks.max(1);

        let block_len = k + r;
        let superblock_pkts = d * block_len;
        let total_channel_pkts = num_superblocks * superblock_pkts;
        let total_data_packets = (num_superblocks * d * k) as u64;

        let losses = channel.sample_loss_sequence(total_channel_pkts, seed);
        let encoder = CauchyFecEncoder::new(k, r).expect("validated (k, r) Cauchy parameters");

        // Verify real byte-for-byte MDS Cauchy recovery on sample interleaved and
        // naive superblocks before aggregating over the full trace.
        let verify_blocks = num_superblocks.min(4);
        let mut payload_rng = SplitMix64::new(seed ^ 0xA5A5_5A5A_1234_5678);

        for sb in 0..verify_blocks {
            let base = sb * superblock_pkts;
            let mut matrix_data: Vec<Vec<Vec<u8>>> = Vec::with_capacity(d);
            let mut matrix_repairs = Vec::with_capacity(d);

            for row in 0..d {
                let mut row_shards = Vec::with_capacity(k);
                for col in 0..k {
                    let plen = 48 + ((payload_rng.next_u64() as usize) % 160);
                    let mut buf = vec![0u8; plen];
                    for b in &mut buf {
                        *b = (payload_rng.next_u64() & 0xFF) as u8;
                    }
                    // Tag payload with (sb, row, col) for extra uniqueness.
                    buf[0] = (sb & 0xFF) as u8;
                    buf[1] = (row & 0xFF) as u8;
                    buf[2] = (col & 0xFF) as u8;
                    row_shards.push(buf);
                }
                let refs: Vec<&[u8]> = row_shards.iter().map(Vec::as_slice).collect();
                let reps = encoder
                    .encode_repair((sb * d + row) as u32, &refs)
                    .expect("Cauchy encode_repair succeeds");
                matrix_data.push(row_shards);
                matrix_repairs.push(reps);
            }

            // Check both Naive (row-major) and Interleaved (column-major) layouts with real decoder.
            for (is_interleaved, _) in [(false, "naive"), (true, "interleaved")] {
                for row in 0..d {
                    let mut present_data = Vec::with_capacity(k);
                    let mut present_repairs = Vec::with_capacity(r);
                    for col in 0..block_len {
                        let wire_idx = if is_interleaved {
                            base + col * d + row
                        } else {
                            base + row * block_len + col
                        };
                        if !losses[wire_idx] {
                            if col < k {
                                present_data.push((col, matrix_data[row][col].clone()));
                            } else {
                                present_repairs.push(matrix_repairs[row][col - k].clone());
                            }
                        }
                    }
                    if present_data.len() + present_repairs.len() >= k {
                        let decoded =
                            CauchyFecDecoder::decode_block(k, r, &present_data, &present_repairs)
                                .expect("MDS Cauchy recovery must succeed when >= k shards arrive");
                        assert_eq!(
                            decoded, matrix_data[row],
                            "byte-for-byte Cauchy MDS recovery mismatch"
                        );
                    }
                }
            }
        }

        // Exact superblock erasure accounting over all `num_superblocks` traces.
        let mut naive_unrecovered: u64 = 0;
        let mut interleaved_unrecovered: u64 = 0;

        for sb in 0..num_superblocks {
            let base = sb * superblock_pkts;

            // Naive row-major: row `row` occupies contiguous slice `base + row*block_len ..`.
            for row in 0..d {
                let row_start = base + row * block_len;
                let mut lost_data = 0usize;
                let mut lost_total = 0usize;
                for col in 0..block_len {
                    if losses[row_start + col] {
                        lost_total += 1;
                        if col < k {
                            lost_data += 1;
                        }
                    }
                }
                if lost_total > r {
                    naive_unrecovered += lost_data as u64;
                }
            }

            // Interleaved column-major: row `row` sits at stride `d` across columns.
            for row in 0..d {
                let mut lost_data = 0usize;
                let mut lost_total = 0usize;
                for col in 0..block_len {
                    if losses[base + col * d + row] {
                        lost_total += 1;
                        if col < k {
                            lost_data += 1;
                        }
                    }
                }
                if lost_total > r {
                    interleaved_unrecovered += lost_data as u64;
                }
            }
        }

        let naive_residual_loss = naive_unrecovered as f64 / total_data_packets as f64;
        let interleaved_residual_loss = interleaved_unrecovered as f64 / total_data_packets as f64;
        let improvement_factor = if interleaved_unrecovered > 0 {
            naive_unrecovered as f64 / interleaved_unrecovered as f64
        } else if naive_unrecovered > 0 {
            naive_unrecovered as f64
        } else {
            1.0
        };

        BurstFecComparison {
            channel_avg_loss: channel.steady_state_loss(),
            channel_mean_burst: channel.mean_burst_len(),
            k,
            r,
            interleave_depth: d,
            total_data_packets,
            naive_unrecovered_packets: naive_unrecovered,
            interleaved_unrecovered_packets: interleaved_unrecovered,
            naive_residual_loss,
            interleaved_residual_loss,
            improvement_factor,
        }
    }
}

#[inline]
fn sanitize_prob(v: f64, lo: f64, hi: f64) -> f64 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        lo
    }
}

// ============================================================================
// Breakthrough 2: Continuous Sliding-Window Systematic RLNC over GF(2^8)
//                 (SW-RLNC)
// ============================================================================

/// Compact sliding-window RLNC repair packet carrying only a 4-byte `coeff_seed`
/// instead of an explicit per-symbol coefficient vector.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SwRlncRepairPacket {
    /// Inclusive starting systematic sequence number covered by this linear combination.
    pub window_start: u64,
    /// Inclusive ending systematic sequence number covered by this linear combination.
    pub window_end: u64,
    /// 32-bit SplitMix64 seed used to deterministically derive all GF(2^8) coefficients.
    pub coeff_seed: u32,
    /// Coded payload bytes (each source symbol internally length-prefixed with 2-byte LE length).
    pub coded_payload: Vec<u8>,
}

/// Deterministically derive a non-zero $\mathrm{GF}(2^8)$ coding coefficient in
/// `1..=255` from `(seed, seq)` using SplitMix64 bit-mixing.
#[inline]
pub fn derive_rlnc_coeff(seed: u32, seq: u64) -> u8 {
    let mut z = seq
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (seed as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ 0x94D0_49BB_1331_11EB;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    ((z % 255) as u8) + 1
}

/// Prefix a variable-length payload with its 2-byte little-endian original length.
#[inline]
fn frame_rlnc_payload(payload: &[u8]) -> Vec<u8> {
    let len = payload.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(2 + len);
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&payload[..len]);
    out
}

/// Recover the exact original payload from a 2-byte length-prefixed buffer.
#[inline]
fn unframe_rlnc_payload(framed: &[u8]) -> Option<Vec<u8>> {
    if framed.len() < 2 {
        return None;
    }
    let orig_len = u16::from_le_bytes([framed[0], framed[1]]) as usize;
    if 2 + orig_len > framed.len() {
        return None;
    }
    Some(framed[2..2 + orig_len].to_vec())
}

/// In-place scalar multiply over $\mathrm{GF}(2^8)$: `buf[i] = gf_mul(buf[i], coeff)`.
#[inline]
fn gf_scale_slice(buf: &mut [u8], coeff: u8) {
    if coeff == 1 {
        return;
    }
    if coeff == 0 {
        buf.fill(0);
        return;
    }
    for b in buf.iter_mut() {
        *b = gf_mul(*b, coeff);
    }
}

/// Continuous Sliding-Window Systematic RLNC Encoder over $\mathrm{GF}(2^8)$.
#[derive(Debug, Clone)]
pub struct SlidingWindowRlncEncoder {
    max_window: usize,
    /// Active unacknowledged systematic symbols (already 2-byte length-prefixed).
    window: BTreeMap<u64, Vec<u8>>,
}

impl SlidingWindowRlncEncoder {
    /// Create a new sliding-window RLNC encoder retaining at most `max_window` active symbols.
    pub fn new(max_window: usize) -> Self {
        Self {
            max_window: max_window.max(1),
            window: BTreeMap::new(),
        }
    }

    /// Push a new systematic packet into the active coding window.
    ///
    /// Internally prefixes a 2-byte little-endian length so variable-length
    /// payloads reconstruct to their exact byte length.
    pub fn push_systematic(&mut self, seq: u64, payload: &[u8]) {
        let framed = frame_rlnc_payload(payload);
        self.window.insert(seq, framed);
        while self.window.len() > self.max_window {
            if let Some((&oldest, _)) = self.window.iter().next() {
                self.window.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Slide the coding window forward by evicting all symbols with `seq <= acked_seq`.
    pub fn ack_up_to(&mut self, acked_seq: u64) {
        self.window.retain(|&seq, _| seq > acked_seq);
    }

    /// Emit a coded repair packet $\sum_{j \in W} g(\text{seed}, j) \cdot x_j$
    /// over the current active coding window using `crate::fec::gf_mul_add_slice`.
    pub fn emit_repair(&mut self, coeff_seed: u32) -> Result<SwRlncRepairPacket, FrontierError> {
        let Some((&window_start, _)) = self.window.iter().next() else {
            return Err(FrontierError::InvalidParams);
        };
        let Some((&window_end, _)) = self.window.iter().next_back() else {
            return Err(FrontierError::InvalidParams);
        };

        let max_len = self.window.values().map(Vec::len).max().unwrap_or(2);
        let mut coded_payload = vec![0u8; max_len];

        for (&seq, framed) in &self.window {
            let coeff = derive_rlnc_coeff(coeff_seed, seq);
            gf_mul_add_slice(&mut coded_payload[..framed.len()], framed, coeff);
        }

        Ok(SwRlncRepairPacket {
            window_start,
            window_end,
            coeff_seed,
            coded_payload,
        })
    }
}

/// Linear equation $\sum_{s \in \text{coeffs}} c_s \cdot x_s = \text{rhs}$ over $\mathrm{GF}(2^8)$.
#[derive(Debug, Clone)]
struct RlncEquation {
    coeffs: BTreeMap<u64, u8>,
    rhs: Vec<u8>,
}

/// Progressive On-the-Fly Sliding-Window RLNC Decoder over $\mathrm{GF}(2^8)$.
///
/// Uses incremental Reduced Row Echelon Form (RREF) Gauss-Jordan elimination so
/// any determined unknown—or full-rank sub-component—is recovered immediately
/// without waiting for any fixed block boundary.
#[derive(Debug, Clone, Default)]
pub struct SlidingWindowRlncDecoder {
    /// Known systematic symbols (2-byte length-prefixed) with `seq >= purged_below`.
    known: BTreeMap<u64, Vec<u8>>,
    /// Active reduced linear equations over currently unknown sequence numbers.
    equations: Vec<RlncEquation>,
    /// Lower bound of retained symbol history.
    purged_below: u64,
}

impl SlidingWindowRlncDecoder {
    /// Create a fresh sliding-window RLNC decoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a received systematic packet, substitute it into buffered repair
    /// equations, run progressive RREF elimination, and return any newly
    /// recovered `(seq, exact_payload)` pairs sorted by `seq`.
    pub fn on_systematic(&mut self, seq: u64, payload: &[u8]) -> Vec<(u64, Vec<u8>)> {
        if seq < self.purged_below || self.known.contains_key(&seq) {
            return Vec::new();
        }
        let framed = frame_rlnc_payload(payload);
        self.substitute_known_into_equations(seq, &framed);
        self.known.insert(seq, framed);
        self.solve_progressive()
    }

    /// Incorporate a sliding-window repair packet, substitute all currently known
    /// systematic symbols, perform progressive RREF elimination over the active
    /// unknowns, and return all newly recovered `(seq, exact_payload)` pairs immediately.
    pub fn on_repair(&mut self, repair: SwRlncRepairPacket) -> Vec<(u64, Vec<u8>)> {
        if repair.window_start > repair.window_end
            || repair.coded_payload.len() < 2
            || repair.window_start < self.purged_below
            || repair.window_end.saturating_sub(repair.window_start) > 4096
        {
            return Vec::new();
        }

        let mut coeffs = BTreeMap::new();
        let mut rhs = repair.coded_payload;

        for seq in repair.window_start..=repair.window_end {
            let coeff = derive_rlnc_coeff(repair.coeff_seed, seq);
            if let Some(framed) = self.known.get(&seq) {
                if rhs.len() < framed.len() {
                    rhs.resize(framed.len(), 0);
                }
                gf_mul_add_slice(&mut rhs[..framed.len()], framed, coeff);
            } else {
                coeffs.insert(seq, coeff);
            }
        }

        if coeffs.is_empty() {
            return Vec::new();
        }

        self.equations.push(RlncEquation { coeffs, rhs });
        self.solve_progressive()
    }

    /// Purge stored systematic history and stale equations strictly below `seq`
    /// to keep memory usage strictly bounded.
    pub fn purge_below(&mut self, seq: u64) {
        if seq <= self.purged_below {
            return;
        }
        self.purged_below = seq;
        self.known.retain(|&s, _| s >= seq);
        self.equations
            .retain(|eq| !eq.coeffs.is_empty() && eq.coeffs.keys().all(|&s| s >= seq));
    }

    /// Substitute a newly known framed symbol into every buffered linear equation.
    fn substitute_known_into_equations(&mut self, seq: u64, framed: &[u8]) {
        for eq in &mut self.equations {
            if let Some(coeff) = eq.coeffs.remove(&seq) {
                if coeff != 0 {
                    if eq.rhs.len() < framed.len() {
                        eq.rhs.resize(framed.len(), 0);
                    }
                    gf_mul_add_slice(&mut eq.rhs[..framed.len()], framed, coeff);
                }
            }
        }
    }

    /// Perform Gauss-Jordan reduction into Reduced Row Echelon Form (RREF) over
    /// $\mathrm{GF}(2^8)$, extract every determined singleton unknown, and record
    /// them in `self.known`.
    fn solve_progressive(&mut self) -> Vec<(u64, Vec<u8>)> {
        let mut recovered: Vec<(u64, Vec<u8>)> = Vec::new();

        loop {
            self.equations.retain(|eq| !eq.coeffs.is_empty());
            if self.equations.is_empty() {
                break;
            }

            // Collect all distinct unknown sequence numbers in ascending order.
            let mut unknown_set: BTreeMap<u64, ()> = BTreeMap::new();
            for eq in &self.equations {
                for &s in eq.coeffs.keys() {
                    unknown_set.insert(s, ());
                }
            }
            let unknowns: Vec<u64> = unknown_set.keys().copied().collect();

            // Gauss-Jordan RREF over GF(2^8).
            let mut pivot_row = 0usize;
            for col_seq in unknowns {
                if pivot_row >= self.equations.len() {
                    break;
                }
                let Some(found) = (pivot_row..self.equations.len())
                    .find(|&r| self.equations[r].coeffs.get(&col_seq).copied().unwrap_or(0) != 0)
                else {
                    continue;
                };

                if found != pivot_row {
                    self.equations.swap(pivot_row, found);
                }

                // Normalize pivot row so coeff[col_seq] == 1.
                let piv_val = self.equations[pivot_row].coeffs[&col_seq];
                if piv_val != 1 {
                    let inv_p = gf_inv(piv_val);
                    for c in self.equations[pivot_row].coeffs.values_mut() {
                        *c = gf_mul(*c, inv_p);
                    }
                    gf_scale_slice(&mut self.equations[pivot_row].rhs, inv_p);
                }

                // Snapshot pivot row to eliminate `col_seq` from all other rows.
                let piv_coeffs: Vec<(u64, u8)> = self.equations[pivot_row]
                    .coeffs
                    .iter()
                    .map(|(&k, &v)| (k, v))
                    .collect();
                let piv_rhs = self.equations[pivot_row].rhs.clone();

                for r in 0..self.equations.len() {
                    if r == pivot_row {
                        continue;
                    }
                    let factor = self.equations[r].coeffs.get(&col_seq).copied().unwrap_or(0);
                    if factor == 0 {
                        continue;
                    }
                    for &(s, pc) in &piv_coeffs {
                        let delta = gf_mul(factor, pc);
                        let cur = self.equations[r].coeffs.get(&s).copied().unwrap_or(0);
                        let updated = cur ^ delta;
                        if updated == 0 {
                            self.equations[r].coeffs.remove(&s);
                        } else {
                            self.equations[r].coeffs.insert(s, updated);
                        }
                    }
                    if self.equations[r].rhs.len() < piv_rhs.len() {
                        self.equations[r].rhs.resize(piv_rhs.len(), 0);
                    }
                    gf_mul_add_slice(&mut self.equations[r].rhs[..piv_rhs.len()], &piv_rhs, factor);
                }

                pivot_row += 1;
            }

            // Drop linearly dependent (zero) rows and extract every singleton equation.
            let mut newly_solved: Vec<(u64, Vec<u8>)> = Vec::new();
            let mut remaining = Vec::with_capacity(self.equations.len());

            for eq in self.equations.drain(..) {
                if eq.coeffs.is_empty() {
                    continue;
                }
                if eq.coeffs.len() == 1 {
                    let (&seq, &coeff) = eq.coeffs.iter().next().expect("len == 1");
                    let mut rhs = eq.rhs;
                    if coeff != 1 && coeff != 0 {
                        gf_scale_slice(&mut rhs, gf_inv(coeff));
                    }
                    if let Some(payload) = unframe_rlnc_payload(&rhs) {
                        let framed = frame_rlnc_payload(&payload);
                        newly_solved.push((seq, framed));
                        recovered.push((seq, payload));
                    }
                } else {
                    remaining.push(eq);
                }
            }
            self.equations = remaining;

            if newly_solved.is_empty() {
                break;
            }
            for (seq, framed) in newly_solved {
                self.substitute_known_into_equations(seq, &framed);
                self.known.insert(seq, framed);
            }
        }

        recovered.sort_by_key(|(seq, _)| *seq);
        recovered
    }
}

/// Head-to-head recovery delay and completeness benchmark comparing continuous
/// `SW-RLNC` against fixed-block Cauchy FEC at identical repair overhead.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SwRlncBenchResult {
    pub total_packets: usize,
    pub lost_packets: usize,
    pub sw_rlnc_recovered: usize,
    pub block_fec_recovered: usize,
    pub sw_rlnc_avg_recovery_delay_pkts: f64,
    pub block_fec_avg_recovery_delay_pkts: f64,
    pub delay_speedup_factor: f64,
}

/// Run a real byte-for-byte streaming benchmark comparing `SlidingWindowRlncEncoder`
/// and `SlidingWindowRlncDecoder` against fixed-block `CauchyFecEncoder` and
/// `CauchyFecDecoder` over identical variable-length payloads and erasure patterns.
pub fn benchmark_sw_rlnc_vs_block_fec(
    num_packets: usize,
    loss_rate: f64,
    repair_period: usize,
    block_k: usize,
    seed: u64,
) -> SwRlncBenchResult {
    let total_packets = num_packets.max(1);
    let loss_rate = sanitize_prob(loss_rate, 0.0, 0.9);
    let repair_period = repair_period.max(1);
    let block_k = block_k.clamp(1, MAX_BLOCK_K);
    let block_r = block_k
        .div_ceil(repair_period)
        .clamp(1, MAX_REPAIR_R)
        .min(255usize.saturating_sub(block_k));

    let mut rng = SplitMix64::new(seed);

    // Generate deterministic variable-length payloads.
    let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(total_packets);
    for seq in 0..total_packets {
        let len = 48 + ((rng.next_u64() as usize) % 200);
        let mut p = vec![0u8; len];
        for b in &mut p {
            *b = (rng.next_u64() & 0xFF) as u8;
        }
        p[0] = (seq & 0xFF) as u8;
        p[1] = ((seq >> 8) & 0xFF) as u8;
        payloads.push(p);
    }

    // Paired systematic erasure trace shared by both schemes.
    let mut sys_lost: Vec<bool> = Vec::with_capacity(total_packets);
    let mut lost_packets = 0usize;
    for _ in 0..total_packets {
        let lost = rng.next_f64() < loss_rate;
        if lost {
            lost_packets += 1;
        }
        sys_lost.push(lost);
    }

    // ---- 1. Continuous Sliding-Window RLNC ----
    let max_window = (block_k * 2).max(16);
    let mut rlnc_enc = SlidingWindowRlncEncoder::new(max_window);
    let mut rlnc_dec = SlidingWindowRlncDecoder::new();
    let mut rlnc_delivered = vec![false; total_packets];
    let mut rlnc_send_slot = vec![0usize; total_packets];
    let mut rlnc_delay_sum = 0u64;
    let mut sw_rlnc_recovered = 0usize;
    let mut rlnc_contiguous: usize = 0;
    let mut rlnc_slot = 0usize;
    let mut repair_seed: u32 = 1;
    let mut rlnc_rep_rng = SplitMix64::new(seed ^ 0x1111_2222_3333_4444);

    for seq in 0..total_packets {
        rlnc_slot += 1;
        rlnc_send_slot[seq] = rlnc_slot;
        rlnc_enc.push_systematic(seq as u64, &payloads[seq]);

        if !sys_lost[seq] {
            rlnc_delivered[seq] = true;
            let recs = rlnc_dec.on_systematic(seq as u64, &payloads[seq]);
            for (r_seq, r_payload) in recs {
                let idx = r_seq as usize;
                assert_eq!(r_payload, payloads[idx], "SW-RLNC byte-for-byte mismatch");
                if sys_lost[idx] && !rlnc_delivered[idx] {
                    rlnc_delivered[idx] = true;
                    sw_rlnc_recovered += 1;
                    rlnc_delay_sum += (rlnc_slot - rlnc_send_slot[idx]) as u64;
                }
            }
        }

        // Advance contiguous ACK frontier and slide window cleanly.
        while rlnc_contiguous < total_packets && rlnc_delivered[rlnc_contiguous] {
            rlnc_contiguous += 1;
        }
        if rlnc_contiguous > 0 {
            let acked = (rlnc_contiguous - 1) as u64;
            rlnc_enc.ack_up_to(acked);
            rlnc_dec.purge_below(rlnc_contiguous as u64);
        }

        // Emit one coded sliding-window repair packet every `repair_period` systematic packets.
        if (seq + 1) % repair_period == 0 || seq + 1 == total_packets {
            if let Ok(rep) = rlnc_enc.emit_repair(repair_seed) {
                repair_seed = repair_seed.wrapping_add(1);
                rlnc_slot += 1;
                if rlnc_rep_rng.next_f64() >= loss_rate {
                    let recs = rlnc_dec.on_repair(rep);
                    for (r_seq, r_payload) in recs {
                        let idx = r_seq as usize;
                        assert_eq!(r_payload, payloads[idx], "SW-RLNC repair recovery mismatch");
                        if sys_lost[idx] && !rlnc_delivered[idx] {
                            rlnc_delivered[idx] = true;
                            sw_rlnc_recovered += 1;
                            rlnc_delay_sum += (rlnc_slot - rlnc_send_slot[idx]) as u64;
                        }
                    }
                    while rlnc_contiguous < total_packets && rlnc_delivered[rlnc_contiguous] {
                        rlnc_contiguous += 1;
                    }
                    if rlnc_contiguous > 0 {
                        let acked = (rlnc_contiguous - 1) as u64;
                        rlnc_enc.ack_up_to(acked);
                        rlnc_dec.purge_below(rlnc_contiguous as u64);
                    }
                }
            }
        }
    }

    // ---- 2. Fixed-Block Cauchy FEC (same repair rate) ----
    let mut block_fec_recovered = 0usize;
    let mut block_delay_sum = 0u64;
    let mut block_slot = 0usize;
    let mut block_rep_rng = SplitMix64::new(seed ^ 0x1111_2222_3333_4444);

    let mut offset = 0usize;
    let mut block_id = 0u32;
    while offset < total_packets {
        let cur_k = (total_packets - offset).min(block_k);
        let cur_r = if cur_k == block_k {
            block_r
        } else {
            cur_k
                .div_ceil(repair_period)
                .clamp(1, MAX_REPAIR_R)
                .min(255usize.saturating_sub(cur_k))
        };

        let enc = CauchyFecEncoder::new(cur_k, cur_r).expect("valid Cauchy block dims");
        let refs: Vec<&[u8]> = payloads[offset..offset + cur_k]
            .iter()
            .map(Vec::as_slice)
            .collect();
        let repairs = enc
            .encode_repair(block_id, &refs)
            .expect("Cauchy encode_repair succeeds");

        let mut send_slots = vec![0usize; cur_k];
        let mut present_data = Vec::with_capacity(cur_k);
        let mut lost_local = Vec::new();

        for j in 0..cur_k {
            block_slot += 1;
            send_slots[j] = block_slot;
            if sys_lost[offset + j] {
                lost_local.push(j);
            } else {
                present_data.push((j, payloads[offset + j].clone()));
            }
        }

        let missing = lost_local.len();
        let mut present_repairs = Vec::with_capacity(cur_r);
        let mut recovery_slot: Option<usize> = None;

        for rep in repairs {
            block_slot += 1;
            if block_rep_rng.next_f64() >= loss_rate {
                present_repairs.push(rep);
                if missing > 0 && recovery_slot.is_none() && present_repairs.len() >= missing {
                    recovery_slot = Some(block_slot);
                }
            }
        }

        if let Some(rec_slot) = recovery_slot {
            let decoded = CauchyFecDecoder::decode_block(cur_k, cur_r, &present_data, &present_repairs)
                .expect("Cauchy block recovery succeeds");
            for &j in &lost_local {
                assert_eq!(
                    decoded[j],
                    payloads[offset + j],
                    "Cauchy block FEC byte-for-byte mismatch"
                );
                block_fec_recovered += 1;
                block_delay_sum += (rec_slot - send_slots[j]) as u64;
            }
        }

        offset += cur_k;
        block_id = block_id.wrapping_add(1);
    }

    let sw_rlnc_avg_recovery_delay_pkts = if sw_rlnc_recovered > 0 {
        rlnc_delay_sum as f64 / sw_rlnc_recovered as f64
    } else {
        0.0
    };
    let block_fec_avg_recovery_delay_pkts = if block_fec_recovered > 0 {
        block_delay_sum as f64 / block_fec_recovered as f64
    } else {
        0.0
    };
    let delay_speedup_factor = if sw_rlnc_avg_recovery_delay_pkts > 0.0 {
        block_fec_avg_recovery_delay_pkts / sw_rlnc_avg_recovery_delay_pkts
    } else {
        1.0
    };

    SwRlncBenchResult {
        total_packets,
        lost_packets,
        sw_rlnc_recovered,
        block_fec_recovered,
        sw_rlnc_avg_recovery_delay_pkts,
        block_fec_avg_recovery_delay_pkts,
        delay_speedup_factor,
    }
}

// ============================================================================
// Breakthrough 3: Critically-Damped 2nd-Order Hamiltonian GDVC (H-GDVC) &
//                 KKT Convex Multi-Path Water-Filling Scheduler
// ============================================================================

/// Parameters for the critically-damped 2nd-order Hamiltonian GDVC controller:
/// $\ddot{q} + 2\zeta\omega_n \dot{q} + \omega_n^2 (q - q_{\text{target}}) = 0$.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct HamiltonianGdvcParams {
    /// Undamped natural frequency $\omega_n > 0$.
    pub omega_n: f64,
    /// Damping ratio $\zeta$ (`1.0` = critically damped: fastest non-oscillatory decay).
    pub zeta: f64,
    /// Predictive inertial acceleration lead gain $\lambda_{\text{accel}}$.
    pub lambda_accel: f64,
    /// Congestion-correlated loss penalty weight $\gamma_{\text{loss}}$.
    pub gamma_loss: f64,
    /// Equilibrium target normalized queueing delay ratio $q_{\text{target}} = q / d_{\min}$.
    pub target_queue_ratio: f64,
    /// Smooth sigmoid steepness $\kappa$.
    pub kappa: f64,
    /// Lower pacing gain bound $G_{\min}$.
    pub g_min: f64,
    /// Upper pacing gain bound $G_{\max}$.
    pub g_max: f64,
}

impl Default for HamiltonianGdvcParams {
    fn default() -> Self {
        Self {
            omega_n: 1.6,
            zeta: 1.0,
            lambda_accel: 0.85,
            gamma_loss: 6.0,
            target_queue_ratio: 0.05,
            kappa: 2.4,
            g_min: 0.72,
            g_max: 1.28,
        }
    }
}

impl HamiltonianGdvcParams {
    /// Compute the exact complex eigenvalues `(re1, im1), (re2, im2)` of the
    /// characteristic polynomial $s^2 + 2\zeta\omega_n s + \omega_n^2 = 0$.
    ///
    /// At critical damping ($\zeta = 1.0$, $\omega_n > 0$), both eigenvalues are
    /// strictly negative real with zero imaginary part: $(-\omega_n, 0)$ and $(-\omega_n, 0)$.
    pub fn characteristic_eigenvalues(&self) -> ((f64, f64), (f64, f64)) {
        let wn = if self.omega_n.is_finite() {
            self.omega_n.abs()
        } else {
            0.0
        };
        let zeta = if self.zeta.is_finite() {
            self.zeta
        } else {
            1.0
        };
        let disc = zeta * zeta - 1.0;
        let re_center = -zeta * wn;
        if disc >= 0.0 {
            let root = wn * disc.sqrt();
            ((re_center + root, 0.0), (re_center - root, 0.0))
        } else {
            let im = wn * (-disc).sqrt();
            ((re_center, im), (re_center, -im))
        }
    }

    /// Evaluate the positive-definite Hamiltonian Lyapunov energy functional
    /// $V(q_{\text{err}}, \dot{q}) = \frac{1}{2}\omega_n^2 q_{\text{err}}^2 + \frac{1}{2}\dot{q}^2 \ge 0$.
    #[inline]
    pub fn lyapunov_energy(&self, q_err: f64, q_dot: f64) -> f64 {
        if !self.omega_n.is_finite() || !q_err.is_finite() || !q_dot.is_finite() {
            return 0.0;
        }
        0.5 * self.omega_n * self.omega_n * q_err * q_err + 0.5 * q_dot * q_dot
    }

    /// Evaluate the smooth bounded Hamiltonian pacing gain in `[g_min, g_max]`.
    ///
    /// Strictly bounded and NaN / $\pm\infty$-safe for all inputs.
    #[inline]
    pub fn evaluate_gain(
        &self,
        q_ratio: f64,
        q_dot_norm: f64,
        q_ddot_norm: f64,
        p_cong: f64,
    ) -> f64 {
        let g_lo = if self.g_min.is_finite() && self.g_max.is_finite() {
            self.g_min.min(self.g_max)
        } else {
            0.72
        };
        let g_hi = if self.g_min.is_finite() && self.g_max.is_finite() {
            self.g_min.max(self.g_max)
        } else {
            1.28
        };

        if q_ratio.is_nan()
            || q_dot_norm.is_nan()
            || q_ddot_norm.is_nan()
            || p_cong.is_nan()
            || self.omega_n.is_nan()
            || self.zeta.is_nan()
            || self.kappa.is_nan()
        {
            return 0.5 * (g_lo + g_hi);
        }

        let sanitize_term = |x: f64| -> f64 {
            if x.is_infinite() {
                if x.is_sign_positive() {
                    1e6
                } else {
                    -1e6
                }
            } else {
                x.clamp(-1e6, 1e6)
            }
        };

        let q_err = sanitize_term(q_ratio) - self.target_queue_ratio;
        let q_dot = sanitize_term(q_dot_norm);
        let q_ddot = sanitize_term(q_ddot_norm);
        let loss_c = sanitize_term(p_cong).max(0.0);

        let psi = (self.omega_n * self.omega_n) * q_err
            + (2.0 * self.zeta * self.omega_n) * q_dot
            + self.lambda_accel * q_ddot
            + self.gamma_loss * loss_c;

        let arg = (self.kappa * psi).clamp(-60.0, 60.0);
        if arg.is_nan() {
            return 0.5 * (g_lo + g_hi);
        }
        let gain = g_lo + (g_hi - g_lo) / (1.0 + arg.exp());
        gain.clamp(g_lo, g_hi)
    }
}

/// Critically-Damped 2nd-Order Hamiltonian GDVC Congestion Controller (`H-GDVC`).
#[derive(Debug, Clone)]
pub struct HamiltonianGdvc {
    params: HamiltonianGdvcParams,
    mss: usize,
    cwnd_bytes: f64,
    min_rtt_us: u64,
    min_rtt_stamp_us: u64,
    srtt_us: f64,
    has_rtt: bool,
    q_ratio: f64,
    q_dot: f64,
    q_ddot: f64,
    cong_loss_ewma: f64,
    pacing_gain: f64,
    lyapunov_v: f64,
    est_bw_bps: f64,
    last_ack_us: u64,
    last_loss_trim_us: u64,
}

impl HamiltonianGdvc {
    /// Construct a new 2nd-order Hamiltonian GDVC congestion controller.
    pub fn new(params: HamiltonianGdvcParams, mss: usize, initial_cwnd: usize) -> Self {
        let mss = mss.max(256);
        let init_cwnd = initial_cwnd.max(2 * mss) as f64;
        let init_gain = params.evaluate_gain(0.0, 0.0, 0.0, 0.0);
        let init_v = params.lyapunov_energy(-params.target_queue_ratio, 0.0);

        Self {
            params,
            mss,
            cwnd_bytes: init_cwnd,
            min_rtt_us: 0,
            min_rtt_stamp_us: 0,
            srtt_us: 50_000.0,
            has_rtt: false,
            q_ratio: 0.0,
            q_dot: 0.0,
            q_ddot: 0.0,
            cong_loss_ewma: 0.0,
            pacing_gain: init_gain,
            lyapunov_v: init_v,
            est_bw_bps: 0.0,
            last_ack_us: 0,
            last_loss_trim_us: 0,
        }
    }

    /// Process an acknowledgment, updating normalized queue state $(q, \dot{q}, \ddot{q})$,
    /// Lyapunov energy $V(t)$, smooth Hamiltonian pacing gain, and `cwnd`.
    pub fn on_ack(
        &mut self,
        now_us: u64,
        bytes_acked: usize,
        rtt_us: u64,
        delivered_rate_bps: f64,
    ) {
        if bytes_acked == 0 {
            return;
        }

        let rtt_clamped = rtt_us.max(500);
        let rtt_f = rtt_clamped as f64;

        if !self.has_rtt {
            self.has_rtt = true;
            self.min_rtt_us = rtt_clamped;
            self.min_rtt_stamp_us = now_us;
            self.srtt_us = rtt_f;
            self.last_ack_us = now_us;
        } else {
            let min_rtt_window_us = 10_000_000u64;
            if rtt_clamped <= self.min_rtt_us
                || now_us.saturating_sub(self.min_rtt_stamp_us) > min_rtt_window_us
            {
                self.min_rtt_us = rtt_clamped;
                self.min_rtt_stamp_us = now_us;
            }
            self.srtt_us = 0.875 * self.srtt_us + 0.125 * rtt_f;
        }

        let d_min = (self.min_rtt_us.max(1_000)) as f64;
        let inst_q_ratio = ((rtt_f - d_min).max(0.0)) / d_min;

        let prev_q = self.q_ratio;
        self.q_ratio = 0.70 * self.q_ratio + 0.30 * inst_q_ratio;

        let dt_us = now_us.saturating_sub(self.last_ack_us) as f64;
        if dt_us > 0.0 {
            let dt_rtt = (dt_us / d_min).max(0.05);
            let raw_q_dot = ((self.q_ratio - prev_q) / dt_rtt).clamp(-4.0, 4.0);
            let prev_q_dot = self.q_dot;
            self.q_dot = 0.65 * self.q_dot + 0.35 * raw_q_dot;

            let raw_q_ddot = ((self.q_dot - prev_q_dot) / dt_rtt).clamp(-6.0, 6.0);
            self.q_ddot = 0.65 * self.q_ddot + 0.35 * raw_q_ddot;
            self.last_ack_us = now_us;
        }

        let q_err = self.q_ratio - self.params.target_queue_ratio;
        self.lyapunov_v = self.params.lyapunov_energy(q_err, self.q_dot);

        // Decay congestion-correlated loss as clean bytes arrive.
        let mss_f = self.mss as f64;
        let rtt_frac = ((bytes_acked as f64) / self.cwnd_bytes.max(mss_f)).clamp(0.0, 0.5);
        self.cong_loss_ewma *= (-2.0 * rtt_frac).exp();

        if delivered_rate_bps.is_finite() && delivered_rate_bps > 0.0 {
            if self.est_bw_bps <= 0.0 {
                self.est_bw_bps = delivered_rate_bps;
            } else if delivered_rate_bps >= self.est_bw_bps {
                self.est_bw_bps = 0.65 * self.est_bw_bps + 0.35 * delivered_rate_bps;
            } else {
                self.est_bw_bps = 0.90 * self.est_bw_bps + 0.10 * delivered_rate_bps;
            }
        }

        self.pacing_gain = self
            .params
            .evaluate_gain(self.q_ratio, self.q_dot, self.q_ddot, self.cong_loss_ewma);

        // Smooth cwnd evolution driven by Hamiltonian gain deviation `(G - 1)`.
        let min_cwnd = 2.0 * mss_f;
        let max_cwnd = 64_000_000.0;
        let delta = self.cwnd_bytes * (self.pacing_gain - 1.0) * 1.5;
        let fair_nudge = if self.pacing_gain >= 1.0 {
            0.25 * (self.cwnd_bytes * mss_f).sqrt() * (self.pacing_gain - 1.0)
        } else {
            0.0
        };
        self.cwnd_bytes = (self.cwnd_bytes + rtt_frac * (delta + fair_nudge)).clamp(min_cwnd, max_cwnd);
    }

    /// Process a packet loss event with wireless-vs-congestion queue discrimination.
    pub fn on_loss(&mut self, now_us: u64, bytes_lost: usize) {
        if bytes_lost == 0 {
            return;
        }
        // Ignore isolated random wireless loss when standing queue is low.
        let wireless_thresh = (3.0 * self.params.target_queue_ratio).max(0.12);
        if self.q_ratio < wireless_thresh {
            return;
        }

        let mss_f = self.mss as f64;
        let loss_frac = ((bytes_lost as f64) / self.cwnd_bytes.max(mss_f)).clamp(0.01, 0.25);
        self.cong_loss_ewma = (self.cong_loss_ewma + 0.5 * loss_frac).min(1.0);
        self.pacing_gain = self
            .params
            .evaluate_gain(self.q_ratio, self.q_dot, self.q_ddot, self.cong_loss_ewma);

        let cooldown_us = self.srtt_us.max(10_000.0) as u64;
        if now_us >= self.last_loss_trim_us.saturating_add(cooldown_us) {
            self.cwnd_bytes = (self.cwnd_bytes * 0.90).max(2.0 * mss_f);
            self.last_loss_trim_us = now_us;
        }
    }

    /// Current congestion window in bytes.
    #[inline]
    pub fn cwnd_bytes(&self) -> usize {
        self.cwnd_bytes.round().max((2 * self.mss) as f64) as usize
    }

    /// Current bounded Hamiltonian pacing gain in `[g_min, g_max]`.
    #[inline]
    pub fn pacing_gain(&self) -> f64 {
        self.pacing_gain
    }

    /// Current Hamiltonian Lyapunov energy $V(q_{\text{err}}, \dot{q}) \ge 0$.
    #[inline]
    pub fn lyapunov_v(&self) -> f64 {
        self.lyapunov_v
    }
}

/// Real-time telemetry metrics for one transport path (e.g. Wi-Fi 6, 5G, LEO).
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct PathMetrics {
    pub id: u8,
    pub bandwidth_mbps: f64,
    pub rtt_ms: f64,
    pub loss_rate: f64,
}

impl PathMetrics {
    /// Effective loss-adjusted path goodput capacity $C_i = B_i (1 - \ell_i)$ in Mbps.
    #[inline]
    fn effective_goodput_mbps(&self) -> f64 {
        let bw = if self.bandwidth_mbps.is_finite() {
            self.bandwidth_mbps.max(0.0)
        } else {
            0.0
        };
        let loss = sanitize_prob(self.loss_rate, 0.0, 1.0);
        bw * (1.0 - loss)
    }

    #[inline]
    fn sanitized_rtt_ms(&self) -> f64 {
        if self.rtt_ms.is_finite() && self.rtt_ms > 0.0 {
            self.rtt_ms
        } else {
            f64::INFINITY
        }
    }
}

/// Optimal KKT multi-path water-filling allocation and bonding summary.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MultipathAllocation {
    /// Optimal simplex weights $w_i \ge 0$, $\sum_i w_i = 1$ aligned with input `paths`.
    pub weights: Vec<f64>,
    /// Sustainable bonded aggregate goodput in Mbps.
    pub aggregate_goodput_mbps: f64,
    /// Lowest-latency active path ID selected for urgent AI tokens / control frames.
    pub urgent_path_id: u8,
    /// RTT in milliseconds of `urgent_path_id`.
    pub urgent_latency_ms: f64,
    /// Best single-path effective goodput $\max_i C_i$ in Mbps.
    pub single_best_path_mbps: f64,
    /// Multi-path bonding gain factor `aggregate_goodput_mbps / single_best_path_mbps`.
    pub bonding_gain_factor: f64,
}

/// Strictly concave KKT Convex Multi-Path Water-Filling Scheduler.
#[derive(Debug, Default, Clone, Copy)]
pub struct MultipathWaterfillScheduler;

impl MultipathWaterfillScheduler {
    /// Solve the exact KKT optimality conditions for the strictly concave
    /// delay-penalized proportional-fair multi-path allocation problem:
    ///
    /// $$\max_{w \ge 0,\; \sum_i w_i = 1} \sum_i \left[ C_i \ln(w_i + \delta) - \mu \, C_{\text{tot}} \, \frac{d_i - d_{\min}}{d_{\min}} \, w_i \right]$$
    ///
    /// whose unique global solution is the water-filling law
    /// $w_i^*(\nu) = \max\!\left(0,\; \frac{C_i}{\nu + \mu C_{\text{tot}} \tilde{d}_i} - \delta\right)$
    /// with Lagrange multiplier $\nu^*$ solved by bisection to $10^{-12}$ accuracy.
    pub fn compute_waterfill(
        paths: &[PathMetrics],
        delay_sensitivity_mu: f64,
    ) -> MultipathAllocation {
        if paths.is_empty() {
            return MultipathAllocation {
                weights: Vec::new(),
                aggregate_goodput_mbps: 0.0,
                urgent_path_id: 0,
                urgent_latency_ms: 0.0,
                single_best_path_mbps: 0.0,
                bonding_gain_factor: 1.0,
            };
        }

        let mu = if delay_sensitivity_mu.is_finite() {
            delay_sensitivity_mu.max(0.0)
        } else {
            0.0
        };

        let caps: Vec<f64> = paths.iter().map(PathMetrics::effective_goodput_mbps).collect();
        let c_tot: f64 = caps.iter().sum();
        let single_best = caps.iter().copied().fold(0.0f64, f64::max);

        // Select urgent path: lowest RTT among paths with positive goodput (fallback: all paths).
        let mut best_urgent_idx = 0usize;
        let mut best_urgent_rtt = f64::INFINITY;
        let mut best_urgent_cap = -1.0f64;
        let has_positive_cap = c_tot > 0.0;
        for (i, p) in paths.iter().enumerate() {
            if has_positive_cap && caps[i] <= 0.0 {
                continue;
            }
            let rtt = p.sanitized_rtt_ms();
            if rtt < best_urgent_rtt
                || ((rtt - best_urgent_rtt).abs() <= 1e-9 && caps[i] > best_urgent_cap)
            {
                best_urgent_idx = i;
                best_urgent_rtt = rtt;
                best_urgent_cap = caps[i];
            }
        }
        let urgent_path_id = paths[best_urgent_idx].id;
        let urgent_latency_ms = if best_urgent_rtt.is_finite() {
            best_urgent_rtt
        } else {
            0.0
        };

        if c_tot <= 0.0 {
            let mut weights = vec![0.0; paths.len()];
            weights[best_urgent_idx] = 1.0;
            return MultipathAllocation {
                weights,
                aggregate_goodput_mbps: 0.0,
                urgent_path_id,
                urgent_latency_ms,
                single_best_path_mbps: 0.0,
                bonding_gain_factor: 1.0,
            };
        }

        // Normalized excess latency d_tilde_i = (d_i - d_min) / d_min >= 0.
        let d_min = best_urgent_rtt.max(0.1);
        let penalties: Vec<f64> = paths
            .iter()
            .map(|p| {
                let rtt = p.sanitized_rtt_ms();
                let excess = if rtt.is_finite() {
                    ((rtt - d_min).max(0.0)) / d_min
                } else {
                    1e6
                };
                mu * c_tot * excess
            })
            .collect();

        // Exact KKT water-filling via monotone bisection on Lagrange multiplier `nu`.
        let delta = 1e-9;
        let eval_weights = |nu: f64| -> Vec<f64> {
            caps.iter()
                .zip(penalties.iter())
                .map(|(&c_i, &pen_i)| {
                    if c_i <= 0.0 {
                        0.0
                    } else {
                        let denom = nu + pen_i;
                        if denom <= 0.0 {
                            1.0
                        } else {
                            (c_i / denom - delta).max(0.0)
                        }
                    }
                })
                .collect()
        };

        let mut lo = 1e-12f64;
        let mut hi = c_tot * 2.0 + 1.0;
        // Expand `hi` until sum(w(hi)) <= 1.0.
        while eval_weights(hi).iter().sum::<f64>() > 1.0 {
            hi *= 2.0;
        }
        // Shrink `lo` until sum(w(lo)) >= 1.0.
        while eval_weights(lo).iter().sum::<f64>() < 1.0 && lo > 1e-18 {
            lo *= 0.5;
        }

        for _ in 0..80 {
            let mid = 0.5 * (lo + hi);
            let sum: f64 = eval_weights(mid).iter().sum();
            if sum > 1.0 {
                lo = mid;
            } else {
                hi = mid;
            }
        }

        let mut weights = eval_weights(0.5 * (lo + hi));
        let w_sum: f64 = weights.iter().sum();
        if w_sum > 0.0 {
            for w in &mut weights {
                *w /= w_sum;
            }
        } else {
            weights[best_urgent_idx] = 1.0;
        }

        // Sustainable aggregate bonded goodput under weight split `weights`:
        // R_agg = min_{i : w_i > 0} (C_i / w_i), capped at total capacity sum(C_i).
        let mut agg = f64::INFINITY;
        for (&c_i, &w_i) in caps.iter().zip(weights.iter()) {
            if w_i > 1e-12 {
                agg = agg.min(c_i / w_i);
            }
        }
        let aggregate_goodput_mbps = if agg.is_finite() {
            agg.min(c_tot)
        } else {
            0.0
        };
        let bonding_gain_factor = if single_best > 0.0 {
            aggregate_goodput_mbps / single_best
        } else {
            1.0
        };

        MultipathAllocation {
            weights,
            aggregate_goodput_mbps,
            urgent_path_id,
            urgent_latency_ms,
            single_best_path_mbps: single_best,
            bonding_gain_factor,
        }
    }

    /// Select the physical path ID for a packet:
    /// - Urgent lanes (AI token stream / control) route directly to the lowest-RTT path.
    /// - Bulk lanes use low-discrepancy golden-ratio weighted scheduling across all
    ///   active paths matching `alloc.weights`.
    pub fn select_path_for_lane(
        paths: &[PathMetrics],
        alloc: &MultipathAllocation,
        is_urgent: bool,
        seq: u64,
    ) -> u8 {
        if paths.is_empty() {
            return 0;
        }
        if is_urgent || alloc.weights.len() != paths.len() {
            return alloc.urgent_path_id;
        }

        // Kronecker golden-ratio sequence in [0, 1): optimal O(log N / N) discrepancy
        // so packet shares converge tightly to `alloc.weights` without bursty clumping.
        const GOLDEN_64: u64 = 0x9E37_79B9_7F4A_7C15;
        let u = (seq.wrapping_add(1).wrapping_mul(GOLDEN_64) as f64) / ((u64::MAX as f64) + 1.0);

        let mut acc = 0.0f64;
        let mut last_active_id = alloc.urgent_path_id;
        for (p, &w) in paths.iter().zip(alloc.weights.iter()) {
            if w > 0.0 {
                last_active_id = p.id;
                acc += w;
                if u < acc {
                    return p.id;
                }
            }
        }
        last_active_id
    }
}

// ============================================================================
// Breakthrough 4: Pure Safe-Rust 32-Bit rANS Entropy Coder with Shannon Gate
//                 (AdaptiveRansCodec)
// ============================================================================

/// Lower bound of the 32-bit byte-renormalizing rANS state $L = 2^{16}$.
const RANS_L: u32 = 1 << 16;
/// Bit width of the normalized symbol frequency scale ($M = 2^{12} = 4096$).
const RANS_SCALE_BITS: u32 = 12;
/// Total normalized frequency mass $M = 4096$.
const RANS_SCALE: u32 = 1 << RANS_SCALE_BITS;
/// Bitmask `M - 1 = 4095`.
const RANS_SCALE_MASK: u32 = RANS_SCALE - 1;
/// Minimum payload size eligible for rANS compression.
const RANS_MIN_COMPRESS_LEN: usize = 32;
/// Empirical Shannon entropy gate above which raw bypass avoids expansion.
const RANS_ENTROPY_GATE_BPB: f64 = 7.65;
/// Wire tag for uncompressed zero-expansion passthrough.
const RANS_TAG_RAW: u8 = 0x00;
/// Wire tag for 32-bit rANS compressed payload.
const RANS_TAG_COMPRESSED: u8 = 0x01;

/// Compute the exact empirical Shannon entropy $H(X) = -\sum_i p_i \log_2 p_i \in [0.0, 8.0]$
/// in bits per byte.
pub fn shannon_entropy_bits_per_byte(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / n;
            h -= p * p.log2();
        }
    }
    h.clamp(0.0, 8.0)
}

/// Output of `AdaptiveRansCodec::encode` with empirical and achieved bitrate telemetry.
#[derive(Debug, Clone)]
pub struct RansEncodeResult {
    pub compressed: bool,
    pub bytes: Vec<u8>,
    pub empirical_entropy_bpb: f64,
    pub achieved_bpb: f64,
}

/// Pure safe-Rust 32-bit Range Asymmetric Numeral Systems (rANS) entropy codec
/// with automatic Shannon entropy gating and fail-closed decompression.
#[derive(Debug, Default, Clone, Copy)]
pub struct AdaptiveRansCodec;

impl AdaptiveRansCodec {
    /// Encode `input` using 32-bit rANS with a 12-bit sparse frequency table,
    /// automatically bypassing compression (`0x00 || raw`) if `input.len() < 32`,
    /// empirical entropy exceeds `7.65` bits/byte, or compressed size is not strictly
    /// smaller than raw size.
    pub fn encode(input: &[u8]) -> RansEncodeResult {
        let empirical_entropy_bpb = shannon_entropy_bits_per_byte(input);

        let make_bypass = || -> RansEncodeResult {
            let mut bytes = Vec::with_capacity(1 + input.len());
            bytes.push(RANS_TAG_RAW);
            bytes.extend_from_slice(input);
            let achieved_bpb = if input.is_empty() {
                0.0
            } else {
                (bytes.len() as f64 * 8.0) / (input.len() as f64)
            };
            RansEncodeResult {
                compressed: false,
                bytes,
                empirical_entropy_bpb,
                achieved_bpb,
            }
        };

        if input.len() < RANS_MIN_COMPRESS_LEN
            || input.len() > u32::MAX as usize
            || empirical_entropy_bpb > RANS_ENTROPY_GATE_BPB
        {
            return make_bypass();
        }

        // Count symbol occurrences.
        let mut counts = [0u64; 256];
        for &b in input {
            counts[b as usize] += 1;
        }

        // Quantize empirical frequencies onto exact 12-bit scale (sum == 4096, every present >= 1).
        let freqs = normalize_frequencies_12bit(&counts, input.len());

        // Build CDF table and sparse symbol list.
        let mut cdfs = [0u16; 256];
        let mut sparse: Vec<(u8, u16)> = Vec::new();
        let mut cum: u32 = 0;
        for sym in 0..256usize {
            let f = freqs[sym];
            if f > 0 {
                cdfs[sym] = cum as u16;
                cum += f as u32;
                sparse.push((sym as u8, f));
            }
        }
        debug_assert_eq!(cum, RANS_SCALE);

        // Reverse-encode symbols with exact 32-bit byte-renormalizing rANS.
        let mut stream: Vec<u8> = Vec::with_capacity(input.len());
        let mut state: u32 = RANS_L;
        for &sym in input.iter().rev() {
            let freq = freqs[sym as usize] as u32;
            let cdf = cdfs[sym as usize] as u32;
            let x_max = ((RANS_L >> RANS_SCALE_BITS) << 8) * freq;
            while state >= x_max {
                stream.push((state & 0xFF) as u8);
                state >>= 8;
            }
            state = ((state / freq) << RANS_SCALE_BITS) + (state % freq) + cdf;
        }

        // Assemble wire payload:
        // [0x01][orig_len: u32 LE][num_syms: u16 LE][(sym: u8, freq: u16 LE)*][stream][state: u32 LE]
        let total_len = 1 + 4 + 2 + sparse.len() * 3 + stream.len() + 4;
        if total_len >= input.len() {
            return make_bypass();
        }

        let mut wire = Vec::with_capacity(total_len);
        wire.push(RANS_TAG_COMPRESSED);
        wire.extend_from_slice(&(input.len() as u32).to_le_bytes());
        wire.extend_from_slice(&(sparse.len() as u16).to_le_bytes());
        for &(sym, freq) in &sparse {
            wire.push(sym);
            wire.extend_from_slice(&freq.to_le_bytes());
        }
        wire.extend_from_slice(&stream);
        wire.extend_from_slice(&state.to_le_bytes());

        let achieved_bpb = (wire.len() as f64 * 8.0) / (input.len() as f64);
        RansEncodeResult {
            compressed: true,
            bytes: wire,
            empirical_entropy_bpb,
            achieved_bpb,
        }
    }

    /// Fail-closed decoder for `AdaptiveRansCodec` wire payloads.
    ///
    /// Enforces `orig_len <= max_output_len` BEFORE allocation, validates all
    /// frequency invariants ($\sum f_s = 4096$, $f_s \ge 1$, unique symbols), and
    /// checks final rANS state & stream consumption with zero panics on any input.
    pub fn decode(wire: &[u8], max_output_len: usize) -> Result<Vec<u8>, FrontierError> {
        let Some(&tag) = wire.first() else {
            return Err(FrontierError::CorruptInput);
        };

        match tag {
            RANS_TAG_RAW => {
                let raw = &wire[1..];
                if raw.len() > max_output_len {
                    return Err(FrontierError::BufferTooSmall);
                }
                Ok(raw.to_vec())
            }
            RANS_TAG_COMPRESSED => {
                // Minimum frame: 1 (tag) + 4 (orig_len) + 2 (num_syms) + 4 (final state) = 11 bytes.
                if wire.len() < 11 {
                    return Err(FrontierError::CorruptInput);
                }
                let orig_len = u32::from_le_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize;
                if orig_len > max_output_len {
                    return Err(FrontierError::BufferTooSmall);
                }

                let num_syms = u16::from_le_bytes([wire[5], wire[6]]) as usize;
                if num_syms == 0 || num_syms > 256 {
                    return Err(FrontierError::CorruptInput);
                }

                let table_bytes = num_syms * 3;
                let stream_start = 7 + table_bytes;
                if stream_start + 4 > wire.len() {
                    return Err(FrontierError::CorruptInput);
                }

                let mut freqs = [0u16; 256];
                let mut cdfs = [0u16; 256];
                let mut slot_to_sym = [0u8; RANS_SCALE as usize];
                let mut cum: u32 = 0;
                let mut prev_sym: Option<u8> = None;

                for i in 0..num_syms {
                    let off = 7 + i * 3;
                    let sym = wire[off];
                    let freq = u16::from_le_bytes([wire[off + 1], wire[off + 2]]);
                    if let Some(ps) = prev_sym {
                        if sym <= ps {
                            return Err(FrontierError::CorruptInput);
                        }
                    }
                    prev_sym = Some(sym);

                    if freq == 0 || (freq as u32) > RANS_SCALE {
                        return Err(FrontierError::CorruptInput);
                    }
                    let next_cum = cum.saturating_add(freq as u32);
                    if next_cum > RANS_SCALE {
                        return Err(FrontierError::CorruptInput);
                    }

                    freqs[sym as usize] = freq;
                    cdfs[sym as usize] = cum as u16;
                    slot_to_sym[cum as usize..next_cum as usize].fill(sym);
                    cum = next_cum;
                }

                if cum != RANS_SCALE {
                    return Err(FrontierError::CorruptInput);
                }

                let state_off = wire.len() - 4;
                let mut state = u32::from_le_bytes([
                    wire[state_off],
                    wire[state_off + 1],
                    wire[state_off + 2],
                    wire[state_off + 3],
                ]);
                if !(RANS_L..(RANS_L << 8)).contains(&state) {
                    return Err(FrontierError::CorruptInput);
                }

                let bitstream = &wire[stream_start..state_off];
                let mut pos = bitstream.len();
                let mut out = Vec::with_capacity(orig_len);

                for _ in 0..orig_len {
                    let slot = state & RANS_SCALE_MASK;
                    let sym = slot_to_sym[slot as usize];
                    let freq = freqs[sym as usize] as u32;
                    let cdf = cdfs[sym as usize] as u32;
                    out.push(sym);

                    state = freq * (state >> RANS_SCALE_BITS) + (slot - cdf);
                    while state < RANS_L {
                        if pos == 0 {
                            return Err(FrontierError::CorruptInput);
                        }
                        pos -= 1;
                        state = (state << 8) | (bitstream[pos] as u32);
                    }
                }

                // Exact bijection check: all emitted bytes consumed and state returned to RANS_L.
                if pos != 0 || state != RANS_L {
                    return Err(FrontierError::CorruptInput);
                }

                Ok(out)
            }
            _ => Err(FrontierError::CorruptInput),
        }
    }
}

/// Information-theoretically optimal 12-bit frequency normalization guaranteeing
/// $\sum_{s} f_s = 4096$ and $f_s \ge 1$ for every symbol with `counts[s] > 0`.
fn normalize_frequencies_12bit(counts: &[u64; 256], total: usize) -> [u16; 256] {
    let mut freqs = [0u16; 256];
    let total_f = total as f64;
    let scale_f = RANS_SCALE as f64;
    let mut sum: u32 = 0;

    for sym in 0..256usize {
        if counts[sym] > 0 {
            let scaled = ((counts[sym] as f64) * scale_f / total_f).round() as u32;
            let f = scaled.clamp(1, RANS_SCALE) as u16;
            freqs[sym] = f;
            sum += f as u32;
        }
    }

    // Increment symbols yielding maximum log-likelihood gain until sum == 4096.
    while sum < RANS_SCALE {
        let mut best_sym = 0usize;
        let mut best_gain = -1.0f64;
        for sym in 0..256usize {
            if freqs[sym] > 0 {
                let f = freqs[sym] as f64;
                let gain = (counts[sym] as f64) * ((f + 1.0) / f).ln();
                if gain > best_gain {
                    best_gain = gain;
                    best_sym = sym;
                }
            }
        }
        freqs[best_sym] += 1;
        sum += 1;
    }

    // Decrement symbols incurring minimum log-likelihood loss (preserving f >= 1) until sum == 4096.
    while sum > RANS_SCALE {
        let mut best_sym = 0usize;
        let mut best_loss = f64::INFINITY;
        for sym in 0..256usize {
            if freqs[sym] > 1 {
                let f = freqs[sym] as f64;
                let loss = (counts[sym] as f64) * (f / (f - 1.0)).ln();
                if loss < best_loss {
                    best_loss = loss;
                    best_sym = sym;
                }
            }
        }
        freqs[best_sym] -= 1;
        sum -= 1;
    }

    freqs
}

// ============================================================================
// Comprehensive Unit Tests for All 4 Breakthroughs
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Breakthrough 1: HM-BFEC Tests ----

    #[test]
    fn hm_bfec_hmm_convergence_and_burst_detection() {
        let ch = GilbertElliottChannel {
            p_gb: 0.015,
            p_bg: 0.125, // mean burst length = 8.0
            loss_g: 0.002,
            loss_b: 0.85,
        };
        let steady = ch.steady_state_loss();
        assert!((ch.mean_burst_len() - 8.0).abs() < 1e-9);
        assert!(steady > 0.08 && steady < 0.11, "steady loss = {steady}");

        let trace = ch.sample_loss_sequence(20_000, 0xCAFE_BABE);
        let mut hmm = GilbertElliottHmm::new(ch.p_gb, ch.p_bg, ch.loss_g, ch.loss_b);
        for &lost in &trace {
            hmm.observe(lost);
        }

        // Converged loss estimate and burst-length estimate stay close to channel ground truth.
        assert!(
            (hmm.estimated_loss() - steady).abs() < 0.03,
            "est_loss={} vs steady={}",
            hmm.estimated_loss(),
            steady
        );
        assert!(
            hmm.estimated_mean_burst() > 4.5 && hmm.estimated_mean_burst() < 14.0,
            "est_mean_burst={}",
            hmm.estimated_mean_burst()
        );

        // Posterior reacts sharply to a burst of consecutive losses vs clean arrivals.
        for _ in 0..5 {
            hmm.observe(true);
        }
        assert!(
            hmm.burst_posterior() > 0.95,
            "posterior during burst = {}",
            hmm.burst_posterior()
        );
        for _ in 0..10 {
            hmm.observe(false);
        }
        assert!(
            hmm.burst_posterior() < 0.05,
            "posterior after clean run = {}",
            hmm.burst_posterior()
        );

        // Interleaving lowers required repair budget and finds D* > 1 on bursty channel.
        let d_opt = hmm.optimal_interleave_depth(16, 4, 240, 0.02);
        assert!(d_opt >= 2, "expected interleaving depth >= 2, got {d_opt}");
        let r_uninterleaved = hmm.recommended_burst_repair(16, 1, 16, 0.01);
        let r_interleaved = hmm.recommended_burst_repair(16, 8, 16, 0.01);
        assert!(
            r_interleaved <= r_uninterleaved,
            "interleaved repair {r_interleaved} should not exceed uninterleaved {r_uninterleaved}"
        );
    }

    #[test]
    fn hm_bfec_interleaved_dramatically_beats_naive_block_fec() {
        let ch = GilbertElliottChannel {
            p_gb: 0.01,
            p_bg: 0.10, // mean burst = 10 packets
            loss_g: 0.001,
            loss_b: 0.90,
        };

        let cmp = BurstInterleavedFec::simulate_vs_naive_block_fec(ch, 16, 4, 8, 120, 42);
        assert_eq!(cmp.total_data_packets, 120 * 8 * 16);
        assert!(
            cmp.interleaved_residual_loss < cmp.naive_residual_loss,
            "interleaved {} should beat naive {}",
            cmp.interleaved_residual_loss,
            cmp.naive_residual_loss
        );
        assert!(
            cmp.improvement_factor > 2.0,
            "expected >2x burst improvement, got {:.2}x (naive={} vs interleaved={})",
            cmp.improvement_factor,
            cmp.naive_unrecovered_packets,
            cmp.interleaved_unrecovered_packets
        );
    }

    // ---- Breakthrough 2: SW-RLNC Tests ----

    #[test]
    fn sw_rlnc_byte_for_byte_streaming_recovery_and_purge() {
        let mut enc = SlidingWindowRlncEncoder::new(16);
        let mut dec = SlidingWindowRlncDecoder::new();

        // Variable-length payloads including empty and multi-hundred-byte payloads.
        let payloads: Vec<Vec<u8>> = (0..12)
            .map(|i| {
                if i == 3 {
                    Vec::new()
                } else {
                    (0..(30 + i * 19)).map(|j| ((i * 37 + j * 13) & 0xFF) as u8).collect()
                }
            })
            .collect();

        // Drop packets 1, 3, and 7.
        let dropped = [1usize, 3, 7];
        let mut recovered_map: BTreeMap<u64, Vec<u8>> = BTreeMap::new();

        for (seq, p) in payloads.iter().enumerate() {
            enc.push_systematic(seq as u64, p);
            if !dropped.contains(&seq) {
                for (rseq, rp) in dec.on_systematic(seq as u64, p) {
                    recovered_map.insert(rseq, rp);
                }
            }
            // Emit repair right after seq 4 (should recover both 1 & 3 once 2 repairs arrive).
            if seq == 2 || seq == 4 || seq == 8 || seq == 11 {
                let rep = enc.emit_repair((seq as u32) + 100).expect("emit repair");
                for (rseq, rp) in dec.on_repair(rep) {
                    recovered_map.insert(rseq, rp);
                }
            }
        }

        for &d in &dropped {
            assert_eq!(
                recovered_map.get(&(d as u64)),
                Some(&payloads[d]),
                "missing or mismatched SW-RLNC recovery for seq {d}"
            );
        }

        // Slide window and purge history cleanly.
        enc.ack_up_to(11);
        dec.purge_below(12);
        assert_eq!(enc.emit_repair(999), Err(FrontierError::InvalidParams));
    }

    #[test]
    fn sw_rlnc_beats_block_fec_recovery_delay() {
        let res = benchmark_sw_rlnc_vs_block_fec(1_200, 0.06, 4, 24, 0xDEAD_BEEF);
        assert!(res.lost_packets > 30);
        assert!(
            res.sw_rlnc_recovered >= (res.lost_packets * 85) / 100,
            "SW-RLNC recovered {}/{}",
            res.sw_rlnc_recovered,
            res.lost_packets
        );
        assert!(
            res.delay_speedup_factor > 1.8,
            "expected substantial delay speedup, got {:.2}x (SW-RLNC={:.2} pkts vs Block={:.2} pkts)",
            res.delay_speedup_factor,
            res.sw_rlnc_avg_recovery_delay_pkts,
            res.block_fec_avg_recovery_delay_pkts
        );
    }

    // ---- Breakthrough 3: H-GDVC & KKT Multi-Path Tests ----

    #[test]
    fn h_gdvc_critical_damping_lyapunov_decay_and_nan_safety() {
        let params = HamiltonianGdvcParams::default();
        let ((re1, im1), (re2, im2)) = params.characteristic_eigenvalues();
        assert!(re1 < 0.0 && re2 < 0.0, "eigenvalues must lie in open LHP");
        assert_eq!(im1, 0.0);
        assert_eq!(im2, 0.0);
        assert!((re1 - (-params.omega_n)).abs() < 1e-12);
        assert!((re2 - (-params.omega_n)).abs() < 1e-12);

        // NaN / Inf safety for evaluate_gain.
        for g in [
            params.evaluate_gain(f64::NAN, 0.0, 0.0, 0.0),
            params.evaluate_gain(f64::INFINITY, f64::INFINITY, f64::INFINITY, 1.0),
            params.evaluate_gain(f64::NEG_INFINITY, f64::NEG_INFINITY, 0.0, 0.0),
            params.evaluate_gain(0.05, 0.0, 0.0, 0.0),
        ] {
            assert!(g.is_finite() && g >= params.g_min && g <= params.g_max);
        }

        // Verify equilibrium gain == 1.0 and Lyapunov energy decays as queue settles.
        let g_eq = params.evaluate_gain(params.target_queue_ratio, 0.0, 0.0, 0.0);
        assert!((g_eq - 1.0).abs() < 1e-12);

        let mut cc = HamiltonianGdvc::new(params, 1200, 12_000);
        // Prime baseline min_rtt = 20 ms, then inject a transient queue spike (40 ms).
        cc.on_ack(20_000, 1200, 20_000, 50_000_000.0);
        cc.on_ack(40_000, 1200, 40_000, 50_000_000.0);
        cc.on_ack(60_000, 1200, 40_000, 50_000_000.0);
        let v_peak = cc.lyapunov_v();
        let g_congested = cc.pacing_gain();
        assert!(g_congested < 1.0, "must drain on elevated queue, got {g_congested}");

        // Settle RTT to equilibrium target (20 ms * 1.05 = 21 ms) and verify Lyapunov decay.
        let mut now = 80_000u64;
        for _ in 0..40 {
            cc.on_ack(now, 1200, 21_000, 50_000_000.0);
            now += 20_000;
        }
        let v_settled = cc.lyapunov_v();
        assert!(
            v_settled < v_peak * 0.05,
            "Lyapunov V must decay sharply: peak={v_peak} -> settled={v_settled}"
        );
        assert!(cc.cwnd_bytes() >= 2400);

        // Wireless loss immunity at low queue vs congestion reaction at high queue.
        let cwnd_before = cc.cwnd_bytes();
        cc.on_loss(now + 10_000, 2400);
        assert_eq!(cc.cwnd_bytes(), cwnd_before, "low-queue wireless loss must not cut cwnd");
    }

    #[test]
    fn kkt_multipath_waterfill_bonding_and_urgent_routing() {
        let paths = [
            PathMetrics {
                id: 1,
                bandwidth_mbps: 100.0,
                rtt_ms: 12.0,
                loss_rate: 0.005,
            },
            PathMetrics {
                id: 2,
                bandwidth_mbps: 60.0,
                rtt_ms: 28.0,
                loss_rate: 0.015,
            },
            PathMetrics {
                id: 3,
                bandwidth_mbps: 30.0,
                rtt_ms: 48.0,
                loss_rate: 0.02,
            },
        ];

        // Pure throughput bonding (mu = 0.0) achieves exact sum of effective capacities.
        let alloc_bulk = MultipathWaterfillScheduler::compute_waterfill(&paths, 0.0);
        let w_sum: f64 = alloc_bulk.weights.iter().sum();
        assert!((w_sum - 1.0).abs() < 1e-9);
        assert_eq!(alloc_bulk.urgent_path_id, 1);
        assert!((alloc_bulk.urgent_latency_ms - 12.0).abs() < 1e-9);
        assert!(
            alloc_bulk.bonding_gain_factor > 1.85,
            "expected strong 3-path bonding gain, got {:.3}",
            alloc_bulk.bonding_gain_factor
        );

        // Increasing delay sensitivity shifts weight monotonically toward the fastest path.
        let alloc_low_lat = MultipathWaterfillScheduler::compute_waterfill(&paths, 0.5);
        assert!(alloc_low_lat.weights[0] > alloc_bulk.weights[0]);

        // Urgent lane always routes to path 1; bulk lane matches waterfill shares tightly.
        let mut counts = [0usize; 3];
        for seq in 0..1_000u64 {
            assert_eq!(
                MultipathWaterfillScheduler::select_path_for_lane(&paths, &alloc_bulk, true, seq),
                1
            );
            let pid =
                MultipathWaterfillScheduler::select_path_for_lane(&paths, &alloc_bulk, false, seq);
            counts[(pid - 1) as usize] += 1;
        }
        for (i, &cnt) in counts.iter().enumerate() {
            let frac = cnt as f64 / 1_000.0;
            assert!(
                (frac - alloc_bulk.weights[i]).abs() < 0.01,
                "path {} share {:.4} deviated from weight {:.4}",
                i + 1,
                frac,
                alloc_bulk.weights[i]
            );
        }
    }

    // ---- Breakthrough 4: Adaptive 32-Bit rANS Tests ----

    #[test]
    fn rans_lossless_roundtrip_near_shannon_and_bypass() {
        // 1. Empty & tiny payloads bypass cleanly.
        for small in [&[][..], &[42u8][..], b"hello world!" as &[u8]] {
            let enc = AdaptiveRansCodec::encode(small);
            assert!(!enc.compressed);
            assert_eq!(AdaptiveRansCodec::decode(&enc.bytes, 1024).unwrap(), small);
        }

        // 2. Highly skewed telemetry / LLM JSON-like payload compresses near Shannon entropy.
        let mut skewed = Vec::with_capacity(8192);
        let template = b"{\"token\":\"hello\",\"prob\":0.9912,\"lane\":0,\"fin\":false}\n";
        while skewed.len() < 8192 {
            skewed.extend_from_slice(template);
        }
        let enc_skew = AdaptiveRansCodec::encode(&skewed);
        assert!(enc_skew.compressed);
        assert!(
            enc_skew.achieved_bpb < enc_skew.empirical_entropy_bpb + 0.25,
            "achieved {:.3} bpb vs Shannon {:.3} bpb",
            enc_skew.achieved_bpb,
            enc_skew.empirical_entropy_bpb
        );
        let dec_skew = AdaptiveRansCodec::decode(&enc_skew.bytes, skewed.len()).unwrap();
        assert_eq!(dec_skew, skewed);

        // 3. Single-symbol constant payload (0.0 bpb entropy).
        let constant = vec![0x7Au8; 4096];
        let enc_const = AdaptiveRansCodec::encode(&constant);
        assert!(enc_const.compressed);
        assert!(enc_const.bytes.len() < 32);
        assert_eq!(
            AdaptiveRansCodec::decode(&enc_const.bytes, constant.len()).unwrap(),
            constant
        );

        // 4. High-entropy incompressible (PRNG / ciphertext) triggers Shannon gate bypass.
        let mut rng = SplitMix64::new(0x9988_7766_5544_3322);
        let mut uniform = vec![0u8; 4096];
        for b in &mut uniform {
            *b = (rng.next_u64() & 0xFF) as u8;
        }
        let enc_uni = AdaptiveRansCodec::encode(&uniform);
        assert!(!enc_uni.compressed);
        assert!(enc_uni.empirical_entropy_bpb > 7.65);
        assert_eq!(enc_uni.bytes.len(), uniform.len() + 1);
        assert_eq!(
            AdaptiveRansCodec::decode(&enc_uni.bytes, uniform.len()).unwrap(),
            uniform
        );

        // 5. Decompression bomb protection rejects oversized orig_len before allocation.
        assert_eq!(
            AdaptiveRansCodec::decode(&enc_skew.bytes, 16),
            Err(FrontierError::BufferTooSmall)
        );
    }

    #[test]
    fn sw_rlnc_out_of_order_systematic_unlocks_buffered_repair_and_handles_duplicates() {
        let mut enc = SlidingWindowRlncEncoder::new(8);
        let mut dec = SlidingWindowRlncDecoder::new();

        let p0 = b"token-0: hello".to_vec();
        let p1 = b"token-1: world with extra bytes".to_vec();
        let p2 = b"token-2: frontier".to_vec();
        let p3 = b"t3".to_vec();

        enc.push_systematic(100, &p0);
        enc.push_systematic(101, &p1);
        enc.push_systematic(102, &p2);
        enc.push_systematic(103, &p3);

        // Emit repair while 101 and 103 are still missing.
        let rep = enc.emit_repair(77).expect("emit repair");
        assert!(dec.on_systematic(100, &p0).is_empty());
        assert!(dec.on_systematic(102, &p2).is_empty());

        // Feed the same repair twice (linearly dependent duplicate must be ignored cleanly).
        assert!(dec.on_repair(rep.clone()).is_empty());
        assert!(dec.on_repair(rep).is_empty());

        // Late arrival of systematic 103 must immediately solve and emit 101!
        let recs = dec.on_systematic(103, &p3);
        assert_eq!(recs, vec![(101, p1)]);
    }

    #[test]
    fn rans_all_256_symbols_skewed_and_64kib_roundtrip() {
        // Exact Shannon entropy oracle tests.
        assert_eq!(shannon_entropy_bits_per_byte(&[]), 0.0);
        assert_eq!(shannon_entropy_bits_per_byte(&[7u8; 256]), 0.0);
        let two_sym: Vec<u8> = (0..1000).map(|i| (i & 1) as u8).collect();
        assert!((shannon_entropy_bits_per_byte(&two_sym) - 1.0).abs() < 1e-12);
        let all_256_uniform: Vec<u8> = (0..4096).map(|i| (i & 0xFF) as u8).collect();
        assert!((shannon_entropy_bits_per_byte(&all_256_uniform) - 8.0).abs() < 1e-12);

        // Skewed 64 KiB payload containing EVERY byte value 0..=255 at least once.
        let mut skewed_all = Vec::with_capacity(65_536);
        for b in 0..=255u8 {
            skewed_all.push(b);
        }
        let mut rng = SplitMix64::new(0x1357_2468_ABCD_EF01);
        while skewed_all.len() < 65_536 {
            let u = rng.next_f64();
            let sym = if u < 0.65 {
                b' '
            } else if u < 0.85 {
                b'e'
            } else if u < 0.95 {
                b't'
            } else {
                (rng.next_u64() & 0x1F) as u8 + b'a'
            };
            skewed_all.push(sym);
        }

        let enc = AdaptiveRansCodec::encode(&skewed_all);
        assert!(enc.compressed);
        // Includes 256 * 3 = 768 B sparse table (~0.094 bpb) + 12-bit floor for 220 singleton symbols.
        assert!(
            enc.achieved_bpb < enc.empirical_entropy_bpb + 0.20,
            "64KiB achieved {:.4} bpb vs Shannon {:.4} bpb",
            enc.achieved_bpb,
            enc.empirical_entropy_bpb
        );
        let dec = AdaptiveRansCodec::decode(&enc.bytes, skewed_all.len()).unwrap();
        assert_eq!(dec, skewed_all);
    }

    #[test]
    fn frontier_edge_cases_multipath_dead_path_and_hmm_adaptation() {
        // Empty and single-path multipath allocations.
        let empty = MultipathWaterfillScheduler::compute_waterfill(&[], 0.1);
        assert!(empty.weights.is_empty());
        assert_eq!(
            MultipathWaterfillScheduler::select_path_for_lane(&[], &empty, false, 0),
            0
        );

        let mixed = [
            PathMetrics {
                id: 10,
                bandwidth_mbps: 80.0,
                rtt_ms: 15.0,
                loss_rate: 0.01,
            },
            PathMetrics {
                id: 20,
                bandwidth_mbps: 0.0, // dead path
                rtt_ms: 5.0,
                loss_rate: 1.0,
            },
        ];
        let alloc = MultipathWaterfillScheduler::compute_waterfill(&mixed, 0.1);
        assert_eq!(alloc.urgent_path_id, 10);
        assert!((alloc.weights[0] - 1.0).abs() < 1e-9);
        assert_eq!(alloc.weights[1], 0.0);
        for seq in 0..50 {
            assert_eq!(
                MultipathWaterfillScheduler::select_path_for_lane(&mixed, &alloc, false, seq),
                10
            );
        }

        // H-GDVC underdamped vs overdamped eigenvalues and predictive acceleration damping.
        let under = HamiltonianGdvcParams {
            zeta: 0.5,
            omega_n: 2.0,
            ..Default::default()
        };
        let ((r1, i1), (r2, i2)) = under.characteristic_eigenvalues();
        assert!((r1 + 1.0).abs() < 1e-12 && (r2 + 1.0).abs() < 1e-12);
        assert!((i1 - 3.0f64.sqrt()).abs() < 1e-12 && (i2 + 3.0f64.sqrt()).abs() < 1e-12);

        let def = HamiltonianGdvcParams::default();
        let g_no_accel = def.evaluate_gain(0.05, 0.1, 0.0, 0.0);
        let g_pos_accel = def.evaluate_gain(0.05, 0.1, 0.8, 0.0);
        assert!(
            g_pos_accel < g_no_accel,
            "positive queue acceleration must lower pacing gain preemptively"
        );

        // HMM adapts burst length under prior mismatch (prior burst 4 -> true burst 16).
        let bursty = GilbertElliottChannel {
            p_gb: 0.006,
            p_bg: 0.0625, // true mean burst = 16
            loss_g: 0.001,
            loss_b: 0.90,
        };
        let trace = bursty.sample_loss_sequence(25_000, 0x7777_8888);
        let mut hmm = GilbertElliottHmm::new(0.02, 0.25, 0.001, 0.90);
        for &lost in &trace {
            hmm.observe(lost);
        }
        assert!(
            hmm.estimated_mean_burst() > 9.0,
            "HMM failed to adapt upward toward burst=16: got {:.2}",
            hmm.estimated_mean_burst()
        );
    }

    #[test]
    fn rans_5000_corrupt_fuzz_inputs_never_panic() {
        let mut rng = SplitMix64::new(0xF00D_FACE_1234_5678);

        // Valid compressed seed to mutate as well as purely random buffers.
        let sample = b"aaaaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbccccccccdddd".repeat(20);
        let valid_wire = AdaptiveRansCodec::encode(&sample).bytes;

        for iter in 0..5_000usize {
            let buf: Vec<u8> = if iter % 2 == 0 {
                // Mutate a valid compressed stream (truncations, flips, header corruption).
                let mut mutated = valid_wire.clone();
                let mode = (rng.next_u64() % 4) as usize;
                match mode {
                    0 => {
                        let new_len = (rng.next_u64() as usize) % mutated.len();
                        mutated.truncate(new_len);
                    }
                    1 => {
                        let idx = (rng.next_u64() as usize) % mutated.len();
                        mutated[idx] ^= ((rng.next_u64() % 255) as u8) + 1;
                    }
                    2 => {
                        // Forge massive orig_len decompression bomb.
                        mutated[1..5].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                    }
                    _ => {
                        // Append trailing garbage.
                        mutated.push((rng.next_u64() & 0xFF) as u8);
                    }
                }
                mutated
            } else {
                // Pure random fuzz buffer (biased toward tag 0x01 to exercise parser deeply).
                let len = (rng.next_u64() as usize) % 128;
                let mut rbuf = vec![0u8; len];
                for b in &mut rbuf {
                    *b = (rng.next_u64() & 0xFF) as u8;
                }
                if !rbuf.is_empty() && !rng.next_u64().is_multiple_of(3) {
                    rbuf[0] = RANS_TAG_COMPRESSED;
                }
                rbuf
            };

            // Must NEVER panic; any invalid wire must fail closed.
            let _ = AdaptiveRansCodec::decode(&buf, 4096);
        }
    }
}
