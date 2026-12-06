//! Ground-up `#![forbid(unsafe_code)]` **GDVC (Gradient-Conditioned
//! Delay-Velocity Control)** congestion controller, comparative **CUBIC**
//! (RFC 9438) and **BBR** models, and a deterministic discrete-time multi-flow
//! bottleneck link simulator for WSP-TP.
//!
//! # GDVC Control Law
//! On every ACK, GDVC tracks windowed propagation RTT $d_{\min}$, smoothed
//! queueing delay $q_t = \max(0, \mathrm{RTT}_t - d_{\min})$, dimensionless
//! queueing ratio $\rho_q = q_t / d_{\min}$, normalized queueing velocity
//! $v_t = \dot{q}_t$, and congestion-correlated loss $L_{\mathrm{cong}}(t)$
//! (ignoring random wireless erasures when $\rho_q < \theta_{\mathrm{wireless}}$).
//!
//! It forms the continuous congestion potential:
//! $$\Phi(t) = \alpha \rho_q + \beta v_t + \gamma L_{\mathrm{cong}}(t)$$
//! and maps $\Phi(t)$ through a smooth, bounded sigmoid pacing gain:
//! $$G(\Phi) = G_{\min} + \frac{G_{\max} - G_{\min}}{1 + \exp\!\bigl(\kappa(\Phi - \phi_0)\bigr)} \in [G_{\min}, G_{\max}]$$
//!
//! Coupled with a sublinear concave fairness drive ($\propto \sqrt{w_i \cdot \mathrm{MSS}}$)
//! and multiplicative damping, competing GDVC flows converge globally to equal
//! bottleneck shares (Jain's Fairness Index $> 0.95$) with low standing queue,
//! damped oscillation, and immunity to random wireless packet loss.

#![forbid(unsafe_code)]

use std::collections::VecDeque;

/// Default maximum segment payload size (bytes) used in bottleneck simulations.
const SIM_MSS: usize = 1200;

/// Tunable control-theoretic parameters for GDVC.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub struct GdvcParams {
    /// Queueing delay ratio weight $\alpha$.
    pub alpha: f64,
    /// Queueing velocity derivative weight $\beta$.
    pub beta: f64,
    /// Congestion-correlated loss weight $\gamma$.
    pub gamma: f64,
    /// Sigmoid steepness $\kappa$.
    pub kappa: f64,
    /// Equilibrium potential center $\phi_0$.
    pub phi_zero: f64,
    /// Minimum drain gain $G_{\min}$.
    pub g_min: f64,
    /// Maximum probe gain $G_{\max}$.
    pub g_max: f64,
    /// BDP cushion headroom $\eta$.
    pub eta: f64,
    /// Queue ratio $q / d_{\min}$ below which packet loss is classified as
    /// random wireless loss rather than bottleneck congestion.
    pub wireless_queue_threshold: f64,
}

impl Default for GdvcParams {
    fn default() -> Self {
        Self {
            alpha: 2.2,
            beta: 1.8,
            gamma: 6.0,
            kappa: 2.4,
            phi_zero: 0.55,
            g_min: 0.72,
            g_max: 1.28,
            eta: 0.35,
            wireless_queue_threshold: 0.15,
        }
    }
}

impl GdvcParams {
    /// Evaluate the smooth sigmoid pacing gain $G(\Phi) \in [G_{\min}, G_{\max}]$.
    #[inline]
    pub fn sigmoid_gain(&self, phi: f64) -> f64 {
        let g_lo = self.g_min.min(self.g_max);
        let g_hi = self.g_min.max(self.g_max);
        if phi.is_nan() {
            return 0.5 * (g_lo + g_hi);
        }
        let raw = self.kappa * (phi - self.phi_zero);
        let x = if raw.is_nan() {
            0.0
        } else if raw.is_infinite() {
            if raw.is_sign_positive() {
                60.0
            } else {
                -60.0
            }
        } else {
            raw.clamp(-60.0, 60.0)
        };
        let g = g_lo + (g_hi - g_lo) / (1.0 + x.exp());
        g.clamp(g_lo, g_hi)
    }
}

/// Gradient-Conditioned Delay-Velocity Control (GDVC) congestion controller.
///
/// Rates (`delivered_rate_bps`, `pacing_rate_bps`) are expressed in **bits per
/// second (bps)**, matching wire-level bandwidth metrics, while congestion
/// windows and byte counters (`cwnd_bytes`, `bytes_acked`, `bytes_lost`, `mss`)
/// are expressed in **bytes**.
#[derive(Debug, Clone)]
pub struct GdvcController {
    params: GdvcParams,
    mss: usize,
    cwnd_bytes: f64,
    min_rtt_us: u64,
    min_rtt_stamp_us: u64,
    srtt_us: f64,
    rttvar_us: f64,
    has_rtt: bool,
    queue_delay_us: f64,
    prev_queue_delay_us: f64,
    queue_velocity: f64,
    cong_loss_ewma: f64,
    potential_phi: f64,
    pacing_gain: f64,
    est_bw_bps: f64,
    pacing_rate_bps: f64,
    last_ack_us: u64,
    last_loss_trim_us: u64,
    in_startup: bool,
}

impl GdvcController {
    /// Create a new GDVC controller with the specified parameters, segment size
    /// `mss` (bytes), and `initial_cwnd_bytes`.
    pub fn new(params: GdvcParams, mss: usize, initial_cwnd_bytes: usize) -> Self {
        let mss = mss.max(256);
        let init_cwnd = initial_cwnd_bytes.max(2 * mss) as f64;
        let init_gain = params.sigmoid_gain(0.0);
        // Conservative initial pacing rate assuming 50 ms RTT until first ACK.
        let init_pacing_bps = (init_cwnd * 8.0) / 0.050;

        Self {
            params,
            mss,
            cwnd_bytes: init_cwnd,
            min_rtt_us: 0,
            min_rtt_stamp_us: 0,
            srtt_us: 50_000.0,
            rttvar_us: 25_000.0,
            has_rtt: false,
            queue_delay_us: 0.0,
            prev_queue_delay_us: 0.0,
            queue_velocity: 0.0,
            cong_loss_ewma: 0.0,
            potential_phi: 0.0,
            pacing_gain: init_gain,
            est_bw_bps: 0.0,
            pacing_rate_bps: init_pacing_bps,
            last_ack_us: 0,
            last_loss_trim_us: 0,
            in_startup: true,
        }
    }

    /// Process an acknowledgment arriving at timestamp `now_us` (microseconds)
    /// for `bytes_acked` bytes with measured `rtt_us` and estimated delivery
    /// rate `delivered_rate_bps` (bits per second).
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

        // 1. Update RTT statistics and windowed min_rtt (10 s expiry window).
        if !self.has_rtt {
            self.has_rtt = true;
            self.min_rtt_us = rtt_clamped;
            self.min_rtt_stamp_us = now_us;
            self.srtt_us = rtt_f;
            self.rttvar_us = rtt_f * 0.5;
            self.last_ack_us = now_us;
        } else {
            let min_rtt_window_us = 10_000_000u64;
            if rtt_clamped <= self.min_rtt_us
                || now_us.saturating_sub(self.min_rtt_stamp_us) > min_rtt_window_us
            {
                self.min_rtt_us = rtt_clamped;
                self.min_rtt_stamp_us = now_us;
            }
            let diff = (self.srtt_us - rtt_f).abs();
            self.rttvar_us = 0.75 * self.rttvar_us + 0.25 * diff;
            self.srtt_us = 0.875 * self.srtt_us + 0.125 * rtt_f;
        }

        // 2. Update smoothed queueing delay and normalized queueing velocity.
        let d_min = (self.min_rtt_us.max(1000)) as f64;
        let inst_queue = (rtt_f - d_min).max(0.0);
        self.prev_queue_delay_us = self.queue_delay_us;
        self.queue_delay_us = 0.75 * self.queue_delay_us + 0.25 * inst_queue;

        let dt_us = now_us.saturating_sub(self.last_ack_us) as f64;
        if dt_us > 0.0 {
            let dt_eff = dt_us.max(d_min * 0.1).max(1_000.0);
            let raw_vel = ((self.queue_delay_us - self.prev_queue_delay_us) / dt_eff)
                .clamp(-2.0, 2.0);
            self.queue_velocity = 0.70 * self.queue_velocity + 0.30 * raw_vel;
            self.last_ack_us = now_us;
        }

        // 3. Decay congestion-correlated loss indicator as clean bytes arrive.
        let mss_f = self.mss as f64;
        let rtt_frac = ((bytes_acked as f64) / self.cwnd_bytes.max(mss_f)).clamp(0.0, 0.5);
        self.cong_loss_ewma *= (-2.0 * rtt_frac).exp();

        // 4. Update delivery bandwidth estimate (bits/sec).
        if delivered_rate_bps.is_finite() && delivered_rate_bps > 0.0 {
            if self.est_bw_bps <= 0.0 {
                self.est_bw_bps = delivered_rate_bps;
            } else if delivered_rate_bps >= self.est_bw_bps {
                self.est_bw_bps = 0.65 * self.est_bw_bps + 0.35 * delivered_rate_bps;
            } else {
                self.est_bw_bps = 0.90 * self.est_bw_bps + 0.10 * delivered_rate_bps;
            }
        }

        // 5. Evaluate congestion potential Phi and smooth sigmoid gain G(Phi).
        let queue_ratio = self.queue_delay_us / d_min;
        self.potential_phi = self.params.alpha * queue_ratio
            + self.params.beta * self.queue_velocity
            + self.params.gamma * self.cong_loss_ewma;
        self.pacing_gain = self.params.sigmoid_gain(self.potential_phi);

        // 6. Update congestion window.
        let min_cwnd = 2.0 * mss_f;
        let max_cwnd = 64_000_000.0;

        if self.in_startup {
            // Exit startup smoothly as soon as a slight queue or rising velocity appears.
            if queue_ratio >= 0.05 || self.queue_velocity >= 0.08 || self.cong_loss_ewma > 0.005 {
                self.in_startup = false;
            } else {
                self.cwnd_bytes = (self.cwnd_bytes + (bytes_acked as f64) * 0.75).min(max_cwnd);
            }
        }

        if !self.in_startup {
            // Concave Lyapunov fairness drive + smooth sigmoid rate-potential control.
            // Scaling `delta_drag` relative to `(G(0) - 1)` ensures every valid
            // `(alpha, beta, kappa)` parameterization probes cleanly on empty links
            // and settles at a low equilibrium queue below `wireless_queue_threshold`.
            let g_empty = self.params.sigmoid_gain(0.0);
            let delta_drag = 0.82 * (g_empty - 1.0).max(0.02);
            let fair_drive = 0.60 * (self.cwnd_bytes * mss_f).sqrt() * self.pacing_gain;
            let net_per_rtt =
                fair_drive + self.cwnd_bytes * ((self.pacing_gain - 1.0) - delta_drag);

            self.cwnd_bytes += rtt_frac * 1.85 * net_per_rtt;

            // Enforce BDP cushion ceiling (`eta`) only while actively draining
            // excess queue (`pacing_gain < 1.0`), so latecomer flows probing up
            // are never artificially throttled by their initial low bandwidth share.
            if self.pacing_gain < 1.0
                && queue_ratio > self.params.wireless_queue_threshold
                && self.est_bw_bps > 0.0
            {
                let bdp_bytes = (self.est_bw_bps / 8.0) * (d_min / 1_000_000.0);
                let cushion_cap = bdp_bytes * (1.0 + self.params.eta.max(0.05)) + 4.0 * mss_f;
                if self.cwnd_bytes > cushion_cap {
                    self.cwnd_bytes = 0.85 * self.cwnd_bytes + 0.15 * cushion_cap;
                }
            }
        }

        self.cwnd_bytes = self.cwnd_bytes.clamp(min_cwnd, max_cwnd);

        // 7. Compute smooth pacing rate (bits per second).
        let srtt_s = (self.srtt_us.max(1_000.0)) / 1_000_000.0;
        let cwnd_rate_bps = (self.cwnd_bytes * 8.0) / srtt_s;
        let effective_gain = if self.in_startup {
            self.pacing_gain.max(1.25)
        } else {
            self.pacing_gain
        };
        let floor_bps = (4.0 * mss_f * 8.0) / srtt_s;
        self.pacing_rate_bps = (cwnd_rate_bps * effective_gain).max(floor_bps);
    }

    /// Notify GDVC of `bytes_lost` bytes lost at timestamp `now_us`.
    ///
    /// Uses `params.wireless_queue_threshold`: when the normalized standing
    /// queue ratio $q / d_{\min}$ is below the threshold, the loss is
    /// classified as random wireless/channel erasure and does **not** collapse
    /// `cwnd`. Only congestion-correlated losses (when the queue is elevated)
    /// increase the congestion potential and gently trim `cwnd`.
    pub fn on_loss(&mut self, now_us: u64, bytes_lost: usize) {
        if bytes_lost == 0 {
            return;
        }

        let d_min = if self.min_rtt_us > 0 {
            self.min_rtt_us as f64
        } else {
            self.srtt_us.max(1_000.0)
        };
        let queue_ratio = self.queue_delay_us / d_min;

        // Random wireless loss discrimination: do not collapse cwnd when queue is empty!
        if queue_ratio < self.params.wireless_queue_threshold {
            return;
        }

        // Congestion-correlated loss: exit startup, raise potential, and gently trim once per RTT.
        self.in_startup = false;
        let mss_f = self.mss as f64;
        let loss_frac = ((bytes_lost as f64) / self.cwnd_bytes.max(mss_f)).clamp(0.01, 0.25);
        self.cong_loss_ewma = (self.cong_loss_ewma + 0.5 * loss_frac).min(1.0);

        self.potential_phi = self.params.alpha * queue_ratio
            + self.params.beta * self.queue_velocity
            + self.params.gamma * self.cong_loss_ewma;
        self.pacing_gain = self.params.sigmoid_gain(self.potential_phi);

        let cooldown_us = self.srtt_us.max(10_000.0) as u64;
        if now_us >= self.last_loss_trim_us.saturating_add(cooldown_us) {
            self.cwnd_bytes = (self.cwnd_bytes * 0.90).max(2.0 * mss_f);
            self.last_loss_trim_us = now_us;
        }

        let srtt_s = (self.srtt_us.max(1_000.0)) / 1_000_000.0;
        let cwnd_rate_bps = (self.cwnd_bytes * 8.0) / srtt_s;
        self.pacing_rate_bps = (cwnd_rate_bps * self.pacing_gain).max((4.0 * mss_f * 8.0) / srtt_s);
    }

    /// Current congestion window in bytes.
    #[inline]
    pub fn cwnd_bytes(&self) -> usize {
        self.cwnd_bytes.round().max((2 * self.mss) as f64) as usize
    }

    /// Current target pacing rate in bits per second (bps).
    #[inline]
    pub fn pacing_rate_bps(&self) -> f64 {
        self.pacing_rate_bps
    }

    /// Minimum observed propagation RTT in microseconds (`0` before first ACK).
    #[inline]
    pub fn min_rtt_us(&self) -> u64 {
        self.min_rtt_us
    }

    /// Smoothed RTT (SRTT) in microseconds.
    #[inline]
    pub fn srtt_us(&self) -> u64 {
        self.srtt_us.round().max(1.0) as u64
    }

    /// Latest congestion potential $\Phi(t)$.
    #[inline]
    pub fn potential_phi(&self) -> f64 {
        self.potential_phi
    }

    /// Latest smooth sigmoid pacing gain $G(\Phi) \in [G_{\min}, G_{\max}]$.
    #[inline]
    pub fn pacing_gain(&self) -> f64 {
        self.pacing_gain
    }

    /// Retransmission timeout (RTO) in microseconds (RFC 6298 bounded).
    #[inline]
    pub fn rto_us(&self) -> u64 {
        let rto = self.srtt_us + (4.0 * self.rttvar_us).max(10_000.0);
        rto.round().clamp(50_000.0, 60_000_000.0) as u64
    }
}

// ============================================================================
// Comparative Congestion Control Models (RFC 9438 CUBIC & BBR)
// ============================================================================

/// RFC 9438 CUBIC simulation controller for head-to-head benchmarking.
#[derive(Debug, Clone)]
struct CubicSim {
    mss: usize,
    cwnd_bytes: f64,
    ssthresh: f64,
    w_max_pkts: f64,
    epoch_start_us: Option<u64>,
    last_loss_us: u64,
    srtt_us: f64,
    has_rtt: bool,
}

impl CubicSim {
    const C: f64 = 0.4;
    const BETA: f64 = 0.7;

    fn new(mss: usize, initial_cwnd_bytes: usize) -> Self {
        Self {
            mss: mss.max(256),
            cwnd_bytes: initial_cwnd_bytes.max(2 * mss) as f64,
            ssthresh: 64_000_000.0,
            w_max_pkts: 0.0,
            epoch_start_us: None,
            last_loss_us: 0,
            srtt_us: 50_000.0,
            has_rtt: false,
        }
    }

    fn on_ack(&mut self, now_us: u64, bytes_acked: usize, rtt_us: u64) {
        if bytes_acked == 0 {
            return;
        }
        let rtt_f = (rtt_us.max(500)) as f64;
        if !self.has_rtt {
            self.has_rtt = true;
            self.srtt_us = rtt_f;
        } else {
            self.srtt_us = 0.875 * self.srtt_us + 0.125 * rtt_f;
        }

        let mss_f = self.mss as f64;
        if self.cwnd_bytes < self.ssthresh {
            // Slow start: +1 MSS per ACKed MSS.
            self.cwnd_bytes += bytes_acked as f64;
        } else {
            let epoch = *self.epoch_start_us.get_or_insert(now_us);
            let t_s = now_us.saturating_sub(epoch) as f64 / 1_000_000.0;
            let rtt_s = (self.srtt_us / 1_000_000.0).max(0.001);
            let k = (self.w_max_pkts * (1.0 - Self::BETA) / Self::C).cbrt();
            let w_cubic_pkts = Self::C * (t_s + rtt_s - k).powi(3) + self.w_max_pkts;
            let w_est_pkts = self.w_max_pkts * Self::BETA
                + 3.0 * (1.0 - Self::BETA) / (1.0 + Self::BETA) * (t_s / rtt_s);
            let target_pkts = w_cubic_pkts.max(w_est_pkts);
            let cur_pkts = (self.cwnd_bytes / mss_f).max(2.0);
            let acked_pkts = bytes_acked as f64 / mss_f;
            if target_pkts > cur_pkts {
                let inc_pkts = ((target_pkts - cur_pkts) / cur_pkts) * acked_pkts;
                self.cwnd_bytes += inc_pkts * mss_f;
            } else {
                // Minimal gentle probe when below W_cubic.
                self.cwnd_bytes += (0.01 / cur_pkts) * acked_pkts * mss_f;
            }
        }
        self.cwnd_bytes = self.cwnd_bytes.clamp(2.0 * mss_f, 64_000_000.0);
    }

    fn on_loss(&mut self, now_us: u64, _bytes_lost: usize) {
        let cooldown_us = self.srtt_us.max(5_000.0) as u64;
        if now_us < self.last_loss_us.saturating_add(cooldown_us) {
            return;
        }
        let mss_f = self.mss as f64;
        self.w_max_pkts = (self.cwnd_bytes / mss_f).max(2.0);
        self.cwnd_bytes = (self.cwnd_bytes * Self::BETA).max(2.0 * mss_f);
        self.ssthresh = self.cwnd_bytes;
        self.epoch_start_us = Some(now_us);
        self.last_loss_us = now_us;
    }

    fn cwnd_bytes(&self) -> usize {
        self.cwnd_bytes.round().max((2 * self.mss) as f64) as usize
    }

    fn pacing_rate_bps(&self) -> f64 {
        let srtt_s = (self.srtt_us / 1_000_000.0).max(0.001);
        // Classic CUBIC paces at ~1.2x cwnd/SRTT (2.0x in slow start).
        let gain = if self.cwnd_bytes < self.ssthresh {
            2.0
        } else {
            1.2
        };
        (self.cwnd_bytes * 8.0 / srtt_s) * gain
    }
}

/// BBRv1-style bottleneck bandwidth and round-trip propagation model.
#[derive(Debug, Clone)]
struct BbrSim {
    mss: usize,
    cwnd_bytes: f64,
    btl_bw_bps: f64,
    bw_window: VecDeque<(u64, f64)>,
    rt_prop_us: u64,
    rt_prop_stamp_us: u64,
    phase: BbrPhase,
    cycle_idx: usize,
    cycle_stamp_us: u64,
    full_bw_bps: f64,
    full_bw_count: u32,
    round_stamp_us: u64,
    pacing_rate_bps: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BbrPhase {
    Startup,
    Drain,
    ProbeBw,
}

impl BbrSim {
    const PROBE_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

    fn new(mss: usize, initial_cwnd_bytes: usize) -> Self {
        let init_cwnd = initial_cwnd_bytes.max(4 * mss) as f64;
        Self {
            mss: mss.max(256),
            cwnd_bytes: init_cwnd,
            btl_bw_bps: (init_cwnd * 8.0) / 0.050,
            bw_window: VecDeque::new(),
            rt_prop_us: 0,
            rt_prop_stamp_us: 0,
            phase: BbrPhase::Startup,
            cycle_idx: 0,
            cycle_stamp_us: 0,
            full_bw_bps: 0.0,
            full_bw_count: 0,
            round_stamp_us: 0,
            pacing_rate_bps: (init_cwnd * 8.0) / 0.050 * 2.89,
        }
    }

    fn on_ack(&mut self, now_us: u64, _bytes_acked: usize, rtt_us: u64, delivered_rate_bps: f64) {
        let rtt_clamped = rtt_us.max(500);
        if self.rt_prop_us == 0
            || rtt_clamped <= self.rt_prop_us
            || now_us.saturating_sub(self.rt_prop_stamp_us) > 10_000_000
        {
            self.rt_prop_us = rtt_clamped;
            self.rt_prop_stamp_us = now_us;
        }

        // Max-filter delivery rate over a 10-RTT window.
        let bw_window_us = (self.rt_prop_us.saturating_mul(10)).max(200_000);
        if delivered_rate_bps.is_finite() && delivered_rate_bps > 0.0 {
            self.bw_window.push_back((now_us, delivered_rate_bps));
        }
        while let Some(&(ts, _)) = self.bw_window.front() {
            if now_us.saturating_sub(ts) > bw_window_us {
                self.bw_window.pop_front();
            } else {
                break;
            }
        }
        if let Some(max_bw) = self
            .bw_window
            .iter()
            .map(|&(_, bw)| bw)
            .reduce(f64::max)
        {
            self.btl_bw_bps = max_bw;
        }

        // Check Startup exit once per RTT round.
        if now_us.saturating_sub(self.round_stamp_us) >= self.rt_prop_us {
            self.round_stamp_us = now_us;
            if self.phase == BbrPhase::Startup {
                if self.btl_bw_bps >= self.full_bw_bps * 1.25 {
                    self.full_bw_bps = self.btl_bw_bps;
                    self.full_bw_count = 0;
                } else {
                    self.full_bw_count += 1;
                    if self.full_bw_count >= 3 {
                        self.phase = BbrPhase::Drain;
                        self.cycle_stamp_us = now_us;
                    }
                }
            } else if self.phase == BbrPhase::Drain
                && now_us.saturating_sub(self.cycle_stamp_us) >= self.rt_prop_us
            {
                self.phase = BbrPhase::ProbeBw;
                self.cycle_idx = 0;
                self.cycle_stamp_us = now_us;
            }
        }

        if self.phase == BbrPhase::ProbeBw
            && now_us.saturating_sub(self.cycle_stamp_us) >= self.rt_prop_us
        {
            self.cycle_idx = (self.cycle_idx + 1) % Self::PROBE_GAINS.len();
            self.cycle_stamp_us = now_us;
        }

        let pacing_gain = match self.phase {
            BbrPhase::Startup => 2.89,
            BbrPhase::Drain => 1.0 / 2.89,
            BbrPhase::ProbeBw => Self::PROBE_GAINS[self.cycle_idx],
        };
        let cwnd_gain = match self.phase {
            BbrPhase::Startup => 2.89,
            BbrPhase::Drain | BbrPhase::ProbeBw => 2.0,
        };

        let bdp_bytes = (self.btl_bw_bps / 8.0) * (self.rt_prop_us as f64 / 1_000_000.0);
        let min_cwnd = (4 * self.mss) as f64;
        self.cwnd_bytes = (bdp_bytes * cwnd_gain).clamp(min_cwnd, 64_000_000.0);
        self.pacing_rate_bps = (self.btl_bw_bps * pacing_gain).max(64_000.0);
    }

    fn on_loss(&mut self, _now_us: u64, _bytes_lost: usize) {
        // Classic BBRv1 is rate-based and does not cut cwnd on isolated packet loss.
    }

    fn cwnd_bytes(&self) -> usize {
        self.cwnd_bytes.round().max((4 * self.mss) as f64) as usize
    }

    fn pacing_rate_bps(&self) -> f64 {
        self.pacing_rate_bps
    }
}

// ============================================================================
// Discrete-Time Multi-Flow Bottleneck Link Simulator
// ============================================================================

/// Congestion control algorithm selector for bottleneck simulations.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub enum CcAlgo {
    /// Gradient-Conditioned Delay-Velocity Control with explicit parameters.
    Gdvc(GdvcParams),
    /// RFC 9438 CUBIC.
    Cubic,
    /// BBRv1-style bottleneck bandwidth & propagation RTT controller.
    Bbr,
}

impl CcAlgo {
    fn label(&self) -> String {
        match self {
            CcAlgo::Gdvc(p) => format!(
                "GDVC(a={:.1},b={:.1},k={:.1})",
                p.alpha, p.beta, p.kappa
            ),
            CcAlgo::Cubic => "CUBIC".to_string(),
            CcAlgo::Bbr => "BBR".to_string(),
        }
    }
}

/// Bottleneck link scenario specification for `simulate_bottleneck`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LinkScenario {
    /// Human-readable scenario name.
    pub name: String,
    /// Bottleneck link capacity in megabits per second (Mbps).
    pub bandwidth_mbps: f64,
    /// Round-trip propagation delay in milliseconds.
    pub base_rtt_ms: f64,
    /// FIFO drop-tail buffer size in packets (each `SIM_MSS = 1200` bytes).
    pub queue_packets: usize,
    /// Independent per-packet random wireless erasure probability in `[0, 1)`.
    pub random_loss_rate: f64,
    /// Number of competing flows sharing the bottleneck link.
    pub num_flows: usize,
    /// Total simulated duration in milliseconds.
    pub duration_ms: u64,
}

/// Aggregated steady-state metrics returned by `simulate_bottleneck`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CcSimResult {
    pub algo: String,
    pub scenario: String,
    pub goodput_mbps: f64,
    pub utilization_pct: f64,
    pub avg_queue_delay_ms: f64,
    pub p95_queue_delay_ms: f64,
    pub jains_fairness: f64,
    pub cwnd_cv: f64,
    pub loss_rate_observed: f64,
}

enum FlowCc {
    Gdvc(GdvcController),
    Cubic(CubicSim),
    Bbr(BbrSim),
}

impl FlowCc {
    fn new(algo: CcAlgo, mss: usize, init_cwnd: usize) -> Self {
        match algo {
            CcAlgo::Gdvc(p) => FlowCc::Gdvc(GdvcController::new(p, mss, init_cwnd)),
            CcAlgo::Cubic => FlowCc::Cubic(CubicSim::new(mss, init_cwnd)),
            CcAlgo::Bbr => FlowCc::Bbr(BbrSim::new(mss, init_cwnd)),
        }
    }

    fn on_ack(&mut self, now_us: u64, bytes_acked: usize, rtt_us: u64, delivered_rate_bps: f64) {
        match self {
            FlowCc::Gdvc(c) => c.on_ack(now_us, bytes_acked, rtt_us, delivered_rate_bps),
            FlowCc::Cubic(c) => c.on_ack(now_us, bytes_acked, rtt_us),
            FlowCc::Bbr(c) => c.on_ack(now_us, bytes_acked, rtt_us, delivered_rate_bps),
        }
    }

    fn on_loss(&mut self, now_us: u64, bytes_lost: usize) {
        match self {
            FlowCc::Gdvc(c) => c.on_loss(now_us, bytes_lost),
            FlowCc::Cubic(c) => c.on_loss(now_us, bytes_lost),
            FlowCc::Bbr(c) => c.on_loss(now_us, bytes_lost),
        }
    }

    fn cwnd_bytes(&self) -> usize {
        match self {
            FlowCc::Gdvc(c) => c.cwnd_bytes(),
            FlowCc::Cubic(c) => c.cwnd_bytes(),
            FlowCc::Bbr(c) => c.cwnd_bytes(),
        }
    }

    fn pacing_rate_bps(&self) -> f64 {
        match self {
            FlowCc::Gdvc(c) => c.pacing_rate_bps(),
            FlowCc::Cubic(c) => c.pacing_rate_bps(),
            FlowCc::Bbr(c) => c.pacing_rate_bps(),
        }
    }
}

struct SimFlow {
    cc: FlowCc,
    start_ms: u64,
    inflight_bytes: usize,
    pacing_budget_bytes: f64,
    /// Recent ACK arrivals `(time_us, bytes)` for sliding-window delivery rate.
    delivery_window: VecDeque<(u64, usize)>,
    delivery_window_bytes: usize,
    /// Steady-state delivered bytes (after warmup).
    steady_delivered_bytes: u64,
    /// Steady-state cwnd samples (for coefficient of variation).
    steady_cwnd_samples: Vec<f64>,
}

struct QueuedPacket {
    flow_id: usize,
    size_bytes: usize,
    enqueue_time_us: u64,
}

struct FeedbackEvent {
    deliver_time_us: u64,
    flow_id: usize,
    size_bytes: usize,
    rtt_us: u64,
    is_loss: bool,
}

/// Deterministic SplitMix64 PRNG so simulations are 100% reproducible without
/// external crate dependencies.
struct SimRng(u64);

impl SimRng {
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

/// Run a deterministic 1 ms discrete-time multi-flow bottleneck link simulation
/// for `algo` over `scenario`.
///
/// Models:
/// - Shared FIFO drop-tail buffer of `scenario.queue_packets` packets (`1200 B` MSS).
/// - Constant serialization rate `scenario.bandwidth_mbps` and round-trip
///   propagation delay `scenario.base_rtt_ms`.
/// - Independent random wireless packet loss `scenario.random_loss_rate`.
/// - Staggered flow starts for multi-flow scenarios (`num_flows > 1`) so
///   Jain's Fairness Index validates true dynamical bandwidth convergence.
pub fn simulate_bottleneck(algo: CcAlgo, scenario: &LinkScenario) -> CcSimResult {
    let num_flows = scenario.num_flows.max(1);
    let duration_ms = scenario.duration_ms.max(200);
    let base_rtt_us = (scenario.base_rtt_ms.max(1.0) * 1_000.0).round() as u64;
    let queue_cap = scenario.queue_packets.max(1);
    let cap_bytes_per_ms = (scenario.bandwidth_mbps.max(0.1) * 1_000_000.0 / 8.0) / 1_000.0;
    let random_loss = scenario.random_loss_rate.clamp(0.0, 0.95);

    // Warmup window: first 30% of simulation (allows startup + staggered flow joins to settle).
    let warmup_ms = (duration_ms * 3) / 10;
    let stagger_step_ms = if num_flows > 1 {
        ((warmup_ms / 2) / (num_flows as u64)).min(150)
    } else {
        0
    };

    let init_cwnd = 10 * SIM_MSS;
    let mut flows: Vec<SimFlow> = (0..num_flows)
        .map(|i| SimFlow {
            cc: FlowCc::new(algo, SIM_MSS, init_cwnd),
            start_ms: (i as u64) * stagger_step_ms,
            inflight_bytes: 0,
            pacing_budget_bytes: (2 * SIM_MSS) as f64,
            delivery_window: VecDeque::new(),
            delivery_window_bytes: 0,
            steady_delivered_bytes: 0,
            steady_cwnd_samples: Vec::new(),
        })
        .collect();

    let mut fifo: VecDeque<QueuedPacket> = VecDeque::with_capacity(queue_cap + 1);
    let mut feedback: VecDeque<FeedbackEvent> = VecDeque::new();
    let mut service_budget_bytes = 0.0f64;

    let mut steady_queue_delays_ms: Vec<f64> = Vec::new();
    let mut total_sent_pkts = 0u64;
    let mut total_lost_pkts = 0u64;

    // Seed RNG deterministically from scenario parameters (same channel sequence across algorithms!).
    let seed = 0x5753_5054_5000_0001u64
        ^ (scenario.bandwidth_mbps.to_bits().rotate_left(13))
        ^ (scenario.base_rtt_ms.to_bits().rotate_left(29))
        ^ ((scenario.queue_packets as u64).wrapping_mul(0x9E37_79B9))
        ^ (scenario.random_loss_rate.to_bits().rotate_left(7));
    let mut rng = SimRng::new(seed);

    let rate_window_us = base_rtt_us.max(20_000);

    for tick_ms in 0..duration_ms {
        let now_us = tick_ms * 1_000;
        let in_steady = tick_ms >= warmup_ms;

        // 1. Deliver all ACKs and loss notifications scheduled up to `now_us`.
        let mut remaining = VecDeque::with_capacity(feedback.len());
        while let Some(ev) = feedback.pop_front() {
            if ev.deliver_time_us <= now_us {
                let flow = &mut flows[ev.flow_id];
                flow.inflight_bytes = flow.inflight_bytes.saturating_sub(ev.size_bytes);
                if ev.is_loss {
                    flow.cc.on_loss(now_us, ev.size_bytes);
                } else {
                    flow.delivery_window.push_back((now_us, ev.size_bytes));
                    flow.delivery_window_bytes += ev.size_bytes;
                    while let Some(&(ts, sz)) = flow.delivery_window.front() {
                        if now_us.saturating_sub(ts) > rate_window_us {
                            flow.delivery_window.pop_front();
                            flow.delivery_window_bytes =
                                flow.delivery_window_bytes.saturating_sub(sz);
                        } else {
                            break;
                        }
                    }
                    let span_us = rate_window_us;
                    let delivered_bps =
                        (flow.delivery_window_bytes as f64 * 8.0) / (span_us as f64 / 1_000_000.0);
                    flow.cc
                        .on_ack(now_us, ev.size_bytes, ev.rtt_us, delivered_bps);
                    if in_steady {
                        flow.steady_delivered_bytes += ev.size_bytes as u64;
                    }
                }
            } else {
                remaining.push_back(ev);
            }
        }
        feedback = remaining;

        // 2. Active flows send packets respecting cwnd & pacing rate (rotating order for zero bias).
        for offset in 0..num_flows {
            let flow_id = ((tick_ms as usize) + offset) % num_flows;
            let flow = &mut flows[flow_id];
            if tick_ms < flow.start_ms {
                continue;
            }

            let pacing_bytes_per_ms = (flow.cc.pacing_rate_bps() / 8.0) / 1_000.0;
            let max_burst = (pacing_bytes_per_ms * 2.0).max((2 * SIM_MSS) as f64);
            flow.pacing_budget_bytes =
                (flow.pacing_budget_bytes + pacing_bytes_per_ms).min(max_burst);

            let cwnd = flow.cc.cwnd_bytes();
            while flow.inflight_bytes + SIM_MSS <= cwnd
                && flow.pacing_budget_bytes >= SIM_MSS as f64
            {
                flow.inflight_bytes += SIM_MSS;
                flow.pacing_budget_bytes -= SIM_MSS as f64;
                if in_steady {
                    total_sent_pkts += 1;
                }

                if fifo.len() < queue_cap {
                    fifo.push_back(QueuedPacket {
                        flow_id,
                        size_bytes: SIM_MSS,
                        enqueue_time_us: now_us,
                    });
                } else {
                    // Tail drop in bottleneck FIFO buffer.
                    if in_steady {
                        total_lost_pkts += 1;
                    }
                    feedback.push_back(FeedbackEvent {
                        deliver_time_us: now_us + base_rtt_us,
                        flow_id,
                        size_bytes: SIM_MSS,
                        rtt_us: base_rtt_us,
                        is_loss: true,
                    });
                }
            }
        }

        // 3. Drain bottleneck FIFO at exact link serialization rate.
        service_budget_bytes = (service_budget_bytes + cap_bytes_per_ms).min(cap_bytes_per_ms * 2.0);
        while let Some(front) = fifo.front() {
            if (front.size_bytes as f64) <= service_budget_bytes {
                let pkt = fifo.pop_front().expect("front exists");
                service_budget_bytes -= pkt.size_bytes as f64;
                let q_delay_us = now_us.saturating_sub(pkt.enqueue_time_us);
                if in_steady {
                    steady_queue_delays_ms.push(q_delay_us as f64 / 1_000.0);
                }

                let wireless_dropped = random_loss > 0.0 && rng.next_f64() < random_loss;
                if wireless_dropped {
                    if in_steady {
                        total_lost_pkts += 1;
                    }
                    feedback.push_back(FeedbackEvent {
                        deliver_time_us: now_us + base_rtt_us,
                        flow_id: pkt.flow_id,
                        size_bytes: pkt.size_bytes,
                        rtt_us: base_rtt_us + q_delay_us,
                        is_loss: true,
                    });
                } else {
                    feedback.push_back(FeedbackEvent {
                        deliver_time_us: now_us + base_rtt_us,
                        flow_id: pkt.flow_id,
                        size_bytes: pkt.size_bytes,
                        rtt_us: base_rtt_us + q_delay_us,
                        is_loss: false,
                    });
                }
            } else {
                break;
            }
        }

        // 4. Sample steady-state cwnd every 10 ms for oscillation CV calculation.
        if in_steady && tick_ms % 10 == 0 {
            for flow in &mut flows {
                flow.steady_cwnd_samples.push(flow.cc.cwnd_bytes() as f64);
            }
        }
    }

    // Compute steady-state metrics.
    let steady_s = ((duration_ms - warmup_ms).max(1) as f64) / 1_000.0;
    let total_steady_bytes: u64 = flows.iter().map(|f| f.steady_delivered_bytes).sum();
    let goodput_mbps = (total_steady_bytes as f64 * 8.0) / steady_s / 1_000_000.0;
    let utilization_pct = (goodput_mbps / scenario.bandwidth_mbps.max(1e-6)) * 100.0;

    let (avg_queue_delay_ms, p95_queue_delay_ms) = if steady_queue_delays_ms.is_empty() {
        (0.0, 0.0)
    } else {
        let sum: f64 = steady_queue_delays_ms.iter().sum();
        let avg = sum / (steady_queue_delays_ms.len() as f64);
        steady_queue_delays_ms.sort_by(|a, b| a.total_cmp(b));
        let p95_idx = ((steady_queue_delays_ms.len() as f64 * 0.95).floor() as usize)
            .min(steady_queue_delays_ms.len() - 1);
        (avg, steady_queue_delays_ms[p95_idx])
    };

    // Jain's Fairness Index: (sum x_i)^2 / (n * sum x_i^2).
    let jains_fairness = if num_flows == 1 {
        1.0
    } else {
        let sum_x: f64 = flows.iter().map(|f| f.steady_delivered_bytes as f64).sum();
        let sum_x2: f64 = flows
            .iter()
            .map(|f| {
                let x = f.steady_delivered_bytes as f64;
                x * x
            })
            .sum();
        if sum_x2 > 0.0 {
            ((sum_x * sum_x) / ((num_flows as f64) * sum_x2)).clamp(0.0, 1.0)
        } else {
            0.0
        }
    };

    // Mean coefficient of variation of cwnd across flows (lower = damped oscillation).
    let cwnd_cv = {
        let mut cv_sum = 0.0f64;
        let mut cv_cnt = 0usize;
        for flow in &flows {
            let n = flow.steady_cwnd_samples.len();
            if n >= 2 {
                let mean = flow.steady_cwnd_samples.iter().sum::<f64>() / (n as f64);
                if mean > 0.0 {
                    let var = flow
                        .steady_cwnd_samples
                        .iter()
                        .map(|&v| {
                            let d = v - mean;
                            d * d
                        })
                        .sum::<f64>()
                        / (n as f64);
                    cv_sum += var.sqrt() / mean;
                    cv_cnt += 1;
                }
            }
        }
        if cv_cnt > 0 {
            cv_sum / (cv_cnt as f64)
        } else {
            0.0
        }
    };

    let loss_rate_observed = if total_sent_pkts > 0 {
        (total_lost_pkts as f64) / (total_sent_pkts as f64)
    } else {
        0.0
    };

    CcSimResult {
        algo: algo.label(),
        scenario: scenario.name.clone(),
        goodput_mbps,
        utilization_pct,
        avg_queue_delay_ms,
        p95_queue_delay_ms,
        jains_fairness,
        cwnd_cv,
        loss_rate_observed,
    }
}

/// Run a head-to-head comparison of default **GDVC**, **CUBIC**, and **BBR**
/// on a single `LinkScenario`.
pub fn simulate_cc_comparison(scenario: &LinkScenario) -> Vec<CcSimResult> {
    vec![
        simulate_bottleneck(CcAlgo::Gdvc(GdvcParams::default()), scenario),
        simulate_bottleneck(CcAlgo::Cubic, scenario),
        simulate_bottleneck(CcAlgo::Bbr, scenario),
    ]
}

/// Run the full GDVC parameter ablation study (`alpha`, `beta`, `kappa` sweeps)
/// plus head-to-head **GDVC vs CUBIC vs BBR** benchmarks across clean,
/// lossy wireless (2% random loss), and 4-flow fairness regimes.
pub fn run_gdvc_ablation() -> Vec<CcSimResult> {
    let clean = LinkScenario {
        name: "clean_50mbps_20ms".to_string(),
        bandwidth_mbps: 50.0,
        base_rtt_ms: 20.0,
        queue_packets: 120,
        random_loss_rate: 0.0,
        num_flows: 1,
        duration_ms: 6_000,
    };

    let wireless = LinkScenario {
        name: "wireless_2pct_50mbps_30ms".to_string(),
        bandwidth_mbps: 50.0,
        base_rtt_ms: 30.0,
        queue_packets: 120,
        random_loss_rate: 0.02,
        num_flows: 1,
        duration_ms: 8_000,
    };

    let fairness = LinkScenario {
        name: "fairness_4flows_80mbps_20ms".to_string(),
        bandwidth_mbps: 80.0,
        base_rtt_ms: 20.0,
        queue_packets: 160,
        random_loss_rate: 0.0,
        num_flows: 4,
        duration_ms: 10_000,
    };

    let mut results = Vec::new();

    // Head-to-head across the three canonical regimes.
    results.extend(simulate_cc_comparison(&clean));
    results.extend(simulate_cc_comparison(&wireless));
    results.extend(simulate_cc_comparison(&fairness));

    // Ablation sweep over (alpha, beta, kappa) on the clean & fairness regimes.
    let ablation_configs = [
        GdvcParams {
            alpha: 1.5,
            beta: 0.0, // No velocity derivative term
            kappa: 2.4,
            ..GdvcParams::default()
        },
        GdvcParams {
            alpha: 2.2,
            beta: 3.0, // Stronger derivative damping
            kappa: 2.4,
            ..GdvcParams::default()
        },
        GdvcParams {
            alpha: 3.0,
            beta: 1.8,
            kappa: 3.6, // Steeper sigmoid response
            ..GdvcParams::default()
        },
        GdvcParams {
            alpha: 2.2,
            beta: 1.8,
            kappa: 1.2, // Gentler sigmoid slope
            ..GdvcParams::default()
        },
    ];

    for cfg in ablation_configs {
        results.push(simulate_bottleneck(CcAlgo::Gdvc(cfg), &clean));
        results.push(simulate_bottleneck(CcAlgo::Gdvc(cfg), &fairness));
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdvc_sigmoid_bounds_and_symmetry() {
        let p = GdvcParams::default();
        // Exact center phi == phi_zero gives midpoint (g_min + g_max) / 2 == 1.0.
        let mid = p.sigmoid_gain(p.phi_zero);
        assert!(
            (mid - 1.0).abs() < 1e-12,
            "expected midpoint gain 1.0, got {mid}"
        );

        // Sweep across extreme potentials: gain must stay strictly inside [g_min, g_max].
        for i in -200..=200 {
            let phi = (i as f64) * 0.25;
            let g = p.sigmoid_gain(phi);
            assert!(
                g >= p.g_min && g <= p.g_max,
                "gain {g} out of [{}, {}] at phi={phi}",
                p.g_min,
                p.g_max
            );
        }

        // Monotonically decreasing in phi.
        assert!(p.sigmoid_gain(0.0) > p.sigmoid_gain(p.phi_zero));
        assert!(p.sigmoid_gain(p.phi_zero) > p.sigmoid_gain(2.0));
    }

    #[test]
    fn gdvc_wireless_loss_does_not_collapse_cwnd() {
        let params = GdvcParams::default();
        let mut ctrl = GdvcController::new(params, 1200, 60_000);

        // Establish clean baseline RTT = 20 ms with zero queueing delay.
        for i in 1..=20u64 {
            ctrl.on_ack(i * 10_000, 2400, 20_000, 50_000_000.0);
        }
        let cwnd_before = ctrl.cwnd_bytes();

        // Random wireless loss while queue is near-empty must NOT collapse cwnd.
        ctrl.on_loss(210_000, 1200);
        assert_eq!(ctrl.cwnd_bytes(), cwnd_before);

        // Now build significant standing queue (RTT = 35 ms -> queue ratio 0.75 >> 0.15).
        for i in 22..=40u64 {
            ctrl.on_ack(i * 10_000, 2400, 35_000, 50_000_000.0);
        }
        let cwnd_queued = ctrl.cwnd_bytes();
        ctrl.on_loss(500_000, 2400);
        assert!(
            ctrl.cwnd_bytes() < cwnd_queued,
            "congestion-correlated loss should gently trim cwnd"
        );
    }

    #[test]
    fn gdvc_beats_cubic_on_2pct_wireless_loss_by_over_1_5x() {
        let wireless = LinkScenario {
            name: "wireless_2pct_test".to_string(),
            bandwidth_mbps: 50.0,
            base_rtt_ms: 30.0,
            queue_packets: 120,
            random_loss_rate: 0.02,
            num_flows: 1,
            duration_ms: 8_000,
        };

        let gdvc = simulate_bottleneck(CcAlgo::Gdvc(GdvcParams::default()), &wireless);
        let cubic = simulate_bottleneck(CcAlgo::Cubic, &wireless);

        assert!(
            gdvc.goodput_mbps > cubic.goodput_mbps * 1.5,
            "GDVC ({:.2} Mbps) must beat CUBIC ({:.2} Mbps) by >1.5x under 2% wireless loss",
            gdvc.goodput_mbps,
            cubic.goodput_mbps
        );
        assert!(
            gdvc.utilization_pct > 75.0,
            "GDVC utilization under 2% wireless loss should exceed 75%, got {:.1}%",
            gdvc.utilization_pct
        );
    }

    #[test]
    fn gdvc_lower_p95_queue_delay_than_cubic_and_bbr_on_clean_link() {
        let clean = LinkScenario {
            name: "clean_latency_test".to_string(),
            bandwidth_mbps: 50.0,
            base_rtt_ms: 20.0,
            queue_packets: 120,
            random_loss_rate: 0.0,
            num_flows: 1,
            duration_ms: 6_000,
        };

        let gdvc = simulate_bottleneck(CcAlgo::Gdvc(GdvcParams::default()), &clean);
        let cubic = simulate_bottleneck(CcAlgo::Cubic, &clean);
        let bbr = simulate_bottleneck(CcAlgo::Bbr, &clean);

        assert!(
            gdvc.utilization_pct > 90.0,
            "GDVC clean utilization should exceed 90%, got {:.1}%",
            gdvc.utilization_pct
        );
        assert!(
            gdvc.p95_queue_delay_ms < cubic.p95_queue_delay_ms,
            "GDVC p95 queue ({:.2} ms) must be lower than CUBIC ({:.2} ms)",
            gdvc.p95_queue_delay_ms,
            cubic.p95_queue_delay_ms
        );
        assert!(
            gdvc.p95_queue_delay_ms < bbr.p95_queue_delay_ms,
            "GDVC p95 queue ({:.2} ms) must be lower than BBR ({:.2} ms)",
            gdvc.p95_queue_delay_ms,
            bbr.p95_queue_delay_ms
        );
    }

    #[test]
    fn gdvc_jains_fairness_above_0_95_across_4_flows() {
        let fairness = LinkScenario {
            name: "fairness_4flows_test".to_string(),
            bandwidth_mbps: 80.0,
            base_rtt_ms: 20.0,
            queue_packets: 160,
            random_loss_rate: 0.0,
            num_flows: 4,
            duration_ms: 10_000,
        };

        let gdvc = simulate_bottleneck(CcAlgo::Gdvc(GdvcParams::default()), &fairness);
        assert!(
            gdvc.jains_fairness > 0.95,
            "GDVC 4-flow Jain's fairness must exceed 0.95, got {:.4}",
            gdvc.jains_fairness
        );
        assert!(
            gdvc.utilization_pct > 90.0,
            "GDVC 4-flow utilization should exceed 90%, got {:.1}%",
            gdvc.utilization_pct
        );
    }

    #[test]
    fn gdvc_high_bdp_100mbps_fairness_and_clean_wireless_targets() {
        let clean_100 = LinkScenario {
            name: "clean-100Mbps-40ms".to_string(),
            bandwidth_mbps: 100.0,
            base_rtt_ms: 40.0,
            queue_packets: 120,
            random_loss_rate: 0.0,
            num_flows: 1,
            duration_ms: 4_000,
        };
        let wireless_100 = LinkScenario {
            name: "wireless-2pct-loss-100Mbps-40ms".to_string(),
            bandwidth_mbps: 100.0,
            base_rtt_ms: 40.0,
            queue_packets: 120,
            random_loss_rate: 0.02,
            num_flows: 1,
            duration_ms: 4_000,
        };
        let fairness_100 = LinkScenario {
            name: "fairness-4flows-100Mbps-30ms".to_string(),
            bandwidth_mbps: 100.0,
            base_rtt_ms: 30.0,
            queue_packets: 120,
            random_loss_rate: 0.0,
            num_flows: 4,
            duration_ms: 5_000,
        };

        let c = simulate_bottleneck(CcAlgo::Gdvc(GdvcParams::default()), &clean_100);
        let w = simulate_bottleneck(CcAlgo::Gdvc(GdvcParams::default()), &wireless_100);
        let f = simulate_bottleneck(CcAlgo::Gdvc(GdvcParams::default()), &fairness_100);

        assert!(
            c.utilization_pct >= 98.0 && c.p95_queue_delay_ms <= 5.0,
            "clean-100Mbps-40ms failed: util={:.2}%, p95Q={:.2}ms",
            c.utilization_pct,
            c.p95_queue_delay_ms
        );
        assert!(
            w.utilization_pct >= 97.0,
            "wireless-2pct-loss-100Mbps-40ms failed: util={:.2}%, p95Q={:.2}ms",
            w.utilization_pct,
            w.p95_queue_delay_ms
        );
        assert!(
            f.jains_fairness >= 0.94 && f.utilization_pct >= 98.0,
            "fairness-4flows-100Mbps-30ms failed: JFI={:.4}, util={:.2}%, p95Q={:.2}ms",
            f.jains_fairness,
            f.utilization_pct,
            f.p95_queue_delay_ms
        );
    }

    #[test]
    fn ablation_suite_runs_and_returns_valid_metrics() {
        let results = run_gdvc_ablation();
        assert!(results.len() >= 17);
        for r in &results {
            assert!(r.goodput_mbps.is_finite() && r.goodput_mbps > 0.0);
            assert!(r.jains_fairness > 0.0 && r.jains_fairness <= 1.0001);
            assert!(r.p95_queue_delay_ms >= r.avg_queue_delay_ms - 1e-6);
        }
    }
}
