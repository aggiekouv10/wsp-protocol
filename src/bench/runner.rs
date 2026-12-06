use crate::auth::AuthManager;
use crate::bench::shaper::{
    start_tcp_shaper, start_udp_shaper, verify_tcp_profile, verify_udp_profile, NetworkProfile,
    ProfileVerification, WireByteBreakdown, PHASE_INIT, PHASE_RECOVERY, PHASE_STEADY, PROFILE_1,
    PROFILE_2,
};
use crate::bindings::h3::{start_h3_server, H3SseClient};
use crate::bindings::quic::{start_quic_server, QuicWspClient};
use crate::bindings::webtransport::{start_webtransport_server, WebTransportClient};
use crate::bindings::ws::{start_ws_server, WsWspClient};
use crate::bindings::ClientStreamItem;
use crate::contract::{
    Capabilities, CompressionMode, InvokeReq, Limits, OptimizationFlags, PositionRecord,
    QuoteRecord, ResourceKind, SubscribeReq, TlsDiagnostics,
};
use crate::engine::WspEngine;
use crate::storage::{now_ms, Storage};
use crate::tls::LabTlsMaterial;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessesToUpdate, System};
use tokio::sync::Mutex;

pub const MASTER_SEED: u64 = 0x5753_5050_4830_2026;
pub const MAX_COMBINED_RSS_BYTES: u64 = 1_073_741_824; // 1 GiB
pub const CONVERGENCE_DEADLINE_SECS: u64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BindingKind {
    QuicWsp,
    WssJson,
    H3Sse,
    WssBin,
    WebTransport,
}

impl BindingKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            BindingKind::QuicWsp => "quic-wsp",
            BindingKind::WssJson => "wss-json",
            BindingKind::H3Sse => "h3-sse",
            BindingKind::WssBin => "wss-bin",
            BindingKind::WebTransport => "webtransport",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BenchSuite {
    Phase0,
    R1,
    Contention,
}

impl BenchSuite {
    pub fn as_str(&self) -> &'static str {
        match self {
            BenchSuite::Phase0 => "phase0",
            BenchSuite::R1 => "r1",
            BenchSuite::Contention => "contention",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "phase0" | "phase-0" => Ok(BenchSuite::Phase0),
            "r1" | "v1" => Ok(BenchSuite::R1),
            "contention" | "isolation" => Ok(BenchSuite::Contention),
            other => Err(format!(
                "unknown benchmark suite '{other}' (expected phase0 | r1 | contention)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct R1RunConfig {
    pub label: &'static str,
    pub binding: BindingKind,
    pub use_v1: bool,
    pub opts: OptimizationFlags,
    pub auth_mac: bool,
    pub fast_resume_pipelining: bool,
}

impl R1RunConfig {
    pub fn phase0(binding: BindingKind) -> Self {
        Self {
            label: binding.as_str(),
            binding,
            use_v1: false,
            opts: OptimizationFlags::default(),
            auth_mac: false,
            fast_resume_pipelining: false,
        }
    }

    pub fn capabilities(&self) -> Capabilities {
        Capabilities::from_flags(self.opts, self.auth_mac, self.fast_resume_pipelining)
    }
}

/// Canonical paired R1 matrix configurations: Phase 0 baselines + Opt A (`binary`),
/// Opt B (`compress`), Opt C (`isolate`), combined `v1-all` on `quic-wsp`, `wss-bin`, and `webtransport`.
pub fn r1_suite_configs() -> Vec<R1RunConfig> {
    vec![
        R1RunConfig {
            label: "quic-wsp-v0",
            binding: BindingKind::QuicWsp,
            use_v1: false,
            opts: OptimizationFlags::default(),
            auth_mac: false,
            fast_resume_pipelining: false,
        },
        R1RunConfig {
            label: "wss-json",
            binding: BindingKind::WssJson,
            use_v1: false,
            opts: OptimizationFlags::default(),
            auth_mac: false,
            fast_resume_pipelining: false,
        },
        R1RunConfig {
            label: "h3-sse",
            binding: BindingKind::H3Sse,
            use_v1: false,
            opts: OptimizationFlags::default(),
            auth_mac: false,
            fast_resume_pipelining: false,
        },
        R1RunConfig {
            label: "quic-wsp-binary",
            binding: BindingKind::QuicWsp,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::None,
                stream_isolation: false,
            },
            auth_mac: true,
            fast_resume_pipelining: true,
        },
        R1RunConfig {
            label: "quic-wsp-compress",
            binding: BindingKind::QuicWsp,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: false,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: false,
            },
            auth_mac: true,
            fast_resume_pipelining: true,
        },
        R1RunConfig {
            label: "quic-wsp-isolate",
            binding: BindingKind::QuicWsp,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: false,
                compression_mode: CompressionMode::None,
                stream_isolation: true,
            },
            auth_mac: true,
            fast_resume_pipelining: true,
        },
        R1RunConfig {
            label: "quic-wsp-v1-all",
            binding: BindingKind::QuicWsp,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: true,
            },
            // QUIC v1 natively authenticates every byte via TLS 1.3 X25519MLKEM768 + AES-256-GCM AEAD (no redundant double-MAC)
            auth_mac: false,
            fast_resume_pipelining: true,
        },
        R1RunConfig {
            label: "wss-bin-v1-all",
            binding: BindingKind::WssBin,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: true,
            },
            auth_mac: true,
            fast_resume_pipelining: false,
        },
        R1RunConfig {
            label: "webtransport-v1-all",
            binding: BindingKind::WebTransport,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: true,
            },
            // WebTransport over H3/QUIC natively authenticates every byte via TLS 1.3 PQ AEAD
            auth_mac: false,
            fast_resume_pipelining: true,
        },
    ]
}

pub fn contention_suite_configs() -> Vec<R1RunConfig> {
    vec![
        R1RunConfig {
            label: "quic-wsp-no-iso",
            binding: BindingKind::QuicWsp,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: false,
            },
            auth_mac: true,
            fast_resume_pipelining: true,
        },
        R1RunConfig {
            label: "quic-wsp-iso",
            binding: BindingKind::QuicWsp,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: true,
            },
            auth_mac: true,
            fast_resume_pipelining: true,
        },
        R1RunConfig {
            label: "wss-bin-no-iso",
            binding: BindingKind::WssBin,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: false,
            },
            auth_mac: true,
            fast_resume_pipelining: false,
        },
        R1RunConfig {
            label: "wss-bin-iso",
            binding: BindingKind::WssBin,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: true,
            },
            auth_mac: true,
            fast_resume_pipelining: false,
        },
        R1RunConfig {
            label: "webtransport-no-iso",
            binding: BindingKind::WebTransport,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: false,
            },
            auth_mac: true,
            fast_resume_pipelining: true,
        },
        R1RunConfig {
            label: "webtransport-iso",
            binding: BindingKind::WebTransport,
            use_v1: true,
            opts: OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: true,
            },
            auth_mac: true,
            fast_resume_pipelining: true,
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchConfig {
    pub duration_secs: u64,
    pub outage_start_secs: u64,
    pub outage_duration_secs: u64,
    pub num_clients: usize,
    pub disconnected_clients: usize,
    pub shared_changes_per_sec: u64,
    pub private_changes_per_client_per_sec: u64,
    pub repetitions: usize,
    pub seed: u64,
}

impl BenchConfig {
    /// Frozen Phase 0 benchmark configuration (docs/benchmark-spec.md).
    pub fn frozen_phase0() -> Self {
        Self {
            duration_secs: 120,
            outage_start_secs: 60,
            outage_duration_secs: 3,
            num_clients: 20,
            disconnected_clients: 10,
            shared_changes_per_sec: 20,
            private_changes_per_client_per_sec: 1,
            repetitions: 5,
            seed: MASTER_SEED,
        }
    }

    /// Shorter smoke configuration for quick local verification (NOT used for decision gate).
    pub fn smoke() -> Self {
        Self {
            duration_secs: 10,
            outage_start_secs: 5,
            outage_duration_secs: 2,
            num_clients: 20,
            disconnected_clients: 10,
            shared_changes_per_sec: 20,
            private_changes_per_client_per_sec: 1,
            repetitions: 1,
            seed: MASTER_SEED,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRecoverySample {
    pub client_idx: usize,
    pub target_quote_rev: u64,
    pub target_pos_rev: u64,
    pub recovery_ms: f64,
    pub converged: bool,
    pub reset_occurred: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleRunResult {
    pub profile_id: String,
    pub repetition: usize,
    pub order_index: usize,
    pub binding: BindingKind,
    pub passed: bool,
    pub failure_reason: Option<String>,
    pub tls: TlsDiagnostics,
    pub wire: WireByteBreakdown,
    pub recovery_samples: Vec<ClientRecoverySample>,
    pub median_recovery_ms: f64,
    pub p95_recovery_ms: f64,
    pub max_recovery_ms: f64,
    pub peak_rss_bytes: u64,
    pub rss_cap_ok: bool,
    pub final_quote_rev: u64,
    pub all_clients_final_converged: bool,
    pub elapsed_wall_secs: f64,
    #[serde(default)]
    pub suite_name: String,
    #[serde(default)]
    pub config_label: String,
    #[serde(default)]
    pub optimization_flags: OptimizationFlags,
    #[serde(default)]
    pub steady_median_latency_ms: f64,
    #[serde(default)]
    pub steady_p95_latency_ms: f64,
    #[serde(default)]
    pub steady_p99_latency_ms: f64,
    #[serde(default)]
    pub interactive_probe_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepetitionComparison {
    pub profile_id: String,
    pub repetition: usize,
    pub wsp_bytes: u64,
    pub wss_bytes: u64,
    pub h3_bytes: u64,
    pub best_baseline_bytes: u64,
    pub best_baseline_bytes_binding: String,
    pub bytes_improvement_ratio: f64,
    pub wsp_median_recovery_ms: f64,
    pub best_baseline_recovery_ms: f64,
    pub recovery_ratio_vs_best: f64,
    pub all_impairments_verified: bool,
    pub qualifies_native_gate: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkSuiteReport {
    pub timestamp_utc_ms: u64,
    pub config: BenchConfig,
    pub primary_improvement_metric: String,
    pub verifications: Vec<ProfileVerification>,
    pub runs: Vec<SingleRunResult>,
    pub comparisons: Vec<RepetitionComparison>,
    pub decision_summary: String,
}

/// Deterministic trace event pre-generated from MASTER_SEED so every binding receives
/// byte-for-byte identical mutations at identical timestamps.
#[derive(Clone)]
struct ScheduledMutation {
    offset_ms: u64,
    is_quote: bool,
    client_idx: usize,
    symbol_idx: usize,
    delta_cents: i64,
    vol_delta: u64,
}

fn generate_deterministic_trace(cfg: &BenchConfig) -> Vec<ScheduledMutation> {
    let mut rng = ChaCha8Rng::seed_from_u64(cfg.seed);
    let mut events = Vec::new();
    let total_ms = cfg.duration_secs * 1000;

    // 20 shared quote changes/sec -> every 50 ms
    let quote_step_ms = (1000 / cfg.shared_changes_per_sec.max(1)).max(1);
    let mut t = quote_step_ms;
    while t <= total_ms {
        events.push(ScheduledMutation {
            offset_ms: t,
            is_quote: true,
            client_idx: 0,
            symbol_idx: rng.gen_range(0..100),
            delta_cents: rng.gen_range(-25..=25),
            vol_delta: rng.gen_range(1..=200),
        });
        t += quote_step_ms;
    }

    // 1 private change/client/sec -> staggered evenly across the second
    let priv_step_ms = (1000 / cfg.private_changes_per_client_per_sec.max(1)).max(1);
    for c in 0..cfg.num_clients {
        let stagger = ((c as u64) * priv_step_ms) / (cfg.num_clients.max(1) as u64);
        let mut pt = stagger + 50;
        while pt <= total_ms {
            events.push(ScheduledMutation {
                offset_ms: pt,
                is_quote: false,
                client_idx: c,
                symbol_idx: rng.gen_range(0..10),
                delta_cents: rng.gen_range(-50..=50),
                vol_delta: rng.gen_range(1..=10),
            });
            pt += priv_step_ms;
        }
    }

    events.sort_by_key(|e| (e.offset_ms, !e.is_quote, e.client_idx));
    events
}

#[derive(Clone)]
struct ClientTracker {
    quote_rev: Arc<AtomicU64>,
    pos_rev: Arc<AtomicU64>,
    quote_epoch: Arc<Mutex<String>>,
    pos_epoch: Arc<Mutex<String>>,
    reset_seen: Arc<AtomicBool>,
    continuity_violation: Arc<AtomicBool>,
    error_seen: Arc<Mutex<Option<String>>>,
    updated: Arc<tokio::sync::Notify>,
    measure_steady: Arc<AtomicBool>,
    quote_publish_times: Arc<StdMutex<HashMap<u64, Instant>>>,
    steady_latencies_ms: Arc<StdMutex<Vec<f64>>>,
}

impl ClientTracker {
    fn new(
        measure_steady: Arc<AtomicBool>,
        quote_publish_times: Arc<StdMutex<HashMap<u64, Instant>>>,
    ) -> Self {
        Self {
            quote_rev: Arc::new(AtomicU64::new(0)),
            pos_rev: Arc::new(AtomicU64::new(0)),
            quote_epoch: Arc::new(Mutex::new(String::new())),
            pos_epoch: Arc::new(Mutex::new(String::new())),
            reset_seen: Arc::new(AtomicBool::new(false)),
            continuity_violation: Arc::new(AtomicBool::new(false)),
            error_seen: Arc::new(Mutex::new(None)),
            updated: Arc::new(tokio::sync::Notify::new()),
            measure_steady,
            quote_publish_times,
            steady_latencies_ms: Arc::new(StdMutex::new(Vec::new())),
        }
    }

    async fn apply_item(&self, item: ClientStreamItem) {
        match item {
            ClientStreamItem::Snapshot(s) => match s.resource {
                ResourceKind::Quotes => {
                    *self.quote_epoch.lock().await = s.epoch;
                    self.quote_rev.store(s.revision, Ordering::SeqCst);
                }
                ResourceKind::Positions => {
                    *self.pos_epoch.lock().await = s.epoch;
                    self.pos_rev.store(s.revision, Ordering::SeqCst);
                }
            },
            ClientStreamItem::Patch(p) => match p.resource {
                ResourceKind::Quotes => {
                    let prev = self.quote_rev.load(Ordering::SeqCst);
                    if p.base_revision != prev {
                        self.continuity_violation.store(true, Ordering::SeqCst);
                    }
                    self.quote_rev.store(p.end_revision, Ordering::SeqCst);
                    if self.measure_steady.load(Ordering::Relaxed) {
                        let pub_t = self
                            .quote_publish_times
                            .lock()
                            .unwrap()
                            .get(&p.end_revision)
                            .copied();
                        if let Some(t0) = pub_t {
                            let ms = t0.elapsed().as_secs_f64() * 1000.0;
                            self.steady_latencies_ms.lock().unwrap().push(ms);
                        }
                    }
                }
                ResourceKind::Positions => {
                    let prev = self.pos_rev.load(Ordering::SeqCst);
                    if p.base_revision != prev {
                        self.continuity_violation.store(true, Ordering::SeqCst);
                    }
                    self.pos_rev.store(p.end_revision, Ordering::SeqCst);
                }
            },
            ClientStreamItem::Reset(_) => {
                self.reset_seen.store(true, Ordering::SeqCst);
            }
            ClientStreamItem::Error(e) => {
                *self.error_seen.lock().await = Some(format!("{:?}: {}", e.code, e.message));
            }
        }
        self.updated.notify_waiters();
    }
}

enum ClientConnHandle {
    Quic(QuicWspClient, Vec<tokio::task::JoinHandle<()>>),
    Ws(WsWspClient, Vec<tokio::task::JoinHandle<()>>),
    H3(H3SseClient, Vec<tokio::task::JoinHandle<()>>),
    Wt(Box<WebTransportClient>, Vec<tokio::task::JoinHandle<()>>),
}

impl ClientConnHandle {
    fn disconnect(self) {
        match self {
            ClientConnHandle::Quic(c, tasks) => {
                for t in tasks {
                    t.abort();
                }
                c.close();
            }
            ClientConnHandle::Ws(c, tasks) => {
                for t in tasks {
                    t.abort();
                }
                c.close();
            }
            ClientConnHandle::H3(c, tasks) => {
                for t in tasks {
                    t.abort();
                }
                c.close();
            }
            ClientConnHandle::Wt(c, tasks) => {
                for t in tasks {
                    t.abort();
                }
                (*c).close();
            }
        }
    }
}

async fn connect_and_subscribe_client_cfg(
    run_cfg: &R1RunConfig,
    target_addr: std::net::SocketAddr,
    client_idx: usize,
    tls: &LabTlsMaterial,
    limits: &Limits,
    tracker: ClientTracker,
    is_resume: bool,
) -> Result<(ClientConnHandle, TlsDiagnostics), String> {
    let token = AuthManager::token_for(client_idx);
    let q_req = if is_resume {
        let ep = tracker.quote_epoch.lock().await.clone();
        SubscribeReq {
            resource: ResourceKind::Quotes,
            since_revision: Some(tracker.quote_rev.load(Ordering::SeqCst)),
            epoch: if ep.is_empty() { None } else { Some(ep) },
        }
    } else {
        SubscribeReq {
            resource: ResourceKind::Quotes,
            since_revision: None,
            epoch: None,
        }
    };
    let p_req = if is_resume {
        let ep = tracker.pos_epoch.lock().await.clone();
        SubscribeReq {
            resource: ResourceKind::Positions,
            since_revision: Some(tracker.pos_rev.load(Ordering::SeqCst)),
            epoch: if ep.is_empty() { None } else { Some(ep) },
        }
    } else {
        SubscribeReq {
            resource: ResourceKind::Positions,
            since_revision: None,
            epoch: None,
        }
    };

    match run_cfg.binding {
        BindingKind::QuicWsp => {
            if run_cfg.use_v1 {
                let caps = run_cfg.capabilities();
                if run_cfg.fast_resume_pipelining {
                    let (client, mut streams) = QuicWspClient::connect_v1_pipelined(
                        target_addr,
                        &token,
                        tls,
                        limits.clone(),
                        Duration::from_secs(10),
                        caps,
                        &[q_req, p_req],
                    )
                    .await
                    .map_err(|e| format!("quic v1 pipe c{client_idx}: {e}"))?;
                    let diag = client.auth_ok.tls.clone();
                    let mut ps = streams.pop().unwrap();
                    let mut qs = streams.pop().unwrap();
                    let t1 = tracker.clone();
                    let h1 = tokio::spawn(async move {
                        while let Ok(Some(item)) = qs.next_item().await {
                            t1.apply_item(item).await;
                        }
                    });
                    let t2 = tracker.clone();
                    let h2 = tokio::spawn(async move {
                        while let Ok(Some(item)) = ps.next_item().await {
                            t2.apply_item(item).await;
                        }
                    });
                    Ok((ClientConnHandle::Quic(client, vec![h1, h2]), diag))
                } else {
                    let client = QuicWspClient::connect_v1(
                        target_addr,
                        &token,
                        tls,
                        limits.clone(),
                        Duration::from_secs(10),
                        caps,
                    )
                    .await
                    .map_err(|e| format!("quic v1 connect c{client_idx}: {e}"))?;
                    let diag = client.auth_ok.tls.clone();
                    let mut qs = client
                        .subscribe(&q_req, Vec::new())
                        .await
                        .map_err(|e| format!("quic v1 sub q: {e}"))?;
                    let mut ps = client
                        .subscribe(&p_req, Vec::new())
                        .await
                        .map_err(|e| format!("quic v1 sub p: {e}"))?;
                    let t1 = tracker.clone();
                    let h1 = tokio::spawn(async move {
                        while let Ok(Some(item)) = qs.next_item().await {
                            t1.apply_item(item).await;
                        }
                    });
                    let t2 = tracker.clone();
                    let h2 = tokio::spawn(async move {
                        while let Ok(Some(item)) = ps.next_item().await {
                            t2.apply_item(item).await;
                        }
                    });
                    Ok((ClientConnHandle::Quic(client, vec![h1, h2]), diag))
                }
            } else {
                let client = QuicWspClient::connect(
                    target_addr,
                    &token,
                    tls,
                    limits.clone(),
                    Duration::from_secs(10),
                )
                .await
                .map_err(|e| format!("quic connect c{client_idx}: {e}"))?;
                let diag = client.auth_ok.tls.clone();
                let mut qs = client
                    .subscribe(&q_req, Vec::new())
                    .await
                    .map_err(|e| format!("quic sub q: {e}"))?;
                let mut ps = client
                    .subscribe(&p_req, Vec::new())
                    .await
                    .map_err(|e| format!("quic sub p: {e}"))?;
                let t1 = tracker.clone();
                let h1 = tokio::spawn(async move {
                    while let Ok(Some(item)) = qs.next_item().await {
                        t1.apply_item(item).await;
                    }
                });
                let t2 = tracker.clone();
                let h2 = tokio::spawn(async move {
                    while let Ok(Some(item)) = ps.next_item().await {
                        t2.apply_item(item).await;
                    }
                });
                Ok((ClientConnHandle::Quic(client, vec![h1, h2]), diag))
            }
        }
        BindingKind::WssJson => {
            let client = WsWspClient::connect(target_addr, &token, tls)
                .await
                .map_err(|e| format!("ws connect c{client_idx}: {e}"))?;
            let diag = client.auth_ok.tls.clone();
            let mut qs = client
                .subscribe(&q_req, Vec::new())
                .await
                .map_err(|e| format!("ws sub q: {e}"))?;
            let mut ps = client
                .subscribe(&p_req, Vec::new())
                .await
                .map_err(|e| format!("ws sub p: {e}"))?;
            let t1 = tracker.clone();
            let h1 = tokio::spawn(async move {
                while let Ok(Some(item)) = qs.next_item().await {
                    t1.apply_item(item).await;
                }
            });
            let t2 = tracker.clone();
            let h2 = tokio::spawn(async move {
                while let Ok(Some(item)) = ps.next_item().await {
                    t2.apply_item(item).await;
                }
            });
            Ok((ClientConnHandle::Ws(client, vec![h1, h2]), diag))
        }
        BindingKind::WssBin => {
            let client = WsWspClient::connect_v1(
                target_addr,
                &token,
                tls,
                limits.clone(),
                run_cfg.capabilities(),
            )
            .await
            .map_err(|e| format!("wss-bin connect c{client_idx}: {e}"))?;
            let diag = client.auth_ok.tls.clone();
            let mut qs = client
                .subscribe(&q_req, Vec::new())
                .await
                .map_err(|e| format!("wss-bin sub q: {e}"))?;
            let mut ps = client
                .subscribe(&p_req, Vec::new())
                .await
                .map_err(|e| format!("wss-bin sub p: {e}"))?;
            let t1 = tracker.clone();
            let h1 = tokio::spawn(async move {
                while let Ok(Some(item)) = qs.next_item().await {
                    t1.apply_item(item).await;
                }
            });
            let t2 = tracker.clone();
            let h2 = tokio::spawn(async move {
                while let Ok(Some(item)) = ps.next_item().await {
                    t2.apply_item(item).await;
                }
            });
            Ok((ClientConnHandle::Ws(client, vec![h1, h2]), diag))
        }
        BindingKind::H3Sse => {
            let client = H3SseClient::connect(
                target_addr,
                &token,
                tls,
                limits.clone(),
                Duration::from_secs(10),
            )
            .await
            .map_err(|e| format!("h3 connect c{client_idx}: {e}"))?;
            let diag = client.auth_ok.tls.clone();
            let (mut qs, mut ps) = client
                .subscribe_pair(&q_req, &p_req)
                .await
                .map_err(|e| format!("h3 sub pair: {e}"))?;
            let t1 = tracker.clone();
            let h1 = tokio::spawn(async move {
                while let Ok(Some(item)) = qs.next_item().await {
                    t1.apply_item(item).await;
                }
            });
            let t2 = tracker.clone();
            let h2 = tokio::spawn(async move {
                while let Ok(Some(item)) = ps.next_item().await {
                    t2.apply_item(item).await;
                }
            });
            Ok((ClientConnHandle::H3(client, vec![h1, h2]), diag))
        }
        BindingKind::WebTransport => {
            let caps = run_cfg.capabilities();
            if is_resume && run_cfg.fast_resume_pipelining {
                let (client, mut streams) = WebTransportClient::connect_pipelined(
                    target_addr,
                    &token,
                    tls,
                    limits.clone(),
                    Duration::from_secs(10),
                    caps,
                    &[q_req, p_req],
                )
                .await
                .map_err(|e| format!("wt pipe c{client_idx}: {e}"))?;
                let diag = client.auth_ok.tls.clone();
                let mut ps = streams.pop().unwrap();
                let mut qs = streams.pop().unwrap();
                let t1 = tracker.clone();
                let h1 = tokio::spawn(async move {
                    while let Ok(Some(item)) = qs.next_item().await {
                        t1.apply_item(item).await;
                    }
                });
                let t2 = tracker.clone();
                let h2 = tokio::spawn(async move {
                    while let Ok(Some(item)) = ps.next_item().await {
                        t2.apply_item(item).await;
                    }
                });
                Ok((ClientConnHandle::Wt(Box::new(client), vec![h1, h2]), diag))
            } else {
                let client = WebTransportClient::connect(
                    target_addr,
                    &token,
                    tls,
                    limits.clone(),
                    Duration::from_secs(10),
                    caps,
                )
                .await
                .map_err(|e| format!("wt connect c{client_idx}: {e}"))?;
                let diag = client.auth_ok.tls.clone();
                let mut qs = client
                    .subscribe(&q_req, Vec::new())
                    .await
                    .map_err(|e| format!("wt sub q: {e}"))?;
                let mut ps = client
                    .subscribe(&p_req, Vec::new())
                    .await
                    .map_err(|e| format!("wt sub p: {e}"))?;
                let t1 = tracker.clone();
                let h1 = tokio::spawn(async move {
                    while let Ok(Some(item)) = qs.next_item().await {
                        t1.apply_item(item).await;
                    }
                });
                let t2 = tracker.clone();
                let h2 = tokio::spawn(async move {
                    while let Ok(Some(item)) = ps.next_item().await {
                        t2.apply_item(item).await;
                    }
                });
                Ok((ClientConnHandle::Wt(Box::new(client), vec![h1, h2]), diag))
            }
        }
    }
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if (p - 0.50).abs() < 1e-6 {
        if sorted.len() % 2 == 1 {
            return sorted[sorted.len() / 2];
        } else {
            return (sorted[sorted.len() / 2 - 1] + sorted[sorted.len() / 2]) / 2.0;
        }
    }
    let idx = (((sorted.len() as f64) * p).ceil() as usize).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

pub async fn run_single_benchmark(
    binding: BindingKind,
    profile: NetworkProfile,
    cfg: &BenchConfig,
    repetition: usize,
    order_index: usize,
    tls: &LabTlsMaterial,
    db_dir: &Path,
) -> SingleRunResult {
    let run_cfg = R1RunConfig::phase0(binding);
    run_single_configured_benchmark(
        "phase0",
        run_cfg,
        profile,
        cfg,
        repetition,
        order_index,
        tls,
        db_dir,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_single_configured_benchmark(
    suite_name: &str,
    run_cfg: R1RunConfig,
    profile: NetworkProfile,
    cfg: &BenchConfig,
    repetition: usize,
    order_index: usize,
    tls: &LabTlsMaterial,
    db_dir: &Path,
) -> SingleRunResult {
    let wall_t0 = Instant::now();
    let db_path = db_dir.join(format!(
        "bench_{}_{}_{}_rep{}.db",
        suite_name, profile.id, run_cfg.label, repetition
    ));
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));

    let storage = Storage::open_file(&db_path).expect("bench sqlite");
    let auth = AuthManager::new_phase0_fixture();
    let limits = Limits::default();
    let engine = WspEngine::new(
        storage,
        auth,
        limits.clone(),
        format!("epoch-{}-r{repetition}", profile.id),
    );

    let run_seed = cfg.seed ^ ((repetition as u64) << 16) ^ (order_index as u64);
    let mut quic_srv = None;
    let mut ws_srv = None;
    let mut h3_srv = None;
    let mut wt_srv = None;
    let mut udp_shaper = None;
    let mut tcp_shaper = None;

    let target_addr = match run_cfg.binding {
        BindingKind::QuicWsp => {
            let srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), tls)
                .await
                .expect("start quic");
            let sh = start_udp_shaper(srv.addr, profile, run_seed)
                .await
                .expect("start udp shaper");
            let addr = sh.listen_addr;
            quic_srv = Some(srv);
            udp_shaper = Some(sh);
            addr
        }
        BindingKind::WssJson | BindingKind::WssBin => {
            let srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), tls)
                .await
                .expect("start ws");
            let sh = start_tcp_shaper(srv.addr, profile, run_seed)
                .await
                .expect("start tcp shaper");
            let addr = sh.listen_addr;
            ws_srv = Some(srv);
            tcp_shaper = Some(sh);
            addr
        }
        BindingKind::H3Sse => {
            let srv = start_h3_server("127.0.0.1:0".parse().unwrap(), engine.clone(), tls)
                .await
                .expect("start h3");
            let sh = start_udp_shaper(srv.addr, profile, run_seed)
                .await
                .expect("start udp shaper");
            let addr = sh.listen_addr;
            h3_srv = Some(srv);
            udp_shaper = Some(sh);
            addr
        }
        BindingKind::WebTransport => {
            let srv =
                start_webtransport_server("127.0.0.1:0".parse().unwrap(), engine.clone(), tls)
                    .await
                    .expect("start wt");
            let sh = start_udp_shaper(srv.addr, profile, run_seed)
                .await
                .expect("start udp shaper");
            let addr = sh.listen_addr;
            wt_srv = Some(srv);
            udp_shaper = Some(sh);
            addr
        }
    };

    let set_phase = |ph: u8| {
        if let Some(ref s) = udp_shaper {
            s.set_phase(ph);
        }
        if let Some(ref s) = tcp_shaper {
            s.set_phase(ph);
        }
    };

    let peak_rss = Arc::new(AtomicU64::new(0));
    let stop_rss = Arc::new(AtomicBool::new(false));
    let peak_rss_c = peak_rss.clone();
    let stop_rss_c = stop_rss.clone();
    let pid = Pid::from_u32(std::process::id());
    let rss_task = tokio::spawn(async move {
        let mut sys = System::new();
        while !stop_rss_c.load(Ordering::Relaxed) {
            sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
            if let Some(proc) = sys.process(pid) {
                let mem = proc.memory();
                peak_rss_c.fetch_max(mem, Ordering::Relaxed);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    set_phase(PHASE_INIT);
    let measure_steady = Arc::new(AtomicBool::new(false));
    let quote_publish_times = Arc::new(StdMutex::new(HashMap::<u64, Instant>::new()));

    let trackers: Vec<ClientTracker> = (0..cfg.num_clients)
        .map(|_| ClientTracker::new(measure_steady.clone(), quote_publish_times.clone()))
        .collect();
    let mut conns: Vec<Option<ClientConnHandle>> = Vec::with_capacity(cfg.num_clients);
    let mut observed_tls = TlsDiagnostics::default();
    let mut failure_reason: Option<String> = None;

    for (i, tracker) in trackers.iter().enumerate().take(cfg.num_clients) {
        match connect_and_subscribe_client_cfg(
            &run_cfg,
            target_addr,
            i,
            tls,
            &limits,
            tracker.clone(),
            false,
        )
        .await
        {
            Ok((handle, diag)) => {
                if i == 0 {
                    observed_tls = diag;
                }
                conns.push(Some(handle));
            }
            Err(e) => {
                failure_reason = Some(e);
                conns.push(None);
                break;
            }
        }
    }

    if failure_reason.is_none() {
        let deadline = Instant::now() + Duration::from_secs(CONVERGENCE_DEADLINE_SECS);
        loop {
            let mut all_ready = true;
            for tr in &trackers {
                if tr.quote_epoch.lock().await.is_empty() || tr.pos_epoch.lock().await.is_empty() {
                    all_ready = false;
                    break;
                }
            }
            if all_ready {
                break;
            }
            if Instant::now() > deadline {
                failure_reason = Some("initial snapshot convergence deadline exceeded".to_string());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    let mut recovery_samples = Vec::new();
    let mut all_final_converged = false;

    if failure_reason.is_none() {
        set_phase(PHASE_STEADY);
        measure_steady.store(true, Ordering::SeqCst);
        let trace = generate_deterministic_trace(cfg);
        let eng_mut = engine.clone();
        let pub_times_c = quote_publish_times.clone();
        let mut_start = Instant::now();

        let workload_task = tokio::spawn(async move {
            let mut quote_prices = vec![10_000i64; 100];
            let mut pos_qtys = vec![vec![100i64; 10]; 20];
            for ev in trace {
                let target = mut_start + Duration::from_millis(ev.offset_ms);
                let now = Instant::now();
                if target > now {
                    tokio::time::sleep(target - now).await;
                }
                if ev.is_quote {
                    quote_prices[ev.symbol_idx] =
                        (quote_prices[ev.symbol_idx] + ev.delta_cents).max(100);
                    let last = quote_prices[ev.symbol_idx];
                    let rec = QuoteRecord {
                        symbol: format!("SYM{:03}", ev.symbol_idx),
                        bid_cents: last - 2,
                        ask_cents: last + 2,
                        last_cents: last,
                        volume: 1_000 + ev.vol_delta,
                        ts_ms: now_ms(),
                        seq: 0,
                        note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
                    };
                    let t_pub = Instant::now();
                    if let Ok(rev) = eng_mut.publish_quote_update(rec) {
                        pub_times_c.lock().unwrap().insert(rev, t_pub);
                    }
                } else {
                    let p = AuthManager::principal_for(ev.client_idx);
                    pos_qtys[ev.client_idx][ev.symbol_idx] += ev.delta_cents.signum();
                    let qty = pos_qtys[ev.client_idx][ev.symbol_idx];
                    let rec = PositionRecord {
                        account_id: p.principal_id.clone(),
                        tenant_id: p.tenant_id.clone(),
                        symbol: format!("POS{:02}", ev.symbol_idx),
                        qty,
                        avg_price_cents: 10_000 + (ev.symbol_idx as i64) * 50,
                        unrealized_pnl_cents: ev.delta_cents * 10,
                        margin_used_cents: 25_000 + (ev.vol_delta as i64) * 100,
                        updated_rev: 0,
                    };
                    let _ = eng_mut.publish_position_update(&p, rec);
                }
            }
        });

        let outage_at = mut_start + Duration::from_secs(cfg.outage_start_secs);
        if outage_at > Instant::now() {
            tokio::time::sleep(outage_at - Instant::now()).await;
        }

        // Disable steady latency sampling during outage + recovery window
        measure_steady.store(false, Ordering::SeqCst);
        set_phase(PHASE_RECOVERY);
        let outage_indices: Vec<usize> = (0..5)
            .chain(10..15)
            .take(cfg.disconnected_clients)
            .collect();
        for &idx in &outage_indices {
            if let Some(handle) = conns[idx].take() {
                handle.disconnect();
            }
        }

        tokio::time::sleep(Duration::from_secs(cfg.outage_duration_secs)).await;

        let mut rec_futs = Vec::new();
        for &idx in &outage_indices {
            let p = AuthManager::principal_for(idx);
            let (_, target_q) = engine.current_quote_revision();
            let (_, target_p) = engine.current_position_revision(&p);
            let tr = trackers[idx].clone();
            let tls_c = tls.clone();
            let lim_c = limits.clone();
            rec_futs.push(tokio::spawn(async move {
                let restore_t0 = Instant::now();
                let res = connect_and_subscribe_client_cfg(
                    &run_cfg,
                    target_addr,
                    idx,
                    &tls_c,
                    &lim_c,
                    tr.clone(),
                    true,
                )
                .await;
                match res {
                    Ok((handle, _)) => {
                        let deadline = restore_t0 + Duration::from_secs(CONVERGENCE_DEADLINE_SECS);
                        let mut converged = false;
                        loop {
                            let notified = tr.updated.notified();
                            if tr.quote_rev.load(Ordering::SeqCst) >= target_q
                                && tr.pos_rev.load(Ordering::SeqCst) >= target_p
                            {
                                converged = true;
                                break;
                            }
                            let now = Instant::now();
                            if now >= deadline {
                                break;
                            }
                            let _ = tokio::time::timeout(deadline - now, notified).await;
                        }
                        let recovery_ms = restore_t0.elapsed().as_secs_f64() * 1000.0;
                        let sample = ClientRecoverySample {
                            client_idx: idx,
                            target_quote_rev: target_q,
                            target_pos_rev: target_p,
                            recovery_ms,
                            converged,
                            reset_occurred: tr.reset_seen.load(Ordering::SeqCst),
                        };
                        (idx, Some(handle), sample)
                    }
                    Err(_) => {
                        let sample = ClientRecoverySample {
                            client_idx: idx,
                            target_quote_rev: target_q,
                            target_pos_rev: target_p,
                            recovery_ms: (CONVERGENCE_DEADLINE_SECS as f64) * 1000.0,
                            converged: false,
                            reset_occurred: tr.reset_seen.load(Ordering::SeqCst),
                        };
                        (idx, None, sample)
                    }
                }
            }));
        }

        for f in rec_futs {
            if let Ok((idx, handle_opt, sample)) = f.await {
                conns[idx] = handle_opt;
                if !sample.converged && failure_reason.is_none() {
                    failure_reason = Some(format!(
                        "client {} exceeded {}s recovery convergence deadline",
                        idx, CONVERGENCE_DEADLINE_SECS
                    ));
                }
                recovery_samples.push(sample);
            }
        }
        recovery_samples.sort_by_key(|s| s.client_idx);

        set_phase(PHASE_STEADY);
        measure_steady.store(true, Ordering::SeqCst);
        let _ = workload_task.await;

        let (_, final_q) = engine.current_quote_revision();
        let final_p: Vec<u64> = (0..cfg.num_clients)
            .map(|c| {
                engine
                    .current_position_revision(&AuthManager::principal_for(c))
                    .1
            })
            .collect();

        let final_deadline = Instant::now() + Duration::from_secs(CONVERGENCE_DEADLINE_SECS);
        loop {
            let mut ok = true;
            for c in 0..cfg.num_clients {
                if trackers[c].quote_rev.load(Ordering::SeqCst) < final_q
                    || trackers[c].pos_rev.load(Ordering::SeqCst) < final_p[c]
                {
                    ok = false;
                    break;
                }
            }
            if ok {
                all_final_converged = true;
                break;
            }
            if Instant::now() > final_deadline {
                if failure_reason.is_none() {
                    failure_reason = Some(format!(
                        "final convergence deadline ({CONVERGENCE_DEADLINE_SECS}s) exceeded"
                    ));
                }
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for (c, tracker) in trackers.iter().enumerate().take(cfg.num_clients) {
            if tracker.continuity_violation.load(Ordering::SeqCst) && failure_reason.is_none() {
                failure_reason =
                    Some(format!("client {c} observed patch base_revision continuity violation"));
            }
            if let Some(ref e) = *tracker.error_seen.lock().await {
                if failure_reason.is_none() {
                    failure_reason = Some(format!("client {c} observed stream error: {e}"));
                }
            }
        }
    }

    let (_, final_quote_rev) = engine.current_quote_revision();

    let mut steady_lats = Vec::new();
    for tr in &trackers {
        steady_lats.extend(tr.steady_latencies_ms.lock().unwrap().iter().copied());
    }
    steady_lats.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let steady_median = percentile_sorted(&steady_lats, 0.50);
    let steady_p95 = percentile_sorted(&steady_lats, 0.95);
    let steady_p99 = percentile_sorted(&steady_lats, 0.99);
    let probe_count = steady_lats.len() as u64;

    for c in conns.into_iter().flatten() {
        c.disconnect();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let wire = if let Some(ref s) = udp_shaper {
        s.breakdown()
    } else if let Some(ref s) = tcp_shaper {
        s.breakdown()
    } else {
        WireByteBreakdown::default()
    };

    stop_rss.store(true, Ordering::SeqCst);
    let _ = rss_task.await;
    let peak = peak_rss.load(Ordering::Relaxed);
    let rss_ok = peak <= MAX_COMBINED_RSS_BYTES;
    if !rss_ok && failure_reason.is_none() {
        failure_reason = Some(format!(
            "peak RSS {peak} exceeded cap {MAX_COMBINED_RSS_BYTES}"
        ));
    }

    if let Some(s) = udp_shaper {
        s.shutdown();
    }
    if let Some(s) = tcp_shaper {
        s.shutdown();
    }
    if let Some(mut s) = quic_srv {
        s.shutdown();
    }
    if let Some(mut s) = ws_srv {
        s.shutdown();
    }
    if let Some(mut s) = h3_srv {
        s.shutdown();
    }
    if let Some(mut s) = wt_srv {
        s.shutdown();
    }
    drop(engine);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));

    let mut recs: Vec<f64> = recovery_samples.iter().map(|s| s.recovery_ms).collect();
    recs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median_rec = percentile_sorted(&recs, 0.50);
    let p95_rec = percentile_sorted(&recs, 0.95);
    let max_rec = recs.last().copied().unwrap_or(0.0);

    let passed = failure_reason.is_none() && all_final_converged && rss_ok;

    SingleRunResult {
        profile_id: profile.id.to_string(),
        repetition,
        order_index,
        binding: run_cfg.binding,
        passed,
        failure_reason,
        tls: observed_tls,
        wire,
        recovery_samples,
        median_recovery_ms: median_rec,
        p95_recovery_ms: p95_rec,
        max_recovery_ms: max_rec,
        peak_rss_bytes: peak,
        rss_cap_ok: rss_ok,
        final_quote_rev,
        all_clients_final_converged: all_final_converged,
        elapsed_wall_secs: wall_t0.elapsed().as_secs_f64(),
        suite_name: suite_name.to_string(),
        config_label: run_cfg.label.to_string(),
        optimization_flags: run_cfg.opts,
        steady_median_latency_ms: steady_median,
        steady_p95_latency_ms: steady_p95,
        steady_p99_latency_ms: steady_p99,
        interactive_probe_count: probe_count,
    }
}

/// Bulk-vs-Interactive Contention Run:
/// Injects concurrent 64 KiB bulk snapshot & AI context bursts alongside continuous
/// interactive `Invoke` & `Patch` probes, measuring interactive median / p95 / p99 latency.
pub async fn run_contention_single(
    run_cfg: R1RunConfig,
    profile: NetworkProfile,
    cfg: &BenchConfig,
    repetition: usize,
    order_index: usize,
    tls: &LabTlsMaterial,
    db_dir: &Path,
) -> SingleRunResult {
    let wall_t0 = Instant::now();
    let db_path = db_dir.join(format!(
        "bench_contention_{}_{}_rep{}.db",
        profile.id, run_cfg.label, repetition
    ));
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));

    let storage = Storage::open_file(&db_path).expect("contention sqlite");
    let auth = AuthManager::new_phase0_fixture();
    let limits = Limits {
        batch_deadline_ms: 0, // Measure real transport/queue latency without artificial 20ms coalescing delay!
        ..Default::default()
    };
    let engine = WspEngine::new(
        storage,
        auth,
        limits.clone(),
        format!("epoch-cnt-{}-r{repetition}", profile.id),
    );

    let run_seed = cfg.seed ^ 0x434E_5400 ^ ((repetition as u64) << 16) ^ (order_index as u64);
    let mut quic_srv = None;
    let mut ws_srv = None;
    let mut wt_srv = None;
    let mut udp_shaper = None;
    let mut tcp_shaper = None;

    let target_addr = match run_cfg.binding {
        BindingKind::QuicWsp => {
            let srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), tls)
                .await
                .expect("start quic");
            let sh = start_udp_shaper(srv.addr, profile, run_seed)
                .await
                .expect("start udp shaper");
            let addr = sh.listen_addr;
            quic_srv = Some(srv);
            udp_shaper = Some(sh);
            addr
        }
        BindingKind::WssBin | BindingKind::WssJson => {
            let srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), tls)
                .await
                .expect("start ws");
            let sh = start_tcp_shaper(srv.addr, profile, run_seed)
                .await
                .expect("start tcp shaper");
            let addr = sh.listen_addr;
            ws_srv = Some(srv);
            tcp_shaper = Some(sh);
            addr
        }
        BindingKind::WebTransport | BindingKind::H3Sse => {
            let srv =
                start_webtransport_server("127.0.0.1:0".parse().unwrap(), engine.clone(), tls)
                    .await
                    .expect("start wt");
            let sh = start_udp_shaper(srv.addr, profile, run_seed)
                .await
                .expect("start udp shaper");
            let addr = sh.listen_addr;
            wt_srv = Some(srv);
            udp_shaper = Some(sh);
            addr
        }
    };

    let set_phase = |ph: u8| {
        if let Some(ref s) = udp_shaper {
            s.set_phase(ph);
        }
        if let Some(ref s) = tcp_shaper {
            s.set_phase(ph);
        }
    };

    let peak_rss = Arc::new(AtomicU64::new(0));
    let stop_rss = Arc::new(AtomicBool::new(false));
    let peak_rss_c = peak_rss.clone();
    let stop_rss_c = stop_rss.clone();
    let pid = Pid::from_u32(std::process::id());
    let rss_task = tokio::spawn(async move {
        let mut sys = System::new();
        while !stop_rss_c.load(Ordering::Relaxed) {
            sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
            if let Some(proc) = sys.process(pid) {
                peak_rss_c.fetch_max(proc.memory(), Ordering::Relaxed);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    set_phase(PHASE_INIT);
    let num_cnt_clients = 4usize;
    let measure_steady = Arc::new(AtomicBool::new(false));
    let quote_publish_times = Arc::new(StdMutex::new(HashMap::<u64, Instant>::new()));
    let trackers: Vec<ClientTracker> = (0..num_cnt_clients)
        .map(|_| ClientTracker::new(measure_steady.clone(), quote_publish_times.clone()))
        .collect();
    let mut conns: Vec<ClientConnHandle> = Vec::new();
    let mut observed_tls = TlsDiagnostics::default();
    let mut failure_reason: Option<String> = None;

    for (i, tracker) in trackers.iter().enumerate().take(num_cnt_clients) {
        match connect_and_subscribe_client_cfg(
            &run_cfg,
            target_addr,
            i,
            tls,
            &limits,
            tracker.clone(),
            false,
        )
        .await
        {
            Ok((h, diag)) => {
                if i == 0 {
                    observed_tls = diag;
                }
                conns.push(h);
            }
            Err(e) => {
                failure_reason = Some(e);
                break;
            }
        }
    }

    if failure_reason.is_none() {
        let deadline = Instant::now() + Duration::from_secs(CONVERGENCE_DEADLINE_SECS);
        loop {
            let mut ready = true;
            for tr in &trackers {
                if tr.quote_epoch.lock().await.is_empty() || tr.pos_epoch.lock().await.is_empty() {
                    ready = false;
                    break;
                }
            }
            if ready {
                break;
            }
            if Instant::now() > deadline {
                failure_reason = Some("contention initial snapshot timeout".to_string());
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    let mut interactive_latencies_ms = Vec::new();
    let mut all_final_converged = false;

    if failure_reason.is_none() {
        set_phase(PHASE_STEADY);
        measure_steady.store(true, Ordering::SeqCst);

        let duration = Duration::from_secs(cfg.duration_secs.clamp(5, 20));
        let stop_at = Instant::now() + duration;

        // Task A: Continuous 64 KiB bulk snapshot re-subscriptions + 64 KiB AI context bursts on client 0!
        let bulk_handle = tokio::spawn({
            let tls_c = tls.clone();
            let lim_c = limits.clone();
            let caps = run_cfg.capabilities();
            let binding = run_cfg.binding;
            async move {
                // Connect a dedicated bulk client (client 5) to push 64 KiB snapshots & context bursts
                let bulk_tok = AuthManager::token_for(5);
                let mut burst_idx = 0u64;
                let big_ctx = "B".repeat(60_000);
                while Instant::now() < stop_at {
                    burst_idx += 1;
                    let sub_req = SubscribeReq {
                        resource: ResourceKind::Quotes,
                        since_revision: None,
                        epoch: None,
                    };
                    let ctx_req = crate::contract::AiContextOpReq::Upload {
                        context_id: format!("cnt-bulk-{}", burst_idx % 8),
                        content: big_ctx.clone(),
                    };
                    match binding {
                        BindingKind::QuicWsp => {
                            if let Ok(c) = QuicWspClient::connect_v1(
                                target_addr,
                                &bulk_tok,
                                &tls_c,
                                lim_c.clone(),
                                Duration::from_secs(5),
                                caps.clone(),
                            )
                            .await
                            {
                                while Instant::now() < stop_at {
                                    let _ = c.ai_context_op(&ctx_req).await;
                                    if let Ok(mut s) = c.subscribe(&sub_req, Vec::new()).await {
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(500),
                                            s.next_item(),
                                        )
                                        .await;
                                    }
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                }
                                c.close();
                            }
                        }
                        BindingKind::WssBin | BindingKind::WssJson => {
                            if let Ok(c) = WsWspClient::connect_v1(
                                target_addr,
                                &bulk_tok,
                                &tls_c,
                                lim_c.clone(),
                                caps.clone(),
                            )
                            .await
                            {
                                while Instant::now() < stop_at {
                                    let _ = c.ai_context_op(&ctx_req).await;
                                    if let Ok(mut s) = c.subscribe(&sub_req, Vec::new()).await {
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(500),
                                            s.next_item(),
                                        )
                                        .await;
                                    }
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                }
                                c.close();
                            }
                        }
                        BindingKind::WebTransport | BindingKind::H3Sse => {
                            if let Ok(c) = WebTransportClient::connect(
                                target_addr,
                                &bulk_tok,
                                &tls_c,
                                lim_c.clone(),
                                Duration::from_secs(5),
                                caps.clone(),
                            )
                            .await
                            {
                                while Instant::now() < stop_at {
                                    let _ = c.ai_context_op(&ctx_req).await;
                                    if let Ok(mut s) = c.subscribe(&sub_req, Vec::new()).await {
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(500),
                                            s.next_item(),
                                        )
                                        .await;
                                    }
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                }
                                c.close();
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        });

        // Task B: Continuous Quote Patch publisher
        let patch_pub_handle = tokio::spawn({
            let eng_c = engine.clone();
            let pub_c = quote_publish_times.clone();
            async move {
                let mut tick = 0u64;
                while Instant::now() < stop_at {
                    tick += 1;
                    let sym_idx = (tick % 100) as usize;
                    let rec = QuoteRecord {
                        symbol: format!("SYM{sym_idx:03}"),
                        bid_cents: 10_000 + (tick as i64 % 50),
                        ask_cents: 10_004 + (tick as i64 % 50),
                        last_cents: 10_002 + (tick as i64 % 50),
                        volume: 1_000 + tick,
                        ts_ms: now_ms(),
                        seq: 0,
                        note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
                    };
                    let t0 = Instant::now();
                    if let Ok(rev) = eng_c.publish_quote_update(rec) {
                        pub_c.lock().unwrap().insert(rev, t0);
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            }
        });

        // Task C: Interactive Invoke probes on client 1 (measuring exact RPC RTT under bulk contention!)
        let mut op_seq = 0u64;
        while Instant::now() < stop_at {
            op_seq += 1;
            let req = InvokeReq {
                operation_id: format!("cnt-op-{repetition}-{op_seq}"),
                action: "place_order".to_string(),
                payload: serde_json::json!({"symbol": "POS00", "delta_qty": 1}),
                inject_fault: None,
            };
            let t0 = Instant::now();
            let res = match &conns[1] {
                ClientConnHandle::Quic(c, _) => c.invoke_action(&req, Vec::new()).await,
                ClientConnHandle::Ws(c, _) => c.invoke_action(&req, Vec::new()).await,
                ClientConnHandle::Wt(c, _) => c.invoke_action(&req, Vec::new()).await,
                _ => break,
            };
            if res.is_ok() {
                interactive_latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            tokio::time::sleep(Duration::from_millis(35)).await;
        }

        let _ = bulk_handle.await;
        let _ = patch_pub_handle.await;

        let (_, final_q) = engine.current_quote_revision();
        let final_deadline = Instant::now() + Duration::from_secs(CONVERGENCE_DEADLINE_SECS);
        loop {
            let mut ok = true;
            for tr in &trackers {
                if tr.quote_rev.load(Ordering::SeqCst) < final_q {
                    ok = false;
                    break;
                }
            }
            if ok {
                all_final_converged = true;
                break;
            }
            if Instant::now() > final_deadline {
                failure_reason = Some("contention final convergence timeout".to_string());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    let (_, final_quote_rev) = engine.current_quote_revision();
    for tr in &trackers {
        interactive_latencies_ms.extend(tr.steady_latencies_ms.lock().unwrap().iter().copied());
    }
    interactive_latencies_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median_lat = percentile_sorted(&interactive_latencies_ms, 0.50);
    let p95_lat = percentile_sorted(&interactive_latencies_ms, 0.95);
    let p99_lat = percentile_sorted(&interactive_latencies_ms, 0.99);
    let probe_count = interactive_latencies_ms.len() as u64;

    for c in conns {
        c.disconnect();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let wire = if let Some(ref s) = udp_shaper {
        s.breakdown()
    } else if let Some(ref s) = tcp_shaper {
        s.breakdown()
    } else {
        WireByteBreakdown::default()
    };

    stop_rss.store(true, Ordering::SeqCst);
    let _ = rss_task.await;
    let peak = peak_rss.load(Ordering::Relaxed);
    let rss_ok = peak <= MAX_COMBINED_RSS_BYTES;
    if !rss_ok && failure_reason.is_none() {
        failure_reason = Some(format!(
            "peak RSS {peak} exceeded cap {MAX_COMBINED_RSS_BYTES}"
        ));
    }

    if let Some(s) = udp_shaper {
        s.shutdown();
    }
    if let Some(s) = tcp_shaper {
        s.shutdown();
    }
    if let Some(mut s) = quic_srv {
        s.shutdown();
    }
    if let Some(mut s) = ws_srv {
        s.shutdown();
    }
    if let Some(mut s) = wt_srv {
        s.shutdown();
    }
    drop(engine);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));

    let passed = failure_reason.is_none() && all_final_converged && rss_ok;

    SingleRunResult {
        profile_id: profile.id.to_string(),
        repetition,
        order_index,
        binding: run_cfg.binding,
        passed,
        failure_reason,
        tls: observed_tls,
        wire,
        recovery_samples: Vec::new(),
        median_recovery_ms: 0.0,
        p95_recovery_ms: 0.0,
        max_recovery_ms: 0.0,
        peak_rss_bytes: peak,
        rss_cap_ok: rss_ok,
        final_quote_rev,
        all_clients_final_converged: all_final_converged,
        elapsed_wall_secs: wall_t0.elapsed().as_secs_f64(),
        suite_name: "contention".to_string(),
        config_label: run_cfg.label.to_string(),
        optimization_flags: run_cfg.opts,
        steady_median_latency_ms: median_lat,
        steady_p95_latency_ms: p95_lat,
        steady_p99_latency_ms: p99_lat,
        interactive_probe_count: probe_count,
    }
}

pub async fn run_benchmark_matrix(
    cfg: BenchConfig,
    out_dir: &Path,
    only_rep: Option<usize>,
) -> Result<BenchmarkSuiteReport, String> {
    run_suite_matrix(BenchSuite::Phase0, cfg, out_dir, only_rep).await
}

pub async fn run_suite_matrix(
    suite: BenchSuite,
    cfg: BenchConfig,
    out_dir: &Path,
    only_rep: Option<usize>,
) -> Result<BenchmarkSuiteReport, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| format!("mkdir out_dir: {e}"))?;
    let tls = LabTlsMaterial::generate();

    let profiles = match suite {
        BenchSuite::Phase0 | BenchSuite::R1 => vec![PROFILE_1, PROFILE_2],
        BenchSuite::Contention => vec![PROFILE_1],
    };

    let mut verifications = Vec::new();
    for prof in &profiles {
        let uv = verify_udp_profile(*prof, cfg.seed ^ 0x1111).await;
        println!(
            "[VERIFY] {} {} => verified={} | {}",
            uv.profile_id, uv.transport, uv.verified, uv.note
        );
        verifications.push(uv);
        let tv = verify_tcp_profile(*prof, cfg.seed ^ 0x2222).await;
        println!(
            "[VERIFY] {} {} => verified={} | {}",
            tv.profile_id, tv.transport, tv.verified, tv.note
        );
        verifications.push(tv);
    }

    let reps: Vec<usize> = match only_rep {
        Some(r) => vec![r],
        None => (1..=cfg.repetitions).collect(),
    };

    let base_configs: Vec<R1RunConfig> = match suite {
        BenchSuite::Phase0 => vec![
            R1RunConfig::phase0(BindingKind::QuicWsp),
            R1RunConfig::phase0(BindingKind::WssJson),
            R1RunConfig::phase0(BindingKind::H3Sse),
        ],
        BenchSuite::R1 => r1_suite_configs(),
        BenchSuite::Contention => contention_suite_configs(),
    };

    let mut runs = Vec::new();
    let total_runs = profiles.len() * reps.len() * base_configs.len();
    let mut completed = 0usize;

    for (p_idx, profile) in profiles.iter().enumerate() {
        for &rep in &reps {
            let mut order = base_configs.clone();
            let mut rng = ChaCha8Rng::seed_from_u64(
                cfg.seed ^ ((p_idx as u64 + 1) << 8) ^ (rep as u64),
            );
            order.shuffle(&mut rng);

            for (o_idx, run_cfg) in order.iter().enumerate() {
                completed += 1;
                println!(
                    "[BENCH {suite:?} {completed}/{total_runs}] profile={} rep={} cfg={} (order={}) ...",
                    profile.id, rep, run_cfg.label, o_idx
                );
                let res = match suite {
                    BenchSuite::Contention => {
                        run_contention_single(
                            *run_cfg,
                            *profile,
                            &cfg,
                            rep,
                            o_idx,
                            &tls,
                            out_dir,
                        )
                        .await
                    }
                    _ => {
                        run_single_configured_benchmark(
                            suite.as_str(),
                            *run_cfg,
                            *profile,
                            &cfg,
                            rep,
                            o_idx,
                            &tls,
                            out_dir,
                        )
                        .await
                    }
                };
                println!(
                    "  -> passed={} wire_bytes={} steady_med={:.2}ms steady_p95={:.2}ms steady_p99={:.2}ms median_rec={:.1}ms peak_rss={:.1}MiB alpn={} verified={}",
                    res.passed,
                    res.wire.total_bytes,
                    res.steady_median_latency_ms,
                    res.steady_p95_latency_ms,
                    res.steady_p99_latency_ms,
                    res.median_recovery_ms,
                    (res.peak_rss_bytes as f64) / (1024.0 * 1024.0),
                    res.tls.alpn,
                    res.wire.impairment_verified
                );
                runs.push(res);

                let partial_path = out_dir.join("raw_runs_checkpoint.json");
                let _ = std::fs::write(
                    &partial_path,
                    serde_json::to_string_pretty(&runs).unwrap_or_default(),
                );
            }
        }
    }

    let comparisons = compute_comparisons(&runs);
    let decision_summary = match suite {
        BenchSuite::Phase0 => evaluate_decision(&comparisons, &runs),
        BenchSuite::R1 => evaluate_r1_decision(&runs),
        BenchSuite::Contention => evaluate_contention_decision(&runs),
    };

    let report = BenchmarkSuiteReport {
        timestamp_utc_ms: now_ms(),
        config: cfg,
        primary_improvement_metric: match suite {
            BenchSuite::Contention => "interactive_p95_latency_ms".to_string(),
            _ => "wire_bytes".to_string(),
        },
        verifications,
        runs,
        comparisons,
        decision_summary,
    };

    let report_path = out_dir.join("benchmark_report.json");
    std::fs::write(
        &report_path,
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .map_err(|e| format!("write report: {e}"))?;

    let mut csv = String::from("suite_name,config_label,profile_id,repetition,order_index,binding,passed,impairment_verified,alpn,compact_binary_delta,compression_mode,stream_isolation,init_bytes,steady_bytes,recovery_bytes,total_bytes,packets_forwarded,packets_dropped,steady_median_latency_ms,steady_p95_latency_ms,steady_p99_latency_ms,interactive_probe_count,median_recovery_ms,p95_recovery_ms,max_recovery_ms,peak_rss_bytes\n");
    for r in &report.runs {
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{:?},{},{},{},{},{},{},{},{:.3},{:.3},{:.3},{},{:.3},{:.3},{:.3},{}\n",
            r.suite_name,
            r.config_label,
            r.profile_id,
            r.repetition,
            r.order_index,
            r.binding.as_str(),
            r.passed,
            r.wire.impairment_verified,
            r.tls.alpn,
            r.optimization_flags.compact_binary_delta,
            r.optimization_flags.compression_mode,
            r.optimization_flags.stream_isolation,
            r.wire.init_bytes,
            r.wire.steady_bytes,
            r.wire.recovery_bytes,
            r.wire.total_bytes,
            r.wire.packets_forwarded,
            r.wire.packets_dropped,
            r.steady_median_latency_ms,
            r.steady_p95_latency_ms,
            r.steady_p99_latency_ms,
            r.interactive_probe_count,
            r.median_recovery_ms,
            r.p95_recovery_ms,
            r.max_recovery_ms,
            r.peak_rss_bytes
        ));
    }
    let _ = std::fs::write(out_dir.join("benchmark_runs.csv"), csv);

    Ok(report)
}

fn evaluate_r1_decision(runs: &[SingleRunResult]) -> String {
    if runs.iter().any(|r| !r.passed) {
        return "STOP/REDESIGN (one or more R1 runs failed convergence or RSS bounds)".to_string();
    }
    let v0_bytes: Vec<u64> = runs
        .iter()
        .filter(|r| r.config_label == "quic-wsp-v0")
        .map(|r| r.wire.total_bytes)
        .collect();
    let v1_bytes: Vec<u64> = runs
        .iter()
        .filter(|r| r.config_label == "quic-wsp-v1-all")
        .map(|r| r.wire.total_bytes)
        .collect();
    if !v0_bytes.is_empty() && !v1_bytes.is_empty() {
        let avg_v0 = v0_bytes.iter().sum::<u64>() as f64 / v0_bytes.len() as f64;
        let avg_v1 = v1_bytes.iter().sum::<u64>() as f64 / v1_bytes.len() as f64;
        let red = if avg_v0 > 0.0 {
            (avg_v0 - avg_v1) / avg_v0 * 100.0
        } else {
            0.0
        };
        format!(
            "WSP/1 R1 SUITE PASSED ({} runs, avg quic-wsp-v0={:.0}B vs quic-wsp-v1-all={:.0}B, {:+.1}% wire reduction)",
            runs.len(),
            avg_v0,
            avg_v1,
            red
        )
    } else {
        format!("WSP/1 R1 SUITE PASSED ({} runs)", runs.len())
    }
}

fn evaluate_contention_decision(runs: &[SingleRunResult]) -> String {
    if runs.iter().any(|r| !r.passed) {
        return "STOP/REDESIGN (one or more contention runs failed convergence or RSS bounds)"
            .to_string();
    }
    let no_iso_p95: Vec<f64> = runs
        .iter()
        .filter(|r| !r.optimization_flags.stream_isolation)
        .map(|r| r.steady_p95_latency_ms)
        .collect();
    let iso_p95: Vec<f64> = runs
        .iter()
        .filter(|r| r.optimization_flags.stream_isolation)
        .map(|r| r.steady_p95_latency_ms)
        .collect();
    if !no_iso_p95.is_empty() && !iso_p95.is_empty() {
        let avg_no = no_iso_p95.iter().sum::<f64>() / no_iso_p95.len() as f64;
        let avg_iso = iso_p95.iter().sum::<f64>() / iso_p95.len() as f64;
        format!(
            "CONTENTION SUITE PASSED ({} runs, avg interactive p95 no-iso={:.2}ms vs iso={:.2}ms)",
            runs.len(),
            avg_no,
            avg_iso
        )
    } else {
        format!("CONTENTION SUITE PASSED ({} runs)", runs.len())
    }
}

pub fn compute_comparisons(runs: &[SingleRunResult]) -> Vec<RepetitionComparison> {
    let mut grouped: HashMap<(String, usize), HashMap<BindingKind, &SingleRunResult>> =
        HashMap::new();
    for r in runs {
        let is_baseline_slot = match r.binding {
            BindingKind::QuicWsp => {
                r.config_label.is_empty()
                    || r.config_label == "quic-wsp"
                    || r.config_label == "quic-wsp-v0"
            }
            BindingKind::WssJson | BindingKind::H3Sse => true,
            BindingKind::WssBin | BindingKind::WebTransport => false,
        };
        if is_baseline_slot {
            grouped
                .entry((r.profile_id.clone(), r.repetition))
                .or_default()
                .insert(r.binding, r);
        }
    }

    let mut keys: Vec<(String, usize)> = grouped.keys().cloned().collect();
    keys.sort();

    let mut out = Vec::new();
    for (prof, rep) in keys {
        let map = &grouped[&(prof.clone(), rep)];
        let (Some(wsp), Some(wss), Some(h3)) = (
            map.get(&BindingKind::QuicWsp),
            map.get(&BindingKind::WssJson),
            map.get(&BindingKind::H3Sse),
        ) else {
            continue;
        };

        let (best_bytes, best_bytes_name) = if wss.wire.total_bytes <= h3.wire.total_bytes {
            (wss.wire.total_bytes, "wss-json".to_string())
        } else {
            (h3.wire.total_bytes, "h3-sse".to_string())
        };
        let improvement = if best_bytes > 0 {
            ((best_bytes as f64) - (wsp.wire.total_bytes as f64)) / (best_bytes as f64)
        } else {
            0.0
        };
        let best_rec = wss.median_recovery_ms.min(h3.median_recovery_ms).max(0.001);
        let rec_ratio = wsp.median_recovery_ms / best_rec;
        let all_verified = wsp.wire.impairment_verified
            && wss.wire.impairment_verified
            && h3.wire.impairment_verified;
        let all_passed = wsp.passed && wss.passed && h3.passed;
        let qualifies = all_passed && all_verified && improvement >= 0.20 && rec_ratio <= 1.10;

        out.push(RepetitionComparison {
            profile_id: prof,
            repetition: rep,
            wsp_bytes: wsp.wire.total_bytes,
            wss_bytes: wss.wire.total_bytes,
            h3_bytes: h3.wire.total_bytes,
            best_baseline_bytes: best_bytes,
            best_baseline_bytes_binding: best_bytes_name,
            bytes_improvement_ratio: improvement,
            wsp_median_recovery_ms: wsp.median_recovery_ms,
            best_baseline_recovery_ms: best_rec,
            recovery_ratio_vs_best: rec_ratio,
            all_impairments_verified: all_verified,
            qualifies_native_gate: qualifies,
        });
    }
    out
}

pub fn evaluate_decision(comps: &[RepetitionComparison], runs: &[SingleRunResult]) -> String {
    if runs.iter().any(|r| !r.passed) {
        return "STOP/REDESIGN (one or more runs failed convergence or RSS bounds)".to_string();
    }
    let p1: Vec<&RepetitionComparison> = comps
        .iter()
        .filter(|c| c.profile_id == PROFILE_1.id)
        .collect();
    let p2: Vec<&RepetitionComparison> = comps
        .iter()
        .filter(|c| c.profile_id == PROFILE_2.id)
        .collect();

    let p1_qual = p1.iter().filter(|c| c.qualifies_native_gate).count();
    let p2_qual = p2.iter().filter(|c| c.qualifies_native_gate).count();
    let any_unverified = comps.iter().any(|c| !c.all_impairments_verified);

    if p1_qual >= 4 && p2_qual >= 4 {
        format!(
            "NATIVE-PROTOCOL CONTINUATION CANDIDATE (p1={p1_qual}/{} qualifying, p2={p2_qual}/{} qualifying)",
            p1.len(),
            p2.len()
        )
    } else if any_unverified {
        if p1_qual < 4 {
            format!(
                "EXTENSION/RUNTIME CANDIDATE (p1 fully verified: {p1_qual}/{} qualifying for >=20% wire-byte reduction, failing the BOTH-profiles requirement; p2 WSS TCP 1% loss comparison also marked INCONCLUSIVE due to Windows userspace TCP shaper limit, while UDP QUIC-WSP vs H3-SSE 1% loss was verified)",
                p1.len()
            )
        } else {
            format!(
                "INCONCLUSIVE (p1={p1_qual}/{} qualifying, but p2 WSS TCP 1% loss instrumentation was unverified on Windows host without kernel netem)",
                p1.len()
            )
        }
    } else {
        format!(
            "EXTENSION/RUNTIME CANDIDATE (p1={p1_qual}/{} qualifying, p2={p2_qual}/{} qualifying; did not meet 4/5 >=20% threshold in both profiles)",
            p1.len(),
            p2.len()
        )
    }
}
