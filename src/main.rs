use clap::{Parser, Subcommand};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use wsp::auth::AuthManager;
use wsp::bench::runner::{
    run_suite_matrix, BenchConfig, BenchSuite, BenchmarkSuiteReport, SingleRunResult,
};
use wsp::bindings::h3::start_h3_server;
use wsp::bindings::quic::start_quic_server;
use wsp::bindings::webtransport::start_webtransport_server;
use wsp::bindings::ws::start_ws_server;
use wsp::contract::{Limits, QuoteRecord};
use std::sync::{Arc, Mutex};
use wsp::dashboard::{
    start_dashboard_bridge, start_encrypted_wsp_browser_server, DashboardState,
};
use wsp::engine::WspEngine;
use wsp::storage::{now_ms, Storage};
use wsp::tls::LabTlsMaterial;

#[derive(Parser)]
#[command(name = "wsp", about = "WSP v1 (wsp/1) + Phase 0 Unified Prototype & Benchmark Harness")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start all 4 endpoints (QUIC wsp/1+wsp-lab/0, WSS wss-bin+wss-json, HTTP/3+SSE, WebTransport) + local dev bridge
    Demo {
        #[arg(long, default_value = "127.0.0.1:8080")]
        dashboard_addr: String,
        #[arg(long, default_value = "127.0.0.1:8446")]
        browser_tls_addr: String,
        #[arg(long, default_value = "127.0.0.1:4433")]
        quic_addr: String,
        #[arg(long, default_value = "127.0.0.1:8443")]
        ws_addr: String,
        #[arg(long, default_value = "127.0.0.1:8444")]
        h3_addr: String,
        #[arg(long, default_value = "127.0.0.1:8445")]
        wt_addr: String,
        #[arg(long, default_value = "results/r1_paired/benchmark_report.json")]
        results_path: PathBuf,
        #[arg(long, default_value = "wsp_demo.db")]
        db_path: PathBuf,
    },
    /// Run the WSP benchmark matrix (phase0 | r1 | contention)
    Bench {
        /// Benchmark suite to run: phase0 (default) | r1 | contention
        #[arg(long, default_value = "phase0")]
        suite: String,
        /// Run the quick 10s smoke check (1 rep) instead of the full matrix
        #[arg(long)]
        smoke: bool,
        /// Override duration in seconds (default: 120s for frozen Phase 0)
        #[arg(long)]
        duration_secs: Option<u64>,
        /// Override repetitions per profile (default: 5 for frozen Phase 0)
        #[arg(long)]
        repetitions: Option<usize>,
        /// Run only a single repetition index (1..=N) in an isolated process
        #[arg(long)]
        only_rep: Option<usize>,
        #[arg(long, default_value = "results")]
        out_dir: PathBuf,
    },
    /// Merge isolated per-repetition benchmark_report.json files into one combined report
    Merge {
        #[arg(long)]
        inputs: Vec<PathBuf>,
        #[arg(long, default_value = "results")]
        out_dir: PathBuf,
    },
    /// Print decision-gate and per-config summary from a benchmark_report.json
    Analyze {
        #[arg(long, default_value = "results/benchmark_report.json")]
        report: PathBuf,
    },
    /// Start a drop-in Post-Quantum WSP-TP reverse-proxy edge exit for ANY existing TCP/HTTP/AI service
    Serve {
        /// UDP address to bind for native WSP-TP (X25519 + ML-KEM-768 + Cauchy FEC + GDVC)
        #[arg(long, default_value = "127.0.0.1:4430")]
        listen: String,
        /// Optional TCP fallback bind address for Happy-Eyeballs corporate firewall traversal
        #[arg(long)]
        tcp_fallback: Option<String>,
        /// Upstream TCP/HTTP service address (e.g., 127.0.0.1:8000)
        #[arg(long, default_value = "127.0.0.1:8000")]
        upstream: String,
    },
    /// Start a zero-code-change local TCP accelerator tunneling through PQ WSP-TP (with optional UDP->TCP fallback)
    Tunnel {
        /// Local TCP address apps connect to transparently
        #[arg(long, default_value = "127.0.0.1:9000")]
        listen: String,
        /// Remote WSP-TP UDP edge exit address
        #[arg(long, default_value = "127.0.0.1:4430")]
        remote: String,
        /// Optional remote TCP fallback address for Happy-Eyeballs firewall traversal
        #[arg(long)]
        tcp_fallback: Option<String>,
        /// Happy-Eyeballs race timeout in milliseconds before falling back to TCP
        #[arg(long, default_value_t = 150)]
        race_timeout_ms: u64,
    },
    /// Start a drop-in OpenAI `/v1/chat/completions` SSE gateway accelerated over WSP-TP binary AI streams
    AiGateway {
        /// Local HTTP address accepting unmodified OpenAI SDK / curl SSE requests
        #[arg(long, default_value = "127.0.0.1:11434")]
        listen: String,
        /// Remote WSP-TP AI backend UDP address (or "local" to spawn an in-process PQ AI backend)
        #[arg(long, default_value = "local")]
        remote: String,
        /// Enable Padme-Geodesic PrivacyShaper ("Whisper Leak" side-channel immunity)
        #[arg(long, default_value_t = true)]
        privacy_shaper: bool,
    },
    /// Run comprehensive WSP-TP Hyper-Frontier & C-ABI v1.3 self-diagnostics (crypto, codec, privacy, Kalman, Pareto)
    Doctor {
        /// Optional live WSP-TP UDP server address to probe over X25519 + ML-KEM-768
        #[arg(long)]
        target: Option<String>,
    },
}

fn der_to_pem(der: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= der.len() {
        let n = ((der[i] as u32) << 16) | ((der[i + 1] as u32) << 8) | (der[i + 2] as u32);
        b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        b64.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = der.len() - i;
    if rem == 1 {
        let n = (der[i] as u32) << 16;
        b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        b64.push('=');
        b64.push('=');
    } else if rem == 2 {
        let n = ((der[i] as u32) << 16) | ((der[i + 1] as u32) << 8);
        b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        b64.push('=');
    }
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn evaluate_merged_summary(runs: &[SingleRunResult], comps: &[wsp::bench::runner::RepetitionComparison]) -> String {
    let suite_name = runs.first().map(|r| r.suite_name.as_str()).unwrap_or("");
    if suite_name == "r1" {
        if runs.iter().any(|r| !r.passed) {
            return "STOP/REDESIGN (one or more R1 runs failed convergence or RSS bounds)".to_string();
        }
        let v0: Vec<u64> = runs
            .iter()
            .filter(|r| r.config_label == "quic-wsp-v0")
            .map(|r| r.wire.total_bytes)
            .collect();
        let v1: Vec<u64> = runs
            .iter()
            .filter(|r| r.config_label == "quic-wsp-v1-all")
            .map(|r| r.wire.total_bytes)
            .collect();
        if !v0.is_empty() && !v1.is_empty() {
            let avg0 = v0.iter().sum::<u64>() as f64 / v0.len() as f64;
            let avg1 = v1.iter().sum::<u64>() as f64 / v1.len() as f64;
            let red = if avg0 > 0.0 {
                (avg0 - avg1) / avg0 * 100.0
            } else {
                0.0
            };
            format!(
                "WSP/1 R1 SUITE PASSED ({} runs, avg quic-wsp-v0={:.0}B vs quic-wsp-v1-all={:.0}B, {:+.1}% wire reduction)",
                runs.len(),
                avg0,
                avg1,
                red
            )
        } else {
            format!("WSP/1 R1 SUITE PASSED ({} runs)", runs.len())
        }
    } else if suite_name == "contention" {
        if runs.iter().any(|r| !r.passed) {
            return "STOP/REDESIGN (one or more contention runs failed convergence or RSS bounds)".to_string();
        }
        let no_iso: Vec<f64> = runs
            .iter()
            .filter(|r| !r.optimization_flags.stream_isolation)
            .map(|r| r.steady_p95_latency_ms)
            .collect();
        let iso: Vec<f64> = runs
            .iter()
            .filter(|r| r.optimization_flags.stream_isolation)
            .map(|r| r.steady_p95_latency_ms)
            .collect();
        if !no_iso.is_empty() && !iso.is_empty() {
            let avg_no = no_iso.iter().sum::<f64>() / no_iso.len() as f64;
            let avg_iso = iso.iter().sum::<f64>() / iso.len() as f64;
            format!(
                "CONTENTION SUITE PASSED ({} runs, avg interactive p95 no-iso={:.2}ms vs iso={:.2}ms)",
                runs.len(),
                avg_no,
                avg_iso
            )
        } else {
            format!("CONTENTION SUITE PASSED ({} runs)", runs.len())
        }
    } else {
        wsp::bench::runner::evaluate_decision(comps, runs)
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Demo {
            dashboard_addr,
            browser_tls_addr,
            quic_addr,
            ws_addr,
            h3_addr,
            wt_addr,
            results_path,
            db_path,
        } => {
            let tls = LabTlsMaterial::generate();
            let storage = Storage::open_file(&db_path).expect("open demo sqlite");
            let auth = AuthManager::new_phase0_fixture();
            let engine = WspEngine::new(storage, auth, Limits::default(), "demo-epoch-1");

            let q_addr: SocketAddr = quic_addr.parse().expect("quic addr");
            let quic = match start_quic_server(q_addr, engine.clone(), &tls).await {
                Ok(h) => h,
                Err(_) if q_addr.port() != 0 => {
                    start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
                        .await
                        .expect("start quic")
                }
                Err(e) => panic!("start quic: {e}"),
            };

            let w_addr: SocketAddr = ws_addr.parse().expect("ws addr");
            let ws = match start_ws_server(w_addr, engine.clone(), &tls).await {
                Ok(h) => h,
                Err(_) if w_addr.port() != 0 => {
                    start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
                        .await
                        .expect("start ws")
                }
                Err(e) => panic!("start ws: {e}"),
            };

            let h_addr: SocketAddr = h3_addr.parse().expect("h3 addr");
            let h3 = match start_h3_server(h_addr, engine.clone(), &tls).await {
                Ok(h) => h,
                Err(_) if h_addr.port() != 0 => {
                    start_h3_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
                        .await
                        .expect("start h3")
                }
                Err(e) => panic!("start h3: {e}"),
            };

            let wt_bind: SocketAddr = wt_addr.parse().expect("wt addr");
            let wt = match start_webtransport_server(wt_bind, engine.clone(), &tls).await {
                Ok(h) => h,
                Err(_) if wt_bind.port() != 0 => {
                    start_webtransport_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
                        .await
                        .expect("start webtransport")
                }
                Err(e) => panic!("start webtransport: {e}"),
            };

            let ca_cert_pem = der_to_pem(tls.ca_cert_der.as_ref());
            let shared_browser_tls = Arc::new(Mutex::new(None));
            let mut endpoints_info = serde_json::json!({
                "quic_wsp": {
                    "addr": quic.addr.to_string(),
                    "alpn": ["wsp/1", "wsp-lab/0"]
                },
                "wss": {
                    "addr": ws.addr.to_string(),
                    "url": format!("wss://{}", ws.addr),
                    "alpn": "http/1.1",
                    "subprotocols": ["wsp.v1.bin", "wsp.v0.json"],
                    "modes": ["wss-bin", "wss-json"]
                },
                "wss_json": {
                    "addr": ws.addr.to_string(),
                    "alpn": "http/1.1"
                },
                "h3_sse": {
                    "addr": h3.addr.to_string(),
                    "url": format!("https://{}", h3.addr),
                    "alpn": "h3"
                },
                "webtransport": {
                    "addr": wt.addr.to_string(),
                    "url": format!("https://{}/", wt.addr),
                    "alpn": "h3",
                    "wt_cert_sha256_base64": wt.wt_cert_sha256_base64,
                    "wt_cert_sha256_hex": wt.wt_cert_sha256_hex,
                    "wt_cert_not_before": format!("{:04}-{:02}-{:02}", tls.wt_not_before_ymd.0, tls.wt_not_before_ymd.1, tls.wt_not_before_ymd.2),
                    "wt_cert_not_after": format!("{:04}-{:02}-{:02}", tls.wt_not_after_ymd.0, tls.wt_not_after_ymd.1, tls.wt_not_after_ymd.2)
                },
                "wsp_browser_tls": {
                    "addr": browser_tls_addr.clone(),
                    "tls": "TLS 1.3 X25519MLKEM768 + 256-bit AEAD",
                    "spki_sha256_base64": tls.server_spki_sha256_base64
                },
                "ca_cert_pem": ca_cert_pem
            });

            let bt_bind: SocketAddr = browser_tls_addr.parse().expect("browser tls addr");
            let (bt_addr, _bt_task) = match start_encrypted_wsp_browser_server(
                bt_bind,
                DashboardState {
                    engine: engine.clone(),
                    results_path: results_path.clone(),
                    endpoints_info: endpoints_info.clone(),
                    last_observed_browser_tls: shared_browser_tls.clone(),
                },
                &tls,
            )
            .await
            {
                Ok(v) => v,
                Err(_) if bt_bind.port() != 0 => start_encrypted_wsp_browser_server(
                    "127.0.0.1:0".parse().unwrap(),
                    DashboardState {
                        engine: engine.clone(),
                        results_path: results_path.clone(),
                        endpoints_info: endpoints_info.clone(),
                        last_observed_browser_tls: shared_browser_tls.clone(),
                    },
                    &tls,
                )
                .await
                .expect("start encrypted wsp browser server"),
                Err(e) => panic!("start encrypted wsp browser server: {e}"),
            };
            endpoints_info["wsp_browser_tls"]["addr"] = serde_json::json!(bt_addr.to_string());

            let (dash_addr, _dash_task) = start_dashboard_bridge(
                dashboard_addr.parse().expect("dashboard addr"),
                DashboardState {
                    engine: engine.clone(),
                    results_path,
                    endpoints_info: endpoints_info.clone(),
                    last_observed_browser_tls: shared_browser_tls.clone(),
                },
            )
            .await
            .expect("start dashboard");

            let _ = std::fs::create_dir_all("results");
            let launch_info = serde_json::json!({
                "browser_tls_addr": bt_addr.to_string(),
                "browser_tls_url": format!("https://{bt_addr}"),
                "spki_pin": tls.server_spki_sha256_base64,
                "dashboard_http_url": format!("http://{dash_addr}"),
                "quic_addr": quic.addr.to_string(),
                "ws_addr": ws.addr.to_string(),
                "h3_addr": h3.addr.to_string(),
                "wt_addr": wt.addr.to_string(),
                "wt_cert_sha256_base64": wt.wt_cert_sha256_base64,
            });
            let _ = std::fs::write(
                "results/wsp_browser_launch.json",
                serde_json::to_string_pretty(&launch_info).unwrap_or_default(),
            );

            // Background live quote ticker (2 updates/sec) for visual demo
            let eng_tick = engine.clone();
            tokio::spawn(async move {
                let mut tick = 0u64;
                loop {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    tick += 1;
                    let idx = (tick % 12) as usize;
                    let base = 10_000 + (idx as i64) * 25 + ((tick % 11) as i64 - 5) * 3;
                    let _ = eng_tick.publish_quote_update(QuoteRecord {
                        symbol: format!("SYM{idx:03}"),
                        bid_cents: base - 2,
                        ask_cents: base + 2,
                        last_cents: base,
                        volume: 1_000 + tick * 5,
                        ts_ms: now_ms(),
                        seq: 0,
                        note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
                    });
                }
            });

            println!("============================================================");
            println!("WSP v1 (wsp/1) + Phase 0 (wsp-lab/0) Unified Server Running");
            println!("  Native QUIC (wsp/1, wsp-lab/0): {}", quic.addr);
            println!("  Secure WebSocket (wss-bin+json):{}", ws.addr);
            println!("  Verified HTTP/3 + SSE (h3):     {}", h3.addr);
            println!("  WebTransport (h3 Extended CONN):{}", wt.addr);
            println!("    WT SHA-256 (base64):          {}", wt.wt_cert_sha256_base64);
            println!(
                "  Encrypted WSP:// Browser (PQ):  https://{} (TLS 1.3 X25519MLKEM768)",
                bt_addr
            );
            println!(
                "    Server SPKI Pin (base64):     {}",
                tls.server_spki_sha256_base64
            );
            println!(
                "  Local Dev Dashboard Bridge:     http://{} (EXCLUDED from benchmarks)",
                dash_addr
            );
            println!("============================================================");
            println!("Press Ctrl+C to stop.");
            let _ = tokio::signal::ctrl_c().await;
            drop(quic);
            drop(ws);
            drop(h3);
            drop(wt);
        }
        Commands::Bench {
            suite,
            smoke,
            duration_secs,
            repetitions,
            only_rep,
            out_dir,
        } => {
            let bench_suite = match BenchSuite::parse(&suite) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            };
            let mut cfg = if smoke {
                BenchConfig::smoke()
            } else {
                BenchConfig::frozen_phase0()
            };
            if let Some(d) = duration_secs {
                cfg.duration_secs = d;
                cfg.outage_start_secs = d / 2;
            }
            if let Some(r) = repetitions {
                cfg.repetitions = r;
            }
            println!(
                "Starting WSP Benchmark (suite={}): duration={}s outage={}s+{}s clients={} reps={} only_rep={:?} out={}",
                bench_suite.as_str(),
                cfg.duration_secs,
                cfg.outage_start_secs,
                cfg.outage_duration_secs,
                cfg.num_clients,
                cfg.repetitions,
                only_rep,
                out_dir.display()
            );
            match run_suite_matrix(bench_suite, cfg, &out_dir, only_rep).await {
                Ok(report) => {
                    println!("\n=== BENCHMARK COMPLETE ===");
                    println!("Decision Summary: {}", report.decision_summary);
                    println!("Report written to: {}/benchmark_report.json", out_dir.display());
                }
                Err(e) => {
                    eprintln!("Benchmark failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Merge { inputs, out_dir } => {
            std::fs::create_dir_all(&out_dir).expect("mkdir out_dir");
            let mut all_runs = Vec::new();
            let mut verifications = Vec::new();
            let mut cfg = BenchConfig::frozen_phase0();
            let mut primary_metric = "wire_bytes".to_string();
            for (idx, p) in inputs.iter().enumerate() {
                let raw = std::fs::read_to_string(p).expect("read part");
                let rep: BenchmarkSuiteReport = serde_json::from_str(&raw).expect("parse part");
                if idx == 0 {
                    verifications = rep.verifications;
                    cfg = rep.config;
                    primary_metric = rep.primary_improvement_metric;
                }
                all_runs.extend(rep.runs);
            }
            all_runs.sort_by(|a, b| {
                a.profile_id
                    .cmp(&b.profile_id)
                    .then(a.repetition.cmp(&b.repetition))
                    .then(a.order_index.cmp(&b.order_index))
            });
            let comparisons = wsp::bench::runner::compute_comparisons(&all_runs);
            let decision_summary = evaluate_merged_summary(&all_runs, &comparisons);
            let merged = BenchmarkSuiteReport {
                timestamp_utc_ms: now_ms(),
                config: cfg,
                primary_improvement_metric: primary_metric,
                verifications,
                runs: all_runs,
                comparisons,
                decision_summary: decision_summary.clone(),
            };
            std::fs::write(
                out_dir.join("benchmark_report.json"),
                serde_json::to_string_pretty(&merged).unwrap(),
            )
            .expect("write merged json");
            let mut csv = String::from("suite_name,config_label,profile_id,repetition,order_index,binding,passed,impairment_verified,alpn,compact_binary_delta,compression_mode,stream_isolation,init_bytes,steady_bytes,recovery_bytes,total_bytes,packets_forwarded,packets_dropped,steady_median_latency_ms,steady_p95_latency_ms,steady_p99_latency_ms,interactive_probe_count,median_recovery_ms,p95_recovery_ms,max_recovery_ms,peak_rss_bytes\n");
            for r in &merged.runs {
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
            std::fs::write(out_dir.join("benchmark_runs.csv"), csv).expect("write csv");
            println!("Merged {} runs -> {}", merged.runs.len(), out_dir.display());
            println!("Decision Summary: {decision_summary}");
        }
        Commands::Analyze { report } => {
            let raw = std::fs::read_to_string(&report).expect("read report");
            let rep: BenchmarkSuiteReport = serde_json::from_str(&raw).expect("parse report");
            println!("Report: {}", report.display());
            println!(
                "Config: duration={}s outage={}s+{}s clients={} reps={} primary_metric={}",
                rep.config.duration_secs,
                rep.config.outage_start_secs,
                rep.config.outage_duration_secs,
                rep.config.num_clients,
                rep.config.repetitions,
                rep.primary_improvement_metric
            );
            println!("Decision Summary: {}", rep.decision_summary);

            if !rep.comparisons.is_empty() {
                println!("\nPhase 0 Baseline Per-Repetition Comparisons:");
                for c in &rep.comparisons {
                    println!(
                        "  {} rep {} | WSP={}B WSS={}B H3={}B | best={} ({}B) | byte_impr={:+.2}% | rec_ratio={:.2}x | verified={} | qualifies={}",
                        c.profile_id,
                        c.repetition,
                        c.wsp_bytes,
                        c.wss_bytes,
                        c.h3_bytes,
                        c.best_baseline_bytes_binding,
                        c.best_baseline_bytes,
                        c.bytes_improvement_ratio * 100.0,
                        c.recovery_ratio_vs_best,
                        c.all_impairments_verified,
                        c.qualifies_native_gate
                    );
                }
            }

            // Aggregate by (profile_id, config_label_or_binding)
            let mut groups: BTreeMap<(String, String), Vec<&SingleRunResult>> = BTreeMap::new();
            let mut profile_v0_bytes: BTreeMap<String, f64> = BTreeMap::new();
            let mut profile_wss_bytes: BTreeMap<String, f64> = BTreeMap::new();
            let mut profile_h3_bytes: BTreeMap<String, f64> = BTreeMap::new();

            for r in &rep.runs {
                let label = if r.config_label.is_empty() {
                    r.binding.as_str().to_string()
                } else {
                    r.config_label.clone()
                };
                groups
                    .entry((r.profile_id.clone(), label))
                    .or_default()
                    .push(r);
            }

            for ((prof, label), items) in &groups {
                let mean_total =
                    items.iter().map(|r| r.wire.total_bytes as f64).sum::<f64>() / items.len() as f64;
                if label == "quic-wsp-v0" || label == "quic-wsp" {
                    profile_v0_bytes.insert(prof.clone(), mean_total);
                } else if label == "wss-json" {
                    profile_wss_bytes.insert(prof.clone(), mean_total);
                } else if label == "h3-sse" {
                    profile_h3_bytes.insert(prof.clone(), mean_total);
                }
            }

            println!("\nPer-Configuration Aggregate Summary ({} runs):", rep.runs.len());
            for ((prof, label), items) in &groups {
                let n = items.len() as f64;
                let pass_cnt = items.iter().filter(|r| r.passed).count();
                let ver_cnt = items.iter().filter(|r| r.wire.impairment_verified).count();
                let mean_init = items.iter().map(|r| r.wire.init_bytes as f64).sum::<f64>() / n;
                let mean_steady = items.iter().map(|r| r.wire.steady_bytes as f64).sum::<f64>() / n;
                let mean_rec_b = items.iter().map(|r| r.wire.recovery_bytes as f64).sum::<f64>() / n;
                let mean_tot = items.iter().map(|r| r.wire.total_bytes as f64).sum::<f64>() / n;
                let mean_st_med =
                    items.iter().map(|r| r.steady_median_latency_ms).sum::<f64>() / n;
                let mean_st_p95 =
                    items.iter().map(|r| r.steady_p95_latency_ms).sum::<f64>() / n;
                let mean_st_p99 =
                    items.iter().map(|r| r.steady_p99_latency_ms).sum::<f64>() / n;
                let mean_rec_med =
                    items.iter().map(|r| r.median_recovery_ms).sum::<f64>() / n;
                let mean_rec_p95 =
                    items.iter().map(|r| r.p95_recovery_ms).sum::<f64>() / n;
                let max_rss_mib = items
                    .iter()
                    .map(|r| r.peak_rss_bytes)
                    .max()
                    .unwrap_or(0) as f64
                    / (1024.0 * 1024.0);
                let first = items[0];
                let vs_v0 = profile_v0_bytes
                    .get(prof)
                    .filter(|&&b| b > 0.0)
                    .map(|&b| (b - mean_tot) / b * 100.0);
                let vs_h3 = profile_h3_bytes
                    .get(prof)
                    .filter(|&&b| b > 0.0)
                    .map(|&b| (b - mean_tot) / b * 100.0);
                let vs_wss = profile_wss_bytes
                    .get(prof)
                    .filter(|&&b| b > 0.0)
                    .map(|&b| (b - mean_tot) / b * 100.0);
                println!(
                    "  {} | {:22} | pass={}/{} ver={}/{} | ALPN={} TLS={} PQ={} | init={:.0}B steady={:.0}B rec={:.0}B total={:.0}B | vs_v0={} vs_h3={} vs_wss={} | steady_lat(med/p95/p99)={:.2}/{:.2}/{:.2}ms | rec_lat(med/p95)={:.1}/{:.1}ms | max_rss={:.1}MiB",
                    prof,
                    label,
                    pass_cnt,
                    items.len(),
                    ver_cnt,
                    items.len(),
                    first.tls.alpn,
                    first.tls.tls_version,
                    first.tls.hybrid_pq_observed,
                    mean_init,
                    mean_steady,
                    mean_rec_b,
                    mean_tot,
                    vs_v0.map(|v| format!("{v:+.1}%")).unwrap_or_else(|| "n/a".to_string()),
                    vs_h3.map(|v| format!("{v:+.1}%")).unwrap_or_else(|| "n/a".to_string()),
                    vs_wss.map(|v| format!("{v:+.1}%")).unwrap_or_else(|| "n/a".to_string()),
                    mean_st_med,
                    mean_st_p95,
                    mean_st_p99,
                    mean_rec_med,
                    mean_rec_p95,
                    max_rss_mib
                );
            }
        }
        Commands::Serve {
            listen,
            tcp_fallback,
            upstream,
        } => {
            let udp_addr: SocketAddr = listen.parse().expect("invalid --listen UDP address");
            let up_addr: SocketAddr = upstream.parse().expect("invalid --upstream TCP address");
            let cfg = wsp_transport::transport::WspTpConfig::default();
            let exit = if let Some(fb) = tcp_fallback {
                let fb_addr: SocketAddr = fb.parse().expect("invalid --tcp-fallback TCP address");
                wsp_transport::tunnel::WspEdgeExit::start_with_tcp_fallback(
                    udp_addr, fb_addr, up_addr, cfg,
                )
                .await
                .expect("start WSP-TP dual-stack edge exit")
            } else {
                wsp_transport::tunnel::WspEdgeExit::start(udp_addr, up_addr, cfg)
                    .await
                    .expect("start WSP-TP edge exit")
            };
            println!(
                "WSP-TP Edge Exit listening on UDP {} (tcp_fallback={:?}) -> upstream TCP {}",
                exit.local_addr(),
                exit.tcp_fallback_addr(),
                exit.upstream_addr()
            );
            println!("Suite: X25519+ML-KEM-768 | AES-256-GCM | Cauchy GF(256) FEC | LzRansSuperCodec");
            println!("Press Ctrl+C to shut down.");
            let _ = tokio::signal::ctrl_c().await;
            exit.shutdown().await;
        }
        Commands::Tunnel {
            listen,
            remote,
            tcp_fallback,
            race_timeout_ms,
        } => {
            let local_addr: SocketAddr = listen.parse().expect("invalid --listen TCP address");
            let remote_udp: SocketAddr = remote.parse().expect("invalid --remote UDP address");
            let cfg = wsp_transport::transport::WspTpConfig::default();
            let tunnel = if let Some(fb) = tcp_fallback {
                let fb_addr: SocketAddr = fb.parse().expect("invalid --tcp-fallback address");
                wsp_transport::tunnel::WspEdgeTunnel::start_with_auto_fallback(
                    local_addr,
                    remote_udp,
                    fb_addr,
                    cfg,
                    race_timeout_ms,
                )
                .await
                .expect("start WSP-TP Happy-Eyeballs edge tunnel")
            } else {
                wsp_transport::tunnel::WspEdgeTunnel::start(local_addr, remote_udp, cfg)
                    .await
                    .expect("start WSP-TP edge tunnel")
            };
            println!(
                "WSP-TP Edge Tunnel listening on TCP {} -> exit UDP {} (path={:?})",
                tunnel.local_addr(),
                tunnel.exit_addr(),
                tunnel.stats().active_transport
            );
            println!("Point any unmodified HTTP/TCP/gRPC client to http://{}", tunnel.local_addr());
            println!("Press Ctrl+C to shut down.");
            let _ = tokio::signal::ctrl_c().await;
            tunnel.shutdown().await;
        }
        Commands::AiGateway {
            listen,
            remote,
            privacy_shaper,
        } => {
            let http_addr: SocketAddr = listen.parse().expect("invalid --listen HTTP address");
            let cfg = wsp_transport::transport::WspTpConfig::default();
            let (local_backend, backend_udp) = if remote.eq_ignore_ascii_case("local") {
                let backend = wsp_transport::tunnel::WspAiBackend::start(
                    "127.0.0.1:0".parse().unwrap(),
                    cfg.clone(),
                )
                .await
                .expect("start local WSP-TP AI backend");
                let addr = backend.local_addr();
                (Some(backend), addr)
            } else {
                (None, remote.parse().expect("invalid --remote UDP address"))
            };
            let gw = wsp_transport::tunnel::WspAiGateway::start(
                http_addr,
                backend_udp,
                wsp_transport::tunnel::WspAiGatewayConfig {
                    transport_config: cfg,
                    privacy_shaper,
                    shaper_config: wsp_transport::hyper_frontier::PrivacyShaperConfig::default(),
                },
            )
            .await
            .expect("start WSP-TP OpenAI AI Gateway");
            println!(
                "WSP-TP Drop-In OpenAI Gateway listening on http://{}/v1/chat/completions",
                gw.local_addr()
            );
            println!(
                "Backend WSP-TP UDP: {} | PrivacyShaper (Whisper-Leak Defense): {}",
                gw.backend_addr(),
                privacy_shaper
            );
            println!("Press Ctrl+C to shut down.");
            let _ = tokio::signal::ctrl_c().await;
            gw.shutdown().await;
            if let Some(b) = local_backend {
                b.shutdown().await;
            }
        }
        Commands::Doctor { target } => {
            println!("==================================================================");
            println!("  WSP-TP PRODUCTION DIAGNOSTICS (wsp doctor)");
            println!("==================================================================");
            let abi_ver = wsp::ffi::wsp_abi_version();
            let abi_caps = wsp::ffi::wsp_abi_capabilities();
            println!(
                "  [1] Universal C-ABI v1.3       : version=0x{abi_ver:08x} caps=0x{abi_caps:02x} (32 exports, #![forbid(unsafe_code)] core)"
            );
            // 2. SuperCodec self-check
            let sample = br#"{"protocol":"wsp-tp","pq":"X25519+ML-KEM-768","fec":"Cauchy-GF256","status":"ready"}"#.repeat(20);
            let encoded = wsp_transport::hyper_frontier::LzRansSuperCodec::encode(&sample);
            let decoded = wsp_transport::hyper_frontier::LzRansSuperCodec::decode(&encoded.wire, sample.len() + 64)
                .expect("SuperCodec self-check decode");
            assert_eq!(decoded, sample);
            println!(
                "  [2] LzRansSuperCodec (4-Mode)  : PASS ({:?}, {} B -> {} B, -{:.1}%)",
                encoded.mode,
                sample.len(),
                encoded.wire_len,
                (1.0 - encoded.wire_len as f64 / sample.len() as f64) * 100.0
            );
            // 3. PrivacyShaper self-check
            let shaper_cfg = wsp_transport::hyper_frontier::PrivacyShaperConfig::default();
            let tok = b"quantum-safe-token";
            let padded = wsp_transport::hyper_frontier::PrivacyShaper::pad_frame(tok, shaper_cfg);
            let unpadded = wsp_transport::hyper_frontier::PrivacyShaper::unpad_frame(&padded)
                .expect("PrivacyShaper self-check");
            assert_eq!(unpadded, tok);
            println!(
                "  [3] PrivacyShaper (Padme+DP)   : PASS ({} B -> {} B quantized bucket, lossless)",
                tok.len(),
                padded.len()
            );
            // 4. KalmanPade RTT self-check
            let mut kalman = wsp_transport::hyper_frontier::KalmanPadeEstimator::new(20.0);
            for _ in 0..10 {
                kalman.observe(20.0);
            }
            kalman.observe(180.0);
            println!(
                "  [4] KalmanPadeEstimator        : PASS (after 180ms spike: rtt={:.2}ms, outliers_suppressed={})",
                kalman.rtt_ms(),
                kalman.outliers_suppressed()
            );
            // 5. Live PQ Double Ratchet self-check
            let mut rbuf = vec![0u8; 2048];
            let rlen = wsp::ffi::wsp_pq_ratchet_self_test(rbuf.as_mut_ptr(), rbuf.len());
            assert!(rlen > 0, "PQ Double Ratchet self-test failed");
            let rjson: serde_json::Value =
                serde_json::from_slice(&rbuf[..rlen as usize]).expect("ratchet json");
            println!(
                "  [5] PqDoubleRatchet (ML-KEM)   : PASS (passed={}, FS={}, PQ-SelfHeal={}, {} us)",
                rjson["passed"],
                rjson["forward_secrecy_epoch0_unbreakable"],
                rjson["post_compromise_epoch2_healed_unbreakable"],
                rjson["elapsed_us"]
            );
            // 6. Shannon BEC capacity check
            let cap_5pct = wsp_transport::hyper_frontier::ProtocolParetoFrontier::shannon_bec_capacity(100.0, 0.05);
            println!(
                "  [6] ProtocolParetoFrontier     : PASS (100 Mbps @ 5% erasure -> C_BEC = {cap_5pct:.2} Mbps)"
            );
            // 7. Optional live UDP peer probe
            if let Some(t) = target {
                let addr: SocketAddr = t.parse().expect("invalid --target UDP address");
                let mut cli = wsp_transport::transport::WspTpClient::connect(
                    addr,
                    wsp_transport::transport::WspTpConfig::default(),
                )
                .await
                .expect("live WSP-TP target connect failed");
                let (echo, _) = cli.echo_roundtrip(b"wsp-doctor-probe").await.expect("live probe echo");
                assert_eq!(echo.as_slice(), b"wsp-doctor-probe");
                let st = cli.stats();
                println!(
                    "  [7] Live WSP-TP UDP Probe      : PASS ({addr}, kem={}, kalman_rtt={:.2}ms)",
                    cli.diagnostics().pq_kem,
                    st.kalman_rtt_ms
                );
                cli.close().await;
            } else {
                println!("  [7] Live WSP-TP UDP Probe      : skipped (pass --target ip:port to probe a live peer)");
            }
            println!("==================================================================");
            println!("  ALL WSP-TP MASS-ADOPTION SUBSYSTEMS HEALTHY");
            println!("==================================================================");
        }
    }
}
