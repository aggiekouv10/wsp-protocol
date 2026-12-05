use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;
use wsp::auth::AuthManager;
use wsp::bench::runner::{run_benchmark_matrix, BenchConfig, BenchmarkSuiteReport};
use wsp::bindings::h3::start_h3_server;
use wsp::bindings::quic::start_quic_server;
use wsp::bindings::ws::start_ws_server;
use wsp::contract::{Limits, QuoteRecord};
use wsp::dashboard::{start_dashboard_bridge, DashboardState};
use wsp::engine::WspEngine;
use wsp::storage::{now_ms, Storage};
use wsp::tls::LabTlsMaterial;

#[derive(Parser)]
#[command(name = "wsp", about = "WSP Phase 0 Prototype & Benchmark Harness")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start all 3 bindings (QUIC wsp-lab/0, WSS, HTTP/3+SSE) + local dev dashboard bridge
    Demo {
        #[arg(long, default_value = "127.0.0.1:8080")]
        dashboard_addr: String,
        #[arg(long, default_value = "results/benchmark_report.json")]
        results_path: PathBuf,
        #[arg(long, default_value = "wsp_demo.db")]
        db_path: PathBuf,
    },
    /// Run the Phase 0 benchmark matrix
    Bench {
        /// Run the quick 10s smoke check (1 rep) instead of the frozen 120s × 5 rep matrix
        #[arg(long)]
        smoke: bool,
        /// Override duration in seconds (default: 120s for frozen Phase 0)
        #[arg(long)]
        duration_secs: Option<u64>,
        /// Override repetitions per profile (default: 5 for frozen Phase 0)
        #[arg(long)]
        repetitions: Option<usize>,
        /// Run only a single repetition index (1..=5) in an isolated process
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
    /// Print decision-gate summary from a benchmark_report.json
    Analyze {
        #[arg(long, default_value = "results/benchmark_report.json")]
        report: PathBuf,
    },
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
            results_path,
            db_path,
        } => {
            let tls = LabTlsMaterial::generate();
            let storage = Storage::open_file(&db_path).expect("open demo sqlite");
            let auth = AuthManager::new_phase0_fixture();
            let engine = WspEngine::new(storage, auth, Limits::default(), "demo-epoch-1");

            let quic = match start_quic_server("127.0.0.1:4433".parse().unwrap(), engine.clone(), &tls).await {
                Ok(h) => h,
                Err(_) => start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
                    .await
                    .expect("start quic"),
            };
            let ws = start_ws_server("127.0.0.1:8443".parse().unwrap(), engine.clone(), &tls)
                .await
                .expect("start ws");
            let h3 = start_h3_server("127.0.0.1:8444".parse().unwrap(), engine.clone(), &tls)
                .await
                .expect("start h3");

            let endpoints_info = serde_json::json!({
                "quic_wsp": { "addr": quic.addr.to_string(), "alpn": "wsp-lab/0" },
                "wss_json": { "addr": ws.addr.to_string(), "alpn": "http/1.1" },
                "h3_sse": { "addr": h3.addr.to_string(), "alpn": "h3" }
            });

            let (dash_addr, _dash_task) = start_dashboard_bridge(
                dashboard_addr.parse().expect("dashboard addr"),
                DashboardState {
                    engine: engine.clone(),
                    results_path,
                    endpoints_info: endpoints_info.clone(),
                },
            )
            .await
            .expect("start dashboard");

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
            println!("WSP Phase 0 Prototype Running");
            println!("  Native QUIC WSP (wsp-lab/0): {}", quic.addr);
            println!("  Secure WebSocket (WSS):      {}", ws.addr);
            println!("  Verified HTTP/3 + SSE (h3):  {}", h3.addr);
            println!(
                "  Local Dev Dashboard Bridge:  http://{} (EXCLUDED from benchmarks)",
                dash_addr
            );
            println!("============================================================");
            println!("Press Ctrl+C to stop.");
            let _ = tokio::signal::ctrl_c().await;
            drop(quic);
            drop(ws);
            drop(h3);
        }
        Commands::Bench {
            smoke,
            duration_secs,
            repetitions,
            only_rep,
            out_dir,
        } => {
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
                "Starting WSP Phase 0 Benchmark: duration={}s outage={}s+{}s clients={} reps={} only_rep={:?} out={}",
                cfg.duration_secs,
                cfg.outage_start_secs,
                cfg.outage_duration_secs,
                cfg.num_clients,
                cfg.repetitions,
                only_rep,
                out_dir.display()
            );
            match run_benchmark_matrix(cfg, &out_dir, only_rep).await {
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
            for (idx, p) in inputs.iter().enumerate() {
                let raw = std::fs::read_to_string(p).expect("read part");
                let rep: BenchmarkSuiteReport = serde_json::from_str(&raw).expect("parse part");
                if idx == 0 {
                    verifications = rep.verifications;
                    cfg = rep.config;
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
            let decision_summary = wsp::bench::runner::evaluate_decision(&comparisons, &all_runs);
            let merged = BenchmarkSuiteReport {
                timestamp_utc_ms: now_ms(),
                config: cfg,
                primary_improvement_metric: "wire_bytes".to_string(),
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
            let mut csv = String::from("profile_id,repetition,order_index,binding,passed,impairment_verified,alpn,init_bytes,steady_bytes,recovery_bytes,total_bytes,packets_forwarded,packets_dropped,median_recovery_ms,p95_recovery_ms,max_recovery_ms,peak_rss_bytes\n");
            for r in &merged.runs {
                csv.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{},{},{},{:.3},{:.3},{:.3},{}\n",
                    r.profile_id,
                    r.repetition,
                    r.order_index,
                    r.binding.as_str(),
                    r.passed,
                    r.wire.impairment_verified,
                    r.tls.alpn,
                    r.wire.init_bytes,
                    r.wire.steady_bytes,
                    r.wire.recovery_bytes,
                    r.wire.total_bytes,
                    r.wire.packets_forwarded,
                    r.wire.packets_dropped,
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
            println!("Decision Summary: {}", rep.decision_summary);
            println!("\nPer-Repetition Comparisons:");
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
    }
}
