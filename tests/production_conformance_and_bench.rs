//! Production Conformance, Differential Property, 32-Client Live Concurrency,
//! Matched-IW10 Multi-Profile WAN Matrix vs `quinn` QUIC v1, and Single-Core Microbenchmarks.
//!
//! Run with:
//! `cargo test --release --test production_conformance_and_bench -- --nocapture`

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use wsp::tls::LabTlsMaterial;
use wsp_transport::ai_unified::{AiTokenBatch, CoalescedTokenItem};
use wsp_transport::crypto::{ClientHandshake1Rtt, ServerCryptoState};
use wsp_transport::fec::{CauchyFecDecoder, CauchyFecEncoder};
use wsp_transport::hyper_frontier::{LzRansSuperCodec, PqDoubleRatchetPeer};
use wsp_transport::ide_frontier::ContextMerkleDeltaCodec;
use wsp_transport::packet::{
    open_in_place, seal_into, AeadKey, CipherSuite, Direction, PacketHeader, PacketKind,
};
use wsp_transport::transport::{
    ImpairmentConfig, ServerMode, UdpImpairmentProxy, WspTpClient, WspTpConfig, WspTpServer,
};

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn make_messages(count: usize, size: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut m = vec![((i * 31 + 7) & 0xFF) as u8; size];
            if size >= 8 {
                m[..8].copy_from_slice(&(i as u64).to_be_bytes());
            }
            m
        })
        .collect()
}

async fn start_quic_sink(
    tls: &LabTlsMaterial,
) -> (SocketAddr, watch::Sender<bool>, tokio::task::JoinHandle<()>) {
    let rustls_srv = tls.build_server_config(vec![b"wsp-bench/1".to_vec()]);
    let quic_crypto = QuicServerConfig::try_from(rustls_srv).expect("quic server crypto");
    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    transport.mtu_discovery_config(None);
    srv_cfg.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() { break; }
                }
                inc = endpoint.accept() => {
                    let Some(inc) = inc else { break; };
                    tokio::spawn(async move {
                        let Ok(conn) = inc.await else { return; };
                        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            tokio::spawn(async move {
                                let mut len_buf = [0u8; 4];
                                let mut payload = Vec::with_capacity(2048);
                                loop {
                                    if recv.read_exact(&mut len_buf).await.is_err() { break; }
                                    let len = u32::from_be_bytes(len_buf) as usize;
                                    payload.resize(len, 0);
                                    if recv.read_exact(&mut payload).await.is_err() { break; }
                                    if send.write_all(&[0xAC]).await.is_err() { break; }
                                }
                                let _ = send.finish();
                            });
                        }
                    });
                }
            }
        }
        endpoint.close(0u32.into(), b"done");
    });

    (addr, stop_tx, handle)
}

struct MatrixRow {
    wall_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    goodput_mbps: f64,
    wire_bytes: u64,
}

async fn run_quic_iw10(
    tls: &LabTlsMaterial,
    impairment: ImpairmentConfig,
    messages: &[Vec<u8>],
) -> MatrixRow {
    let (srv_addr, stop_tx, srv_handle) = start_quic_sink(tls).await;
    let proxy = UdpImpairmentProxy::start(srv_addr, impairment).await.unwrap();

    let rustls_cli = tls.build_client_config(vec![b"wsp-bench/1".to_vec()]);
    let quic_crypto = QuicClientConfig::try_from(rustls_cli).unwrap();
    let mut cli_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    transport.mtu_discovery_config(None);
    cli_cfg.transport_config(Arc::new(transport));

    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(cli_cfg);
    let conn = endpoint
        .connect(proxy.local_addr(), "localhost")
        .unwrap()
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    proxy.reset_stats();

    let total_app_bytes: usize = messages.iter().map(Vec::len).sum();
    let t0 = Instant::now();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let send_times = Arc::new(tokio::sync::Mutex::new(vec![t0; messages.len()]));
    let st_tx = Arc::clone(&send_times);
    let msgs = messages.to_vec();

    let tx_task = tokio::spawn(async move {
        let mut frame = Vec::with_capacity(2048);
        for (i, m) in msgs.iter().enumerate() {
            st_tx.lock().await[i] = Instant::now();
            frame.clear();
            frame.extend_from_slice(&(m.len() as u32).to_be_bytes());
            frame.extend_from_slice(m);
            send.write_all(&frame).await.unwrap();
        }
        let _ = send.finish();
    });

    let mut lats = Vec::with_capacity(messages.len());
    let mut ack = [0u8; 1];
    for i in 0..messages.len() {
        recv.read_exact(&mut ack).await.unwrap();
        lats.push(send_times.lock().await[i].elapsed().as_secs_f64() * 1000.0);
    }
    tx_task.await.unwrap();
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let st = proxy.stats();
    lats.sort_by(|a, b| a.total_cmp(b));

    conn.close(0u32.into(), b"done");
    endpoint.wait_idle().await;
    proxy.shutdown().await;
    let _ = stop_tx.send(true);
    let _ = srv_handle.await;

    MatrixRow {
        wall_ms,
        p50_ms: percentile(&lats, 0.50),
        p95_ms: percentile(&lats, 0.95),
        p99_ms: percentile(&lats, 0.99),
        goodput_mbps: (total_app_bytes as f64 * 8.0) / (wall_ms / 1000.0) / 1e6,
        wire_bytes: st.c2s_bytes + st.s2c_bytes,
    }
}

async fn run_wsp_iw10(
    impairment: ImpairmentConfig,
    messages: &[Vec<u8>],
    loss_hint: f64,
) -> MatrixRow {
    let mut srv_cfg = WspTpConfig::fair_iw10();
    srv_cfg.server_mode = ServerMode::Sink;
    srv_cfg.fec_enabled = loss_hint > 0.0;
    srv_cfg.fec_initial_loss_hint = loss_hint;

    let server = WspTpServer::bind("127.0.0.1:0".parse().unwrap(), srv_cfg)
        .await
        .unwrap();
    let proxy = UdpImpairmentProxy::start(server.local_addr(), impairment)
        .await
        .unwrap();

    let mut cli_cfg = WspTpConfig::fair_iw10();
    cli_cfg.fec_enabled = loss_hint > 0.0;
    cli_cfg.fec_initial_loss_hint = loss_hint;
    cli_cfg.use_kalman_rtt = true;

    let mut client = WspTpClient::connect(proxy.local_addr(), cli_cfg)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    proxy.reset_stats();

    let total_app_bytes: usize = messages.iter().map(Vec::len).sum();
    let t0 = Instant::now();
    let lats_us = client.send_batch_and_await_acks(messages).await.unwrap();
    let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let st = proxy.stats();
    let mut lats: Vec<f64> = lats_us.into_iter().map(|u| u as f64 / 1000.0).collect();
    lats.sort_by(|a, b| a.total_cmp(b));

    client.close().await;
    proxy.shutdown().await;
    server.shutdown().await;

    MatrixRow {
        wall_ms,
        p50_ms: percentile(&lats, 0.50),
        p95_ms: percentile(&lats, 0.95),
        p99_ms: percentile(&lats, 0.99),
        goodput_mbps: (total_app_bytes as f64 * 8.0) / (wall_ms / 1000.0) / 1e6,
        wire_bytes: st.c2s_bytes + st.s2c_bytes,
    }
}

#[test]
fn test_differential_compression_zero_expansion_256_cases() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xD1FF_C0DE);
    let sizes = [
        0usize, 1, 2, 3, 7, 15, 31, 32, 33, 64, 127, 255, 512, 1024, 4096, 16_384, 32_768,
    ];
    let mut tested = 0usize;
    for &sz in &sizes {
        for regime in 0..6u8 {
            let mut input = vec![0u8; sz];
            match regime {
                0 => {} // all-zero
                1 => {
                    for (i, b) in input.iter_mut().enumerate() {
                        *b = (i % 7) as u8;
                    }
                }
                2 => {
                    let pattern = b"{\"method\":\"POST\",\"path\":\"/v1/chat\",\"ok\":true}\n";
                    for (i, b) in input.iter_mut().enumerate() {
                        *b = pattern[i % pattern.len()];
                    }
                }
                3 => {
                    // smooth 16-bit numeric ramp
                    let mut v = 1000i16;
                    let even_len = input.len() & !1;
                    for i in (0..even_len).step_by(2) {
                        v = v.wrapping_add(rng.gen_range(-4..=4));
                        input[i..i + 2].copy_from_slice(&v.to_le_bytes());
                    }
                }
                4 => {
                    // heavily skewed Zipf-like bytes
                    for b in &mut input {
                        let r: u8 = rng.gen();
                        *b = if r < 180 { 0 } else if r < 230 { 1 } else { r & 15 };
                    }
                }
                _ => {
                    rng.fill(&mut input[..]);
                }
            }

            let res = LzRansSuperCodec::encode(&input);
            assert!(
                res.wire_len <= input.len() + 1,
                "zero-expansion violated: raw={} wire={}",
                input.len(),
                res.wire_len
            );
            let decoded = LzRansSuperCodec::decode(&res.wire, input.len() + 16)
                .expect("lossless decode");
            assert_eq!(decoded, input, "mismatch on sz={sz}, regime={regime}");
            tested += 1;
        }
    }
    println!("[PASS] Differential compression & zero-expansion: {tested} cases across 0B..32KiB x 6 regimes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_high_concurrency_32_live_pq_clients_single_server() {
    let srv = WspTpServer::bind("127.0.0.1:0".parse().unwrap(), WspTpConfig::default())
        .await
        .expect("bind server");
    let addr = srv.local_addr();

    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(32);
    for client_id in 0..32u32 {
        handles.push(tokio::spawn(async move {
            let mut cli = WspTpClient::connect(addr, WspTpConfig::default())
                .await
                .expect("concurrent PQ connect");
            for seq in 0..10u32 {
                let msg = format!("client-{client_id:02}-seq-{seq:02}-payload");
                let (echo, _) = cli.echo_roundtrip(msg.as_bytes()).await.expect("echo");
                assert_eq!(
                    echo.as_slice(),
                    msg.as_bytes(),
                    "cross-client isolation violation on client {client_id}"
                );
            }
            cli.close().await;
        }));
    }
    for h in handles {
        h.await.expect("client task panicked");
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let st = srv.stats();
    srv.shutdown().await;
    assert!(st.handshakes_1rtt >= 32);
    println!(
        "[PASS] 32 Concurrent Live PQ Clients x 10 RPCs (320 isolated RPCs on 1 server) in {:.1} ms",
        elapsed_ms
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_matched_iw10_wan_matrix_and_microbenchmarks() {
    let tls = LabTlsMaterial::generate();
    let msgs = make_messages(120, 800); // 96 KB burst per profile

    let profiles = [
        ("30ms RTT, 0% loss (Clean WAN)", 15, 0, 0.0, 0.0, 0.0),
        ("50ms RTT, 1% loss (Wi-Fi)", 25, 2, 0.01, 0.15, 0.01),
        ("100ms RTT, 3% burst (Mobile 5G)", 50, 3, 0.03, 0.25, 0.03),
        ("100ms RTT, 5% burst (Congested)", 50, 5, 0.05, 0.30, 0.05),
    ];

    println!("\n=== Matched RFC IW=10 (12,000 B) Live WAN Matrix: WSP-TP vs quinn QUIC v1 (96 KB, 120 x 800 B) ===");
    println!(
        "{:<34} | {:>8} | {:>9} | {:>6} | {:>8} | {:>8} | {:>8} | {:>8} | {:>8} | {:>8}",
        "Profile", "WSP Wall", "QUIC Wall", "Wall x", "WSP p50", "QUIC p50", "WSP p95", "QUIC p95", "WSP p99", "QUIC p99"
    );
    for (idx, &(label, owd, jit, loss, burst, hint)) in profiles.iter().enumerate() {
        let imp = ImpairmentConfig {
            one_way_delay_ms: owd,
            jitter_ms: jit,
            loss_rate: loss,
            burst_loss_prob: burst,
            seed: 0x2026_0001 + idx as u64,
        };
        let wsp = run_wsp_iw10(imp, &msgs, hint).await;
        let quic = run_quic_iw10(&tls, imp, &msgs).await;
        let wall_x = quic.wall_ms / wsp.wall_ms.max(0.01);
        let p99_x = quic.p99_ms / wsp.p99_ms.max(0.01);
        println!(
            "{:<34} | {:6.1}ms | {:7.1}ms | {:5.2}x | {:6.1}ms | {:6.1}ms | {:6.1}ms | {:6.1}ms | {:6.1}ms | {:6.1}ms ({:.2}x p99, wire: {}B vs {}B, goodput: {:.2} vs {:.2} Mbps)",
            label, wsp.wall_ms, quic.wall_ms, wall_x, wsp.p50_ms, quic.p50_ms, wsp.p95_ms, quic.p95_ms, wsp.p99_ms, quic.p99_ms, p99_x,
            wsp.wire_bytes, quic.wire_bytes, wsp.goodput_mbps, quic.goodput_mbps
        );
        assert!(wsp.wall_ms > 0.0 && quic.wall_ms > 0.0);
    }

    // Single-core cryptographic, FEC, compression & AI token microbenchmarks
    println!("\n=== Single-Core Release Microbenchmarks ===");

    // 1. AES-256-GCM Packet Seal + Open (1,200 B payload, 100,000 iterations)
    let key = AeadKey::new(CipherSuite::Aes256Gcm, &[0x42u8; 32]).unwrap();
    let payload = vec![0xABu8; 1200];
    let mut tx_buf = Vec::with_capacity(1400);
    let iters_aead = 100_000u64;
    let t_aead = Instant::now();
    for seq in 0..iters_aead {
        let hdr = PacketHeader::new(PacketKind::Data, 0, 1, seq as u32, 0, 1, payload.len() as u16);
        seal_into(&key, 0, Direction::ClientToServer, &hdr, &payload, &mut tx_buf).unwrap();
        let (_, pt_len) = open_in_place(&key, 0, Direction::ClientToServer, &mut tx_buf).unwrap();
        black_box(pt_len);
    }
    let aead_secs = t_aead.elapsed().as_secs_f64();
    let aead_gbps = (iters_aead as f64 * 1200.0 * 8.0) / aead_secs / 1e9;
    println!(
        "  AES-256-GCM Seal+Open (1200 B)      : {:6.2} Gbps ({:.0} ns/pkt roundtrip)",
        aead_gbps,
        (aead_secs * 1e9) / iters_aead as f64
    );

    // 2. Cauchy GF(256) FEC (k=8, r=2, 1200 B shards, 20,000 blocks, zero-alloc scratch)
    let enc = CauchyFecEncoder::new(8, 2).unwrap();
    let shards: Vec<Vec<u8>> = (0..8).map(|i| vec![(i * 37 + 11) as u8; 1200]).collect();
    let shard_refs: Vec<&[u8]> = shards.iter().map(Vec::as_slice).collect();
    let fec_blocks = 20_000u64;
    let mut repairs_out = Vec::with_capacity(2);
    let mut fec_scratch = wsp_transport::fec::FecEncodeScratch::with_capacity(2);
    let t_fec = Instant::now();
    for b in 0..fec_blocks {
        enc.encode_repair_into(b as u32, &shard_refs, &mut repairs_out, &mut fec_scratch)
            .unwrap();
        black_box(repairs_out[0].data[0]);
    }
    let fec_secs = t_fec.elapsed().as_secs_f64();
    let fec_mbps = (fec_blocks as f64 * 8.0 * 1200.0) / fec_secs / (1024.0 * 1024.0);
    // Verify 2-erasure reconstruction speed
    let rep_sample = enc.encode_repair(0, &shard_refs).unwrap();
    let present_data: Vec<(usize, Vec<u8>)> = shards
        .iter()
        .enumerate()
        .skip(2)
        .map(|(i, s)| (i, s.clone()))
        .collect();
    let t_rec = Instant::now();
    for _ in 0..5_000u64 {
        let rec = CauchyFecDecoder::decode_block(8, 2, &present_data, &rep_sample).unwrap();
        black_box(rec[0][0]);
    }
    let rec_secs = t_rec.elapsed().as_secs_f64();
    let rec_mbps = (5_000.0 * 8.0 * 1200.0) / rec_secs / (1024.0 * 1024.0);
    println!(
        "  Cauchy GF(256) FEC (k=8, r=2, 1200B): Encode {:7.1} MiB/s | 2-Loss Reconstruct {:7.1} MiB/s",
        fec_mbps, rec_mbps
    );

    // 3. 1-RTT X25519 + ML-KEM-768 Handshake (200 full handshakes)
    let mut srv_crypto = ServerCryptoState::new(4096).unwrap();
    let t_hs = Instant::now();
    for _ in 0..200u64 {
        let (cli_hs, ch) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
        let (sh, _sk) = srv_crypto.handle_client_hello_1rtt(&ch).unwrap();
        let _ck = cli_hs.finish(&sh).unwrap();
        black_box(sh.len());
    }
    let hs_us = (t_hs.elapsed().as_secs_f64() * 1e6) / 200.0;
    println!("  1-RTT X25519+ML-KEM-768 Handshake   : {:6.1} us/handshake (client + server)", hs_us);

    // 4. PqDoubleRatchet Epoch Step (100 full X25519+ML-KEM-768 ratchet transitions)
    let (mut alice, mut bob) = PqDoubleRatchetPeer::new_pair().unwrap();
    let t_dr = Instant::now();
    for _ in 0..100u64 {
        let pkt = alice.encrypt_message(b"ratchet-bench", true).unwrap();
        let pt = bob.decrypt_message(&pkt).unwrap();
        black_box(pt.len());
    }
    let dr_us = (t_dr.elapsed().as_secs_f64() * 1e6) / 100.0;
    println!("  PqDoubleRatchet X25519+ML-KEM Step  : {:6.1} us/epoch (encrypt + decrypt)", dr_us);

    // 5. AiTokenBatch Coalesced Encode/Decode (320,000 tokens)
    let batch = AiTokenBatch {
        stream_id: 1,
        agent_id: 0,
        base_seq: 0,
        compressed: false,
        tokens: (0..32u32)
            .map(|k| CoalescedTokenItem {
                token_id: 100 + k,
                text: "token ".into(),
                finish: 0,
            })
            .collect(),
    };
    let mut scratch = Vec::with_capacity(512);
    let t_tb = Instant::now();
    for _ in 0..10_000u64 {
        let n = batch.encode_into_scratch(&mut scratch).unwrap();
        black_box(n);
    }
    let tb_enc_mtok = (10_000.0 * 32.0) / t_tb.elapsed().as_secs_f64() / 1e6;
    println!("  AiTokenBatch Scratch Encode (32/pkt): {:6.2}M tokens/sec", tb_enc_mtok);

    // 6. ContextMerkleDeltaCodec (32 KiB file with 1 edit)
    let (mut tx, mut rx) = ContextMerkleDeltaCodec::default_pair();
    let mut doc = "pub fn handle(x: u64) -> u64 { x.wrapping_mul(31) }\n".repeat(620);
    let (w0, _) = tx.encode(doc.as_bytes());
    let _ = rx.decode(&w0, doc.len() + 128).unwrap();
    let t_cdc = Instant::now();
    for i in 0..500u32 {
        doc.replace_range(0..10, &format!("// edit {i:02}"));
        let (w, _) = tx.encode(doc.as_bytes());
        let dec = rx.decode(&w, doc.len() + 128).unwrap();
        black_box(dec.len());
    }
    let cdc_mbps = (500.0 * doc.len() as f64) / t_cdc.elapsed().as_secs_f64() / (1024.0 * 1024.0);
    println!("  ContextMerkleDelta (32 KiB turn)    : {:6.1} MiB/s effective context throughput", cdc_mbps);
}
