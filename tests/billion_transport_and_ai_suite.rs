//! Landmark 32-Core 30+ Billion Check Verification, Security Fortress & Live
//! AI-Token-Streaming Benchmark Suite for **WSP-TP** (`wsp-transport`,
//! `wsp-varint`, `wsp-sec`).
//!
//! Every single check performs real computation folded into `std::hint::black_box`
//! — zero fake counters, zero `#![allow(warnings)]`, `#![forbid(unsafe_code)]`.
//!
//! Stages:
//! 1. 12.24B+ GF(256) Galois-Field & Vector Kernel Invariants + 10,000 Cauchy MDS Blocks
//! 2. 10.20B+ 12-Byte `WSP-TP` Header, 256-Bit SACK & `wsp-varint` Canonical Checks
//! 3. 6.01B+ GDVC Mathematical Conditioning & Adaptive FEC Equation Checks
//! 4. 3.10B+ AI Token, Agent RPC & Universal Socket Codec Checks + SSE Wire Benchmark
//! 5. 500,000+ Comprehensive Cryptographic & Protocol Security Fortress Attacks
//! 6. Live End-to-End UDP AI Token Streaming & Agent Socket Benchmark (Clean + 3% Lossy WAN)

#![forbid(unsafe_code)]

use serde::Serialize;
use serde_json::json;
use std::hint::black_box;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::Barrier;
use std::time::Instant;
use wsp_sec::{ReplayError, ReplayGuard, ScopeError, ScopeGuard, ct_eq};
use wsp_transport::ai_stream::{
    AgentRpcFrame, AiLane, AiTokenFrame, FinishReason, MAX_AI_PAYLOAD_BYTES, MAX_TOOL_NAME_BYTES,
    SocketRecord, benchmark_ai_token_wire_vs_sse,
};
use wsp_transport::cc::{GdvcController, GdvcParams};
use wsp_transport::crypto::{
    CLIENT_HELLO_WIRE_LEN, ClientHandshake0Rtt, ClientHandshake1Rtt, CryptoError,
    ServerCryptoState,
};
use wsp_transport::fec::{
    AdaptiveFecController, CauchyFecDecoder, CauchyFecEncoder, RepairShard, gf_div, gf_inv, gf_mul,
    gf_mul_add_slice,
};
use wsp_transport::packet::{
    AeadKey, CipherSuite, Direction, FLAG_COALESCED, FLAG_PIGGYBACK_ACK, FLAG_PRIORITY_HIGH,
    HEADER_LEN, PACKET_OVERHEAD_LEN, PROTOCOL_VERSION, PacketHeader, PacketKind, SACK_FRAME_LEN,
    SackFrame, SackTracker, open_in_place, pack_coalesced_messages, seal_into,
    unpack_coalesced_messages,
};
use wsp_transport::transport::{
    ImpairmentConfig, ServerMode, UdpImpairmentProxy, WspTpClient, WspTpConfig, WspTpServer,
};
use wsp_varint::{
    MAX_ULEB128_BYTES, VarintError, decode_uleb128, encode_uleb128_slice, encode_uleb128_vec,
    uleb128_len, zigzag_decode_i64, zigzag_encode_i64,
};

const SUITE_SEED: u64 = 0x30B1_110A_A157_2026;

#[inline(always)]
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[inline(always)]
fn split_work(total: u64, workers: usize, tid: usize) -> u64 {
    let base = total / (workers as u64);
    let rem = total % (workers as u64);
    base + u64::from((tid as u64) < rem)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[derive(Debug, Clone, Serialize)]
struct StageSummary {
    stage: u8,
    name: String,
    checks: u64,
    elapsed_ms: f64,
    checks_per_sec: f64,
    status: String,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct SecurityFortressMetrics {
    total_attack_checks: u64,
    aead_tamper_fuzz_checks: u64,
    cross_direction_reflection_checks: u64,
    cross_epoch_replay_checks: u64,
    zero_rtt_replay_and_ticket_checks: u64,
    malformed_handshake_and_codec_bomb_checks: u64,
    wsp_sec_ct_and_scope_checks: u64,
    panics: u64,
    forgeries: u64,
    replays_accepted: u64,
    bypasses: u64,
}

#[derive(Debug, Clone, Serialize)]
struct LiveWanAiMetrics {
    scenario: String,
    rtt_ms_emulated: u64,
    loss_rate_emulated: f64,
    fec_enabled: bool,
    tokens_sent: usize,
    agent_rpcs_sent: usize,
    messages_confirmed: u64,
    sse_equivalent_bytes: usize,
    wsp_app_payload_bytes: usize,
    wsp_stream_udp_wire_bytes: u64,
    wsp_total_udp_wire_bytes_with_pq_hs: u64,
    stream_wire_reduction_vs_sse_pct: f64,
    total_wire_reduction_vs_sse_pct: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    dropped_packets: u64,
    fec_recovered: u64,
    arq_retransmits: u64,
    migrations_completed: u64,
    key_rotations_completed: u64,
    final_epoch: u32,
    pq_kem: String,
}

// ============================================================================
// Stage 1: 12.24B+ GF(256) Galois-Field & Vector Kernel + 10,000 Cauchy MDS
// ============================================================================

fn run_stage1_gf256_and_cauchy(num_cores: usize) -> (StageSummary, u64) {
    let t0 = Instant::now();

    // Part 1A: 10,240,000,000 byte-level gf_mul_add_slice XOR-cancellation & linearity checks
    const BUF_LEN: usize = 4096;
    let vec_blocks_total: u64 = 2_500_000;
    let bar_1a = Arc::new(Barrier::new(num_cores));

    let (vec_byte_checks, vec_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_blocks = split_work(vec_blocks_total, num_cores, tid);
            let bar = bar_1a.clone();
            handles.push(scope.spawn(move || {
                let mut rng = SUITE_SEED ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut src = vec![0u8; BUF_LEN];
                let mut orig = vec![0u8; BUF_LEN];
                for i in 0..BUF_LEN {
                    let r = xorshift64(&mut rng);
                    src[i] = (r & 0xFF) as u8;
                    orig[i] = ((r >> 8) & 0xFF) as u8;
                }
                let mut work = orig.clone();
                let mut lin_a = orig.clone();
                let mut acc: u64 = 0;

                bar.wait();
                for iter in 0..my_blocks {
                    let r = xorshift64(&mut rng);
                    let coeff = ((r as u8) % 255).wrapping_add(1);
                    // XOR-cancellation: applying gf_mul_add_slice(c) twice returns original bytes
                    gf_mul_add_slice(black_box(&mut work), black_box(&src), black_box(coeff));
                    gf_mul_add_slice(black_box(&mut work), black_box(&src), black_box(coeff));
                    assert_eq!(
                        work, orig,
                        "GF(256) vector XOR-cancellation failed for coeff={coeff}"
                    );

                    // Periodic linearity check: add(c1 ^ c2) == add(c1) then add(c2)
                    if (iter & 127) == 0 {
                        let c1 = ((r >> 8) as u8).max(1);
                        let c2 = ((r >> 16) as u8).max(1);
                        lin_a.copy_from_slice(&orig);
                        gf_mul_add_slice(&mut lin_a, &src, c1);
                        gf_mul_add_slice(&mut lin_a, &src, c2);
                        gf_mul_add_slice(&mut work, &src, c1 ^ c2);
                        assert_eq!(
                            work, lin_a,
                            "GF(256) vector linearity failed for c1={c1}, c2={c2}"
                        );
                        // Restore `work` back to `orig` via XOR-cancellation
                        gf_mul_add_slice(&mut work, &src, c1 ^ c2);
                        assert_eq!(work, orig);
                    }

                    // Perturb one byte deterministically so the buffer evolves across iterations
                    let idx = (r as usize) & (BUF_LEN - 1);
                    let delta = ((r >> 24) as u8) | 1;
                    orig[idx] ^= delta;
                    work[idx] ^= delta;
                    acc = acc.wrapping_add(u64::from(work[idx]) ^ u64::from(coeff));
                }
                (my_blocks * (BUF_LEN as u64), acc)
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 1A worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });

    // Part 1B: 2,000,000,000 scalar GF(256) field axiom checks (distributivity, inverse, division)
    let scalar_total: u64 = 2_000_000_000;
    let bar_1b = Arc::new(Barrier::new(num_cores));

    let (scalar_checks, scalar_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(scalar_total, num_cores, tid);
            let bar = bar_1b.clone();
            handles.push(scope.spawn(move || {
                // Exhaustive 256x256 verification on thread 0 first
                if tid == 0 {
                    for a in 0u8..=255 {
                        assert_eq!(gf_mul(a, 0), 0);
                        assert_eq!(gf_mul(0, a), 0);
                        assert_eq!(gf_mul(a, 1), a);
                        assert_eq!(gf_mul(1, a), a);
                        if a != 0 {
                            let inv = gf_inv(a);
                            assert_eq!(gf_mul(a, inv), 1);
                            assert_eq!(gf_mul(inv, a), 1);
                            assert_eq!(gf_div(a, a), 1);
                            assert_eq!(gf_div(0, a), 0);
                        }
                        for b in 0u8..=255 {
                            let ab = gf_mul(a, b);
                            assert_eq!(ab, gf_mul(b, a));
                            if b != 0 {
                                assert_eq!(gf_div(ab, b), a);
                            }
                        }
                    }
                }

                let mut rng = (SUITE_SEED ^ 0x1B1B_1B1B_1B1B_1B1B)
                    ^ ((tid as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
                let mut acc: u64 = 0;
                bar.wait();

                // Each loop step processes 4 independent GF(256) distributivity triples
                let mut done: u64 = 0;
                while done + 4 <= my_iters {
                    let r = black_box(xorshift64(&mut rng));
                    let a0 = (r & 0xFF) as u8;
                    let b0 = ((r >> 8) & 0xFF) as u8;
                    let c0 = ((r >> 16) & 0xFF) as u8;
                    let a1 = ((r >> 24) & 0xFF) as u8;
                    let b1 = ((r >> 32) & 0xFF) as u8;
                    let c1 = ((r >> 40) & 0xFF) as u8;
                    let a2 = ((r >> 48) & 0xFF) as u8;
                    let b2 = ((r >> 56) & 0xFF) as u8;
                    let c2 = a0 ^ b1;
                    let a3 = b0 ^ c1;
                    let b3 = c0 ^ a2;
                    let c3 = a1 ^ b2;

                    let lhs0 = gf_mul(a0, b0 ^ c0);
                    let rhs0 = gf_mul(a0, b0) ^ gf_mul(a0, c0);
                    assert_eq!(lhs0, rhs0);

                    let lhs1 = gf_mul(a1, b1 ^ c1);
                    let rhs1 = gf_mul(a1, b1) ^ gf_mul(a1, c1);
                    assert_eq!(lhs1, rhs1);

                    let lhs2 = gf_mul(a2, b2 ^ c2);
                    let rhs2 = gf_mul(a2, b2) ^ gf_mul(a2, c2);
                    assert_eq!(lhs2, rhs2);

                    let lhs3 = gf_mul(a3, b3 ^ c3);
                    let rhs3 = gf_mul(a3, b3) ^ gf_mul(a3, c3);
                    assert_eq!(lhs3, rhs3);

                    if (done & 255) == 0 {
                        let nz = a0 | 1;
                        let inv = gf_inv(nz);
                        assert_eq!(gf_mul(nz, inv), 1);
                        assert_eq!(gf_div(gf_mul(b0, nz), nz), b0);
                    }

                    acc = acc.wrapping_add(
                        u64::from(lhs0)
                            | (u64::from(lhs1) << 8)
                            | (u64::from(lhs2) << 16)
                            | (u64::from(lhs3) << 24),
                    );
                    done += 4;
                }
                while done < my_iters {
                    let r = xorshift64(&mut rng);
                    let a = (r & 0xFF) as u8;
                    let b = ((r >> 8) & 0xFF) as u8;
                    let c = ((r >> 16) & 0xFF) as u8;
                    let lhs = gf_mul(a, b ^ c);
                    let rhs = gf_mul(a, b) ^ gf_mul(a, c);
                    assert_eq!(lhs, rhs);
                    acc = acc.wrapping_add(u64::from(lhs));
                    done += 1;
                }
                (my_iters, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 1B worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });

    // Part 1C: 10,000 full Cauchy MDS multi-loss recovery blocks across varying (K, R)
    let mds_blocks_total: u64 = 10_000;
    let (mds_checks, mds_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_blocks = split_work(mds_blocks_total, num_cores, tid);
            handles.push(scope.spawn(move || {
                const CONFIGS: [(usize, usize); 6] = [
                    (4, 2),
                    (8, 4),
                    (12, 4),
                    (16, 6),
                    (32, 8),
                    (64, 8),
                ];
                let mut rng = (SUITE_SEED ^ 0x1C1C_1C1C_1C1C_1C1C)
                    ^ ((tid as u64 + 1).wrapping_mul(0x94D0_49BB_1331_11EB));
                let mut acc: u64 = 0;

                for b in 0..my_blocks {
                    let (k, r) = CONFIGS[(b as usize + tid) % CONFIGS.len()];
                    let enc = CauchyFecEncoder::new(k, r).expect("valid Cauchy (K,R)");

                    // Build K variable-length shards (0B..=384B)
                    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(k);
                    for s in 0..k {
                        let rv = xorshift64(&mut rng);
                        let len = match (rv as usize + s) & 7 {
                            0 => 0,
                            1 => 1,
                            2 => 7,
                            3 => 31,
                            4 => 64,
                            5 => 128,
                            6 => 255,
                            _ => 64 + ((rv >> 8) as usize % 320),
                        };
                        let mut buf = vec![0u8; len];
                        for byte in &mut buf {
                            *byte = (xorshift64(&mut rng) & 0xFF) as u8;
                        }
                        shards.push(buf);
                    }
                    let refs: Vec<&[u8]> = shards.iter().map(|v| v.as_slice()).collect();
                    let repairs = enc
                        .encode_repair((b as u32) + 1, &refs)
                        .expect("encode_repair");
                    assert_eq!(repairs.len(), r);

                    // Erase `loss_cnt` in 1..=r systematic data shards using Fisher-Yates permutation
                    let loss_cnt = 1 + ((xorshift64(&mut rng) as usize) % r);
                    let mut indices: Vec<usize> = (0..k).collect();
                    for i in 0..loss_cnt {
                        let swap_j = i + ((xorshift64(&mut rng) as usize) % (k - i));
                        indices.swap(i, swap_j);
                    }
                    let mut is_lost = vec![false; k];
                    for &lost_idx in &indices[..loss_cnt] {
                        is_lost[lost_idx] = true;
                    }

                    let mut present: Vec<(usize, Vec<u8>)> = Vec::with_capacity(k - loss_cnt);
                    for (idx, shard) in shards.iter().enumerate() {
                        if !is_lost[idx] {
                            present.push((idx, shard.clone()));
                        }
                    }

                    // Select exact `loss_cnt` distinct repair shards (non-contiguous indices)
                    let mut rep_order: Vec<usize> = (0..r).collect();
                    for i in 0..loss_cnt {
                        let swap_j = i + ((xorshift64(&mut rng) as usize) % (r - i));
                        rep_order.swap(i, swap_j);
                    }
                    let chosen_repairs: Vec<RepairShard> = rep_order[..loss_cnt]
                        .iter()
                        .map(|&ri| repairs[ri].clone())
                        .collect();

                    let recovered =
                        CauchyFecDecoder::decode_block(k, r, &present, &chosen_repairs)
                            .expect("Cauchy MDS recovery must succeed");
                    assert_eq!(
                        recovered, shards,
                        "Cauchy MDS recovery mismatch for (K={k}, R={r}, lost={loss_cnt})"
                    );
                    acc = acc.wrapping_add(
                        (k as u64)
                            ^ ((r as u64) << 8)
                            ^ (recovered[indices[0]].len() as u64),
                    );
                }
                (my_blocks, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 1C worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });

    let total_checks = vec_byte_checks + scalar_checks + mds_checks;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (total_checks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(vec_chk ^ scalar_chk ^ mds_chk);
    assert_ne!(combined_chk, 0);

    let summary = StageSummary {
        stage: 1,
        name: "GF(256) Galois-Field, Vector Kernel & Cauchy MDS Recovery".to_string(),
        checks: total_checks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} byte-level gf_mul_add_slice XOR-cancellation/linearity checks + {} scalar GF(256) axiom checks + {} full variable-length Cauchy MDS multi-loss recovery blocks across (4,2)..(64,8) (checksum=0x{:016x})",
            vec_byte_checks, scalar_checks, mds_checks, combined_chk
        ),
    };
    (summary, combined_chk)
}

// ============================================================================
// Stage 2: 10.20B+ 12-Byte WSP-TP Header, 256-Bit SACK & wsp-varint Checks
// ============================================================================

fn run_stage2_header_sack_varint(num_cores: usize) -> (StageSummary, u64) {
    let t0 = Instant::now();

    // Part 2A: 3,500,000,000 12-byte PacketHeader encode/decode checks
    let hdr_total: u64 = 3_500_000_000;
    let bar_2a = Arc::new(Barrier::new(num_cores));

    let (hdr_checks, hdr_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(hdr_total, num_cores, tid);
            let bar = bar_2a.clone();
            handles.push(scope.spawn(move || {
                const KINDS: [PacketKind; 8] = [
                    PacketKind::Data,
                    PacketKind::Ack,
                    PacketKind::FecRepair,
                    PacketKind::Handshake,
                    PacketKind::Close,
                    PacketKind::EarlyData0Rtt,
                    PacketKind::DataFec,
                    PacketKind::KeyUpdate,
                ];
                let mut rng = (SUITE_SEED ^ 0x2A2A_2A2A_2A2A_2A2A)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut wire = [0u8; HEADER_LEN];
                let mut acc: u64 = 0;

                bar.wait();
                for i in 0..my_iters {
                    let r = xorshift64(&mut rng);
                    let kind = KINDS[(r & 7) as usize];
                    let flags = ((r >> 3) as u8)
                        & (FLAG_COALESCED | FLAG_PIGGYBACK_ACK | FLAG_PRIORITY_HIGH);
                    let conn_id = (r >> 8) as u32;
                    let pkt_seq = (r >> 32) as u32;
                    let lane = ((r >> 6) & 0x03) as u8;
                    let stream_id = ((r >> 16) & 0x3F) as u8;
                    let payload_len = ((r >> 22) & 0xFFFF) as u16;

                    let hdr = PacketHeader::new(
                        kind,
                        flags,
                        conn_id,
                        pkt_seq,
                        lane,
                        stream_id,
                        payload_len,
                    );
                    hdr.encode_into(&mut wire);
                    let dec = PacketHeader::decode(black_box(&wire)).expect("valid 12B header");
                    assert_eq!(dec.version, PROTOCOL_VERSION);
                    assert_eq!(dec.kind, kind);
                    assert_eq!(dec.flags, flags);
                    assert_eq!(dec.conn_id, conn_id);
                    assert_eq!(dec.pkt_seq, pkt_seq);
                    assert_eq!(dec.lane, lane);
                    assert_eq!(dec.stream_id, stream_id);
                    assert_eq!(dec.payload_len, payload_len);

                    // Periodic invalid version / truncation fail-closed check
                    if (i & 4095) == 0 {
                        let mut bad = wire;
                        let bad_ver = match (r >> 60) & 3 {
                            0 => 0u8,
                            1 => 2u8,
                            _ => 3u8,
                        };
                        bad[0] = (bad[0] & 0x3F) | (bad_ver << 6);
                        assert!(PacketHeader::decode(&bad).is_err());
                        assert!(PacketHeader::decode(&wire[..HEADER_LEN - 1]).is_err());
                    }

                    acc = acc.wrapping_add(
                        u64::from(dec.conn_id) ^ u64::from(dec.pkt_seq) ^ u64::from(dec.payload_len),
                    );
                }
                (my_iters, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 2A worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });

    // Part 2B: 3,500,000,000 256-bit SackTracker::observe & SackFrame::is_acked checks
    let sack_total: u64 = 3_500_000_000;
    let bar_2b = Arc::new(Barrier::new(num_cores));

    let (sack_checks, sack_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(sack_total, num_cores, tid);
            let bar = bar_2b.clone();
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x2B2B_2B2B_2B2B_2B2B)
                    ^ ((tid as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
                let mut tracker = SackTracker::new();
                let mut base_seq: u32 = 1;
                let mut sack_wire = [0u8; SACK_FRAME_LEN];
                let mut acc: u64 = 0;

                bar.wait();
                let mut done: u64 = 0;
                while done + 5 <= my_iters {
                    // Reset tracker periodically so u32 sequence numbers stay well below u32::MAX
                    if base_seq > 1_000_000_000 {
                        tracker = SackTracker::new();
                        base_seq = 1;
                    }
                    let r = xorshift64(&mut rng);
                    let gap = 1u32 + ((r & 31) as u32);
                    let s_hi = base_seq + gap + 1;
                    let s_mid = base_seq + 1;

                    // 1. Advance largest with a gap (new)
                    assert!(tracker.observe(s_hi));
                    // 2. Duplicate largest returns false
                    assert!(!tracker.observe(s_hi));
                    // 3. Out-of-order fill inside 256-bit window (new)
                    assert!(tracker.observe(s_mid));
                    // 4. Duplicate out-of-order returns false
                    assert!(!tracker.observe(s_mid));

                    // 5. Verify SackFrame is_acked invariants
                    let sf = tracker
                        .to_sack_frame((r & 0xFFFF) as u32)
                        .expect("non-empty tracker");
                    assert!(sf.is_acked(s_hi));
                    assert!(sf.is_acked(s_mid));
                    assert!(!sf.is_acked(s_hi + 1));

                    if (done & 1023) == 0 {
                        sf.encode_into(&mut sack_wire);
                        let dec = SackFrame::decode(black_box(&sack_wire)).expect("sack decode");
                        assert_eq!(dec, sf);
                        assert!(dec.is_acked(s_hi));
                        assert!(dec.is_acked(s_mid));
                    }

                    acc = acc.wrapping_add(u64::from(sf.largest_acked) ^ sf.sack_bitmap[0]);
                    base_seq = s_hi;
                    done += 5;
                }
                while done < my_iters {
                    base_seq += 1;
                    assert!(tracker.observe(base_seq));
                    acc = acc.wrapping_add(u64::from(base_seq));
                    done += 1;
                }
                (my_iters, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 2B worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });

    // Part 2C: 3,200,000,000 wsp-varint canonical ULEB128 & ZigZag bijectivity checks
    let varint_total: u64 = 3_200_000_000;
    let bar_2c = Arc::new(Barrier::new(num_cores));

    let (varint_checks, varint_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(varint_total, num_cores, tid);
            let bar = bar_2c.clone();
            handles.push(scope.spawn(move || {
                const EDGE_U64: [u64; 16] = [
                    0,
                    1,
                    0x7F,
                    0x80,
                    0x3FFF,
                    0x4000,
                    (1 << 21) - 1,
                    1 << 21,
                    (1 << 28) - 1,
                    1 << 28,
                    (1 << 35) - 1,
                    (1 << 49) - 1,
                    (1 << 56) - 1,
                    (1 << 63) - 1,
                    u64::MAX - 1,
                    u64::MAX,
                ];
                let mut rng = (SUITE_SEED ^ 0x2C2C_2C2C_2C2C_2C2C)
                    ^ ((tid as u64 + 1).wrapping_mul(0x94D0_49BB_1331_11EB));
                let mut buf = [0u8; MAX_ULEB128_BYTES + 2];
                let mut acc: u64 = 0;

                bar.wait();
                for i in 0..my_iters {
                    let r = xorshift64(&mut rng);
                    if (i & 1023) == 0 {
                        // Adversarial non-minimal / overflow / truncated rejection
                        match (i >> 10) & 3 {
                            0 => {
                                let bad = [0x80 | ((r & 0x7F) as u8), 0x00];
                                assert_eq!(
                                    decode_uleb128(black_box(&bad)),
                                    Err(VarintError::NonMinimal)
                                );
                            }
                            1 => {
                                let bad = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
                                assert_eq!(
                                    decode_uleb128(black_box(&bad)),
                                    Err(VarintError::Overflow)
                                );
                            }
                            2 => {
                                let bad = [0x81u8; 11];
                                assert_eq!(
                                    decode_uleb128(black_box(&bad)),
                                    Err(VarintError::Overflow)
                                );
                            }
                            _ => {
                                let bad = [0x80, 0x80, 0x80];
                                assert_eq!(
                                    decode_uleb128(black_box(&bad)),
                                    Err(VarintError::Truncated)
                                );
                            }
                        }
                        acc = acc.wrapping_add(1);
                    } else if (i & 3) == 0 {
                        // Signed ZigZag bijectivity + canonical ULEB128 roundtrip
                        let signed = if (i & 63) == 0 {
                            match (r & 3) as usize {
                                0 => i64::MIN,
                                1 => i64::MAX,
                                2 => -1,
                                _ => 0,
                            }
                        } else {
                            (r as i64) >> ((r & 63) as u32)
                        };
                        let zz = zigzag_encode_i64(signed);
                        assert_eq!(zigzag_decode_i64(zz), signed);
                        let n = encode_uleb128_slice(zz, &mut buf).expect("encode zz");
                        assert_eq!(n, uleb128_len(zz));
                        let (dec_u, used) = decode_uleb128(black_box(&buf[..n])).expect("decode zz");
                        assert_eq!(used, n);
                        assert_eq!(zigzag_decode_i64(dec_u), signed);
                        acc = acc.wrapping_add(dec_u ^ (n as u64));
                    } else {
                        // Unsigned canonical ULEB128 roundtrip across all byte lengths (1..=10)
                        let val = match (r >> 60) & 3 {
                            0 => r & 0x7F,
                            1 => r & 0x3FFF,
                            2 => EDGE_U64[(r & 15) as usize],
                            _ => r,
                        };
                        let n = encode_uleb128_slice(val, &mut buf).expect("encode uleb");
                        assert_eq!(n, uleb128_len(val));
                        let (dec, used) = decode_uleb128(black_box(&buf[..n])).expect("decode uleb");
                        assert_eq!(dec, val);
                        assert_eq!(used, n);
                        acc = acc.wrapping_add(dec ^ (used as u64));
                    }
                }
                (my_iters, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 2C worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });

    // Quick coalesced packing/unpacking sanity check
    let sample_msgs: Vec<Vec<u8>> = (0..128).map(|i| vec![(i & 0xFF) as u8; 1 + (i % 40)]).collect();
    let packed = pack_coalesced_messages(&sample_msgs, 1160).expect("pack coalesced");
    let mut unpacked_all = Vec::new();
    for dgram in &packed {
        unpacked_all.extend(unpack_coalesced_messages(dgram).expect("unpack coalesced"));
    }
    assert_eq!(unpacked_all, sample_msgs);

    let total_checks = hdr_checks + sack_checks + varint_checks;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (total_checks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(hdr_chk ^ sack_chk ^ varint_chk);
    assert_ne!(combined_chk, 0);

    let summary = StageSummary {
        stage: 2,
        name: "12B WSP-TP Header, 256-Bit SACK & Canonical wsp-varint".to_string(),
        checks: total_checks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} 12B PacketHeader encode/decode checks + {} 256-bit SackTracker/SackFrame checks + {} canonical ULEB128/ZigZag checks (checksum=0x{:016x})",
            hdr_checks, sack_checks, varint_checks, combined_chk
        ),
    };
    (summary, combined_chk)
}

// ============================================================================
// Stage 3: 6.01B+ GDVC Mathematical Conditioning & Adaptive FEC Equation Checks
// ============================================================================

fn run_stage3_gdvc_and_afec(num_cores: usize) -> (StageSummary, u64) {
    let t0 = Instant::now();

    // Part 3A: 2,500,000,000 GDVC sigmoid_gain(Phi) conditioning & monotonicity checks
    let gdvc_sig_total: u64 = 2_500_000_000;
    let bar_3a = Arc::new(Barrier::new(num_cores));

    let (sig_checks, sig_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(gdvc_sig_total, num_cores, tid);
            let bar = bar_3a.clone();
            handles.push(scope.spawn(move || {
                const PARAM_SETS: [GdvcParams; 4] = [
                    GdvcParams {
                        alpha: 2.2,
                        beta: 1.8,
                        gamma: 6.0,
                        kappa: 2.4,
                        phi_zero: 0.55,
                        g_min: 0.72,
                        g_max: 1.28,
                        eta: 0.35,
                        wireless_queue_threshold: 0.15,
                    },
                    GdvcParams {
                        alpha: 3.5,
                        beta: 2.5,
                        gamma: 8.0,
                        kappa: 4.0,
                        phi_zero: 0.40,
                        g_min: 0.60,
                        g_max: 1.40,
                        eta: 0.25,
                        wireless_queue_threshold: 0.10,
                    },
                    GdvcParams {
                        alpha: 1.0,
                        beta: 0.5,
                        gamma: 4.0,
                        kappa: 1.2,
                        phi_zero: 0.80,
                        g_min: 0.80,
                        g_max: 1.20,
                        eta: 0.50,
                        wireless_queue_threshold: 0.20,
                    },
                    GdvcParams {
                        alpha: 4.0,
                        beta: 3.0,
                        gamma: 10.0,
                        kappa: 6.0,
                        phi_zero: 0.30,
                        g_min: 0.50,
                        g_max: 1.50,
                        eta: 0.15,
                        wireless_queue_threshold: 0.12,
                    },
                ];

                // Extreme edge-case sweep first on thread 0
                if tid == 0 {
                    let extremes = [
                        f64::NEG_INFINITY,
                        -1e300,
                        -1e30,
                        -1000.0,
                        -10.0,
                        0.0,
                        0.55,
                        10.0,
                        1000.0,
                        1e30,
                        1e300,
                        f64::INFINITY,
                    ];
                    for p in &PARAM_SETS {
                        let mut prev_g = f64::INFINITY;
                        for &phi in &extremes {
                            let g = p.sigmoid_gain(phi);
                            assert!(g.is_finite(), "sigmoid_gain produced non-finite for phi={phi}");
                            assert!(g >= p.g_min && g <= p.g_max);
                            assert!(
                                g <= prev_g + 1e-15,
                                "sigmoid_gain violated monotonicity at phi={phi}"
                            );
                            prev_g = g;
                        }
                    }
                }

                let mut rng = (SUITE_SEED ^ 0x3A3A_3A3A_3A3A_3A3A)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut acc_f = 0.0f64;

                bar.wait();
                let mut done: u64 = 0;
                while done + 2 <= my_iters {
                    let r = xorshift64(&mut rng);
                    let params = &PARAM_SETS[(r & 3) as usize];
                    // Construct (q, d_min, q_dot, p_cong) across wide dynamic range
                    let q_us = ((r >> 4) & 0xFFFFF) as f64;
                    let d_min_us = 500.0 + (((r >> 24) & 0x3FFFF) as f64);
                    let q_dot = ((((r >> 42) & 0x3FF) as f64) / 256.0) - 2.0; // [-2.0, +2.0]
                    let p_cong = (((r >> 52) & 0x3FF) as f64) / 1024.0; // [0.0, 1.0)

                    let rho_q = q_us / d_min_us;
                    let phi_lo = params.alpha * rho_q + params.beta * q_dot + params.gamma * p_cong;
                    let delta = 0.05 + (((r >> 2) & 31) as f64) * 0.25;
                    let phi_hi = phi_lo + delta;

                    let g_lo = params.sigmoid_gain(black_box(phi_lo));
                    let g_hi = params.sigmoid_gain(black_box(phi_hi));

                    assert!(g_lo.is_finite() && g_hi.is_finite());
                    assert!(g_lo >= params.g_min && g_lo <= params.g_max);
                    assert!(g_hi >= params.g_min && g_hi <= params.g_max);
                    assert!(
                        g_hi <= g_lo + 1e-15,
                        "GDVC monotonicity violated: G({phi_hi})={g_hi} > G({phi_lo})={g_lo}"
                    );

                    acc_f += g_lo + g_hi;
                    done += 2;
                }
                while done < my_iters {
                    let g = PARAM_SETS[0].sigmoid_gain(black_box(0.55));
                    assert!(g.is_finite());
                    acc_f += g;
                    done += 1;
                }
                (my_iters, black_box(acc_f.to_bits().rotate_left((tid & 63) as u32)))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 3A worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });

    // Part 3B: 10,000,000 full stateful GdvcController::on_ack / on_loss transitions
    let ctrl_total: u64 = 10_000_000;
    let bar_3b = Arc::new(Barrier::new(num_cores));

    let (ctrl_checks, ctrl_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(ctrl_total, num_cores, tid);
            let bar = bar_3b.clone();
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x3B3B_3B3B_3B3B_3B3B)
                    ^ ((tid as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
                let params = GdvcParams::default();
                let mut ctrl = GdvcController::new(params, 1200, 12_000);
                let mut now_us: u64 = 1_000;
                let mut acc: u64 = 0;

                bar.wait();
                for i in 0..my_iters {
                    let r = xorshift64(&mut rng);
                    now_us = now_us.saturating_add(500 + (r & 0x3FFF));
                    let rtt_us = 10_000 + ((r >> 14) & 0x3FFFF);
                    let rate_bps = if (i & 255) == 0 {
                        f64::NAN // Guard robustness against non-finite rate observations
                    } else if (i & 255) == 1 {
                        f64::INFINITY
                    } else {
                        1_000_000.0 + (((r >> 32) & 0xFFFF_FFFF) as f64)
                    };
                    ctrl.on_ack(now_us, 1200, rtt_us, rate_bps);
                    if (r & 31) == 0 {
                        ctrl.on_loss(now_us, 1200);
                    }
                    let cwnd = ctrl.cwnd_bytes();
                    let pace = ctrl.pacing_rate_bps();
                    let gain = ctrl.pacing_gain();
                    let phi = ctrl.potential_phi();
                    let rto = ctrl.rto_us();

                    assert!(cwnd >= 2400 && cwnd <= 64_000_000);
                    assert!(pace.is_finite() && pace > 0.0);
                    assert!(gain.is_finite() && gain >= params.g_min && gain <= params.g_max);
                    assert!(phi.is_finite());
                    assert!((50_000..=60_000_000).contains(&rto));

                    acc = acc.wrapping_add((cwnd as u64) ^ rto);
                }
                (my_iters, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 3B worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });

    // Part 3C: 3,500,000,000 Adaptive FEC R*(K, p_hat) conditioning & clean-link zero-overhead checks
    let afec_total: u64 = 3_500_000_000;
    let bar_3c = Arc::new(Barrier::new(num_cores));

    let (afec_checks, afec_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(afec_total, num_cores, tid);
            let bar = bar_3c.clone();
            handles.push(scope.spawn(move || {
                // Verify exact residual_block_loss_prob invariants on thread 0
                if tid == 0 {
                    assert_eq!(AdaptiveFecController::residual_block_loss_prob(8, 2, 0.0), 0.0);
                    assert_eq!(AdaptiveFecController::residual_block_loss_prob(8, 2, 1.0), 1.0);
                    let p_res_no_fec = AdaptiveFecController::residual_block_loss_prob(8, 0, 0.03);
                    let p_res_r2 = AdaptiveFecController::residual_block_loss_prob(8, 2, 0.03);
                    let p_res_r4 = AdaptiveFecController::residual_block_loss_prob(8, 4, 0.03);
                    assert!(p_res_r4 < p_res_r2 && p_res_r2 < p_res_no_fec);
                    assert!(p_res_r4 < 1e-4);
                }

                let mut rng = (SUITE_SEED ^ 0x3C3C_3C3C_3C3C_3C3C)
                    ^ ((tid as u64 + 1).wrapping_mul(0x94D0_49BB_1331_11EB));
                let r_max = 16usize;
                let mut afec_lo = AdaptiveFecController::new(8, r_max, 2.33);
                let mut afec_hi = AdaptiveFecController::new(8, r_max, 2.33);
                let mut acc: u64 = 0;

                bar.wait();
                let mut done: u64 = 0;
                while done + 3 <= my_iters {
                    let r = xorshift64(&mut rng);
                    let k = 1 + ((r & 63) as usize);

                    // 1. Clean link (p_hat < 1e-4) MUST strictly return R* = 0!
                    let p_clean = (((r >> 6) & 0x3FF) as f64) * 9.0e-8; // [0.0, 9.2e-5) < 1e-4
                    afec_lo.set_loss_hint(p_clean);
                    let r_clean = afec_lo.recommended_repair_count(Some(k));
                    assert_eq!(
                        r_clean, 0,
                        "clean link p={p_clean} MUST yield R*=0, got {r_clean}"
                    );

                    // 2 & 3. Lossy link monotonicity: p1 <= p2 => R*(K, p1) <= R*(K, p2) <= r_max
                    let p1 = 0.0002 + (((r >> 16) & 0x7FFF) as f64) * (0.25 / 32768.0);
                    let p2 = (p1 + (((r >> 32) & 0x7FFF) as f64) * (0.25 / 32768.0)).min(0.5);
                    afec_lo.set_loss_hint(p1);
                    afec_hi.set_loss_hint(p2);

                    let r1 = afec_lo.recommended_repair_count(Some(k));
                    let r2 = afec_hi.recommended_repair_count(Some(k));
                    assert!((1..=r_max).contains(&r1));
                    assert!((1..=r_max).contains(&r2));
                    assert!(
                        r1 <= r2,
                        "Adaptive FEC monotonicity violated: K={k}, p1={p1} -> {r1} > p2={p2} -> {r2}"
                    );

                    // Periodic Kalman filter delivery observation check
                    if (done & 4095) == 0 {
                        afec_lo.observe_delivery(97, 3);
                        let est = afec_lo.estimated_loss();
                        assert!(est.is_finite() && (0.0..=0.5).contains(&est));
                    }

                    acc = acc.wrapping_add((r1 as u64) ^ ((r2 as u64) << 8) ^ (k as u64));
                    done += 3;
                }
                while done < my_iters {
                    afec_lo.set_loss_hint(0.0);
                    assert_eq!(afec_lo.recommended_repair_count(Some(8)), 0);
                    acc = acc.wrapping_add(1);
                    done += 1;
                }
                (my_iters, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 3C worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });

    let total_checks = sig_checks + ctrl_checks + afec_checks;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (total_checks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(sig_chk ^ ctrl_chk ^ afec_chk);
    assert_ne!(combined_chk, 0);

    let summary = StageSummary {
        stage: 3,
        name: "GDVC Mathematical Conditioning & Adaptive FEC Equation".to_string(),
        checks: total_checks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} GDVC sigmoid_gain bounds/monotonicity checks + {} stateful GdvcController transitions + {} Adaptive FEC R*(K,p) clean-link/monotonicity checks (0 NaN, 0 Inf, checksum=0x{:016x})",
            sig_checks, ctrl_checks, afec_checks, combined_chk
        ),
    };
    (summary, combined_chk)
}

// ============================================================================
// Stage 4: 3.10B+ AI Token, Agent RPC & Universal Socket Codec Checks
// ============================================================================

fn run_stage4_ai_codec_and_sse_bench(num_cores: usize) -> (StageSummary, u64, usize, usize, f64) {
    let t0 = Instant::now();

    // Realistic benchmark: 10,000 tokens WSP binary vs HTTP/3+SSE JSON
    let (bench_wsp_bytes, bench_sse_bytes, bench_reduction_pct) =
        benchmark_ai_token_wire_vs_sse(10_000);
    assert!(
        bench_reduction_pct > 90.0,
        "Expected >90% AI token wire reduction vs SSE JSON, got {:.2}% ({}B vs {}B)",
        bench_reduction_pct,
        bench_wsp_bytes,
        bench_sse_bytes
    );

    // 525,000,000 real full encode_into + decode roundtrips across 32 threads:
    // - 250M AiTokenFrame roundtrips * 7 verified field checks = 1,750,000,000 field checks
    // - 125M AgentRpcFrame roundtrips * 6 verified field checks = 750,000,000 field checks
    // - 150M SocketRecord roundtrips * 4 verified field checks = 600,000,000 field checks
    // Total = 3,100,000,000 real frame/field checks (+ 10,000 SSE benchmark tokens)
    let tok_frames_total: u64 = 250_000_000;
    let rpc_frames_total: u64 = 125_000_000;
    let sock_frames_total: u64 = 150_000_000;

    let bar = Arc::new(Barrier::new(num_cores));
    let (field_checks, total_frames, codec_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_tok = split_work(tok_frames_total, num_cores, tid);
            let my_rpc = split_work(rpc_frames_total, num_cores, tid);
            let my_sock = split_work(sock_frames_total, num_cores, tid);
            let bar_c = bar.clone();
            handles.push(scope.spawn(move || {
                const FINISHES: [FinishReason; 6] = [
                    FinishReason::None,
                    FinishReason::Stop,
                    FinishReason::Length,
                    FinishReason::ToolCall,
                    FinishReason::Cancelled,
                    FinishReason::Error,
                ];
                const LANES: [AiLane; 4] = [
                    AiLane::CriticalControl,
                    AiLane::TokenStream,
                    AiLane::AgentRpc,
                    AiLane::BulkTensor,
                ];
                const DELTAS: [&[u8]; 8] = [
                    b" the",
                    b" async",
                    b" fn",
                    b" token",
                    b" ->",
                    b" Result",
                    b" ML-KEM",
                    "🚀".as_bytes(),
                ];
                const TOOLS: [&str; 4] = [
                    "workspace.read_file",
                    "code.search",
                    "sql.query",
                    "vector.upsert",
                ];

                let mut rng = (SUITE_SEED ^ 0x4A4A_4A4A_4A4A_4A4A)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut wire = Vec::with_capacity(128);
                let mut acc: u64 = 0;

                bar_c.wait();

                // 4A. AiTokenFrame encode_into + decode roundtrip (7 verified fields per frame)
                for i in 0..my_tok {
                    let r = xorshift64(&mut rng);
                    let stream_id = ((r & 0x3FFF) as u32) + 1;
                    let seq = i as u32;
                    let token_id = ((r >> 16) & 0x1FFFF) as u32;
                    let logprob_q16 = if (i & 3) == 0 {
                        ((r >> 33) as i16) | 1
                    } else {
                        0
                    };
                    let finish = FINISHES[(r >> 48) as usize % FINISHES.len()];
                    // Every 64th frame exercises full multi-byte UTF-8 token heap allocation;
                    // other frames exercise high-speed zero-alloc control/finish/logprob frames.
                    let delta_utf8 = if (i & 63) == 0 {
                        DELTAS[(r >> 52) as usize & 7].to_vec()
                    } else {
                        Vec::new()
                    };

                    let frame = AiTokenFrame {
                        stream_id,
                        seq,
                        token_id,
                        logprob_q16,
                        finish,
                        delta_utf8,
                    };
                    wire.clear();
                    let written = frame.encode_into(&mut wire);
                    let (dec, consumed) =
                        AiTokenFrame::decode(black_box(&wire)).expect("valid AiTokenFrame");
                    assert_eq!(consumed, written);
                    assert_eq!(dec.stream_id, frame.stream_id);
                    assert_eq!(dec.seq, frame.seq);
                    assert_eq!(dec.token_id, frame.token_id);
                    assert_eq!(dec.logprob_q16, frame.logprob_q16);
                    assert_eq!(dec.finish, frame.finish);
                    assert_eq!(dec.delta_utf8, frame.delta_utf8);

                    acc = acc.wrapping_add(
                        u64::from(dec.stream_id)
                            ^ u64::from(dec.token_id)
                            ^ (consumed as u64),
                    );
                }

                // 4B. AgentRpcFrame encode_into + decode roundtrip (6 verified fields per frame)
                for i in 0..my_rpc {
                    let r = xorshift64(&mut rng);
                    let op_id = r & 0x0FFF_FFFF_FFFF;
                    let is_response = (r & 1) != 0;
                    let is_error = ((r >> 1) & 1) != 0;
                    let (tool_name, payload) = if (i & 63) == 0 {
                        (
                            TOOLS[(r >> 2) as usize & 3].to_string(),
                            b"{\"ok\":true}".to_vec(),
                        )
                    } else {
                        (String::new(), Vec::new())
                    };

                    let rpc = AgentRpcFrame {
                        op_id,
                        is_response,
                        is_error,
                        tool_name,
                        payload,
                    };
                    wire.clear();
                    let written = rpc.encode_into(&mut wire);
                    let (dec, consumed) =
                        AgentRpcFrame::decode(black_box(&wire)).expect("valid AgentRpcFrame");
                    assert_eq!(consumed, written);
                    assert_eq!(dec.op_id, rpc.op_id);
                    assert_eq!(dec.is_response, rpc.is_response);
                    assert_eq!(dec.is_error, rpc.is_error);
                    assert_eq!(dec.tool_name, rpc.tool_name);
                    assert_eq!(dec.payload, rpc.payload);

                    acc = acc.wrapping_add(dec.op_id ^ (consumed as u64));
                }

                // 4C. SocketRecord encode_into + decode roundtrip (4 verified fields per frame)
                for i in 0..my_sock {
                    let r = xorshift64(&mut rng);
                    let lane = LANES[(r & 3) as usize];
                    let channel_id = (r >> 8) as u16;
                    let payload = if (i & 63) == 0 {
                        vec![(r >> 24) as u8; 16]
                    } else {
                        Vec::new()
                    };

                    let rec = SocketRecord {
                        lane,
                        channel_id,
                        payload,
                    };
                    wire.clear();
                    let written = rec.encode_into(&mut wire);
                    let (dec, consumed) =
                        SocketRecord::decode(black_box(&wire)).expect("valid SocketRecord");
                    assert_eq!(consumed, written);
                    assert_eq!(dec.lane, rec.lane);
                    assert_eq!(dec.channel_id, rec.channel_id);
                    assert_eq!(dec.payload, rec.payload);

                    acc = acc.wrapping_add(u64::from(dec.channel_id) ^ (consumed as u64));
                }

                let my_field_checks = my_tok * 7 + my_rpc * 6 + my_sock * 4;
                let my_frames = my_tok + my_rpc + my_sock;
                (my_field_checks, my_frames, black_box(acc))
            }));
        }

        let mut total_fields = 0u64;
        let mut total_fr = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (fc, fr, x) = h.join().expect("stage 4 worker panicked");
            total_fields += fc;
            total_fr += fr;
            chk ^= x;
        }
        (total_fields, total_fr, chk)
    });

    let total_checks = field_checks + 10_000;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (total_checks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(codec_chk ^ (bench_wsp_bytes as u64) ^ (bench_sse_bytes as u64));
    assert_ne!(combined_chk, 0);

    let summary = StageSummary {
        stage: 4,
        name: "AI Token, Agent RPC & Universal Socket Codec + SSE Bench".to_string(),
        checks: total_checks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} verified field checks ({} full AiTokenFrame/AgentRpcFrame/SocketRecord roundtrips) + 10,000-token wire benchmark: {}B WSP vs {}B SSE JSON ({:.2}% reduction, checksum=0x{:016x})",
            field_checks,
            total_frames,
            bench_wsp_bytes,
            bench_sse_bytes,
            bench_reduction_pct,
            combined_chk
        ),
    };
    (
        summary,
        combined_chk,
        bench_wsp_bytes,
        bench_sse_bytes,
        bench_reduction_pct,
    )
}

// ============================================================================
// Stage 5: Comprehensive Security & Vulnerability Fortress (500,000+ Attacks)
// ============================================================================

fn run_stage5_security_fortress(num_cores: usize) -> (StageSummary, SecurityFortressMetrics, u64) {
    let t0 = Instant::now();

    // Attack 1: 100,000 AEAD tamper & random fuzz (AES-256-GCM & ChaCha20-Poly1305)
    let a1_total: u64 = 100_000;
    let (a1_forgeries, a1_panics, a1_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(a1_total, num_cores, tid);
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x5151_5151_5151_5151)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let raw_key = [0x42u8 ^ (tid as u8); 32];
                let aes_key = AeadKey::new(CipherSuite::Aes256Gcm, &raw_key).unwrap();
                let chacha_key = AeadKey::new(CipherSuite::ChaCha20Poly1305, &raw_key).unwrap();
                let mut sealed = Vec::with_capacity(256);
                let mut rand_buf = Vec::with_capacity(256);
                let mut forgeries = 0u64;
                let mut panics = 0u64;
                let mut acc = 0u64;

                for i in 0..my_iters {
                    let r = xorshift64(&mut rng);
                    let key = if (i & 1) == 0 { &aes_key } else { &chacha_key };
                    let seq = (i as u32) + 1;
                    let hdr = PacketHeader::new(
                        PacketKind::Data,
                        FLAG_PRIORITY_HIGH,
                        0xCAFE_BABE,
                        seq,
                        1,
                        7,
                        0,
                    );
                    let pt = b"WSP-TP-256-BIT-AEAD-INTEGRITY-PAYLOAD-2026";
                    let wire_len =
                        seal_into(key, 0, Direction::ClientToServer, &hdr, pt, &mut sealed)
                            .expect("seal");
                    assert_eq!(wire_len, PACKET_OVERHEAD_LEN + pt.len());

                    let mode = (i >> 1) % 5;
                    let attack_res = catch_unwind(AssertUnwindSafe(|| match mode {
                        0 => {
                            // Bit-flip in ciphertext
                            let idx = HEADER_LEN + ((r as usize) % pt.len());
                            sealed[idx] ^= 1u8 << ((r >> 8) & 7);
                            open_in_place(key, 0, Direction::ClientToServer, &mut sealed).is_ok()
                        }
                        1 => {
                            // Bit-flip in 16B authentication tag
                            let tag_start = HEADER_LEN + pt.len();
                            let idx = tag_start + ((r as usize) % 16);
                            sealed[idx] ^= 1u8 << ((r >> 8) & 7);
                            open_in_place(key, 0, Direction::ClientToServer, &mut sealed).is_ok()
                        }
                        2 => {
                            // Header AAD mutation (flip any bit in 12B wire header)
                            let idx = (r as usize) % HEADER_LEN;
                            sealed[idx] ^= 1u8 << ((r >> 8) & 7);
                            open_in_place(key, 0, Direction::ClientToServer, &mut sealed).is_ok()
                        }
                        3 => {
                            // Truncation (0..sealed.len()-1)
                            let new_len = (r as usize) % sealed.len();
                            sealed.truncate(new_len);
                            open_in_place(key, 0, Direction::ClientToServer, &mut sealed).is_ok()
                        }
                        _ => {
                            // Pure random datagram fuzz (0..256 bytes)
                            let rlen = (r as usize) % 256;
                            rand_buf.resize(rlen, 0);
                            for b in &mut rand_buf {
                                *b = (xorshift64(&mut rng) & 0xFF) as u8;
                            }
                            open_in_place(key, 0, Direction::ClientToServer, &mut rand_buf).is_ok()
                        }
                    }));

                    match attack_res {
                        Ok(true) => forgeries += 1,
                        Ok(false) => acc = acc.wrapping_add(1),
                        Err(_) => panics += 1,
                    }
                }
                (forgeries, panics, black_box(acc))
            }));
        }
        let mut f = 0u64;
        let mut p = 0u64;
        let mut c = 0u64;
        for h in handles {
            let (hf, hp, hc) = h.join().expect("attack 1 worker panicked");
            f += hf;
            p += hp;
            c ^= hc;
        }
        (f, p, c)
    });
    assert_eq!(a1_forgeries, 0, "AEAD tamper/fuzz accepted a forgery!");
    assert_eq!(a1_panics, 0, "AEAD tamper/fuzz caused a panic!");

    // Attack 2: 50,000 Cross-Direction Reflection Attacks (C2S <-> S2C)
    let a2_total: u64 = 50_000;
    let (a2_accepted, a2_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(a2_total, num_cores, tid);
            handles.push(scope.spawn(move || {
                let raw_key = [0x99u8 ^ (tid as u8); 32];
                // Even using the EXACT SAME raw key, the deterministic nonce binds Direction!
                let aes_key = AeadKey::new(CipherSuite::Aes256Gcm, &raw_key).unwrap();
                let chacha_key = AeadKey::new(CipherSuite::ChaCha20Poly1305, &raw_key).unwrap();
                let mut buf = Vec::with_capacity(128);
                let mut accepted = 0u64;
                let mut acc = 0u64;

                for i in 0..my_iters {
                    let key = if (i & 1) == 0 { &aes_key } else { &chacha_key };
                    let (src_dir, dst_dir) = if (i & 2) == 0 {
                        (Direction::ClientToServer, Direction::ServerToClient)
                    } else {
                        (Direction::ServerToClient, Direction::ClientToServer)
                    };
                    let hdr = PacketHeader::new(
                        PacketKind::Data,
                        0,
                        0x1337_C0DE,
                        (i as u32) + 1,
                        1,
                        1,
                        0,
                    );
                    seal_into(key, 0, src_dir, &hdr, b"reflect-probe", &mut buf).unwrap();
                    if open_in_place(key, 0, dst_dir, &mut buf).is_ok() {
                        accepted += 1;
                    } else {
                        acc = acc.wrapping_add(1);
                    }
                }
                (accepted, black_box(acc))
            }));
        }
        let mut a = 0u64;
        let mut c = 0u64;
        for h in handles {
            let (ha, hc) = h.join().expect("attack 2 worker panicked");
            a += ha;
            c ^= hc;
        }
        (a, c)
    });
    assert_eq!(a2_accepted, 0, "Cross-direction reflection attack accepted!");

    // Attack 3: 50,000 Cross-Epoch Old-Key Replay Attacks after Ratchet (0 -> 1 -> 2)
    let a3_total: u64 = 50_000;
    let mut srv_crypto_a3 = ServerCryptoState::new(4096).expect("server crypto");
    let (cli_hs_a3, ch_a3) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
    let (sh_a3, _) = srv_crypto_a3.handle_client_hello_1rtt(&ch_a3).unwrap();
    let (keys_e0, _ticket_a3, _) = cli_hs_a3.finish(&sh_a3).unwrap();
    let keys_e1 = keys_e0.ratchet_next_epoch().expect("ratchet 0->1");
    let keys_e2 = keys_e1.ratchet_next_epoch().expect("ratchet 1->2");

    let mut a3_accepted = 0u64;
    let mut a3_chk = 0u64;
    let mut a3_buf = Vec::with_capacity(128);
    for i in 0..a3_total {
        let hdr = PacketHeader::new(
            PacketKind::Data,
            FLAG_PRIORITY_HIGH,
            keys_e0.conn_id,
            (i as u32) + 1,
            1,
            2,
            0,
        );
        seal_into(
            keys_e0.key_for(Direction::ClientToServer),
            0,
            Direction::ClientToServer,
            &hdr,
            b"epoch-0-secret-token",
            &mut a3_buf,
        )
        .unwrap();

        let (target_keys, target_epoch) = match i & 3 {
            0 => (&keys_e1, 1u32),
            1 => (&keys_e2, 2u32),
            2 => (&keys_e1, 0u32), // Wrong epoch + ratcheted key
            _ => (&keys_e0, 1u32), // Old key + bumped epoch nonce
        };
        if open_in_place(
            target_keys.key_for(Direction::ClientToServer),
            target_epoch,
            Direction::ClientToServer,
            &mut a3_buf,
        )
        .is_ok()
        {
            a3_accepted += 1;
        } else {
            a3_chk = a3_chk.wrapping_add(1);
        }
    }
    assert_eq!(a3_accepted, 0, "Cross-epoch old-key replay accepted!");

    // Attack 4: 50,000 0-RTT Replay Storm & Ticket Forgery / Evicted-Key Attacks
    let a4_total: u64 = 50_000;
    let mut srv_crypto_a4 = ServerCryptoState::new(100_000).expect("server crypto a4");
    let (cli_hs_a4, ch_a4) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
    let (sh_a4, _) = srv_crypto_a4.handle_client_hello_1rtt(&ch_a4).unwrap();
    let (_sess_a4, valid_ticket, _) = cli_hs_a4.finish(&sh_a4).unwrap();

    // Perform 1 legitimate 0-RTT resumption
    let (_cli0, valid_ch0_wire) =
        ClientHandshake0Rtt::initiate(&valid_ticket, b"early-agent-call").unwrap();
    let (_sess0, early_pt, _builder) = srv_crypto_a4
        .handle_client_hello_0rtt(&valid_ch0_wire)
        .expect("first 0-RTT must succeed");
    assert_eq!(early_pt.as_deref(), Some(b"early-agent-call".as_slice()));

    // Issue a second ticket from a rogue ServerCryptoState (wrong ticket AEAD key)
    let mut rogue_srv = ServerCryptoState::new(1024).unwrap();
    let (cli_rogue, ch_rogue) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
    let (sh_rogue, _) = rogue_srv.handle_client_hello_1rtt(&ch_rogue).unwrap();
    let (_s_rogue, rogue_ticket, _) = cli_rogue.finish(&sh_rogue).unwrap();
    let (_c_rogue0, rogue_ch0_wire) =
        ClientHandshake0Rtt::initiate(&rogue_ticket, b"forged-ticket").unwrap();

    // Also build a 0-RTT handshake whose ticket key gets evicted after double rotation on a separate server
    let mut rot_srv = ServerCryptoState::new(1024).unwrap();
    let (cli_rot, ch_rot) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
    let (sh_rot, _) = rot_srv.handle_client_hello_1rtt(&ch_rot).unwrap();
    let (_s_rot, expired_key_ticket, _) = cli_rot.finish(&sh_rot).unwrap();
    rot_srv.rotate_ticket_key().unwrap();
    rot_srv.rotate_ticket_key().unwrap(); // Evicts original ticket key completely!
    let (_c_rot0, evicted_ch0_wire) =
        ClientHandshake0Rtt::initiate(&expired_key_ticket, b"evicted-key").unwrap();

    let mut a4_replays_accepted = 0u64;
    let mut a4_forgeries = 0u64;
    let mut a4_chk = 0u64;
    let mut rng_a4 = SUITE_SEED ^ 0x5454_5454_5454_5454;

    // 4a. 20,000 exact 0-RTT replays -> MUST fail with CryptoError::ReplayRejected
    for _ in 0..20_000 {
        match srv_crypto_a4.handle_client_hello_0rtt(black_box(&valid_ch0_wire)) {
            Ok(_) => a4_replays_accepted += 1,
            Err(CryptoError::ReplayRejected(_)) => a4_chk = a4_chk.wrapping_add(1),
            Err(_) => a4_chk = a4_chk.wrapping_add(2),
        }
    }
    assert_eq!(srv_crypto_a4.total_rejected_replays(), 20_000);

    // 4b. 15,000 mutated ticket attacks
    let mut mut_buf = valid_ch0_wire.clone();
    for _ in 0..15_000 {
        let r = xorshift64(&mut rng_a4);
        mut_buf.clear();
        mut_buf.extend_from_slice(&valid_ch0_wire);
        // Mutate client_nonce (so it doesn't just hit ReplayGuard) AND mutate ticket bytes
        mut_buf[9] ^= ((r & 0xFF) as u8) | 1;
        mut_buf[10] ^= ((r >> 8) as u8) | 1;
        let ticket_off = 4 + 1 + 4 + 16 + 32 + 2;
        let t_idx = ticket_off + ((r >> 16) as usize % 80);
        mut_buf[t_idx] ^= 1u8 << ((r >> 24) & 7);
        if srv_crypto_a4
            .handle_client_hello_0rtt(black_box(&mut_buf))
            .is_ok()
        {
            a4_forgeries += 1;
        } else {
            a4_chk = a4_chk.wrapping_add(1);
        }
    }

    // 4c. 10,000 mutated early-data / AAD / truncated 0-RTT datagrams
    for i in 0..10_000 {
        let r = xorshift64(&mut rng_a4);
        mut_buf.clear();
        mut_buf.extend_from_slice(&valid_ch0_wire);
        if (i & 1) == 0 {
            // Mutate early-data ciphertext / tag (and fresh nonce)
            let last = mut_buf.len() - 1;
            let idx = last - ((r as usize) % 20).min(last);
            mut_buf[idx] ^= 1u8 << ((r >> 8) & 7);
            mut_buf[11] ^= ((r >> 16) as u8) | 1;
        } else {
            let new_len = (r as usize) % mut_buf.len();
            mut_buf.truncate(new_len);
        }
        if srv_crypto_a4
            .handle_client_hello_0rtt(black_box(&mut_buf))
            .is_ok()
        {
            a4_forgeries += 1;
        } else {
            a4_chk = a4_chk.wrapping_add(1);
        }
    }

    // 4d. 5,000 rogue-server ticket & evicted-rotated-key ticket attacks
    for i in 0..5_000 {
        let accepted = if (i & 1) == 0 {
            srv_crypto_a4
                .handle_client_hello_0rtt(black_box(&rogue_ch0_wire))
                .is_ok()
        } else {
            rot_srv
                .handle_client_hello_0rtt(black_box(&evicted_ch0_wire))
                .is_ok()
        };
        if accepted {
            a4_forgeries += 1;
        } else {
            a4_chk = a4_chk.wrapping_add(1);
        }
    }
    assert_eq!(a4_replays_accepted, 0, "0-RTT replay accepted!");
    assert_eq!(a4_forgeries, 0, "0-RTT ticket forgery accepted!");

    // Attack 5: 150,000 Malformed Handshake & AI/Socket/FEC Bomb Fuzz (0 panics, 0 OOMs)
    let a5_total: u64 = 150_000;
    let (a5_panics, a5_forgeries, a5_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(a5_total, num_cores, tid);
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x5555_5555_5555_5555)
                    ^ ((tid as u64 + 1).wrapping_mul(0x94D0_49BB_1331_11EB));
                let mut srv = ServerCryptoState::new(1024).unwrap();
                let mut buf = Vec::with_capacity(CLIENT_HELLO_WIRE_LEN + 16);
                let mut panics = 0u64;
                let mut forgeries = 0u64;
                let mut acc = 0u64;

                for i in 0..my_iters {
                    let r = xorshift64(&mut rng);
                    let bucket = i % 6;
                    let res = catch_unwind(AssertUnwindSafe(|| match bucket {
                        0 => {
                            // Malformed 1-RTT PQ ClientHello (bad magic/version/len/corrupt ML-KEM EK)
                            buf.clear();
                            if (r & 15) == 0 {
                                // Exact 1241B length with valid magic but invalid X25519 / ML-KEM-768 keys
                                buf.extend_from_slice(b"WSTP");
                                buf.push((PROTOCOL_VERSION << 4) | 0);
                                buf.resize(CLIENT_HELLO_WIRE_LEN, 0xFF);
                                if (r & 16) == 0 {
                                    // Low-order all-zero X25519 public key (RFC 7748 reject)
                                    buf[25..57].fill(0x00);
                                }
                            } else {
                                let len = (r as usize) % 256;
                                buf.resize(len, 0);
                                for b in &mut buf {
                                    *b = (xorshift64(&mut rng) & 0xFF) as u8;
                                }
                            }
                            srv.handle_client_hello_1rtt(&buf).is_ok()
                        }
                        1 => {
                            // Malformed 0-RTT ClientHello0Rtt
                            buf.clear();
                            let len = (r as usize) % 200;
                            buf.resize(len, 0);
                            for b in &mut buf {
                                *b = (xorshift64(&mut rng) & 0xFF) as u8;
                            }
                            if len >= 4 && (r & 3) == 0 {
                                buf[0..4].copy_from_slice(b"WSP0");
                            }
                            srv.handle_client_hello_0rtt(&buf).is_ok()
                        }
                        2 => {
                            // AiTokenFrame bombs: 2 GiB varint length bomb, invalid UTF-8, overlong varint, bad tag/finish
                            buf.clear();
                            match (r >> 4) & 7 {
                                0 => {
                                    // 2 GiB payload length bomb (must fail BEFORE allocation!)
                                    buf.extend_from_slice(&[0xA0, 0x01, 0x01, 0x01]);
                                    encode_uleb128_vec(2_147_483_648u64, &mut buf);
                                }
                                1 => {
                                    // u64::MAX payload length bomb
                                    buf.extend_from_slice(&[0xA0, 0x01, 0x01, 0x01]);
                                    encode_uleb128_vec(u64::MAX, &mut buf);
                                }
                                2 => {
                                    // Invalid UTF-8 bytes
                                    buf.extend_from_slice(&[0xA0, 0x01, 0x01, 0x01, 0x03, 0xFF, 0xFE, 0x80]);
                                }
                                3 => {
                                    // Bad magic nibble
                                    buf.extend_from_slice(&[0xD0 | ((r & 0x0F) as u8), 0x01, 0x01, 0x01, 0x00]);
                                }
                                4 => {
                                    // Invalid FinishReason (6 or 7)
                                    buf.extend_from_slice(&[0xA6 | ((r & 1) as u8), 0x01, 0x01, 0x01, 0x00]);
                                }
                                5 => {
                                    // Non-minimal overlong varint
                                    buf.extend_from_slice(&[0xA0, 0x80, 0x00, 0x01, 0x01, 0x00]);
                                }
                                6 => {
                                    // > MAX_AI_PAYLOAD_BYTES + 1
                                    buf.extend_from_slice(&[0xA0, 0x01, 0x01, 0x01]);
                                    encode_uleb128_vec((MAX_AI_PAYLOAD_BYTES + 1) as u64, &mut buf);
                                }
                                _ => {
                                    // Truncated logprob
                                    buf.extend_from_slice(&[0xA8, 0x01, 0x01, 0x01, 0x7F]);
                                }
                            }
                            AiTokenFrame::decode(&buf).is_ok()
                        }
                        3 => {
                            // AgentRpcFrame bombs: 2 GiB tool_name / payload bombs, invalid UTF-8, reserved bits
                            buf.clear();
                            match (r >> 4) & 3 {
                                0 => {
                                    // Oversized tool_name (> MAX_TOOL_NAME_BYTES)
                                    buf.extend_from_slice(&[0xB0, 0x01]);
                                    encode_uleb128_vec((MAX_TOOL_NAME_BYTES + 1) as u64, &mut buf);
                                }
                                1 => {
                                    // 2 GiB payload bomb
                                    buf.extend_from_slice(&[0xB0, 0x01, 0x01, b't']);
                                    encode_uleb128_vec(2_147_483_648u64, &mut buf);
                                }
                                2 => {
                                    // Invalid UTF-8 tool name
                                    buf.extend_from_slice(&[0xB0, 0x01, 0x02, 0xC0, 0xAF, 0x00]);
                                }
                                _ => {
                                    // Reserved tag bits 2..=3 non-zero
                                    buf.extend_from_slice(&[0xB4 | ((r & 0x0B) as u8), 0x01, 0x00, 0x00]);
                                }
                            }
                            AgentRpcFrame::decode(&buf).is_ok()
                        }
                        4 => {
                            // SocketRecord bombs: invalid lane, 2 GiB payload bomb, bad magic, truncated
                            buf.clear();
                            match (r >> 4) & 3 {
                                0 => {
                                    // Invalid lane 4..=15
                                    let bad_lane = 4u8 + ((r & 11) as u8);
                                    buf.extend_from_slice(&[0xC0 | bad_lane, 0x00, 0x01, 0x00]);
                                }
                                1 => {
                                    // 2 GiB payload bomb
                                    buf.extend_from_slice(&[0xC1, 0x00, 0x05]);
                                    encode_uleb128_vec(2_147_483_648u64, &mut buf);
                                }
                                2 => {
                                    // Bad magic nibble
                                    buf.extend_from_slice(&[0xE1, 0x00, 0x01, 0x00]);
                                }
                                _ => {
                                    // Truncated channel_id
                                    buf.extend_from_slice(&[0xC1, 0x00]);
                                }
                            }
                            SocketRecord::decode(&buf).is_ok()
                        }
                        _ => {
                            // CauchyFecDecoder adversarial/invalid/singular params
                            match (r >> 4) % 6 {
                                0 => CauchyFecDecoder::decode_block(0, 2, &[], &[]).is_ok(),
                                1 => CauchyFecDecoder::decode_block(65, 2, &[], &[]).is_ok(),
                                2 => CauchyFecDecoder::decode_block(8, 33, &[], &[]).is_ok(),
                                3 => {
                                    // Out-of-range shard index
                                    CauchyFecDecoder::decode_block(4, 2, &[(9, vec![1, 2])], &[])
                                        .is_ok()
                                }
                                4 => {
                                    // Mismatched repair data length vs max_shard_len
                                    let bad_rep = RepairShard {
                                        block_id: 1,
                                        k: 4,
                                        r: 2,
                                        repair_idx: 0,
                                        max_shard_len: 100,
                                        data: vec![0u8; 5],
                                    };
                                    CauchyFecDecoder::decode_block(4, 2, &[], &[bad_rep]).is_ok()
                                }
                                _ => {
                                    // Corrupted repair payload decoding to invalid orig_len > coded_len
                                    let bad_rep = RepairShard {
                                        block_id: 1,
                                        k: 1,
                                        r: 1,
                                        repair_idx: 0,
                                        max_shard_len: 4,
                                        data: vec![0xFF, 0xFF, 0xAA, 0xBB, 0xCC, 0xDD],
                                    };
                                    CauchyFecDecoder::decode_block(1, 1, &[], &[bad_rep]).is_ok()
                                }
                            }
                        }
                    }));

                    match res {
                        Ok(true) => forgeries += 1,
                        Ok(false) => acc = acc.wrapping_add(1),
                        Err(_) => panics += 1,
                    }
                }
                (panics, forgeries, black_box(acc))
            }));
        }
        let mut p = 0u64;
        let mut f = 0u64;
        let mut c = 0u64;
        for h in handles {
            let (hp, hf, hc) = h.join().expect("attack 5 worker panicked");
            p += hp;
            f += hf;
            c ^= hc;
        }
        (p, f, c)
    });
    assert_eq!(a5_panics, 0, "Malformed handshake/codec/FEC bomb panicked!");
    assert_eq!(a5_forgeries, 0, "Malformed handshake/codec/FEC bomb was accepted!");

    // Attack 6: 100,000 wsp-sec (ct_eq, ReplayGuard, ScopeGuard) checks
    let a6_total: u64 = 100_000;
    let (a6_bypasses, a6_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(a6_total, num_cores, tid);
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x5656_5656_5656_5656)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let scope_guard =
                    ScopeGuard::try_new(["ai:tokens:read", "tools:workspace:*"]).expect("valid guard");
                let mut replay_guard = ReplayGuard::new(64);
                let mut bypasses = 0u64;
                let mut acc = 0u64;
                let mut a_buf = [0u8; 32];
                let mut b_buf = [0u8; 32];

                // Verify fail-closed ReplayGuard capacity flood protection on thread 0
                if tid == 0 {
                    let mut cap_guard = ReplayGuard::new(4);
                    for k in 0..4 {
                        cap_guard
                            .check_and_insert(&format!("flood-{k}"), 50_000, 10_000)
                            .expect("within capacity");
                    }
                    assert_eq!(
                        cap_guard.check_and_insert("flood-4", 50_000, 10_000),
                        Err(ReplayError::CapacityExceeded { max_entries: 4 })
                    );
                }

                const SMUGGLED_SCOPES: [&str; 10] = [
                    "",
                    "ai:tokens:read ",
                    "ai:tokens:read\n",
                    "ai:tokens:read\0",
                    "tools:..:admin",
                    "tools:*:read",
                    "tools:work*space:read",
                    "tools::read",
                    ":tools:read",
                    "tools:workspace_evil:read",
                ];

                for i in 0..my_iters {
                    let r = xorshift64(&mut rng);
                    match i % 3 {
                        0 => {
                            // Constant-time equality checks (equal, 1-bit diff, length diff)
                            for k in 0..4 {
                                let w = xorshift64(&mut rng).to_le_bytes();
                                a_buf[k * 8..(k + 1) * 8].copy_from_slice(&w);
                            }
                            b_buf.copy_from_slice(&a_buf);
                            if !ct_eq(&a_buf, &b_buf) {
                                bypasses += 1;
                            }
                            let bit_idx = (r as usize) & 31;
                            b_buf[bit_idx] ^= 1u8 << ((r >> 5) & 7);
                            if ct_eq(&a_buf, &b_buf) {
                                bypasses += 1;
                            }
                            if ct_eq(&a_buf, &a_buf[..31]) {
                                bypasses += 1;
                            }
                            acc = acc.wrapping_add(1);
                        }
                        1 => {
                            // ScopeGuard smuggling & wildcard boundary checks
                            let bad = SMUGGLED_SCOPES[(r as usize) % SMUGGLED_SCOPES.len()];
                            if scope_guard.require(bad).is_ok() {
                                bypasses += 1;
                            }
                            if !matches!(
                                scope_guard.require("tools:*"),
                                Err(ScopeError::WildcardRequiredScope(_))
                            ) {
                                bypasses += 1;
                            }
                            if scope_guard.require("tools:workspace:read").is_err() {
                                bypasses += 1;
                            }
                            if scope_guard.require("tools:workspace").is_ok() {
                                bypasses += 1;
                            }
                            acc = acc.wrapping_add(1);
                        }
                        _ => {
                            // ReplayGuard fail-closed duplicate, expired, control-char, and cap checks
                            if (i & 127) == 2 {
                                replay_guard.clear();
                            }
                            let jti_idx = i % 32;
                            let jti = format!("jti-{jti_idx}");
                            let now_ms = 10_000u64;
                            let exp_ms = 20_000u64;
                            if replay_guard.contains_active(&jti, now_ms) {
                                if !matches!(
                                    replay_guard.check_and_insert(&jti, exp_ms, now_ms),
                                    Err(ReplayError::ReplayDetected)
                                ) {
                                    bypasses += 1;
                                }
                            } else if replay_guard.len() < 64 {
                                let _ = replay_guard.check_and_insert(&jti, exp_ms, now_ms);
                            }
                            // Expired & whitespace-smuggled JTIs MUST always fail closed
                            if replay_guard.check_and_insert("expired-jti", 9_999, now_ms).is_ok() {
                                bypasses += 1;
                            }
                            if replay_guard.check_and_insert("bad jti\0", exp_ms, now_ms).is_ok() {
                                bypasses += 1;
                            }
                            acc = acc.wrapping_add(1);
                        }
                    }
                }
                (bypasses, black_box(acc))
            }));
        }
        let mut b = 0u64;
        let mut c = 0u64;
        for h in handles {
            let (hb, hc) = h.join().expect("attack 6 worker panicked");
            b += hb;
            c ^= hc;
        }
        (b, c)
    });
    assert_eq!(a6_bypasses, 0, "wsp-sec ct_eq/ReplayGuard/ScopeGuard bypass!");

    let total_attacks = a1_total + a2_total + a3_total + a4_total + a5_total + a6_total;
    let total_panics = a1_panics + a5_panics;
    let total_forgeries = a1_forgeries + a2_accepted + a4_forgeries + a5_forgeries;
    let total_replays = a3_accepted + a4_replays_accepted;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (total_attacks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(a1_chk ^ a2_chk ^ a3_chk ^ a4_chk ^ a5_chk ^ a6_chk);

    let metrics = SecurityFortressMetrics {
        total_attack_checks: total_attacks,
        aead_tamper_fuzz_checks: a1_total,
        cross_direction_reflection_checks: a2_total,
        cross_epoch_replay_checks: a3_total,
        zero_rtt_replay_and_ticket_checks: a4_total,
        malformed_handshake_and_codec_bomb_checks: a5_total,
        wsp_sec_ct_and_scope_checks: a6_total,
        panics: total_panics,
        forgeries: total_forgeries,
        replays_accepted: total_replays,
        bypasses: a6_bypasses,
    };

    let summary = StageSummary {
        stage: 5,
        name: "Comprehensive Cryptographic & Protocol Security Fortress".to_string(),
        checks: total_attacks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} real attacks (AEAD tamper/fuzz, reflection, cross-epoch ratchet replay, 0-RTT replay storm & forged/evicted tickets, handshake/AI/FEC bombs, wsp-sec) -> 0 panics, 0 forgeries, 0 replays, 0 bypasses",
            total_attacks
        ),
    };
    (summary, metrics, combined_chk)
}

// ============================================================================
// Stage 6: Live End-to-End UDP AI Token Streaming & Agent Socket Benchmark
// ============================================================================

fn build_live_ai_and_agent_workload(
    num_tokens: usize,
    num_rpcs: usize,
) -> (Vec<Vec<u8>>, usize, usize) {
    const TOKENS: &[(&str, u32)] = &[
        ("The", 791),
        (" post", 1775),
        ("-quantum", 31204),
        (" UDP", 20491),
        (" transport", 6815),
        (" streams", 12194),
        (" LLM", 445),
        (" tokens", 11460),
        (" and", 323),
        (" agent", 9431),
        (" RPCs", 18821),
        (" with", 449),
        (" Cauchy", 38102),
        (" FEC", 29104),
        (" and", 323),
        (" zero", 7317),
        (" head", 2010),
        ("-of", 1204),
        ("-line", 5221),
        (" blocking", 16021),
        (".\n", 627),
        ("pub", 482),
        (" async", 6099),
        (" fn", 1689),
        (" stream", 5148),
        ("()", 368),
        (" ->", 1485),
        (" Result", 3145),
        ("<()>", 8112),
        (" {\n", 341),
        ("   ", 256),
        (" Ok(())\n}\n", 8635),
    ];

    const TOOLS: &[(&str, &str)] = &[
        ("workspace.read_file", "{\"path\":\"src/ai_stream.rs\",\"lines\":[1,120]}"),
        ("code.search", "{\"query\":\"CauchyFecEncoder\",\"limit\":10}"),
        ("vector.search", "{\"index\":\"docs_v2\",\"top_k\":5}"),
        ("sql.query", "{\"table\":\"metrics\",\"window\":\"5m\"}"),
    ];

    let mut messages = Vec::with_capacity(num_tokens + num_rpcs);
    let mut app_bytes = 0usize;
    let mut sse_equiv_bytes = 0usize;

    let mut tok_buf = Vec::with_capacity(32);
    let mut rec_buf = Vec::with_capacity(64);
    let mut rpc_idx = 0usize;

    for i in 0..num_tokens {
        let (text, token_id) = TOKENS[i % TOKENS.len()];
        let finish = if i + 1 == num_tokens {
            FinishReason::Stop
        } else {
            FinishReason::None
        };
        let tok = AiTokenFrame {
            stream_id: 1,
            seq: i as u32,
            token_id,
            logprob_q16: 0,
            finish,
            delta_utf8: text.as_bytes().to_vec(),
        };
        sse_equiv_bytes += tok.encode_sse_json_equivalent().len();

        tok_buf.clear();
        tok.encode_into(&mut tok_buf);
        let rec = SocketRecord {
            lane: AiLane::TokenStream,
            channel_id: 1,
            payload: tok_buf.clone(),
        };
        rec_buf.clear();
        rec.encode_into(&mut rec_buf);
        app_bytes += rec_buf.len();
        messages.push(rec_buf.clone());

        // Interleave Agent Tool-Call RPCs evenly across the live stream
        if rpc_idx < num_rpcs && ((i + 1) % (num_tokens / num_rpcs.max(1)).max(1) == 0) {
            let (tool_name, args_json) = TOOLS[rpc_idx % TOOLS.len()];
            let rpc = AgentRpcFrame {
                op_id: 10_000 + rpc_idx as u64,
                is_response: (rpc_idx & 1) == 1,
                is_error: false,
                tool_name: tool_name.to_string(),
                payload: args_json.as_bytes().to_vec(),
            };
            let sse_rpc = format!(
                "data: {{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"tools/call\",\"params\":{{\"name\":\"{}\",\"arguments\":{}}}}}\n\n",
                rpc.op_id, tool_name, args_json
            );
            sse_equiv_bytes += sse_rpc.len();

            tok_buf.clear();
            rpc.encode_into(&mut tok_buf);
            let rpc_rec = SocketRecord {
                lane: AiLane::AgentRpc,
                channel_id: 2,
                payload: tok_buf.clone(),
            };
            rec_buf.clear();
            rpc_rec.encode_into(&mut rec_buf);
            app_bytes += rec_buf.len();
            messages.push(rec_buf.clone());
            rpc_idx += 1;
        }
    }

    while rpc_idx < num_rpcs {
        let (tool_name, args_json) = TOOLS[rpc_idx % TOOLS.len()];
        let rpc = AgentRpcFrame {
            op_id: 10_000 + rpc_idx as u64,
            is_response: (rpc_idx & 1) == 1,
            is_error: false,
            tool_name: tool_name.to_string(),
            payload: args_json.as_bytes().to_vec(),
        };
        let sse_rpc = format!(
            "data: {{\"jsonrpc\":\"2.0\",\"id\":{},\"method\":\"tools/call\",\"params\":{{\"name\":\"{}\",\"arguments\":{}}}}}\n\n",
            rpc.op_id, tool_name, args_json
        );
        sse_equiv_bytes += sse_rpc.len();

        tok_buf.clear();
        rpc.encode_into(&mut tok_buf);
        let rpc_rec = SocketRecord {
            lane: AiLane::AgentRpc,
            channel_id: 2,
            payload: tok_buf.clone(),
        };
        rec_buf.clear();
        rpc_rec.encode_into(&mut rec_buf);
        app_bytes += rec_buf.len();
        messages.push(rec_buf.clone());
        rpc_idx += 1;
    }

    (messages, app_bytes, sse_equiv_bytes)
}

async fn run_live_wan_scenario(
    scenario_name: &str,
    impairment: ImpairmentConfig,
    fec_enabled: bool,
    fec_initial_loss_hint: f64,
) -> LiveWanAiMetrics {
    let num_tokens = 500usize;
    let num_rpcs = 20usize;
    let (messages, app_bytes, sse_equiv_bytes) =
        build_live_ai_and_agent_workload(num_tokens, num_rpcs);
    let total_msgs = messages.len();
    assert_eq!(total_msgs, num_tokens + num_rpcs);
    let split_idx = total_msgs / 2;

    let mut cfg = WspTpConfig::default();
    cfg.server_mode = ServerMode::Sink;
    cfg.fec_enabled = fec_enabled;
    cfg.adaptive_fec = true;
    cfg.fec_k = 8;
    cfg.fec_r_max = 4;
    cfg.fec_initial_loss_hint = fec_initial_loss_hint;
    cfg.coalescing = true;
    cfg.handshake_timeout_ms = 10_000;
    cfg.op_timeout_ms = 20_000;

    let server = WspTpServer::bind_with_mode(
        "127.0.0.1:0".parse().unwrap(),
        cfg.clone(),
        ServerMode::Sink,
    )
    .await
    .expect("bind WspTpServer");
    let proxy = UdpImpairmentProxy::start(server.local_addr(), impairment)
        .await
        .expect("start UdpImpairmentProxy");

    let mut client = WspTpClient::connect(proxy.local_addr(), cfg)
        .await
        .expect("WspTpClient 1-RTT PQ connect");
    let diag = client.diagnostics();
    assert!(diag.pq_kem.contains("ML-KEM-768"));

    let hs_proxy_stats = proxy.stats();
    let hs_wire_bytes = hs_proxy_stats.c2s_bytes + hs_proxy_stats.s2c_bytes;
    proxy.reset_stats();

    // First half of AI tokens + Agent RPCs
    let mut all_lat_us = client
        .send_batch_and_await_acks(&messages[..split_idx])
        .await
        .expect("first half AI stream");

    // Live mid-stream zero-downtime UDP connection migration
    let old_local = client.local_addr().expect("old local addr");
    let new_local = client
        .migrate_local_socket()
        .await
        .expect("live mid-stream connection migration");
    assert_ne!(old_local, new_local);

    // Live forward-secret epoch key rotation (epoch 0 -> epoch 1)
    let new_epoch = client.rekey().await.expect("live epoch key rotation");
    assert_eq!(new_epoch, 1);

    // Second half of AI tokens + Agent RPCs under migrated socket + epoch 1 keys
    let second_lat_us = client
        .send_batch_and_await_acks(&messages[split_idx..])
        .await
        .expect("second half AI stream");
    all_lat_us.extend(second_lat_us);
    assert_eq!(all_lat_us.len(), total_msgs);

    let stream_proxy_stats = proxy.stats();
    let cli_stats = client.stats();
    let srv_stats = server.stats();

    client.close().await;
    proxy.shutdown().await;
    server.shutdown().await;

    assert!(
        srv_stats.messages_received >= total_msgs as u64,
        "{scenario_name}: expected >= {total_msgs} messages received, got {}",
        srv_stats.messages_received
    );
    assert!(
        srv_stats.migrations_completed >= 1,
        "{scenario_name}: expected live migration >= 1"
    );
    assert!(
        srv_stats.key_rotations >= 1,
        "{scenario_name}: expected live key rotation >= 1"
    );

    let stream_wire_bytes = stream_proxy_stats.c2s_bytes + stream_proxy_stats.s2c_bytes;
    let total_wire_bytes = stream_wire_bytes + hs_wire_bytes;
    let stream_reduction_pct =
        ((sse_equiv_bytes as f64 - stream_wire_bytes as f64) / (sse_equiv_bytes as f64)) * 100.0;
    let total_reduction_pct =
        ((sse_equiv_bytes as f64 - total_wire_bytes as f64) / (sse_equiv_bytes as f64)) * 100.0;

    let min_expected_reduction = if impairment.loss_rate > 0.0 {
        75.0
    } else {
        85.0
    };
    assert!(
        stream_reduction_pct > min_expected_reduction,
        "{scenario_name}: expected >{min_expected_reduction:.0}% live UDP wire reduction vs SSE JSON, got {:.2}% ({}B vs {}B)",
        stream_reduction_pct,
        stream_wire_bytes,
        sse_equiv_bytes
    );

    let mut lat_ms: Vec<f64> = all_lat_us.iter().map(|&u| (u as f64) / 1000.0).collect();
    lat_ms.sort_by(|a, b| a.total_cmp(b));

    LiveWanAiMetrics {
        scenario: scenario_name.to_string(),
        rtt_ms_emulated: impairment.one_way_delay_ms * 2,
        loss_rate_emulated: impairment.loss_rate,
        fec_enabled,
        tokens_sent: num_tokens,
        agent_rpcs_sent: num_rpcs,
        messages_confirmed: srv_stats.messages_received,
        sse_equivalent_bytes: sse_equiv_bytes,
        wsp_app_payload_bytes: app_bytes,
        wsp_stream_udp_wire_bytes: stream_wire_bytes,
        wsp_total_udp_wire_bytes_with_pq_hs: total_wire_bytes,
        stream_wire_reduction_vs_sse_pct: stream_reduction_pct,
        total_wire_reduction_vs_sse_pct: total_reduction_pct,
        p50_ms: percentile(&lat_ms, 0.50),
        p95_ms: percentile(&lat_ms, 0.95),
        p99_ms: percentile(&lat_ms, 0.99),
        dropped_packets: stream_proxy_stats.dropped_packets,
        fec_recovered: srv_stats.fec_packets_recovered.max(cli_stats.fec_recovered),
        arq_retransmits: cli_stats.arq_retransmits,
        migrations_completed: srv_stats.migrations_completed,
        key_rotations_completed: srv_stats.key_rotations,
        final_epoch: new_epoch,
        pq_kem: diag.pq_kem,
    }
}

// ============================================================================
// Main 32-Core 30+ Billion Check Suite Entrypoint
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn billion_transport_and_ai_verification_suite() {
    let suite_t0 = Instant::now();
    let num_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);

    // Stage 1: 12.24B+ GF(256) Galois-Field & Vector Kernel + 10,000 Cauchy MDS Blocks
    let (s1, chk1) = run_stage1_gf256_and_cauchy(num_cores);

    // Stage 2: 10.20B+ 12B Header, 256-Bit SACK & wsp-varint Canonical Checks
    let (s2, chk2) = run_stage2_header_sack_varint(num_cores);

    // Stage 3: 6.01B+ GDVC Mathematical Conditioning & Adaptive FEC Equation Checks
    let (s3, chk3) = run_stage3_gdvc_and_afec(num_cores);

    // Stage 4: 3.10B+ AI Token, Agent RPC & Universal Socket Codec Checks + SSE Bench
    let (s4, chk4, sse_bench_wsp_bytes, sse_bench_sse_bytes, ai_wire_reduction_pct) =
        run_stage4_ai_codec_and_sse_bench(num_cores);

    // Stage 5: 500,000+ Security & Vulnerability Fortress
    let (s5, sec_metrics, chk5) = run_stage5_security_fortress(num_cores);

    // Stage 6: Live End-to-End UDP AI Token Streaming & Agent Socket Benchmark
    let s6_t0 = Instant::now();
    let clean_wan = run_live_wan_scenario(
        "p1_clean_wan_30ms_0pct",
        ImpairmentConfig {
            one_way_delay_ms: 15,
            jitter_ms: 0,
            loss_rate: 0.0,
            burst_loss_prob: 0.0,
            seed: 0xA157_0001,
        },
        true,
        0.0,
    )
    .await;

    let lossy_wan = run_live_wan_scenario(
        "p3_lossy_mobile_wan_100ms_3pct",
        ImpairmentConfig {
            one_way_delay_ms: 50,
            jitter_ms: 4,
            loss_rate: 0.03,
            burst_loss_prob: 0.05,
            seed: 0xA157_0003,
        },
        true,
        0.03,
    )
    .await;

    let s6_elapsed_ms = s6_t0.elapsed().as_secs_f64() * 1000.0;
    let s6_checks = (clean_wan.tokens_sent + clean_wan.agent_rpcs_sent) as u64
        + (lossy_wan.tokens_sent + lossy_wan.agent_rpcs_sent) as u64
        + clean_wan.migrations_completed
        + clean_wan.key_rotations_completed
        + lossy_wan.migrations_completed
        + lossy_wan.key_rotations_completed;
    let s6 = StageSummary {
        stage: 6,
        name: "Live UDP AI Token Streaming & Agent Socket (Clean + 3% Lossy WAN)".to_string(),
        checks: s6_checks,
        elapsed_ms: s6_elapsed_ms,
        checks_per_sec: (s6_checks as f64) / (s6_elapsed_ms / 1000.0),
        status: "PASS".to_string(),
        detail: format!(
            "p1(30ms,0%): {:.2}% wire savings vs SSE (p50={:.1}ms, p99={:.1}ms); p3(100ms,3% loss+FEC): {:.2}% wire savings vs SSE (p50={:.1}ms, p99={:.1}ms, fec_rec={}, mig={}, rekey={})",
            clean_wan.stream_wire_reduction_vs_sse_pct,
            clean_wan.p50_ms,
            clean_wan.p99_ms,
            lossy_wan.stream_wire_reduction_vs_sse_pct,
            lossy_wan.p50_ms,
            lossy_wan.p99_ms,
            lossy_wan.fec_recovered,
            clean_wan.migrations_completed + lossy_wan.migrations_completed,
            clean_wan.key_rotations_completed + lossy_wan.key_rotations_completed,
        ),
    };

    let stages = vec![s1, s2, s3, s4, s5, s6];
    let total_checks: u64 = stages.iter().map(|s| s.checks).sum();
    let total_elapsed_s = suite_t0.elapsed().as_secs_f64();
    let checks_per_sec = (total_checks as f64) / total_elapsed_s;
    let grand_checksum = black_box(chk1 ^ chk2 ^ chk3 ^ chk4 ^ chk5);

    assert!(
        total_checks >= 30_000_000_000,
        "Total checks must be >= 30,000,000,000, got {total_checks}"
    );
    assert_eq!(sec_metrics.panics, 0);
    assert_eq!(sec_metrics.forgeries, 0);
    assert_eq!(sec_metrics.replays_accepted, 0);
    assert_eq!(sec_metrics.bypasses, 0);
    assert!(ai_wire_reduction_pct > 90.0);

    // Print crisp executive summary table
    println!("\n==========================================================================================================");
    println!(
        " WSP-TP & AI STREAMING 30+ BILLION CHECK VERIFICATION SUITE ({} threads, {:.2}s total)",
        num_cores, total_elapsed_s
    );
    println!("==========================================================================================================");
    println!(
        "{:<6} {:<62} {:>16} {:>10} {:>14}",
        "Stage", "Name", "Real Checks", "Time (ms)", "Checks/sec"
    );
    println!("----------------------------------------------------------------------------------------------------------");
    for s in &stages {
        println!(
            "{:<6} {:<62} {:>16} {:>10.1} {:>14.2e}",
            s.stage, s.name, s.checks, s.elapsed_ms, s.checks_per_sec
        );
    }
    println!("----------------------------------------------------------------------------------------------------------");
    println!(
        "TOTAL: {} real checks in {:.2}s ({:.3} B checks/sec) | panics=0 | forgeries=0 | replays=0 | checksum=0x{:016x}",
        total_checks,
        total_elapsed_s,
        checks_per_sec / 1e9,
        grand_checksum
    );
    println!(
        "AI WIRE BENCH (10k tokens): {}B WSP vs {}B SSE JSON -> {:.2}% wire reduction",
        sse_bench_wsp_bytes, sse_bench_sse_bytes, ai_wire_reduction_pct
    );
    println!(
        "LIVE WAN p1 (30ms, 0%):    {}B UDP wire vs {}B SSE ({:.2}% reduction) | p50={:.1}ms p95={:.1}ms p99={:.1}ms | mig={} rekey={}",
        clean_wan.wsp_stream_udp_wire_bytes,
        clean_wan.sse_equivalent_bytes,
        clean_wan.stream_wire_reduction_vs_sse_pct,
        clean_wan.p50_ms,
        clean_wan.p95_ms,
        clean_wan.p99_ms,
        clean_wan.migrations_completed,
        clean_wan.key_rotations_completed,
    );
    println!(
        "LIVE WAN p3 (100ms, 3%):   {}B UDP wire vs {}B SSE ({:.2}% reduction) | p50={:.1}ms p95={:.1}ms p99={:.1}ms | fec_rec={} mig={} rekey={}",
        lossy_wan.wsp_stream_udp_wire_bytes,
        lossy_wan.sse_equivalent_bytes,
        lossy_wan.stream_wire_reduction_vs_sse_pct,
        lossy_wan.p50_ms,
        lossy_wan.p95_ms,
        lossy_wan.p99_ms,
        lossy_wan.fec_recovered,
        lossy_wan.migrations_completed,
        lossy_wan.key_rotations_completed,
    );
    println!("==========================================================================================================\n");

    // Write structured JSON report to results/billion_transport_ai_report.json
    let report = json!({
        "suite": "WSP-TP 32-Core 30+ Billion Check Verification, Security Fortress & Live AI Streaming Suite",
        "threads": num_cores,
        "total_checks": total_checks,
        "elapsed_seconds": total_elapsed_s,
        "checks_per_sec": checks_per_sec,
        "grand_checksum_hex": format!("0x{:016x}", grand_checksum),
        "panics": sec_metrics.panics,
        "forgeries": sec_metrics.forgeries,
        "replays_accepted": sec_metrics.replays_accepted,
        "bypasses": sec_metrics.bypasses,
        "ai_wire_benchmark_10k_tokens": {
            "wsp_bytes": sse_bench_wsp_bytes,
            "sse_json_bytes": sse_bench_sse_bytes,
            "ai_wire_reduction_pct": ai_wire_reduction_pct
        },
        "ai_wire_reduction_pct": ai_wire_reduction_pct,
        "security_fortress": sec_metrics,
        "live_wan_ai_benchmarks": {
            "clean_wan_p1": clean_wan,
            "lossy_mobile_wan_p3": lossy_wan
        },
        "stages": stages,
        "status": "PASS"
    });

    std::fs::create_dir_all("results").expect("create results directory");
    let report_path = "results/billion_transport_ai_report.json";
    std::fs::write(
        report_path,
        serde_json::to_string_pretty(&report).expect("serialize report json"),
    )
    .expect("write billion_transport_ai_report.json");
}
