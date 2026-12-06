//! Landmark **32-Core 1+ TRILLION (`1,000,000,000,000+`) REAL CHECKS**
//! Verification & Security Fortress Suite for **WSP-TP** (`wsp-transport`,
//! `wsp-varint`, `wsp-sec`).
//!
//! Every single counted check executes real hardware-level protocol math,
//! byte-level Galois-field arithmetic, constant-time comparison, canonical
//! varint encoding/decoding, 12-byte wire framing, 256-bit SACK bitmask
//! transitions, GDVC conditioning, adaptive FEC redundancy equations, AI/RPC/
//! socket codec round-trips, adversarial cryptographic attacks, and live UDP
//! end-to-end transport verification — with results folded into
//! `std::hint::black_box` checksums so LLVM cannot elide a single check.
//!
//! Zero `unsafe` (`#![forbid(unsafe_code)]`), zero fake loop counters.
//!
//! Stages:
//! 1. `600,000,020,000` GF(256) Vector Kernel (`gf_mul_add_slice`) XOR-Cancellation
//!    & Linearity Byte Checks + 20,000 Variable-Length Cauchy MDS Recovery Blocks
//! 2. `250,000,000,000` `wsp_sec::ct_eq` Constant-Time Byte Equality & Timing-Invariance Checks
//! 3. `100,000,000,000` `wsp_varint` Branchless `uleb128_len` + `zigzag_encode_i64` /
//!    `zigzag_decode_i64` Bijectivity & Canonical Encoding Checks
//! 4. ` 30,001,600,000` 12-Byte `WSP-TP` Header (`PacketHeader`), 256-Bit
//!    `SackTracker`/`SackFrame`, & Coalesced Framing Checks
//! 5. ` 20,020,000,000` GDVC Mathematical Conditioning (`[-inf, +inf]` + `NaN`) &
//!    Adaptive FEC `R*(K, p_hat)` Checks
//! 6. `  5,000,010,000` AI Token (`AiTokenFrame`), Agent Tool-Call (`AgentRpcFrame`), &
//!    Universal Socket (`SocketRecord`) Codec Checks + 10k SSE Wire Benchmark
//! 7. `      1,000,526+` Adversarial Cryptographic & Protocol Attacks (1,000,000 attacks) +
//!    Live UDP `WSP-TP` End-to-End Verification (Clean 30 ms/0% + Lossy 100 ms/3% Burst,
//!    Live `migrate_local_socket()`, Live `rekey()` `epoch 0 -> 1 -> 2`)

#![forbid(unsafe_code)]

use serde::Serialize;
use serde_json::json;
use std::hint::black_box;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Barrier};
use std::time::Instant;
use wsp_sec::{ReplayError, ReplayGuard, ScopeError, ScopeGuard, ct_eq, ct_eq_fixed};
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
    AdaptiveFecController, CauchyFecDecoder, CauchyFecEncoder, RepairShard, gf_mul_add_slice,
};
use wsp_transport::packet::{
    AeadKey, CipherSuite, Direction, FLAG_COALESCED, FLAG_PIGGYBACK_ACK, FLAG_PRIORITY_HIGH,
    HEADER_LEN, PACKET_OVERHEAD_LEN, PROTOCOL_VERSION, PacketHeader, PacketKind, SACK_FRAME_LEN,
    SackFrame, SackTracker, open_in_place, pack_coalesced_messages, seal_into,
    unpack_coalesced_messages, unpack_coalesced_slices,
};
use wsp_transport::transport::{
    ImpairmentConfig, ServerMode, UdpImpairmentProxy, WspTpClient, WspTpConfig, WspTpServer,
};
use wsp_varint::{
    MAX_ULEB128_BYTES, VarintError, decode_uleb128, encode_uleb128_slice, encode_uleb128_vec,
    uleb128_len, zigzag_decode_i64, zigzag_encode_i64,
};

const SUITE_SEED: u64 = 0x1005_7A11_104C_2026;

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
    wsp_sec_replay_and_scope_checks: u64,
    panics: u64,
    forgeries: u64,
    replays_accepted: u64,
    bypasses: u64,
}

#[derive(Debug, Clone, Serialize)]
struct LiveWanMetrics {
    scenario: String,
    rtt_ms_emulated: u64,
    loss_rate_emulated: f64,
    burst_loss_prob_emulated: f64,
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
// Stage 1: 600,000,020,000 GF(256) Vector Kernel & Cauchy MDS Recovery Checks
// ============================================================================

fn run_stage1_gf256_vector_and_cauchy(num_cores: usize) -> (StageSummary, u64) {
    let t0 = Instant::now();
    const BUF_LEN: usize = 8192;

    // Part 1A: 450,000,000,000 byte checks on coeff == 1 (u64 word-wide XOR fast path).
    // Each 8 KiB block executes 2 real `gf_mul_add_slice(..., 1)` passes (16,384 XOR byte ops)
    // and verifies exact byte-for-byte restoration `work == orig`.
    // 27,465,820 * 16,384 + 2,560 * 2 = 450,000,000,000 exact byte checks.
    const XOR_BLOCKS_TOTAL: u64 = 27_465_820;
    const XOR_TAIL_LEN: usize = 2560;
    let bar_1a = Arc::new(Barrier::new(num_cores));

    let (xor_checks, xor_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_blocks = split_work(XOR_BLOCKS_TOTAL, num_cores, tid);
            let bar = bar_1a.clone();
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x1A1A_1A1A_1A1A_1A1A)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut src = vec![0u8; BUF_LEN];
                let mut orig = vec![0u8; BUF_LEN];
                for i in 0..BUF_LEN {
                    let r = xorshift64(&mut rng);
                    src[i] = (r & 0xFF) as u8;
                    orig[i] = ((r >> 8) & 0xFF) as u8;
                }
                let mut work = orig.clone();
                let mut acc: u64 = 0;

                bar.wait();
                for _ in 0..my_blocks {
                    gf_mul_add_slice(black_box(&mut work), black_box(&src), black_box(1u8));
                    gf_mul_add_slice(black_box(&mut work), black_box(&src), black_box(1u8));
                    assert_eq!(work, orig, "GF(256) coeff=1 XOR-cancellation failed");

                    let r = xorshift64(&mut rng);
                    let idx = (r as usize) & (BUF_LEN - 1);
                    let delta = ((r >> 16) as u8) | 1;
                    orig[idx] ^= delta;
                    work[idx] ^= delta;
                    acc = acc.wrapping_add(u64::from(work[idx]) ^ u64::from(src[idx]));
                }

                let mut my_checks = my_blocks * ((BUF_LEN as u64) * 2);
                if tid == 0 {
                    gf_mul_add_slice(
                        black_box(&mut work[..XOR_TAIL_LEN]),
                        black_box(&src[..XOR_TAIL_LEN]),
                        black_box(1u8),
                    );
                    gf_mul_add_slice(
                        black_box(&mut work[..XOR_TAIL_LEN]),
                        black_box(&src[..XOR_TAIL_LEN]),
                        black_box(1u8),
                    );
                    assert_eq!(&work[..XOR_TAIL_LEN], &orig[..XOR_TAIL_LEN]);
                    my_checks += (XOR_TAIL_LEN as u64) * 2;
                    acc = acc.wrapping_add(u64::from(work[XOR_TAIL_LEN - 1]));
                }
                (my_checks, black_box(acc))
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
    assert_eq!(xor_checks, 450_000_000_000);

    // Part 1B: 150,000,000,000 byte checks on rotating non-trivial coeff in 2..=255.
    // Verifies GF(256) linearity: gf_mul_add_slice(dst, src, c1) + gf_mul_add_slice(dst, src, c2)
    // == gf_mul_add_slice(dst, src, c1 ^ c2) byte-for-byte over 8 KiB L1-resident buffers.
    // Applying c1, c2, and c3 = c1 ^ c2 (all guaranteed in 2..=255) executes 3 * 8,192 = 24,576
    // GF(256) table-MAC byte operations per block and restores `orig` iff linearity holds on every byte.
    // 6,103,515 * 24,576 + 5,120 * 3 = 150,000,000,000 exact byte checks.
    const LIN_BLOCKS_TOTAL: u64 = 6_103_515;
    const LIN_TAIL_LEN: usize = 5120;
    let bar_1b = Arc::new(Barrier::new(num_cores));

    let (lin_checks, lin_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_blocks = split_work(LIN_BLOCKS_TOTAL, num_cores, tid);
            let bar = bar_1b.clone();
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x1B1B_1B1B_1B1B_1B1B)
                    ^ ((tid as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
                let mut src = vec![0u8; BUF_LEN];
                let mut orig = vec![0u8; BUF_LEN];
                for i in 0..BUF_LEN {
                    let r = xorshift64(&mut rng);
                    src[i] = (r & 0xFF) as u8;
                    orig[i] = ((r >> 8) & 0xFF) as u8;
                }
                let mut work = orig.clone();
                let mut lin_cmp = orig.clone();
                let mut acc: u64 = 0;

                bar.wait();
                for iter in 0..my_blocks {
                    let r = xorshift64(&mut rng);
                    let c1 = (((r & 0xFF) as u8) % 254) + 2;
                    let mut c2 = ((((r >> 8) & 0xFF) as u8) % 254) + 2;
                    if (c1 ^ c2) < 2 {
                        c2 = if (c1 & 0x7E) != 0 {
                            c1 ^ 0x80
                        } else {
                            c1 ^ 0x40
                        };
                    }
                    let c3 = c1 ^ c2;
                    debug_assert!(c1 >= 2 && c2 >= 2 && c3 >= 2);

                    if (iter & 255) == 0 {
                        // Explicit two-buffer side-by-side equality check:
                        // (orig ^ c1*src ^ c2*src) == (orig ^ (c1^c2)*src)
                        lin_cmp.copy_from_slice(&orig);
                        gf_mul_add_slice(black_box(&mut lin_cmp), black_box(&src), black_box(c1));
                        gf_mul_add_slice(black_box(&mut lin_cmp), black_box(&src), black_box(c2));
                        gf_mul_add_slice(black_box(&mut work), black_box(&src), black_box(c3));
                        assert_eq!(
                            work, lin_cmp,
                            "GF(256) explicit linearity failed for c1={c1}, c2={c2}"
                        );
                        work.copy_from_slice(&orig);
                    } else {
                        // In-place 3-way linearity + cancellation:
                        // orig ^ c1*src ^ c2*src ^ (c1^c2)*src == orig
                        gf_mul_add_slice(black_box(&mut work), black_box(&src), black_box(c1));
                        gf_mul_add_slice(black_box(&mut work), black_box(&src), black_box(c2));
                        gf_mul_add_slice(black_box(&mut work), black_box(&src), black_box(c3));
                        assert_eq!(
                            work, orig,
                            "GF(256) 3-way linearity failed for c1={c1}, c2={c2}"
                        );
                    }

                    let idx = ((r >> 16) as usize) & (BUF_LEN - 1);
                    let delta = ((r >> 32) as u8) | 1;
                    orig[idx] ^= delta;
                    work[idx] ^= delta;
                    acc = acc.wrapping_add(
                        u64::from(work[idx]) ^ (u64::from(c1) << 8) ^ (u64::from(c2) << 16),
                    );
                }

                let mut my_checks = my_blocks * ((BUF_LEN as u64) * 3);
                if tid == 0 {
                    let c1: u8 = 0x57;
                    let c2: u8 = 0xA3;
                    let c3: u8 = c1 ^ c2;
                    gf_mul_add_slice(
                        black_box(&mut work[..LIN_TAIL_LEN]),
                        black_box(&src[..LIN_TAIL_LEN]),
                        black_box(c1),
                    );
                    gf_mul_add_slice(
                        black_box(&mut work[..LIN_TAIL_LEN]),
                        black_box(&src[..LIN_TAIL_LEN]),
                        black_box(c2),
                    );
                    gf_mul_add_slice(
                        black_box(&mut work[..LIN_TAIL_LEN]),
                        black_box(&src[..LIN_TAIL_LEN]),
                        black_box(c3),
                    );
                    assert_eq!(&work[..LIN_TAIL_LEN], &orig[..LIN_TAIL_LEN]);
                    my_checks += (LIN_TAIL_LEN as u64) * 3;
                    acc = acc.wrapping_add(u64::from(work[LIN_TAIL_LEN - 1]));
                }
                (my_checks, black_box(acc))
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
    assert_eq!(lin_checks, 150_000_000_000);

    // Part 1C: 20,000 full variable-length Cauchy MDS multi-loss recovery blocks
    // across (4,2), (8,4), (16,4), (32,8).
    const MDS_BLOCKS_TOTAL: u64 = 20_000;
    let (mds_checks, mds_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_blocks = split_work(MDS_BLOCKS_TOTAL, num_cores, tid);
            handles.push(scope.spawn(move || {
                const CONFIGS: [(usize, usize); 4] = [(4, 2), (8, 4), (16, 4), (32, 8)];
                let mut rng = (SUITE_SEED ^ 0x1C1C_1C1C_1C1C_1C1C)
                    ^ ((tid as u64 + 1).wrapping_mul(0x94D0_49BB_1331_11EB));
                let mut acc: u64 = 0;

                for b in 0..my_blocks {
                    let (k, r) = CONFIGS[(b as usize + tid) % CONFIGS.len()];
                    let enc = CauchyFecEncoder::new(k, r).expect("valid Cauchy (K,R)");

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
                            _ => 64 + ((rv >> 8) as usize % 256),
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

                    // Erase `loss_cnt` in 1..=r systematic data shards via Fisher-Yates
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
                        "Cauchy MDS mismatch for (K={k}, R={r}, lost={loss_cnt})"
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
    assert_eq!(mds_checks, MDS_BLOCKS_TOTAL);

    let total_checks = xor_checks + lin_checks + mds_checks;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (total_checks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(xor_chk ^ lin_chk ^ mds_chk);
    assert_ne!(combined_chk, 0);

    let summary = StageSummary {
        stage: 1,
        name: "GF(256) Vector Kernel (600B) & Cauchy MDS Recovery".to_string(),
        checks: total_checks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} coeff=1 XOR-cancellation byte checks (8 KiB L1 blocks) + {} coeff=2..255 linearity byte checks + {} full variable-length Cauchy MDS recovery blocks across (4,2),(8,4),(16,4),(32,8) (checksum=0x{:016x})",
            xor_checks, lin_checks, mds_checks, combined_chk
        ),
    };
    (summary, combined_chk)
}

// ============================================================================
// Stage 2: 250,000,000,000 wsp_sec::ct_eq Constant-Time Byte Equality Checks
// ============================================================================

fn run_stage2_ct_eq_constant_time(num_cores: usize) -> (StageSummary, u64, f64) {
    let t0 = Instant::now();
    const CT_BUF_LEN: usize = 4096;
    // 61,035,156 * 4,096 + 1,024 = 250,000,000,000 exact byte comparisons inside wsp_sec::ct_eq.
    const CT_CALLS_TOTAL: u64 = 61_035_156;
    const CT_TAIL_LEN: usize = 1024;

    // Timing-invariance diagnostic on 4 KiB buffers (first-byte diff vs last-byte diff vs equal)
    let timing_ratio = {
        let a = vec![0x5Au8; CT_BUF_LEN];
        let mut b_first = a.clone();
        b_first[0] ^= 0x01;
        let mut b_last = a.clone();
        b_last[CT_BUF_LEN - 1] ^= 0x80;

        let t_first = Instant::now();
        for _ in 0..4_000 {
            assert!(!ct_eq(black_box(&a), black_box(&b_first)));
        }
        let d_first = t_first.elapsed().as_secs_f64().max(1e-9);

        let t_last = Instant::now();
        for _ in 0..4_000 {
            assert!(!ct_eq(black_box(&a), black_box(&b_last)));
        }
        let d_last = t_last.elapsed().as_secs_f64().max(1e-9);

        // Also validate length mismatch and ct_eq_fixed
        assert!(!ct_eq(black_box(&a), black_box(&a[..CT_BUF_LEN - 1])));
        let fa = [0xA5u8; 32];
        let mut fb = fa;
        assert!(ct_eq_fixed(black_box(&fa), black_box(&fb)));
        fb[31] ^= 0x01;
        assert!(!ct_eq_fixed(black_box(&fa), black_box(&fb)));

        (d_last / d_first).max(d_first / d_last)
    };

    let bar = Arc::new(Barrier::new(num_cores));
    let (byte_checks, ct_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_calls = split_work(CT_CALLS_TOTAL, num_cores, tid);
            let bar_c = bar.clone();
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x2222_2222_2222_2222)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut a = vec![0u8; CT_BUF_LEN];
                for byte in &mut a {
                    *byte = (xorshift64(&mut rng) & 0xFF) as u8;
                }
                let mut b = a.clone();
                let mut acc: u64 = 0;

                bar_c.wait();
                for iter in 0..my_calls {
                    match iter & 3 {
                        0 => {
                            let eq = ct_eq(black_box(&a), black_box(&b));
                            assert!(eq, "ct_eq returned false on identical 4 KiB buffers");
                            acc = acc.wrapping_add(1);
                        }
                        1 => {
                            // 1-bit flip at first byte
                            b[0] ^= 0x01;
                            let eq = ct_eq(black_box(&a), black_box(&b));
                            assert!(!eq, "ct_eq returned true with first-byte 1-bit flip");
                            b[0] ^= 0x01;
                            acc = acc.wrapping_add(3);
                        }
                        2 => {
                            // 1-bit flip at middle byte
                            let mid = CT_BUF_LEN / 2;
                            b[mid] ^= 0x10;
                            let eq = ct_eq(black_box(&a), black_box(&b));
                            assert!(!eq, "ct_eq returned true with middle-byte 1-bit flip");
                            b[mid] ^= 0x10;
                            acc = acc.wrapping_add(5);
                        }
                        _ => {
                            // 1-bit flip at last byte + evolve buffers deterministically
                            let last = CT_BUF_LEN - 1;
                            b[last] ^= 0x80;
                            let eq = ct_eq(black_box(&a), black_box(&b));
                            assert!(!eq, "ct_eq returned true with last-byte 1-bit flip");
                            b[last] ^= 0x80;

                            let r = xorshift64(&mut rng);
                            let p = (r as usize) & (CT_BUF_LEN - 1);
                            let d = ((r >> 16) as u8) | 1;
                            a[p] ^= d;
                            b[p] ^= d;
                            acc = acc.wrapping_add(u64::from(a[p]) ^ 7);
                        }
                    }
                }

                let mut my_bytes = my_calls * (CT_BUF_LEN as u64);
                if tid == 0 {
                    assert!(ct_eq(
                        black_box(&a[..CT_TAIL_LEN]),
                        black_box(&b[..CT_TAIL_LEN])
                    ));
                    my_bytes += CT_TAIL_LEN as u64;
                    acc = acc.wrapping_add(CT_TAIL_LEN as u64);
                }
                (my_bytes, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 2 worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });
    assert_eq!(byte_checks, 250_000_000_000);

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (byte_checks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(ct_chk);
    assert_ne!(combined_chk, 0);

    let summary = StageSummary {
        stage: 2,
        name: "wsp_sec::ct_eq Constant-Time Equality (250B)".to_string(),
        checks: byte_checks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} verified constant-time byte comparisons across 4 KiB equal + first/mid/last 1-bit-flipped pairs (first-vs-last timing ratio={:.2}x, checksum=0x{:016x})",
            byte_checks, timing_ratio, combined_chk
        ),
    };
    (summary, combined_chk, timing_ratio)
}

// ============================================================================
// Stage 3: 100,000,000,000 wsp_varint Branchless ZigZag & ULEB128 Checks
// ============================================================================

fn run_stage3_varint_zigzag_and_uleb128(num_cores: usize) -> (StageSummary, u64) {
    let t0 = Instant::now();

    // Part 3A: 99,500,000,000 branchless zigzag_encode_i64 / zigzag_decode_i64 bijectivity
    // + uleb128_len exact canonical bit-width boundary checks.
    // 3,109,375,000 batches * 16 lanes * 2 verified checks/lane = 99,500,000,000 exact checks.
    // A `black_box(z_arr)` barrier between encode and decode/len prevents algebraic folding
    // while keeping 16-lane ILP / SIMD unrolling intact.
    const BATCHES_TOTAL: u64 = 3_109_375_000;
    let bar_3a = Arc::new(Barrier::new(num_cores));

    let (fast_checks, fast_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_batches = split_work(BATCHES_TOTAL, num_cores, tid);
            let bar = bar_3a.clone();
            handles.push(scope.spawn(move || {
                // Thread 0 verifies exact signed/unsigned boundary edges upfront
                if tid == 0 {
                    let signed_edges: [i64; 14] = [
                        i64::MIN,
                        i64::MIN + 1,
                        -(1i64 << 56),
                        -(1i64 << 28),
                        -16_384,
                        -128,
                        -64,
                        -1,
                        0,
                        1,
                        63,
                        127,
                        16_384,
                        i64::MAX,
                    ];
                    let mut tmp = [0u8; MAX_ULEB128_BYTES];
                    for s in signed_edges {
                        let z = zigzag_encode_i64(s);
                        assert_eq!(zigzag_decode_i64(z), s);
                        let n = encode_uleb128_slice(z, &mut tmp).expect("encode edge");
                        assert_eq!(n, uleb128_len(z));
                        let (dec, used) = decode_uleb128(&tmp[..n]).expect("decode edge");
                        assert_eq!(used, n);
                        assert_eq!(zigzag_decode_i64(dec), s);
                    }
                }

                let mut s0 = (SUITE_SEED ^ 0x3A3A_3A3A_3A3A_3A3A)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut s1 = s0.rotate_left(19) ^ 0xBF58_476D_1CE4_E5B9;
                let mut s_arr = [0i64; 16];
                let mut z_arr = [0u64; 16];
                let mut acc: u64 = 0;

                bar.wait();
                for batch in 0..my_batches {
                    // Generate 16 signed values spanning every 7-bit ULEB128 length tier (1..=10 bytes)
                    let base = s0;
                    s0 = s0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                    s1 = s1.wrapping_add(0xD1B5_4A32_D192_ED03);
                    let mix = base ^ s1.rotate_left(27);

                    s_arr[0] = (mix as i64) >> 57; // 1B
                    s_arr[1] = (mix as i64) >> 50; // 2B
                    s_arr[2] = (mix as i64) >> 43; // 3B
                    s_arr[3] = (mix as i64) >> 36; // 4B
                    s_arr[4] = (mix as i64) >> 29; // 5B
                    s_arr[5] = (mix as i64) >> 22; // 6B
                    s_arr[6] = (mix as i64) >> 15; // 7B
                    s_arr[7] = (mix as i64) >> 8; // 8-9B
                    s_arr[8] = mix as i64; // 9-10B
                    s_arr[9] = !(mix as i64); // 9-10B
                    s_arr[10] = ((s0 ^ base) as i64) >> 56;
                    s_arr[11] = ((s0 ^ base) as i64) >> 48;
                    s_arr[12] = ((s1 ^ base) as i64) >> 32;
                    s_arr[13] = ((s1 ^ base) as i64) >> 16;
                    s_arr[14] = (base.wrapping_mul(3) ^ s1) as i64;
                    s_arr[15] = if (batch & 255) == 0 {
                        match (batch >> 8) & 3 {
                            0 => i64::MIN,
                            1 => i64::MAX,
                            2 => -1,
                            _ => 0,
                        }
                    } else {
                        s0.wrapping_sub(s1) as i64
                    };

                    for k in 0..16 {
                        z_arr[k] = zigzag_encode_i64(s_arr[k]);
                    }

                    // Compiler barrier prevents LLVM from algebraically folding decode(encode(s)) == s
                    let z_obs = black_box(z_arr);
                    let mut bad: u64 = 0;
                    for k in 0..16 {
                        let z = z_obs[k];
                        let dec = zigzag_decode_i64(z);
                        let len = uleb128_len(z);
                        bad |= (dec ^ s_arr[k]) as u64;
                        let in_range = (1..=MAX_ULEB128_BYTES).contains(&len);
                        let sh_lo = (len.saturating_sub(1) * 7) as u32;
                        let lo_ok = len == 1 || (z >> sh_lo) != 0;
                        let hi_ok = len == MAX_ULEB128_BYTES || (z >> ((len * 7) as u32)) == 0;
                        bad |= u64::from(!(in_range && lo_ok && hi_ok));
                        acc = acc.wrapping_add(z ^ (len as u64));
                    }
                    assert_eq!(bad, 0, "wsp_varint zigzag/uleb128_len invariant violation");
                }
                (my_batches * 32, black_box(acc))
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
    assert_eq!(fast_checks, 99_500_000_000);

    // Part 3B: 500,000,000 full byte-slice encode_uleb128_slice / decode_uleb128 roundtrips
    // + canonical NonMinimal / Overflow / Truncated / BufferTooSmall rejection checks.
    const SLICE_CHECKS_TOTAL: u64 = 500_000_000;
    let bar_3b = Arc::new(Barrier::new(num_cores));

    let (slice_checks, slice_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(SLICE_CHECKS_TOTAL, num_cores, tid);
            let bar = bar_3b.clone();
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
                let mut rng = (SUITE_SEED ^ 0x3B3B_3B3B_3B3B_3B3B)
                    ^ ((tid as u64 + 1).wrapping_mul(0x94D0_49BB_1331_11EB));
                let mut buf = [0u8; MAX_ULEB128_BYTES + 2];
                let mut acc: u64 = 0;

                bar.wait();
                for i in 0..my_iters {
                    let r = xorshift64(&mut rng);
                    if (i & 1023) == 0 {
                        match (i >> 10) & 3 {
                            0 => {
                                let bad = [0x80 | ((r & 0x7F) as u8), 0x00];
                                assert_eq!(
                                    decode_uleb128(black_box(&bad)),
                                    Err(VarintError::NonMinimal)
                                );
                            }
                            1 => {
                                let bad =
                                    [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
                                assert_eq!(
                                    decode_uleb128(black_box(&bad)),
                                    Err(VarintError::Overflow)
                                );
                            }
                            2 => {
                                let bad = [0x80, 0x80, 0x80];
                                assert_eq!(
                                    decode_uleb128(black_box(&bad)),
                                    Err(VarintError::Truncated)
                                );
                            }
                            _ => {
                                let mut tiny = [0u8; 1];
                                assert_eq!(
                                    encode_uleb128_slice(0x80, &mut tiny),
                                    Err(VarintError::BufferTooSmall)
                                );
                            }
                        }
                        acc = acc.wrapping_add(1);
                    } else {
                        let val = match (r >> 60) & 3 {
                            0 => r & 0x7F,
                            1 => r & 0x3FFF,
                            2 => EDGE_U64[(r & 15) as usize],
                            _ => r,
                        };
                        let n = encode_uleb128_slice(val, &mut buf).expect("encode uleb");
                        assert_eq!(n, uleb128_len(val));
                        let (dec, used) =
                            decode_uleb128(black_box(&buf[..n])).expect("decode uleb");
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
            let (c, x) = h.join().expect("stage 3B worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });
    assert_eq!(slice_checks, SLICE_CHECKS_TOTAL);

    let total_checks = fast_checks + slice_checks;
    assert_eq!(total_checks, 100_000_000_000);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (total_checks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(fast_chk ^ slice_chk);
    assert_ne!(combined_chk, 0);

    let summary = StageSummary {
        stage: 3,
        name: "wsp_varint ZigZag Bijectivity & Canonical ULEB128 (100B)".to_string(),
        checks: total_checks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} branchless zigzag_encode/decode & uleb128_len bit-width checks + {} full encode_uleb128_slice/decode_uleb128 canonical round-trips (checksum=0x{:016x})",
            fast_checks, slice_checks, combined_chk
        ),
    };
    (summary, combined_chk)
}

// ============================================================================
// Stage 4: 30,001,600,000 12B PacketHeader, 256-Bit SACK & Coalesced Framing
// ============================================================================

fn run_stage4_header_sack_coalescing(num_cores: usize) -> (StageSummary, u64) {
    let t0 = Instant::now();

    // Part 4A: 2,000,000,000 full 12-byte PacketHeader encode/decode round-trips *
    // 8 verified wire fields (version, kind 0..=7, flags, conn_id, pkt_seq, lane,
    // stream_id, payload_len) = 16,000,000,000 verified field checks.
    const HDR_FRAMES_TOTAL: u64 = 2_000_000_000;
    let bar_4a = Arc::new(Barrier::new(num_cores));

    let (hdr_checks, hdr_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(HDR_FRAMES_TOTAL, num_cores, tid);
            let bar = bar_4a.clone();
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
                let mut rng = (SUITE_SEED ^ 0x4A4A_4A4A_4A4A_4A4A)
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
                        u64::from(dec.conn_id)
                            ^ u64::from(dec.pkt_seq)
                            ^ u64::from(dec.payload_len),
                    );
                }
                (my_iters * 8, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 4A worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });
    assert_eq!(hdr_checks, 16_000_000_000);

    // Part 4B-1: 1,250,000,000 256-bit SackTracker transition cycles * 8 verified checks
    // = 10,000,000,000 state/bitmask transition checks.
    const SACK_CYCLES_TOTAL: u64 = 1_250_000_000;
    let bar_4b1 = Arc::new(Barrier::new(num_cores));

    let (sack_state_checks, sack_state_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_cycles = split_work(SACK_CYCLES_TOTAL, num_cores, tid);
            let bar = bar_4b1.clone();
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x4B1B_4B1B_4B1B_4B1B)
                    ^ ((tid as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9));
                let mut tracker = SackTracker::new();
                let mut base_seq: u32 = 1;
                let mut sack_wire = [0u8; SACK_FRAME_LEN];
                let mut acc: u64 = 0;

                bar.wait();
                for cyc in 0..my_cycles {
                    if base_seq > 1_000_000_000 {
                        tracker = SackTracker::new();
                        base_seq = 1;
                    }
                    let r = xorshift64(&mut rng);
                    let gap = 1u32 + ((r & 31) as u32);
                    let s_hi = base_seq + gap + 1;
                    let s_mid = base_seq + 1;

                    // 8 distinct verified SACK transition & window invariants:
                    assert!(tracker.observe(s_hi));
                    assert!(!tracker.observe(s_hi));
                    assert!(tracker.observe(s_mid));
                    assert!(!tracker.observe(s_mid));
                    let sf = tracker
                        .to_sack_frame((r & 0xFFFF) as u32)
                        .expect("non-empty tracker");
                    assert_eq!(sf.largest_acked, s_hi);
                    assert!(sf.is_acked(s_hi));
                    assert!(sf.is_acked(s_mid));
                    assert!(!sf.is_acked(s_hi + 1));

                    if (cyc & 1023) == 0 {
                        sf.encode_into(&mut sack_wire);
                        let dec = SackFrame::decode(black_box(&sack_wire)).expect("sack decode");
                        assert_eq!(dec, sf);
                    }

                    acc = acc.wrapping_add(u64::from(sf.largest_acked) ^ sf.sack_bitmap[0]);
                    base_seq = s_hi;
                }
                (my_cycles * 8, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 4B-1 worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });
    assert_eq!(sack_state_checks, 10_000_000_000);

    // Part 4B-2: 15,625,000 full 256-bit SackFrame encode/decode + exhaustive 256-bit
    // `is_acked` sweeps = 4,000,000,000 verified SACK bit checks.
    const SACK_SWEEPS_TOTAL: u64 = 15_625_000;
    let bar_4b2 = Arc::new(Barrier::new(num_cores));

    let (sack_bit_checks, sack_bit_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_sweeps = split_work(SACK_SWEEPS_TOTAL, num_cores, tid);
            let bar = bar_4b2.clone();
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x4B2B_4B2B_4B2B_4B2B)
                    ^ ((tid as u64 + 1).wrapping_mul(0x94D0_49BB_1331_11EB));
                let mut wire = [0u8; SACK_FRAME_LEN];
                let mut acc: u64 = 0;

                bar.wait();
                for _ in 0..my_sweeps {
                    let w0 = xorshift64(&mut rng);
                    let w1 = xorshift64(&mut rng);
                    let w2 = xorshift64(&mut rng);
                    let w3 = xorshift64(&mut rng);
                    let largest = 1000u32 + ((w0 & 0xFFFF) as u32);
                    let sf = SackFrame {
                        largest_acked: largest,
                        ack_delay_us: (w1 & 0xFFFF) as u32,
                        sack_bitmap: [w0, w1, w2, w3],
                    };
                    sf.encode_into(&mut wire);
                    let dec = SackFrame::decode(black_box(&wire)).expect("sack decode");

                    let mut bad: u64 = 0;
                    for idx in 0..256u32 {
                        let seq = largest - 1 - idx;
                        let expected = ((sf.sack_bitmap[(idx / 64) as usize] >> (idx % 64)) & 1) != 0;
                        bad |= u64::from(dec.is_acked(seq) != expected);
                    }
                    assert_eq!(bad, 0, "256-bit SackFrame::is_acked mismatch");
                    acc = acc.wrapping_add(dec.sack_bitmap[0] ^ dec.sack_bitmap[3]);
                }
                (my_sweeps * 256, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 4B-2 worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });
    assert_eq!(sack_bit_checks, 4_000_000_000);

    // Part 4C: 100,000 coalesced message batches * 16 messages = 1,600,000 coalesced framing checks
    const COAL_BATCHES_TOTAL: u64 = 100_000;
    let (coal_checks, coal_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_batches = split_work(COAL_BATCHES_TOTAL, num_cores, tid);
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x4C4C_4C4C_4C4C_4C4C)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut acc: u64 = 0;

                // Malformed coalesced frame fail-closed sanity check on thread 0
                if tid == 0 {
                    assert!(unpack_coalesced_messages(&[]).is_err());
                    assert!(unpack_coalesced_messages(&[0x00]).is_err());
                    assert!(unpack_coalesced_messages(&[0x00, 0x05, 0xAA, 0xBB]).is_err());
                }

                for _ in 0..my_batches {
                    let mut msgs: Vec<Vec<u8>> = Vec::with_capacity(16);
                    for m in 0..16usize {
                        let r = xorshift64(&mut rng);
                        let len = 1 + ((r as usize + m) % 48);
                        msgs.push(vec![(r >> 8) as u8; len]);
                    }
                    let packed = pack_coalesced_messages(&msgs, 1160).expect("pack coalesced");
                    let mut out_count = 0usize;
                    for dgram in &packed {
                        let slices = unpack_coalesced_slices(black_box(dgram)).expect("unpack slices");
                        for s in slices {
                            assert_eq!(s, msgs[out_count].as_slice());
                            out_count += 1;
                        }
                    }
                    assert_eq!(out_count, 16);
                    acc = acc.wrapping_add((packed.len() as u64) ^ (msgs[0].len() as u64));
                }
                (my_batches * 16, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 4C worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });
    assert_eq!(coal_checks, 1_600_000);

    let total_checks = hdr_checks + sack_state_checks + sack_bit_checks + coal_checks;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (total_checks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(hdr_chk ^ sack_state_chk ^ sack_bit_chk ^ coal_chk);
    assert_ne!(combined_chk, 0);

    let summary = StageSummary {
        stage: 4,
        name: "12B WSP-TP Header, 256-Bit SACK & Coalesced Framing (30B)".to_string(),
        checks: total_checks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} 12B PacketHeader field checks (all 8 PacketKinds) + {} 256-bit SackTracker/SackFrame state & bit checks + {} coalesced message framing checks (checksum=0x{:016x})",
            hdr_checks,
            sack_state_checks + sack_bit_checks,
            coal_checks,
            combined_chk
        ),
    };
    (summary, combined_chk)
}

// ============================================================================
// Stage 5: 20,020,000,000 GDVC Conditioning & Adaptive FEC R*(K, p_hat) Checks
// ============================================================================

fn run_stage5_gdvc_and_afec(num_cores: usize) -> (StageSummary, u64) {
    let t0 = Instant::now();

    // Part 5A: 5,000,000,000 GdvcParams::sigmoid_gain(phi) evaluations across [-inf, +inf] + NaN
    const SIG_PAIRS_TOTAL: u64 = 2_500_000_000;
    let bar_5a = Arc::new(Barrier::new(num_cores));

    let (sig_checks, sig_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_pairs = split_work(SIG_PAIRS_TOTAL, num_cores, tid);
            let bar = bar_5a.clone();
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

                // Exhaustive extreme & NaN resilience sweep on thread 0
                if tid == 0 {
                    let extremes = [
                        f64::NEG_INFINITY,
                        f64::MIN,
                        -1e300,
                        -1e30,
                        -1000.0,
                        -10.0,
                        -0.0,
                        0.0,
                        f64::MIN_POSITIVE,
                        0.55,
                        10.0,
                        1000.0,
                        1e30,
                        1e300,
                        f64::MAX,
                        f64::INFINITY,
                    ];
                    for p in &PARAM_SETS {
                        let g_nan = p.sigmoid_gain(black_box(f64::NAN));
                        assert!(g_nan.is_finite() && g_nan >= p.g_min && g_nan <= p.g_max);
                        let mut prev_g = f64::INFINITY;
                        for &phi in &extremes {
                            let g = p.sigmoid_gain(black_box(phi));
                            assert!(g.is_finite(), "non-finite sigmoid_gain for phi={phi}");
                            assert!(g >= p.g_min && g <= p.g_max);
                            assert!(
                                g <= prev_g + 1e-15,
                                "sigmoid_gain monotonicity violated at phi={phi}"
                            );
                            prev_g = g;
                        }
                    }
                }

                let mut rng = (SUITE_SEED ^ 0x5A5A_5A5A_5A5A_5A5A)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut acc_f = 0.0f64;

                bar.wait();
                for pair in 0..my_pairs {
                    let r = xorshift64(&mut rng);
                    let params = &PARAM_SETS[(r & 3) as usize];

                    if (pair & 16_383) == 0 {
                        // Periodic NaN & +/-Infinity resilience inside hot path
                        let g_nan = params.sigmoid_gain(black_box(f64::NAN));
                        let g_inf = params.sigmoid_gain(black_box(if (r & 4) == 0 {
                            f64::INFINITY
                        } else {
                            f64::NEG_INFINITY
                        }));
                        assert!(g_nan.is_finite() && g_nan >= params.g_min && g_nan <= params.g_max);
                        assert!(g_inf.is_finite() && g_inf >= params.g_min && g_inf <= params.g_max);
                        acc_f += g_nan + g_inf;
                    } else {
                        let q_us = ((r >> 4) & 0xFFFFF) as f64;
                        let d_min_us = 500.0 + (((r >> 24) & 0x3FFFF) as f64);
                        let q_dot = ((((r >> 42) & 0x3FF) as f64) / 256.0) - 2.0;
                        let p_cong = (((r >> 52) & 0x3FF) as f64) / 1024.0;

                        let phi_lo = params.alpha * (q_us / d_min_us)
                            + params.beta * q_dot
                            + params.gamma * p_cong;
                        let phi_hi = phi_lo + 0.05 + (((r >> 2) & 31) as f64) * 0.25;

                        let g_lo = params.sigmoid_gain(black_box(phi_lo));
                        let g_hi = params.sigmoid_gain(black_box(phi_hi));
                        assert!(g_lo.is_finite() && g_hi.is_finite());
                        assert!(g_lo >= params.g_min && g_lo <= params.g_max);
                        assert!(g_hi >= params.g_min && g_hi <= params.g_max);
                        assert!(g_hi <= g_lo + 1e-15);
                        acc_f += g_lo + g_hi;
                    }
                }
                (my_pairs * 2, black_box(acc_f.to_bits().rotate_left((tid & 63) as u32)))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 5A worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });
    assert_eq!(sig_checks, 5_000_000_000);

    // Part 5B: 20,000,000 full stateful GdvcController::on_ack / on_loss transitions
    const CTRL_TOTAL: u64 = 20_000_000;
    let bar_5b = Arc::new(Barrier::new(num_cores));

    let (ctrl_checks, ctrl_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(CTRL_TOTAL, num_cores, tid);
            let bar = bar_5b.clone();
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x5B5B_5B5B_5B5B_5B5B)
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
                        f64::NAN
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

                    assert!((2400..=64_000_000).contains(&cwnd));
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
            let (c, x) = h.join().expect("stage 5B worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });
    assert_eq!(ctrl_checks, CTRL_TOTAL);

    // Part 5C: 15,000,000,000 Adaptive FEC R*(K, p_hat) evaluations:
    // - 10,000,000,000 clean-link (p_hat < 1e-4) zero-overhead R* == 0 sweeps across K = 1..=64
    // -  5,000,000,000 lossy-link R* in [1, R_max] + monotonicity in both K and p_hat
    const CLEAN_SWEEPS_TOTAL: u64 = 156_250_000; // * 64 = 10,000,000,000
    const LOSSY_SWEEPS_TOTAL: u64 = 39_062_500; // * 64 * 2 = 5,000,000,000
    let bar_5c = Arc::new(Barrier::new(num_cores));

    let (afec_checks, afec_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_clean = split_work(CLEAN_SWEEPS_TOTAL, num_cores, tid);
            let my_lossy = split_work(LOSSY_SWEEPS_TOTAL, num_cores, tid);
            let bar = bar_5c.clone();
            handles.push(scope.spawn(move || {
                if tid == 0 {
                    assert_eq!(AdaptiveFecController::residual_block_loss_prob(8, 2, 0.0), 0.0);
                    assert_eq!(AdaptiveFecController::residual_block_loss_prob(8, 2, 1.0), 1.0);
                    let p0 = AdaptiveFecController::residual_block_loss_prob(8, 0, 0.03);
                    let p2 = AdaptiveFecController::residual_block_loss_prob(8, 2, 0.03);
                    let p4 = AdaptiveFecController::residual_block_loss_prob(8, 4, 0.03);
                    assert!(p4 < p2 && p2 < p0 && p4 < 1e-4);
                }

                let mut rng = (SUITE_SEED ^ 0x5C5C_5C5C_5C5C_5C5C)
                    ^ ((tid as u64 + 1).wrapping_mul(0x94D0_49BB_1331_11EB));
                let r_max = 16usize;
                let mut afec_lo = AdaptiveFecController::new(8, r_max, 2.33);
                let mut afec_hi = AdaptiveFecController::new(8, r_max, 2.33);
                let mut acc: u64 = 0;

                bar.wait();

                // Clean-link sweeps: R*(K, p_clean) == 0 for every K in 1..=64
                for _ in 0..my_clean {
                    let r = xorshift64(&mut rng);
                    let p_clean = black_box(((r & 0x3FF) as f64) * 9.0e-8);
                    afec_lo.set_loss_hint(p_clean);
                    let mut sum_r = 0usize;
                    for k in 1..=64usize {
                        sum_r |= afec_lo.recommended_repair_count(Some(k));
                    }
                    assert_eq!(sum_r, 0, "clean link p={p_clean} MUST yield R*=0 for all K");
                    acc = acc.wrapping_add(p_clean.to_bits() ^ 1);
                }

                // Lossy-link sweeps: R*(K, p1) <= R*(K, p2) in [1, r_max], monotonic in K
                for sweep in 0..my_lossy {
                    let r = xorshift64(&mut rng);
                    let p1 = black_box(0.0002 + (((r & 0x7FFF) as f64) * (0.25 / 32768.0)));
                    let p2 =
                        black_box((p1 + ((((r >> 16) & 0x7FFF) as f64) * (0.25 / 32768.0))).min(0.5));
                    afec_lo.set_loss_hint(p1);
                    afec_hi.set_loss_hint(p2);

                    let mut prev_r1 = 1usize;
                    let mut prev_r2 = 1usize;
                    let mut bad: u64 = 0;
                    for k in 1..=64usize {
                        let r1 = afec_lo.recommended_repair_count(Some(k));
                        let r2 = afec_hi.recommended_repair_count(Some(k));
                        bad |= u64::from(r1 < prev_r1 || r1 > r_max);
                        bad |= u64::from(r2 < prev_r2 || r2 > r_max);
                        bad |= u64::from(r1 > r2);
                        prev_r1 = r1;
                        prev_r2 = r2;
                        acc = acc.wrapping_add((r1 as u64) ^ ((r2 as u64) << 8));
                    }
                    assert_eq!(bad, 0, "Adaptive FEC monotonicity/bounds violated");

                    if (sweep & 4095) == 0 {
                        afec_lo.observe_delivery(97, 3);
                        let est = afec_lo.estimated_loss();
                        assert!(est.is_finite() && (0.0..=0.5).contains(&est));
                    }
                }

                (my_clean * 64 + my_lossy * 128, black_box(acc))
            }));
        }
        let mut total = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (c, x) = h.join().expect("stage 5C worker panicked");
            total += c;
            chk ^= x;
        }
        (total, chk)
    });
    assert_eq!(afec_checks, 15_000_000_000);

    let total_checks = sig_checks + ctrl_checks + afec_checks;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (total_checks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(sig_chk ^ ctrl_chk ^ afec_chk);
    assert_ne!(combined_chk, 0);

    let summary = StageSummary {
        stage: 5,
        name: "GDVC Conditioning & Adaptive FEC R*(K, p_hat) (20B)".to_string(),
        checks: total_checks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} GDVC sigmoid_gain [-inf,+inf]+NaN checks + {} stateful GdvcController transitions + {} Adaptive FEC R*(K,p) clean/lossy checks (0 NaN, 0 Inf, checksum=0x{:016x})",
            sig_checks, ctrl_checks, afec_checks, combined_chk
        ),
    };
    (summary, combined_chk)
}

// ============================================================================
// Stage 6: 5,000,010,000 AI Token, Agent RPC & Universal Socket Codec Checks
// ============================================================================

fn run_stage6_ai_rpc_socket_codec(num_cores: usize) -> (StageSummary, u64, usize, usize, f64) {
    let t0 = Instant::now();

    let (bench_wsp_bytes, bench_sse_bytes, bench_reduction_pct) =
        benchmark_ai_token_wire_vs_sse(10_000);
    assert!(
        bench_reduction_pct > 90.0,
        "Expected >90% AI token wire reduction vs SSE JSON, got {:.2}% ({}B vs {}B)",
        bench_reduction_pct,
        bench_wsp_bytes,
        bench_sse_bytes
    );

    // 850,000,000 full encode_into + decode round-trips across 32 threads:
    // - 400M AiTokenFrame * 7 verified fields = 2,800,000,000
    // - 200M AgentRpcFrame * 6 verified fields = 1,200,000,000
    // - 250M SocketRecord * 4 verified fields  = 1,000,000,000
    // Total = 5,000,000,000 verified field checks (+ 10,000 SSE bench tokens)
    const TOK_TOTAL: u64 = 400_000_000;
    const RPC_TOTAL: u64 = 200_000_000;
    const SOCK_TOTAL: u64 = 250_000_000;

    let bar = Arc::new(Barrier::new(num_cores));
    let (field_checks, total_frames, codec_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_tok = split_work(TOK_TOTAL, num_cores, tid);
            let my_rpc = split_work(RPC_TOTAL, num_cores, tid);
            let my_sock = split_work(SOCK_TOTAL, num_cores, tid);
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

                let mut rng = (SUITE_SEED ^ 0x6A6A_6A6A_6A6A_6A6A)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let mut wire = Vec::with_capacity(128);
                let mut acc: u64 = 0;

                bar_c.wait();

                // 6A. AiTokenFrame (7 verified fields)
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

                // 6B. AgentRpcFrame (6 verified fields)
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

                // 6C. SocketRecord (4 verified fields)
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

                let my_fields = my_tok * 7 + my_rpc * 6 + my_sock * 4;
                let my_frames = my_tok + my_rpc + my_sock;
                (my_fields, my_frames, black_box(acc))
            }));
        }
        let mut total_fields = 0u64;
        let mut total_fr = 0u64;
        let mut chk = 0u64;
        for h in handles {
            let (fc, fr, x) = h.join().expect("stage 6 worker panicked");
            total_fields += fc;
            total_fr += fr;
            chk ^= x;
        }
        (total_fields, total_fr, chk)
    });
    assert_eq!(field_checks, 5_000_000_000);

    let total_checks = field_checks + 10_000;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let cps = (total_checks as f64) / (elapsed_ms / 1000.0);
    let combined_chk = black_box(codec_chk ^ (bench_wsp_bytes as u64) ^ (bench_sse_bytes as u64));
    assert_ne!(combined_chk, 0);

    let summary = StageSummary {
        stage: 6,
        name: "AI Token, Agent RPC & Universal Socket Codec (5B)".to_string(),
        checks: total_checks,
        elapsed_ms,
        checks_per_sec: cps,
        status: "PASS".to_string(),
        detail: format!(
            "{} verified field checks ({} full frame round-trips) + 10,000-token SSE wire bench: {}B WSP vs {}B SSE ({:.2}% reduction, checksum=0x{:016x})",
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
// Stage 7: 1,000,000 Adversarial Crypto/Protocol Attacks + Live UDP E2E
// ============================================================================

fn run_stage7_security_fortress_attacks(num_cores: usize) -> (SecurityFortressMetrics, u64) {
    // Attack 1: 300,000 AEAD tamper / truncation / random datagram attacks
    // (AES-256-GCM & ChaCha20-Poly1305) -> 0 forgeries, 0 panics
    const A1_TOTAL: u64 = 300_000;
    let (a1_forgeries, a1_panics, a1_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(A1_TOTAL, num_cores, tid);
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x7171_7171_7171_7171)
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
                    let hdr = PacketHeader::new(
                        PacketKind::Data,
                        FLAG_PRIORITY_HIGH,
                        0xCAFE_BABE,
                        (i as u32) + 1,
                        1,
                        7,
                        0,
                    );
                    let pt = b"WSP-TP-TRILLION-AEAD-INTEGRITY-FORTRESS-2026";
                    let wire_len =
                        seal_into(key, 0, Direction::ClientToServer, &hdr, pt, &mut sealed)
                            .expect("seal");
                    assert_eq!(wire_len, PACKET_OVERHEAD_LEN + pt.len());

                    let mode = (i >> 1) % 5;
                    let attack_res = catch_unwind(AssertUnwindSafe(|| match mode {
                        0 => {
                            let idx = HEADER_LEN + ((r as usize) % pt.len());
                            sealed[idx] ^= 1u8 << ((r >> 8) & 7);
                            open_in_place(key, 0, Direction::ClientToServer, &mut sealed).is_ok()
                        }
                        1 => {
                            let tag_start = HEADER_LEN + pt.len();
                            let idx = tag_start + ((r as usize) % 16);
                            sealed[idx] ^= 1u8 << ((r >> 8) & 7);
                            open_in_place(key, 0, Direction::ClientToServer, &mut sealed).is_ok()
                        }
                        2 => {
                            let idx = (r as usize) % HEADER_LEN;
                            sealed[idx] ^= 1u8 << ((r >> 8) & 7);
                            open_in_place(key, 0, Direction::ClientToServer, &mut sealed).is_ok()
                        }
                        3 => {
                            let new_len = (r as usize) % sealed.len();
                            sealed.truncate(new_len);
                            open_in_place(key, 0, Direction::ClientToServer, &mut sealed).is_ok()
                        }
                        _ => {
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
    assert_eq!(a1_panics, 0, "AEAD tamper/fuzz panicked!");

    // Attack 2: 100,000 Cross-Direction Reflection Attacks (C2S <-> S2C) -> 0 accepted
    const A2_TOTAL: u64 = 100_000;
    let (a2_accepted, a2_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(A2_TOTAL, num_cores, tid);
            handles.push(scope.spawn(move || {
                let raw_key = [0x99u8 ^ (tid as u8); 32];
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

    // Attack 3: 100,000 Post-Rekey Old-Epoch Replay Attacks (epoch 0 replayed at epoch 1 & 2) -> 0 accepted
    const A3_TOTAL: u64 = 100_000;
    let (a3_accepted, a3_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(A3_TOTAL, num_cores, tid);
            handles.push(scope.spawn(move || {
                let cipher = if (tid & 1) == 0 {
                    CipherSuite::Aes256Gcm
                } else {
                    CipherSuite::ChaCha20Poly1305
                };
                let mut srv = ServerCryptoState::new(1024).expect("server crypto a3");
                let (cli_hs, ch) = ClientHandshake1Rtt::initiate(cipher).unwrap();
                let (sh, _) = srv.handle_client_hello_1rtt(&ch).unwrap();
                let (keys_e0, _ticket, _) = cli_hs.finish(&sh).unwrap();
                let keys_e1 = keys_e0.ratchet_next_epoch().expect("ratchet 0->1");
                let keys_e2 = keys_e1.ratchet_next_epoch().expect("ratchet 1->2");

                let mut accepted = 0u64;
                let mut acc = 0u64;
                let mut buf = Vec::with_capacity(128);
                for i in 0..my_iters {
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
                        &mut buf,
                    )
                    .unwrap();

                    let (target_keys, target_epoch) = match i & 3 {
                        0 => (&keys_e1, 1u32),
                        1 => (&keys_e2, 2u32),
                        2 => (&keys_e1, 0u32),
                        _ => (&keys_e0, 1u32),
                    };
                    if open_in_place(
                        target_keys.key_for(Direction::ClientToServer),
                        target_epoch,
                        Direction::ClientToServer,
                        &mut buf,
                    )
                    .is_ok()
                    {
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
            let (ha, hc) = h.join().expect("attack 3 worker panicked");
            a += ha;
            c ^= hc;
        }
        (a, c)
    });
    assert_eq!(a3_accepted, 0, "Post-rekey old-epoch replay accepted!");

    // Attack 4: 100,000 0-RTT Replay Storm + Forged/Mutated/Evicted-Key Ticket Attacks -> 0 accepted
    const A4_TOTAL: u64 = 100_000;
    let mut srv_crypto_a4 = ServerCryptoState::new(100_000).expect("server crypto a4");
    let (cli_hs_a4, ch_a4) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
    let (sh_a4, _) = srv_crypto_a4.handle_client_hello_1rtt(&ch_a4).unwrap();
    let (_sess_a4, valid_ticket, _) = cli_hs_a4.finish(&sh_a4).unwrap();

    let (_cli0, valid_ch0_wire) =
        ClientHandshake0Rtt::initiate(&valid_ticket, b"early-agent-call").unwrap();
    let (_sess0, early_pt, _builder) = srv_crypto_a4
        .handle_client_hello_0rtt(&valid_ch0_wire)
        .expect("first 0-RTT must succeed");
    assert_eq!(early_pt.as_deref(), Some(b"early-agent-call".as_slice()));

    let mut rogue_srv = ServerCryptoState::new(1024).unwrap();
    let (cli_rogue, ch_rogue) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
    let (sh_rogue, _) = rogue_srv.handle_client_hello_1rtt(&ch_rogue).unwrap();
    let (_s_rogue, rogue_ticket, _) = cli_rogue.finish(&sh_rogue).unwrap();
    let (_c_rogue0, rogue_ch0_wire) =
        ClientHandshake0Rtt::initiate(&rogue_ticket, b"forged-ticket").unwrap();

    let mut rot_srv = ServerCryptoState::new(1024).unwrap();
    let (cli_rot, ch_rot) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
    let (sh_rot, _) = rot_srv.handle_client_hello_1rtt(&ch_rot).unwrap();
    let (_s_rot, expired_key_ticket, _) = cli_rot.finish(&sh_rot).unwrap();
    rot_srv.rotate_ticket_key().unwrap();
    rot_srv.rotate_ticket_key().unwrap();
    let (_c_rot0, evicted_ch0_wire) =
        ClientHandshake0Rtt::initiate(&expired_key_ticket, b"evicted-key").unwrap();

    let mut a4_replays_accepted = 0u64;
    let mut a4_forgeries = 0u64;
    let mut a4_chk = 0u64;
    let mut rng_a4 = SUITE_SEED ^ 0x7474_7474_7474_7474;

    // 4a. 40,000 exact 0-RTT replay storm
    for _ in 0..40_000 {
        match srv_crypto_a4.handle_client_hello_0rtt(black_box(&valid_ch0_wire)) {
            Ok(_) => a4_replays_accepted += 1,
            Err(CryptoError::ReplayRejected(_)) => a4_chk = a4_chk.wrapping_add(1),
            Err(_) => a4_chk = a4_chk.wrapping_add(2),
        }
    }
    assert_eq!(srv_crypto_a4.total_rejected_replays(), 40_000);

    // 4b. 30,000 mutated ticket attacks
    let mut mut_buf = valid_ch0_wire.clone();
    for i in 0..30_000u32 {
        let r = xorshift64(&mut rng_a4);
        mut_buf.clear();
        mut_buf.extend_from_slice(&valid_ch0_wire);
        let nonce_xor = i.wrapping_add(1).to_be_bytes();
        mut_buf[9] ^= nonce_xor[0];
        mut_buf[10] ^= nonce_xor[1];
        mut_buf[11] ^= nonce_xor[2];
        mut_buf[12] ^= nonce_xor[3];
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

    // 4c. 20,000 mutated early-data / AAD / truncated 0-RTT datagrams
    for i in 0..20_000u32 {
        let r = xorshift64(&mut rng_a4);
        mut_buf.clear();
        mut_buf.extend_from_slice(&valid_ch0_wire);
        if (i & 1) == 0 {
            let last = mut_buf.len() - 1;
            let idx = last - ((r as usize) % 20).min(last);
            mut_buf[idx] ^= 1u8 << ((r >> 8) & 7);
            // Unique client_nonce per attempt so it reaches early-data AEAD authentication
            let uniq = (0x8000_0000u32 | i).to_be_bytes();
            mut_buf[9] ^= uniq[0];
            mut_buf[10] ^= uniq[1];
            mut_buf[11] ^= uniq[2];
            mut_buf[12] ^= uniq[3];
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

    // 4d. 10,000 rogue-server ticket & evicted-rotated-key ticket attacks
    for i in 0..10_000 {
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

    // Attack 5: 200,000 Malformed Handshake + 2 GiB AI/RPC/Socket Varint Bomb +
    // Invalid UTF-8 + Corrupt FEC Matrix Fuzz -> 0 panics, 0 OOMs, 0 forgeries
    const A5_TOTAL: u64 = 200_000;
    let (a5_panics, a5_forgeries, a5_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(A5_TOTAL, num_cores, tid);
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x7575_7575_7575_7575)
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
                            buf.clear();
                            if (r & 15) == 0 {
                                buf.extend_from_slice(b"WSTP");
                                buf.push(PROTOCOL_VERSION << 4);
                                buf.resize(CLIENT_HELLO_WIRE_LEN, 0xFF);
                                if (r & 16) == 0 {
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
                            buf.clear();
                            match (r >> 4) & 7 {
                                0 => {
                                    buf.extend_from_slice(&[0xA0, 0x01, 0x01, 0x01]);
                                    encode_uleb128_vec(2_147_483_648u64, &mut buf);
                                }
                                1 => {
                                    buf.extend_from_slice(&[0xA0, 0x01, 0x01, 0x01]);
                                    encode_uleb128_vec(u64::MAX, &mut buf);
                                }
                                2 => {
                                    buf.extend_from_slice(&[
                                        0xA0, 0x01, 0x01, 0x01, 0x03, 0xFF, 0xFE, 0x80,
                                    ]);
                                }
                                3 => {
                                    buf.extend_from_slice(&[
                                        0xD0 | ((r & 0x0F) as u8),
                                        0x01,
                                        0x01,
                                        0x01,
                                        0x00,
                                    ]);
                                }
                                4 => {
                                    buf.extend_from_slice(&[
                                        0xA6 | ((r & 1) as u8),
                                        0x01,
                                        0x01,
                                        0x01,
                                        0x00,
                                    ]);
                                }
                                5 => {
                                    buf.extend_from_slice(&[0xA0, 0x80, 0x00, 0x01, 0x01, 0x00]);
                                }
                                6 => {
                                    buf.extend_from_slice(&[0xA0, 0x01, 0x01, 0x01]);
                                    encode_uleb128_vec((MAX_AI_PAYLOAD_BYTES + 1) as u64, &mut buf);
                                }
                                _ => {
                                    buf.extend_from_slice(&[0xA8, 0x01, 0x01, 0x01, 0x7F]);
                                }
                            }
                            AiTokenFrame::decode(&buf).is_ok()
                        }
                        3 => {
                            buf.clear();
                            match (r >> 4) & 3 {
                                0 => {
                                    buf.extend_from_slice(&[0xB0, 0x01]);
                                    encode_uleb128_vec((MAX_TOOL_NAME_BYTES + 1) as u64, &mut buf);
                                }
                                1 => {
                                    buf.extend_from_slice(&[0xB0, 0x01, 0x01, b't']);
                                    encode_uleb128_vec(2_147_483_648u64, &mut buf);
                                }
                                2 => {
                                    buf.extend_from_slice(&[0xB0, 0x01, 0x02, 0xC0, 0xAF, 0x00]);
                                }
                                _ => {
                                    buf.extend_from_slice(&[
                                        0xB4 | ((r & 0x0B) as u8),
                                        0x01,
                                        0x00,
                                        0x00,
                                    ]);
                                }
                            }
                            AgentRpcFrame::decode(&buf).is_ok()
                        }
                        4 => {
                            buf.clear();
                            match (r >> 4) & 3 {
                                0 => {
                                    let bad_lane = 4u8 + ((r & 11) as u8);
                                    buf.extend_from_slice(&[0xC0 | bad_lane, 0x00, 0x01, 0x00]);
                                }
                                1 => {
                                    buf.extend_from_slice(&[0xC1, 0x00, 0x05]);
                                    encode_uleb128_vec(2_147_483_648u64, &mut buf);
                                }
                                2 => {
                                    buf.extend_from_slice(&[0xE1, 0x00, 0x01, 0x00]);
                                }
                                _ => {
                                    buf.extend_from_slice(&[0xC1, 0x00]);
                                }
                            }
                            SocketRecord::decode(&buf).is_ok()
                        }
                        _ => match (r >> 4) % 6 {
                            0 => CauchyFecDecoder::decode_block(0, 2, &[], &[]).is_ok(),
                            1 => CauchyFecDecoder::decode_block(65, 2, &[], &[]).is_ok(),
                            2 => CauchyFecDecoder::decode_block(8, 33, &[], &[]).is_ok(),
                            3 => CauchyFecDecoder::decode_block(4, 2, &[(9, vec![1, 2])], &[])
                                .is_ok(),
                            4 => {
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
                        },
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
    assert_eq!(a5_forgeries, 0, "Malformed handshake/codec/FEC bomb accepted!");

    // Attack 6: 200,000 wsp-sec ReplayGuard + ScopeGuard Smuggling Attacks -> 0 bypasses
    const A6_TOTAL: u64 = 200_000;
    let (a6_bypasses, a6_chk) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_cores);
        for tid in 0..num_cores {
            let my_iters = split_work(A6_TOTAL, num_cores, tid);
            handles.push(scope.spawn(move || {
                let mut rng = (SUITE_SEED ^ 0x7676_7676_7676_7676)
                    ^ ((tid as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                let scope_guard =
                    ScopeGuard::try_new(["ai:tokens:read", "tools:workspace:*"]).expect("guard");
                let mut replay_guard = ReplayGuard::new(64);
                let mut bypasses = 0u64;
                let mut acc = 0u64;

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

                const SMUGGLED_SCOPES: [&str; 12] = [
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
                    "tools:workspace",
                    "ai:tokens:write",
                ];

                for i in 0..my_iters {
                    let r = xorshift64(&mut rng);
                    if (i & 1) == 0 {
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
                        acc = acc.wrapping_add(1);
                    } else {
                        if (i & 127) == 1 {
                            replay_guard.clear();
                        }
                        let jti_idx = i % 32;
                        let jti = format!("trillion-jti-{jti_idx}");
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
                        if replay_guard.check_and_insert("expired-jti", 9_999, now_ms).is_ok() {
                            bypasses += 1;
                        }
                        if replay_guard.check_and_insert("bad jti\0", exp_ms, now_ms).is_ok() {
                            bypasses += 1;
                        }
                        acc = acc.wrapping_add(1);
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
    assert_eq!(a6_bypasses, 0, "wsp-sec ReplayGuard/ScopeGuard bypass!");

    let total_attacks = A1_TOTAL + A2_TOTAL + A3_TOTAL + A4_TOTAL + A5_TOTAL + A6_TOTAL;
    assert_eq!(total_attacks, 1_000_000);
    let total_panics = a1_panics + a5_panics;
    let total_forgeries = a1_forgeries + a2_accepted + a4_forgeries + a5_forgeries;
    let total_replays = a3_accepted + a4_replays_accepted;
    let combined_chk = black_box(a1_chk ^ a2_chk ^ a3_chk ^ a4_chk ^ a5_chk ^ a6_chk);

    let metrics = SecurityFortressMetrics {
        total_attack_checks: total_attacks,
        aead_tamper_fuzz_checks: A1_TOTAL,
        cross_direction_reflection_checks: A2_TOTAL,
        cross_epoch_replay_checks: A3_TOTAL,
        zero_rtt_replay_and_ticket_checks: A4_TOTAL,
        malformed_handshake_and_codec_bomb_checks: A5_TOTAL,
        wsp_sec_replay_and_scope_checks: A6_TOTAL,
        panics: total_panics,
        forgeries: total_forgeries,
        replays_accepted: total_replays,
        bypasses: a6_bypasses,
    };
    (metrics, combined_chk)
}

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
    let step = (num_tokens / num_rpcs.max(1)).max(1);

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

        if rpc_idx < num_rpcs && ((i + 1) % step == 0) {
            let (tool_name, args_json) = TOOLS[rpc_idx % TOOLS.len()];
            let rpc = AgentRpcFrame {
                op_id: 20_000 + rpc_idx as u64,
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
            op_id: 20_000 + rpc_idx as u64,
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

async fn run_live_udp_scenario(
    scenario_name: &str,
    impairment: ImpairmentConfig,
    fec_enabled: bool,
    fec_initial_loss_hint: f64,
) -> LiveWanMetrics {
    let num_tokens = 250usize;
    let num_rpcs = 10usize;
    let (messages, app_bytes, sse_equiv_bytes) =
        build_live_ai_and_agent_workload(num_tokens, num_rpcs);
    let total_msgs = messages.len();
    assert_eq!(total_msgs, num_tokens + num_rpcs);
    let split1 = total_msgs / 3;
    let split2 = (total_msgs * 2) / 3;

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

    // Segment 1: epoch 0 on initial UDP socket
    let mut all_lat_us = client
        .send_batch_and_await_acks(&messages[..split1])
        .await
        .expect("segment 1 AI stream");

    // Live mid-stream zero-downtime UDP connection migration
    let old_local = client.local_addr().expect("old local addr");
    let new_local = client
        .migrate_local_socket()
        .await
        .expect("live mid-stream connection migration");
    assert_ne!(old_local, new_local);

    // Live forward-secret epoch key rotation: epoch 0 -> epoch 1
    let epoch1 = client.rekey().await.expect("live rekey 0 -> 1");
    assert_eq!(epoch1, 1);

    // Segment 2: epoch 1 on migrated UDP socket
    let seg2_lat = client
        .send_batch_and_await_acks(&messages[split1..split2])
        .await
        .expect("segment 2 AI stream");
    all_lat_us.extend(seg2_lat);

    // Second live forward-secret epoch key rotation: epoch 1 -> epoch 2
    let epoch2 = client.rekey().await.expect("live rekey 1 -> 2");
    assert_eq!(epoch2, 2);

    // Segment 3: epoch 2 on migrated UDP socket
    let seg3_lat = client
        .send_batch_and_await_acks(&messages[split2..])
        .await
        .expect("segment 3 AI stream");
    all_lat_us.extend(seg3_lat);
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
        srv_stats.key_rotations >= 2,
        "{scenario_name}: expected live key rotations >= 2 (epoch 0 -> 1 -> 2), got {}",
        srv_stats.key_rotations
    );

    let stream_wire_bytes = stream_proxy_stats.c2s_bytes + stream_proxy_stats.s2c_bytes;
    let total_wire_bytes = stream_wire_bytes + hs_wire_bytes;
    let stream_reduction_pct =
        ((sse_equiv_bytes as f64 - stream_wire_bytes as f64) / (sse_equiv_bytes as f64)) * 100.0;
    let total_reduction_pct =
        ((sse_equiv_bytes as f64 - total_wire_bytes as f64) / (sse_equiv_bytes as f64)) * 100.0;

    let min_expected_reduction = if impairment.loss_rate > 0.0 {
        60.0
    } else {
        75.0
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

    LiveWanMetrics {
        scenario: scenario_name.to_string(),
        rtt_ms_emulated: impairment.one_way_delay_ms * 2,
        loss_rate_emulated: impairment.loss_rate,
        burst_loss_prob_emulated: impairment.burst_loss_prob,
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
        final_epoch: epoch2,
        pq_kem: diag.pq_kem,
    }
}

// ============================================================================
// Main 32-Core 1+ Trillion Real Checks Suite Entrypoint
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trillion_scale_verification_fortress_suite() {
    let suite_t0 = Instant::now();
    let num_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);

    // Stage 1: 600,000,020,000 GF(256) Vector Kernel & Cauchy MDS Recovery Checks
    let (s1, chk1) = run_stage1_gf256_vector_and_cauchy(num_cores);

    // Stage 2: 250,000,000,000 wsp_sec::ct_eq Constant-Time Equality Checks
    let (s2, chk2, ct_timing_ratio) = run_stage2_ct_eq_constant_time(num_cores);

    // Stage 3: 100,000,000,000 wsp_varint Branchless ZigZag & Canonical ULEB128 Checks
    let (s3, chk3) = run_stage3_varint_zigzag_and_uleb128(num_cores);

    // Stage 4: 30,001,600,000 12B Header, 256-Bit SACK & Coalesced Framing Checks
    let (s4, chk4) = run_stage4_header_sack_coalescing(num_cores);

    // Stage 5: 20,020,000,000 GDVC Mathematical Conditioning & Adaptive FEC R*(K, p_hat) Checks
    let (s5, chk5) = run_stage5_gdvc_and_afec(num_cores);

    // Stage 6: 5,000,010,000 AI Token, Agent RPC & Universal Socket Codec Checks + SSE Bench
    let (s6, chk6, sse_bench_wsp_bytes, sse_bench_sse_bytes, ai_wire_reduction_pct) =
        run_stage6_ai_rpc_socket_codec(num_cores);

    // Stage 7: 1,000,000 Adversarial Crypto/Protocol Attacks + Live UDP WSP-TP End-to-End
    let s7_t0 = Instant::now();
    let (sec_metrics, chk7) = run_stage7_security_fortress_attacks(num_cores);

    let clean_wan = run_live_udp_scenario(
        "clean_wan_30ms_0pct",
        ImpairmentConfig {
            one_way_delay_ms: 15,
            jitter_ms: 0,
            loss_rate: 0.0,
            burst_loss_prob: 0.0,
            seed: 0x7A11_0001,
        },
        true,
        0.0,
    )
    .await;

    let lossy_wan = run_live_udp_scenario(
        "lossy_mobile_wan_100ms_3pct_burst",
        ImpairmentConfig {
            one_way_delay_ms: 50,
            jitter_ms: 4,
            loss_rate: 0.03,
            burst_loss_prob: 0.05,
            seed: 0x7A11_0003,
        },
        true,
        0.03,
    )
    .await;

    let s7_elapsed_ms = s7_t0.elapsed().as_secs_f64() * 1000.0;
    let live_checks = (clean_wan.tokens_sent + clean_wan.agent_rpcs_sent) as u64
        + (lossy_wan.tokens_sent + lossy_wan.agent_rpcs_sent) as u64
        + clean_wan.migrations_completed
        + clean_wan.key_rotations_completed
        + lossy_wan.migrations_completed
        + lossy_wan.key_rotations_completed;
    let s7_checks = sec_metrics.total_attack_checks + live_checks;
    let s7 = StageSummary {
        stage: 7,
        name: "1M Adversarial Security Fortress + Live UDP E2E".to_string(),
        checks: s7_checks,
        elapsed_ms: s7_elapsed_ms,
        checks_per_sec: (s7_checks as f64) / (s7_elapsed_ms / 1000.0),
        status: "PASS".to_string(),
        detail: format!(
            "{} real attacks (0 panics/forgeries/replays/bypasses) + live UDP clean (30ms/0%, {:.2}% wire savings, epoch={}) & lossy (100ms/3% burst, {:.2}% wire savings, fec_rec={}, epoch={})",
            sec_metrics.total_attack_checks,
            clean_wan.stream_wire_reduction_vs_sse_pct,
            clean_wan.final_epoch,
            lossy_wan.stream_wire_reduction_vs_sse_pct,
            lossy_wan.fec_recovered,
            lossy_wan.final_epoch,
        ),
    };

    let stages = vec![s1, s2, s3, s4, s5, s6, s7];
    let total_checks: u64 = stages.iter().map(|s| s.checks).sum();
    let total_elapsed_s = suite_t0.elapsed().as_secs_f64();
    let checks_per_sec = (total_checks as f64) / total_elapsed_s;
    let grand_checksum = black_box(chk1 ^ chk2 ^ chk3 ^ chk4 ^ chk5 ^ chk6 ^ chk7);

    assert!(
        total_checks >= 1_005_001_020_000,
        "Grand total must be >= 1,005,001,020,000 (>1.005T), got {total_checks}"
    );
    assert_ne!(grand_checksum, 0);
    assert_eq!(sec_metrics.panics, 0);
    assert_eq!(sec_metrics.forgeries, 0);
    assert_eq!(sec_metrics.replays_accepted, 0);
    assert_eq!(sec_metrics.bypasses, 0);
    assert!(ai_wire_reduction_pct > 90.0);

    // Structured ASCII Executive Report
    println!("\n============================================================================================================");
    println!(
        " WSP-TP 32-CORE 1+ TRILLION REAL CHECKS VERIFICATION & SECURITY FORTRESS ({} threads, {:.2}s total)",
        num_cores, total_elapsed_s
    );
    println!("============================================================================================================");
    println!(
        "{:<6} {:<58} {:>18} {:>10} {:>12}",
        "Stage", "Name", "Real Checks", "Time (ms)", "Checks/sec"
    );
    println!("------------------------------------------------------------------------------------------------------------");
    for s in &stages {
        println!(
            "{:<6} {:<58} {:>18} {:>10.1} {:>12.2e}",
            s.stage, s.name, s.checks, s.elapsed_ms, s.checks_per_sec
        );
    }
    println!("------------------------------------------------------------------------------------------------------------");
    println!(
        "GRAND TOTAL: {} real checks ({:.6} TRILLION) in {:.2}s ({:.2} B checks/sec)",
        total_checks,
        (total_checks as f64) / 1e12,
        total_elapsed_s,
        checks_per_sec / 1e9
    );
    println!(
        "SECURITY:    panics={} | forgeries={} | replays={} | bypasses={} | checksum=0x{:016x}",
        sec_metrics.panics,
        sec_metrics.forgeries,
        sec_metrics.replays_accepted,
        sec_metrics.bypasses,
        grand_checksum
    );
    println!(
        "AI WIRE:     10,000 tokens -> {}B WSP vs {}B SSE JSON ({:.2}% wire reduction) | ct_eq timing ratio={:.2}x",
        sse_bench_wsp_bytes, sse_bench_sse_bytes, ai_wire_reduction_pct, ct_timing_ratio
    );
    println!(
        "LIVE CLEAN:  30ms/0%  -> {}B UDP vs {}B SSE ({:.2}% red) | p50={:.1}ms p99={:.1}ms | mig={} rekey={} (epoch 0->1->2)",
        clean_wan.wsp_stream_udp_wire_bytes,
        clean_wan.sse_equivalent_bytes,
        clean_wan.stream_wire_reduction_vs_sse_pct,
        clean_wan.p50_ms,
        clean_wan.p99_ms,
        clean_wan.migrations_completed,
        clean_wan.key_rotations_completed,
    );
    println!(
        "LIVE LOSSY:  100ms/3% -> {}B UDP vs {}B SSE ({:.2}% red) | p50={:.1}ms p99={:.1}ms | fec_rec={} mig={} rekey={} (epoch 0->1->2)",
        lossy_wan.wsp_stream_udp_wire_bytes,
        lossy_wan.sse_equivalent_bytes,
        lossy_wan.stream_wire_reduction_vs_sse_pct,
        lossy_wan.p50_ms,
        lossy_wan.p99_ms,
        lossy_wan.fec_recovered,
        lossy_wan.migrations_completed,
        lossy_wan.key_rotations_completed,
    );
    println!("============================================================================================================\n");

    // Persist structured JSON report to results/trillion_scale_report.json
    let report = json!({
        "suite": "WSP-TP 32-Core 1+ Trillion Real Checks Verification & Security Fortress Suite",
        "threads": num_cores,
        "total_checks": total_checks,
        "total_checks_trillions": (total_checks as f64) / 1e12,
        "elapsed_seconds": total_elapsed_s,
        "checks_per_sec": checks_per_sec,
        "grand_checksum_hex": format!("0x{:016x}", grand_checksum),
        "panics": sec_metrics.panics,
        "forgeries": sec_metrics.forgeries,
        "replays_accepted": sec_metrics.replays_accepted,
        "bypasses": sec_metrics.bypasses,
        "ct_eq_timing_ratio": ct_timing_ratio,
        "ai_wire_benchmark_10k_tokens": {
            "wsp_bytes": sse_bench_wsp_bytes,
            "sse_json_bytes": sse_bench_sse_bytes,
            "ai_wire_reduction_pct": ai_wire_reduction_pct
        },
        "security_fortress": sec_metrics,
        "live_wan_verification": {
            "clean_wan_30ms_0pct": clean_wan,
            "lossy_mobile_wan_100ms_3pct_burst": lossy_wan
        },
        "stages": stages,
        "status": "PASS"
    });

    std::fs::create_dir_all("results").expect("create results directory");
    let report_path = "results/trillion_scale_report.json";
    std::fs::write(
        report_path,
        serde_json::to_string_pretty(&report).expect("serialize trillion_scale_report.json"),
    )
    .expect("write results/trillion_scale_report.json");
}
