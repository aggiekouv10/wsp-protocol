use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wsp::auth::AuthManager;
use wsp::bench::shaper::{start_tcp_shaper, start_udp_shaper, NetworkProfile};
use wsp::bindings::quic::{start_quic_server, QuicWspClient};
use wsp::bindings::webtransport::{start_webtransport_server, WebTransportClient};
use wsp::bindings::ws::{start_ws_server, WsWspClient};
use wsp::bindings::{
    caps_from_opts, decode_auth_ok_v1, decode_snapshot_chunk_v1, encode_auth_req_v1,
    encode_heartbeat_v1, ClientStreamItem,
};
use wsp::codec::binary::{decode_invoke, encode_json_value};
use wsp::codec::CodecStreamState;
use wsp::contract::{
    ActionStatus, AiContextOpReq, AuthReqV1, Capabilities, CompressionMode, ErrorCode, InvokeReq,
    Limits, MsgType, OptimizationFlags, PatchMsg, PatchOp, PositionRecord, QuoteRecord,
    RecordValue, ResourceCursor, ResourceKind, SessionResumeReq, SnapshotMsg, SubscribeReq,
    WireFrameV1, FLAG_BINARY_PAYLOAD, FLAG_COMPRESSED,
};
use wsp::engine::{StreamEvent, WspEngine};
use wsp::storage::Storage;
use wsp::tls::LabTlsMaterial;

fn make_engine() -> WspEngine {
    let storage = Storage::open_in_memory().expect("mem sqlite");
    let auth = AuthManager::new_phase0_fixture();
    WspEngine::new(storage, auth, Limits::default(), "epoch-probe-1")
}

#[test]
fn probe_cross_lang_differential_edge_cases() {
    let limits = Limits::default();
    let opts_bin = OptimizationFlags {
        compact_binary_delta: true,
        compression_mode: CompressionMode::None,
        stream_isolation: false,
    };
    let mut rust_enc = CodecStreamState::new(opts_bin, limits.clone());

    // 1. Edge-case QuoteRecord & PositionRecord deltas from Rust -> JS
    let snap = SnapshotMsg {
        resource: ResourceKind::Quotes,
        epoch: "ep-r1".to_string(),
        revision: 10,
        records: vec![
            RecordValue::Quote(QuoteRecord {
                symbol: "AAPL".to_string(),
                bid_cents: -500,
                ask_cents: -490,
                last_cents: -495,
                volume: 100,
                ts_ms: 1_700_000_000_000,
                seq: 10,
                note: "custom-note".to_string(),
            }),
            RecordValue::Quote(QuoteRecord {
                symbol: "SYM999".to_string(),
                bid_cents: i64::MIN,
                ask_cents: i64::MAX,
                last_cents: 0,
                volume: u64::MAX,
                ts_ms: 0,
                seq: 10,
                note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
            }),
            RecordValue::Quote(QuoteRecord {
                symbol: "東京🚀".to_string(),
                bid_cents: 0,
                ask_cents: 1,
                last_cents: 0,
                volume: 0,
                ts_ms: 0,
                seq: 10,
                note: "".to_string(),
            }),
        ],
    };
    let rf1 = rust_enc
        .encode_stream_event_v1(&StreamEvent::Snapshot(snap), 1, None)
        .unwrap();

    let patch = PatchMsg {
        resource: ResourceKind::Quotes,
        epoch: "ep-r1".to_string(),
        base_revision: 10,
        end_revision: 11,
        ops: vec![
            PatchOp {
                revision: 11,
                key: "AAPL".to_string(),
                value: RecordValue::Quote(QuoteRecord {
                    symbol: "AAPL".to_string(),
                    bid_cents: -1234,
                    ask_cents: -1200,
                    last_cents: -1210,
                    volume: 50, // decreased volume!
                    ts_ms: 1_700_000_000_050,
                    seq: 11,
                    note: "custom-note".to_string(),
                }),
            },
            PatchOp {
                revision: 11,
                key: "SYM999".to_string(),
                value: RecordValue::Quote(QuoteRecord {
                    symbol: "SYM999".to_string(),
                    bid_cents: i64::MAX,
                    ask_cents: i64::MIN,
                    last_cents: -1,
                    volume: 1,
                    ts_ms: u64::MAX,
                    seq: 11,
                    note: "new-note".to_string(),
                }),
            },
            PatchOp {
                revision: 11,
                key: "UNSEEN".to_string(),
                value: RecordValue::Quote(QuoteRecord {
                    symbol: "UNSEEN".to_string(),
                    bid_cents: -1,
                    ask_cents: 1,
                    last_cents: 0,
                    volume: 42,
                    ts_ms: 99,
                    seq: 11,
                    note: "".to_string(),
                }),
            },
        ],
    };
    let rf2 = rust_enc
        .encode_stream_event_v1(&StreamEvent::Patch(patch), 1, None)
        .unwrap();
    let rf3 = rust_enc
        .encode_stream_event_v1(
            &StreamEvent::Patch(PatchMsg {
                resource: ResourceKind::Quotes,
                epoch: "ep-r1".to_string(),
                base_revision: 11,
                end_revision: 11,
                ops: vec![],
            }),
            1,
            None,
        )
        .unwrap();

    // 2. Binary JSON values
    let bjson_vals = vec![
        json!(null),
        json!(false),
        json!(true),
        json!(-0.0_f64),
        json!(-123.456789_f64),
        json!(5e-324_f64), // subnormal
        json!(i64::MIN),
        json!(i64::MAX),
        json!(u64::MAX),
        json!((1_i64 << 53) + 1),
    ];
    let rust_bjson_hex: Vec<String> = bjson_vals
        .iter()
        .map(|v| {
            let mut buf = Vec::new();
            encode_json_value(v, 1, 16, &mut buf).unwrap();
            hex::encode(buf)
        })
        .collect();

    // Depth 16 vs 17 in Rust
    let mut d16 = json!(42);
    for _ in 0..15 {
        d16 = json!([d16]);
    }
    let mut d17 = json!(42);
    for _ in 0..16 {
        d17 = json!([d17]);
    }
    let mut tmp = Vec::new();
    encode_json_value(&d16, 1, 16, &mut tmp).expect("rust depth 16 ok");
    let err17 = encode_json_value(&d17, 1, 16, &mut tmp).unwrap_err();
    assert_eq!(err17.code, ErrorCode::JsonDepthExceeded);

    // 3. Multi-frame DeflateStream with interleaved incompressible/bypassed frames
    let opts_def = OptimizationFlags {
        compact_binary_delta: false,
        compression_mode: CompressionMode::DeflateStream,
        stream_isolation: false,
    };
    let mut rust_def_enc = CodecStreamState::new(opts_def, limits.clone());
    // Deterministic high-entropy incompressible payloads (small and > 8192 bytes!)
    let mut incomp_small = vec![0u8; 64];
    for (i, b) in incomp_small.iter_mut().enumerate() {
        *b = ((i as u32 * 1664525 + 1013904223) >> 16) as u8;
    }
    let mut incomp_big = vec![0u8; 9000];
    let mut state: u32 = 0xDEADBEEF;
    for b in &mut incomp_big {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        *b = (state >> 24) as u8;
    }
    let comp_1 = b"{\"symbol\":\"SYM000\",\"bid\":10000,\"note\":\"WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001\"}".repeat(4);
    let comp_2 = b"{\"symbol\":\"SYM001\",\"bid\":10000,\"note\":\"WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001\"}".repeat(4);
    let comp_wrap_a = b"{\"symbol\":\"WRAP_A\",\"bid\":12345,\"note\":\"WSP_SLIDING_WINDOW_WRAPAROUND_TOKEN_ALPHA_001\"}".repeat(220); // ~19.8 KiB
    let comp_wrap_b = b"{\"symbol\":\"WRAP_B\",\"bid\":67890,\"note\":\"WSP_SLIDING_WINDOW_WRAPAROUND_TOKEN_BETA_002\"}".repeat(220); // ~19.6 KiB (>32 KiB window total!)
    let auth_raw = b"{\"token\":\"tok-tenant-a-client-00\"}".to_vec();

    let df1 = rust_def_enc.encode_frame(MsgType::Patch, 1, &comp_1, 0, vec![], None).unwrap();
    let df2 = rust_def_enc.encode_frame(MsgType::Patch, 1, &incomp_small, 0, vec![], None).unwrap();
    let df3 = rust_def_enc.encode_frame(MsgType::Auth, 1, &auth_raw, 0, vec![], None).unwrap();
    let df4 = rust_def_enc.encode_frame(MsgType::Patch, 1, &incomp_big, 0, vec![], None).unwrap();
    let df5 = rust_def_enc.encode_frame(MsgType::Patch, 1, &comp_2, 0, vec![], None).unwrap();
    let df6 = rust_def_enc.encode_frame(MsgType::Patch, 1, &comp_wrap_a, 0, vec![], None).unwrap();
    let df7 = rust_def_enc.encode_frame(MsgType::Patch, 1, &comp_wrap_b, 0, vec![], None).unwrap();

    // Verify df2, df3, df4 were indeed NOT compressed, and df1, df5, df6, df7 WERE compressed
    assert_ne!(WireFrameV1::decode_slice(&df1, &limits).unwrap().flags & FLAG_COMPRESSED, 0);
    assert_eq!(WireFrameV1::decode_slice(&df2, &limits).unwrap().flags & FLAG_COMPRESSED, 0);
    assert_eq!(WireFrameV1::decode_slice(&df3, &limits).unwrap().flags & FLAG_COMPRESSED, 0);
    assert_eq!(WireFrameV1::decode_slice(&df4, &limits).unwrap().flags & FLAG_COMPRESSED, 0);
    assert_ne!(WireFrameV1::decode_slice(&df5, &limits).unwrap().flags & FLAG_COMPRESSED, 0);
    assert_ne!(WireFrameV1::decode_slice(&df6, &limits).unwrap().flags & FLAG_COMPRESSED, 0);
    assert_ne!(WireFrameV1::decode_slice(&df7, &limits).unwrap().flags & FLAG_COMPRESSED, 0);

    let js_deflate_inputs = vec![
        json!({"msgType": 0x05, "hex": hex::encode(&comp_1)}),
        json!({"msgType": 0x05, "hex": hex::encode(&incomp_small)}),
        json!({"msgType": 0x01, "hex": hex::encode(&auth_raw)}),
        json!({"msgType": 0x05, "hex": hex::encode(&incomp_big)}),
        json!({"msgType": 0x05, "hex": hex::encode(&comp_2)}),
        json!({"msgType": 0x05, "hex": hex::encode(&comp_wrap_a)}),
        json!({"msgType": 0x05, "hex": hex::encode(&comp_wrap_b)}),
    ];

    let req_json = json!({
        "rust_delta_frames_hex": [hex::encode(&rf1), hex::encode(&rf2), hex::encode(&rf3)],
        "rust_bjson_hex": rust_bjson_hex,
        "rust_deflate_stream_hex": [
            hex::encode(&df1),
            hex::encode(&df2),
            hex::encode(&df3),
            hex::encode(&df4),
            hex::encode(&df5),
            hex::encode(&df6),
            hex::encode(&df7),
        ],
        "js_deflate_inputs_hex": js_deflate_inputs,
    });

    struct TempFileGuard(std::path::PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let codec_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("sdk")
        .join("ts")
        .join("wsp-codec.mjs");
    let codec_url = format!(
        "file:///{}",
        codec_path.to_string_lossy().replace('\\', "/").trim_start_matches('/')
    );
    let driver_path = std::env::temp_dir().join(format!("wsp_diff_driver_{}.mjs", std::process::id()));
    let _driver_guard = TempFileGuard(driver_path.clone());
    let driver_js = r#"
import fs from "node:fs";
const codecUrl = process.argv[2];
const {
  CodecStreamState,
  CompressionMode,
  MsgTypeV1,
  decodeBinaryJsonValue,
  decodeFrameV1,
  encodeBinaryJsonValue,
  bytesToHex,
  hexToBytes,
} = await import(codecUrl);

const input = JSON.parse(fs.readFileSync(0, "utf8"));
const results = {};

if (input.rust_delta_frames_hex) {
  const dec = new CodecStreamState({
    compact_binary_delta: true,
    compression_mode: CompressionMode.NONE,
  });
  const decoded = [];
  for (const hex of input.rust_delta_frames_hex) {
    const f = decodeFrameV1(hexToBytes(hex));
    decoded.push({
      msgType: f.msgType,
      flags: f.flags,
      payload: dec.decodeMessage(f),
    });
  }
  results.js_decoded_delta_frames = JSON.parse(
    JSON.stringify(decoded, (_, v) => (typeof v === "bigint" ? `__BIGINT__${v.toString()}` : v))
  );
}

{
  const enc = new CodecStreamState({
    compact_binary_delta: true,
    compression_mode: CompressionMode.NONE,
  });
  const snap = {
    resource: "quotes",
    epoch: "ep-edge",
    revision: 1,
    records: [
      {
        kind: "quote",
        symbol: "AAPL",
        bid_cents: -500,
        ask_cents: -490,
        last_cents: -495,
        volume: 100n,
        ts_ms: 1700000000000n,
        seq: 1n,
        note: "custom-note-1",
      },
      {
        kind: "quote",
        symbol: "SYM1000",
        bid_cents: -9223372036854775808n,
        ask_cents: 9223372036854775807n,
        last_cents: 0n,
        volume: 18446744073709551615n,
        ts_ms: 0n,
        seq: 1n,
        note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001",
      },
    ],
  };
  const f1 = enc.encodeMessage(MsgTypeV1.Snapshot, 1n, snap);
  const patch1 = {
    resource: "quotes",
    epoch: "ep-edge",
    base_revision: 1,
    end_revision: 2,
    ops: [
      {
        revision: 2,
        key: "AAPL",
        value: {
          kind: "quote",
          symbol: "AAPL",
          bid_cents: -1000,
          ask_cents: -980,
          last_cents: -990,
          volume: 200n,
          ts_ms: 1700000000050n,
          seq: 2n,
          note: "custom-note-1",
        },
      },
      {
        revision: 2,
        key: "SYM1000",
        value: {
          kind: "quote",
          symbol: "SYM1000",
          bid_cents: 9223372036854775807n,
          ask_cents: -9223372036854775808n,
          last_cents: -1n,
          volume: 5n,
          ts_ms: 100n,
          seq: 2n,
          note: "changed-note",
        },
      },
    ],
  };
  const f2 = enc.encodeMessage(MsgTypeV1.Patch, 1n, patch1);
  const emptyPatch = {
    resource: "quotes",
    epoch: "ep-edge",
    base_revision: 2,
    end_revision: 2,
    ops: [],
  };
  const f3 = enc.encodeMessage(MsgTypeV1.Patch, 1n, emptyPatch);
  const emptyChunk = {
    resource: "positions",
    epoch: "ep-edge",
    revision: 0,
    chunk_index: 0,
    total_chunks: 1,
    records: [],
  };
  const f4 = enc.encodeMessage(MsgTypeV1.SnapshotChunk, 1n, emptyChunk);
  const posPatch1 = {
    resource: "positions",
    epoch: "ep-edge",
    base_revision: 0,
    end_revision: 1,
    ops: [
      {
        revision: 1,
        key: "custom-key-1",
        value: {
          kind: "position",
          account_id: "acct-1",
          tenant_id: "ten-1",
          symbol: "POS100",
          qty: -500,
          avg_price_cents: -100,
          unrealized_pnl_cents: -9223372036854775808n,
          margin_used_cents: 9223372036854775807n,
          updated_rev: 1n,
        },
      },
    ],
  };
  const f5 = enc.encodeMessage(MsgTypeV1.Patch, 1n, posPatch1);
  const posPatch2 = {
    resource: "positions",
    epoch: "ep-edge",
    base_revision: 1,
    end_revision: 2,
    ops: [
      {
        revision: 2,
        key: "custom-key-1",
        value: {
          kind: "position",
          account_id: "acct-2",
          tenant_id: "ten-1",
          symbol: "POS100",
          qty: 500,
          avg_price_cents: -100,
          unrealized_pnl_cents: 9223372036854775807n,
          margin_used_cents: -9223372036854775808n,
          updated_rev: 2n,
        },
      },
    ],
  };
  const f6 = enc.encodeMessage(MsgTypeV1.Patch, 1n, posPatch2);
  results.js_edge_frames_hex = [f1, f2, f3, f4, f5, f6].map(bytesToHex);
}

if (input.rust_bjson_hex) {
  results.js_bjson_results = input.rust_bjson_hex.map((hex) => {
    try {
      const v = decodeBinaryJsonValue(hexToBytes(hex), 16);
      return {
        ok: true,
        val: JSON.parse(
          JSON.stringify(v, (_, x) => {
            if (typeof x === "bigint") return `__BIGINT__${x.toString()}`;
            if (typeof x === "number" && Object.is(x, -0)) return "__NEG_ZERO__";
            return x;
          })
        ),
      };
    } catch (e) {
      return { ok: false, code: e.code, msg: e.message };
    }
  });
}

{
  const cases = [
    { name: "neg_zero", val: -0 },
    { name: "subnormal", val: 5e-324 },
    { name: "neg_float", val: -123.456789 },
    { name: "i64_min", val: -9223372036854775808n },
    { name: "i64_max", val: 9223372036854775807n },
    { name: "u64_max", val: 18446744073709551615n },
  ];
  results.js_bjson_edge_hex = cases.map((c) => ({
    name: c.name,
    hex: bytesToHex(encodeBinaryJsonValue(c.val, 16)),
  }));

  let d16 = 42;
  for (let i = 0; i < 15; i++) d16 = [d16];
  let d17 = 42;
  for (let i = 0; i < 16; i++) d17 = [d17];
  results.js_depth16_hex = bytesToHex(encodeBinaryJsonValue(d16, 16));
  try {
    encodeBinaryJsonValue(d17, 16);
    results.js_depth17_encoded = true;
  } catch (e) {
    results.js_depth17_encoded = false;
    results.js_depth17_err = e.code;
  }

  results.js_nonfinite_checks = [
    { name: "nan", val: Number.NaN },
    { name: "inf", val: Number.POSITIVE_INFINITY },
    { name: "neg_inf", val: Number.NEGATIVE_INFINITY },
  ].map((c) => {
    try {
      const b = encodeBinaryJsonValue(c.val, 16);
      return { name: c.name, accepted: true, hex: bytesToHex(b) };
    } catch (e) {
      return { name: c.name, accepted: false, code: e.code ?? null, msg: e.message };
    }
  });
}

if (input.rust_deflate_stream_hex) {
  const dec = new CodecStreamState({
    compact_binary_delta: false,
    compression_mode: CompressionMode.DEFLATE_STREAM,
  });
  const decoded = [];
  for (const hex of input.rust_deflate_stream_hex) {
    const f = decodeFrameV1(hexToBytes(hex));
    const raw = dec.decodeFramePayload(f);
    decoded.push({
      msgType: f.msgType,
      compressed: (f.flags & 0x04) !== 0,
      hex: bytesToHex(raw),
    });
  }
  results.js_decoded_deflate_stream = decoded;
}

if (input.js_deflate_inputs_hex) {
  const enc = new CodecStreamState({
    compact_binary_delta: false,
    compression_mode: CompressionMode.DEFLATE_STREAM,
  });
  const frames = [];
  for (const item of input.js_deflate_inputs_hex) {
    const raw = hexToBytes(item.hex);
    const bytes = enc.encodeFrame(item.msgType, 1n, raw);
    const f = decodeFrameV1(bytes);
    frames.push({
      compressed: (f.flags & 0x04) !== 0,
      hex: bytesToHex(bytes),
    });
  }
  results.js_encoded_deflate_stream = frames;
}

process.stdout.write(JSON.stringify(results));
"#;
    std::fs::write(&driver_path, driver_js).expect("write temp mjs");

    let mut child = Command::new("node")
        .arg(&driver_path)
        .arg(&codec_url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(req_json.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait node");
    if !out.status.success() {
        panic!(
            "node diff_driver failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let resp: Value = serde_json::from_slice(&out.stdout).expect("parse node json");

    // Verify JS-decoded Rust delta frames
    let js_decoded = resp["js_decoded_delta_frames"].as_array().unwrap();
    assert_eq!(js_decoded.len(), 3);
    assert_eq!(js_decoded[1]["payload"]["ops"][1]["value"]["bid_cents"], format!("__BIGINT__{}", i64::MAX));
    assert_eq!(js_decoded[1]["payload"]["ops"][1]["value"]["ask_cents"], format!("__BIGINT__{}", i64::MIN));
    assert_eq!(js_decoded[1]["payload"]["ops"][1]["value"]["ts_ms"], format!("__BIGINT__{}", u64::MAX));
    assert_eq!(js_decoded[2]["payload"]["ops"].as_array().unwrap().len(), 0);

    // Verify Rust decodes JS edge-case frames
    let mut rust_dec = CodecStreamState::new(opts_bin, limits.clone());
    let js_edge = resp["js_edge_frames_hex"].as_array().unwrap();
    assert_eq!(js_edge.len(), 6);
    for (idx, h) in js_edge.iter().enumerate() {
        let bytes = hex::decode(h.as_str().unwrap()).unwrap();
        let frame = WireFrameV1::decode_slice(&bytes, &limits).unwrap();
        if frame.msg_type == MsgType::SnapshotChunk {
            let raw = rust_dec.decode_frame_payload(&frame).unwrap();
            let chunk = decode_snapshot_chunk_v1(
                (frame.flags & FLAG_BINARY_PAYLOAD) != 0,
                &raw,
                &limits,
            )
            .unwrap();
            rust_dec
                .recv_deltas
                .seed_from_snapshot(&chunk.resource, &chunk.records);
            assert!(chunk.records.is_empty());
        } else {
            let ev = rust_dec.decode_stream_event_v1(&frame).unwrap();
            if idx == 1 {
                if let StreamEvent::Patch(ref p) = ev {
                    if let RecordValue::Quote(q) = &p.ops[1].value {
                        assert_eq!(q.bid_cents, i64::MAX);
                        assert_eq!(q.ask_cents, i64::MIN);
                        assert_eq!(q.last_cents, -1);
                        assert_eq!(q.volume, 5);
                    } else {
                        panic!("expected quote");
                    }
                }
            }
            if idx == 5 {
                if let StreamEvent::Patch(ref p) = ev {
                    assert_eq!(p.ops[0].key, "custom-key-1");
                    if let RecordValue::Position(pos) = &p.ops[0].value {
                        assert_eq!(pos.account_id, "acct-2");
                        assert_eq!(pos.qty, 500);
                        assert_eq!(pos.unrealized_pnl_cents, i64::MAX);
                        assert_eq!(pos.margin_used_cents, i64::MIN);
                    } else {
                        panic!("expected pos");
                    }
                }
            }
        }
    }

    // Verify JS binary JSON edge cases decoded by Rust (via decode_invoke wrapper)
    let wrap_invoke = |bjson: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        out.push(2); out.extend_from_slice(b"op");
        out.push(3); out.extend_from_slice(b"act");
        out.extend_from_slice(bjson);
        out.push(0); // fault = None
        out
    };
    let js_bjson_edges = resp["js_bjson_edge_hex"].as_array().unwrap();
    for item in js_bjson_edges {
        let name = item["name"].as_str().unwrap();
        let b = hex::decode(item["hex"].as_str().unwrap()).unwrap();
        let inv = decode_invoke(&wrap_invoke(&b), &limits).unwrap_or_else(|e| {
            panic!("Rust failed to decode JS bjson {name}: {e}");
        });
        println!("bjson {name} => {:?}", inv.payload);
    }
    // Check JS-decoded Rust bjson (especially -0.0 and subnormal and u64::MAX)
    let js_bjson_res = resp["js_bjson_results"].as_array().unwrap();
    for (i, r) in js_bjson_res.iter().enumerate() {
        assert!(r["ok"].as_bool().unwrap(), "JS failed bjson idx {i}: {r}");
    }
    // Check depth 16/17 in JS
    let d16_bytes = hex::decode(resp["js_depth16_hex"].as_str().unwrap()).unwrap();
    decode_invoke(&wrap_invoke(&d16_bytes), &limits).expect("Rust decodes JS depth 16");
    assert!(!resp["js_depth17_encoded"].as_bool().unwrap());
    assert_eq!(resp["js_depth17_err"].as_str().unwrap(), "JSON_DEPTH_EXCEEDED");

    // Check JS non-finite f64 handling vs Rust raw IEEE-754 non-finite decode (big-endian wire format)
    let nonfinite_arr = resp["js_nonfinite_checks"].as_array().unwrap();
    for item in nonfinite_arr {
        assert!(!item["accepted"].as_bool().unwrap());
        assert_eq!(item["code"].as_str().unwrap(), "INVALID_FRAME");
    }
    for bad_f in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut bjson = vec![5u8];
        bjson.extend_from_slice(&bad_f.to_be_bytes());
        let err = decode_invoke(&wrap_invoke(&bjson), &limits).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidFrame);
    }

    // Verify multi-frame DeflateStream cross-decode (including >40 KiB sliding window wraparound)
    let js_dec_def = resp["js_decoded_deflate_stream"].as_array().unwrap();
    assert_eq!(hex::decode(js_dec_def[0]["hex"].as_str().unwrap()).unwrap(), comp_1);
    assert_eq!(hex::decode(js_dec_def[1]["hex"].as_str().unwrap()).unwrap(), incomp_small);
    assert_eq!(hex::decode(js_dec_def[2]["hex"].as_str().unwrap()).unwrap(), auth_raw);
    assert_eq!(hex::decode(js_dec_def[3]["hex"].as_str().unwrap()).unwrap(), incomp_big);
    assert_eq!(hex::decode(js_dec_def[4]["hex"].as_str().unwrap()).unwrap(), comp_2);
    assert_eq!(hex::decode(js_dec_def[5]["hex"].as_str().unwrap()).unwrap(), comp_wrap_a);
    assert_eq!(hex::decode(js_dec_def[6]["hex"].as_str().unwrap()).unwrap(), comp_wrap_b);

    let mut rust_def_dec = CodecStreamState::new(opts_def, limits.clone());
    let js_enc_def = resp["js_encoded_deflate_stream"].as_array().unwrap();
    let expected = [
        &comp_1[..],
        &incomp_small[..],
        &auth_raw[..],
        &incomp_big[..],
        &comp_2[..],
        &comp_wrap_a[..],
        &comp_wrap_b[..],
    ];
    for (idx, item) in js_enc_def.iter().enumerate() {
        let bytes = hex::decode(item["hex"].as_str().unwrap()).unwrap();
        let frame = WireFrameV1::decode_slice(&bytes, &limits).unwrap();
        let raw = rust_def_dec
            .decode_frame_payload(&frame)
            .unwrap_or_else(|e| panic!("Rust failed to decode JS deflate stream idx {idx}: {e}"));
        assert_eq!(raw, expected[idx], "mismatch at deflate stream idx {idx}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_concurrent_revoke_during_active_streaming() {
    let tls = LabTlsMaterial::generate();
    let engine = make_engine();

    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let wt_srv = start_webtransport_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let caps = Capabilities::full_v1();
    let tok = AuthManager::token_for(0);
    let p0 = AuthManager::principal_for(0);

    let q_client = QuicWspClient::connect_v1(
        quic_srv.addr,
        &tok,
        &tls,
        Limits::default(),
        Duration::from_secs(5),
        caps.clone(),
    )
    .await
    .unwrap();
    let ws_client = WsWspClient::connect_v1(
        ws_srv.addr,
        &tok,
        &tls,
        Limits::default(),
        caps.clone(),
    )
    .await
    .unwrap();
    let wt_client = WebTransportClient::connect(
        wt_srv.addr,
        &tok,
        &tls,
        Limits::default(),
        Duration::from_secs(5),
        caps.clone(),
    )
    .await
    .unwrap();

    let sub_req = SubscribeReq {
        resource: ResourceKind::Positions,
        since_revision: None,
        epoch: None,
    };
    let mut qs = q_client.subscribe(&sub_req, vec![]).await.unwrap();
    let mut wss = ws_client.subscribe(&sub_req, vec![]).await.unwrap();
    let mut wts = wt_client.subscribe(&sub_req, vec![]).await.unwrap();

    // Consume initial snapshots
    assert!(matches!(qs.next_item().await.unwrap(), Some(ClientStreamItem::Snapshot(_))));
    assert!(matches!(wss.next_item().await.unwrap(), Some(ClientStreamItem::Snapshot(_))));
    assert!(matches!(wts.next_item().await.unwrap(), Some(ClientStreamItem::Snapshot(_))));

    // Publish updates continuously while revoking mid-stream!
    let eng_pub = engine.clone();
    let p_pub = p0.clone();
    let pub_task = tokio::spawn(async move {
        for rev in 1..=40u64 {
            let _ = eng_pub.publish_position_update(
                &p_pub,
                PositionRecord {
                    account_id: p_pub.principal_id.clone(),
                    tenant_id: p_pub.tenant_id.clone(),
                    symbol: format!("POS{:02}", rev % 10),
                    qty: 100 + rev as i64,
                    avg_price_cents: 10_000,
                    unrealized_pnl_cents: rev as i64,
                    margin_used_cents: 25_000,
                    updated_rev: 0,
                },
            );
            if rev == 10 {
                eng_pub.auth.revoke(&p_pub.principal_id);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });

    // Ensure all 3 bindings observe Revoked error (or stream termination) and NO updates from rev >= 11 leak!
    let check_revoked = |name: &'static str, fut: std::pin::Pin<Box<dyn std::future::Future<Output = (bool, u64)> + Send>>| async move {
        let (saw_revoked, max_rev) = tokio::time::timeout(Duration::from_secs(5), fut)
            .await
            .unwrap_or_else(|_| panic!("{name} timed out waiting for revocation"));
        assert!(saw_revoked, "{name} did not observe Revoked error");
        assert!(max_rev <= 10, "{name} leaked post-revocation rev={max_rev}");
    };

    let q_fut = Box::pin(async move {
        let mut max_rev = 0;
        let mut saw_rev = false;
        while let Ok(Some(item)) = qs.next_item().await {
            match item {
                ClientStreamItem::Patch(p) => max_rev = max_rev.max(p.end_revision),
                ClientStreamItem::Error(e) if e.code == ErrorCode::Revoked => {
                    saw_rev = true;
                    break;
                }
                _ => {}
            }
        }
        (saw_rev, max_rev)
    });
    let ws_fut = Box::pin(async move {
        let mut max_rev = 0;
        let mut saw_rev = false;
        while let Ok(Some(item)) = wss.next_item().await {
            match item {
                ClientStreamItem::Patch(p) => max_rev = max_rev.max(p.end_revision),
                ClientStreamItem::Error(e) if e.code == ErrorCode::Revoked => {
                    saw_rev = true;
                    break;
                }
                _ => {}
            }
        }
        (saw_rev, max_rev)
    });
    let wt_fut = Box::pin(async move {
        let mut max_rev = 0;
        let mut saw_rev = false;
        while let Ok(Some(item)) = wts.next_item().await {
            match item {
                ClientStreamItem::Patch(p) => max_rev = max_rev.max(p.end_revision),
                ClientStreamItem::Error(e) if e.code == ErrorCode::Revoked => {
                    saw_rev = true;
                    break;
                }
                _ => {}
            }
        }
        (saw_rev, max_rev)
    });

    tokio::join!(
        check_revoked("quic", q_fut),
        check_revoked("wss-bin", ws_fut),
        check_revoked("webtransport", wt_fut),
    );
    let _ = pub_task.await;
    q_client.close();
    ws_client.close();
    wt_client.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_session_resume_reset_snapshot_chunk_patch_ordering() {
    // Test SessionResume on wss-bin and webtransport when replay is expired (triggers Reset + SnapshotChunks)
    // AND concurrent Patches are published simultaneously!
    let tls = LabTlsMaterial::generate();
    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let storage = Storage::open_in_memory().unwrap();
    let auth = AuthManager::new_phase0_fixture();
    let engine = WspEngine::new(storage, auth, limits.clone(), "epoch-res-1");

    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let caps = Capabilities::full_v1();
    let tok = AuthManager::token_for(0);
    let c1 = WsWspClient::connect_v1(ws_srv.addr, &tok, &tls, limits.clone(), caps.clone())
        .await
        .unwrap();
    let auth_v1 = c1.auth_ok_v1.clone().unwrap();
    c1.close();

    // Advance quotes by 5 revisions and expire replay so SessionResume MUST send Reset + SnapshotChunks!
    for r in 1..=5u64 {
        engine
            .publish_quote_update(QuoteRecord {
                symbol: format!("SYM{:03}", r % 100),
                bid_cents: 10_000 + r as i64,
                ask_cents: 10_004 + r as i64,
                last_cents: 10_002 + r as i64,
                volume: 1000 + r,
                ts_ms: 1000 + r,
                seq: 0,
                note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
            })
            .unwrap();
    }
    engine.force_expire_quote_replay();

    // Now test engine.session_resume directly + concurrent publish_quote_update!
    let resume_req = SessionResumeReq {
        session_id: auth_v1.session_id.clone(),
        auth_epoch: auth_v1.auth_epoch,
        resume_token: auth_v1.resume_token.clone(),
        token: None,
        cursors: vec![ResourceCursor {
            resource: ResourceKind::Quotes,
            epoch: "epoch-res-1".to_string(),
            since_revision: 1,
        }],
    };
    let (_, _, _, mut subs) = engine.session_resume(&resume_req, caps.to_flags()).unwrap();
    let sub = subs.pop().unwrap();

    // Immediately push a live patch BEFORE draining the bulk SnapshotChunks from sub.queue!
    engine
        .publish_quote_update(QuoteRecord {
            symbol: "SYM000".to_string(),
            bid_cents: 10_999,
            ask_cents: 11_003,
            last_cents: 11_001,
            volume: 2000,
            ts_ms: 2000,
            seq: 0,
            note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
        })
        .unwrap();

    // Drain sub.queue via next_admitted():
    // Note: PriorityOutboundQueue delivers Control (Reset) -> Interactive (Patch!) -> Bulk (SnapshotChunk!)
    // Let's check what order items arrive from sub.queue AND what happens if a binding like wss-bin SessionResume
    // forwards them without deferring Patch behind SnapshotChunks!
    let mut order = Vec::new();
    for _ in 0..10 {
        if let Ok(Ok(Some(item))) = tokio::time::timeout(Duration::from_millis(50), sub.queue.next_admitted()).await {
            let label = match item {
                wsp::engine::OutboundItem::Stream(StreamEvent::Reset(_)) => "Reset",
                wsp::engine::OutboundItem::Stream(StreamEvent::Patch(_)) => "Patch",
                wsp::engine::OutboundItem::Stream(StreamEvent::Snapshot(_)) => "Snapshot",
                wsp::engine::OutboundItem::SnapshotChunk(_) => "SnapshotChunk",
                _ => "Other",
            };
            order.push(label);
        } else {
            break;
        }
    }
    println!("SessionResume PriorityOutboundQueue pop order: {order:?}");
    // Notice: if "Patch" appears BEFORE "SnapshotChunk" in `order`, then any binding that doesn't defer
    // Patch until after SnapshotChunks (such as wss-bin SessionResume & webtransport SessionResume!)
    // will emit Patch BEFORE SnapshotChunk on the wire!
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_concurrent_invoke_durability_and_conflict() {
    let engine = Arc::new(make_engine());
    let p = AuthManager::principal_for(0);

    // 1. 16 concurrent identical invokes for same operation_id -> effect_count MUST be 1, position qty MUST increment only once!
    let mut futs = Vec::new();
    for _ in 0..16 {
        let eng = engine.clone();
        let pr = p.clone();
        futs.push(tokio::spawn(async move {
            eng.invoke_action(
                &pr,
                &InvokeReq {
                    operation_id: "conc-op-1".to_string(),
                    action: "place_order".to_string(),
                    payload: json!({"symbol": "POS00", "delta_qty": 7}),
                    inject_fault: None,
                },
            )
        }));
    }
    let mut committed_count = 0usize;
    for f in futs {
        let rec = f.await.unwrap().expect("concurrent idempotent invoke must succeed");
        assert_eq!(rec.status, ActionStatus::Committed);
        assert_eq!(rec.effect_count, 1);
        committed_count += 1;
    }
    assert_eq!(committed_count, 16);
    assert_eq!(engine.storage.get_position_qty(&p.tenant_id, &p.principal_id, "POS00").unwrap(), 107);

    // 2. Concurrent conflicting payload vs matching payload race
    let mut futs2 = Vec::new();
    for i in 0..16 {
        let eng = engine.clone();
        let pr = p.clone();
        futs2.push(tokio::spawn(async move {
            eng.invoke_action(
                &pr,
                &InvokeReq {
                    operation_id: "conc-op-conflict".to_string(),
                    action: "place_order".to_string(),
                    payload: json!({"symbol": "POS01", "delta_qty": if i % 2 == 0 { 5 } else { 9 }}),
                    inject_fault: None,
                },
            )
        }));
    }
    let mut ok_c = 0usize;
    let mut conflict_c = 0usize;
    for f in futs2 {
        match f.await.unwrap() {
            Ok(rec) => {
                assert_eq!(rec.effect_count, 1);
                ok_c += 1;
            }
            Err(e) => {
                assert_eq!(e.code, ErrorCode::OperationConflict);
                conflict_c += 1;
            }
        }
    }
    assert!(ok_c >= 1 && conflict_c >= 1, "expected both winner and conflict: ok={ok_c} conflict={conflict_c}");
}

// ============================================================================
// Repro Tests for Challenger Gate 2 Findings
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repro_quic_resume_v1_compression_none_mismatch() {
    // Reproduces Bug 1 (src/bindings/quic.rs:689-697, 791, 1846):
    // 1. Server SessionResume handler hardcodes `CompressionMode::DeflateStream` and `mac_ctx = None`
    // 2. Client QuicWspClient::resume_v1 decodes AuthOk using caller's `codec` (`CompressionMode::None`)
    //    and reuses caller's `codec` instead of `auth_ok_v1.negotiated.to_flags()`.
    let tls = LabTlsMaterial::generate();
    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let engine = WspEngine::new(
        Storage::open_in_memory().unwrap(),
        AuthManager::new_phase0_fixture(),
        limits.clone(),
        "epoch-qres-1",
    );
    let srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // Connect initially with CompressionMode::None, auth_mac: true
    let caps = caps_from_opts(
        OptimizationFlags {
            compact_binary_delta: true,
            compression_mode: CompressionMode::None,
            stream_isolation: true,
        },
        true,
        true,
    );
    let tok = AuthManager::token_for(0);
    let c1 = QuicWspClient::connect_v1(srv.addr, &tok, &tls, limits.clone(), Duration::from_secs(5), caps.clone())
        .await
        .unwrap();
    let auth_v1 = c1.v1.as_ref().unwrap().auth_ok_v1.clone();
    c1.close();

    // Advance quotes by 1 revision so SessionResume receives a replay Patch
    engine
        .publish_quote_update(QuoteRecord {
            symbol: "SYM000".to_string(),
            bid_cents: 10_123,
            ask_cents: 10_125,
            last_cents: 10_124,
            volume: 1000,
            ts_ms: 1000,
            seq: 0,
            note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
        })
        .unwrap();

    let resume_req = SessionResumeReq {
        session_id: auth_v1.session_id,
        auth_epoch: auth_v1.auth_epoch,
        resume_token: auth_v1.resume_token,
        token: None,
        cursors: vec![ResourceCursor {
            resource: ResourceKind::Quotes,
            epoch: "epoch-qres-1".to_string(),
            since_revision: 0,
        }],
    };
    let (c2, mut sub) = QuicWspClient::resume_v1(
        srv.addr,
        &resume_req,
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        caps,
    )
    .await
    .unwrap();

    let item = tokio::time::timeout(Duration::from_secs(3), sub.next_item())
        .await
        .expect("resume item timeout")
        .expect("resume_v1 with CompressionMode::None + auth_mac=true failed to decode server stream frame");
    assert!(
        matches!(item, Some(ClientStreamItem::Patch(_))),
        "expected Patch on resumed stream, got {item:?}"
    );
    c2.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_quic_resume_v1_under_deflate_silently_drops_auth_mac() {
    // Under DeflateStream, `QuicWspClient::resume_v1` succeeds ONLY because server `quic.rs:696`
    // silently sets `auth_mac = false` in `negotiated` even when client requested `auth_mac = true`,
    // matching `mac_ctx = None` at line 791.
    let tls = LabTlsMaterial::generate();
    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let engine = WspEngine::new(
        Storage::open_in_memory().unwrap(),
        AuthManager::new_phase0_fixture(),
        limits.clone(),
        "epoch-qmac-1",
    );
    let srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let caps = Capabilities::full_v1(); // DeflateStream + auth_mac=true
    let tok = AuthManager::token_for(0);
    let c1 = QuicWspClient::connect_v1(srv.addr, &tok, &tls, limits.clone(), Duration::from_secs(5), caps.clone())
        .await
        .unwrap();
    let auth_v1 = c1.v1.as_ref().unwrap().auth_ok_v1.clone();
    c1.close();

    engine
        .publish_quote_update(QuoteRecord {
            symbol: "SYM000".to_string(),
            bid_cents: 10_200,
            ask_cents: 10_204,
            last_cents: 10_202,
            volume: 1000,
            ts_ms: 1000,
            seq: 0,
            note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
        })
        .unwrap();

    let resume_req = SessionResumeReq {
        session_id: auth_v1.session_id,
        auth_epoch: auth_v1.auth_epoch,
        resume_token: auth_v1.resume_token,
        token: None,
        cursors: vec![ResourceCursor {
            resource: ResourceKind::Quotes,
            epoch: "epoch-qmac-1".to_string(),
            since_revision: 0,
        }],
    };
    let (c2, mut sub) = QuicWspClient::resume_v1(
        srv.addr,
        &resume_req,
        &tls,
        limits,
        Duration::from_secs(5),
        caps,
    )
    .await
    .unwrap();

    let item = tokio::time::timeout(Duration::from_secs(3), sub.next_item())
        .await
        .expect("resume item timeout")
        .expect("resume_v1 with DeflateStream + auth_mac=true failed MAC verification on resumed stream");
    assert!(
        matches!(item, Some(ClientStreamItem::Patch(_))),
        "expected Patch on resumed stream, got {item:?}"
    );
    c2.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repro_quic_session_resume_patch_before_snapshot_chunk() {
    // Reproduces Bug 2 (src/bindings/quic.rs:784-797, ws.rs:1063-1088, webtransport.rs:1858-1871):
    // When replay is expired, engine.session_resume enqueues Reset (Control) + SnapshotChunks (Bulk).
    // Concurrent publish_quote_update enqueues Patch (Interactive).
    // Because SessionResume forwarding loops do not defer Patch behind SnapshotChunks,
    // Interactive Patch is popped and delivered BEFORE SnapshotChunk!
    let tls = LabTlsMaterial::generate();
    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let engine = WspEngine::new(
        Storage::open_in_memory().unwrap(),
        AuthManager::new_phase0_fixture(),
        limits.clone(),
        "epoch-ord-1",
    );

    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // Use DeflateStream + auth_mac=false so Bug 1 does not mask Bug 2 ordering!
    let caps = caps_from_opts(
        OptimizationFlags {
            compact_binary_delta: true,
            compression_mode: CompressionMode::DeflateStream,
            stream_isolation: true,
        },
        false,
        true,
    );
    let tok = AuthManager::token_for(0);
    let c1 = QuicWspClient::connect_v1(
        quic_srv.addr,
        &tok,
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        caps.clone(),
    )
    .await
    .unwrap();
    let auth_v1 = c1.v1.as_ref().unwrap().auth_ok_v1.clone();
    c1.close();

    for r in 1..=20u64 {
        engine
            .publish_quote_update(QuoteRecord {
                symbol: format!("SYM{:03}", r % 100),
                bid_cents: 10_000 + r as i64,
                ask_cents: 10_004 + r as i64,
                last_cents: 10_002 + r as i64,
                volume: 1000 + r,
                ts_ms: 1000 + r,
                seq: 0,
                note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
            })
            .unwrap();
    }
    engine.force_expire_quote_replay();

    // Publish live quote updates continuously as resume_v1 connects so a Patch lands in the
    // Interactive lane while Reset + SnapshotChunks are in Control/Bulk!
    let eng_pub = engine.clone();
    let stop_pub = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = stop_pub.clone();
    let pub_handle = tokio::spawn(async move {
        let mut i = 0u64;
        while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
            i += 1;
            let _ = eng_pub.publish_quote_update(QuoteRecord {
                symbol: "SYM000".to_string(),
                bid_cents: 12_000 + i as i64,
                ask_cents: 12_004 + i as i64,
                last_cents: 12_002 + i as i64,
                volume: 3000 + i,
                ts_ms: 3000 + i,
                seq: 0,
                note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
            });
            tokio::task::yield_now().await;
        }
    });

    let resume_req = SessionResumeReq {
        session_id: auth_v1.session_id,
        auth_epoch: auth_v1.auth_epoch,
        resume_token: auth_v1.resume_token,
        token: None,
        cursors: vec![ResourceCursor {
            resource: ResourceKind::Quotes,
            epoch: "epoch-ord-1".to_string(),
            since_revision: 1,
        }],
    };
    let (c2, mut sub) = QuicWspClient::resume_v1(
        quic_srv.addr,
        &resume_req,
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        caps,
    )
    .await
    .unwrap();

    let mut observed = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && observed.len() < 8 {
        match tokio::time::timeout(Duration::from_millis(500), sub.next_item()).await {
            Ok(Ok(Some(item))) => {
                let kind = match item {
                    ClientStreamItem::Reset(_) => "Reset",
                    ClientStreamItem::Snapshot(_) => "Snapshot",
                    ClientStreamItem::Patch(_) => "Patch",
                    ClientStreamItem::Error(e) => {
                        panic!("unexpected quic error during SessionResume: {e:?}");
                    }
                };
                observed.push(kind);
                if kind == "Snapshot" {
                    break;
                }
            }
            Ok(Err(e)) => panic!("quic decode error during SessionResume: {e:?}"),
            _ => break,
        }
    }
    stop_pub.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = pub_handle.await;
    c2.close();
    println!("quic SessionResume observed order before/at Snapshot: {observed:?}");
    let reset_idx = observed.iter().position(|&k| k == "Reset");
    let snap_idx = observed.iter().position(|&k| k == "Snapshot");
    let patch_idx = observed.iter().position(|&k| k == "Patch");
    assert!(
        reset_idx.is_some() && snap_idx.is_some(),
        "missing Reset/Snapshot: {observed:?}"
    );
    if let (Some(p), Some(s)) = (patch_idx, snap_idx) {
        assert!(
            p > s,
            "causality violation: Patch arrived BEFORE Snapshot on SessionResume: {observed:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repro_webtransport_persistent_control_stream_vs_wsp_browser_client() {
    // Reproduces Bug 3 (src/bindings/webtransport.rs:1314-1318 vs sdk/ts/wsp-codec.mjs:4430-4441, 4880-4885):
    // Browser `WspBrowserClient` keeps the initial WebTransport bidi stream (`ctrlStream`) open
    // and writes ALL subsequent control/RPC frames (Subscribe, Heartbeat, Invoke) onto `_wtControlWriter`.
    // Server `handle_wt_bidi_stream` handles ONLY Auth on that stream, calls `stream.shutdown().await`,
    // and exits, causing subsequent frames on `ctrlStream` to be dropped / EOF!
    let tls = LabTlsMaterial::generate();
    let engine = make_engine();
    let wt_srv = start_webtransport_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // Establish a WT connection (same handshake as WebTransportClient)
    let caps = Capabilities::full_v1();
    let tok = AuthManager::token_for(0);
    let client = WebTransportClient::connect(
        wt_srv.addr,
        &tok,
        &tls,
        Limits::default(),
        Duration::from_secs(5),
        caps.clone(),
    )
    .await
    .unwrap();

    // Now simulate WspBrowserClient: open a bidi control stream, send Auth, read AuthOk,
    // keep the stream open (do NOT call send.finish()), and send a Heartbeat on the SAME bidi stream!
    // Wait: we need a fresh WT session to test Auth on the first bidi stream, OR even simpler:
    // connect via raw quinn + h3 Extended CONNECT like WebTransportClient::connect_pipelined does.
    let rustls_cfg = tls.build_client_config(vec![wsp::contract::ALPN_H3.to_vec()]);
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg).unwrap();
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(quinn::TransportConfig::default()));
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(client_cfg);
    let conn = ep.connect(wt_srv.addr, "localhost").unwrap().await.unwrap();
    let qh3 = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_req) = h3::client::builder()
        .enable_extended_connect(true)
        .send_grease(false)
        .build(qh3)
        .await
        .unwrap();
    let _drv = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let mut creq = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://localhost/wsp")
        .body(())
        .unwrap();
    creq.extensions_mut().insert(h3::ext::Protocol::WEB_TRANSPORT);
    let mut cstream: h3::client::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes> =
        send_req.send_request(creq).await.unwrap();
    let cresp = cstream.recv_response().await.unwrap();
    assert_eq!(cresp.status(), http::StatusCode::OK);
    let sid = h3::webtransport::SessionId::try_from(cstream.id().into_inner()).unwrap();

    // Write WT bidi header (0x41 + sid) on a persistent bidi stream (like browser createBidirectionalStream)
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    {
        use bytes::{Buf, BufMut};
        use h3::quic::WriteBuf;
        let mut wb = WriteBuf::<bytes::Bytes>::from(h3::proto::frame::Frame::WebTransportStream(sid));
        let mut hdr = bytes::BytesMut::with_capacity(wb.remaining());
        while wb.has_remaining() {
            let chunk = wb.chunk();
            hdr.put_slice(chunk);
            let n = chunk.len();
            wb.advance(n);
        }
        send.write_all(&hdr).await.unwrap();
    }

    let mut c2s_codec = CodecStreamState::new(caps.to_flags(), Limits::default());
    let auth_bytes = encode_auth_req_v1(
        &mut c2s_codec,
        1,
        &AuthReqV1 {
            token: tok,
            capabilities: Some(caps.clone()),
        },
        vec![],
    )
    .unwrap();
    send.write_all(&auth_bytes).await.unwrap();

    // Read AuthOk on ctrlStream
    let mut s2c_codec = CodecStreamState::new(caps.to_flags(), Limits::default());
    let auth_resp = WireFrameV1::read_from(&mut recv, &Limits::default())
        .await
        .unwrap()
        .expect("AuthOk");
    assert_eq!(auth_resp.msg_type, MsgType::AuthOk);
    let raw_ok = s2c_codec.decode_frame_payload(&auth_resp).unwrap();
    let ok_v1 = decode_auth_ok_v1((auth_resp.flags & FLAG_BINARY_PAYLOAD) != 0, &raw_ok, &Limits::default()).unwrap();

    // Now send a Heartbeat on the SAME persistent ctrlStream (exact behavior of WspBrowserClient._wtControlWriter!)
    let mut c2s_mac_ctx = None;
    let mut s2c_mac_ctx = None;
    if let Some(ref k) = ok_v1.frame_mac_key_b64 {
        let key = wsp::bindings::decode_mac_key_b64(k).unwrap();
        let (cm, sm) = wsp::bindings::build_mac_pair(key, &ok_v1.session_id, ok_v1.auth_epoch, false);
        c2s_mac_ctx = Some(cm);
        s2c_mac_ctx = Some(sm);
    }
    let hb_bytes = encode_heartbeat_v1(
        &mut c2s_codec,
        2,
        &wsp::contract::HeartbeatMsg {
            seq: 1,
            sent_ms: 1234,
            is_pong: false,
            cursor_digest: None,
        },
        c2s_mac_ctx.as_ref(),
    )
    .unwrap();
    // Note: even writing fails or next read hits EOF because server called stream.shutdown() and returned!
    let write_res = send.write_all(&hb_bytes).await;
    let read_res = WireFrameV1::read_from_with_mac(&mut recv, &Limits::default(), s2c_mac_ctx.as_ref()).await;
    println!("WT persistent ctrlStream post-Auth Heartbeat: write={write_res:?}, read={read_res:?}");
    let got_pong = matches!(read_res, Ok(Some(ref f)) if f.msg_type == MsgType::Heartbeat);
    assert!(
        got_pong,
        "WebTransport server closed ctrlStream after AuthOk instead of reading subsequent frames from WspBrowserClient! write={write_res:?} read={read_res:?}"
    );
    client.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_same_conn_vs_cross_conn_contention_under_saturation() {
    // Probes whether stream_isolation lowers interactive tail latency under real link saturation
    // (>10 Mbps incompressible burst on a 2 Mbps / 15ms-1way FIFO bottleneck) when:
    //  (A) Bulk and interactive share the SAME connection (where Quinn stream priorities / WsPriorityQueue operate)
    //  (B) Bulk and interactive are on SEPARATE connections (like src/bench/runner.rs contention suite)
    let tls = LabTlsMaterial::generate();
    let limits = Limits::default();
    let engine = WspEngine::new(
        Storage::open_in_memory().unwrap(),
        AuthManager::new_phase0_fixture(),
        limits.clone(),
        "epoch-sat-1",
    );
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // 2 Mbps per dir, 15ms one-way (30ms base RTT), 0% loss -> 160 KB takes ~640ms to drain!
    let profile = NetworkProfile {
        id: "sat_2mbps_30ms",
        target_rtt_ms: 30,
        one_way_delay_ms: 15,
        loss_rate_per_dir: 0.0,
        bandwidth_bps_per_dir: 2_000_000,
    };

    // High-entropy incompressible 48 KiB payload so DeflateStream bypasses compression -> true 48 KB on wire per op
    let mut raw_bulk = vec![b'A'; 48_000];
    let mut s: u32 = 0x1357_2468;
    for b in &mut raw_bulk {
        s = s.wrapping_mul(1664525).wrapping_add(1013904223);
        *b = b'!' + ((s >> 24) as u8 % 90);
    }
    let bulk_str = String::from_utf8(raw_bulk).unwrap();

    async fn bench_quic(
        srv_addr: std::net::SocketAddr,
        tls: &LabTlsMaterial,
        limits: &Limits,
        profile: NetworkProfile,
        bulk_str: &str,
        iso: bool,
        same_conn: bool,
    ) -> Vec<f64> {
        let shaper = start_udp_shaper(srv_addr, profile, 42).await.unwrap();
        let caps = caps_from_opts(
            OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: iso,
            },
            true,
            true,
        );
        let c1 = Arc::new(
            QuicWspClient::connect_v1(
                shaper.listen_addr,
                &AuthManager::token_for(1),
                tls,
                limits.clone(),
                Duration::from_secs(5),
                caps.clone(),
            )
            .await
            .unwrap(),
        );
        let c_bulk = if same_conn {
            c1.clone()
        } else {
            Arc::new(
                QuicWspClient::connect_v1(
                    shaper.listen_addr,
                    &AuthManager::token_for(5),
                    tls,
                    limits.clone(),
                    Duration::from_secs(5),
                    caps,
                )
                .await
                .unwrap(),
            )
        };

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_b = stop.clone();
        let bstr = bulk_str.to_string();
        let cb = c_bulk.clone();
        let bulk_task = tokio::spawn(async move {
            let mut idx = 0u64;
            while !stop_b.load(std::sync::atomic::Ordering::Relaxed) {
                idx += 1;
                let _ = cb
                    .ai_context_op(&AiContextOpReq::Upload {
                        context_id: format!("sat-ctx-{}", idx % 4),
                        content: bstr.clone(),
                    })
                    .await;
            }
        });

        // Let bulk saturation establish for 100ms
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut lats = Vec::new();
        for i in 0..12u64 {
            let t0 = Instant::now();
            let _ = c1
                .invoke_action(
                    &InvokeReq {
                        operation_id: format!("sat-q-{iso}-{same_conn}-{i}"),
                        action: "place_order".to_string(),
                        payload: json!({"symbol": "POS00", "delta_qty": 1}),
                        inject_fault: None,
                    },
                    vec![],
                )
                .await
                .unwrap();
            lats.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = bulk_task.await;
        if same_conn {
            drop(c_bulk);
            if let Ok(c) = Arc::try_unwrap(c1) {
                c.close();
            }
        } else {
            if let Ok(c) = Arc::try_unwrap(c_bulk) {
                c.close();
            }
            if let Ok(c) = Arc::try_unwrap(c1) {
                c.close();
            }
        }
        shaper.shutdown();
        lats.sort_by(|a, b| a.partial_cmp(b).unwrap());
        lats
    }

    async fn bench_ws(
        srv_addr: std::net::SocketAddr,
        tls: &LabTlsMaterial,
        limits: &Limits,
        profile: NetworkProfile,
        bulk_str: &str,
        iso: bool,
        same_conn: bool,
    ) -> Vec<f64> {
        let shaper = start_tcp_shaper(srv_addr, profile, 42).await.unwrap();
        let caps = caps_from_opts(
            OptimizationFlags {
                compact_binary_delta: true,
                compression_mode: CompressionMode::DeflateStream,
                stream_isolation: iso,
            },
            true,
            true,
        );
        let c1 = Arc::new(
            WsWspClient::connect_v1(
                shaper.listen_addr,
                &AuthManager::token_for(1),
                tls,
                limits.clone(),
                caps.clone(),
            )
            .await
            .unwrap(),
        );
        let c_bulk = if same_conn {
            c1.clone()
        } else {
            Arc::new(
                WsWspClient::connect_v1(
                    shaper.listen_addr,
                    &AuthManager::token_for(5),
                    tls,
                    limits.clone(),
                    caps,
                )
                .await
                .unwrap(),
            )
        };

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_b = stop.clone();
        let bstr = bulk_str.to_string();
        let cb = c_bulk.clone();
        let bulk_task = tokio::spawn(async move {
            let mut idx = 0u64;
            while !stop_b.load(std::sync::atomic::Ordering::Relaxed) {
                idx += 1;
                let _ = cb
                    .ai_context_op(&AiContextOpReq::Upload {
                        context_id: format!("sat-ws-ctx-{}", idx % 4),
                        content: bstr.clone(),
                    })
                    .await;
            }
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut lats = Vec::new();
        for i in 0..12u64 {
            let t0 = Instant::now();
            let _ = c1
                .invoke_action(
                    &InvokeReq {
                        operation_id: format!("sat-ws-{iso}-{same_conn}-{i}"),
                        action: "place_order".to_string(),
                        payload: json!({"symbol": "POS00", "delta_qty": 1}),
                        inject_fault: None,
                    },
                    vec![],
                )
                .await
                .unwrap();
            lats.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = bulk_task.await;
        if same_conn {
            drop(c_bulk);
            if let Ok(c) = Arc::try_unwrap(c1) {
                c.close();
            }
        } else {
            if let Ok(c) = Arc::try_unwrap(c_bulk) {
                c.close();
            }
            if let Ok(c) = Arc::try_unwrap(c1) {
                c.close();
            }
        }
        shaper.shutdown();
        lats.sort_by(|a, b| a.partial_cmp(b).unwrap());
        lats
    }

    let q_cross_no = bench_quic(quic_srv.addr, &tls, &limits, profile, &bulk_str, false, false).await;
    let q_cross_iso = bench_quic(quic_srv.addr, &tls, &limits, profile, &bulk_str, true, false).await;
    let q_same_no = bench_quic(quic_srv.addr, &tls, &limits, profile, &bulk_str, false, true).await;
    let q_same_iso = bench_quic(quic_srv.addr, &tls, &limits, profile, &bulk_str, true, true).await;

    let ws_cross_no = bench_ws(ws_srv.addr, &tls, &limits, profile, &bulk_str, false, false).await;
    let ws_cross_iso = bench_ws(ws_srv.addr, &tls, &limits, profile, &bulk_str, true, false).await;
    let ws_same_no = bench_ws(ws_srv.addr, &tls, &limits, profile, &bulk_str, false, true).await;
    let ws_same_iso = bench_ws(ws_srv.addr, &tls, &limits, profile, &bulk_str, true, true).await;

    let summary = |v: &[f64]| -> (f64, f64, f64) {
        let med = v[v.len() / 2];
        let p95 = v[((v.len() as f64 * 0.95).ceil() as usize).min(v.len()) - 1];
        let max = *v.last().unwrap();
        (med, p95, max)
    };
    println!("SAT 2Mbps QUIC cross-conn no_iso={:?} iso={:?}", summary(&q_cross_no), summary(&q_cross_iso));
    println!("SAT 2Mbps QUIC same-conn  no_iso={:?} iso={:?}", summary(&q_same_no), summary(&q_same_iso));
    println!("SAT 2Mbps WS   cross-conn no_iso={:?} iso={:?}", summary(&ws_cross_no), summary(&ws_cross_iso));
    println!("SAT 2Mbps WS   same-conn  no_iso={:?} iso={:?}", summary(&ws_same_no), summary(&ws_same_iso));
}
