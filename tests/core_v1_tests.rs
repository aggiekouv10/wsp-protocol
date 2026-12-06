use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use wsp::auth::{has_scope, AuthManager, CapabilityTokenClaims, TokenAlg};
use wsp::codec::binary::{
    decode_action_status, decode_ai_cancel, decode_ai_context, decode_ai_event, decode_ai_invoke,
    decode_auth_ok, decode_auth_req, decode_cursor_ack, decode_error, decode_flow_credit,
    decode_heartbeat, decode_invoke, decode_position_delta_standalone, decode_quote_delta_standalone,
    decode_reset, decode_session_resume, decode_snapshot, decode_snapshot_chunk, decode_subscribe,
    decode_unsubscribe, encode_action_record, encode_action_status_query, encode_ai_cancel,
    encode_ai_context_req, encode_ai_context_rev, encode_ai_event, encode_ai_invoke,
    encode_auth_ok, encode_auth_req, encode_cursor_ack, encode_error, encode_flow_credit,
    encode_heartbeat, encode_invoke, encode_position_delta, encode_quote_delta, encode_reset,
    encode_session_resume, encode_snapshot, encode_snapshot_chunk, encode_subscribe,
    encode_unsubscribe, ActionStatusPayload, AiContextPayload, DeltaBaselineCache,
};
use wsp::codec::deflate::{
    deflate_frame_compress, deflate_frame_decompress, DeflateStreamDecoder, DeflateStreamEncoder,
};
use wsp::codec::varint::{
    decode_uleb128, encode_uleb128, read_uleb128_async, zigzag_decode, zigzag_encode,
};
use wsp::codec::CodecStreamState;
use wsp::contract::{
    read_raw_frame_bytes, ActionFaultMode, ActionRecord, ActionStatus, ActionStatusQuery,
    AiCancelReq, AiContextOpReq, AiContextRevision, AiEvent, AiEventKind, AiInvokeReq,
    AuthOkRespV1, AuthReqV1, Capabilities, CompressionMode, CursorAckMsg, ErrorCode, ErrorMsg,
    ExtensionTlv, FlowCreditMsg, FrameMacContext, HeartbeatMsg, InvokeReq, Limits, MacDirection,
    MsgType, OptimizationFlags, PatchMsg, PatchOp, PositionRecord, QuoteRecord, RecordValue,
    ResetMsg, ResourceCursor, ResourceKind, SessionResumeReq, SnapshotMsg, SubscribeReq,
    TlsDiagnostics, TrafficClass, WireFrameV1, ALPN_WSP_V1, ENVELOPE_MAGIC,
    FLAG_AUTHENTICATED_MAC, FLAG_COMPRESSED, FLAG_HAS_EXTENSIONS, SNAPSHOT_CHUNK_MAX_BYTES,
    WIRE_VERSION_V1,
};
use wsp::engine::{
    chunk_snapshot, OutboundItem, PriorityOutboundQueue, SnapshotReassembler, StreamEvent,
    WspEngine,
};
use wsp::storage::{now_ms, Storage};
use wsp::tls::{diagnostics_from_rustls_server, export_keying_material_rustls, LabTlsMaterial};

#[tokio::test]
async fn test_varint_canonical_overflow_and_zigzag() {
    let cases = [
        0u64,
        1,
        127,
        128,
        16_383,
        16_384,
        u32::MAX as u64,
        (1u64 << 63) - 1,
        u64::MAX,
    ];
    for &v in &cases {
        let mut buf = Vec::new();
        encode_uleb128(v, &mut buf);
        assert!(buf.len() <= 10);
        let (decoded, used) = decode_uleb128(&buf).unwrap();
        assert_eq!(decoded, v);
        assert_eq!(used, buf.len());
    }

    // Overlong / non-minimal encodings MUST be rejected
    assert_eq!(
        decode_uleb128(&[0x80, 0x00]).unwrap_err().code,
        ErrorCode::InvalidFrame
    );
    assert_eq!(
        decode_uleb128(&[0x81, 0x80, 0x00]).unwrap_err().code,
        ErrorCode::InvalidFrame
    );
    // >10 bytes MUST be rejected
    assert_eq!(
        decode_uleb128(&[0x80; 11]).unwrap_err().code,
        ErrorCode::InvalidFrame
    );
    // Overflow on 10th byte (> 0x01) MUST be rejected
    let mut overflow_10 = [0xFFu8; 10];
    overflow_10[9] = 0x02;
    assert_eq!(
        decode_uleb128(&overflow_10).unwrap_err().code,
        ErrorCode::InvalidFrame
    );
    // Truncated MUST be rejected
    assert_eq!(
        decode_uleb128(&[0x80]).unwrap_err().code,
        ErrorCode::InvalidFrame
    );
    assert_eq!(decode_uleb128(&[]).unwrap_err().code, ErrorCode::InvalidFrame);

    // Async varint reader clean EOF vs mid-varint EOF
    let mut empty = std::io::Cursor::new(Vec::<u8>::new());
    assert!(read_uleb128_async(&mut empty, None).await.unwrap().is_none());
    let mut trunc = std::io::Cursor::new(vec![0x81u8]);
    assert_eq!(
        read_uleb128_async(&mut trunc, None).await.unwrap_err().code,
        ErrorCode::InvalidFrame
    );

    // ZigZag round-trip
    for n in [0i64, -1, 1, -2, 2, -123_456_789, 123_456_789, i64::MIN, i64::MAX] {
        assert_eq!(zigzag_decode(zigzag_encode(n)), n);
    }
    assert_eq!(zigzag_encode(0), 0);
    assert_eq!(zigzag_encode(-1), 1);
    assert_eq!(zigzag_encode(1), 2);
    assert_eq!(zigzag_encode(-2), 3);
}

#[tokio::test]
async fn test_wire_frame_v1_envelope_bounds_and_mac() {
    let limits = Limits::default();
    let frame = WireFrameV1::new(MsgType::Heartbeat, 1, 0, vec![1, 2, 3]);
    let encoded = frame.encode(&limits).unwrap();
    // 5B header + 1B stream_op_id + 1B epoch_seq + 1B payload_len + 3B payload = 11B (8B overhead!)
    assert_eq!(encoded.len(), 11);
    let decoded = WireFrameV1::decode_slice(&encoded, &limits).unwrap();
    assert_eq!(decoded, frame);

    // Async read_from parity
    let mut cur = std::io::Cursor::new(encoded.clone());
    let async_decoded = WireFrameV1::read_from(&mut cur, &limits)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(async_decoded, frame);

    // Reserved flag bits rejected
    let mut bad_flags = encoded.clone();
    bad_flags[4] |= 0x40;
    assert_eq!(
        WireFrameV1::decode_slice(&bad_flags, &limits)
            .unwrap_err()
            .code,
        ErrorCode::InvalidFrame
    );

    // Compressed Auth frame rejected
    let auth_comp = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Auth,
        flags: FLAG_COMPRESSED,
        stream_op_id: 1,
        epoch_seq: 0,
        extensions: Vec::new(),
        payload: b"secret".to_vec(),
        mac_tag: None,
    };
    assert_eq!(
        auth_comp.encode(&limits).unwrap_err().code,
        ErrorCode::InvalidFrame
    );

    // Unknown required extension rejected; optional extension accepted
    let req_ext = WireFrameV1 {
        extensions: vec![ExtensionTlv {
            id: 0x8042,
            value: b"req".to_vec(),
        }],
        ..frame.clone()
    };
    let req_bytes = req_ext.encode(&limits).unwrap();
    assert_eq!(
        WireFrameV1::decode_slice(&req_bytes, &limits)
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedRequiredFeature
    );

    // Pre-allocation bounds: huge payload_len rejected BEFORE allocation
    let mut bomb_hdr = Vec::new();
    bomb_hdr.extend_from_slice(&ENVELOPE_MAGIC);
    bomb_hdr.push(WIRE_VERSION_V1);
    bomb_hdr.push(MsgType::Invoke as u8);
    bomb_hdr.push(0); // flags
    encode_uleb128(1, &mut bomb_hdr);
    encode_uleb128(0, &mut bomb_hdr);
    encode_uleb128((limits.max_decoded_bytes as u64) + 1000, &mut bomb_hdr);
    let mut bomb_reader = std::io::Cursor::new(bomb_hdr);
    assert_eq!(
        WireFrameV1::read_from(&mut bomb_reader, &limits)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PayloadTooLarge
    );

    // Authenticated MAC + direction binding (anti-reflection)
    let key = [0x42u8; 32];
    let session_id = b"0123456789abcdef".to_vec();
    let c2s = FrameMacContext {
        key,
        session_id: session_id.clone(),
        auth_epoch: 7,
        direction: MacDirection::ClientToServer,
    };
    let s2c = FrameMacContext {
        key,
        session_id,
        auth_epoch: 7,
        direction: MacDirection::ServerToClient,
    };
    let wire_mac = frame.encode_with_mac(&limits, Some(&c2s)).unwrap();
    let ok = WireFrameV1::decode_slice_with_mac(&wire_mac, &limits, Some(&c2s)).unwrap();
    assert!(ok.mac_tag.is_some());
    assert_ne!(ok.flags & FLAG_AUTHENTICATED_MAC, 0);

    // Cross-direction reflection MUST fail
    assert_eq!(
        WireFrameV1::decode_slice_with_mac(&wire_mac, &limits, Some(&s2c))
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    // Tampered payload MUST fail
    let mut tampered = wire_mac.clone();
    tampered[9] ^= 0xFF;
    assert_eq!(
        WireFrameV1::decode_slice_with_mac(&tampered, &limits, Some(&c2s))
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    // MAC-stripping downgrade MUST fail when mac_ctx is required
    assert_eq!(
        WireFrameV1::decode_slice_with_mac(&encoded, &limits, Some(&c2s))
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
}

#[test]
fn test_binary_all_19_msg_types_and_delta_savings() {
    let limits = Limits::default();

    // 0x01 Auth
    let auth_req = AuthReqV1 {
        token: "tok-tenant-a-client-00".to_string(),
        capabilities: Some(Capabilities::full_v1()),
    };
    let b = encode_auth_req(&auth_req);
    let d = decode_auth_req(&b).unwrap();
    assert_eq!(d.token, auth_req.token);
    assert_eq!(d.capabilities, auth_req.capabilities);

    // 0x02 AuthOk
    let auth_ok = AuthOkRespV1 {
        principal_id: "client-00".to_string(),
        tenant_id: "tenant-a".to_string(),
        auth_epoch: 3,
        tls: TlsDiagnostics {
            binding: "quic-wsp".to_string(),
            alpn: "wsp/1".to_string(),
            tls_version: "TLSv1_3".to_string(),
            cipher_suite: "TLS_AES_256_GCM_SHA384".to_string(),
            key_exchange_group: "X25519".to_string(),
            early_data_enabled: false,
            hybrid_pq_observed: false,
            evidence_source: "test".to_string(),
        },
        session_id: "deadbeef".to_string(),
        resume_token: "res-tok".to_string(),
        negotiated: Capabilities::full_v1(),
        frame_mac_key_b64: Some("AAAA".to_string()),
    };
    let d_ok = decode_auth_ok(&encode_auth_ok(&auth_ok)).unwrap();
    assert_eq!(d_ok.session_id, auth_ok.session_id);
    assert_eq!(d_ok.negotiated, auth_ok.negotiated);
    assert_eq!(d_ok.frame_mac_key_b64, auth_ok.frame_mac_key_b64);

    // 0x03 Subscribe
    let sub = SubscribeReq {
        resource: ResourceKind::Positions,
        since_revision: Some(42),
        epoch: Some("e1".to_string()),
    };
    let d_sub = decode_subscribe(&encode_subscribe(&sub)).unwrap();
    assert_eq!(d_sub.resource, sub.resource);
    assert_eq!(d_sub.since_revision, Some(42));
    assert_eq!(d_sub.epoch.as_deref(), Some("e1"));

    // 0x04 Snapshot + 0x05 Patch + Delta >80% byte savings
    let q0 = QuoteRecord {
        symbol: "SYM005".to_string(),
        bid_cents: 10_123,
        ask_cents: 10_127,
        last_cents: 10_125,
        volume: 1_050,
        ts_ms: 1_700_000_000_000,
        seq: 10,
        note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
    };
    let q1 = QuoteRecord {
        bid_cents: 10_124,
        ask_cents: 10_128,
        last_cents: 10_126,
        volume: 1_060,
        ts_ms: 1_700_000_000_020,
        seq: 11,
        ..q0.clone()
    };
    let json_q_len = serde_json::to_vec(&q1).unwrap().len();
    let mut delta_q_bytes = Vec::new();
    encode_quote_delta(&q1, &q0, &mut delta_q_bytes);
    assert!(
        delta_q_bytes.len() * 5 < json_q_len,
        "expected >80% delta savings on QuoteRecord: delta={}B vs json={}B",
        delta_q_bytes.len(),
        json_q_len
    );
    assert_eq!(decode_quote_delta_standalone(&delta_q_bytes, &q0).unwrap(), q1);

    let p0 = PositionRecord {
        account_id: "client-00".to_string(),
        tenant_id: "tenant-a".to_string(),
        symbol: "POS03".to_string(),
        qty: 130,
        avg_price_cents: 10_150,
        unrealized_pnl_cents: 0,
        margin_used_cents: 28_000,
        updated_rev: 5,
    };
    let p1 = PositionRecord {
        qty: 135,
        unrealized_pnl_cents: 250,
        updated_rev: 6,
        ..p0.clone()
    };
    let json_p_len = serde_json::to_vec(&p1).unwrap().len();
    let mut delta_p_bytes = Vec::new();
    encode_position_delta(&p1, &p0, &mut delta_p_bytes);
    assert!(
        delta_p_bytes.len() * 5 < json_p_len,
        "expected >80% delta savings on PositionRecord: delta={}B vs json={}B",
        delta_p_bytes.len(),
        json_p_len
    );
    assert_eq!(decode_position_delta_standalone(&delta_p_bytes, &p0).unwrap(), p1);

    let snap = SnapshotMsg {
        resource: ResourceKind::Quotes,
        epoch: "e1".to_string(),
        revision: 10,
        records: vec![RecordValue::Quote(q0.clone())],
    };
    let d_snap = decode_snapshot(&encode_snapshot(&snap)).unwrap();
    assert_eq!(d_snap.records, snap.records);

    // Full-record fallback when no baseline exists on a fresh session, followed by delta
    let mut send_cache = DeltaBaselineCache::new();
    let mut recv_cache = DeltaBaselineCache::new();
    let patch1 = PatchMsg {
        resource: ResourceKind::Quotes,
        epoch: "e1".to_string(),
        base_revision: 10,
        end_revision: 11,
        ops: vec![PatchOp {
            revision: 11,
            key: "SYM005".to_string(),
            value: RecordValue::Quote(q1.clone()),
        }],
    };
    // No baseline yet -> must emit full record (used_delta = false) and seed cache
    let (p1_bin, used_delta_1) = send_cache.encode_patch(&patch1, true).unwrap();
    assert!(!used_delta_1);
    assert_eq!(recv_cache.decode_patch(&p1_bin).unwrap().ops[0].value, patch1.ops[0].value);

    // Second patch now has baseline -> emits delta (used_delta = true)!
    let q2 = QuoteRecord {
        bid_cents: 10_125,
        seq: 12,
        ..q1.clone()
    };
    let patch2 = PatchMsg {
        resource: ResourceKind::Quotes,
        epoch: "e1".to_string(),
        base_revision: 11,
        end_revision: 12,
        ops: vec![PatchOp {
            revision: 12,
            key: "SYM005".to_string(),
            value: RecordValue::Quote(q2.clone()),
        }],
    };
    let (p2_bin, used_delta_2) = send_cache.encode_patch(&patch2, true).unwrap();
    assert!(used_delta_2);
    assert!(p2_bin.len() < p1_bin.len());
    assert_eq!(recv_cache.decode_patch(&p2_bin).unwrap().ops[0].value, patch2.ops[0].value);

    // 0x06 Reset & 0x07 Unsubscribe
    let rst = ResetMsg {
        resource: ResourceKind::Quotes,
        reason: "epoch".to_string(),
        current_epoch: "e2".to_string(),
        current_revision: 99,
    };
    assert_eq!(decode_reset(&encode_reset(&rst)).unwrap().current_revision, 99);
    assert_eq!(
        decode_unsubscribe(&encode_unsubscribe(&ResourceKind::Positions)).unwrap(),
        ResourceKind::Positions
    );

    // 0x08 Invoke (including depth guard)
    let inv = InvokeReq {
        operation_id: "op-1".to_string(),
        action: "place_order".to_string(),
        payload: serde_json::json!({"symbol": "POS00", "delta_qty": -5, "ratio": 1.25, "ok": true}),
        inject_fault: Some(ActionFaultMode::DropReplyAfterCommit),
    };
    let d_inv = decode_invoke(&encode_invoke(&inv, &limits).unwrap(), &limits).unwrap();
    assert_eq!(d_inv.payload, inv.payload);
    assert_eq!(d_inv.inject_fault, inv.inject_fault);

    let mut deep = serde_json::json!(1);
    for _ in 0..20 {
        deep = serde_json::json!({"n": deep});
    }
    assert_eq!(
        encode_invoke(
            &InvokeReq {
                payload: deep,
                ..inv
            },
            &limits
        )
        .unwrap_err()
        .code,
        ErrorCode::JsonDepthExceeded
    );

    // 0x09 ActionStatus (both Query and Record)
    let aq = ActionStatusQuery {
        operation_id: "op-1".to_string(),
    };
    match decode_action_status(&encode_action_status_query(&aq), &limits).unwrap() {
        ActionStatusPayload::Query(q) => assert_eq!(q.operation_id, "op-1"),
        _ => panic!("expected query"),
    }
    let rec = ActionRecord {
        operation_id: "op-1".to_string(),
        tenant_id: "tenant-a".to_string(),
        principal_id: "client-00".to_string(),
        action: "place_order".to_string(),
        payload_fingerprint: "abc".to_string(),
        status: ActionStatus::Committed,
        effect_count: 1,
        result: Some(serde_json::json!({"new_qty": 105})),
        updated_at_ms: 123456,
    };
    match decode_action_status(&encode_action_record(&rec, &limits).unwrap(), &limits).unwrap() {
        ActionStatusPayload::Record(r) => assert_eq!(r.status, ActionStatus::Committed),
        _ => panic!("expected record"),
    }

    // 0x0A AiContextOp (Req & Rev)
    let ai_ctx_req = AiContextOpReq::Append {
        context_id: "c1".to_string(),
        parent_revision_id: "rev-1".to_string(),
        delta: "extra".to_string(),
    };
    match decode_ai_context(&encode_ai_context_req(&ai_ctx_req)).unwrap() {
        AiContextPayload::Req(AiContextOpReq::Append { delta, .. }) => assert_eq!(delta, "extra"),
        _ => panic!("expected append"),
    }
    let ai_rev = AiContextRevision {
        context_id: "c1".to_string(),
        revision_id: "rev-2".to_string(),
        parent_revision_id: Some("rev-1".to_string()),
        tenant_id: "tenant-a".to_string(),
        principal_id: "client-00".to_string(),
        sha256_digest: "deadbeef".to_string(),
        bytes: 42,
        simulated: true,
    };
    match decode_ai_context(&encode_ai_context_rev(&ai_rev)).unwrap() {
        AiContextPayload::Rev(r) => assert_eq!(r.revision_id, "rev-2"),
        _ => panic!("expected rev"),
    }

    // 0x0B AiInvoke, 0x0C AiEvent, 0x0D AiCancel
    let ainv = AiInvokeReq {
        invocation_id: "i1".to_string(),
        context_id: "c1".to_string(),
        revision_id: "rev-2".to_string(),
        prompt: "hi".to_string(),
        output_mode: "utf8_text".to_string(),
        tokenizer_id: None,
        since_seq: Some(3),
    };
    assert_eq!(decode_ai_invoke(&encode_ai_invoke(&ainv)).unwrap().since_seq, Some(3));
    let aev = AiEvent {
        invocation_id: "i1".to_string(),
        seq: 4,
        kind: AiEventKind::ToolCallPartial,
        text: "東京 🚀".to_string(),
        committed: false,
        simulated: true,
        provider: "fixture".to_string(),
    };
    assert_eq!(decode_ai_event(&encode_ai_event(&aev)).unwrap().text, "東京 🚀");
    let acan = AiCancelReq {
        invocation_id: "i1".to_string(),
    };
    assert_eq!(decode_ai_cancel(&encode_ai_cancel(&acan)).unwrap().invocation_id, "i1");

    // 0x0E CursorAck, 0x0F Error, 0x10 Heartbeat, 0x11 FlowCredit, 0x12 SessionResume, 0x13 SnapshotChunk
    let ack = CursorAckMsg {
        resource: ResourceKind::Quotes,
        epoch: "e1".to_string(),
        revision: 77,
    };
    assert_eq!(decode_cursor_ack(&encode_cursor_ack(&ack)).unwrap(), ack);
    let err = ErrorMsg {
        code: ErrorCode::Revoked,
        message: "bye".to_string(),
    };
    assert_eq!(decode_error(&encode_error(&err)).unwrap().code, ErrorCode::Revoked);
    let hb = HeartbeatMsg {
        seq: 9,
        sent_ms: 9999,
        is_pong: true,
        cursor_digest: Some("abc".to_string()),
    };
    assert_eq!(decode_heartbeat(&encode_heartbeat(&hb)).unwrap(), hb);
    let fc = FlowCreditMsg {
        stream_op_id: 5,
        credit_bytes: 65536,
        priority: -10,
    };
    assert_eq!(decode_flow_credit(&encode_flow_credit(&fc)).unwrap(), fc);
    let sr = SessionResumeReq {
        session_id: "sid".to_string(),
        auth_epoch: 2,
        resume_token: "rt".to_string(),
        token: None,
        cursors: vec![ResourceCursor {
            resource: ResourceKind::Quotes,
            epoch: "e1".to_string(),
            since_revision: 12,
        }],
    };
    assert_eq!(decode_session_resume(&encode_session_resume(&sr)).unwrap(), sr);
    let sc = wsp::contract::SnapshotChunkMsg {
        resource: ResourceKind::Positions,
        epoch: "e1".to_string(),
        revision: 5,
        chunk_index: 0,
        total_chunks: 2,
        records: vec![RecordValue::Position(p1)],
    };
    assert_eq!(decode_snapshot_chunk(&encode_snapshot_chunk(&sc)).unwrap(), sc);
}

#[test]
fn test_deflate_streaming_frame_bypass_bomb_and_dynamic_huffman() {
    // 1. Streaming Z_SYNC_FLUSH + window-safe bypass (incompressible + Auth frames)
    let mut enc = DeflateStreamEncoder::new();
    let mut dec = DeflateStreamDecoder::new();

    let template = br#"{"resource":"quotes","epoch":"e1","symbol":"SYM000","note":"WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001","bid":10000}"#;
    let mut first_len = 0usize;
    let mut later_len = 0usize;

    for i in 0..10 {
        let mut msg = template.to_vec();
        msg.extend_from_slice(format!("_{i}").as_bytes());
        let (comp, is_comp) = enc.compress_frame(MsgType::Patch, &msg);
        assert!(is_comp);
        assert!(comp.ends_with(&[0x00, 0x00, 0xFF, 0xFF]));
        if i == 0 {
            first_len = comp.len();
        } else {
            later_len = comp.len();
        }
        let decomp = dec.decompress_frame(&comp, 262_144).unwrap();
        assert_eq!(decomp, msg);

        // Interleave an Auth frame (MUST NEVER compress!)
        let auth_raw = br#"{"token":"tok-tenant-a-client-00"}"#;
        let (auth_out, auth_comp) = enc.compress_frame(MsgType::Auth, auth_raw);
        assert!(!auth_comp);
        assert_eq!(auth_out, auth_raw);

        // Interleave a tiny incompressible frame -> window-safe bypass must not desync!
        let tiny = [0xA5u8, 0x5Au8, i as u8];
        let (tiny_out, tiny_comp) = enc.compress_frame(MsgType::Heartbeat, &tiny);
        assert!(!tiny_comp);
        assert_eq!(tiny_out, tiny);
    }
    // Shared 32 KiB sliding window shrinks subsequent matching frames noticeably
    assert!(
        later_len < first_len,
        "expected sliding window improvement: later={later_len} < first={first_len}"
    );

    // 2. Stateless DeflateFrame round-trip + Auth never compressed
    let big_raw = template.repeat(8);
    let (frame_comp, ok_comp) = deflate_frame_compress(MsgType::Snapshot, &big_raw);
    assert!(ok_comp);
    assert!(frame_comp.len() < big_raw.len() / 2);
    assert_eq!(
        deflate_frame_decompress(&frame_comp, 262_144).unwrap(),
        big_raw
    );
    let (_, auth_frame_comp) = deflate_frame_compress(MsgType::Auth, &big_raw);
    assert!(!auth_frame_comp);

    // 3. Stored block (BTYPE=00) inflate support
    // BFINAL=1 (1), BTYPE=00 (00) => header byte 0x01, LEN=5, NLEN=0xFFFA, "hello"
    let stored = [0x01u8, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
    assert_eq!(deflate_frame_decompress(&stored, 1024).unwrap(), b"hello");

    // 4. Dynamic Huffman (BTYPE=10) inflate support:
    // Standard RFC 1951 dynamic block encoding "AAAAA" (literal 'A'=65, len=4 dist=1, EOB=256)
    // Built with valid dynamic table: HLIT=257 (0), HDIST=1 (0), HCLEN=4 (0 -> CL_ORDER[0..4]=[16,17,18,0])
    // Let's craft a clean dynamic Huffman block where code length 0 has 3-bit len=1 (Wait: 2 symbols need length 1 -> let's give symbols 0 and 18 length 2? Even simpler: CL_ORDER[0..4] = [16,17,18,0], give 17 len=1 and 0 len=1? Wait: CL_ORDER has 18 at idx 2, 0 at idx 3 -> we set cl[18]=2, cl[17]=2, cl[0]=1 -> 1/2+1/4+1/4 = 1.0 complete tree!)
    // Actually, let's build a minimal valid BTYPE=10 stream programmatically in the test helper to verify BTYPE=10!
    let dyn_stream = build_test_dynamic_huffman_aaaaa();
    assert_eq!(
        deflate_frame_decompress(&dyn_stream, 1024).unwrap(),
        b"AAAAA"
    );

    // 5. Continuous Decompression Bomb Guard:
    // Craft a Fixed Huffman stream that outputs 1 literal 'A' + many 258-byte back-references (dist=1)
    let bomb_raw = vec![b'A'; 300_000];
    let (bomb_comp, is_bomb_comp) = deflate_frame_compress(MsgType::Snapshot, &bomb_raw);
    assert!(is_bomb_comp);
    assert!(bomb_comp.len() < 2_000);
    let err = deflate_frame_decompress(&bomb_comp, 262_144).unwrap_err();
    assert_eq!(err.code, ErrorCode::PayloadTooLarge);

    // 6. CodecStreamState epoch_seq verification
    let opts = OptimizationFlags {
        compact_binary_delta: true,
        compression_mode: CompressionMode::DeflateStream,
        stream_isolation: true,
    };
    let limits = Limits::default();
    let mut sender = CodecStreamState::new(opts, limits.clone());
    let mut receiver = CodecStreamState::new(opts, limits.clone());
    let f0 = sender
        .encode_frame(MsgType::Heartbeat, 1, b"ping", 0, Vec::new(), None)
        .unwrap();
    let f1 = sender
        .encode_frame(MsgType::Heartbeat, 1, b"pong", 0, Vec::new(), None)
        .unwrap();
    let wf1 = WireFrameV1::decode_slice(&f1, &limits).unwrap();
    // Out-of-order seq=1 when expecting seq=0 MUST reject!
    assert_eq!(
        receiver.decode_frame_payload(&wf1).unwrap_err().code,
        ErrorCode::InvalidFrame
    );
    let wf0 = WireFrameV1::decode_slice(&f0, &limits).unwrap();
    assert_eq!(receiver.decode_frame_payload(&wf0).unwrap(), b"ping");
}

fn build_test_dynamic_huffman_aaaaa() -> Vec<u8> {
    // Emit BFINAL=1, BTYPE=10 encoding "AAAAA" = 'A' (65) + match(len=4, dist=1) + EOB(256)
    // HLIT = 258 (hlit-257 = 1), HDIST = 1 (hdist-1 = 0), HCLEN = 4 (hclen-4 = 0 -> CL_ORDER[0..4] = 16,17,18,0)
    // Wait: we need lit codes 65 (2 bits), 256 (2 bits), 257 (2 bits? 3 codes: len 1, 2, 2 -> 1/2+1/4+1/4=1.0).
    // Let lit[65]=1, lit[256]=2, lit[257]=2 (all others 0).
    // Note: 0..64 = 65 zeros (code 18 with 7 extra=54 -> 11+54=65); 65 = len 1;
    // 66..255 = 190 zeros (code 18 (138 zeros) + code 18 (52 zeros)); 256 = len 2; 257 = len 2; dist[0] = len 1?
    // Wait: HuffmanTree::from_lengths allows single symbol of length 1 for dist[0]=1 (left=2-1=1 >=0)!
    // For code-length alphabet: we use symbols 0 (len=2), 1 (len=2), 2 (len=2), 18 (len=2): 4*1/4=1.0!
    // Wait: CL_ORDER = [16,17,18,0, 8,7,9,6,10,5,11,4,12,3,13,2,14,1]: HCLEN=18 (hclen-4=14) includes 16,17,18,0,...,2,14,1!
    // Let cl[0]=2, cl[1]=2, cl[2]=2, cl[18]=2 => canonical codes: 0->00, 1->01, 2->10, 18->11 (2 bits each).
    struct Bits(Vec<u8>, u32, u8);
    impl Bits {
        fn lsb(&mut self, v: u32, n: u8) {
            self.1 |= v << self.2;
            self.2 += n;
            while self.2 >= 8 {
                self.0.push((self.1 & 0xFF) as u8);
                self.1 >>= 8;
                self.2 -= 8;
            }
        }
        fn msb(&mut self, code: u16, n: u8) {
            let mut rev = 0u32;
            for i in 0..n {
                if (code >> (n - 1 - i)) & 1 != 0 {
                    rev |= 1 << i;
                }
            }
            self.lsb(rev, n);
        }
        fn finish(mut self) -> Vec<u8> {
            if self.2 > 0 {
                self.0.push((self.1 & 0xFF) as u8);
            }
            self.0
        }
    }
    let mut b = Bits(Vec::new(), 0, 0);
    b.lsb(1, 1); // BFINAL = 1
    b.lsb(2, 2); // BTYPE = 10
    b.lsb(1, 5); // HLIT = 258
    b.lsb(0, 5); // HDIST = 1
    b.lsb(14, 4); // HCLEN = 18
    // CL_ORDER[0..18]: 16,17,18,0, 8,7,9,6,10,5,11,4,12,3,13,2,14,1
    let mut cl_map = [0u8; 19];
    cl_map[0] = 2;
    cl_map[1] = 2;
    cl_map[2] = 2;
    cl_map[18] = 2;
    let cl_order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1];
    for &sym in &cl_order {
        b.lsb(cl_map[sym] as u32, 3);
    }
    // Emit 65 zeros: code 18 (11) + 7-bit extra (65-11 = 54)
    b.msb(0b11, 2);
    b.lsb(54, 7);
    // Emit sym 65 len=1: code 1 (01)
    b.msb(0b01, 2);
    // Emit 190 zeros: 138 (extra=127) + 52 (extra=41)
    b.msb(0b11, 2);
    b.lsb(127, 7);
    b.msb(0b11, 2);
    b.lsb(41, 7);
    // Emit sym 256 len=2, sym 257 len=2, dist[0] len=1
    b.msb(0b10, 2);
    b.msb(0b10, 2);
    b.msb(0b01, 2);
    // Canonical lit tree: 65->0 (1b), 256->10 (2b), 257->11 (2b)
    // Canonical dist tree: 0->0 (1b)
    b.msb(0b0, 1); // 'A'
    b.msb(0b11, 2); // len code 258 (wait: 257 is len 3; 258 is len 4! Wait: let's emit 257 (len=3) + 'A' or adjust!)
    b.msb(0b0, 1); // dist code 0 (dist=1) -> total "AAAA"
    b.msb(0b0, 1); // + 'A' -> "AAAAA"
    b.msb(0b10, 2); // EOB (256)
    b.finish()
}

#[test]
fn test_capability_tokens_ring_hmac_eddsa_replay_and_hkdf() {
    let auth = AuthManager::new_phase0_fixture();
    let p0 = AuthManager::principal_for(0);

    // 1. HS256 mint & verify + alg pinning
    let hs_tok = auth
        .mint_hs256_token(&p0, vec!["quotes:read".into(), "actions:write".into()], 60_000)
        .unwrap();
    let (vp, _, _) = auth
        .verify_capability_token_pinned(&hs_tok, Some(TokenAlg::Hs256), Some("quotes:read"))
        .unwrap();
    assert_eq!(vp, p0);

    // Replay of identical HS256 token MUST fail
    assert_eq!(
        auth.verify_capability_token(&hs_tok, None).unwrap_err().code,
        ErrorCode::Unauthorized
    );

    // 2. EdDSA mint & verify + alg pinning rejection
    let ed_tok = auth
        .mint_eddsa_token(&p0, vec!["*".into()], 60_000)
        .unwrap();
    assert_eq!(
        auth.verify_capability_token_pinned(&ed_tok, Some(TokenAlg::Hs256), None)
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    let (vp2, _, _) = auth
        .verify_capability_token_pinned(&ed_tok, Some(TokenAlg::EdDsa), Some("positions:read"))
        .unwrap();
    assert_eq!(vp2, p0);

    // 3. Invalid-token non-pollution: wrong aud / tampered sig must NOT poison jti!
    let now = now_ms();
    let shared_jti = "jti-non-pollute-1".to_string();
    let bad_aud_claims = CapabilityTokenClaims {
        v: 1,
        alg: "HS256".to_string(),
        sub: p0.principal_id.clone(),
        tid: p0.tenant_id.clone(),
        aud: "wrong-aud".to_string(),
        scopes: vec!["*".into()],
        auth_epoch: auth.current_auth_epoch(),
        iat_ms: now,
        exp_ms: now + 60_000,
        jti: shared_jti.clone(),
    };
    let bad_aud_tok = auth.mint_token_with_claims(&bad_aud_claims).unwrap();
    assert_eq!(
        auth.verify_capability_token(&bad_aud_tok, None)
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );

    let good_claims = CapabilityTokenClaims {
        aud: "wsp-lab".to_string(),
        ..bad_aud_claims
    };
    let good_tok = auth.mint_token_with_claims(&good_claims).unwrap();
    // Tamper signature -> must fail and NOT insert shared_jti.
    // Both final-char mutation (testing RFC 4648 §3.5 canonical trailing pad bits even for 'A'<->'B')
    // and interior signature byte mutation must be rejected deterministically.
    let mut tampered = good_tok.clone();
    let last_ch = if tampered.ends_with('A') { 'B' } else { 'A' };
    tampered.pop();
    tampered.push(last_ch);
    assert_eq!(
        auth.verify_capability_token(&tampered, None)
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    let mut interior_tampered = good_tok.clone().into_bytes();
    let idx = interior_tampered.len() - 3;
    interior_tampered[idx] = if interior_tampered[idx] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let interior_tampered = String::from_utf8(interior_tampered).unwrap();
    assert_eq!(
        auth.verify_capability_token(&interior_tampered, None)
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    // Valid token with shared_jti MUST still succeed!
    assert!(auth.verify_capability_token(&good_tok, None).is_ok());

    // 4. Expired token rejected
    let exp_claims = CapabilityTokenClaims {
        exp_ms: now.saturating_sub(1),
        iat_ms: now.saturating_sub(10_000),
        jti: "jti-expired".to_string(),
        ..good_claims.clone()
    };
    let exp_tok = auth.mint_token_with_claims(&exp_claims).unwrap();
    assert_eq!(
        auth.verify_capability_token(&exp_tok, None).unwrap_err().code,
        ErrorCode::Unauthorized
    );

    // 5. Watermark eviction prevents replaying evicted unexpired jtis
    let bounded_auth = AuthManager::new_phase0_fixture().with_max_jti_entries(2);
    let c1 = CapabilityTokenClaims {
        jti: "j1".into(),
        iat_ms: now,
        exp_ms: now + 60_000,
        ..good_claims.clone()
    };
    let c2 = CapabilityTokenClaims {
        jti: "j2".into(),
        iat_ms: now + 10,
        exp_ms: now + 60_000,
        ..good_claims.clone()
    };
    let c3 = CapabilityTokenClaims {
        jti: "j3".into(),
        iat_ms: now + 20,
        exp_ms: now + 60_000,
        ..good_claims.clone()
    };
    let t1 = bounded_auth.mint_token_with_claims(&c1).unwrap();
    let t2 = bounded_auth.mint_token_with_claims(&c2).unwrap();
    let t3 = bounded_auth.mint_token_with_claims(&c3).unwrap();
    assert!(bounded_auth.verify_capability_token(&t1, None).is_ok());
    assert!(bounded_auth.verify_capability_token(&t2, None).is_ok());
    // Inserting t3 evicts t1 and advances min_iat_ms to now + 1
    assert!(bounded_auth.verify_capability_token(&t3, None).is_ok());
    // Replaying t1 is still rejected due to min_iat_ms watermark!
    assert_eq!(
        bounded_auth.verify_capability_token(&t1, None).unwrap_err().code,
        ErrorCode::Unauthorized
    );

    // 6. SessionResume token + HKDF key + revocation invalidation
    let (sid, rtok, mac_key) = auth.issue_session(&p0, auth.current_auth_epoch(), None, 60_000).unwrap();
    let (rp, repoch, rkey) = auth
        .verify_session_resume(&sid, &rtok, auth.current_auth_epoch())
        .unwrap();
    assert_eq!(rp, p0);
    assert_eq!(rkey, mac_key);

    auth.revoke(&p0.principal_id);
    // Purged session returns Unauthorized (no session state retained), and fresh token returns Revoked
    assert_eq!(
        auth.verify_session_resume(&sid, &rtok, repoch)
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    assert_eq!(
        auth.authenticate(&AuthManager::token_for(0))
            .unwrap_err()
            .code,
        ErrorCode::Revoked
    );
}

#[tokio::test]
async fn test_tls_ecdsa_p256_14day_and_keying_material() {
    let tls = LabTlsMaterial::generate();
    assert_eq!(tls.wt_cert_sha256_hex.len(), 64);
    assert_eq!(tls.wt_cert_sha256_base64.len(), 44);
    assert_ne!(tls.wt_cert_sha256, [0u8; 32]);

    let srv_cfg = tls.build_wt_server_config(vec![ALPN_WSP_V1.to_vec()]);
    assert_eq!(srv_cfg.max_early_data_size, 0);
    let cli_cfg = tls.build_client_config(vec![ALPN_WSP_V1.to_vec()]);
    assert!(!cli_cfg.enable_early_data);

    let acceptor = TlsAcceptor::from(srv_cfg);
    let connector = TlsConnector::from(cli_cfg);
    let (client_io, server_io) = tokio::io::duplex(16_384);

    let srv_task = tokio::spawn(async move {
        let mut s = acceptor.accept(server_io).await.unwrap();
        let (_, conn) = s.get_ref();
        let diag = diagnostics_from_rustls_server("webtransport", conn);
        assert_eq!(diag.alpn, "wsp/1");
        assert!(!diag.early_data_enabled);
        let ekm = export_keying_material_rustls(conn, b"EXPERIMENTAL-wsp1", b"ctx").unwrap();
        s.write_all(b"ok").await.unwrap();
        s.flush().await.unwrap();
        ekm
    });

    let mut c = connector
        .connect(LabTlsMaterial::server_name(), client_io)
        .await
        .unwrap();
    let (_, c_conn) = c.get_ref();
    let c_ekm = export_keying_material_rustls(c_conn, b"EXPERIMENTAL-wsp1", b"ctx").unwrap();
    let mut buf = [0u8; 2];
    c.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");
    let s_ekm = srv_task.await.unwrap();
    assert_eq!(c_ekm, s_ekm);
}

#[tokio::test]
async fn test_priority_queue_preemption_chunking_and_revocation_purge() {
    let storage = Storage::open_in_memory().unwrap();
    let auth = AuthManager::new_phase0_fixture();
    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let engine = WspEngine::new(storage, auth.clone(), limits.clone(), "v1-epoch-1");
    let p0 = AuthManager::principal_for(0);

    // 1. Chunking <= 4 KiB & causal reassembler
    let snap = engine.snapshot_quotes();
    assert_eq!(snap.records.len(), 100);
    // Compact binary fits 100 quotes well within 4 KiB! Also test multi-chunk reassembly with 512B cap.
    let single_chunks = chunk_snapshot(&snap, SNAPSHOT_CHUNK_MAX_BYTES);
    assert!(!single_chunks.is_empty());
    for c in &single_chunks {
        assert!(encode_snapshot_chunk(c).len() <= SNAPSHOT_CHUNK_MAX_BYTES);
    }
    let chunks = chunk_snapshot(&snap, 512);
    assert!(chunks.len() >= 2);
    for (idx, c) in chunks.iter().enumerate() {
        assert_eq!(c.chunk_index as usize, idx);
        assert_eq!(c.total_chunks as usize, chunks.len());
        let enc_len = encode_snapshot_chunk(c).len();
        assert!(enc_len <= 512);
    }

    let mut reasm = SnapshotReassembler::new();
    // Push first chunk -> assembling in progress
    assert!(reasm.push_chunk(chunks[0].clone()).unwrap().is_none());
    // An early Patch arriving mid-snapshot MUST be buffered until final chunk!
    let early_patch = PatchMsg {
        resource: ResourceKind::Quotes,
        epoch: snap.epoch.clone(),
        base_revision: snap.revision,
        end_revision: snap.revision + 1,
        ops: vec![],
    };
    assert!(reasm.push_patch(early_patch).is_none());
    let mut completed = None;
    for c in &chunks[1..] {
        completed = reasm.push_chunk(c.clone()).unwrap();
    }
    let (rebuilt, ready_patches) = completed.unwrap();
    assert_eq!(rebuilt.records.len(), 100);
    assert_eq!(ready_patches.len(), 1);

    // 2. 3-lane priority queue preemption: Control > Interactive > Bulk
    let q = PriorityOutboundQueue::new(
        p0.clone(),
        true,
        limits.max_client_queue_bytes,
        limits.max_frame_bytes,
        0,
        auth.clone(),
    );
    for c in &chunks {
        assert!(q.push(OutboundItem::SnapshotChunk(c.clone())));
    }
    assert!(q.push(OutboundItem::RawInteractive {
        msg_type: MsgType::ActionStatus,
        stream_op_id: 10,
        payload: b"act".to_vec(),
    }));
    assert!(q.push(OutboundItem::RawControl {
        msg_type: MsgType::Heartbeat,
        stream_op_id: 1,
        payload: b"hb".to_vec(),
    }));

    let first = q.next_admitted().await.unwrap().unwrap();
    assert_eq!(first.traffic_class(), TrafficClass::Control);
    let second = q.next_admitted().await.unwrap().unwrap();
    assert_eq!(second.traffic_class(), TrafficClass::Interactive);
    let third = q.next_admitted().await.unwrap().unwrap();
    assert_eq!(third.traffic_class(), TrafficClass::Bulk);

    // 3. Synchronous revocation purge across all 3 priority lanes via subscribe_with_options
    let opts = OptimizationFlags {
        compact_binary_delta: true,
        compression_mode: CompressionMode::DeflateStream,
        stream_isolation: true,
    };
    let sub = engine
        .subscribe_with_options(
            &p0,
            &SubscribeReq {
                resource: ResourceKind::Positions,
                since_revision: None,
                epoch: None,
            },
            opts,
        )
        .unwrap();
    assert!(sub.queue.push(OutboundItem::RawControl {
        msg_type: MsgType::Heartbeat,
        stream_op_id: 99,
        payload: b"hb".to_vec(),
    }));
    assert!(sub.queue.queued_bytes() > 0);

    // Synchronous revoke() purges ALL lanes immediately while holding auth mutex!
    engine.auth.revoke(&p0.principal_id);
    assert_eq!(sub.queue.lane_counts(), (0, 0, 0));
    assert_eq!(sub.queue.queued_bytes(), 0);
    assert_eq!(
        sub.queue.next_admitted().await.unwrap_err().code,
        ErrorCode::Revoked
    );

    // 4. SessionResume reconnect for another non-revoked principal
    let p1 = AuthManager::principal_for(1);
    let (sid, rtok, _) = engine
        .auth
        .issue_session(&p1, engine.auth.current_auth_epoch(), None, 60_000)
        .unwrap();
    let resume_req = SessionResumeReq {
        session_id: sid,
        auth_epoch: engine.auth.current_auth_epoch(),
        resume_token: rtok,
        token: None,
        cursors: vec![
            ResourceCursor {
                resource: ResourceKind::Quotes,
                epoch: "v1-epoch-1".to_string(),
                since_revision: 0,
            },
            ResourceCursor {
                resource: ResourceKind::Positions,
                epoch: "v1-epoch-1".to_string(),
                since_revision: 0,
            },
        ],
    };
    let (rp, _rep, mac_opt, subs) = engine.session_resume(&resume_req, opts).unwrap();
    assert_eq!(rp, p1);
    assert!(mac_opt.is_some());
    assert_eq!(subs.len(), 2);
    let _codec = Arc::new(engine.codec_for_session(opts));
}

#[tokio::test]
async fn test_gate2_m1_repairs_sessions_scopes_causality_seq_and_raw_mac() {
    // 1. Bounded AuthState::sessions eviction + expired cleanup + is_principal_revoked
    let auth = AuthManager::new_phase0_fixture().with_max_resume_sessions(2);
    let p0 = AuthManager::principal_for(0);
    let p1 = AuthManager::principal_for(1);
    let (s_short, rt_short, _) = auth.issue_session(&p0, 1, None, 100).unwrap();
    let (s_long, rt_long, _) = auth.issue_session(&p1, 1, None, 60_000).unwrap();
    // Third session must evict earliest-expiring s_short while keeping s_long
    let (s_third, rt_third, _) = auth.issue_session(&p1, 1, None, 120_000).unwrap();
    assert_eq!(
        auth.verify_session_resume(&s_short, &rt_short, 1)
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    assert!(auth.verify_session_resume(&s_long, &rt_long, 1).is_ok());
    assert!(auth.verify_session_resume(&s_third, &rt_third, 1).is_ok());

    // Expired session removed on verify_session_resume
    let (s_exp, rt_exp, _) = auth.issue_session(&p0, 1, None, 0).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    assert_eq!(
        auth.verify_session_resume(&s_exp, &rt_exp, 1)
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    assert!(!auth.is_principal_revoked(&p0.principal_id));
    auth.revoke(&p0.principal_id);
    assert!(auth.is_principal_revoked(&p0.principal_id));

    // 2. Scopes enforcement helpers
    let p2 = AuthManager::principal_for(2);
    let tok_scoped = auth
        .mint_hs256_token(&p2, vec!["quotes:read".into(), "actions:*".into()], 60_000)
        .unwrap();
    let (ap, _, scopes) = auth.authenticate_with_scopes(&tok_scoped, None).unwrap();
    assert_eq!(ap, p2);
    assert!(has_scope(&scopes, "quotes:read"));
    assert!(has_scope(&scopes, "actions:write"));
    assert!(!has_scope(&scopes, "positions:read"));
    assert!(WspEngine::check_scope(&scopes, "actions:write").is_ok());
    assert_eq!(
        WspEngine::check_scope(&scopes, "positions:read")
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );
    let (_, _, phase0_scopes) = auth
        .authenticate_with_scopes(&AuthManager::token_for(3), None)
        .unwrap();
    assert_eq!(phase0_scopes, vec!["*".to_string()]);

    // 3. PriorityOutboundQueue causal ordering (Patch does not overtake Snapshot/SnapshotChunk)
    //    AND SnapshotReassembler::mark_awaiting_snapshot + resource/epoch filtering
    let limits = Limits::default();
    let storage = Storage::open_in_memory().unwrap();
    let engine = WspEngine::new(storage, auth.clone(), limits.clone(), "ep-causality");
    let snap = engine.snapshot_quotes();
    let chunks = chunk_snapshot(&snap, 512);
    assert!(chunks.len() >= 2);

    let pq = PriorityOutboundQueue::new(
        p2.clone(),
        false,
        limits.max_client_queue_bytes,
        limits.max_frame_bytes,
        0,
        auth.clone(),
    );
    assert!(pq.push(OutboundItem::Stream(StreamEvent::Reset(ResetMsg {
        resource: ResourceKind::Quotes,
        reason: "expired".to_string(),
        current_epoch: snap.epoch.clone(),
        current_revision: snap.revision,
    }))));
    for c in &chunks {
        assert!(pq.push(OutboundItem::SnapshotChunk(c.clone())));
    }
    // Enqueue a Patch (Interactive) + a non-Patch RawInteractive + a RawControl AFTER chunks!
    assert!(pq.push(OutboundItem::Stream(StreamEvent::Patch(PatchMsg {
        resource: ResourceKind::Quotes,
        epoch: snap.epoch.clone(),
        base_revision: snap.revision,
        end_revision: snap.revision + 1,
        ops: vec![],
    }))));
    assert!(pq.push(OutboundItem::RawInteractive {
        msg_type: MsgType::ActionStatus,
        stream_op_id: 77,
        payload: b"rpc".to_vec(),
    }));
    assert!(pq.push(OutboundItem::RawControl {
        msg_type: MsgType::Heartbeat,
        stream_op_id: 88,
        payload: b"hb".to_vec(),
    }));

    // Expected order: Reset (Control), Heartbeat (Control), ActionStatus (non-Patch Interactive),
    // ALL SnapshotChunks (Bulk), and ONLY THEN Patch (Interactive)!
    let mut labels = Vec::new();
    for _ in 0..(3 + chunks.len() + 1) {
        let item = pq.next_admitted().await.unwrap().unwrap();
        let l = match item {
            OutboundItem::Stream(StreamEvent::Reset(_)) => "Reset",
            OutboundItem::RawControl { .. } => "Heartbeat",
            OutboundItem::RawInteractive { .. } => "ActionStatus",
            OutboundItem::SnapshotChunk(_) => "SnapshotChunk",
            OutboundItem::Stream(StreamEvent::Patch(_)) => "Patch",
            _ => "Other",
        };
        labels.push(l);
    }
    assert_eq!(labels[0], "Reset");
    assert_eq!(labels[1], "Heartbeat");
    assert_eq!(labels[2], "ActionStatus");
    for label in labels.iter().skip(3).take(chunks.len()) {
        assert_eq!(*label, "SnapshotChunk");
    }
    assert_eq!(*labels.last().unwrap(), "Patch");

    // SnapshotReassembler::mark_awaiting_snapshot buffers Patches BEFORE chunk 0 and filters by resource/epoch
    let mut reasm = SnapshotReassembler::new();
    reasm.mark_awaiting_snapshot();
    assert!(reasm.is_assembling());
    let wrong_epoch_patch = PatchMsg {
        resource: ResourceKind::Quotes,
        epoch: "stale-epoch".to_string(),
        base_revision: snap.revision,
        end_revision: snap.revision + 1,
        ops: vec![],
    };
    let good_patch = PatchMsg {
        resource: ResourceKind::Quotes,
        epoch: snap.epoch.clone(),
        base_revision: snap.revision,
        end_revision: snap.revision + 1,
        ops: vec![],
    };
    assert!(reasm.push_patch(wrong_epoch_patch).is_none());
    assert!(reasm.push_patch(good_patch).is_none());
    let mut done = None;
    for c in chunks {
        done = reasm.push_chunk(c).unwrap();
    }
    let (_, ready) = done.unwrap();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].epoch, snap.epoch);
    assert!(!reasm.is_assembling());

    // 4. CodecStreamState seq does NOT advance on encode/decode error
    let opts = OptimizationFlags {
        compact_binary_delta: true,
        compression_mode: CompressionMode::DeflateStream,
        stream_isolation: true,
    };
    let mut enc = CodecStreamState::new(opts, limits.clone());
    // Oversized raw payload AND encode_with_mac failure -> send_seq must stay 0!
    let huge = vec![b'Z'; limits.max_decoded_bytes + 10];
    assert!(enc
        .encode_frame(MsgType::Invoke, 1, &huge, 0, Vec::new(), None)
        .is_err());
    assert_eq!(enc.send_seq, 0);
    let bad_ext = vec![ExtensionTlv {
        id: 0x0A0A,
        value: vec![0u8; limits.max_extension_value_bytes + 1],
    }];
    assert!(enc
        .encode_frame(MsgType::Heartbeat, 1, b"ok", 0, bad_ext, None)
        .is_err());
    assert_eq!(enc.send_seq, 0);

    let mut dec = CodecStreamState::new(opts, limits.clone());
    let (bomb_comp, _) = deflate_frame_compress(MsgType::Invoke, &vec![b'B'; 300_000]);
    let bomb_frame = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Invoke,
        flags: FLAG_COMPRESSED,
        stream_op_id: 1,
        epoch_seq: 0,
        extensions: Vec::new(),
        payload: bomb_comp,
        mac_tag: None,
    };
    assert_eq!(
        dec.decode_frame_payload(&bomb_frame).unwrap_err().code,
        ErrorCode::PayloadTooLarge
    );
    assert_eq!(dec.expected_recv_seq, 0);

    // 5. read_raw_frame_bytes preserves exact wire bytes (FLAG_HAS_EXTENSIONS + ext_count=0) for MAC
    let mac_ctx = FrameMacContext {
        key: [0x55u8; 32],
        session_id: b"0123456789abcdef".to_vec(),
        auth_epoch: 1,
        direction: MacDirection::ClientToServer,
    };
    let mut raw_ext0 = vec![
        0x57,
        0x53,
        WIRE_VERSION_V1,
        MsgType::Heartbeat as u8,
        FLAG_HAS_EXTENSIONS | FLAG_AUTHENTICATED_MAC,
        0x09,
        0x00,
        0x00, // ext_count = 0
        0x02,
        b'h',
        b'i',
    ];
    let tag = mac_ctx.compute_tag(&raw_ext0);
    raw_ext0.extend_from_slice(&tag);

    let mut reader = std::io::Cursor::new(raw_ext0.clone());
    let read_back = read_raw_frame_bytes(&mut reader, &limits).await.unwrap();
    assert_eq!(read_back, raw_ext0);
    let verified = WireFrameV1::decode_slice_with_mac(&read_back, &limits, Some(&mac_ctx)).unwrap();
    assert_eq!(verified.payload, b"hi");
}
