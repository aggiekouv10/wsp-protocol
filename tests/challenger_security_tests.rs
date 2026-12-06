use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wsp::auth::{b64url_decode, b64url_encode, AuthManager, CapabilityTokenClaims};
use wsp::bindings::h3::{start_h3_server, H3SseClient};
use wsp::bindings::quic::{start_quic_server, QuicWspClient};
use wsp::bindings::webtransport::{start_webtransport_server, WebTransportClient};
use wsp::bindings::ws::{start_ws_server, WsWspClient};
use wsp::bindings::{decode_error_v1, encode_heartbeat_v1, ClientStreamItem};
use wsp::codec::binary::{
    decode_invoke, decode_patch_stateless, decode_session_resume, decode_snapshot,
    decode_snapshot_chunk, encode_invoke,
};
use wsp::codec::deflate::{
    deflate_frame_compress, deflate_frame_decompress, DeflateStreamDecoder, DeflateStreamEncoder,
};
use wsp::codec::varint::{decode_uleb128, encode_uleb128, read_uleb128_async};
use wsp::codec::CodecStreamState;
use wsp::contract::{
    Capabilities, CompressionMode, ErrorCode, FrameMacContext, HeartbeatMsg, InvokeReq, Limits,
    MacDirection, MsgType, ResourceKind, SessionResumeReq, SubscribeReq,
    WireFrameV1, ALPN_H3, ALPN_WSP_V1, FLAG_AUTHENTICATED_MAC, FLAG_BINARY_PAYLOAD,
    FLAG_COMPRESSED, FLAG_HAS_EXTENSIONS, MAX_PREAUTH_STREAMS, WIRE_VERSION_V1,
};
use wsp::dashboard::{start_dashboard_bridge, DashboardState};
use wsp::engine::WspEngine;
use wsp::storage::{now_ms, Storage};
use wsp::tls::LabTlsMaterial;

fn make_engine(limits: Limits) -> (WspEngine, LabTlsMaterial) {
    let storage = Storage::open_in_memory().expect("mem sqlite");
    let auth = AuthManager::new_phase0_fixture();
    let engine = WspEngine::new(storage, auth, limits, "probe-epoch-1");
    let tls = LabTlsMaterial::generate();
    (engine, tls)
}

async fn http_req(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = match body {
        Some(b) => format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ),
        None => format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    };
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tcp.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).to_string();
    let (head, b) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, b.to_string())
}

#[tokio::test]
async fn probe_1_malformed_wire_frame_v1_and_prealloc_bounds() {
    let limits = Limits::default();

    // 1a. Overlong LEB128 (>10 bytes, non-minimal 2-byte 0x81 0x00, 0x80 0x00) and u64 overflow
    for bad in [
        vec![0x81u8, 0x00],
        vec![0x80u8, 0x00],
        vec![0x81u8, 0x80, 0x00],
        vec![0x81u8; 11],
        vec![0x80u8; 11],
        vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02],
        vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
        vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80],
    ] {
        assert_eq!(decode_uleb128(&bad).unwrap_err().code, ErrorCode::InvalidFrame);
        let mut cur = std::io::Cursor::new(bad);
        assert_eq!(
            read_uleb128_async(&mut cur, None).await.unwrap_err().code,
            ErrorCode::InvalidFrame
        );
    }

    // Valid u64::MAX (10th byte == 0x01)
    let max_bytes = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
    assert_eq!(decode_uleb128(&max_bytes).unwrap(), (u64::MAX, 10));

    // 1b. Giant PayloadLen / ExtCount / ExtLen pre-allocation DoS in WireFrameV1
    let mut giant_plen = vec![0x57, 0x53, WIRE_VERSION_V1, MsgType::Invoke as u8, 0x00, 0x01, 0x00];
    encode_uleb128(u64::MAX, &mut giant_plen);
    assert_eq!(
        WireFrameV1::decode_slice(&giant_plen, &limits).unwrap_err().code,
        ErrorCode::PayloadTooLarge
    );
    let mut cur = std::io::Cursor::new(giant_plen);
    assert_eq!(
        WireFrameV1::read_from(&mut cur, &limits).await.unwrap_err().code,
        ErrorCode::PayloadTooLarge
    );

    let mut just_over_frame = vec![
        0x57,
        0x53,
        WIRE_VERSION_V1,
        MsgType::Invoke as u8,
        FLAG_HAS_EXTENSIONS,
        0x01,
        0x00,
    ];
    encode_uleb128(1, &mut just_over_frame);
    just_over_frame.extend_from_slice(&0x0A0Au16.to_be_bytes());
    encode_uleb128(4, &mut just_over_frame);
    just_over_frame.extend_from_slice(b"test");
    encode_uleb128(limits.max_decoded_bytes as u64, &mut just_over_frame);
    assert_eq!(
        WireFrameV1::decode_slice(&just_over_frame, &limits)
            .unwrap_err()
            .code,
        ErrorCode::FrameTooLarge
    );
    let mut cur2 = std::io::Cursor::new(just_over_frame);
    assert_eq!(
        WireFrameV1::read_from(&mut cur2, &limits)
            .await
            .unwrap_err()
            .code,
        ErrorCode::FrameTooLarge
    );

    let mut giant_ext_cnt = vec![
        0x57,
        0x53,
        WIRE_VERSION_V1,
        MsgType::Invoke as u8,
        FLAG_HAS_EXTENSIONS,
        0x01,
        0x00,
    ];
    encode_uleb128(u64::MAX, &mut giant_ext_cnt);
    assert_eq!(
        WireFrameV1::decode_slice(&giant_ext_cnt, &limits)
            .unwrap_err()
            .code,
        ErrorCode::ExtensionLimitExceeded
    );
    let mut cur3 = std::io::Cursor::new(giant_ext_cnt);
    assert_eq!(
        WireFrameV1::read_from(&mut cur3, &limits)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExtensionLimitExceeded
    );

    let mut giant_ext_len = vec![
        0x57,
        0x53,
        WIRE_VERSION_V1,
        MsgType::Invoke as u8,
        FLAG_HAS_EXTENSIONS,
        0x01,
        0x00,
        0x01,
        0x0A,
        0x0A,
    ];
    encode_uleb128(u64::MAX, &mut giant_ext_len);
    assert_eq!(
        WireFrameV1::decode_slice(&giant_ext_len, &limits)
            .unwrap_err()
            .code,
        ErrorCode::ExtensionLimitExceeded
    );
    let mut cur4 = std::io::Cursor::new(giant_ext_len);
    assert_eq!(
        WireFrameV1::read_from(&mut cur4, &limits)
            .await
            .unwrap_err()
            .code,
        ErrorCode::ExtensionLimitExceeded
    );

    // 1c. Reserved flag bits 0x40 / 0x80 / 0xC0
    for bit in [0x40u8, 0x80, 0xC0] {
        let raw = vec![0x57, 0x53, WIRE_VERSION_V1, MsgType::Heartbeat as u8, bit, 0x01, 0x00, 0x00];
        assert_eq!(
            WireFrameV1::decode_slice(&raw, &limits).unwrap_err().code,
            ErrorCode::InvalidFrame
        );
        let mut cur = std::io::Cursor::new(raw);
        assert_eq!(
            WireFrameV1::read_from(&mut cur, &limits).await.unwrap_err().code,
            ErrorCode::InvalidFrame
        );
    }

    // 1d. Compressed MsgType::Auth rejected
    let comp_auth = vec![
        0x57,
        0x53,
        WIRE_VERSION_V1,
        MsgType::Auth as u8,
        FLAG_COMPRESSED,
        0x01,
        0x00,
        0x02,
        0xAA,
        0xBB,
    ];
    assert_eq!(
        WireFrameV1::decode_slice(&comp_auth, &limits).unwrap_err().code,
        ErrorCode::InvalidFrame
    );
    let mut cur5 = std::io::Cursor::new(comp_auth);
    assert_eq!(
        WireFrameV1::read_from(&mut cur5, &limits).await.unwrap_err().code,
        ErrorCode::InvalidFrame
    );

    // 1e. Truncated MAC tags
    let mac_ctx = FrameMacContext {
        key: [0x11u8; 32],
        session_id: b"0123456789abcdef".to_vec(),
        auth_epoch: 1,
        direction: MacDirection::ClientToServer,
    };
    let valid_mac = WireFrameV1::new(MsgType::Heartbeat, 1, 0, b"hi".to_vec())
        .encode_with_mac(&limits, Some(&mac_ctx))
        .unwrap();
    for cut in [1usize, 8, 16] {
        let truncated = &valid_mac[..valid_mac.len() - cut];
        assert_eq!(
            WireFrameV1::decode_slice_with_mac(truncated, &limits, Some(&mac_ctx))
                .unwrap_err()
                .code,
            ErrorCode::InvalidFrame
        );
        let mut cur = std::io::Cursor::new(truncated.to_vec());
        assert_eq!(
            WireFrameV1::read_from_with_mac(&mut cur, &limits, Some(&mac_ctx))
                .await
                .unwrap_err()
                .code,
            ErrorCode::InvalidFrame
        );
    }

    // 1f. Binary payload decoder pre-allocation DoS probes
    let mut bad_snap = vec![0x00, 0x02, b'e', b'1', 0x01];
    encode_uleb128(1_000_000, &mut bad_snap);
    assert_eq!(decode_snapshot(&bad_snap).unwrap_err().code, ErrorCode::InvalidFrame);

    let mut bad_patch = vec![0x00, 0x02, b'e', b'1', 0x00, 0x01];
    encode_uleb128(1_000_000, &mut bad_patch);
    assert_eq!(
        decode_patch_stateless(&bad_patch).unwrap_err().code,
        ErrorCode::InvalidFrame
    );

    let mut bad_inv = vec![0x02, b'o', b'p', 0x01, b'a', 0x07];
    encode_uleb128(1_000_000, &mut bad_inv);
    assert_eq!(
        decode_invoke(&bad_inv, &limits).unwrap_err().code,
        ErrorCode::InvalidFrame
    );

    let mut bad_sr = vec![0x01, b's', 0x01, 0x01, b'r', 0x00];
    encode_uleb128(1_000_000, &mut bad_sr);
    assert_eq!(
        decode_session_resume(&bad_sr).unwrap_err().code,
        ErrorCode::InvalidFrame
    );

    let mut bad_sc = vec![0x00, 0x02, b'e', b'1', 0x01, 0x00, 0x01];
    encode_uleb128(1_000_000, &mut bad_sc);
    assert_eq!(
        decode_snapshot_chunk(&bad_sc).unwrap_err().code,
        ErrorCode::InvalidFrame
    );
}

#[tokio::test]
async fn probe_2_deflate_bombs_dynamic_huffman_and_bypass_sequences() {
    // 2a. Multi-block stored bomb (> 262_144) & high-ratio 10 MiB zero bomb
    let mut stored_bomb = Vec::new();
    for blk in 0..5 {
        stored_bomb.push(if blk == 4 { 0x01 } else { 0x00 });
        let len: u16 = 60_000;
        stored_bomb.extend_from_slice(&len.to_le_bytes());
        stored_bomb.extend_from_slice(&(!len).to_le_bytes());
        stored_bomb.extend(std::iter::repeat_n(b'X', len as usize));
    }
    assert_eq!(
        deflate_frame_decompress(&stored_bomb, 262_144).unwrap_err().code,
        ErrorCode::PayloadTooLarge
    );

    let huge = vec![0u8; 10_000_000];
    let (bomb_comp, is_comp) = deflate_frame_compress(MsgType::Snapshot, &huge);
    assert!(is_comp);
    assert_eq!(
        deflate_frame_decompress(&bomb_comp, 262_144).unwrap_err().code,
        ErrorCode::PayloadTooLarge
    );

    // 2b. Truncated / corrupted Dynamic Huffman & invalid deflate blocks
    assert_eq!(
        deflate_frame_decompress(&[0b0000_0101], 1024).unwrap_err().code,
        ErrorCode::InvalidFrame
    );
    assert_eq!(
        deflate_frame_decompress(&[0xFDu8, 0x00, 0x00, 0x00], 1024)
            .unwrap_err()
            .code,
        ErrorCode::InvalidFrame
    );
    assert_eq!(
        deflate_frame_decompress(&[0x05u8, 0x00, 0x92, 0x24], 1024)
            .unwrap_err()
            .code,
        ErrorCode::InvalidFrame
    );
    assert_eq!(
        deflate_frame_decompress(&[0b0000_0111], 1024).unwrap_err().code,
        ErrorCode::InvalidFrame
    );
    assert_eq!(
        deflate_frame_decompress(&[0x01, 0x05, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5], 1024)
            .unwrap_err()
            .code,
        ErrorCode::InvalidFrame
    );
    assert_eq!(
        deflate_frame_decompress(&[0x05, 0x02, 0x00], 1024)
            .unwrap_err()
            .code,
        ErrorCode::InvalidFrame
    );

    // 2c. DeflateStream bypass-then-compress sequences (Auth + small undo + large >8192 snapshot + >32KiB wrap)
    let mut enc = DeflateStreamEncoder::new();
    let mut dec = DeflateStreamDecoder::new();

    let big_compressible = b"WSP_SLIDING_WINDOW_PATTERN_1234567890_ABCDEF_".repeat(900);
    let (c1, ok1) = enc.compress_frame(MsgType::Snapshot, &big_compressible);
    assert!(ok1);
    assert_eq!(dec.decompress_frame(&c1, 262_144).unwrap(), big_compressible);

    let auth_bytes = b"{\"token\":\"secret-auth-token-do-not-compress-AAAA\"}";
    let (c2, ok2) = enc.compress_frame(MsgType::Auth, auth_bytes);
    assert!(!ok2);
    assert_eq!(c2, auth_bytes);

    let mut prng: u64 = 0x1234_5678_9ABC_DEF0;
    let small_incomp: Vec<u8> = (0..128)
        .map(|_| {
            prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
            (prng >> 56) as u8
        })
        .collect();
    let (c3, ok3) = enc.compress_frame(MsgType::Patch, &small_incomp);
    assert!(!ok3);
    assert_eq!(c3, small_incomp);

    let large_incomp: Vec<u8> = (0..12_000)
        .map(|_| {
            prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
            (prng >> 56) as u8
        })
        .collect();
    let (c4, ok4) = enc.compress_frame(MsgType::Snapshot, &large_incomp);
    assert!(!ok4);
    assert_eq!(c4, large_incomp);

    let tail_match = b"WSP_SLIDING_WINDOW_PATTERN_1234567890_ABCDEF_".repeat(4);
    let (c5, ok5) = enc.compress_frame(MsgType::Patch, &tail_match);
    assert!(ok5);
    assert_eq!(dec.decompress_frame(&c5, 262_144).unwrap(), tail_match);
}

#[tokio::test]
async fn probe_3_token_crypto_reflection_preauth_and_live_wire_bombs() {
    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let (engine, tls) = make_engine(limits.clone());

    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let wt_srv = start_webtransport_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let h3_srv = start_h3_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // 3a. Algorithm confusion (HS256 signed with Ed25519 pubkey, alg="none", etc.)
    let p0 = AuthManager::principal_for(0);
    let now = now_ms();
    let ed_pub = engine.auth.ed25519_public_key_bytes();
    let forged_claims = CapabilityTokenClaims {
        v: 1,
        alg: "HS256".to_string(),
        sub: p0.principal_id.clone(),
        tid: p0.tenant_id.clone(),
        aud: "wsp-lab".to_string(),
        scopes: vec!["*".to_string()],
        auth_epoch: engine.auth.current_auth_epoch(),
        iat_ms: now,
        exp_ms: now + 60_000,
        jti: "jti-alg-confusion-1".to_string(),
    };
    let claims_b64 = b64url_encode(&serde_json::to_vec(&forged_claims).unwrap());
    let signing_input = format!("wsp1.{claims_b64}");
    let forged_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &ed_pub);
    let forged_sig = ring::hmac::sign(&forged_key, signing_input.as_bytes());
    let forged_hs_tok = format!("{signing_input}.{}", b64url_encode(forged_sig.as_ref()));
    assert_eq!(
        engine.auth.authenticate(&forged_hs_tok).unwrap_err().code,
        ErrorCode::Unauthorized
    );
    for bad_alg in ["none", "hs256", "RS256", ""] {
        let mut c = forged_claims.clone();
        c.alg = bad_alg.to_string();
        c.jti = format!("jti-bad-{bad_alg}");
        let cb64 = b64url_encode(&serde_json::to_vec(&c).unwrap());
        let tok = format!("wsp1.{cb64}.AAAA");
        assert_eq!(
            engine.auth.authenticate(&tok).unwrap_err().code,
            ErrorCode::Unauthorized
        );
    }

    // 3b. Compressed MsgType::Auth rejected over live QUIC wsp/1
    {
        let rustls_cfg = tls.build_client_config(vec![ALPN_WSP_V1.to_vec()]);
        let qc_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg).unwrap();
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qc_cfg)));
        let conn = ep.connect(quic_srv.addr, "localhost").unwrap().await.unwrap();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let comp_auth = vec![
            0x57,
            0x53,
            WIRE_VERSION_V1,
            MsgType::Auth as u8,
            FLAG_COMPRESSED,
            0x01,
            0x00,
            0x04,
            b't',
            b'e',
            b's',
            b't',
        ];
        s.write_all(&comp_auth).await.unwrap();
        let _ = s.finish();
        let resp = WireFrameV1::read_from(&mut r, &limits).await.unwrap().unwrap();
        assert_eq!(resp.msg_type, MsgType::Error);
        let err = decode_error_v1(
            (resp.flags & FLAG_BINARY_PAYLOAD) != 0,
            &resp.payload,
            &limits,
        )
        .unwrap();
        assert_eq!(err.code, ErrorCode::InvalidFrame);
        conn.close(0u32.into(), b"done");
        ep.close(0u32.into(), b"done");
    }

    // 3c. WebTransport pre-auth Invoke rejection & > MAX_PREAUTH_STREAMS exhaustion
    {
        let rustls_cfg = tls.build_client_config(vec![ALPN_H3.to_vec()]);
        let qc_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg).unwrap();
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qc_cfg)));
        let conn = ep.connect(wt_srv.addr, "localhost").unwrap().await.unwrap();
        let qh3 = wsp::bindings::webtransport::QuinnH3Connection::new(conn.clone());
        let (mut drv, mut sr) = h3::client::builder()
            .enable_extended_connect(true)
            .send_grease(false)
            .build(qh3)
            .await
            .unwrap();
        let drv_task = tokio::spawn(async move {
            let _ = futures_util::future::poll_fn(|cx| drv.poll_close(cx)).await;
        });
        let mut creq = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://localhost/wsp")
            .body(())
            .unwrap();
        creq.extensions_mut().insert(h3::ext::Protocol::WEB_TRANSPORT);
        let mut cs = sr.send_request(creq).await.unwrap();
        let cresp = cs.recv_response().await.unwrap();
        assert_eq!(cresp.status(), http::StatusCode::OK);
        let sid = h3::webtransport::SessionId::try_from(cs.id().into_inner()).unwrap();

        async fn wt_hdr(send: &mut quinn::SendStream, sid: h3::webtransport::SessionId) {
            use bytes::Buf;
            let mut wb = h3::quic::WriteBuf::<bytes::Bytes>::from(
                h3::proto::frame::Frame::WebTransportStream(sid),
            );
            let mut buf = Vec::new();
            while wb.has_remaining() {
                let c = wb.chunk();
                buf.extend_from_slice(c);
                let n = c.len();
                wb.advance(n);
            }
            send.write_all(&buf).await.unwrap();
        }

        let (mut s_inv, mut r_inv) = conn.open_bi().await.unwrap();
        wt_hdr(&mut s_inv, sid).await;
        let inv_frame = WireFrameV1 {
            version: WIRE_VERSION_V1,
            msg_type: MsgType::Invoke,
            flags: FLAG_BINARY_PAYLOAD,
            stream_op_id: 1,
            epoch_seq: 0,
            extensions: vec![],
            payload: encode_invoke(
                &InvokeReq {
                    operation_id: "wt-preauth-inv".to_string(),
                    action: "place_order".to_string(),
                    payload: serde_json::json!({"symbol": "POS00", "delta_qty": 99}),
                    inject_fault: None,
                },
                &limits,
            )
            .unwrap(),
            mac_tag: None,
        };
        s_inv.write_all(&inv_frame.encode(&limits).unwrap()).await.unwrap();
        let _ = s_inv.finish();
        let inv_resp = WireFrameV1::read_from(&mut r_inv, &limits).await.unwrap().unwrap();
        assert_eq!(inv_resp.msg_type, MsgType::Error);
        let inv_err = decode_error_v1(
            (inv_resp.flags & FLAG_BINARY_PAYLOAD) != 0,
            &inv_resp.payload,
            &limits,
        )
        .unwrap();
        assert_eq!(inv_err.code, ErrorCode::Unauthorized);

        let mut held_wt = Vec::new();
        for _ in 0..MAX_PREAUTH_STREAMS {
            let (mut s, r) = conn.open_bi().await.unwrap();
            wt_hdr(&mut s, sid).await;
            held_wt.push((s, r));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (mut s9, mut r9) = conn.open_bi().await.unwrap();
        wt_hdr(&mut s9, sid).await;
        s9.write_all(&inv_frame.encode(&limits).unwrap()).await.unwrap();
        let resp9 = WireFrameV1::read_from(&mut r9, &limits).await.unwrap().unwrap();
        assert_eq!(resp9.msg_type, MsgType::Error);
        let err9 = decode_error_v1(
            (resp9.flags & FLAG_BINARY_PAYLOAD) != 0,
            &resp9.payload,
            &limits,
        )
        .unwrap();
        assert_eq!(err9.code, ErrorCode::StreamLimitExceeded);

        drop(held_wt);
        conn.close(0u32.into(), b"done");
        ep.close(0u32.into(), b"done");
        drv_task.abort();
    }

    // 3d. S2C->C2S MAC reflection + live decompression bomb over wss-bin
    {
        let wc = WsWspClient::connect_v1(
            ws_srv.addr,
            &AuthManager::token_for(0),
            &tls,
            limits.clone(),
            Capabilities::full_v1(),
        )
        .await
        .unwrap();
        let auth_ok = wc.auth_ok_v1.clone().unwrap();
        let key_bytes = b64url_decode(auth_ok.frame_mac_key_b64.as_deref().unwrap()).unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);
        let c2s_mac = FrameMacContext {
            key,
            session_id: auth_ok.session_id.as_bytes().to_vec(),
            auth_epoch: auth_ok.auth_epoch,
            direction: MacDirection::ClientToServer,
        };
        let s2c_mac = FrameMacContext {
            key,
            session_id: auth_ok.session_id.as_bytes().to_vec(),
            auth_epoch: auth_ok.auth_epoch,
            direction: MacDirection::ServerToClient,
        };

        let mut sub = wc
            .subscribe(
                &SubscribeReq {
                    resource: ResourceKind::Quotes,
                    since_revision: None,
                    epoch: None,
                },
                Vec::new(),
            )
            .await
            .unwrap();
        let _ = sub.next_item().await.unwrap().unwrap();

        let mut refl_codec = CodecStreamState::new(Capabilities::full_v1().to_flags(), limits.clone());
        refl_codec.send_seq = 1;
        let hb = HeartbeatMsg {
            seq: 1,
            sent_ms: now_ms(),
            is_pong: false,
            cursor_digest: None,
        };
        let refl_bytes = encode_heartbeat_v1(&mut refl_codec, 99, &hb, Some(&s2c_mac)).unwrap();
        wc.send_raw_v1_bytes(refl_bytes).await.unwrap();
        let refl_ev = tokio::time::timeout(Duration::from_secs(3), sub.next_item())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            refl_ev,
            ClientStreamItem::Error(e) if e.code == ErrorCode::Unauthorized
        ));

        let mut bomb_enc = DeflateStreamEncoder::new();
        let (bomb_comp, _) = bomb_enc.compress_frame(MsgType::Invoke, &vec![b'B'; 300_000]);
        let bomb_frame = WireFrameV1 {
            version: WIRE_VERSION_V1,
            msg_type: MsgType::Invoke,
            flags: FLAG_COMPRESSED,
            stream_op_id: 0,
            epoch_seq: 2,
            extensions: Vec::new(),
            payload: bomb_comp,
            mac_tag: None,
        }
        .encode_with_mac(&limits, Some(&c2s_mac))
        .unwrap();
        wc.send_raw_v1_bytes(bomb_frame).await.unwrap();
        let bomb_ev = tokio::time::timeout(Duration::from_secs(3), sub.next_item())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            bomb_ev,
            ClientStreamItem::Error(e) if e.code == ErrorCode::PayloadTooLarge
        ));
        wc.close();
    }

    // 3e. S2C->C2S MAC reflection + live decompression bomb over WebTransport
    {
        let wt = WebTransportClient::connect(
            wt_srv.addr,
            &AuthManager::token_for(1),
            &tls,
            limits.clone(),
            Duration::from_secs(5),
            Capabilities::full_v1(),
        )
        .await
        .unwrap();
        let auth_ok = wt.auth_ok_v1.clone();
        let key_bytes = b64url_decode(auth_ok.frame_mac_key_b64.as_deref().unwrap()).unwrap();
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_bytes);
        let c2s_mac = FrameMacContext {
            key,
            session_id: auth_ok.session_id.as_bytes().to_vec(),
            auth_epoch: auth_ok.auth_epoch,
            direction: MacDirection::ClientToServer,
        };
        let s2c_mac = FrameMacContext {
            key,
            session_id: auth_ok.session_id.as_bytes().to_vec(),
            auth_epoch: auth_ok.auth_epoch,
            direction: MacDirection::ServerToClient,
        };

        async fn wt_raw(
            wt: &WebTransportClient,
            raw: &[u8],
            s2c_mac: &FrameMacContext,
            limits: &Limits,
        ) -> WireFrameV1 {
            use bytes::Buf;
            let (mut send, mut recv) = wt.conn.open_bi().await.unwrap();
            let mut wb = h3::quic::WriteBuf::<bytes::Bytes>::from(
                h3::proto::frame::Frame::WebTransportStream(wt.session_id),
            );
            let mut hdr = Vec::new();
            while wb.has_remaining() {
                let c = wb.chunk();
                hdr.extend_from_slice(c);
                let n = c.len();
                wb.advance(n);
            }
            send.write_all(&hdr).await.unwrap();
            send.write_all(raw).await.unwrap();
            let _ = send.finish();
            WireFrameV1::read_from_with_mac(&mut recv, limits, Some(s2c_mac))
                .await
                .unwrap()
                .unwrap()
        }

        let mut c = CodecStreamState::new(Capabilities::full_v1().to_flags(), limits.clone());
        let hb = HeartbeatMsg {
            seq: 1,
            sent_ms: now_ms(),
            is_pong: false,
            cursor_digest: None,
        };
        let refl = encode_heartbeat_v1(&mut c, 50, &hb, Some(&s2c_mac)).unwrap();
        let resp = wt_raw(&wt, &refl, &s2c_mac, &limits).await;
        assert_eq!(resp.msg_type, MsgType::Error);
        let err = decode_error_v1(
            (resp.flags & FLAG_BINARY_PAYLOAD) != 0,
            &resp.payload,
            &limits,
        )
        .unwrap();
        assert_eq!(err.code, ErrorCode::Unauthorized);

        let mut benc = DeflateStreamEncoder::new();
        let (bcomp, _) = benc.compress_frame(MsgType::Invoke, &vec![b'W'; 300_000]);
        let bframe = WireFrameV1 {
            version: WIRE_VERSION_V1,
            msg_type: MsgType::Invoke,
            flags: FLAG_COMPRESSED,
            stream_op_id: 51,
            epoch_seq: 0,
            extensions: Vec::new(),
            payload: bcomp,
            mac_tag: None,
        }
        .encode_with_mac(&limits, Some(&c2s_mac))
        .unwrap();
        let bresp = wt_raw(&wt, &bframe, &s2c_mac, &limits).await;
        assert_eq!(bresp.msg_type, MsgType::Error);
        let berr = decode_error_v1(
            (bresp.flags & FLAG_BINARY_PAYLOAD) != 0,
            &bresp.payload,
            &limits,
        )
        .unwrap();
        assert_eq!(berr.code, ErrorCode::PayloadTooLarge);
        wt.close();
    }

    // 3f. h3-sse capability token jti replay rejection + SessionResume after revoke
    {
        let p5 = AuthManager::principal_for(5);
        let tok5 = engine
            .auth
            .mint_eddsa_token(&p5, vec!["quotes:read".into()], 60_000)
            .unwrap();
        let hc = H3SseClient::connect(
            h3_srv.addr,
            &tok5,
            &tls,
            limits.clone(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let replay = H3SseClient::connect(
            h3_srv.addr,
            &tok5,
            &tls,
            limits.clone(),
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(replay.err().unwrap().code, ErrorCode::Unauthorized);
        hc.close();

        let qc = QuicWspClient::connect_v1(
            quic_srv.addr,
            &AuthManager::token_for(6),
            &tls,
            limits.clone(),
            Duration::from_secs(5),
            Capabilities::full_v1(),
        )
        .await
        .unwrap();
        let info = qc.v1.as_ref().unwrap().auth_ok_v1.clone();
        qc.close();
        engine.auth.revoke("client-06");
        let r_err = QuicWspClient::resume_v1(
            quic_srv.addr,
            &SessionResumeReq {
                session_id: info.session_id,
                auth_epoch: info.auth_epoch,
                resume_token: info.resume_token,
                token: None,
                cursors: vec![],
            },
            &tls,
            limits,
            Duration::from_secs(5),
            Capabilities::full_v1(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(r_err.code, ErrorCode::Unauthorized);
    }
}

// ============================================================================
// Reproducible Bug Regression Tests
// ============================================================================

/// Regression Bug 1: QUIC wsp/1 SessionResume hardcodes `auth_mac=false` and
/// `CompressionMode::DeflateStream` in `AuthOkRespV1` while enabling `c2s_mac` on the server,
/// breaking both `CompressionMode::None` resumes and subsequent `auth_mac=true` RPCs.
#[tokio::test]
async fn regression_quic_session_resume_preserves_mac_and_compression_mode() {
    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let (engine, tls) = make_engine(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // Case A: auth_mac=true SessionResume followed by invoke_action must succeed
    let qc = QuicWspClient::connect_v1(
        quic_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();
    let info = qc.v1.as_ref().unwrap().auth_ok_v1.clone();
    qc.close();

    let (resumed_qc, _sub) = QuicWspClient::resume_v1(
        quic_srv.addr,
        &SessionResumeReq {
            session_id: info.session_id,
            auth_epoch: info.auth_epoch,
            resume_token: info.resume_token,
            token: None,
            cursors: vec![],
        },
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();
    let rec = resumed_qc
        .invoke_action(
            &InvokeReq {
                operation_id: "reg-resume-mac-1".to_string(),
                action: "place_order".to_string(),
                payload: serde_json::json!({"symbol": "POS00", "delta_qty": 1}),
                inject_fault: None,
            },
            Vec::new(),
        )
        .await
        .expect("subsequent RPC after SessionResume with auth_mac=true must succeed");
    assert_eq!(rec.effect_count, 1);
    resumed_qc.close();

    // Case B: CompressionMode::None SessionResume must not send DeflateStream-compressed AuthOk
    let mut no_comp = Capabilities::full_v1();
    no_comp.compression_mode = CompressionMode::None;
    let qc2 = QuicWspClient::connect_v1(
        quic_srv.addr,
        &AuthManager::token_for(1),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        no_comp.clone(),
    )
    .await
    .unwrap();
    let info2 = qc2.v1.as_ref().unwrap().auth_ok_v1.clone();
    qc2.close();

    let (resumed_no_comp, _sub2) = QuicWspClient::resume_v1(
        quic_srv.addr,
        &SessionResumeReq {
            session_id: info2.session_id,
            auth_epoch: info2.auth_epoch,
            resume_token: info2.resume_token,
            token: None,
            cursors: vec![],
        },
        &tls,
        limits,
        Duration::from_secs(5),
        no_comp,
    )
    .await
    .expect("SessionResume with CompressionMode::None must negotiate matching compression mode");
    resumed_no_comp.close();
}

/// Regression Bug 2: Capability token `scopes` (e.g., `["quotes:read"]`) are discarded by
/// `AuthManager::authenticate` and never enforced on QUIC/WSS/WT/H3 operations.
#[tokio::test]
async fn regression_capability_token_scopes_enforced_across_bindings() {
    let limits = Limits::default();
    let (engine, tls) = make_engine(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let p0 = AuthManager::principal_for(0);
    let read_only_tok = engine
        .auth
        .mint_hs256_token(&p0, vec!["quotes:read".to_string()], 60_000)
        .unwrap();

    let qc = QuicWspClient::connect_v1(
        quic_srv.addr,
        &read_only_tok,
        &tls,
        limits,
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();

    // Token only grants `quotes:read`, NOT `actions:write` or `*` -> mutating Invoke must be rejected!
    let err = qc
        .invoke_action(
            &InvokeReq {
                operation_id: "reg-scope-escalation-1".to_string(),
                action: "place_order".to_string(),
                payload: serde_json::json!({"symbol": "POS00", "delta_qty": 10}),
                inject_fault: None,
            },
            Vec::new(),
        )
        .await
        .expect_err("read-only capability token must not be allowed to invoke mutating actions");
    assert_eq!(err.code, ErrorCode::Unauthorized);
    qc.close();
}

/// Regression Bug 3: `quic.rs` / `webtransport.rs` re-encode decoded `WireFrameV1` before verifying
/// MAC (breaking valid `FLAG_HAS_EXTENSIONS` with `ext_count=0`), while allowing un-MAC'd
/// post-auth `Heartbeat`/`Subscribe` frames within `50ms`/`250ms` of `Auth`.
#[tokio::test]
async fn regression_v1_mac_verification_preserves_wire_flags_and_rejects_unmacd_postauth() {
    let limits = Limits::default();
    let (engine, tls) = make_engine(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine, &tls)
        .await
        .unwrap();

    let qc = QuicWspClient::connect_v1(
        quic_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();

    let c2s_mac = qc.v1.as_ref().unwrap().c2s_mac.as_ref().unwrap();
    let hb = HeartbeatMsg {
        seq: 1,
        sent_ms: now_ms(),
        is_pong: false,
        cursor_digest: None,
    };
    let hb_payload = serde_json::to_vec(&hb).unwrap();

    // Valid MAC'd frame with FLAG_HAS_EXTENSIONS and ext_count=0 must be accepted (or at least not fail MAC!)
    let mut raw_ext0 = vec![
        0x57,
        0x53,
        WIRE_VERSION_V1,
        MsgType::Heartbeat as u8,
        FLAG_HAS_EXTENSIONS | FLAG_AUTHENTICATED_MAC,
        0x09,
        0x00,
        0x00, // ext_count = 0
    ];
    encode_uleb128(hb_payload.len() as u64, &mut raw_ext0);
    raw_ext0.extend_from_slice(&hb_payload);
    let tag = c2s_mac.compute_tag(&raw_ext0);
    raw_ext0.extend_from_slice(&tag);
    let resp = qc.send_raw_v1_frame(&raw_ext0).await.unwrap().unwrap();
    assert_eq!(
        resp.msg_type,
        MsgType::Heartbeat,
        "valid MAC'd frame with ext_count=0 must not be rejected due to re-encoding"
    );

    // Un-MAC'd post-auth Heartbeat immediately after Auth (<50ms) must be rejected when auth_mac=true
    let mut codec_nomac = CodecStreamState::new(Capabilities::full_v1().to_flags(), limits.clone());
    let unmac_hb = encode_heartbeat_v1(&mut codec_nomac, 22, &hb, None).unwrap();
    let unmac_resp = qc.send_raw_v1_frame(&unmac_hb).await.unwrap().unwrap();
    assert_eq!(
        unmac_resp.msg_type,
        MsgType::Error,
        "post-auth un-MAC'd frame must be rejected when auth_mac=true"
    );
    qc.close();
}

/// Regression Bug 4: `dashboard.rs` leaks cross-tenant actions in `GET /api/state?client_idx=0`
/// and mints signed capability tokens for revoked principals in `POST /api/token`.
#[tokio::test]
async fn regression_dashboard_tenant_isolation_and_revoked_token_minting() {
    let limits = Limits::default();
    let (engine, _tls) = make_engine(limits);
    let p10 = AuthManager::principal_for(10); // tenant-b

    engine
        .invoke_action(
            &p10,
            &InvokeReq {
                operation_id: "tenant-b-secret-op".to_string(),
                action: "place_order".to_string(),
                payload: serde_json::json!({"symbol": "POS00", "delta_qty": 77}),
                inject_fault: None,
            },
        )
        .unwrap();

    let (addr, handle) = start_dashboard_bridge(
        "127.0.0.1:0".parse().unwrap(),
        DashboardState {
            engine: engine.clone(),
            results_path: PathBuf::from("nonexistent.json"),
            endpoints_info: serde_json::json!({}),
            last_observed_browser_tls: std::sync::Arc::new(std::sync::Mutex::new(None)),
        },
    )
    .await
    .unwrap();

    // 4a. GET /api/state?client_idx=0 (tenant-a) must NOT include tenant-b actions
    let (st, state_body) = http_req(addr, "GET", "/api/state?client_idx=0", None).await;
    assert_eq!(st, 200);
    let state_json: serde_json::Value = serde_json::from_str(&state_body).unwrap();
    let leaked_b = state_json["actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["tenant_id"] == "tenant-b" || a["operation_id"] == "tenant-b-secret-op");
    assert!(
        !leaked_b,
        "GET /api/state?client_idx=0 leaked tenant-b actions"
    );

    // 4b. POST /api/token for a revoked principal must be rejected
    let (st_rev, _) = http_req(addr, "POST", "/api/revoke", Some(r#"{"client_idx":0}"#)).await;
    assert_eq!(st_rev, 200);
    let (st_mint, _) =
        http_req(addr, "POST", "/api/token", Some(r#"{"client_idx":0,"alg":"HS256"}"#)).await;
    assert_ne!(
        st_mint, 200,
        "POST /api/token must not mint a new capability token for a revoked principal"
    );

    handle.abort();
}
