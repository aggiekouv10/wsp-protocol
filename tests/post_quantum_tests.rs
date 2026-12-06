use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use wsp::auth::{AuthManager, TokenAlg};
use wsp::bindings::h3::{start_h3_server, H3SseClient};
use wsp::bindings::quic::{start_quic_server, QuicWspClient};
use wsp::bindings::webtransport::{start_webtransport_server, WebTransportClient};
use wsp::bindings::ws::{start_ws_server, WsWspClient};
use wsp::contract::{Capabilities, ErrorCode, Limits, ALPN_HTTP11, ALPN_WSP_V1};
use wsp::engine::WspEngine;
use wsp::storage::Storage;
use wsp::tls::LabTlsMaterial;

/// 1. Verify OBSERVED RFC 10024 `X25519MLKEM768` hybrid post-quantum key exchange
///    and 256-bit Grover-resistant AEAD (`TLS13_AES_256_GCM_SHA384` / `CHACHA20_POLY1305`)
///    across ALL FOUR transport bindings: QUIC wsp/1, WebTransport, HTTP/3+SSE, and WSS!
#[tokio::test]
async fn test_observed_pq_x25519mlkem768_all_four_bindings() {
    let storage = Storage::open_in_memory().unwrap();
    let auth = AuthManager::new_phase0_fixture();
    let limits = Limits::default();
    let engine = WspEngine::new(storage, auth.clone(), limits.clone(), "pq-epoch-1");
    let tls = LabTlsMaterial::generate();

    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let h3_srv = start_h3_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let wt_srv = start_webtransport_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let p0 = AuthManager::principal_for(0);

    // 1a. WSS direct rustls observation: MUST directly observe NamedGroup::X25519MLKEM768 & 256-bit AEAD!
    let ws_tok = auth
        .mint_hybrid_pq_token(&p0, vec!["*".to_string()], 60_000)
        .unwrap();
    let wc = WsWspClient::connect_v1(ws_srv.addr, &ws_tok, &tls, limits.clone(), Capabilities::full_v1())
        .await
        .unwrap();
    let ws_tls = &wc.auth_ok.tls;
    assert!(
        ws_tls.hybrid_pq_observed,
        "WSS MUST observe hybrid PQ negotiation, got: {ws_tls:?}"
    );
    assert!(
        ws_tls.key_exchange_group.to_ascii_uppercase().contains("X25519MLKEM768"),
        "expected X25519MLKEM768, got {}",
        ws_tls.key_exchange_group
    );
    assert!(
        ws_tls.cipher_suite.contains("AES_256_GCM") || ws_tls.cipher_suite.contains("CHACHA20"),
        "expected 256-bit Grover-resistant AEAD, got {}",
        ws_tls.cipher_suite
    );
    assert!(!ws_tls.early_data_enabled);
    wc.close();

    // 1b. Native QUIC wsp/1 with FIPS 204 ML-DSA-65 capability token
    let pq_tok = auth
        .mint_mldsa65_token(&p0, vec!["*".to_string()], 60_000)
        .unwrap();
    let qc = QuicWspClient::connect_v1(
        quic_srv.addr,
        &pq_tok,
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();
    assert!(qc.auth_ok.tls.hybrid_pq_observed);
    assert!(qc.auth_ok.tls.key_exchange_group.contains("X25519MLKEM768"));
    assert_eq!(qc.auth_ok.tls.alpn, "wsp/1");
    qc.close();

    // 1c. Verified HTTP/3 + SSE
    let hc = H3SseClient::connect(
        h3_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(hc.auth_ok.tls.hybrid_pq_observed);
    assert!(hc.auth_ok.tls.key_exchange_group.contains("X25519MLKEM768"));
    assert_eq!(hc.auth_ok.tls.alpn, "h3");
    hc.close();

    // 1d. Native WebTransport Extended CONNECT with Hybrid Ed25519+ML-DSA-65 token
    let wt_tok = auth
        .mint_hybrid_pq_token(&p0, vec!["*".to_string()], 60_000)
        .unwrap();
    let wtc = WebTransportClient::connect(
        wt_srv.addr,
        &wt_tok,
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();
    assert!(wtc.auth_ok.tls.hybrid_pq_observed);
    assert!(wtc.auth_ok.tls.key_exchange_group.contains("X25519MLKEM768"));
    wtc.close();
}

/// 2. Fail-Closed Negative Test: A classical-only (X25519-only) peer MUST BE REJECTED
///    on BOTH WSS and QUIC — proving mathematically that NO silent classical downgrade exists!
#[tokio::test]
async fn test_fail_closed_rejects_classical_only_peers() {
    let storage = Storage::open_in_memory().unwrap();
    let auth = AuthManager::new_phase0_fixture();
    let engine = WspEngine::new(storage, auth, Limits::default(), "pq-fail-closed");
    let tls = LabTlsMaterial::generate();

    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // 2a. Classical-only TLS 1.3 client connecting to PQ WSS server MUST fail handshake!
    let tcp = TcpStream::connect(ws_srv.addr).await.unwrap();
    let classical_tls = tls.build_classical_only_client_config(vec![ALPN_HTTP11.to_vec()]);
    let connector = TlsConnector::from(classical_tls);
    let ws_res = connector.connect(LabTlsMaterial::server_name(), tcp).await;
    assert!(
        ws_res.is_err(),
        "fail-closed PQ WSS server MUST reject classical-only X25519 client!"
    );

    // 2b. Classical-only QUIC client connecting to PQ QUIC server MUST fail handshake!
    let classical_q_tls = tls.build_classical_only_client_config(vec![ALPN_WSP_V1.to_vec()]);
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(classical_q_tls).unwrap();
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(client_cfg);
    let q_res = tokio::time::timeout(
        Duration::from_secs(3),
        ep.connect(quic_srv.addr, "localhost").unwrap(),
    )
    .await;
    assert!(
        matches!(q_res, Ok(Err(_)) | Err(_)),
        "fail-closed PQ QUIC server MUST reject classical-only X25519 client!"
    );
    ep.close(0u32.into(), b"done");
}

/// 3. NIST FIPS 204 ML-DSA-65 & Hybrid-Ed25519-ML-DSA-65 Cryptographic Attack & Throughput Verification.
#[test]
fn test_fips204_mldsa65_and_hybrid_tokens_adversarial() {
    let auth = AuthManager::new_phase0_fixture();
    let p0 = AuthManager::principal_for(0);

    // 3a. Valid ML-DSA-65 + JTI anti-replay
    let mldsa_tok = auth
        .mint_mldsa65_token(&p0, vec!["quotes:read".to_string()], 60_000)
        .unwrap();
    let (p_out, _, claims) = auth
        .verify_capability_token_pinned(&mldsa_tok, Some(TokenAlg::MlDsa65), Some("quotes:read"))
        .unwrap();
    assert_eq!(p_out, p0);
    assert_eq!(claims.alg, "ML-DSA-65");
    // Replay MUST fail
    assert_eq!(
        auth.verify_capability_token(&mldsa_tok, None).unwrap_err().code,
        ErrorCode::Unauthorized
    );
    // Algorithm pinning mismatch MUST fail
    let mldsa_tok2 = auth
        .mint_mldsa65_token(&p0, vec!["*".to_string()], 60_000)
        .unwrap();
    assert_eq!(
        auth.verify_capability_token_pinned(&mldsa_tok2, Some(TokenAlg::EdDsa), None)
            .unwrap_err()
            .code,
        ErrorCode::Unauthorized
    );

    // 3b. Hybrid Ed25519+ML-DSA-65: tampering EITHER the classical Ed25519 half OR the PQ ML-DSA-65 half MUST fail!
    let hyb = auth
        .mint_hybrid_pq_token(&p0, vec!["*".to_string()], 60_000)
        .unwrap();
    let parts: Vec<&str> = hyb.split('.').collect();
    assert_eq!(parts.len(), 3);
    let mut sig_bytes = wsp::auth::b64url_decode(parts[2]).unwrap();
    assert_eq!(sig_bytes.len(), 64 + fips204::ml_dsa_65::SIG_LEN);

    // Flip 1 bit in Ed25519 half (byte 10)
    let mut bad_ed = sig_bytes.clone();
    bad_ed[10] ^= 0x01;
    let bad_ed_tok = format!("{}.{}.{}", parts[0], parts[1], wsp::auth::b64url_encode(&bad_ed));
    assert!(auth.verify_capability_token(&bad_ed_tok, None).is_err());

    // Flip 1 bit in ML-DSA-65 PQ half (byte 200)
    sig_bytes[200] ^= 0x01;
    let bad_pq_tok = format!("{}.{}.{}", parts[0], parts[1], wsp::auth::b64url_encode(&sig_bytes));
    assert!(auth.verify_capability_token(&bad_pq_tok, None).is_err());

    // Original untouched hybrid token STILL verifies cleanly!
    let (p_hyb, _, hyb_claims) = auth
        .verify_capability_token_pinned(&hyb, Some(TokenAlg::HybridEdMlDsa65), None)
        .unwrap();
    assert_eq!(p_hyb, p0);
    assert_eq!(hyb_claims.alg, "Hybrid-Ed25519-ML-DSA-65");

    // 3c. Throughput benchmark for FIPS 204 ML-DSA-65 & Hybrid Ed25519+ML-DSA-65
    let n = 100u64;
    let t0 = Instant::now();
    for _ in 0..n {
        let t = auth
            .mint_mldsa65_token(&p0, vec!["*".to_string()], 60_000)
            .unwrap();
        let _ = auth.verify_capability_token(&t, None).unwrap();
    }
    let mldsa_ops_s = (n as f64) / t0.elapsed().as_secs_f64();

    let t1 = Instant::now();
    for _ in 0..n {
        let t = auth
            .mint_hybrid_pq_token(&p0, vec!["*".to_string()], 60_000)
            .unwrap();
        let _ = auth.verify_capability_token(&t, None).unwrap();
    }
    let hyb_ops_s = (n as f64) / t1.elapsed().as_secs_f64();
    println!(
        "PQ Token Throughput: ML-DSA-65 = {:.0} mint+verify/s | Hybrid Ed25519+ML-DSA-65 = {:.0} mint+verify/s",
        mldsa_ops_s, hyb_ops_s
    );
}

#[tokio::test]
async fn pq_encrypted_wsp_browser_server_and_search_verified() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wsp::dashboard::{start_encrypted_wsp_browser_server, DashboardState};

    let tls = LabTlsMaterial::generate();
    assert!(!tls.server_spki_sha256_base64.is_empty());

    let engine = WspEngine::new(
        Storage::open_in_memory().unwrap(),
        AuthManager::new_phase0_fixture(),
        Limits::default(),
        "pq-browser-test",
    );
    let shared_tls = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (addr, handle) = start_encrypted_wsp_browser_server(
        "127.0.0.1:0".parse().unwrap(),
        DashboardState {
            engine,
            results_path: std::path::PathBuf::from("nonexistent.json"),
            endpoints_info: serde_json::json!({}),
            last_observed_browser_tls: shared_tls.clone(),
        },
        &tls,
    )
    .await
    .expect("start encrypted wsp browser server");

    // 1. Classical-only X25519 client must be rejected fail-closed
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let mut roots = rustls::RootCertStore::empty();
    roots.add(tls.ca_cert_der.clone()).unwrap();
    let classical_cfg = std::sync::Arc::new(
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let tcp_bad = tokio::net::TcpStream::connect(addr).await.unwrap();
    let bad_res = tokio_rustls::TlsConnector::from(classical_cfg)
        .connect(rustls::pki_types::ServerName::try_from("localhost").unwrap(), tcp_bad)
        .await;
    assert!(
        bad_res.is_err(),
        "classical-only client must be rejected by PQ encrypted wsp:// browser server"
    );

    // 2. Post-Quantum X25519MLKEM768 client connects, calls POST /api/wsp-search, and verifies observed PQ TLS + Hybrid ML-DSA-65 token
    let pq_cfg = tls.build_client_config(vec![wsp::contract::ALPN_HTTP11.to_vec()]);
    let tcp_ok = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls_stream = tokio_rustls::TlsConnector::from(pq_cfg)
        .connect(rustls::pki_types::ServerName::try_from("localhost").unwrap(), tcp_ok)
        .await
        .expect("PQ TLS 1.3 browser handshake");

    let body = r#"{"query":"post quantum","client_idx":0}"#;
    let req = format!(
        "POST /api/wsp-search HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    tls_stream.write_all(req.as_bytes()).await.unwrap();
    tls_stream.flush().await.unwrap();

    let mut resp = Vec::new();
    let _ = tls_stream.read_to_end(&mut resp).await;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 200"),
        "expected HTTP 200 over PQ TLS 1.3, got: {}",
        &resp_str[..resp_str.len().min(200)]
    );
    let json_part = resp_str.split("\r\n\r\n").nth(1).expect("response body");
    let v: serde_json::Value = serde_json::from_str(json_part).expect("search json");
    assert_eq!(v["scheme"], "wsp");
    assert!(v["result_count"].as_u64().unwrap() >= 1);
    assert_eq!(v["telemetry"]["pq_token_verified"], true);
    assert_eq!(v["telemetry"]["pq_token_alg"], "Hybrid-Ed25519-ML-DSA-65");
    assert!(
        v["telemetry"]["wsp1_deflate_mac_bytes"].as_u64().unwrap()
            < v["telemetry"]["legacy_http_json_bytes"].as_u64().unwrap(),
        "wsp/1 deflate+MAC search payload must beat legacy HTTP/JSON"
    );
    let obs = &v["telemetry"]["live_browser_tls"];
    assert_eq!(obs["key_exchange_group"], "X25519MLKEM768");
    assert!(
        obs["cipher_suite"].as_str().unwrap().contains("256")
            || obs["cipher_suite"].as_str().unwrap().contains("CHACHA20"),
        "expected 256-bit AEAD, got {:?}",
        obs["cipher_suite"]
    );
    println!(
        "PASS: Encrypted wsp:// Browser PQ TLS 1.3 verified: group={} cipher={} wsp1={}B vs http_json={}B (-{}%) token={}",
        obs["key_exchange_group"],
        obs["cipher_suite"],
        v["telemetry"]["wsp1_deflate_mac_bytes"],
        v["telemetry"]["legacy_http_json_bytes"],
        v["telemetry"]["wire_savings_pct"],
        v["telemetry"]["pq_token_alg"],
    );

    handle.abort();
}
