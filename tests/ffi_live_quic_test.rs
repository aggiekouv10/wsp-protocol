use std::ffi::CString;
use std::ptr;
use wsp::auth::AuthManager;
use wsp::bindings::quic::start_quic_server;
use wsp::contract::{ActionRecord, ActionStatus, Limits, ResourceKind, SnapshotMsg};
use wsp::engine::WspEngine;
use wsp::ffi::{
    wsp_abi_capabilities, wsp_abi_version, wsp_client_close, wsp_client_connect_quic,
    wsp_client_invoke_action, wsp_client_snapshot_quotes, wsp_client_tls_info, WSP_ABI_VERSION,
    WSP_CAP_BATCH_DELTA, WSP_CAP_CODEC, WSP_CAP_PQ_TOKENS, WSP_CAP_QUIC_CLIENT,
    WSP_ERR_CAP_TOO_SMALL, WSP_ERR_NULL_PTR,
};
use wsp::storage::Storage;
use wsp::tls::LabTlsMaterial;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ffi_live_pq_quic_wsp1_end_to_end() {
    // 0. ABI version compatibility + capability bitflags
    assert_eq!(wsp_abi_version(), WSP_ABI_VERSION);
    assert_eq!(WSP_ABI_VERSION, 0x0001_0003);
    let required_caps =
        WSP_CAP_CODEC | WSP_CAP_PQ_TOKENS | WSP_CAP_QUIC_CLIENT | WSP_CAP_BATCH_DELTA;
    assert_eq!(wsp_abi_capabilities() & required_caps, required_caps);

    // Safe no-op on null close and null-pointer error codes
    wsp_client_close(ptr::null_mut());
    let mut tiny = [0u8; 8];
    assert_eq!(
        wsp_client_tls_info(ptr::null(), tiny.as_mut_ptr(), tiny.len()),
        WSP_ERR_NULL_PTR
    );

    // 1. Start real live Post-Quantum QUIC wsp/1 server + mint Hybrid-Ed25519-ML-DSA-65 token
    let storage = Storage::open_in_memory().expect("in-memory sqlite");
    let auth = AuthManager::new_phase0_fixture();
    let limits = Limits::default();
    let engine = WspEngine::new(storage, auth.clone(), limits, "ffi-quic-epoch-1");
    let tls = LabTlsMaterial::generate();

    let mut quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine, &tls)
        .await
        .expect("start quic server");

    let p0 = AuthManager::principal_for(0);
    let hybrid_tok = auth
        .mint_hybrid_pq_token(
            &p0,
            vec!["quotes:read".to_string(), "actions:write".to_string()],
            60_000,
        )
        .expect("mint Hybrid-Ed25519-ML-DSA-65 token");

    let addr_c = CString::new(quic_srv.addr.to_string()).unwrap();
    let tok_c = CString::new(hybrid_tok).unwrap();
    let ca_der = tls.ca_cert_der.as_ref();

    // Fail-closed: null or empty CA MUST be rejected
    let null_ca_client =
        wsp_client_connect_quic(addr_c.as_ptr(), tok_c.as_ptr(), ptr::null(), 0, 5_000);
    assert!(
        null_ca_client.is_null(),
        "fail-closed: missing CA must return NULL"
    );

    // Fail-closed: wrong/untrusted CA MUST be rejected
    let wrong_tls = LabTlsMaterial::generate();
    let wrong_ca_client = wsp_client_connect_quic(
        addr_c.as_ptr(),
        tok_c.as_ptr(),
        wrong_tls.ca_cert_der.as_ref().as_ptr(),
        wrong_tls.ca_cert_der.as_ref().len(),
        3_000,
    );
    assert!(
        wrong_ca_client.is_null(),
        "fail-closed: untrusted CA must return NULL"
    );

    // 2. Connect strictly via C-ABI wsp_client_connect_quic passing raw DER CA
    let client = wsp_client_connect_quic(
        addr_c.as_ptr(),
        tok_c.as_ptr(),
        ca_der.as_ptr(),
        ca_der.len(),
        5_000,
    );
    assert!(
        !client.is_null(),
        "wsp_client_connect_quic with valid DER CA and Hybrid PQ token must succeed"
    );

    // 3. Call wsp_client_tls_info and assert alpn, key_exchange_group, hybrid_pq_observed
    assert_eq!(
        wsp_client_tls_info(client, tiny.as_mut_ptr(), tiny.len()),
        WSP_ERR_CAP_TOO_SMALL
    );

    let mut tls_buf = vec![0u8; 4096];
    let tls_n = wsp_client_tls_info(client, tls_buf.as_mut_ptr(), tls_buf.len());
    assert!(tls_n > 0, "wsp_client_tls_info failed with {tls_n}");
    let tls_json: serde_json::Value =
        serde_json::from_slice(&tls_buf[..tls_n as usize]).expect("valid tls info json");
    assert_eq!(tls_json["alpn"], "wsp/1");
    assert_eq!(tls_json["key_exchange_group"], "X25519MLKEM768");
    assert_eq!(tls_json["hybrid_pq_observed"], true);
    assert_eq!(tls_json["early_data_enabled"], false);
    assert_eq!(tls_json["negotiated"]["compact_binary_delta"], true);
    assert_eq!(tls_json["negotiated"]["auth_mac"], false);

    // 4. Call wsp_client_invoke_action TWICE with the same operation_id -> effect_count == 1
    let op_id_c = CString::new("ffi-op-idempotent-001").unwrap();
    let action_c = CString::new("place_order").unwrap();
    let payload_c = CString::new(r#"{"symbol":"SYM000","side":"buy","qty":25}"#).unwrap();

    let mut act_buf1 = vec![0u8; 4096];
    let act_n1 = wsp_client_invoke_action(
        client,
        op_id_c.as_ptr(),
        action_c.as_ptr(),
        payload_c.as_ptr(),
        act_buf1.as_mut_ptr(),
        act_buf1.len(),
    );
    assert!(act_n1 > 0, "first invoke_action failed with {act_n1}");
    let rec1: ActionRecord =
        serde_json::from_slice(&act_buf1[..act_n1 as usize]).expect("valid ActionRecord 1");
    assert_eq!(rec1.operation_id, "ffi-op-idempotent-001");
    assert_eq!(rec1.status, ActionStatus::Committed);
    assert_eq!(rec1.effect_count, 1);

    let mut act_buf2 = vec![0u8; 4096];
    let act_n2 = wsp_client_invoke_action(
        client,
        op_id_c.as_ptr(),
        action_c.as_ptr(),
        payload_c.as_ptr(),
        act_buf2.as_mut_ptr(),
        act_buf2.len(),
    );
    assert!(act_n2 > 0, "second invoke_action failed with {act_n2}");
    let rec2: ActionRecord =
        serde_json::from_slice(&act_buf2[..act_n2 as usize]).expect("valid ActionRecord 2");
    assert_eq!(rec2.operation_id, "ffi-op-idempotent-001");
    assert_eq!(rec2.status, ActionStatus::Committed);
    assert_eq!(
        rec2.effect_count, 1,
        "durable idempotency MUST keep effect_count == 1 on duplicate operation_id"
    );
    assert_eq!(rec1.payload_fingerprint, rec2.payload_fingerprint);

    // 5. Call wsp_client_snapshot_quotes and assert 100 quotes received cleanly
    let mut snap_buf = vec![0u8; 131_072];
    let snap_n = wsp_client_snapshot_quotes(client, snap_buf.as_mut_ptr(), snap_buf.len());
    assert!(snap_n > 0, "wsp_client_snapshot_quotes failed with {snap_n}");
    let snap: SnapshotMsg =
        serde_json::from_slice(&snap_buf[..snap_n as usize]).expect("valid SnapshotMsg json");
    assert_eq!(snap.resource, ResourceKind::Quotes);
    assert_eq!(
        snap.records.len(),
        100,
        "expected 100 seeded quote records in snapshot"
    );

    // 6. Close DER-connected client cleanly
    wsp_client_close(client);

    // 7. Verify PEM CA path also connects cleanly with a fresh Hybrid-Ed25519-ML-DSA-65 token
    let hybrid_tok2 = auth
        .mint_hybrid_pq_token(&p0, vec!["quotes:read".to_string()], 60_000)
        .expect("mint second Hybrid PQ token");
    let tok2_c = CString::new(hybrid_tok2).unwrap();
    let ca_pem = der_to_pem(ca_der);
    let pem_client = wsp_client_connect_quic(
        addr_c.as_ptr(),
        tok2_c.as_ptr(),
        ca_pem.as_bytes().as_ptr(),
        ca_pem.len(),
        5_000,
    );
    assert!(
        !pem_client.is_null(),
        "wsp_client_connect_quic with valid PEM CA must succeed"
    );
    let pem_tls_n = wsp_client_tls_info(pem_client, tls_buf.as_mut_ptr(), tls_buf.len());
    assert!(pem_tls_n > 0);
    let pem_tls_json: serde_json::Value =
        serde_json::from_slice(&tls_buf[..pem_tls_n as usize]).unwrap();
    assert_eq!(pem_tls_json["alpn"], "wsp/1");
    assert_eq!(pem_tls_json["key_exchange_group"], "X25519MLKEM768");
    assert_eq!(pem_tls_json["hybrid_pq_observed"], true);
    wsp_client_close(pem_client);

    quic_srv.shutdown();
}
