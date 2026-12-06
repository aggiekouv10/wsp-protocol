use std::ffi::CString;
use std::ptr;
use wsp::ffi::{
    wsp_abi_capabilities, wsp_abi_version, wsp_tp_client_close, wsp_tp_client_connect,
    wsp_tp_client_diagnostics, wsp_tp_client_echo, wsp_tp_server_close, wsp_tp_server_local_addr,
    wsp_tp_server_start, WSP_ABI_VERSION, WSP_CAP_BATCH_DELTA, WSP_CAP_CODEC, WSP_CAP_PQ_TOKENS,
    WSP_CAP_QUIC_CLIENT, WSP_CAP_WSP_TP, WSP_CAP_HYPER_FRONTIER, WSP_ERR_CAP_TOO_SMALL,
    WSP_ERR_NULL_PTR,
};

fn run_wsp_tp_c_abi_roundtrip(bind_addr: Option<&str>, message_count: usize) {
    // 0. ABI version compatibility + capability bitflags (0x3F)
    assert_eq!(wsp_abi_version(), WSP_ABI_VERSION);
    assert_eq!(WSP_ABI_VERSION, 0x0001_0003);
    let caps = wsp_abi_capabilities();
    assert_ne!(caps & WSP_CAP_WSP_TP, 0, "WSP_CAP_WSP_TP bit must be set");
    assert_ne!(
        caps & WSP_CAP_HYPER_FRONTIER,
        0,
        "WSP_CAP_HYPER_FRONTIER bit must be set"
    );
    assert_eq!(
        caps,
        WSP_CAP_CODEC
            | WSP_CAP_PQ_TOKENS
            | WSP_CAP_QUIC_CLIENT
            | WSP_CAP_BATCH_DELTA
            | WSP_CAP_WSP_TP
            | WSP_CAP_HYPER_FRONTIER
    );
    assert_eq!(caps, 0x3F);

    // 1. Safe no-op on null close & fail-closed null-pointer checks
    wsp_tp_server_close(ptr::null_mut());
    wsp_tp_client_close(ptr::null_mut());

    let mut tiny = [0u8; 2];
    assert_eq!(
        wsp_tp_server_local_addr(ptr::null(), tiny.as_mut_ptr(), tiny.len()),
        WSP_ERR_NULL_PTR
    );
    assert_eq!(
        wsp_tp_client_diagnostics(ptr::null(), tiny.as_mut_ptr(), tiny.len()),
        WSP_ERR_NULL_PTR
    );
    assert_eq!(
        wsp_tp_client_echo(
            ptr::null_mut(),
            b"hi".as_ptr(),
            2,
            tiny.as_mut_ptr(),
            tiny.len()
        ),
        WSP_ERR_NULL_PTR
    );
    assert!(wsp_tp_client_connect(ptr::null(), 1, 1, 1000).is_null());

    // 2. Start live greenfield WSP-TP server
    let bind_c = bind_addr.map(|s| CString::new(s).unwrap());
    let bind_ptr = bind_c.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let server = wsp_tp_server_start(bind_ptr, 1, 1);
    assert!(
        !server.is_null(),
        "wsp_tp_server_start must return a valid server handle"
    );

    // 3. Query bound local address (including WSP_ERR_CAP_TOO_SMALL check)
    assert_eq!(
        wsp_tp_server_local_addr(server, tiny.as_mut_ptr(), tiny.len()),
        WSP_ERR_CAP_TOO_SMALL
    );
    let mut addr_buf = [0u8; 128];
    let addr_len = wsp_tp_server_local_addr(server, addr_buf.as_mut_ptr(), addr_buf.len());
    assert!(
        addr_len > 0,
        "wsp_tp_server_local_addr failed with {addr_len}"
    );
    let local_addr = std::str::from_utf8(&addr_buf[..addr_len as usize])
        .expect("server local_addr must be valid UTF-8")
        .to_string();
    assert!(
        local_addr.starts_with("127.0.0.1:"),
        "expected loopback ip:port, got {local_addr}"
    );

    // 4. Connect live WSP-TP client via 1-RTT X25519 + ML-KEM-768 handshake
    let addr_c = CString::new(local_addr.as_str()).unwrap();
    let client = wsp_tp_client_connect(addr_c.as_ptr(), 1, 1, 5_000);
    assert!(
        !client.is_null(),
        "wsp_tp_client_connect to {local_addr} must succeed"
    );

    // 5. Inspect PQ handshake diagnostics & initial transport stats
    assert_eq!(
        wsp_tp_client_diagnostics(client, tiny.as_mut_ptr(), tiny.len()),
        WSP_ERR_CAP_TOO_SMALL
    );
    let mut diag_buf = vec![0u8; 4096];
    let diag_len = wsp_tp_client_diagnostics(client, diag_buf.as_mut_ptr(), diag_buf.len());
    assert!(
        diag_len > 0,
        "wsp_tp_client_diagnostics failed with {diag_len}"
    );
    let diag: serde_json::Value =
        serde_json::from_slice(&diag_buf[..diag_len as usize]).expect("valid diagnostics JSON");

    let pq_kem = diag["pq_kem"].as_str().unwrap_or("");
    assert!(
        pq_kem.contains("ML-KEM-768"),
        "expected ML-KEM-768 in pq_kem, got {pq_kem:?}"
    );
    assert!(
        pq_kem.contains("X25519"),
        "expected X25519 in pq_kem, got {pq_kem:?}"
    );
    assert_eq!(
        diag["handshake_wire_bytes"].as_u64(),
        Some(2484),
        "expected 2484-byte 1-RTT PQ handshake, got {diag}"
    );
    assert_eq!(diag["is_0rtt"].as_bool(), Some(false));
    assert!(diag["wire_bytes_tx"].as_u64().unwrap_or(0) > 0);
    assert!(diag["wire_bytes_rx"].as_u64().unwrap_or(0) > 0);
    let tx_before = diag["wire_bytes_tx"].as_u64().unwrap();
    let rx_before = diag["wire_bytes_rx"].as_u64().unwrap();

    // 6. Echo messages over live WSP-TP UDP and assert byte-for-byte identity
    let mut echo_buf = vec![0u8; 4096];
    for i in 0..message_count {
        let mut msg = format!("wsp-tp-ffi-echo-{i:03}:").into_bytes();
        // Mix ASCII and binary bytes of varying lengths up to ~512 bytes
        for b in 0..(i * 17) {
            msg.push(((i * 31 + b * 7) & 0xFF) as u8);
        }
        let n = wsp_tp_client_echo(
            client,
            msg.as_ptr(),
            msg.len(),
            echo_buf.as_mut_ptr(),
            echo_buf.len(),
        );
        assert_eq!(
            n as usize,
            msg.len(),
            "echo #{i} returned unexpected length {n} (expected {})",
            msg.len()
        );
        assert_eq!(
            &echo_buf[..n as usize],
            msg.as_slice(),
            "echo #{i} payload mismatch"
        );
    }

    // 7. Re-read diagnostics and verify wire counters advanced
    let diag_len2 = wsp_tp_client_diagnostics(client, diag_buf.as_mut_ptr(), diag_buf.len());
    assert!(diag_len2 > 0);
    let diag2: serde_json::Value =
        serde_json::from_slice(&diag_buf[..diag_len2 as usize]).expect("valid post-echo JSON");
    assert!(diag2["wire_bytes_tx"].as_u64().unwrap() > tx_before);
    assert!(diag2["wire_bytes_rx"].as_u64().unwrap() > rx_before);
    assert!(diag2["fec_repair_sent"].is_u64());
    assert!(diag2["fec_recovered"].is_u64());
    assert!(diag2["arq_retransmits"].is_u64());

    // 8. Clean shutdown of client and server without leaks
    wsp_tp_client_close(client);
    wsp_tp_server_close(server);
}

#[test]
fn test_ffi_wsp_tp_live_sync_thread() {
    run_wsp_tp_c_abi_roundtrip(Some("127.0.0.1:0"), 25);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_ffi_wsp_tp_live_inside_tokio_runtime() {
    // Also exercises NULL default bind_addr_utf8 -> "127.0.0.1:0" from inside Tokio
    run_wsp_tp_c_abi_roundtrip(None, 25);
}
