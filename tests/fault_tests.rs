use std::sync::Arc;
use std::time::Duration;
use wsp::auth::AuthManager;
use wsp::bindings::h3::{start_h3_server, H3SseClient};
use wsp::bindings::quic::{start_quic_server, QuicWspClient};
use wsp::bindings::ws::{start_ws_server, WsWspClient};
use wsp::bindings::ClientStreamItem;
use wsp::contract::{
    ActionFaultMode, ActionStatus, AiContextOpReq, AiEventKind, AiInvokeReq, ErrorCode,
    ExtensionTlv, InvokeReq, Limits, MsgType, PositionRecord, QuoteRecord, ResourceKind,
    SubscribeReq, WireFrame, ENVELOPE_MAGIC, EXT_REQUIRED_BIT, FLAG_BINARY_PAYLOAD,
    RESERVED_OPTIONAL_EXT_IDS, WIRE_VERSION,
};
use wsp::engine::WspEngine;
use wsp::storage::{now_ms, Storage};
use wsp::tls::LabTlsMaterial;

fn make_engine_mem(limits: Limits) -> (WspEngine, LabTlsMaterial) {
    let storage = Storage::open_in_memory().expect("mem sqlite");
    let auth = AuthManager::new_phase0_fixture();
    let engine = WspEngine::new(storage, auth, limits, "test-epoch-1");
    let tls = LabTlsMaterial::generate();
    (engine, tls)
}

/// 1. Snapshot-to-patch concurrency race test:
///    Rapid concurrent writes during subscribe must never drop or duplicate revisions
///    across the snapshot-to-live boundary.
#[tokio::test]
async fn test_snapshot_to_patch_race_all_bindings() {
    let limits = Limits {
        batch_deadline_ms: 5,
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());

    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let h3_srv = start_h3_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // Start concurrent writer publishing 40 quote updates while clients subscribe
    let eng_w = engine.clone();
    let writer = tokio::spawn(async move {
        for i in 1..=40u64 {
            let _ = eng_w.publish_quote_update(QuoteRecord {
                symbol: format!("SYM{:03}", i % 10),
                bid_cents: 10_000 + i as i64,
                ask_cents: 10_004 + i as i64,
                last_cents: 10_002 + i as i64,
                volume: 100 + i,
                ts_ms: now_ms(),
                seq: 0,
                note: "RACE_TEST".to_string(),
            });
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let token = AuthManager::token_for(0);
    let sub_req = SubscribeReq {
        resource: ResourceKind::Quotes,
        since_revision: None,
        epoch: None,
    };

    let qc = QuicWspClient::connect(
        quic_srv.addr,
        &token,
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(qc.auth_ok.tls.alpn, "wsp-lab/0");
    let mut qsub = qc.subscribe(&sub_req, Vec::new()).await.unwrap();

    let wc = WsWspClient::connect(ws_srv.addr, &token, &tls).await.unwrap();
    assert_eq!(wc.auth_ok.tls.alpn, "http/1.1");
    let mut wsub = wc.subscribe(&sub_req, Vec::new()).await.unwrap();

    let mut hc = H3SseClient::connect(
        h3_srv.addr,
        &token,
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(hc.auth_ok.tls.alpn, "h3");
    let mut hsub = hc.subscribe(&sub_req, Vec::new()).await.unwrap();

    writer.await.unwrap();
    let (_, final_rev) = engine.current_quote_revision();
    assert_eq!(final_rev, 40);

    // Helper macro: validate strict monotonic base_revision == last_rev without gaps or duplicates
    macro_rules! verify_stream {
        ($sub:expr, $target_rev:expr) => {{
            let first = tokio::time::timeout(Duration::from_secs(5), $sub.next_item())
                .await
                .expect("snap timeout")
                .expect("snap err")
                .expect("snap item");
            let mut last_rev = match first {
                ClientStreamItem::Snapshot(s) => {
                    assert_eq!(s.records.len(), 100);
                    s.revision
                }
                other => panic!("expected Snapshot first, got {other:?}"),
            };
            while last_rev < $target_rev {
                let item = tokio::time::timeout(Duration::from_secs(5), $sub.next_item())
                    .await
                    .expect("patch timeout")
                    .expect("patch err")
                    .expect("patch item");
                match item {
                    ClientStreamItem::Patch(p) => {
                        assert_eq!(
                            p.base_revision, last_rev,
                            "gap or duplicate across snapshot-to-patch boundary!"
                        );
                        for (idx, op) in p.ops.iter().enumerate() {
                            assert_eq!(op.revision, p.base_revision + (idx as u64) + 1);
                        }
                        last_rev = p.end_revision;
                    }
                    other => panic!("expected Patch, got {other:?}"),
                }
            }
            assert_eq!(last_rev, $target_rev);
        }};
    }

    verify_stream!(qsub, final_rev);
    verify_stream!(wsub, final_rev);
    verify_stream!(hsub, final_rev);

    qc.close();
    wc.close();
    hc.close();
}

/// 2. Durable Actions: Lost reply reconciliation, conflicting payloads, restart reconciliation,
///    ledger-full rejection (no eviction), truthful UNKNOWN state, and cross-tenant status auth.
#[tokio::test]
async fn test_durable_actions_and_restart_reconciliation() {
    let tmp_dir = std::env::temp_dir();
    let db_path = tmp_dir.join(format!("wsp_fault_actions_{}.db", now_ms()));
    let _ = std::fs::remove_file(&db_path);

    let limits = Limits {
        max_operation_records: 3, // Small cap to prove ledger-full rejects without eviction!
        ..Default::default()
    };
    let tls = LabTlsMaterial::generate();

    // --- Phase A: Before server restart ---
    {
        let storage = Storage::open_file(&db_path).unwrap();
        let auth = AuthManager::new_phase0_fixture();
        let engine = WspEngine::new(storage, auth, limits.clone(), "act-epoch-1");
        let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
            .await
            .unwrap();
        let h3_srv = start_h3_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
            .await
            .unwrap();

        let c0 = QuicWspClient::connect(
            quic_srv.addr,
            &AuthManager::token_for(0),
            &tls,
            limits.clone(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        let mut c10_other_tenant = H3SseClient::connect(
            h3_srv.addr,
            &AuthManager::token_for(10),
            &tls,
            limits.clone(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        // 2a. Lost reply after commit: client gets error, reconciles via status & retry -> effect_count == 1!
        let req1 = InvokeReq {
            operation_id: "op-lost-reply-1".to_string(),
            action: "place_order".to_string(),
            payload: serde_json::json!({"symbol": "POS00", "delta_qty": 25}),
            inject_fault: Some(ActionFaultMode::DropReplyAfterCommit),
        };
        let err = c0.invoke_action(&req1, Vec::new()).await.unwrap_err();
        assert!(err.message.contains("SIMULATED_LOST_REPLY_AFTER_COMMIT"));

        // Reconcile via status query
        let status = c0.query_action_status("op-lost-reply-1").await.unwrap();
        assert_eq!(status.status, ActionStatus::Committed);
        assert_eq!(status.effect_count, 1);

        // Retry with same operation_id + same payload -> must NOT duplicate effect!
        let retry_req = InvokeReq {
            inject_fault: None,
            ..req1.clone()
        };
        let retry_res = c0.invoke_action(&retry_req, Vec::new()).await.unwrap();
        assert_eq!(retry_res.effect_count, 1);
        let qty = engine
            .storage
            .get_position_qty("tenant-a", "client-00", "POS00")
            .unwrap();
        assert_eq!(qty, 125); // Initial 100 + 25 ONCE (never 150!)

        // 2b. Conflicting payload for same operation_id MUST fail with OperationConflict
        let conflict_req = InvokeReq {
            operation_id: "op-lost-reply-1".to_string(),
            action: "place_order".to_string(),
            payload: serde_json::json!({"symbol": "POS00", "delta_qty": 999}),
            inject_fault: None,
        };
        let cerr = c0.invoke_action(&conflict_req, Vec::new()).await.unwrap_err();
        assert_eq!(cerr.code, ErrorCode::OperationConflict);

        // 2c. Cross-tenant status lookup MUST fail (possession of operation_id grants NO permission)
        let cross_err = c10_other_tenant
            .query_action_status("op-lost-reply-1")
            .await
            .unwrap_err();
        assert_eq!(cross_err.code, ErrorCode::NotFound);

        // 2d. Truthful UNKNOWN outcome preserved
        let unk_req = InvokeReq {
            operation_id: "op-unknown-2".to_string(),
            action: "place_order".to_string(),
            payload: serde_json::json!({"symbol": "POS01", "delta_qty": 10}),
            inject_fault: Some(ActionFaultMode::AmbiguousUnknownOutcome),
        };
        let unk_res = c0.invoke_action(&unk_req, Vec::new()).await.unwrap();
        assert_eq!(unk_res.status, ActionStatus::Unknown);
        assert_eq!(unk_res.effect_count, 0);

        // 2e. Fill 3rd slot, then 4th MUST fail with LEDGER_FULL without evicting op-lost-reply-1
        let req3 = InvokeReq {
            operation_id: "op-fill-3".to_string(),
            action: "place_order".to_string(),
            payload: serde_json::json!({"symbol": "POS02", "delta_qty": 1}),
            inject_fault: None,
        };
        assert_eq!(
            c0.invoke_action(&req3, Vec::new()).await.unwrap().status,
            ActionStatus::Committed
        );

        let req4 = InvokeReq {
            operation_id: "op-overflow-4".to_string(),
            action: "place_order".to_string(),
            payload: serde_json::json!({"symbol": "POS02", "delta_qty": 1}),
            inject_fault: None,
        };
        let full_err = c0.invoke_action(&req4, Vec::new()).await.unwrap_err();
        assert_eq!(full_err.code, ErrorCode::LedgerFull);

        c0.close();
        c10_other_tenant.close();
    }

    // --- Phase B: Simulated server restart reopening the SAME SQLite database ---
    {
        let storage2 = Storage::open_file(&db_path).unwrap();
        let auth2 = AuthManager::new_phase0_fixture();
        let engine2 = WspEngine::new(storage2, auth2, limits.clone(), "act-epoch-2");
        let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine2.clone(), &tls)
            .await
            .unwrap();
        let wc = WsWspClient::connect(ws_srv.addr, &AuthManager::token_for(0), &tls)
            .await
            .unwrap();

        // Durable action AND committed position effect survived restart without overwrite!
        let rec = wc.query_action_status("op-lost-reply-1").await.unwrap();
        assert_eq!(rec.status, ActionStatus::Committed);
        assert_eq!(rec.effect_count, 1);
        let qty_after_restart = engine2
            .storage
            .get_position_qty("tenant-a", "client-00", "POS00")
            .unwrap();
        assert_eq!(qty_after_restart, 125, "persisted position delta must survive restart!");

        // Retrying op-lost-reply-1 after restart still deduplicates!
        let dup = wc
            .invoke_action(
                &InvokeReq {
                    operation_id: "op-lost-reply-1".to_string(),
                    action: "place_order".to_string(),
                    payload: serde_json::json!({"symbol": "POS00", "delta_qty": 25}),
                    inject_fault: None,
                },
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(dup.effect_count, 1);

        // Truthful UNKNOWN survived restart!
        let unk = wc.query_action_status("op-unknown-2").await.unwrap();
        assert_eq!(unk.status, ActionStatus::Unknown);

        // Ledger still full after restart (dedup records NOT evicted)!
        let full = wc
            .invoke_action(
                &InvokeReq {
                    operation_id: "op-after-restart-5".to_string(),
                    action: "place_order".to_string(),
                    payload: serde_json::json!({"symbol": "POS00", "delta_qty": 1}),
                    inject_fault: None,
                },
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(full.code, ErrorCode::LedgerFull);

        wc.close();
    }

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
}

/// 3. Replay expiry & epoch mismatch -> explicit RESET followed by fresh snapshot.
#[tokio::test]
async fn test_replay_expiry_triggers_explicit_reset() {
    let limits = Limits {
        max_replay_events: 5,
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    for i in 1..=12u64 {
        engine
            .publish_quote_update(QuoteRecord {
                symbol: "SYM000".to_string(),
                bid_cents: 10_000 + i as i64,
                ask_cents: 10_004 + i as i64,
                last_cents: 10_002 + i as i64,
                volume: i,
                ts_ms: now_ms(),
                seq: 0,
                note: "EXPIRY".to_string(),
            })
            .unwrap();
    }

    let qc = QuicWspClient::connect(
        quic_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // Ask to resume from revision 2 (evicted since max_replay_events=5 and current=12)
    let mut sub = qc
        .subscribe(
            &SubscribeReq {
                resource: ResourceKind::Quotes,
                since_revision: Some(2),
                epoch: Some("test-epoch-1".to_string()),
            },
            Vec::new(),
        )
        .await
        .unwrap();

    let first = sub.next_item().await.unwrap().unwrap();
    match first {
        ClientStreamItem::Reset(r) => {
            assert_eq!(r.reason, "replay_window_expired");
            assert_eq!(r.current_revision, 12);
        }
        other => panic!("expected explicit Reset, got {other:?}"),
    }
    let second = sub.next_item().await.unwrap().unwrap();
    match second {
        ClientStreamItem::Snapshot(s) => assert_eq!(s.revision, 12),
        other => panic!("expected fresh Snapshot after Reset, got {other:?}"),
    }
    qc.close();
}

/// 4. Revoked subscriptions, queued private output invalidation, commit-time revocation, and tenant isolation.
#[tokio::test]
async fn test_revocation_invalidation_and_tenant_isolation() {
    let limits = Limits {
        batch_deadline_ms: 200, // Deliberate 200ms window to queue private updates before send admission
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let p0 = AuthManager::principal_for(0); // tenant-a / client-00
    let p10 = AuthManager::principal_for(10); // tenant-b / client-10

    let c0 = QuicWspClient::connect(
        quic_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let c10 = QuicWspClient::connect(
        quic_srv.addr,
        &AuthManager::token_for(10),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let mut sub0 = c0
        .subscribe(
            &SubscribeReq {
                resource: ResourceKind::Positions,
                since_revision: None,
                epoch: None,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    let mut sub10 = c10
        .subscribe(
            &SubscribeReq {
                resource: ResourceKind::Positions,
                since_revision: None,
                epoch: None,
            },
            Vec::new(),
        )
        .await
        .unwrap();

    // Verify tenant isolation in snapshots
    match sub0.next_item().await.unwrap().unwrap() {
        ClientStreamItem::Snapshot(s) => {
            for r in s.records {
                if let wsp::contract::RecordValue::Position(pos) = r {
                    assert_eq!(pos.tenant_id, "tenant-a");
                    assert_eq!(pos.account_id, "client-00");
                }
            }
        }
        other => panic!("expected c0 snapshot, got {other:?}"),
    }
    match sub10.next_item().await.unwrap().unwrap() {
        ClientStreamItem::Snapshot(s) => {
            for r in s.records {
                if let wsp::contract::RecordValue::Position(pos) = r {
                    assert_eq!(pos.tenant_id, "tenant-b");
                    assert_eq!(pos.account_id, "client-10");
                }
            }
        }
        other => panic!("expected c10 snapshot, got {other:?}"),
    }

    // Push a private update for client-00 (queued inside 200ms batch window) AND immediately revoke client-00!
    engine
        .publish_position_update(
            &p0,
            PositionRecord {
                account_id: p0.principal_id.clone(),
                tenant_id: p0.tenant_id.clone(),
                symbol: "POS00".to_string(),
                qty: 999_999, // Secret update that MUST NOT be admitted after revocation!
                avg_price_cents: 10_000,
                unrealized_pnl_cents: 0,
                margin_used_cents: 1,
                updated_rev: 0,
            },
        )
        .unwrap();
    engine.auth.revoke(&p0.principal_id);

    // Client-00 must receive Revoked error and NEVER receive qty=999_999!
    let ev = tokio::time::timeout(Duration::from_secs(3), sub0.next_item())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match ev {
        ClientStreamItem::Error(e) => assert_eq!(e.code, ErrorCode::Revoked),
        other => panic!("revoked client received unauthorized data: {other:?}"),
    }

    // Revoked client cannot resume OR execute a durable action!
    let act_err = c0
        .invoke_action(
            &InvokeReq {
                operation_id: "op-revoked".to_string(),
                action: "place_order".to_string(),
                payload: serde_json::json!({"symbol": "POS00", "delta_qty": 1}),
                inject_fault: None,
            },
            Vec::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(act_err.code, ErrorCode::Revoked);

    // Tenant-b (client-10) remains unaffected!
    engine
        .publish_position_update(
            &p10,
            PositionRecord {
                account_id: p10.principal_id.clone(),
                tenant_id: p10.tenant_id.clone(),
                symbol: "POS00".to_string(),
                qty: 777,
                avg_price_cents: 10_000,
                unrealized_pnl_cents: 0,
                margin_used_cents: 1,
                updated_rev: 0,
            },
        )
        .unwrap();
    match tokio::time::timeout(Duration::from_secs(3), sub10.next_item())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        ClientStreamItem::Patch(p) => assert_eq!(p.end_revision, 1),
        other => panic!("tenant-b should still receive updates, got {other:?}"),
    }

    c0.close();
    c10.close();
}

/// 5. Bounded per-client queues, frame-size limits, JSON depth limits, and optional/required extension rules.
#[tokio::test]
async fn test_bounded_queues_limits_and_extensions() {
    let limits = Limits {
        max_client_queue_bytes: 600, // Tiny queue to trigger deliberate QUEUE_OVERFLOW
        batch_deadline_ms: 50,
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let h3_srv = start_h3_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let qc = QuicWspClient::connect(
        quic_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let wc = WsWspClient::connect(ws_srv.addr, &AuthManager::token_for(0), &tls)
        .await
        .unwrap();
    let mut hc = H3SseClient::connect(
        h3_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // 5a. Rotate all 8 reserved GREASE-style optional extensions -> MUST succeed across all 3 bindings!
    for (idx, &ext_id) in RESERVED_OPTIONAL_EXT_IDS.iter().enumerate() {
        let ext = ExtensionTlv {
            id: ext_id,
            value: format!("grease-rot-{idx}").into_bytes(),
        };
        let req = InvokeReq {
            operation_id: format!("op-ext-opt-{idx}"),
            action: "place_order".to_string(),
            payload: serde_json::json!({"symbol": "POS00", "delta_qty": 1}),
            inject_fault: None,
        };
        assert_eq!(
            qc.invoke_action(&req, vec![ext.clone()])
                .await
                .unwrap()
                .status,
            ActionStatus::Committed
        );
        assert_eq!(
            wc.invoke_action(&req, vec![ext.clone()])
                .await
                .unwrap()
                .status,
            ActionStatus::Committed
        );
        assert_eq!(
            hc.invoke_action(&req, vec![ext]).await.unwrap().status,
            ActionStatus::Committed
        );
    }

    // 5b. Unknown REQUIRED extension (bit 15 set) -> MUST be rejected on all 3 bindings!
    let req_ext = ExtensionTlv {
        id: 0x0042 | EXT_REQUIRED_BIT,
        value: b"must-understand".to_vec(),
    };
    let dummy_req = InvokeReq {
        operation_id: "op-req-ext".to_string(),
        action: "place_order".to_string(),
        payload: serde_json::json!({"symbol": "POS00", "delta_qty": 1}),
        inject_fault: None,
    };
    assert_eq!(
        qc.invoke_action(&dummy_req, vec![req_ext.clone()])
            .await
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedRequiredFeature
    );
    assert_eq!(
        wc.invoke_action(&dummy_req, vec![req_ext.clone()])
            .await
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedRequiredFeature
    );
    assert_eq!(
        hc.invoke_action(&dummy_req, vec![req_ext])
            .await
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedRequiredFeature
    );

    // 5c. Over-limit frame header rejected BEFORE allocation on QUIC wire!
    let mut bad_hdr = Vec::new();
    bad_hdr.extend_from_slice(&ENVELOPE_MAGIC);
    bad_hdr.push(WIRE_VERSION);
    bad_hdr.push(MsgType::Invoke as u8);
    bad_hdr.push(0); // flags
    bad_hdr.extend_from_slice(&99u64.to_be_bytes());
    bad_hdr.extend_from_slice(&0u16.to_be_bytes());
    bad_hdr.extend_from_slice(&(limits.max_frame_bytes as u32 + 9999).to_be_bytes());
    let resp = qc.send_raw_frame(&bad_hdr).await.unwrap().unwrap();
    assert_eq!(resp.msg_type, MsgType::Error);
    let emsg: wsp::contract::ErrorMsg = serde_json::from_slice(&resp.payload).unwrap();
    assert_eq!(emsg.code, ErrorCode::FrameTooLarge);

    // 5d. JSON depth > max_json_depth (16) rejected!
    let mut deep = serde_json::json!(1);
    for _ in 0..20 {
        deep = serde_json::json!({"nested": deep});
    }
    let deep_err = qc
        .invoke_action(
            &InvokeReq {
                operation_id: "op-deep".to_string(),
                action: "place_order".to_string(),
                payload: deep,
                inject_fault: None,
            },
            Vec::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(deep_err.code, ErrorCode::JsonDepthExceeded);

    // 5e. Bounded client queue overflow -> explicit QUEUE_OVERFLOW!
    let p0 = AuthManager::principal_for(0);
    let sub = engine
        .subscribe_or_resume(
            &p0,
            &SubscribeReq {
                resource: ResourceKind::Positions,
                since_revision: None,
                epoch: None,
            },
        )
        .unwrap();
    // Initial snapshot already exceeds 600B tiny queue OR pushing updates overflows it!
    for i in 0..10 {
        let _ = engine.publish_position_update(
            &p0,
            PositionRecord {
                account_id: p0.principal_id.clone(),
                tenant_id: p0.tenant_id.clone(),
                symbol: "POS00".to_string(),
                qty: i,
                avg_price_cents: 10_000,
                unrealized_pnl_cents: 0,
                margin_used_cents: 1,
                updated_rev: 0,
            },
        );
    }
    let q_err = sub.queue.next_admitted().await.unwrap_err();
    assert_eq!(q_err.code, ErrorCode::QueueOverflow);

    // 5f. Additional boundary tests: max_extensions_per_frame, max_extension_value_bytes,
    //     max_context_bytes, max_concurrent_streams, and max_ai_retained_events.
    let too_many_exts: Vec<ExtensionTlv> = (0..17)
        .map(|i| ExtensionTlv {
            id: RESERVED_OPTIONAL_EXT_IDS[i % 8],
            value: vec![1],
        })
        .collect();
    assert_eq!(
        wsp::contract::validate_extensions(&too_many_exts, &limits)
            .unwrap_err()
            .code,
        ErrorCode::ExtensionLimitExceeded
    );
    let oversized_ext = vec![ExtensionTlv {
        id: RESERVED_OPTIONAL_EXT_IDS[0],
        value: vec![0u8; limits.max_extension_value_bytes + 1],
    }];
    assert_eq!(
        wsp::contract::validate_extensions(&oversized_ext, &limits)
            .unwrap_err()
            .code,
        ErrorCode::ExtensionLimitExceeded
    );
    let huge_ctx = "X".repeat(limits.max_context_bytes + 1);
    assert_eq!(
        qc.ai_context_op(&AiContextOpReq::Upload {
            context_id: "ctx-huge".to_string(),
            content: huge_ctx,
        })
        .await
        .unwrap_err()
        .code,
        ErrorCode::ContextLimitExceeded
    );
    let mut slots = Vec::new();
    for _ in 0..limits.max_concurrent_streams {
        slots.push(engine.acquire_stream_slot("client-01").unwrap());
    }
    assert_eq!(
        engine.acquire_stream_slot("client-01").err().unwrap().code,
        ErrorCode::StreamLimitExceeded
    );
    drop(slots);

    qc.close();
    wc.close();
    hc.close();
}

/// 6. Deterministic Native AI Fixture: scoped context upload/append, cross-tenant isolation,
///    UTF-8 + uncommitted partial tool output, disconnect replay WITHOUT re-invocation,
///    tokenizer mismatch rejection, cancellation, and retention expiry across all 3 bindings.
#[tokio::test]
async fn test_ai_context_isolation_replay_and_tokenizer_rejection() {
    let limits = Limits::default();
    let (engine, tls) = make_engine_mem(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let h3_srv = start_h3_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let qc0 = QuicWspClient::connect(
        quic_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let wc10 = WsWspClient::connect(ws_srv.addr, &AuthManager::token_for(10), &tls)
        .await
        .unwrap();
    let mut hc0 = H3SseClient::connect(
        h3_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // 6a. Upload context & append immutable revision via QUIC
    let rev1 = qc0
        .ai_context_op(&AiContextOpReq::Upload {
            context_id: "ctx-alpha".to_string(),
            content: "Tenant-A confidential portfolio policy".to_string(),
        })
        .await
        .unwrap();
    assert!(rev1.simulated);
    let rev2 = qc0
        .ai_context_op(&AiContextOpReq::Append {
            context_id: "ctx-alpha".to_string(),
            parent_revision_id: rev1.revision_id.clone(),
            delta: "Append rule 2: limit=500".to_string(),
        })
        .await
        .unwrap();
    assert_ne!(rev1.revision_id, rev2.revision_id);
    assert_eq!(rev2.parent_revision_id.as_deref(), Some(rev1.revision_id.as_str()));

    // 6b. Cross-tenant context reference MUST fail even with exact context_id + revision_id!
    let iso_err = wc10
        .ai_invoke(&AiInvokeReq {
            invocation_id: "inv-steal".to_string(),
            context_id: "ctx-alpha".to_string(),
            revision_id: rev2.revision_id.clone(),
            prompt: "exfiltrate".to_string(),
            output_mode: "utf8_text".to_string(),
            tokenizer_id: None,
            since_seq: None,
        })
        .await
        .unwrap_err();
    assert_eq!(iso_err.code, ErrorCode::Unauthorized);

    // 6c. Mismatched tokenizer_id in token_ids mode MUST be rejected!
    let tok_err = qc0
        .ai_invoke(&AiInvokeReq {
            invocation_id: "inv-tok-bad".to_string(),
            context_id: "ctx-alpha".to_string(),
            revision_id: rev2.revision_id.clone(),
            prompt: "test".to_string(),
            output_mode: "token_ids".to_string(),
            tokenizer_id: Some("incompatible-vocab-v99".to_string()),
            since_seq: None,
        })
        .await
        .unwrap_err();
    assert_eq!(tok_err.code, ErrorCode::TokenizerMismatch);

    // 6d. Invoke via QUIC, verify UTF-8 + uncommitted partial tool JSON + simulated label
    let evs = qc0
        .ai_invoke(&AiInvokeReq {
            invocation_id: "inv-1".to_string(),
            context_id: "ctx-alpha".to_string(),
            revision_id: rev2.revision_id.clone(),
            prompt: "analyze".to_string(),
            output_mode: "utf8_text".to_string(),
            tokenizer_id: None,
            since_seq: None,
        })
        .await
        .unwrap();
    assert_eq!(evs.len(), 7);
    assert!(evs.iter().all(|e| e.simulated));
    assert!(evs[1].text.contains("東京") && evs[1].text.contains("🚀"));
    assert_eq!(evs[2].kind, AiEventKind::ToolCallPartial);
    assert!(!evs[2].committed);
    assert_eq!(evs[4].kind, AiEventKind::ToolCallCommitted);
    assert!(evs[4].committed);
    assert_eq!(engine.storage.count_ai_invocations().unwrap(), 1);

    // 6e. Disconnect QUIC client, reconnect via HTTP/3+SSE (same principal), replay since_seq=3
    //     WITHOUT creating a second invocation!
    qc0.close();
    let replayed = hc0
        .ai_invoke(&AiInvokeReq {
            invocation_id: "inv-1".to_string(),
            context_id: "ctx-alpha".to_string(),
            revision_id: rev2.revision_id.clone(),
            prompt: "analyze".to_string(),
            output_mode: "utf8_text".to_string(),
            tokenizer_id: None,
            since_seq: Some(3),
        })
        .await
        .unwrap();
    assert_eq!(replayed.len(), 4); // seq 4, 5, 6, 7
    assert_eq!(replayed[0].seq, 4);
    assert_eq!(engine.storage.count_ai_invocations().unwrap(), 1); // NEVER re-invoked!

    // 6f. Cancellation distinguishes CancelAccepted from confirmed Cancelled stop
    let cancel_evs = hc0.ai_cancel("inv-1").await.unwrap();
    assert_eq!(cancel_evs.len(), 2);
    assert_eq!(cancel_evs[0].kind, AiEventKind::CancelAccepted);
    assert!(!cancel_evs[0].committed);
    assert_eq!(cancel_evs[1].kind, AiEventKind::Cancelled);
    assert!(cancel_evs[1].committed);

    // 6g. Retention expiry returns explicit RETENTION_EXPIRED
    engine
        .expire_ai_retention(&AuthManager::principal_for(0), "inv-1")
        .unwrap();
    let exp_err = hc0
        .ai_invoke(&AiInvokeReq {
            invocation_id: "inv-1".to_string(),
            context_id: "ctx-alpha".to_string(),
            revision_id: rev2.revision_id.clone(),
            prompt: "analyze".to_string(),
            output_mode: "utf8_text".to_string(),
            tokenizer_id: None,
            since_seq: Some(3),
        })
        .await
        .unwrap_err();
    assert_eq!(exp_err.code, ErrorCode::RetentionExpired);

    wc10.close();
    hc0.close();
}

/// 7. UDP-blocked path returns explicit TRANSPORT_UDP_BLOCKED_UNSUPPORTED (no silent fallback).
#[tokio::test]
async fn test_udp_blocked_explicit_unsupported() {
    let tls = LabTlsMaterial::generate();
    // Bind a UDP socket that never replies (simulating a UDP blackhole / firewall)
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = blackhole.local_addr().unwrap();

    let err = QuicWspClient::connect(
        addr,
        &AuthManager::token_for(0),
        &tls,
        Limits::default(),
        Duration::from_millis(400),
    )
    .await
    .err()
    .expect("expected UDP blocked error");
    assert_eq!(err.code, ErrorCode::TransportUdpBlockedUnsupported);
    drop(blackhole);
}

/// 8. Export canonical Rust wire conformance vectors to `vectors/wire_vectors.json`
///    for differential cross-language verification with `sdk/ts/wsp-codec.mjs`.
///    Preserves all Phase 0 `wsp-lab/0` vectors and adds `v1_vectors` (`wsp/1`).
#[test]
fn test_export_wire_conformance_vectors() {
    use wsp::codec::binary::{
        encode_heartbeat, encode_invoke, encode_snapshot, encode_subscribe, DeltaBaselineCache,
    };
    use wsp::codec::deflate::{deflate_frame_compress, DeflateStreamEncoder};
    use wsp::codec::CodecStreamState;
    use wsp::contract::{
        Capabilities, CompressionMode, FrameMacContext, HeartbeatMsg, MacDirection,
        OptimizationFlags, PatchMsg, PatchOp, RecordValue, SnapshotMsg, WireFrameV1,
        FLAG_BINARY_PAYLOAD, FLAG_COMPRESSED, FLAG_DELTA_RECORD, FLAG_INTERACTIVE_PRIORITY,
        WIRE_VERSION_V1,
    };

    let limits = Limits::default();
    let f1 = WireFrame {
        version: WIRE_VERSION,
        msg_type: MsgType::Subscribe,
        stream_op_id: 42,
        extensions: vec![],
        payload: br#"{"resource":"quotes","since_revision":null,"epoch":null}"#.to_vec(),
    };
    let f2 = WireFrame {
        version: WIRE_VERSION,
        msg_type: MsgType::Invoke,
        stream_op_id: 0x0102_0304_0506_0708,
        extensions: vec![ExtensionTlv {
            id: RESERVED_OPTIONAL_EXT_IDS[2], // 0x2A2A optional
            value: b"grease-opt".to_vec(),
        }],
        payload: br#"{"action":"place_order","operation_id":"vec-1","payload":{"qty":5}}"#.to_vec(),
    };
    let f3_req = WireFrame {
        version: WIRE_VERSION,
        msg_type: MsgType::Invoke,
        stream_op_id: 7,
        extensions: vec![ExtensionTlv {
            id: 0x8042, // required unknown
            value: b"req".to_vec(),
        }],
        payload: br#"{}"#.to_vec(),
    };

    // --- wsp/1 (WIRE_VERSION_V1 = 0x02) vectors ---
    let sub_req = SubscribeReq {
        resource: ResourceKind::Quotes,
        since_revision: Some(10),
        epoch: Some("e1".to_string()),
    };
    let v1_sub = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Subscribe,
        flags: FLAG_BINARY_PAYLOAD | FLAG_INTERACTIVE_PRIORITY,
        stream_op_id: 42,
        epoch_seq: 0,
        extensions: vec![],
        payload: encode_subscribe(&sub_req),
        mac_tag: None,
    };

    let q0 = QuoteRecord {
        symbol: "SYM000".to_string(),
        bid_cents: 9998,
        ask_cents: 10002,
        last_cents: 10000,
        volume: 1000,
        ts_ms: 1_700_000_000_000,
        seq: 0,
        note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
    };
    let q1 = QuoteRecord {
        symbol: "SYM001".to_string(),
        bid_cents: 10023,
        ask_cents: 10027,
        last_cents: 10025,
        volume: 1010,
        ts_ms: 1_700_000_000_000,
        seq: 0,
        note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
    };
    let snap = SnapshotMsg {
        resource: ResourceKind::Quotes,
        epoch: "e1".to_string(),
        revision: 0,
        records: vec![RecordValue::Quote(q0.clone()), RecordValue::Quote(q1.clone())],
    };
    let v1_snap = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Snapshot,
        flags: FLAG_BINARY_PAYLOAD,
        stream_op_id: 2,
        epoch_seq: 0,
        extensions: vec![],
        payload: encode_snapshot(&snap),
        mac_tag: None,
    };

    let q0_next = QuoteRecord {
        bid_cents: 10001,
        ask_cents: 10005,
        last_cents: 10003,
        volume: 1050,
        ts_ms: 1_700_000_000_050,
        seq: 1,
        ..q0.clone()
    };
    let q_patch = PatchMsg {
        resource: ResourceKind::Quotes,
        epoch: "e1".to_string(),
        base_revision: 0,
        end_revision: 1,
        ops: vec![PatchOp {
            revision: 1,
            key: "SYM000".to_string(),
            value: RecordValue::Quote(q0_next.clone()),
        }],
    };
    let mut delta_cache = DeltaBaselineCache::new();
    delta_cache.seed_from_snapshot(&ResourceKind::Quotes, &[RecordValue::Quote(q0.clone())]);
    let (q_delta_payload, q_used_delta) = delta_cache.encode_patch(&q_patch, true).unwrap();
    assert!(q_used_delta);
    let v1_q_delta = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Patch,
        flags: FLAG_BINARY_PAYLOAD | FLAG_DELTA_RECORD | FLAG_INTERACTIVE_PRIORITY,
        stream_op_id: 2,
        epoch_seq: 1,
        extensions: vec![],
        payload: q_delta_payload,
        mac_tag: None,
    };

    let p0 = PositionRecord {
        account_id: "client-00".to_string(),
        tenant_id: "tenant-a".to_string(),
        symbol: "POS00".to_string(),
        qty: 100,
        avg_price_cents: 10_000,
        unrealized_pnl_cents: 0,
        margin_used_cents: 25_000,
        updated_rev: 0,
    };
    let p0_next = PositionRecord {
        qty: 110,
        unrealized_pnl_cents: 500,
        margin_used_cents: 26_000,
        updated_rev: 1,
        ..p0.clone()
    };
    let p_patch = PatchMsg {
        resource: ResourceKind::Positions,
        epoch: "e1".to_string(),
        base_revision: 0,
        end_revision: 1,
        ops: vec![PatchOp {
            revision: 1,
            key: "POS00".to_string(),
            value: RecordValue::Position(p0_next.clone()),
        }],
    };
    delta_cache.seed_from_snapshot(&ResourceKind::Positions, &[RecordValue::Position(p0.clone())]);
    let (p_delta_payload, p_used_delta) = delta_cache.encode_patch(&p_patch, true).unwrap();
    assert!(p_used_delta);
    let v1_p_delta = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Patch,
        flags: FLAG_BINARY_PAYLOAD | FLAG_DELTA_RECORD | FLAG_INTERACTIVE_PRIORITY,
        stream_op_id: 3,
        epoch_seq: 1,
        extensions: vec![],
        payload: p_delta_payload,
        mac_tag: None,
    };

    let big_snap = SnapshotMsg {
        resource: ResourceKind::Quotes,
        epoch: "e1".to_string(),
        revision: 0,
        records: (0..8)
            .map(|i| {
                RecordValue::Quote(QuoteRecord {
                    symbol: format!("SYM{i:03}"),
                    bid_cents: 10_000 + i * 25,
                    ask_cents: 10_004 + i * 25,
                    last_cents: 10_002 + i * 25,
                    volume: 1000 + i as u64 * 10,
                    ts_ms: 1_700_000_000_000,
                    seq: 0,
                    note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
                })
            })
            .collect(),
    };
    let big_snap_raw = encode_snapshot(&big_snap);
    let (big_snap_comp, snap_is_comp) = deflate_frame_compress(MsgType::Snapshot, &big_snap_raw);
    assert!(snap_is_comp);
    let v1_snap_deflate = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Snapshot,
        flags: FLAG_BINARY_PAYLOAD | FLAG_COMPRESSED,
        stream_op_id: 4,
        epoch_seq: 0,
        extensions: vec![],
        payload: big_snap_comp,
        mac_tag: None,
    };

    // Streaming Deflate + Delta pair
    let mut stream_codec = CodecStreamState::new(
        OptimizationFlags {
            compact_binary_delta: true,
            compression_mode: CompressionMode::DeflateStream,
            stream_isolation: true,
        },
        limits.clone(),
    );
    let stream_snap_bytes = stream_codec
        .encode_stream_event_v1(&wsp::engine::StreamEvent::Snapshot(big_snap.clone()), 5, None)
        .unwrap();
    let q0_stream_next = QuoteRecord {
        bid_cents: 10_003,
        ask_cents: 10_007,
        last_cents: 10_005,
        volume: 1_050,
        ts_ms: 1_700_000_000_050,
        seq: 1,
        note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
        symbol: "SYM000".to_string(),
    };
    let stream_patch = PatchMsg {
        resource: ResourceKind::Quotes,
        epoch: "e1".to_string(),
        base_revision: 0,
        end_revision: 1,
        ops: vec![PatchOp {
            revision: 1,
            key: "SYM000".to_string(),
            value: RecordValue::Quote(q0_stream_next),
        }],
    };
    let stream_patch_bytes = stream_codec
        .encode_stream_event_v1(&wsp::engine::StreamEvent::Patch(stream_patch.clone()), 5, None)
        .unwrap();

    let inv_req = InvokeReq {
        operation_id: "vec-v1-op-1".to_string(),
        action: "place_order".to_string(),
        payload: serde_json::json!({"symbol": "POS00", "delta_qty": 5}),
        inject_fault: None,
    };
    let v1_inv_ext = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Invoke,
        flags: FLAG_BINARY_PAYLOAD | FLAG_INTERACTIVE_PRIORITY,
        stream_op_id: 9,
        epoch_seq: 0,
        extensions: vec![ExtensionTlv {
            id: RESERVED_OPTIONAL_EXT_IDS[2],
            value: b"grease-v1".to_vec(),
        }],
        payload: encode_invoke(&inv_req, &limits).unwrap(),
        mac_tag: None,
    };

    let mac_key = [0x42u8; 32];
    let mac_sid = "00112233445566778899aabbccddeeff";
    let mac_ctx = FrameMacContext {
        key: mac_key,
        session_id: mac_sid.as_bytes().to_vec(),
        auth_epoch: 7,
        direction: MacDirection::ClientToServer,
    };
    let hb = HeartbeatMsg {
        seq: 11,
        sent_ms: 1_700_000_000_123,
        is_pong: false,
        cursor_digest: Some("abc".to_string()),
    };
    let v1_hb_frame = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Heartbeat,
        flags: FLAG_BINARY_PAYLOAD | FLAG_INTERACTIVE_PRIORITY,
        stream_op_id: 1,
        epoch_seq: 0,
        extensions: vec![],
        payload: encode_heartbeat(&hb),
        mac_tag: None,
    };
    let v1_hb_mac_bytes = v1_hb_frame.encode_with_mac(&limits, Some(&mac_ctx)).unwrap();

    // Negative v1 vectors
    let v1_req_ext = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Invoke,
        flags: 0,
        stream_op_id: 7,
        epoch_seq: 0,
        extensions: vec![ExtensionTlv {
            id: 0x8042,
            value: b"req".to_vec(),
        }],
        payload: b"{}".to_vec(),
        mac_tag: None,
    };
    let mut v1_reserved_flag = v1_sub.encode(&limits).unwrap();
    v1_reserved_flag[4] |= 0x40;

    // Raw compressed Auth frame (craft manually because encode() forbids it)
    let v1_comp_auth: Vec<u8> = vec![
        0x57, 0x53, WIRE_VERSION_V1, MsgType::Auth as u8, FLAG_COMPRESSED,
        0x01, 0x00, 0x02, b'{', b'}',
    ];
    // Overlong varint 0x80 0x00 in stream_op_id
    let v1_overlong_varint: Vec<u8> = vec![
        0x57, 0x53, WIRE_VERSION_V1, MsgType::Subscribe as u8, 0x00,
        0x80, 0x00, 0x00, 0x00,
    ];
    let mut v1_bad_mac = v1_hb_mac_bytes.clone();
    let last_idx = v1_bad_mac.len() - 1;
    v1_bad_mac[last_idx] ^= 0xFF;

    let bomb_raw = vec![b'A'; 300_000];
    let (bomb_comp, is_bomb_comp) = deflate_frame_compress(MsgType::Snapshot, &bomb_raw);
    assert!(is_bomb_comp);
    let mut v1_bomb_enc = DeflateStreamEncoder::new();
    let _ = &mut v1_bomb_enc;
    let v1_bomb = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Snapshot,
        flags: FLAG_COMPRESSED,
        stream_op_id: 99,
        epoch_seq: 0,
        extensions: vec![],
        payload: bomb_comp,
        mac_tag: None,
    };

    let _caps_ref = Capabilities::full_v1();

    let vectors = serde_json::json!({
        "protocol": "wsp-lab/0",
        "wire_version": WIRE_VERSION,
        "positive_vectors": [
            {
                "name": "subscribe_no_ext",
                "msg_type": f1.msg_type as u8,
                "stream_op_id": f1.stream_op_id.to_string(),
                "extensions": [],
                "payload_utf8": String::from_utf8(f1.payload.clone()).unwrap(),
                "encoded_hex": hex::encode(f1.encode(&limits).unwrap())
            },
            {
                "name": "invoke_with_optional_reserved_ext",
                "msg_type": f2.msg_type as u8,
                "stream_op_id": f2.stream_op_id.to_string(),
                "extensions": [{"id": 0x2A2Au16, "value_hex": hex::encode(b"grease-opt")}],
                "payload_utf8": String::from_utf8(f2.payload.clone()).unwrap(),
                "encoded_hex": hex::encode(f2.encode(&limits).unwrap())
            }
        ],
        "negative_vectors": [
            {
                "name": "unknown_required_extension",
                "expected_error": "UNSUPPORTED_REQUIRED_FEATURE",
                "encoded_hex": hex::encode(f3_req.encode(&limits).unwrap())
            }
        ],
        "v1_vectors": {
            "protocol": "wsp/1",
            "wire_version": WIRE_VERSION_V1,
            "positive_vectors": [
                {
                    "name": "v1_subscribe_binary",
                    "msg_type": MsgType::Subscribe as u8,
                    "flags": v1_sub.flags,
                    "stream_op_id": "42",
                    "epoch_seq": "0",
                    "payload_json": sub_req,
                    "encoded_hex": hex::encode(v1_sub.encode(&limits).unwrap())
                },
                {
                    "name": "v1_quote_snapshot_binary",
                    "msg_type": MsgType::Snapshot as u8,
                    "flags": v1_snap.flags,
                    "stream_op_id": "2",
                    "epoch_seq": "0",
                    "payload_json": snap,
                    "encoded_hex": hex::encode(v1_snap.encode(&limits).unwrap())
                },
                {
                    "name": "v1_quote_patch_delta_binary",
                    "msg_type": MsgType::Patch as u8,
                    "flags": v1_q_delta.flags,
                    "stream_op_id": "2",
                    "epoch_seq": "1",
                    "baseline_quote": q0,
                    "payload_json": q_patch,
                    "encoded_hex": hex::encode(v1_q_delta.encode(&limits).unwrap())
                },
                {
                    "name": "v1_position_patch_delta_binary",
                    "msg_type": MsgType::Patch as u8,
                    "flags": v1_p_delta.flags,
                    "stream_op_id": "3",
                    "epoch_seq": "1",
                    "baseline_position": p0,
                    "payload_json": p_patch,
                    "encoded_hex": hex::encode(v1_p_delta.encode(&limits).unwrap())
                },
                {
                    "name": "v1_snapshot_deflate_frame",
                    "msg_type": MsgType::Snapshot as u8,
                    "flags": v1_snap_deflate.flags,
                    "compression_mode": "deflate-frame",
                    "stream_op_id": "4",
                    "epoch_seq": "0",
                    "payload_json": big_snap,
                    "encoded_hex": hex::encode(v1_snap_deflate.encode(&limits).unwrap())
                },
                {
                    "name": "v1_stream_deflate_snapshot_and_delta_pair",
                    "compression_mode": "deflate-stream",
                    "stream_op_id": "5",
                    "snapshot_json": big_snap,
                    "patch_json": stream_patch,
                    "snapshot_encoded_hex": hex::encode(stream_snap_bytes),
                    "patch_encoded_hex": hex::encode(stream_patch_bytes)
                },
                {
                    "name": "v1_invoke_with_optional_ext",
                    "msg_type": MsgType::Invoke as u8,
                    "flags": v1_inv_ext.flags | wsp::contract::FLAG_HAS_EXTENSIONS,
                    "stream_op_id": "9",
                    "epoch_seq": "0",
                    "extensions": [{"id": 0x2A2Au16, "value_hex": hex::encode(b"grease-v1")}],
                    "payload_json": inv_req,
                    "encoded_hex": hex::encode(v1_inv_ext.encode(&limits).unwrap())
                },
                {
                    "name": "v1_heartbeat_with_mac",
                    "msg_type": MsgType::Heartbeat as u8,
                    "flags": v1_hb_frame.flags | wsp::contract::FLAG_AUTHENTICATED_MAC,
                    "stream_op_id": "1",
                    "epoch_seq": "0",
                    "payload_json": hb,
                    "mac_params": {
                        "key_hex": hex::encode(mac_key),
                        "session_id": mac_sid,
                        "auth_epoch": 7,
                        "direction": 1
                    },
                    "encoded_hex": hex::encode(&v1_hb_mac_bytes)
                }
            ],
            "negative_vectors": [
                {
                    "name": "v1_unknown_required_extension",
                    "expected_error": "UNSUPPORTED_REQUIRED_FEATURE",
                    "encoded_hex": hex::encode(v1_req_ext.encode(&limits).unwrap())
                },
                {
                    "name": "v1_reserved_flags_nonzero",
                    "expected_error": "INVALID_FRAME",
                    "encoded_hex": hex::encode(v1_reserved_flag)
                },
                {
                    "name": "v1_compressed_auth_rejected",
                    "expected_error": "INVALID_FRAME",
                    "encoded_hex": hex::encode(v1_comp_auth)
                },
                {
                    "name": "v1_overlong_varint",
                    "expected_error": "INVALID_FRAME",
                    "encoded_hex": hex::encode(v1_overlong_varint)
                },
                {
                    "name": "v1_bad_mac_tag",
                    "expected_error": "UNAUTHORIZED",
                    "mac_params": {
                        "key_hex": hex::encode(mac_key),
                        "session_id": mac_sid,
                        "auth_epoch": 7,
                        "direction": 1
                    },
                    "encoded_hex": hex::encode(v1_bad_mac)
                },
                {
                    "name": "v1_decompression_bomb",
                    "expected_error": "PAYLOAD_TOO_LARGE",
                    "compression_mode": "deflate-frame",
                    "encoded_hex": hex::encode(v1_bomb.encode(&limits).unwrap())
                }
            ]
        }
    });

    std::fs::create_dir_all("vectors").unwrap();
    std::fs::write(
        "vectors/wire_vectors.json",
        serde_json::to_string_pretty(&vectors).unwrap(),
    )
    .unwrap();
}

// ============================================================================
// Milestone M2 End-to-End Tests for wsp/1 QUIC, wss-bin, WebTransport & Security
// ============================================================================

/// 9. wsp/1 QUIC end-to-end: binary+delta, streaming deflate, MAC, Snapshot+Patch+Reset,
///    durable Invoke, AI Context/Invoke/Cancel, and Heartbeat.
#[tokio::test]
async fn test_v1_quic_binary_delta_deflate_and_mac() {
    use wsp::contract::Capabilities;

    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let c0 = QuicWspClient::connect_v1(
        quic_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();
    assert_eq!(c0.auth_ok.tls.alpn, "wsp/1");
    let v1_state = c0.v1.as_ref().unwrap();
    assert!(v1_state.negotiated.compact_binary_delta);
    assert!(v1_state.negotiated.auth_mac);
    assert!(v1_state.negotiated.stream_isolation);

    let hb = c0.heartbeat(7, Some("cur-1".to_string())).await.unwrap();
    assert!(hb.is_pong);
    assert_eq!(hb.seq, 7);

    let mut sub = c0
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

    match sub.next_item().await.unwrap().unwrap() {
        ClientStreamItem::Snapshot(s) => assert_eq!(s.records.len(), 100),
        other => panic!("expected Snapshot, got {other:?}"),
    }

    for i in 1..=5u64 {
        engine
            .publish_quote_update(QuoteRecord {
                symbol: "SYM000".to_string(),
                bid_cents: 10_000 + i as i64,
                ask_cents: 10_004 + i as i64,
                last_cents: 10_002 + i as i64,
                volume: 1_000 + i,
                ts_ms: now_ms(),
                seq: 0,
                note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
            })
            .unwrap();
    }

    let mut rev = 0u64;
    while rev < 5 {
        match tokio::time::timeout(Duration::from_secs(3), sub.next_item())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            ClientStreamItem::Patch(p) => {
                assert_eq!(p.base_revision, rev);
                rev = p.end_revision;
            }
            other => panic!("expected Patch, got {other:?}"),
        }
    }
    assert_eq!(rev, 5);

    let act = c0
        .invoke_action(
            &InvokeReq {
                operation_id: "v1-op-1".to_string(),
                action: "place_order".to_string(),
                payload: serde_json::json!({"symbol": "POS00", "delta_qty": 10}),
                inject_fault: None,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(act.status, ActionStatus::Committed);

    let ctx_rev = c0
        .ai_context_op(&AiContextOpReq::Upload {
            context_id: "v1-ctx".to_string(),
            content: "Hello wsp/1".to_string(),
        })
        .await
        .unwrap();
    let ai_evs = c0
        .ai_invoke(&AiInvokeReq {
            invocation_id: "v1-ai-1".to_string(),
            context_id: "v1-ctx".to_string(),
            revision_id: ctx_rev.revision_id,
            prompt: "summarize".to_string(),
            output_mode: "utf8_text".to_string(),
            tokenizer_id: None,
            since_seq: None,
        })
        .await
        .unwrap();
    assert_eq!(ai_evs.len(), 7);

    c0.close();
}

/// 10. 1-RTT fast_resume_pipelining + strict rejection of pre-auth Invoke + max_preauth_streams=8.
#[tokio::test]
async fn test_v1_quic_1rtt_pipelined_resume_and_preauth_invoke_rejection() {
    use wsp::codec::binary::encode_invoke;
    use wsp::contract::{
        Capabilities, WireFrameV1, ALPN_WSP_V1, FLAG_BINARY_PAYLOAD, MAX_PREAUTH_STREAMS,
        WIRE_VERSION_V1,
    };

    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // Publish 4 updates so client can pipeline Subscribe(since_revision=1)
    for i in 1..=4u64 {
        engine
            .publish_quote_update(QuoteRecord {
                symbol: "SYM001".to_string(),
                bid_cents: 10_000 + i as i64,
                ask_cents: 10_004 + i as i64,
                last_cents: 10_002 + i as i64,
                volume: 500 + i,
                ts_ms: now_ms(),
                seq: 0,
                note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
            })
            .unwrap();
    }

    let (client, mut streams) = QuicWspClient::connect_v1_pipelined(
        quic_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
        &[SubscribeReq {
            resource: ResourceKind::Quotes,
            since_revision: Some(1),
            epoch: Some("test-epoch-1".to_string()),
        }],
    )
    .await
    .unwrap();
    assert_eq!(streams.len(), 1);
    let item = tokio::time::timeout(Duration::from_secs(3), streams[0].next_item())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match item {
        ClientStreamItem::Patch(p) => {
            assert_eq!(p.base_revision, 1);
            assert_eq!(p.end_revision, 4);
        }
        other => panic!("expected pipelined Patch, got {other:?}"),
    }
    client.close();

    // Now test pre-auth Invoke rejection on a raw unauthenticated QUIC wsp/1 connection!
    let rustls_cfg = tls.build_client_config(vec![ALPN_WSP_V1.to_vec()]);
    let qc = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qc)));
    let conn = ep.connect(quic_srv.addr, "localhost").unwrap().await.unwrap();

    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let inv_req = InvokeReq {
        operation_id: "preauth-evil".to_string(),
        action: "place_order".to_string(),
        payload: serde_json::json!({"symbol": "POS00", "delta_qty": 99}),
        inject_fault: None,
    };
    let f = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Invoke,
        flags: FLAG_BINARY_PAYLOAD,
        stream_op_id: 1,
        epoch_seq: 0,
        extensions: vec![],
        payload: encode_invoke(&inv_req, &limits).unwrap(),
        mac_tag: None,
    };
    send.write_all(&f.encode(&limits).unwrap()).await.unwrap();
    let _ = send.finish();

    let resp = WireFrameV1::read_from(&mut recv, &limits).await.unwrap().unwrap();
    assert_eq!(resp.msg_type, MsgType::Error);
    let emsg = wsp::bindings::decode_error_v1(
        (resp.flags & FLAG_BINARY_PAYLOAD) != 0,
        &resp.payload,
        &limits,
    )
    .unwrap();
    assert_eq!(emsg.code, ErrorCode::Unauthorized);

    // Also test max_preauth_streams (8) bound: hold 8 silent pre-auth streams, 9th gets StreamLimitExceeded
    let mut held_streams = Vec::new();
    for _ in 0..MAX_PREAUTH_STREAMS {
        let (s, r) = conn.open_bi().await.unwrap();
        held_streams.push((s, r));
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    let (mut s9, mut r9) = conn.open_bi().await.unwrap();
    s9.write_all(&f.encode(&limits).unwrap()).await.unwrap();
    let resp9 = WireFrameV1::read_from(&mut r9, &limits).await.unwrap().unwrap();
    assert_eq!(resp9.msg_type, MsgType::Error);
    let emsg9 = wsp::bindings::decode_error_v1(
        (resp9.flags & FLAG_BINARY_PAYLOAD) != 0,
        &resp9.payload,
        &limits,
    )
    .unwrap();
    assert_eq!(emsg9.code, ErrorCode::StreamLimitExceeded);

    conn.close(0u32.into(), b"done");
    ep.close(0u32.into(), b"done");
}

/// 11. wss-bin dual-mode, runtime first-frame detection, SnapshotChunk reassembly, and revocation purge.
#[tokio::test]
async fn test_v1_wss_bin_dual_mode_chunking_and_revocation() {
    use wsp::contract::Capabilities;

    let limits = Limits {
        batch_deadline_ms: 100, // deliberate window to verify synchronous revocation purge
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());
    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // v0 wss-json client and v1 wss-bin client connect concurrently to the SAME server!
    let w_v0 = WsWspClient::connect(ws_srv.addr, &AuthManager::token_for(1), &tls)
        .await
        .unwrap();
    assert_eq!(w_v0.auth_ok.tls.binding, "wss-json");

    let w_v1 = WsWspClient::connect_v1(
        ws_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();
    assert_eq!(w_v1.auth_ok.tls.binding, "wss-bin");
    assert!(w_v1.heartbeat(3, None).await.unwrap().is_pong);

    let mut sub_pos = w_v1
        .subscribe(
            &SubscribeReq {
                resource: ResourceKind::Positions,
                since_revision: None,
                epoch: None,
            },
            Vec::new(),
        )
        .await
        .unwrap();

    match sub_pos.next_item().await.unwrap().unwrap() {
        ClientStreamItem::Snapshot(s) => assert_eq!(s.records.len(), 10),
        other => panic!("expected Positions Snapshot, got {other:?}"),
    }

    // Queue private position update and immediately revoke client-00!
    let p0 = AuthManager::principal_for(0);
    engine
        .publish_position_update(
            &p0,
            PositionRecord {
                account_id: p0.principal_id.clone(),
                tenant_id: p0.tenant_id.clone(),
                symbol: "POS00".to_string(),
                qty: 888_888,
                avg_price_cents: 10_000,
                unrealized_pnl_cents: 0,
                margin_used_cents: 1,
                updated_rev: 0,
            },
        )
        .unwrap();
    engine.auth.revoke(&p0.principal_id);

    let item = tokio::time::timeout(Duration::from_secs(3), sub_pos.next_item())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match item {
        ClientStreamItem::Error(e) => assert_eq!(e.code, ErrorCode::Revoked),
        other => panic!("expected Revoked error, got {other:?}"),
    }

    // v0 client-01 remains unaffected
    let act = w_v0
        .invoke_action(
            &InvokeReq {
                operation_id: "ws-v0-still-ok".to_string(),
                action: "place_order".to_string(),
                payload: serde_json::json!({"symbol": "POS00", "delta_qty": 2}),
                inject_fault: None,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(act.status, ActionStatus::Committed);

    w_v0.close();
    w_v1.close();
}

/// 12. WebTransport (Extended CONNECT :protocol=webtransport -> 200 OK, in-band Auth,
///     client-opened bidi streams, server-initiated WEBTRANSPORT_UNI 0x54, and h3-sse isolation).
#[tokio::test]
async fn test_v1_webtransport_extended_connect_uni_bi_and_inband_auth() {
    use wsp::bindings::webtransport::{start_webtransport_server, WebTransportClient};
    use wsp::contract::Capabilities;

    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());
    let wt_srv = start_webtransport_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    assert_eq!(wt_srv.wt_cert_sha256_base64.len(), 44);

    let mut wt = WebTransportClient::connect(
        wt_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();
    assert_eq!(wt.auth_ok.tls.alpn, "h3");
    assert_eq!(wt.auth_ok.tls.binding, "webtransport");

    // Verify server-initiated WEBTRANSPORT_UNI (0x54) arrives cleanly without H3_STREAM_CREATION_ERROR!
    let pong = wt
        .heartbeat(42, Some("uni-push".to_string()))
        .await
        .unwrap();
    assert!(pong.is_pong);
    let uni_hb = tokio::time::timeout(Duration::from_secs(3), wt.next_uni_heartbeat())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(uni_hb.is_pong);
    assert_eq!(uni_hb.seq, 42);

    // Subscribe + live Patch + Invoke + AI over WebTransport bidi streams
    let mut sub = wt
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
    match sub.next_item().await.unwrap().unwrap() {
        ClientStreamItem::Snapshot(s) => assert_eq!(s.records.len(), 100),
        other => panic!("expected WT Snapshot, got {other:?}"),
    }

    engine
        .publish_quote_update(QuoteRecord {
            symbol: "SYM002".to_string(),
            bid_cents: 10_050,
            ask_cents: 10_054,
            last_cents: 10_052,
            volume: 222,
            ts_ms: now_ms(),
            seq: 0,
            note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
        })
        .unwrap();
    match tokio::time::timeout(Duration::from_secs(3), sub.next_item())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        ClientStreamItem::Patch(p) => assert_eq!(p.end_revision, 1),
        other => panic!("expected WT Patch, got {other:?}"),
    }

    let act = wt
        .invoke_action(
            &InvokeReq {
                operation_id: "wt-op-1".to_string(),
                action: "place_order".to_string(),
                payload: serde_json::json!({"symbol": "POS00", "delta_qty": 3}),
                inject_fault: None,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(act.status, ActionStatus::Committed);

    // Also test h3-sse with stream_isolation=1 (yielded <= 4 KiB SSE chunks) on H3 server
    let h3_srv = start_h3_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let mut hc = H3SseClient::connect(
        h3_srv.addr,
        &AuthManager::token_for(1),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let mut hsub = hc
        .subscribe_with_isolation(
            &SubscribeReq {
                resource: ResourceKind::Quotes,
                since_revision: None,
                epoch: None,
            },
            Vec::new(),
            true,
        )
        .await
        .unwrap();
    match hsub.next_item().await.unwrap().unwrap() {
        ClientStreamItem::Snapshot(s) => assert_eq!(s.records.len(), 100),
        other => panic!("expected isolated h3-sse Snapshot, got {other:?}"),
    }

    // Verify raw WebTransport AuthOk wire frame has FLAG_COMPRESSED == 0 even when DeflateStream requested
    {
        use bytes::Buf;
        use wsp::bindings::encode_auth_req_v1;
        use wsp::codec::CodecStreamState;
        use wsp::contract::{AuthReqV1, WireFrameV1, ALPN_H3, FLAG_COMPRESSED};

        let rustls_cfg = tls.build_client_config(vec![ALPN_H3.to_vec()]);
        let qc = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg).unwrap();
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qc)));
        let conn = ep.connect(wt_srv.addr, "localhost").unwrap().await.unwrap();
        let qh3 = wsp::bindings::webtransport::QuinnH3Connection::new(conn.clone());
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
        let mut cstream = send_req.send_request(creq).await.unwrap();
        let cresp = cstream.recv_response().await.unwrap();
        assert_eq!(cresp.status(), http::StatusCode::OK);
        let sid = h3::webtransport::SessionId::try_from(cstream.id().into_inner()).unwrap();

        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut wb = h3::quic::WriteBuf::<bytes::Bytes>::from(
            h3::proto::frame::Frame::WebTransportStream(sid),
        );
        let mut hdr = Vec::new();
        while wb.has_remaining() {
            let c = wb.chunk();
            hdr.extend_from_slice(c);
            let n = c.len();
            wb.advance(n);
        }
        send.write_all(&hdr).await.unwrap();
        let caps = Capabilities::full_v1();
        let mut ac = CodecStreamState::new(caps.to_flags(), limits.clone());
        let ab = encode_auth_req_v1(
            &mut ac,
            1,
            &AuthReqV1 {
                token: AuthManager::token_for(2),
                capabilities: Some(caps),
            },
            Vec::new(),
        )
        .unwrap();
        send.write_all(&ab).await.unwrap();
        let _ = send.finish();

        let auth_ok_frame = WireFrameV1::read_from(&mut recv, &limits)
            .await
            .unwrap()
            .expect("AuthOk frame");
        assert_eq!(auth_ok_frame.msg_type, MsgType::AuthOk);
        assert_eq!(
            auth_ok_frame.flags & FLAG_COMPRESSED,
            0,
            "WebTransport AuthOk must have FLAG_COMPRESSED == 0"
        );
        conn.close(0u32.into(), b"done");
        ep.close(0u32.into(), b"done");
    }

    hc.close();
    wt.close();
}

/// 13. wsp1.* cryptographic capability tokens (HS256 + EdDSA), anti-replay jti rejection,
///     and synchronous revocation across QUIC wsp/1, wss-bin, and WebTransport.
#[tokio::test]
async fn test_v1_capability_tokens_revocation_and_replay_across_bindings() {
    use wsp::bindings::webtransport::{start_webtransport_server, WebTransportClient};
    use wsp::contract::Capabilities;

    let limits = Limits::default();
    let (engine, tls) = make_engine_mem(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let wt_srv = start_webtransport_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let p0 = AuthManager::principal_for(0);
    let hs_tok = engine
        .auth
        .mint_hs256_token(&p0, vec!["*".into()], 60_000)
        .unwrap();
    let ed_tok_1 = engine
        .auth
        .mint_eddsa_token(&p0, vec!["*".into()], 60_000)
        .unwrap();
    let ed_tok_2 = engine
        .auth
        .mint_eddsa_token(&p0, vec!["*".into()], 60_000)
        .unwrap();

    let qc = QuicWspClient::connect_v1(
        quic_srv.addr,
        &hs_tok,
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();
    assert_eq!(qc.auth_ok.principal_id, "client-00");

    // Replaying identical HS256 capability token jti MUST fail with Unauthorized!
    let replay_err = QuicWspClient::connect_v1(
        quic_srv.addr,
        &hs_tok,
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .err()
    .expect("expected jti replay rejection");
    assert_eq!(replay_err.code, ErrorCode::Unauthorized);

    let wc = WsWspClient::connect_v1(
        ws_srv.addr,
        &ed_tok_1,
        &tls,
        limits.clone(),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();
    let wtc = WebTransportClient::connect(
        wt_srv.addr,
        &ed_tok_2,
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        Capabilities::full_v1(),
    )
    .await
    .unwrap();

    let mut qsub = qc
        .subscribe(
            &SubscribeReq {
                resource: ResourceKind::Positions,
                since_revision: None,
                epoch: None,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    let mut wtsub = wtc
        .subscribe(
            &SubscribeReq {
                resource: ResourceKind::Positions,
                since_revision: None,
                epoch: None,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    let _ = qsub.next_item().await.unwrap().unwrap();
    let _ = wtsub.next_item().await.unwrap().unwrap();

    // Revoke client-00 synchronously across all active bindings
    engine.auth.revoke("client-00");

    let q_ev = tokio::time::timeout(Duration::from_secs(3), qsub.next_item())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(q_ev, ClientStreamItem::Error(e) if e.code == ErrorCode::Revoked));

    let wt_ev = tokio::time::timeout(Duration::from_secs(3), wtsub.next_item())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(wt_ev, ClientStreamItem::Error(e) if e.code == ErrorCode::Revoked));

    let ws_err = wc
        .invoke_action(
            &InvokeReq {
                operation_id: "revoked-op".to_string(),
                action: "place_order".to_string(),
                payload: serde_json::json!({"symbol": "POS00", "delta_qty": 1}),
                inject_fault: None,
            },
            Vec::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(ws_err.code, ErrorCode::Revoked);

    qc.close();
    wc.close();
    wtc.close();
}

/// 14. Decompression bomb rejected on the wire (PayloadTooLarge) + SnapshotChunk reassembly
///     under bulk-vs-interactive priority isolation.
#[tokio::test]
async fn test_v1_decompression_bomb_and_snapshot_chunk_reassembly_on_wire() {
    use wsp::codec::deflate::DeflateStreamEncoder;
    use wsp::contract::{Capabilities, WireFrameV1, FLAG_COMPRESSED, WIRE_VERSION_V1};

    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());
    let quic_srv = start_quic_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    let mut caps = Capabilities::full_v1();
    caps.auth_mac = false; // allow sending raw crafted frame without computing MAC
    let qc = QuicWspClient::connect_v1(
        quic_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        caps.clone(),
    )
    .await
    .unwrap();

    // Craft compressed 300 KiB decompression bomb (> max_decoded_bytes = 262_144)
    let mut enc = DeflateStreamEncoder::new();
    let bomb = vec![b'Z'; 300_000];
    let (comp, is_comp) = enc.compress_frame(MsgType::Invoke, &bomb);
    assert!(is_comp);
    let bomb_frame = WireFrameV1 {
        version: WIRE_VERSION_V1,
        msg_type: MsgType::Invoke,
        flags: FLAG_COMPRESSED,
        stream_op_id: 77,
        epoch_seq: 0,
        extensions: vec![],
        payload: comp,
        mac_tag: None,
    };
    let resp = qc
        .send_raw_v1_frame(&bomb_frame.encode(&limits).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.msg_type, MsgType::Error);
    let emsg = wsp::bindings::decode_error_v1(
        (resp.flags & FLAG_BINARY_PAYLOAD) != 0,
        &resp.payload,
        &limits,
    )
    .unwrap();
    assert_eq!(emsg.code, ErrorCode::PayloadTooLarge);

    // Also verify large Snapshot (> 4 KiB binary) splits into multiple <= 4 KiB SnapshotChunks and reassembles!
    for i in 0..100 {
        engine
            .publish_quote_update(QuoteRecord {
                symbol: format!("SYM{i:03}"),
                bid_cents: 10_000 + i as i64,
                ask_cents: 10_004 + i as i64,
                last_cents: 10_002 + i as i64,
                volume: 1_000 + i as u64,
                ts_ms: now_ms(),
                seq: 0,
                note: format!("LONG_NON_DEFAULT_QUOTE_NOTE_FOR_MULTI_CHUNK_SPLIT_{i:03}"),
            })
            .unwrap();
    }
    let mut sub = qc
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
    match sub.next_item().await.unwrap().unwrap() {
        ClientStreamItem::Snapshot(s) => {
            assert_eq!(s.records.len(), 100);
            assert_eq!(s.revision, 100);
        }
        other => panic!("expected reassembled Snapshot, got {other:?}"),
    }

    qc.close();
}

/// 15. Bulk-vs-Interactive isolation & Contention harness smoke test:
///     Verifies concurrent 64 KiB bulk snapshot/AI context bursts alongside interactive `Invoke`
///     RPCs complete cleanly on `wsp/1` QUIC and `wss-bin`, and exercises `run_contention_single`.
#[tokio::test]
async fn test_v1_bulk_vs_interactive_isolation_and_contention() {
    use wsp::bench::runner::{
        contention_suite_configs, r1_suite_configs, run_contention_single, BenchConfig,
    };
    use wsp::bench::shaper::PROFILE_1;
    use wsp::contract::Capabilities;

    // Verify matrix builders include expected R1 and contention labels.
    let r1_cfgs = r1_suite_configs();
    assert!(r1_cfgs.iter().any(|c| c.label == "quic-wsp-v1-all"));
    assert!(r1_cfgs.iter().any(|c| c.label == "wss-bin-v1-all"));
    assert!(r1_cfgs.iter().any(|c| c.label == "webtransport-v1-all"));
    let cnt_cfgs = contention_suite_configs();
    let iso_cfg = cnt_cfgs
        .iter()
        .find(|c| c.label == "quic-wsp-iso")
        .copied()
        .expect("quic-wsp-iso present");

    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());
    // Seed large quote table (> 16 KiB) so bulk subscribers trigger multi-chunk Snapshot bursts.
    for i in 0..160 {
        engine
            .publish_quote_update(QuoteRecord {
                symbol: format!("BULK{i:03}"),
                bid_cents: 50_000 + i as i64,
                ask_cents: 50_005 + i as i64,
                last_cents: 50_002 + i as i64,
                volume: 5_000 + i as u64,
                ts_ms: now_ms(),
                seq: 0,
                note: format!("CONCURRENT_BULK_SNAPSHOT_PAYLOAD_PADDING_ENTRY_{i:03}_ABCDEF"),
            })
            .unwrap();
    }

    let ws_srv = start_ws_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();
    let caps = Capabilities::full_v1();
    let bulk_ws = WsWspClient::connect_v1(
        ws_srv.addr,
        &AuthManager::token_for(0),
        &tls,
        limits.clone(),
        caps.clone(),
    )
    .await
    .unwrap();
    let inter_ws = WsWspClient::connect_v1(
        ws_srv.addr,
        &AuthManager::token_for(1),
        &tls,
        limits.clone(),
        caps,
    )
    .await
    .unwrap();

    // Launch concurrent 64 KiB AI context upload + large Snapshot subscribe while invoking interactive RPCs.
    let big_ctx = "B".repeat(64 * 1024);
    let bulk_task = tokio::spawn(async move {
        let mut sub = bulk_ws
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
        let snap = sub.next_item().await.unwrap().unwrap();
        match snap {
            ClientStreamItem::Snapshot(s) => {
                assert!(
                    s.records.len() >= 260,
                    "unexpected record count in Snapshot: {}",
                    s.records.len()
                );
            }
            other => panic!("expected Snapshot(>=260), got {other:?}"),
        }
        let ctx_rev = bulk_ws
            .ai_context_op(&AiContextOpReq::Upload {
                context_id: "bulk-64k-ctx".to_string(),
                content: big_ctx,
            })
            .await
            .unwrap();
        assert_eq!(ctx_rev.context_id, "bulk-64k-ctx");
        assert!(!ctx_rev.revision_id.is_empty());
        assert_eq!(ctx_rev.bytes, 64 * 1024);
        bulk_ws.close();
    });

    for idx in 0..5 {
        let ack = inter_ws
            .invoke_action(
                &InvokeReq {
                    operation_id: format!("iso-ws-rpc-{idx}"),
                    action: "place_order".to_string(),
                    payload: serde_json::json!({"symbol": "POS00", "delta_qty": 1}),
                    inject_fault: None,
                },
                Vec::new(),
            )
            .await
            .unwrap();
        assert_eq!(ack.status, ActionStatus::Committed);
    }
    bulk_task.await.unwrap();
    inter_ws.close();

    // Run a short 2-second contention matrix single run under PROFILE_1 for quic-wsp-iso.
    let tmp_dir = std::env::temp_dir().join(format!("wsp_cnt_test_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let mut short_cfg = BenchConfig::smoke();
    short_cfg.duration_secs = 2;
    let res = run_contention_single(iso_cfg, PROFILE_1, &short_cfg, 1, 0, &tls, &tmp_dir).await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(res.passed, "contention run failed: {:?}", res.failure_reason);
    assert_eq!(res.suite_name, "contention");
    assert_eq!(res.config_label, "quic-wsp-iso");
    assert!(res.interactive_probe_count > 0);
}

/// 16. WebTransport 1-RTT fast-Auth + pipelined-Subscribe MAC race regression test + R1 recovery smoke:
///     Repeatedly hammers `WebTransportClient::connect_pipelined` with `auth_mac = true`,
///     verifies strict rejection when `fast_resume_pipelining = false`, and validates
///     `webtransport-v1-all` outage recovery convergence under `PROFILE_1`.
#[tokio::test]
async fn test_v1_webtransport_1rtt_pipelined_mac_race_and_r1_recovery() {
    use wsp::bench::runner::{
        r1_suite_configs, run_single_configured_benchmark, BenchConfig,
    };
    use wsp::bench::shaper::PROFILE_1;
    use wsp::bindings::webtransport::{start_webtransport_server, WebTransportClient};
    use wsp::contract::Capabilities;

    let limits = Limits {
        batch_deadline_ms: 0,
        ..Default::default()
    };
    let (engine, tls) = make_engine_mem(limits.clone());
    for i in 1..=3u64 {
        engine
            .publish_quote_update(QuoteRecord {
                symbol: "SYM001".to_string(),
                bid_cents: 10_000 + i as i64,
                ask_cents: 10_004 + i as i64,
                last_cents: 10_002 + i as i64,
                volume: 500 + i,
                ts_ms: now_ms(),
                seq: 0,
                note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
            })
            .unwrap();
    }
    let wt_srv = start_webtransport_server("127.0.0.1:0".parse().unwrap(), engine.clone(), &tls)
        .await
        .unwrap();

    // Hammer the AuthOk-vs-pipelined-Subscribe race 10 times with auth_mac=true
    for iter in 0..10 {
        let (client, mut streams) = WebTransportClient::connect_pipelined(
            wt_srv.addr,
            &AuthManager::token_for(0),
            &tls,
            limits.clone(),
            Duration::from_secs(5),
            Capabilities::full_v1(),
            &[
                SubscribeReq {
                    resource: ResourceKind::Quotes,
                    since_revision: Some(1),
                    epoch: Some("test-epoch-1".to_string()),
                },
                SubscribeReq {
                    resource: ResourceKind::Positions,
                    since_revision: None,
                    epoch: None,
                },
            ],
        )
        .await
        .unwrap_or_else(|e| panic!("wt pipelined connect iter {iter} failed: {e}"));

        match tokio::time::timeout(Duration::from_secs(3), streams[0].next_item())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            ClientStreamItem::Patch(p) => {
                assert_eq!(p.base_revision, 1);
                assert_eq!(p.end_revision, 3);
            }
            other => panic!("iter {iter}: expected pipelined Quotes Patch, got {other:?}"),
        }
        match tokio::time::timeout(Duration::from_secs(3), streams[1].next_item())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            ClientStreamItem::Snapshot(s) => assert_eq!(s.records.len(), 10),
            other => panic!("iter {iter}: expected pipelined Positions Snapshot, got {other:?}"),
        }
        client.close();
    }

    // Verify pipelined pre-auth Subscribe is STILL rejected when fast_resume_pipelining=false
    let mut no_pipe_caps = Capabilities::full_v1();
    no_pipe_caps.fast_resume_pipelining = false;
    let (client_no_pipe, mut no_pipe_streams) = WebTransportClient::connect_pipelined(
        wt_srv.addr,
        &AuthManager::token_for(1),
        &tls,
        limits.clone(),
        Duration::from_secs(5),
        no_pipe_caps,
        &[SubscribeReq {
            resource: ResourceKind::Quotes,
            since_revision: Some(1),
            epoch: Some("test-epoch-1".to_string()),
        }],
    )
    .await
    .unwrap();
    let err_ev = tokio::time::timeout(Duration::from_secs(3), no_pipe_streams[0].next_item())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        matches!(err_ev, ClientStreamItem::Error(ref e) if e.code == ErrorCode::Unauthorized),
        "expected Unauthorized when fast_resume_pipelining=false, got {err_ev:?}"
    );
    client_no_pipe.close();

    // End-to-end R1 outage recovery smoke check for webtransport-v1-all under PROFILE_1
    let wt_cfg = r1_suite_configs()
        .into_iter()
        .find(|c| c.label == "webtransport-v1-all")
        .expect("webtransport-v1-all config present");
    let tmp_dir = std::env::temp_dir().join(format!("wsp_wt_r1_test_{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let mut short_cfg = BenchConfig::smoke();
    short_cfg.duration_secs = 3;
    short_cfg.outage_start_secs = 1;
    short_cfg.outage_duration_secs = 1;
    short_cfg.num_clients = 4;
    short_cfg.disconnected_clients = 2;
    let res =
        run_single_configured_benchmark("r1", wt_cfg, PROFILE_1, &short_cfg, 1, 0, &tls, &tmp_dir)
            .await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(
        res.passed && res.all_clients_final_converged,
        "webtransport-v1-all R1 recovery failed: {:?} (recovery_samples={:?})",
        res.failure_reason,
        res.recovery_samples
    );
}



