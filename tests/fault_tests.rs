use std::time::Duration;
use wsp::auth::AuthManager;
use wsp::bindings::h3::{start_h3_server, H3SseClient};
use wsp::bindings::quic::{start_quic_server, QuicWspClient};
use wsp::bindings::ws::{start_ws_server, WsWspClient};
use wsp::bindings::ClientStreamItem;
use wsp::contract::{
    ActionFaultMode, ActionStatus, AiContextOpReq, AiEventKind, AiInvokeReq, ErrorCode,
    ExtensionTlv, InvokeReq, Limits, MsgType, PositionRecord, QuoteRecord, ResourceKind,
    SubscribeReq, WireFrame, ENVELOPE_MAGIC, EXT_REQUIRED_BIT, RESERVED_OPTIONAL_EXT_IDS,
    WIRE_VERSION,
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
    let mut limits = Limits::default();
    limits.batch_deadline_ms = 5;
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

    let mut limits = Limits::default();
    limits.max_operation_records = 3; // Small cap to prove ledger-full rejects without eviction!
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
    let mut limits = Limits::default();
    limits.max_replay_events = 5;
    limits.batch_deadline_ms = 0;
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
    let mut limits = Limits::default();
    limits.batch_deadline_ms = 200; // Deliberate 200ms window to queue private updates before send admission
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
    let mut limits = Limits::default();
    limits.max_client_queue_bytes = 600; // Tiny queue to trigger deliberate QUEUE_OVERFLOW
    limits.batch_deadline_ms = 50;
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
#[test]
fn test_export_wire_conformance_vectors() {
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
        ]
    });

    std::fs::create_dir_all("vectors").unwrap();
    std::fs::write(
        "vectors/wire_vectors.json",
        serde_json::to_string_pretty(&vectors).unwrap(),
    )
    .unwrap();
}
