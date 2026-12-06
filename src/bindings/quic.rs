use crate::auth::Principal;
use crate::bindings::{
    auth_ok_v1_to_v0, build_mac_pair, decode_action_record_v1, decode_action_status_query_v1,
    decode_ai_cancel_v1, decode_ai_context_req_v1, decode_ai_context_rev_v1, decode_ai_event_v1,
    decode_ai_invoke_v1, decode_auth_ok_v1, decode_auth_req_v1, decode_cursor_ack_v1,
    decode_error_v1, decode_flow_credit_v1, decode_heartbeat_v1, decode_invoke_v1,
    decode_mac_key_b64, decode_session_resume_v1, decode_snapshot_chunk_v1, decode_subscribe_v1,
    decode_unsubscribe_v1, encode_action_record_v1, encode_action_status_query_v1,
    encode_ai_cancel_v1, encode_ai_context_req_v1, encode_ai_context_rev_v1, encode_ai_event_v1,
    encode_ai_invoke_v1, encode_auth_ok_v1, encode_auth_req_v1, encode_error_v1,
    encode_heartbeat_v1, encode_invoke_v1, encode_mac_key_b64, encode_outbound_item_v1,
    encode_session_resume_v1, encode_stream_event, encode_subscribe_v1, server_v1_policy,
    ClientStreamItem,
};
use crate::codec::CodecStreamState;
use crate::contract::{
    parse_bounded_json, read_raw_frame_bytes_opt, ActionRecord, ActionStatusQuery, AiCancelReq,
    AiContextOpReq, AiContextRevision, AiEvent, AiEventKind, AiInvokeReq, AuthOkResp, AuthOkRespV1,
    AuthReq, AuthReqV1, Capabilities, CompressionMode, ErrorCode, ErrorMsg, ExtensionTlv,
    FrameMacContext, HeartbeatMsg, InvokeReq, Limits, MsgType, NegotiatedCapabilities,
    OptimizationFlags, PatchMsg, ResetMsg, ResourceKind, SessionResumeReq, SnapshotMsg,
    SubscribeReq, TlsDiagnostics, TrafficClass, WireFrame, WireFrameV1, WspError, ALPN_WSP_LAB,
    ALPN_WSP_V1, FLAG_AUTHENTICATED_MAC, FLAG_BINARY_PAYLOAD, FLAG_COMPRESSED, MAX_PREAUTH_STREAMS,
    PREAUTH_TIMEOUT_MS, SNAPSHOT_CHUNK_MAX_BYTES, WIRE_VERSION,
};
use crate::engine::{OutboundItem, SnapshotReassembler, StreamEvent, WspEngine};
use crate::tls::{diagnostics_from_quinn, export_keying_material_quinn, LabTlsMaterial};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::{oneshot, watch};

pub struct QuicServerHandle {
    pub addr: SocketAddr,
    pub endpoint: quinn::Endpoint,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl QuicServerHandle {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.endpoint.close(0u32.into(), b"server shutdown");
    }
}

impl Drop for QuicServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub async fn start_quic_server(
    bind_addr: SocketAddr,
    engine: WspEngine,
    tls: &LabTlsMaterial,
) -> Result<QuicServerHandle, WspError> {
    let rustls_cfg = tls.build_server_config(vec![ALPN_WSP_V1.to_vec(), ALPN_WSP_LAB.to_vec()]);
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_cfg)
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic server tls: {e}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(60).try_into().expect("idle timeout"),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(25)));
    transport.mtu_discovery_config(None);
    let mut ack_cfg = quinn::AckFrequencyConfig::default();
    ack_cfg.ack_eliciting_threshold(quinn::VarInt::from_u32(8));
    ack_cfg.max_ack_delay(Some(Duration::from_millis(80)));
    transport.ack_frequency_config(Some(ack_cfg));
    server_cfg.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(server_cfg, bind_addr)
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic bind: {e}")))?;
    let addr = endpoint
        .local_addr()
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic addr: {e}")))?;

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let ep_clone = endpoint.clone();
    let session_meta: QuicSessionMetaMap = Arc::new(StdMutex::new(HashMap::new()));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                incoming = ep_clone.accept() => {
                    let Some(inc) = incoming else { break; };
                    let eng = engine.clone();
                    let smeta = session_meta.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = inc.await {
                            handle_quic_connection(conn, eng, smeta).await;
                        }
                    });
                }
            }
        }
    });

    Ok(QuicServerHandle {
        addr,
        endpoint,
        shutdown_tx: Some(shutdown_tx),
    })
}

async fn write_frame(
    send: &mut quinn::SendStream,
    msg_type: MsgType,
    stream_op_id: u64,
    payload: Vec<u8>,
    limits: &Limits,
) -> Result<(), WspError> {
    let frame = WireFrame {
        version: WIRE_VERSION,
        msg_type,
        stream_op_id,
        extensions: Vec::new(),
        payload,
    };
    let bytes = frame.encode(limits)?;
    send.write_all(&bytes)
        .await
        .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("quic write: {e}")))
}

async fn write_error_frame(
    send: &mut quinn::SendStream,
    stream_op_id: u64,
    err: &WspError,
    limits: &Limits,
) {
    let msg = ErrorMsg {
        code: err.code,
        message: err.message.clone(),
    };
    if let Ok(payload) = serde_json::to_vec(&msg) {
        let _ = write_frame(send, MsgType::Error, stream_op_id, payload, limits).await;
    }
}

type QuicSessionMetaMap = Arc<StdMutex<HashMap<String, (Vec<String>, NegotiatedCapabilities)>>>;

fn insert_session_meta(
    map: &QuicSessionMetaMap,
    session_id: String,
    scopes: Vec<String>,
    negotiated: NegotiatedCapabilities,
) {
    let mut guard = map.lock().unwrap();
    if guard.len() >= 4096 {
        guard.clear();
    }
    guard.insert(session_id, (scopes, negotiated));
}

async fn handle_quic_connection(
    conn: quinn::Connection,
    engine: WspEngine,
    session_meta: QuicSessionMetaMap,
) {
    let tls_diag = diagnostics_from_quinn("quic-wsp", &conn);
    if tls_diag.alpn == "wsp/1" {
        handle_quic_v1_connection(conn, engine, tls_diag, session_meta).await;
    } else {
        handle_quic_v0_connection(conn, engine, tls_diag).await;
    }
}

async fn handle_quic_v0_connection(
    conn: quinn::Connection,
    engine: WspEngine,
    tls_diag: TlsDiagnostics,
) {
    // First bidirectional stream authenticates the session.
    let Ok((mut auth_send, mut auth_recv)) = conn.accept_bi().await else {
        return;
    };
    let (principal, scopes) = match WireFrame::read_from(&mut auth_recv, &engine.limits).await {
        Ok(Some(frame)) if frame.msg_type == MsgType::Auth => {
            match parse_bounded_json::<AuthReq>(&frame.payload, &engine.limits) {
                Ok(req) => match engine.auth.authenticate_with_scopes(&req.token, None) {
                    Ok((p, epoch, scopes)) => {
                        let resp = AuthOkResp {
                            principal_id: p.principal_id.clone(),
                            tenant_id: p.tenant_id.clone(),
                            auth_epoch: epoch,
                            tls: tls_diag,
                        };
                        let payload = serde_json::to_vec(&resp).unwrap_or_default();
                        let _ = write_frame(
                            &mut auth_send,
                            MsgType::AuthOk,
                            frame.stream_op_id,
                            payload,
                            &engine.limits,
                        )
                        .await;
                        let _ = auth_send.finish();
                        (p, Arc::new(scopes))
                    }
                    Err(e) => {
                        write_error_frame(&mut auth_send, frame.stream_op_id, &e, &engine.limits)
                            .await;
                        let _ = auth_send.finish();
                        return;
                    }
                },
                Err(e) => {
                    write_error_frame(&mut auth_send, frame.stream_op_id, &e, &engine.limits).await;
                    let _ = auth_send.finish();
                    return;
                }
            }
        }
        Ok(Some(frame)) => {
            let e = WspError::new(ErrorCode::Unauthorized, "first stream must be Auth");
            write_error_frame(&mut auth_send, frame.stream_op_id, &e, &engine.limits).await;
            let _ = auth_send.finish();
            return;
        }
        Err(e) => {
            write_error_frame(&mut auth_send, 0, &e, &engine.limits).await;
            let _ = auth_send.finish();
            return;
        }
        Ok(None) => return,
    };

    // Accept subsequent multiplexed bidirectional streams for subscriptions, actions, and AI.
    loop {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            break;
        };
        let eng = engine.clone();
        let p = principal.clone();
        let sc = scopes.clone();
        tokio::spawn(async move {
            let _slot = match eng.acquire_stream_slot(&p.principal_id) {
                Ok(g) => g,
                Err(e) => {
                    write_error_frame(&mut send, 0, &e, &eng.limits).await;
                    let _ = send.finish();
                    return;
                }
            };

            let frame = match WireFrame::read_from(&mut recv, &eng.limits).await {
                Ok(Some(f)) => f,
                Ok(None) => return,
                Err(e) => {
                    write_error_frame(&mut send, 0, &e, &eng.limits).await;
                    let _ = send.finish();
                    return;
                }
            };

            match frame.msg_type {
                MsgType::Subscribe => {
                    let req = match parse_bounded_json::<SubscribeReq>(&frame.payload, &eng.limits)
                    {
                        Ok(r) => r,
                        Err(e) => {
                            write_error_frame(&mut send, frame.stream_op_id, &e, &eng.limits).await;
                            let _ = send.finish();
                            return;
                        }
                    };
                    let req_scope = match req.resource {
                        ResourceKind::Quotes => "quotes:read",
                        ResourceKind::Positions => "positions:read",
                    };
                    if let Err(e) = WspEngine::check_scope(&sc, req_scope) {
                        write_error_frame(&mut send, frame.stream_op_id, &e, &eng.limits).await;
                        let _ = send.finish();
                        return;
                    }
                    let sub = match eng.subscribe_or_resume(&p, &req) {
                        Ok(s) => s,
                        Err(e) => {
                            write_error_frame(&mut send, frame.stream_op_id, &e, &eng.limits).await;
                            let _ = send.finish();
                            return;
                        }
                    };
                    loop {
                        match sub.queue.next_admitted().await {
                            Ok(Some(ev)) => {
                                let (mtype, _, payload) = encode_stream_event(&ev);
                                if write_frame(
                                    &mut send,
                                    mtype,
                                    frame.stream_op_id,
                                    payload,
                                    &eng.limits,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                write_error_frame(&mut send, frame.stream_op_id, &e, &eng.limits)
                                    .await;
                                let _ = send.finish();
                                break;
                            }
                        }
                    }
                }
                MsgType::Invoke => {
                    let res = WspEngine::check_scope(&sc, "actions:write")
                        .and_then(|_| parse_bounded_json::<InvokeReq>(&frame.payload, &eng.limits))
                        .and_then(|req| eng.invoke_action(&p, &req));
                    match res {
                        Ok(rec) => {
                            let payload = serde_json::to_vec(&rec).unwrap_or_default();
                            let _ = write_frame(
                                &mut send,
                                MsgType::ActionStatus,
                                frame.stream_op_id,
                                payload,
                                &eng.limits,
                            )
                            .await;
                        }
                        Err(e) => {
                            write_error_frame(&mut send, frame.stream_op_id, &e, &eng.limits).await;
                        }
                    }
                    let _ = send.finish();
                }
                MsgType::ActionStatus => {
                    let res = WspEngine::check_scope(&sc, "actions:write")
                        .and_then(|_| {
                            parse_bounded_json::<ActionStatusQuery>(&frame.payload, &eng.limits)
                        })
                        .and_then(|q| eng.query_action_status(&p, &q.operation_id));
                    match res {
                        Ok(rec) => {
                            let payload = serde_json::to_vec(&rec).unwrap_or_default();
                            let _ = write_frame(
                                &mut send,
                                MsgType::ActionStatus,
                                frame.stream_op_id,
                                payload,
                                &eng.limits,
                            )
                            .await;
                        }
                        Err(e) => {
                            write_error_frame(&mut send, frame.stream_op_id, &e, &eng.limits).await;
                        }
                    }
                    let _ = send.finish();
                }
                MsgType::AiContextOp => {
                    let res = WspEngine::check_scope(&sc, "ai:invoke")
                        .and_then(|_| {
                            parse_bounded_json::<AiContextOpReq>(&frame.payload, &eng.limits)
                        })
                        .and_then(|req| eng.ai_context_op(&p, &req));
                    match res {
                        Ok(rev) => {
                            let payload = serde_json::to_vec(&rev).unwrap_or_default();
                            let _ = write_frame(
                                &mut send,
                                MsgType::AiContextOp,
                                frame.stream_op_id,
                                payload,
                                &eng.limits,
                            )
                            .await;
                        }
                        Err(e) => {
                            write_error_frame(&mut send, frame.stream_op_id, &e, &eng.limits).await;
                        }
                    }
                    let _ = send.finish();
                }
                MsgType::AiInvoke => {
                    let res = WspEngine::check_scope(&sc, "ai:invoke")
                        .and_then(|_| parse_bounded_json::<AiInvokeReq>(&frame.payload, &eng.limits))
                        .and_then(|req| eng.ai_invoke(&p, &req));
                    match res {
                        Ok(events) => {
                            for ev in events {
                                let payload = serde_json::to_vec(&ev).unwrap_or_default();
                                if write_frame(
                                    &mut send,
                                    MsgType::AiEvent,
                                    frame.stream_op_id,
                                    payload,
                                    &eng.limits,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            write_error_frame(&mut send, frame.stream_op_id, &e, &eng.limits).await;
                        }
                    }
                    let _ = send.finish();
                }
                MsgType::AiCancel => {
                    let res = WspEngine::check_scope(&sc, "ai:invoke")
                        .and_then(|_| parse_bounded_json::<AiCancelReq>(&frame.payload, &eng.limits))
                        .and_then(|req| eng.ai_cancel(&p, &req.invocation_id));
                    match res {
                        Ok(events) => {
                            for ev in events {
                                let payload = serde_json::to_vec(&ev).unwrap_or_default();
                                if write_frame(
                                    &mut send,
                                    MsgType::AiEvent,
                                    frame.stream_op_id,
                                    payload,
                                    &eng.limits,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            write_error_frame(&mut send, frame.stream_op_id, &e, &eng.limits).await;
                        }
                    }
                    let _ = send.finish();
                }
                other => {
                    let e = WspError::new(
                        ErrorCode::InvalidFrame,
                        format!("unexpected msg_type {other:?}"),
                    );
                    write_error_frame(&mut send, frame.stream_op_id, &e, &eng.limits).await;
                    let _ = send.finish();
                }
            }
        });
    }
}

// ============================================================================
// wsp/1 (WIRE_VERSION_V1 = 0x02) Server Implementation
// ============================================================================

#[derive(Clone)]
struct QuicV1Session {
    principal: Principal,
    scopes: Vec<String>,
    negotiated: NegotiatedCapabilities,
    s2c_mac: Option<FrameMacContext>,
    c2s_mac: Option<FrameMacContext>,
}

#[derive(Clone)]
enum QuicV1AuthState {
    Pending,
    Ready(Arc<QuicV1Session>),
    Failed(WspError),
}

struct PreauthGuard(Arc<AtomicUsize>);
impl Drop for PreauthGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn write_v1_error_and_finish(
    send: &mut quinn::SendStream,
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    err: &WspError,
    mac_ctx: Option<&FrameMacContext>,
) {
    if codec.flags.stream_isolation {
        let _ = send.set_priority(TrafficClass::Control.priority());
    }
    if let Ok(bytes) = encode_error_v1(codec, stream_op_id, err, mac_ctx) {
        let _ = send.write_all(&bytes).await;
    }
    let _ = send.finish();
}

async fn handle_quic_v1_connection(
    conn: quinn::Connection,
    engine: WspEngine,
    tls_diag: TlsDiagnostics,
    session_meta: QuicSessionMetaMap,
) {
    let (auth_tx, auth_rx) = watch::channel(QuicV1AuthState::Pending);
    let preauth_active = Arc::new(AtomicUsize::new(0));

    loop {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            break;
        };

        let cur_auth = auth_rx.borrow().clone();
        let accepted_preauth = matches!(cur_auth, QuicV1AuthState::Pending);
        let post_auth_sess_outer = match cur_auth {
            QuicV1AuthState::Ready(ref s) => Some(s.clone()),
            _ => None,
        };
        let preauth_guard = match cur_auth {
            QuicV1AuthState::Failed(_) => {
                let mut tmp_codec =
                    engine.codec_for_session(OptimizationFlags::default());
                write_v1_error_and_finish(
                    &mut send,
                    &mut tmp_codec,
                    0,
                    &WspError::new(ErrorCode::Unauthorized, "session authentication failed"),
                    None,
                )
                .await;
                break;
            }
            QuicV1AuthState::Pending => {
                let prev = preauth_active.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_PREAUTH_STREAMS {
                    preauth_active.fetch_sub(1, Ordering::AcqRel);
                    let mut tmp_codec =
                        engine.codec_for_session(OptimizationFlags::default());
                    write_v1_error_and_finish(
                        &mut send,
                        &mut tmp_codec,
                        0,
                        &WspError::new(
                            ErrorCode::StreamLimitExceeded,
                            format!(
                                "pre-auth streams exceeded max_preauth_streams {MAX_PREAUTH_STREAMS}"
                            ),
                        ),
                        None,
                    )
                    .await;
                    continue;
                }
                Some(PreauthGuard(preauth_active.clone()))
            }
            QuicV1AuthState::Ready(_) => None,
        };

        let eng = engine.clone();
        let conn_c = conn.clone();
        let diag_c = tls_diag.clone();
        let auth_tx_c = auth_tx.clone();
        let mut auth_rx_c = auth_rx.clone();
        let smeta = session_meta.clone();

        tokio::spawn(async move {
            let _guard = preauth_guard;

            let stream_idx = recv.id().index();
            let (raw_bytes_opt, frame) = if accepted_preauth {
                match tokio::time::timeout(
                    Duration::from_millis(PREAUTH_TIMEOUT_MS),
                    read_raw_frame_bytes_opt(&mut recv, &eng.limits),
                )
                .await
                {
                    Ok(Ok(Some(raw_bytes))) => {
                        let f = match WireFrameV1::decode_slice(&raw_bytes, &eng.limits) {
                            Ok(f) => f,
                            Err(e) => {
                                let mut c = eng.codec_for_session(OptimizationFlags::default());
                                write_v1_error_and_finish(&mut send, &mut c, 0, &e, None).await;
                                return;
                            }
                        };
                        (Some(raw_bytes), f)
                    }
                    Ok(Ok(None)) => return,
                    Ok(Err(e)) => {
                        let mut c = eng.codec_for_session(OptimizationFlags::default());
                        write_v1_error_and_finish(&mut send, &mut c, 0, &e, None).await;
                        return;
                    }
                    Err(_) => {
                        let mut c = eng.codec_for_session(OptimizationFlags::default());
                        write_v1_error_and_finish(
                            &mut send,
                            &mut c,
                            0,
                            &WspError::new(ErrorCode::Unauthorized, "pre-auth stream read timeout"),
                            None,
                        )
                        .await;
                        return;
                    }
                }
            } else {
                let s = post_auth_sess_outer.as_ref().unwrap();
                match WireFrameV1::read_from_with_mac(&mut recv, &eng.limits, s.c2s_mac.as_ref())
                    .await
                {
                    Ok(Some(f)) => (None, f),
                    Ok(None) => return,
                    Err(e) => {
                        let mut c = eng.codec_for_session(s.negotiated.to_flags());
                        write_v1_error_and_finish(
                            &mut send,
                            &mut c,
                            0,
                            &e,
                            s.s2c_mac.as_ref(),
                        )
                        .await;
                        return;
                    }
                }
            };

            // Handle initial Auth or SessionResume if stream was accepted pre-auth
            if accepted_preauth {
                if frame.msg_type == MsgType::Auth {
                    let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;
                    let req = match decode_auth_req_v1(is_bin, &frame.payload, &eng.limits) {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = auth_tx_c.send(QuicV1AuthState::Failed(e.clone()));
                            let mut c = eng.codec_for_session(OptimizationFlags::default());
                            write_v1_error_and_finish(
                                &mut send,
                                &mut c,
                                frame.stream_op_id,
                                &e,
                                None,
                            )
                            .await;
                            return;
                        }
                    };
                    let (principal, epoch, scopes) =
                        match eng.auth.authenticate_with_scopes(&req.token, None) {
                            Ok(ok) => ok,
                            Err(e) => {
                                let _ = auth_tx_c.send(QuicV1AuthState::Failed(e.clone()));
                                let mut c = eng.codec_for_session(OptimizationFlags::default());
                                write_v1_error_and_finish(
                                    &mut send,
                                    &mut c,
                                    frame.stream_op_id,
                                    &e,
                                    None,
                                )
                                .await;
                                return;
                            }
                        };
                    let negotiated = req
                        .capabilities
                        .unwrap_or_default()
                        .negotiate(&server_v1_policy());
                    let tls_ikm =
                        export_keying_material_quinn(&conn_c, b"wsp1-frame-mac", b"").ok();
                    let (session_id, resume_token, mac_key) = match eng.auth.issue_session(
                        &principal,
                        epoch,
                        tls_ikm.as_ref().map(|k| k.as_slice()),
                        3_600_000,
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = auth_tx_c.send(QuicV1AuthState::Failed(e.clone()));
                            let mut c = eng.codec_for_session(OptimizationFlags::default());
                            write_v1_error_and_finish(
                                &mut send,
                                &mut c,
                                frame.stream_op_id,
                                &e,
                                None,
                            )
                            .await;
                            return;
                        }
                    };
                    let (s2c_mac, c2s_mac) = if negotiated.auth_mac {
                        let (s, c) = build_mac_pair(mac_key, &session_id, epoch, true);
                        (Some(s), Some(c))
                    } else {
                        (None, None)
                    };
                    insert_session_meta(
                        &smeta,
                        session_id.clone(),
                        scopes.clone(),
                        negotiated.clone(),
                    );
                    let sess = Arc::new(QuicV1Session {
                        principal: principal.clone(),
                        scopes,
                        negotiated: negotiated.clone(),
                        s2c_mac,
                        c2s_mac,
                    });
                    let _ = auth_tx_c.send(QuicV1AuthState::Ready(sess));

                    let resp = AuthOkRespV1 {
                        principal_id: principal.principal_id,
                        tenant_id: principal.tenant_id,
                        auth_epoch: epoch,
                        tls: diag_c,
                        session_id,
                        resume_token,
                        negotiated: negotiated.clone(),
                        frame_mac_key_b64: if negotiated.auth_mac && tls_ikm.is_none() {
                            Some(encode_mac_key_b64(&mac_key))
                        } else {
                            None
                        },
                    };
                    let mut c = eng.codec_for_session(negotiated.to_flags());
                    if negotiated.stream_isolation {
                        let _ = send.set_priority(TrafficClass::Control.priority());
                    }
                    if let Ok(bytes) = encode_auth_ok_v1(&mut c, frame.stream_op_id, &resp) {
                        let _ = send.write_all(&bytes).await;
                    }
                    let _ = send.finish();
                    return;
                } else if frame.msg_type == MsgType::SessionResume {
                    let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;
                    let comp_mode = if (frame.flags & FLAG_COMPRESSED) != 0 {
                        CompressionMode::DeflateStream
                    } else {
                        CompressionMode::None
                    };
                    let mut req_codec = eng.codec_for_session(OptimizationFlags {
                        compact_binary_delta: is_bin,
                        compression_mode: comp_mode,
                        stream_isolation: true,
                    });
                    let raw_req = match req_codec.decode_frame_payload(&frame) {
                        Ok(b) => b,
                        Err(e) => {
                            let _ = auth_tx_c.send(QuicV1AuthState::Failed(e.clone()));
                            let mut c = eng.codec_for_session(OptimizationFlags::default());
                            write_v1_error_and_finish(
                                &mut send,
                                &mut c,
                                frame.stream_op_id,
                                &e,
                                None,
                            )
                            .await;
                            return;
                        }
                    };
                    let req = match decode_session_resume_v1(is_bin, &raw_req, &eng.limits) {
                        Ok(r) => r,
                        Err(e) => {
                            let _ = auth_tx_c.send(QuicV1AuthState::Failed(e.clone()));
                            let mut c = eng.codec_for_session(OptimizationFlags::default());
                            write_v1_error_and_finish(
                                &mut send,
                                &mut c,
                                frame.stream_op_id,
                                &e,
                                None,
                            )
                            .await;
                            return;
                        }
                    };

                    let prior_meta = smeta.lock().unwrap().get(&req.session_id).cloned();
                    let negotiated = match prior_meta.as_ref() {
                        Some((_, caps)) => caps.clone(),
                        None => Capabilities::from_flags(
                            OptimizationFlags {
                                compact_binary_delta: is_bin,
                                compression_mode: comp_mode,
                                stream_isolation: true,
                            },
                            false,
                            true,
                        ),
                    };

                    let resume_res = if let Some(ref tok) = req.token {
                        eng.auth
                            .authenticate_with_scopes(tok, None)
                            .and_then(|(principal, epoch, scopes)| {
                                for cur in &req.cursors {
                                    let req_scope = match cur.resource {
                                        ResourceKind::Quotes => "quotes:read",
                                        ResourceKind::Positions => "positions:read",
                                    };
                                    WspEngine::check_scope(&scopes, req_scope)?;
                                }
                                let mut subs = Vec::with_capacity(req.cursors.len());
                                for cur in &req.cursors {
                                    let sreq = SubscribeReq {
                                        resource: cur.resource.clone(),
                                        since_revision: Some(cur.since_revision),
                                        epoch: Some(cur.epoch.clone()),
                                    };
                                    subs.push(eng.subscribe_with_options(
                                        &principal,
                                        &sreq,
                                        negotiated.to_flags(),
                                    )?);
                                }
                                Ok((principal, epoch, scopes, subs))
                            })
                    } else {
                        let scopes = prior_meta
                            .as_ref()
                            .map(|(s, _)| s.clone())
                            .unwrap_or_else(|| vec!["*".to_string()]);
                        let mut scope_ok = Ok(());
                        for cur in &req.cursors {
                            let req_scope = match cur.resource {
                                ResourceKind::Quotes => "quotes:read",
                                ResourceKind::Positions => "positions:read",
                            };
                            if let Err(e) = WspEngine::check_scope(&scopes, req_scope) {
                                scope_ok = Err(e);
                                break;
                            }
                        }
                        scope_ok.and_then(|_| {
                            eng.session_resume(&req, negotiated.to_flags())
                                .map(|(principal, epoch, _mac_opt, subs)| {
                                    (principal, epoch, scopes, subs)
                                })
                        })
                    };
                    match resume_res {
                        Ok((principal, epoch, scopes, subs)) => {
                            let mut _slots = Vec::with_capacity(subs.len());
                            for _ in 0..subs.len() {
                                match eng.acquire_stream_slot(&principal.principal_id) {
                                    Ok(g) => _slots.push(g),
                                    Err(e) => {
                                        let _ = auth_tx_c.send(QuicV1AuthState::Failed(e.clone()));
                                        let mut c = eng.codec_for_session(negotiated.to_flags());
                                        write_v1_error_and_finish(
                                            &mut send,
                                            &mut c,
                                            frame.stream_op_id,
                                            &e,
                                            None,
                                        )
                                        .await;
                                        return;
                                    }
                                }
                            }
                            let tls_ikm =
                                export_keying_material_quinn(&conn_c, b"wsp1-frame-mac", b"").ok();
                            let (session_id, resume_token, mac_key) = match eng.auth.issue_session(
                                &principal,
                                epoch,
                                tls_ikm.as_ref().map(|k| k.as_slice()),
                                3_600_000,
                            ) {
                                Ok(s) => s,
                                Err(e) => {
                                    let _ = auth_tx_c.send(QuicV1AuthState::Failed(e.clone()));
                                    let mut c = eng.codec_for_session(negotiated.to_flags());
                                    write_v1_error_and_finish(
                                        &mut send,
                                        &mut c,
                                        frame.stream_op_id,
                                        &e,
                                        None,
                                    )
                                    .await;
                                    return;
                                }
                            };
                            let (s2c_mac, c2s_mac) = if negotiated.auth_mac {
                                let (s, c) = build_mac_pair(mac_key, &session_id, epoch, true);
                                (Some(s), Some(c))
                            } else {
                                (None, None)
                            };
                            insert_session_meta(
                                &smeta,
                                session_id.clone(),
                                scopes.clone(),
                                negotiated.clone(),
                            );
                            let sess = Arc::new(QuicV1Session {
                                principal: principal.clone(),
                                scopes,
                                negotiated: negotiated.clone(),
                                s2c_mac: s2c_mac.clone(),
                                c2s_mac,
                            });
                            let _ = auth_tx_c.send(QuicV1AuthState::Ready(sess.clone()));

                            let resp = AuthOkRespV1 {
                                principal_id: principal.principal_id,
                                tenant_id: principal.tenant_id,
                                auth_epoch: epoch,
                                tls: diag_c,
                                session_id,
                                resume_token,
                                negotiated: negotiated.clone(),
                                frame_mac_key_b64: if negotiated.auth_mac && tls_ikm.is_none() {
                                    Some(encode_mac_key_b64(&mac_key))
                                } else {
                                    None
                                },
                            };
                            let mut c = eng.codec_for_session(negotiated.to_flags());
                            if negotiated.stream_isolation {
                                let _ = send.set_priority(TrafficClass::Control.priority());
                            }
                            if let Ok(bytes) = encode_auth_ok_v1(&mut c, frame.stream_op_id, &resp)
                            {
                                let _ = send.write_all(&bytes).await;
                            }
                            if subs.is_empty() {
                                let _ = send.finish();
                                return;
                            }
                            let (mux_tx, mut mux_rx) =
                                tokio::sync::mpsc::channel::<Result<OutboundItem, WspError>>(64);
                            let mut pumps = Vec::new();
                            for sub in subs {
                                let tx = mux_tx.clone();
                                pumps.push(tokio::spawn(async move {
                                    let _keep = sub;
                                    let mut assembling_snapshot = false;
                                    let mut deferred_patches: Vec<StreamEvent> = Vec::new();
                                    loop {
                                        match _keep.queue.next_admitted().await {
                                            Ok(Some(item)) => {
                                                match &item {
                                                    OutboundItem::Stream(StreamEvent::Patch(_))
                                                        if assembling_snapshot
                                                            || _keep.queue.lane_counts().2 > 0 =>
                                                    {
                                                        if let OutboundItem::Stream(ev) = item {
                                                            deferred_patches.push(ev);
                                                        }
                                                        continue;
                                                    }
                                                    OutboundItem::Stream(StreamEvent::Reset(_)) => {
                                                        assembling_snapshot = false;
                                                        deferred_patches.clear();
                                                    }
                                                    OutboundItem::SnapshotChunk(c) => {
                                                        assembling_snapshot =
                                                            c.chunk_index + 1 < c.total_chunks;
                                                    }
                                                    OutboundItem::Stream(
                                                        StreamEvent::Snapshot(_),
                                                    ) => {
                                                        assembling_snapshot = false;
                                                    }
                                                    _ => {}
                                                }
                                                let is_bulk =
                                                    item.traffic_class() == TrafficClass::Bulk;
                                                if tx.send(Ok(item)).await.is_err() {
                                                    break;
                                                }
                                                if is_bulk {
                                                    tokio::task::yield_now().await;
                                                }
                                                if !assembling_snapshot
                                                    && _keep.queue.lane_counts().2 == 0
                                                    && !deferred_patches.is_empty()
                                                {
                                                    for ev in deferred_patches.drain(..) {
                                                        if tx
                                                            .send(Ok(OutboundItem::Stream(ev)))
                                                            .await
                                                            .is_err()
                                                        {
                                                            return;
                                                        }
                                                    }
                                                }
                                            }
                                            Ok(None) => break,
                                            Err(e) => {
                                                let _ = tx.send(Err(e)).await;
                                                break;
                                            }
                                        }
                                    }
                                }));
                            }
                            drop(mux_tx);
                            while let Some(res) = mux_rx.recv().await {
                                match res {
                                    Ok(item) => {
                                        if negotiated.stream_isolation {
                                            let _ = send.set_priority(item.traffic_class().priority());
                                        }
                                        match encode_outbound_item_v1(
                                            &mut c,
                                            &item,
                                            frame.stream_op_id,
                                            s2c_mac.as_ref(),
                                        ) {
                                            Ok(bytes) => {
                                                if send.write_all(&bytes).await.is_err() {
                                                    break;
                                                }
                                            }
                                            Err(e) => {
                                                write_v1_error_and_finish(
                                                    &mut send,
                                                    &mut c,
                                                    frame.stream_op_id,
                                                    &e,
                                                    s2c_mac.as_ref(),
                                                )
                                                .await;
                                                break;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        write_v1_error_and_finish(
                                            &mut send,
                                            &mut c,
                                            frame.stream_op_id,
                                            &e,
                                            s2c_mac.as_ref(),
                                        )
                                        .await;
                                        break;
                                    }
                                }
                            }
                            for p in pumps {
                                p.abort();
                            }
                            return;
                        }
                        Err(e) => {
                            let _ = auth_tx_c.send(QuicV1AuthState::Failed(e.clone()));
                            let mut c = eng.codec_for_session(negotiated.to_flags());
                            write_v1_error_and_finish(
                                &mut send,
                                &mut c,
                                frame.stream_op_id,
                                &e,
                                None,
                            )
                            .await;
                            return;
                        }
                    }
                } else if !matches!(frame.msg_type, MsgType::Subscribe | MsgType::Heartbeat) {
                    // Strictly reject pre-auth Invoke / ActionStatus / AI operations!
                    let mut c = eng.codec_for_session(OptimizationFlags::default());
                    write_v1_error_and_finish(
                        &mut send,
                        &mut c,
                        frame.stream_op_id,
                        &WspError::new(
                            ErrorCode::Unauthorized,
                            format!(
                                "pre-auth {:?} rejected; authenticate before invoking",
                                frame.msg_type
                            ),
                        ),
                        None,
                    )
                    .await;
                    return;
                }
            }

            // Wait for Auth completion if this was a pipelined pre-auth Subscribe/Heartbeat
            let sess = if let Some(s) = post_auth_sess_outer {
                s
            } else {
                let wait_res = tokio::time::timeout(
                    Duration::from_millis(PREAUTH_TIMEOUT_MS),
                    async {
                        loop {
                            let state = auth_rx_c.borrow().clone();
                            match state {
                                QuicV1AuthState::Ready(s) => return Ok(s),
                                QuicV1AuthState::Failed(e) => return Err(e),
                                QuicV1AuthState::Pending => {
                                    if auth_rx_c.changed().await.is_err() {
                                        return Err(WspError::new(
                                            ErrorCode::Unauthorized,
                                            "auth channel closed",
                                        ));
                                    }
                                }
                            }
                        }
                    },
                )
                .await;

                match wait_res {
                    Ok(Ok(s)) => {
                        if frame.msg_type == MsgType::Subscribe
                            && !s.negotiated.fast_resume_pipelining
                        {
                            let mut c = eng.codec_for_session(s.negotiated.to_flags());
                            write_v1_error_and_finish(
                                &mut send,
                                &mut c,
                                frame.stream_op_id,
                                &WspError::new(
                                    ErrorCode::Unauthorized,
                                    "pipelined pre-auth subscribe rejected when fast_resume_pipelining=false",
                                ),
                                s.s2c_mac.as_ref(),
                            )
                            .await;
                            return;
                        }
                        s
                    }
                    Ok(Err(e)) => {
                        let mut c = eng.codec_for_session(OptimizationFlags::default());
                        write_v1_error_and_finish(
                            &mut send,
                            &mut c,
                            frame.stream_op_id,
                            &e,
                            None,
                        )
                        .await;
                        return;
                    }
                    Err(_) => {
                        let mut c = eng.codec_for_session(OptimizationFlags::default());
                        write_v1_error_and_finish(
                            &mut send,
                            &mut c,
                            frame.stream_op_id,
                            &WspError::new(
                                ErrorCode::Unauthorized,
                                "pre-auth stream timed out waiting for Auth",
                            ),
                            None,
                        )
                        .await;
                        return;
                    }
                }
            };

            if accepted_preauth {
                if let Some(ref mac) = sess.c2s_mac {
                    let allow_1rtt_preauth = sess.negotiated.fast_resume_pipelining
                        && matches!(frame.msg_type, MsgType::Subscribe | MsgType::Heartbeat)
                        && (frame.flags & FLAG_AUTHENTICATED_MAC) == 0
                        && (stream_idx as usize) <= MAX_PREAUTH_STREAMS;
                    if !allow_1rtt_preauth {
                        let raw_bytes = raw_bytes_opt.as_deref().unwrap_or(&[]);
                        if let Err(e) =
                            WireFrameV1::decode_slice_with_mac(raw_bytes, &eng.limits, Some(mac))
                        {
                            let mut c = eng.codec_for_session(sess.negotiated.to_flags());
                            write_v1_error_and_finish(
                                &mut send,
                                &mut c,
                                frame.stream_op_id,
                                &e,
                                sess.s2c_mac.as_ref(),
                            )
                            .await;
                            return;
                        }
                    }
                }
            }

            handle_quic_v1_authed_stream(eng, sess, frame, send, recv).await;
        });
    }
}

async fn handle_quic_v1_authed_stream(
    eng: WspEngine,
    sess: Arc<QuicV1Session>,
    first_frame: WireFrameV1,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    let opts = sess.negotiated.to_flags();
    let mut codec = eng.codec_for_session(opts);
    let p = &sess.principal;
    let s2c_mac = sess.s2c_mac.as_ref();

    let _slot = match eng.acquire_stream_slot(&p.principal_id) {
        Ok(g) => g,
        Err(e) => {
            write_v1_error_and_finish(&mut send, &mut codec, first_frame.stream_op_id, &e, s2c_mac)
                .await;
            return;
        }
    };

    let mut current_frame = Some(first_frame);
    while let Some(frame) = current_frame.take() {
        let raw_payload = match codec.decode_frame_payload(&frame) {
            Ok(b) => b,
            Err(e) => {
                write_v1_error_and_finish(&mut send, &mut codec, frame.stream_op_id, &e, s2c_mac)
                    .await;
                return;
            }
        };
        let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;

        match frame.msg_type {
            MsgType::Subscribe => {
                let req = match decode_subscribe_v1(is_bin, &raw_payload, &eng.limits) {
                    Ok(r) => r,
                    Err(e) => {
                        write_v1_error_and_finish(
                            &mut send,
                            &mut codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                };
                let req_scope = match req.resource {
                    ResourceKind::Quotes => "quotes:read",
                    ResourceKind::Positions => "positions:read",
                };
                if let Err(e) = WspEngine::check_scope(&sess.scopes, req_scope) {
                    write_v1_error_and_finish(
                        &mut send,
                        &mut codec,
                        frame.stream_op_id,
                        &e,
                        s2c_mac,
                    )
                    .await;
                    return;
                }
                let sub = match eng.subscribe_with_options(p, &req, opts) {
                    Ok(s) => s,
                    Err(e) => {
                        write_v1_error_and_finish(
                            &mut send,
                            &mut codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                };

                let mut assembling_snapshot = false;
                let mut deferred_patches: Vec<StreamEvent> = Vec::new();

                loop {
                    match sub.queue.next_admitted().await {
                        Ok(Some(item)) => {
                            match &item {
                                OutboundItem::Stream(StreamEvent::Patch(_))
                                    if assembling_snapshot || sub.queue.lane_counts().2 > 0 =>
                                {
                                    if let OutboundItem::Stream(ev) = item {
                                        deferred_patches.push(ev);
                                    }
                                    continue;
                                }
                                OutboundItem::Stream(StreamEvent::Reset(_)) => {
                                    assembling_snapshot = false;
                                    deferred_patches.clear();
                                    if opts.stream_isolation {
                                        let _ = send.set_priority(TrafficClass::Control.priority());
                                    }
                                }
                                OutboundItem::SnapshotChunk(c) => {
                                    assembling_snapshot = c.chunk_index + 1 < c.total_chunks;
                                    if opts.stream_isolation {
                                        let _ = send.set_priority(TrafficClass::Bulk.priority());
                                    }
                                }
                                OutboundItem::Stream(StreamEvent::Snapshot(_)) => {
                                    assembling_snapshot = false;
                                    if opts.stream_isolation {
                                        let _ = send.set_priority(TrafficClass::Bulk.priority());
                                    }
                                }
                                _ => {
                                    if opts.stream_isolation {
                                        let _ =
                                            send.set_priority(TrafficClass::Interactive.priority());
                                    }
                                }
                            }

                            let bytes = match encode_outbound_item_v1(
                                &mut codec,
                                &item,
                                frame.stream_op_id,
                                s2c_mac,
                            ) {
                                Ok(b) => b,
                                Err(e) => {
                                    write_v1_error_and_finish(
                                        &mut send,
                                        &mut codec,
                                        frame.stream_op_id,
                                        &e,
                                        s2c_mac,
                                    )
                                    .await;
                                    return;
                                }
                            };
                            if send.write_all(&bytes).await.is_err() {
                                return;
                            }

                            if !assembling_snapshot
                                && sub.queue.lane_counts().2 == 0
                                && !deferred_patches.is_empty()
                            {
                                if opts.stream_isolation {
                                    let _ = send.set_priority(TrafficClass::Interactive.priority());
                                }
                                for ev in deferred_patches.drain(..) {
                                    match codec.encode_stream_event_v1(
                                        &ev,
                                        frame.stream_op_id,
                                        s2c_mac,
                                    ) {
                                        Ok(pb) => {
                                            if send.write_all(&pb).await.is_err() {
                                                return;
                                            }
                                        }
                                        Err(e) => {
                                            write_v1_error_and_finish(
                                                &mut send,
                                                &mut codec,
                                                frame.stream_op_id,
                                                &e,
                                                s2c_mac,
                                            )
                                            .await;
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            write_v1_error_and_finish(
                                &mut send,
                                &mut codec,
                                frame.stream_op_id,
                                &e,
                                s2c_mac,
                            )
                            .await;
                            return;
                        }
                    }
                }
                return;
            }
            MsgType::Invoke => {
                if opts.stream_isolation {
                    let _ = send.set_priority(TrafficClass::Interactive.priority());
                }
                let res = WspEngine::check_scope(&sess.scopes, "actions:write")
                    .and_then(|_| decode_invoke_v1(is_bin, &raw_payload, &eng.limits))
                    .and_then(|req| eng.invoke_action(p, &req));
                match res {
                    Ok(rec) => {
                        match encode_action_record_v1(&mut codec, frame.stream_op_id, &rec, s2c_mac)
                        {
                            Ok(bytes) => {
                                let _ = send.write_all(&bytes).await;
                            }
                            Err(e) => {
                                write_v1_error_and_finish(
                                    &mut send,
                                    &mut codec,
                                    frame.stream_op_id,
                                    &e,
                                    s2c_mac,
                                )
                                .await;
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        write_v1_error_and_finish(
                            &mut send,
                            &mut codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                }
                let _ = send.finish();
                return;
            }
            MsgType::ActionStatus => {
                if opts.stream_isolation {
                    let _ = send.set_priority(TrafficClass::Interactive.priority());
                }
                let res = WspEngine::check_scope(&sess.scopes, "actions:write")
                    .and_then(|_| decode_action_status_query_v1(is_bin, &raw_payload, &eng.limits))
                    .and_then(|q| eng.query_action_status(p, &q.operation_id));
                match res {
                    Ok(rec) => {
                        if let Ok(bytes) =
                            encode_action_record_v1(&mut codec, frame.stream_op_id, &rec, s2c_mac)
                        {
                            let _ = send.write_all(&bytes).await;
                        }
                    }
                    Err(e) => {
                        write_v1_error_and_finish(
                            &mut send,
                            &mut codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                }
                let _ = send.finish();
                return;
            }
            MsgType::AiContextOp => {
                if opts.stream_isolation {
                    let prio = if raw_payload.len() > SNAPSHOT_CHUNK_MAX_BYTES {
                        TrafficClass::Bulk.priority()
                    } else {
                        TrafficClass::Interactive.priority()
                    };
                    let _ = send.set_priority(prio);
                }
                let res = WspEngine::check_scope(&sess.scopes, "ai:invoke")
                    .and_then(|_| decode_ai_context_req_v1(is_bin, &raw_payload, &eng.limits))
                    .and_then(|req| eng.ai_context_op(p, &req));
                match res {
                    Ok(rev) => {
                        if let Ok(bytes) =
                            encode_ai_context_rev_v1(&mut codec, frame.stream_op_id, &rev, s2c_mac)
                        {
                            let _ = send.write_all(&bytes).await;
                        }
                    }
                    Err(e) => {
                        write_v1_error_and_finish(
                            &mut send,
                            &mut codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                }
                let _ = send.finish();
                return;
            }
            MsgType::AiInvoke => {
                if opts.stream_isolation {
                    let _ = send.set_priority(TrafficClass::Interactive.priority());
                }
                let res = WspEngine::check_scope(&sess.scopes, "ai:invoke")
                    .and_then(|_| decode_ai_invoke_v1(is_bin, &raw_payload, &eng.limits))
                    .and_then(|req| eng.ai_invoke(p, &req));
                match res {
                    Ok(events) => {
                        for ev in events {
                            if let Ok(bytes) =
                                encode_ai_event_v1(&mut codec, frame.stream_op_id, &ev, s2c_mac)
                            {
                                if send.write_all(&bytes).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        write_v1_error_and_finish(
                            &mut send,
                            &mut codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                }
                let _ = send.finish();
                return;
            }
            MsgType::AiCancel => {
                if opts.stream_isolation {
                    let _ = send.set_priority(TrafficClass::Control.priority());
                }
                let res = WspEngine::check_scope(&sess.scopes, "ai:invoke")
                    .and_then(|_| decode_ai_cancel_v1(is_bin, &raw_payload, &eng.limits))
                    .and_then(|req| eng.ai_cancel(p, &req.invocation_id));
                match res {
                    Ok(events) => {
                        for ev in events {
                            if let Ok(bytes) =
                                encode_ai_event_v1(&mut codec, frame.stream_op_id, &ev, s2c_mac)
                            {
                                if send.write_all(&bytes).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        write_v1_error_and_finish(
                            &mut send,
                            &mut codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                }
                let _ = send.finish();
                return;
            }
            MsgType::Heartbeat => {
                if opts.stream_isolation {
                    let _ = send.set_priority(TrafficClass::Control.priority());
                }
                match decode_heartbeat_v1(is_bin, &raw_payload, &eng.limits) {
                    Ok(hb) => {
                        let pong = HeartbeatMsg {
                            seq: hb.seq,
                            sent_ms: hb.sent_ms,
                            is_pong: true,
                            cursor_digest: hb.cursor_digest,
                        };
                        if let Ok(bytes) =
                            encode_heartbeat_v1(&mut codec, frame.stream_op_id, &pong, s2c_mac)
                        {
                            let _ = send.write_all(&bytes).await;
                        }
                    }
                    Err(e) => {
                        write_v1_error_and_finish(
                            &mut send,
                            &mut codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                }
                // Allow pipelined/repeated frames on a heartbeat stream or clean EOF
                match WireFrameV1::read_from_with_mac(&mut recv, &eng.limits, sess.c2s_mac.as_ref())
                    .await
                {
                    Ok(Some(next)) => current_frame = Some(next),
                    Ok(None) => {
                        let _ = send.finish();
                        return;
                    }
                    Err(e) => {
                        write_v1_error_and_finish(
                            &mut send,
                            &mut codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                }
            }
            MsgType::FlowCredit => {
                match decode_flow_credit_v1(is_bin, &raw_payload, &eng.limits) {
                    Ok(fc) => {
                        if opts.stream_isolation {
                            let _ = send.set_priority(fc.priority);
                        }
                    }
                    Err(e) => {
                        write_v1_error_and_finish(
                            &mut send,
                            &mut codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                }
                let _ = send.finish();
                return;
            }
            MsgType::CursorAck => {
                if let Err(e) = decode_cursor_ack_v1(is_bin, &raw_payload, &eng.limits) {
                    write_v1_error_and_finish(
                        &mut send,
                        &mut codec,
                        frame.stream_op_id,
                        &e,
                        s2c_mac,
                    )
                    .await;
                    return;
                }
                let _ = send.finish();
                return;
            }
            MsgType::Unsubscribe => {
                let _ = decode_unsubscribe_v1(is_bin, &raw_payload, &eng.limits);
                let _ = send.finish();
                return;
            }
            other => {
                let e = WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected v1 msg_type {other:?}"),
                );
                write_v1_error_and_finish(&mut send, &mut codec, frame.stream_op_id, &e, s2c_mac)
                    .await;
                return;
            }
        }
    }
}

// ============================================================================
// Matched Native QUIC WSP Client (`wsp-lab/0` & `wsp/1`)
// ============================================================================

#[derive(Clone)]
pub struct QuicClientV1State {
    pub auth_ok_v1: AuthOkRespV1,
    pub negotiated: NegotiatedCapabilities,
    pub c2s_mac: Option<FrameMacContext>,
    pub s2c_mac: Option<FrameMacContext>,
}

pub struct QuicWspClient {
    pub endpoint: quinn::Endpoint,
    pub conn: quinn::Connection,
    pub auth_ok: AuthOkResp,
    pub limits: Limits,
    pub v1: Option<Arc<QuicClientV1State>>,
    next_op_id: AtomicU64,
}

pub struct QuicSubStream {
    pub recv: quinn::RecvStream,
    pub limits: Limits,
    v1_codec: Option<CodecStreamState>,
    v1_mac: Option<FrameMacContext>,
    reassemblers: HashMap<ResourceKind, SnapshotReassembler>,
    pending_items: VecDeque<ClientStreamItem>,
}

impl QuicSubStream {
    pub async fn next_item(&mut self) -> Result<Option<ClientStreamItem>, WspError> {
        if let Some(item) = self.pending_items.pop_front() {
            return Ok(Some(item));
        }

        if self.v1_codec.is_none() {
            return match WireFrame::read_from(&mut self.recv, &self.limits).await? {
                None => Ok(None),
                Some(frame) => match frame.msg_type {
                    MsgType::Snapshot => {
                        let s: SnapshotMsg = parse_bounded_json(&frame.payload, &self.limits)?;
                        Ok(Some(ClientStreamItem::Snapshot(s)))
                    }
                    MsgType::Patch => {
                        let p: PatchMsg = parse_bounded_json(&frame.payload, &self.limits)?;
                        Ok(Some(ClientStreamItem::Patch(p)))
                    }
                    MsgType::Reset => {
                        let r: ResetMsg = parse_bounded_json(&frame.payload, &self.limits)?;
                        Ok(Some(ClientStreamItem::Reset(r)))
                    }
                    MsgType::Error => {
                        let e: ErrorMsg = parse_bounded_json(&frame.payload, &self.limits)?;
                        Ok(Some(ClientStreamItem::Error(e)))
                    }
                    other => Err(WspError::new(
                        ErrorCode::InvalidFrame,
                        format!("unexpected stream frame {other:?}"),
                    )),
                },
            };
        }

        loop {
            let mac_ref = self.v1_mac.as_ref();
            let Some(frame) =
                WireFrameV1::read_from_with_mac(&mut self.recv, &self.limits, mac_ref).await?
            else {
                return Ok(None);
            };
            let codec = self.v1_codec.as_mut().unwrap();
            let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;

            match frame.msg_type {
                MsgType::Snapshot | MsgType::Patch | MsgType::Reset => {
                    match codec.decode_stream_event_v1(&frame)? {
                        StreamEvent::Snapshot(s) => {
                            let ready = self
                                .reassemblers
                                .entry(s.resource.clone())
                                .or_default()
                                .complete_snapshot(&s);
                            for rp in ready {
                                self.pending_items.push_back(ClientStreamItem::Patch(rp));
                            }
                            return Ok(Some(ClientStreamItem::Snapshot(s)));
                        }
                        StreamEvent::Patch(p) => {
                            if let Some(ready) = self
                                .reassemblers
                                .entry(p.resource.clone())
                                .or_default()
                                .push_patch(p)
                            {
                                return Ok(Some(ClientStreamItem::Patch(ready)));
                            }
                        }
                        StreamEvent::Reset(r) => {
                            self.reassemblers
                                .entry(r.resource.clone())
                                .or_default()
                                .mark_awaiting_snapshot();
                            return Ok(Some(ClientStreamItem::Reset(r)));
                        }
                    }
                }
                MsgType::SnapshotChunk => {
                    let raw = codec.decode_frame_payload(&frame)?;
                    let chunk = decode_snapshot_chunk_v1(is_bin, &raw, &self.limits)?;
                    codec
                        .recv_deltas
                        .seed_from_snapshot(&chunk.resource, &chunk.records);
                    if let Some((snap, ready_patches)) = self
                        .reassemblers
                        .entry(chunk.resource.clone())
                        .or_default()
                        .push_chunk(chunk)?
                    {
                        for rp in ready_patches {
                            self.pending_items.push_back(ClientStreamItem::Patch(rp));
                        }
                        return Ok(Some(ClientStreamItem::Snapshot(snap)));
                    }
                }
                MsgType::Error => {
                    let raw = codec.decode_frame_payload(&frame)?;
                    let e = decode_error_v1(is_bin, &raw, &self.limits)?;
                    return Ok(Some(ClientStreamItem::Error(e)));
                }
                MsgType::AuthOk => {
                    // On SessionResume stream, server sends AuthOk first before cursor items
                    let _ = codec.decode_frame_payload(&frame)?;
                }
                other => {
                    return Err(WspError::new(
                        ErrorCode::InvalidFrame,
                        format!("unexpected v1 stream frame {other:?}"),
                    ))
                }
            }
        }
    }
}

async fn establish_quinn_conn_with_config(
    server_addr: SocketAddr,
    server_name: &str,
    rustls_cfg: Arc<rustls::ClientConfig>,
    connect_timeout: Duration,
) -> Result<(quinn::Endpoint, quinn::Connection), WspError> {
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic client tls: {e}")))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(60).try_into().expect("idle timeout"),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(25)));
    transport.mtu_discovery_config(None);
    let mut ack_cfg = quinn::AckFrequencyConfig::default();
    ack_cfg.ack_eliciting_threshold(quinn::VarInt::from_u32(8));
    ack_cfg.max_ack_delay(Some(Duration::from_millis(80)));
    transport.ack_frequency_config(Some(ack_cfg));
    client_cfg.transport_config(Arc::new(transport));

    let bind_addr: SocketAddr = match (server_addr.is_ipv4(), server_addr.ip().is_loopback()) {
        (true, true) => "127.0.0.1:0".parse().unwrap(),
        (true, false) => "0.0.0.0:0".parse().unwrap(),
        (false, true) => "[::1]:0".parse().unwrap(),
        (false, false) => "[::]:0".parse().unwrap(),
    };
    let mut endpoint = quinn::Endpoint::client(bind_addr)
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic client ep: {e}")))?;
    endpoint.set_default_client_config(client_cfg);

    let connecting = endpoint
        .connect(server_addr, server_name)
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic connect: {e}")))?;

    let conn = match tokio::time::timeout(connect_timeout, connecting).await {
        Ok(Ok(c)) => c,
        Ok(Err(quinn::ConnectionError::TimedOut)) | Err(_) => {
            endpoint.close(0u32.into(), b"udp blocked");
            return Err(WspError::new(
                ErrorCode::TransportUdpBlockedUnsupported,
                "UDP/QUIC handshake timed out; native QUIC WSP is unsupported on UDP-blocked paths (no silent fallback)",
            ));
        }
        Ok(Err(e)) => {
            endpoint.close(0u32.into(), b"connect err");
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("quic handshake failed: {e}"),
            ));
        }
    };
    Ok((endpoint, conn))
}

async fn establish_quinn_conn(
    server_addr: SocketAddr,
    tls: &LabTlsMaterial,
    alpns: Vec<Vec<u8>>,
    connect_timeout: Duration,
) -> Result<(quinn::Endpoint, quinn::Connection), WspError> {
    let rustls_cfg = tls.build_client_config(alpns);
    establish_quinn_conn_with_config(server_addr, "localhost", rustls_cfg, connect_timeout).await
}

fn finalize_v1_mac_pair(
    conn: &quinn::Connection,
    resp: &AuthOkRespV1,
) -> Result<(Option<FrameMacContext>, Option<FrameMacContext>), WspError> {
    if !resp.negotiated.auth_mac {
        return Ok((None, None));
    }
    let key = if let Some(ref b64) = resp.frame_mac_key_b64 {
        decode_mac_key_b64(b64)?
    } else {
        let ikm = export_keying_material_quinn(conn, b"wsp1-frame-mac", b"")?;
        let sid_bytes = hex::decode(&resp.session_id)
            .map_err(|_| WspError::new(ErrorCode::Unauthorized, "invalid session_id hex"))?;
        crate::auth::derive_frame_mac_key(&ikm, &sid_bytes, resp.auth_epoch)
    };
    let (c2s, s2c) = build_mac_pair(key, &resp.session_id, resp.auth_epoch, false);
    Ok((Some(c2s), Some(s2c)))
}

impl QuicWspClient {
    pub async fn connect(
        server_addr: SocketAddr,
        token: &str,
        tls: &LabTlsMaterial,
        limits: Limits,
        connect_timeout: Duration,
    ) -> Result<Self, WspError> {
        let (endpoint, conn) =
            establish_quinn_conn(server_addr, tls, vec![ALPN_WSP_LAB.to_vec()], connect_timeout)
                .await?;

        // Authenticate on first bidirectional stream
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open auth bi: {e}")))?;
        let auth_payload = serde_json::to_vec(&AuthReq {
            token: token.to_string(),
        })
        .unwrap();
        write_frame(&mut send, MsgType::Auth, 1, auth_payload, &limits).await?;
        let _ = send.finish();

        let resp_frame = WireFrame::read_from(&mut recv, &limits)
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::Unauthorized, "eof on auth"))?;
        match resp_frame.msg_type {
            MsgType::AuthOk => {
                let auth_ok: AuthOkResp = parse_bounded_json(&resp_frame.payload, &limits)?;
                Ok(Self {
                    endpoint,
                    conn,
                    auth_ok,
                    limits,
                    v1: None,
                    next_op_id: AtomicU64::new(2),
                })
            }
            MsgType::Error => {
                let err: ErrorMsg = parse_bounded_json(&resp_frame.payload, &limits)?;
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected auth resp {other:?}"),
            )),
        }
    }

    pub async fn connect_v1(
        server_addr: SocketAddr,
        token: &str,
        tls: &LabTlsMaterial,
        limits: Limits,
        connect_timeout: Duration,
        capabilities: Capabilities,
    ) -> Result<Self, WspError> {
        let (client, _) = Self::connect_v1_pipelined(
            server_addr,
            token,
            tls,
            limits,
            connect_timeout,
            capabilities,
            &[],
        )
        .await?;
        Ok(client)
    }

    pub async fn connect_v1_with_client_config(
        server_addr: SocketAddr,
        server_name: &str,
        token: &str,
        rustls_cfg: Arc<rustls::ClientConfig>,
        limits: Limits,
        connect_timeout: Duration,
        capabilities: Capabilities,
    ) -> Result<Self, WspError> {
        let (client, _) = Self::connect_v1_pipelined_with_client_config(
            server_addr,
            server_name,
            token,
            rustls_cfg,
            limits,
            connect_timeout,
            capabilities,
            &[],
        )
        .await?;
        Ok(client)
    }

    /// Connect over `wsp/1` ALPN, sending `Auth` on stream 0 and immediately pipelining any
    /// initial `SubscribeReq`s on streams 1..N in the same 1-RTT flight without waiting for `AuthOk`.
    pub async fn connect_v1_pipelined(
        server_addr: SocketAddr,
        token: &str,
        tls: &LabTlsMaterial,
        limits: Limits,
        connect_timeout: Duration,
        capabilities: Capabilities,
        pipelined_subs: &[SubscribeReq],
    ) -> Result<(Self, Vec<QuicSubStream>), WspError> {
        let rustls_cfg = tls.build_client_config(vec![ALPN_WSP_V1.to_vec()]);
        Self::connect_v1_pipelined_with_client_config(
            server_addr,
            "localhost",
            token,
            rustls_cfg,
            limits,
            connect_timeout,
            capabilities,
            pipelined_subs,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect_v1_pipelined_with_client_config(
        server_addr: SocketAddr,
        server_name: &str,
        token: &str,
        rustls_cfg: Arc<rustls::ClientConfig>,
        limits: Limits,
        connect_timeout: Duration,
        capabilities: Capabilities,
        pipelined_subs: &[SubscribeReq],
    ) -> Result<(Self, Vec<QuicSubStream>), WspError> {
        let (endpoint, conn) = establish_quinn_conn_with_config(
            server_addr,
            server_name,
            rustls_cfg,
            connect_timeout,
        )
        .await?;

        let (mut auth_send, mut auth_recv) = conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open auth bi: {e}")))?;
        if capabilities.stream_isolation {
            let _ = auth_send.set_priority(TrafficClass::Control.priority());
        }
        let mut auth_codec = CodecStreamState::new(capabilities.to_flags(), limits.clone());
        let auth_req = AuthReqV1 {
            token: token.to_string(),
            capabilities: Some(capabilities.clone()),
        };
        let auth_bytes = encode_auth_req_v1(&mut auth_codec, 1, &auth_req, Vec::new())?;

        // Pipeline Subscribe streams immediately before finishing Auth so they travel in the same 1-RTT flight!
        let mut next_op = 2u64;
        let mut sub_recvs = Vec::with_capacity(pipelined_subs.len());
        for sreq in pipelined_subs {
            let op_id = next_op;
            next_op += 1;
            let (mut s_send, s_recv) = conn.open_bi().await.map_err(|e| {
                WspError::new(ErrorCode::InternalError, format!("open pipe sub bi: {e}"))
            })?;
            if capabilities.stream_isolation {
                let _ = s_send.set_priority(TrafficClass::Interactive.priority());
            }
            let mut scodec = CodecStreamState::new(capabilities.to_flags(), limits.clone());
            let sb = encode_subscribe_v1(&mut scodec, op_id, sreq, Vec::new(), None)?;
            s_send.write_all(&sb).await.map_err(|e| {
                WspError::new(ErrorCode::InternalError, format!("write pipe sub: {e}"))
            })?;
            let _ = s_send.finish();
            sub_recvs.push(s_recv);
        }

        auth_send
            .write_all(&auth_bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write auth v1: {e}")))?;
        let _ = auth_send.finish();

        // Now read AuthOk response from stream 0
        let resp_frame = WireFrameV1::read_from(&mut auth_recv, &limits)
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::Unauthorized, "eof on v1 auth"))?;
        let raw_resp = auth_codec.decode_frame_payload(&resp_frame)?;
        let is_bin = (resp_frame.flags & FLAG_BINARY_PAYLOAD) != 0;

        let auth_ok_v1 = match resp_frame.msg_type {
            MsgType::AuthOk => decode_auth_ok_v1(is_bin, &raw_resp, &limits)?,
            MsgType::Error => {
                let err = decode_error_v1(is_bin, &raw_resp, &limits)?;
                return Err(WspError::new(err.code, err.message));
            }
            other => {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected v1 auth resp {other:?}"),
                ))
            }
        };

        let (c2s_mac, s2c_mac) = finalize_v1_mac_pair(&conn, &auth_ok_v1)?;
        let negotiated = auth_ok_v1.negotiated.clone();
        let auth_ok = auth_ok_v1_to_v0(&auth_ok_v1);
        let v1_state = Arc::new(QuicClientV1State {
            auth_ok_v1,
            negotiated: negotiated.clone(),
            c2s_mac,
            s2c_mac: s2c_mac.clone(),
        });

        let mut streams = Vec::with_capacity(sub_recvs.len());
        for recv in sub_recvs {
            streams.push(QuicSubStream {
                recv,
                limits: limits.clone(),
                v1_codec: Some(CodecStreamState::new(negotiated.to_flags(), limits.clone())),
                v1_mac: s2c_mac.clone(),
                reassemblers: HashMap::new(),
                pending_items: VecDeque::new(),
            });
        }

        Ok((
            Self {
                endpoint,
                conn,
                auth_ok,
                limits,
                v1: Some(v1_state),
                next_op_id: AtomicU64::new(next_op),
            },
            streams,
        ))
    }

    pub async fn resume_v1(
        server_addr: SocketAddr,
        resume_req: &SessionResumeReq,
        tls: &LabTlsMaterial,
        limits: Limits,
        connect_timeout: Duration,
        capabilities: Capabilities,
    ) -> Result<(Self, QuicSubStream), WspError> {
        let (endpoint, conn) =
            establish_quinn_conn(server_addr, tls, vec![ALPN_WSP_V1.to_vec()], connect_timeout)
                .await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open resume bi: {e}")))?;
        if capabilities.stream_isolation {
            let _ = send.set_priority(TrafficClass::Control.priority());
        }
        let mut codec = CodecStreamState::new(capabilities.to_flags(), limits.clone());
        let bytes = encode_session_resume_v1(&mut codec, 1, resume_req, None)?;
        send.write_all(&bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write resume: {e}")))?;
        let _ = send.finish();

        let resp_frame = WireFrameV1::read_from(&mut recv, &limits)
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::Unauthorized, "eof on v1 resume"))?;
        let mut auth_resp_codec = CodecStreamState::new(
            OptimizationFlags {
                compact_binary_delta: capabilities.compact_binary_delta,
                compression_mode: CompressionMode::None,
                stream_isolation: capabilities.stream_isolation,
            },
            limits.clone(),
        );
        let raw_resp = auth_resp_codec.decode_frame_payload(&resp_frame)?;
        let is_bin = (resp_frame.flags & FLAG_BINARY_PAYLOAD) != 0;

        let auth_ok_v1 = match resp_frame.msg_type {
            MsgType::AuthOk => decode_auth_ok_v1(is_bin, &raw_resp, &limits)?,
            MsgType::Error => {
                let err = decode_error_v1(is_bin, &raw_resp, &limits)?;
                return Err(WspError::new(err.code, err.message));
            }
            other => {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected v1 resume resp {other:?}"),
                ))
            }
        };

        let (c2s_mac, s2c_mac) = finalize_v1_mac_pair(&conn, &auth_ok_v1)?;
        let negotiated = auth_ok_v1.negotiated.clone();
        let mut stream_codec = CodecStreamState::new(negotiated.to_flags(), limits.clone());
        stream_codec.expected_recv_seq = 1; // seq 0 used for uncompressed AuthOk
        let auth_ok = auth_ok_v1_to_v0(&auth_ok_v1);
        let v1_state = Arc::new(QuicClientV1State {
            auth_ok_v1,
            negotiated,
            c2s_mac,
            s2c_mac: s2c_mac.clone(),
        });

        let sub = QuicSubStream {
            recv,
            limits: limits.clone(),
            v1_codec: Some(stream_codec),
            v1_mac: s2c_mac,
            reassemblers: HashMap::new(),
            pending_items: VecDeque::new(),
        };

        Ok((
            Self {
                endpoint,
                conn,
                auth_ok,
                limits,
                v1: Some(v1_state),
                next_op_id: AtomicU64::new(2),
            },
            sub,
        ))
    }

    pub fn tls_diagnostics(&self) -> TlsDiagnostics {
        let mut d = diagnostics_from_quinn("quic-wsp", &self.conn);
        d.evidence_source = "quinn-client-and-server-observed".to_string();
        d
    }

    pub async fn subscribe(
        &self,
        req: &SubscribeReq,
        extensions: Vec<ExtensionTlv>,
    ) -> Result<QuicSubStream, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open sub bi: {e}")))?;

        if let Some(ref v1) = self.v1 {
            if v1.negotiated.stream_isolation {
                let _ = send.set_priority(TrafficClass::Interactive.priority());
            }
            let mut codec =
                CodecStreamState::new(v1.negotiated.to_flags(), self.limits.clone());
            let bytes = encode_subscribe_v1(
                &mut codec,
                op_id,
                req,
                extensions,
                v1.c2s_mac.as_ref(),
            )?;
            send.write_all(&bytes)
                .await
                .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write sub v1: {e}")))?;
            let _ = send.finish();
            return Ok(QuicSubStream {
                recv,
                limits: self.limits.clone(),
                v1_codec: Some(codec),
                v1_mac: v1.s2c_mac.clone(),
                reassemblers: HashMap::new(),
                pending_items: VecDeque::new(),
            });
        }

        let payload = serde_json::to_vec(req).unwrap();
        let frame = WireFrame {
            version: WIRE_VERSION,
            msg_type: MsgType::Subscribe,
            stream_op_id: op_id,
            extensions,
            payload,
        };
        let bytes = frame.encode(&self.limits)?;
        send.write_all(&bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write sub: {e}")))?;
        let _ = send.finish();
        Ok(QuicSubStream {
            recv,
            limits: self.limits.clone(),
            v1_codec: None,
            v1_mac: None,
            reassemblers: HashMap::new(),
            pending_items: VecDeque::new(),
        })
    }

    pub async fn send_raw_frame(&self, raw_bytes: &[u8]) -> Result<Option<WireFrame>, WspError> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open raw bi: {e}")))?;
        send.write_all(raw_bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write raw: {e}")))?;
        let _ = send.finish();
        WireFrame::read_from(&mut recv, &self.limits).await
    }

    pub async fn send_raw_v1_frame(
        &self,
        raw_bytes: &[u8],
    ) -> Result<Option<WireFrameV1>, WspError> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open raw v1 bi: {e}")))?;
        send.write_all(raw_bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write raw v1: {e}")))?;
        let _ = send.finish();
        let s2c = self.v1.as_ref().and_then(|v| v.s2c_mac.as_ref());
        WireFrameV1::read_from_with_mac(&mut recv, &self.limits, s2c).await
    }

    pub async fn heartbeat(
        &self,
        seq: u64,
        cursor_digest: Option<String>,
    ) -> Result<HeartbeatMsg, WspError> {
        let v1 = self.v1.as_ref().ok_or_else(|| {
            WspError::new(ErrorCode::UnsupportedRequiredFeature, "heartbeat requires v1")
        })?;
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open hb: {e}")))?;
        if v1.negotiated.stream_isolation {
            let _ = send.set_priority(TrafficClass::Control.priority());
        }
        let mut codec = CodecStreamState::new(v1.negotiated.to_flags(), self.limits.clone());
        let hb = HeartbeatMsg {
            seq,
            sent_ms: crate::storage::now_ms(),
            is_pong: false,
            cursor_digest,
        };
        let bytes = encode_heartbeat_v1(&mut codec, op_id, &hb, v1.c2s_mac.as_ref())?;
        send.write_all(&bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write hb: {e}")))?;
        let _ = send.finish();

        let resp = WireFrameV1::read_from_with_mac(&mut recv, &self.limits, v1.s2c_mac.as_ref())
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof heartbeat"))?;
        let raw = codec.decode_frame_payload(&resp)?;
        let is_bin = (resp.flags & FLAG_BINARY_PAYLOAD) != 0;
        match resp.msg_type {
            MsgType::Heartbeat => decode_heartbeat_v1(is_bin, &raw, &self.limits),
            MsgType::Error => {
                let err = decode_error_v1(is_bin, &raw, &self.limits)?;
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected hb resp {other:?}"),
            )),
        }
    }

    pub async fn invoke_action(
        &self,
        req: &InvokeReq,
        extensions: Vec<ExtensionTlv>,
    ) -> Result<ActionRecord, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open invoke: {e}")))?;

        if let Some(ref v1) = self.v1 {
            if v1.negotiated.stream_isolation {
                let _ = send.set_priority(TrafficClass::Interactive.priority());
            }
            let mut codec =
                CodecStreamState::new(v1.negotiated.to_flags(), self.limits.clone());
            let bytes =
                encode_invoke_v1(&mut codec, op_id, req, extensions, v1.c2s_mac.as_ref())?;
            send.write_all(&bytes)
                .await
                .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write inv v1: {e}")))?;
            let _ = send.finish();
            let resp =
                WireFrameV1::read_from_with_mac(&mut recv, &self.limits, v1.s2c_mac.as_ref())
                    .await?
                    .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof invoke v1"))?;
            let raw = codec.decode_frame_payload(&resp)?;
            let is_bin = (resp.flags & FLAG_BINARY_PAYLOAD) != 0;
            return match resp.msg_type {
                MsgType::ActionStatus => decode_action_record_v1(is_bin, &raw, &self.limits),
                MsgType::Error => {
                    let err = decode_error_v1(is_bin, &raw, &self.limits)?;
                    Err(WspError::new(err.code, err.message))
                }
                other => Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected invoke resp {other:?}"),
                )),
            };
        }

        let frame = WireFrame {
            version: WIRE_VERSION,
            msg_type: MsgType::Invoke,
            stream_op_id: op_id,
            extensions,
            payload: serde_json::to_vec(req).unwrap(),
        };
        send.write_all(&frame.encode(&self.limits)?)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write invoke: {e}")))?;
        let _ = send.finish();
        let resp = WireFrame::read_from(&mut recv, &self.limits)
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof invoke"))?;
        match resp.msg_type {
            MsgType::ActionStatus => parse_bounded_json(&resp.payload, &self.limits),
            MsgType::Error => {
                let err: ErrorMsg = parse_bounded_json(&resp.payload, &self.limits)?;
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected invoke resp {other:?}"),
            )),
        }
    }

    pub async fn query_action_status(&self, operation_id: &str) -> Result<ActionRecord, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open status: {e}")))?;

        if let Some(ref v1) = self.v1 {
            if v1.negotiated.stream_isolation {
                let _ = send.set_priority(TrafficClass::Interactive.priority());
            }
            let mut codec =
                CodecStreamState::new(v1.negotiated.to_flags(), self.limits.clone());
            let q = ActionStatusQuery {
                operation_id: operation_id.to_string(),
            };
            let bytes =
                encode_action_status_query_v1(&mut codec, op_id, &q, v1.c2s_mac.as_ref())?;
            send.write_all(&bytes)
                .await
                .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write st v1: {e}")))?;
            let _ = send.finish();
            let resp =
                WireFrameV1::read_from_with_mac(&mut recv, &self.limits, v1.s2c_mac.as_ref())
                    .await?
                    .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof status v1"))?;
            let raw = codec.decode_frame_payload(&resp)?;
            let is_bin = (resp.flags & FLAG_BINARY_PAYLOAD) != 0;
            return match resp.msg_type {
                MsgType::ActionStatus => decode_action_record_v1(is_bin, &raw, &self.limits),
                MsgType::Error => {
                    let err = decode_error_v1(is_bin, &raw, &self.limits)?;
                    Err(WspError::new(err.code, err.message))
                }
                other => Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected status resp {other:?}"),
                )),
            };
        }

        let payload = serde_json::to_vec(&ActionStatusQuery {
            operation_id: operation_id.to_string(),
        })
        .unwrap();
        write_frame(&mut send, MsgType::ActionStatus, op_id, payload, &self.limits).await?;
        let _ = send.finish();
        let resp = WireFrame::read_from(&mut recv, &self.limits)
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof status"))?;
        match resp.msg_type {
            MsgType::ActionStatus => parse_bounded_json(&resp.payload, &self.limits),
            MsgType::Error => {
                let err: ErrorMsg = parse_bounded_json(&resp.payload, &self.limits)?;
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected status resp {other:?}"),
            )),
        }
    }

    pub async fn ai_context_op(
        &self,
        req: &AiContextOpReq,
    ) -> Result<AiContextRevision, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open ai ctx: {e}")))?;

        if let Some(ref v1) = self.v1 {
            let mut codec =
                CodecStreamState::new(v1.negotiated.to_flags(), self.limits.clone());
            let bytes =
                encode_ai_context_req_v1(&mut codec, op_id, req, v1.c2s_mac.as_ref())?;
            if v1.negotiated.stream_isolation {
                let prio = if bytes.len() > SNAPSHOT_CHUNK_MAX_BYTES {
                    TrafficClass::Bulk.priority()
                } else {
                    TrafficClass::Interactive.priority()
                };
                let _ = send.set_priority(prio);
            }
            send.write_all(&bytes)
                .await
                .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write ctx v1: {e}")))?;
            let _ = send.finish();
            let resp =
                WireFrameV1::read_from_with_mac(&mut recv, &self.limits, v1.s2c_mac.as_ref())
                    .await?
                    .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof ai ctx v1"))?;
            let raw = codec.decode_frame_payload(&resp)?;
            let is_bin = (resp.flags & FLAG_BINARY_PAYLOAD) != 0;
            return match resp.msg_type {
                MsgType::AiContextOp => decode_ai_context_rev_v1(is_bin, &raw, &self.limits),
                MsgType::Error => {
                    let err = decode_error_v1(is_bin, &raw, &self.limits)?;
                    Err(WspError::new(err.code, err.message))
                }
                other => Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected ai ctx resp {other:?}"),
                )),
            };
        }

        let payload = serde_json::to_vec(req).unwrap();
        write_frame(&mut send, MsgType::AiContextOp, op_id, payload, &self.limits).await?;
        let _ = send.finish();
        let resp = WireFrame::read_from(&mut recv, &self.limits)
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof ai ctx"))?;
        match resp.msg_type {
            MsgType::AiContextOp => parse_bounded_json(&resp.payload, &self.limits),
            MsgType::Error => {
                let err: ErrorMsg = parse_bounded_json(&resp.payload, &self.limits)?;
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected ai ctx resp {other:?}"),
            )),
        }
    }

    pub async fn ai_invoke(&self, req: &AiInvokeReq) -> Result<Vec<AiEvent>, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open ai inv: {e}")))?;

        if let Some(ref v1) = self.v1 {
            if v1.negotiated.stream_isolation {
                let _ = send.set_priority(TrafficClass::Interactive.priority());
            }
            let mut codec =
                CodecStreamState::new(v1.negotiated.to_flags(), self.limits.clone());
            let bytes = encode_ai_invoke_v1(&mut codec, op_id, req, v1.c2s_mac.as_ref())?;
            send.write_all(&bytes)
                .await
                .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write ai v1: {e}")))?;
            let _ = send.finish();
            let mut events = Vec::new();
            while let Some(frame) =
                WireFrameV1::read_from_with_mac(&mut recv, &self.limits, v1.s2c_mac.as_ref())
                    .await?
            {
                let raw = codec.decode_frame_payload(&frame)?;
                let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;
                match frame.msg_type {
                    MsgType::AiEvent => {
                        let ev = decode_ai_event_v1(is_bin, &raw, &self.limits)?;
                        let done =
                            matches!(ev.kind, AiEventKind::Done | AiEventKind::Cancelled);
                        events.push(ev);
                        if done {
                            break;
                        }
                    }
                    MsgType::Error => {
                        let err = decode_error_v1(is_bin, &raw, &self.limits)?;
                        return Err(WspError::new(err.code, err.message));
                    }
                    other => {
                        return Err(WspError::new(
                            ErrorCode::InvalidFrame,
                            format!("unexpected ai frame {other:?}"),
                        ))
                    }
                }
            }
            return Ok(events);
        }

        let payload = serde_json::to_vec(req).unwrap();
        write_frame(&mut send, MsgType::AiInvoke, op_id, payload, &self.limits).await?;
        let _ = send.finish();
        let mut events = Vec::new();
        while let Some(frame) = WireFrame::read_from(&mut recv, &self.limits).await? {
            match frame.msg_type {
                MsgType::AiEvent => {
                    let ev: AiEvent = parse_bounded_json(&frame.payload, &self.limits)?;
                    events.push(ev);
                }
                MsgType::Error => {
                    let err: ErrorMsg = parse_bounded_json(&frame.payload, &self.limits)?;
                    return Err(WspError::new(err.code, err.message));
                }
                other => {
                    return Err(WspError::new(
                        ErrorCode::InvalidFrame,
                        format!("unexpected ai frame {other:?}"),
                    ))
                }
            }
        }
        Ok(events)
    }

    pub async fn ai_cancel(&self, invocation_id: &str) -> Result<Vec<AiEvent>, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("open ai cancel: {e}")))?;

        if let Some(ref v1) = self.v1 {
            if v1.negotiated.stream_isolation {
                let _ = send.set_priority(TrafficClass::Control.priority());
            }
            let mut codec =
                CodecStreamState::new(v1.negotiated.to_flags(), self.limits.clone());
            let req = AiCancelReq {
                invocation_id: invocation_id.to_string(),
            };
            let bytes = encode_ai_cancel_v1(&mut codec, op_id, &req, v1.c2s_mac.as_ref())?;
            send.write_all(&bytes)
                .await
                .map_err(|e| WspError::new(ErrorCode::InternalError, format!("write cancel v1: {e}")))?;
            let _ = send.finish();
            let mut events = Vec::new();
            while let Some(frame) =
                WireFrameV1::read_from_with_mac(&mut recv, &self.limits, v1.s2c_mac.as_ref())
                    .await?
            {
                let raw = codec.decode_frame_payload(&frame)?;
                let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;
                match frame.msg_type {
                    MsgType::AiEvent => {
                        let ev = decode_ai_event_v1(is_bin, &raw, &self.limits)?;
                        let done = ev.kind == AiEventKind::Cancelled;
                        events.push(ev);
                        if done {
                            break;
                        }
                    }
                    MsgType::Error => {
                        let err = decode_error_v1(is_bin, &raw, &self.limits)?;
                        return Err(WspError::new(err.code, err.message));
                    }
                    _ => {}
                }
            }
            return Ok(events);
        }

        let payload = serde_json::to_vec(&AiCancelReq {
            invocation_id: invocation_id.to_string(),
        })
        .unwrap();
        write_frame(&mut send, MsgType::AiCancel, op_id, payload, &self.limits).await?;
        let _ = send.finish();
        let mut events = Vec::new();
        while let Some(frame) = WireFrame::read_from(&mut recv, &self.limits).await? {
            match frame.msg_type {
                MsgType::AiEvent => {
                    events.push(parse_bounded_json(&frame.payload, &self.limits)?);
                }
                MsgType::Error => {
                    let err: ErrorMsg = parse_bounded_json(&frame.payload, &self.limits)?;
                    return Err(WspError::new(err.code, err.message));
                }
                _ => {}
            }
        }
        Ok(events)
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"client close");
        self.endpoint.close(0u32.into(), b"client close");
    }
}
