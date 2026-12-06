use crate::auth::Principal;
use crate::bindings::{
    auth_ok_v1_to_v0, build_mac_pair, decode_action_record_v1, decode_action_status_query_v1,
    decode_ai_cancel_v1, decode_ai_context_req_v1, decode_ai_context_rev_v1, decode_ai_event_v1,
    decode_ai_invoke_v1, decode_auth_ok_v1, decode_auth_req_v1, decode_cursor_ack_v1,
    decode_error_v1, decode_flow_credit_v1, decode_heartbeat_v1, decode_invoke_v1,
    decode_mac_key_b64, decode_session_resume_v1, decode_snapshot_chunk_v1,
    decode_subscribe_v1, decode_unsubscribe_v1, encode_action_record_v1,
    encode_action_status_query_v1, encode_ai_cancel_v1, encode_ai_context_req_v1,
    encode_ai_context_rev_v1, encode_ai_event_v1, encode_ai_invoke_v1, encode_auth_ok_v1,
    encode_auth_req_v1, encode_error_v1, encode_heartbeat_v1, encode_invoke_v1,
    encode_mac_key_b64, encode_outbound_item_v1, encode_stream_event, encode_subscribe_v1,
    server_v1_policy, ClientStreamItem,
};
use crate::codec::CodecStreamState;
use crate::contract::{
    check_json_depth, validate_extensions, ActionRecord, ActionStatusQuery, AiCancelReq,
    AiContextOpReq, AiContextRevision, AiEvent, AiEventKind, AiInvokeReq, AuthOkResp,
    AuthOkRespV1, AuthReq, AuthReqV1, Capabilities, CompressionMode, ErrorCode, ErrorMsg,
    ExtensionTlv, FrameMacContext, HeartbeatMsg, InvokeReq, Limits, MsgType,
    NegotiatedCapabilities, OptimizationFlags, PatchMsg, ResetMsg, ResourceKind, SnapshotMsg,
    SubscribeReq, TrafficClass, WireFrameV1, WspError, WsEnvelope, ALPN_HTTP11, ENVELOPE_MAGIC,
    FLAG_BINARY_PAYLOAD, SNAPSHOT_CHUNK_MAX_BYTES, WIRE_VERSION, WIRE_VERSION_V1,
    WS_SUBPROTOCOL_V0_JSON, WS_SUBPROTOCOL_V1_BIN,
};
use crate::engine::{OutboundItem, SnapshotReassembler, StreamEvent, WspEngine};
use crate::tls::{diagnostics_from_rustls_server, LabTlsMaterial};
use futures_util::{SinkExt, StreamExt};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex, Notify};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;

pub struct WsServerHandle {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl WsServerHandle {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for WsServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsWireMode {
    Undecided,
    V0Json,
    V1Bin,
}

pub async fn start_ws_server(
    bind_addr: SocketAddr,
    engine: WspEngine,
    tls: &LabTlsMaterial,
) -> Result<WsServerHandle, WspError> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ws bind: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ws addr: {e}")))?;
    let tls_cfg = tls.build_server_config(vec![ALPN_HTTP11.to_vec()]);
    let acceptor = TlsAcceptor::from(tls_cfg);

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else { break; };
                    let _ = stream.set_nodelay(true);
                    let acc = acceptor.clone();
                    let eng = engine.clone();
                    tokio::spawn(async move {
                        if let Ok(tls_stream) = acc.accept(stream).await {
                            let diag = diagnostics_from_rustls_server("wss-json", tls_stream.get_ref().1);
                            let mut ws_cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
                            ws_cfg.max_message_size = Some(eng.limits.max_frame_bytes);
                            ws_cfg.max_frame_size = Some(eng.limits.max_frame_bytes);

                            let negotiated_mode = Arc::new(StdMutex::new(WsWireMode::Undecided));
                            let mode_c = negotiated_mode.clone();

                            let hdr_cb = move |req: &Request, mut resp: Response| {
                                if let Some(proto_hdr) = req.headers().get("sec-websocket-protocol") {
                                    if let Ok(s) = proto_hdr.to_str() {
                                        let mut has_v1 = false;
                                        let mut has_v0 = false;
                                        for p in s.split(',').map(|x| x.trim()) {
                                            if p == WS_SUBPROTOCOL_V1_BIN {
                                                has_v1 = true;
                                            } else if p == WS_SUBPROTOCOL_V0_JSON {
                                                has_v0 = true;
                                            }
                                        }
                                        if has_v1 {
                                            *mode_c.lock().unwrap() = WsWireMode::V1Bin;
                                            resp.headers_mut().insert(
                                                "sec-websocket-protocol",
                                                WS_SUBPROTOCOL_V1_BIN.parse().unwrap(),
                                            );
                                        } else if has_v0 {
                                            *mode_c.lock().unwrap() = WsWireMode::V0Json;
                                            resp.headers_mut().insert(
                                                "sec-websocket-protocol",
                                                WS_SUBPROTOCOL_V0_JSON.parse().unwrap(),
                                            );
                                        }
                                    }
                                }
                                Ok(resp)
                            };

                            if let Ok(ws_stream) = tokio_tungstenite::accept_hdr_async_with_config(
                                tls_stream,
                                hdr_cb,
                                Some(ws_cfg),
                            )
                            .await
                            {
                                let mode = *negotiated_mode.lock().unwrap();
                                handle_ws_connection(ws_stream, eng, diag, mode).await;
                            }
                        }
                    });
                }
            }
        }
    });

    Ok(WsServerHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
    })
}

fn make_ws_error(op_id: u64, err: &WspError) -> String {
    let env = WsEnvelope {
        v: WIRE_VERSION,
        msg_type: MsgType::Error,
        op_id,
        extensions: Vec::new(),
        payload: serde_json::to_value(ErrorMsg {
            code: err.code,
            message: err.message.clone(),
        })
        .unwrap(),
    };
    serde_json::to_string(&env).unwrap()
}

fn parse_ws_envelope(raw: &str, limits: &Limits) -> Result<WsEnvelope, (u64, WspError)> {
    if raw.len() > limits.max_frame_bytes || raw.len() > limits.max_decoded_bytes {
        return Err((
            0,
            WspError::new(
                ErrorCode::FrameTooLarge,
                format!("ws frame {} exceeds limit {}", raw.len(), limits.max_frame_bytes),
            ),
        ));
    }
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| (0, WspError::new(ErrorCode::InvalidFrame, format!("ws json: {e}"))))?;
    let op_id = val.get("op_id").and_then(|v| v.as_u64()).unwrap_or(0);
    check_json_depth(&val, limits.max_json_depth).map_err(|e| (op_id, e))?;
    let env: WsEnvelope = serde_json::from_value(val)
        .map_err(|e| (op_id, WspError::new(ErrorCode::InvalidFrame, format!("ws env: {e}"))))?;
    if env.v != WIRE_VERSION {
        return Err((
            env.op_id,
            WspError::new(
                ErrorCode::UnsupportedRequiredFeature,
                format!("unsupported ws version {}", env.v),
            ),
        ));
    }
    validate_extensions(&env.extensions, limits).map_err(|e| (env.op_id, e))?;
    Ok(env)
}

struct WsOutbound {
    text: String,
    private_principal: Option<Principal>,
}

async fn handle_ws_connection(
    ws: tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>,
    engine: WspEngine,
    tls_diag: crate::contract::TlsDiagnostics,
    initial_mode: WsWireMode,
) {
    let (mut ws_write, mut ws_read) = ws.split();

    match initial_mode {
        WsWireMode::V1Bin => {
            handle_ws_v1_loop(ws_write, ws_read, None, engine, tls_diag).await;
            return;
        }
        WsWireMode::V0Json => {
            handle_ws_v0_loop(ws_write, ws_read, None, engine, tls_diag).await;
            return;
        }
        WsWireMode::Undecided => {
            // Runtime detection on the very first WebSocket frame!
            while let Some(Ok(msg)) = ws_read.next().await {
                match msg {
                    Message::Binary(b)
                        if b.len() >= 3
                            && b[0..2] == ENVELOPE_MAGIC
                            && b[2] == WIRE_VERSION_V1 =>
                    {
                        handle_ws_v1_loop(
                            ws_write,
                            ws_read,
                            Some(b.to_vec()),
                            engine,
                            tls_diag,
                        )
                        .await;
                        return;
                    }
                    Message::Text(t) => {
                        handle_ws_v0_loop(
                            ws_write,
                            ws_read,
                            Some(t.to_string()),
                            engine,
                            tls_diag,
                        )
                        .await;
                        return;
                    }
                    Message::Binary(b) => {
                        if let Ok(s) = String::from_utf8(b.to_vec()) {
                            handle_ws_v0_loop(ws_write, ws_read, Some(s), engine, tls_diag).await;
                            return;
                        }
                    }
                    Message::Close(_) => {
                        let _ = ws_write.close().await;
                        return;
                    }
                    _ => continue,
                }
            }
        }
    }
}

async fn handle_ws_v0_loop(
    mut ws_write: futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>,
        Message,
    >,
    mut ws_read: futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>,
    >,
    first_text: Option<String>,
    engine: WspEngine,
    tls_diag: crate::contract::TlsDiagnostics,
) {
    let (out_tx, mut out_rx) = mpsc::channel::<WsOutbound>(64);
    let auth_for_writer = engine.auth.clone();

    let writer_task = tokio::spawn(async move {
        while let Some(item) = out_rx.recv().await {
            // Re-verify authorization immediately before admitting private frames to TLS socket
            // so buffered private frames in out_tx are NEVER emitted after revocation commits!
            if let Some(ref p) = item.private_principal {
                if auth_for_writer.check_authorized(p).is_err() {
                    continue;
                }
            }
            if ws_write.send(Message::Text(item.text.into())).await.is_err() {
                break;
            }
        }
    });

    let send_ctrl = |tx: &mpsc::Sender<WsOutbound>, text: String| {
        let tx = tx.clone();
        async move {
            let _ = tx
                .send(WsOutbound {
                    text,
                    private_principal: None,
                })
                .await;
        }
    };

    let mut authed_principal = None;
    let mut authed_scopes: Vec<String> = Vec::new();
    let mut active_sub_tasks: HashMap<u64, tokio::task::JoinHandle<()>> = HashMap::new();
    let mut pending_first = first_text;

    loop {
        let text = if let Some(t) = pending_first.take() {
            t
        } else {
            let Some(Ok(msg)) = ws_read.next().await else {
                break;
            };
            match msg {
                Message::Text(t) => t.to_string(),
                Message::Binary(b) => match String::from_utf8(b.to_vec()) {
                    Ok(s) => s,
                    Err(_) => continue,
                },
                Message::Close(_) => break,
                _ => continue,
            }
        };

        let env = match parse_ws_envelope(&text, &engine.limits) {
            Ok(e) => e,
            Err((op_id, e)) => {
                send_ctrl(&out_tx, make_ws_error(op_id, &e)).await;
                continue;
            }
        };

        if env.msg_type == MsgType::Auth {
            let auth_res = serde_json::from_value::<AuthReq>(env.payload)
                .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("auth req: {e}")))
                .and_then(|r| engine.auth.authenticate_with_scopes(&r.token, None));
            match auth_res {
                Ok((p, epoch, scopes)) => {
                    let resp = AuthOkResp {
                        principal_id: p.principal_id.clone(),
                        tenant_id: p.tenant_id.clone(),
                        auth_epoch: epoch,
                        tls: tls_diag.clone(),
                    };
                    authed_principal = Some(p);
                    authed_scopes = scopes;
                    let out = WsEnvelope {
                        v: WIRE_VERSION,
                        msg_type: MsgType::AuthOk,
                        op_id: env.op_id,
                        extensions: Vec::new(),
                        payload: serde_json::to_value(resp).unwrap(),
                    };
                    send_ctrl(&out_tx, serde_json::to_string(&out).unwrap()).await;
                }
                Err(e) => {
                    send_ctrl(&out_tx, make_ws_error(env.op_id, &e)).await;
                }
            }
            continue;
        }

        let Some(ref principal) = authed_principal else {
            send_ctrl(
                &out_tx,
                make_ws_error(
                    env.op_id,
                    &WspError::new(ErrorCode::Unauthorized, "authenticate first"),
                ),
            )
            .await;
            continue;
        };

        match env.msg_type {
            MsgType::Subscribe => {
                let req = match serde_json::from_value::<SubscribeReq>(env.payload) {
                    Ok(r) => r,
                    Err(e) => {
                        send_ctrl(
                            &out_tx,
                            make_ws_error(
                                env.op_id,
                                &WspError::new(ErrorCode::InvalidFrame, format!("sub req: {e}")),
                            ),
                        )
                        .await;
                        continue;
                    }
                };
                let req_scope = match req.resource {
                    ResourceKind::Quotes => "quotes:read",
                    ResourceKind::Positions => "positions:read",
                };
                if let Err(e) = WspEngine::check_scope(&authed_scopes, req_scope) {
                    send_ctrl(&out_tx, make_ws_error(env.op_id, &e)).await;
                    continue;
                }
                if let Some(old) = active_sub_tasks.remove(&env.op_id) {
                    old.abort();
                }
                let slot = match engine.acquire_stream_slot(&principal.principal_id) {
                    Ok(g) => g,
                    Err(e) => {
                        send_ctrl(&out_tx, make_ws_error(env.op_id, &e)).await;
                        continue;
                    }
                };
                let sub = match engine.subscribe_or_resume(principal, &req) {
                    Ok(s) => s,
                    Err(e) => {
                        send_ctrl(&out_tx, make_ws_error(env.op_id, &e)).await;
                        continue;
                    }
                };
                let tx_clone = out_tx.clone();
                let op_id = env.op_id;
                let priv_principal = if sub.queue.is_private() {
                    Some(principal.clone())
                } else {
                    None
                };
                let handle = tokio::spawn(async move {
                    let _slot = slot;
                    loop {
                        match sub.queue.next_admitted().await {
                            Ok(Some(ev)) => {
                                let (mtype, _, raw_json) = encode_stream_event(&ev);
                                let payload: serde_json::Value =
                                    serde_json::from_slice(&raw_json).unwrap();
                                let out = WsEnvelope {
                                    v: WIRE_VERSION,
                                    msg_type: mtype,
                                    op_id,
                                    extensions: Vec::new(),
                                    payload,
                                };
                                if tx_clone
                                    .send(WsOutbound {
                                        text: serde_json::to_string(&out).unwrap(),
                                        private_principal: priv_principal.clone(),
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                let _ = tx_clone
                                    .send(WsOutbound {
                                        text: make_ws_error(op_id, &e),
                                        private_principal: None,
                                    })
                                    .await;
                                break;
                            }
                        }
                    }
                });
                active_sub_tasks.insert(env.op_id, handle);
            }
            MsgType::Unsubscribe => {
                if let Some(h) = active_sub_tasks.remove(&env.op_id) {
                    h.abort();
                }
            }
            MsgType::Invoke => {
                let res = WspEngine::check_scope(&authed_scopes, "actions:write")
                    .and_then(|_| {
                        serde_json::from_value::<InvokeReq>(env.payload)
                            .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("invoke: {e}")))
                    })
                    .and_then(|r| engine.invoke_action(principal, &r));
                match res {
                    Ok(rec) => {
                        let out = WsEnvelope {
                            v: WIRE_VERSION,
                            msg_type: MsgType::ActionStatus,
                            op_id: env.op_id,
                            extensions: Vec::new(),
                            payload: serde_json::to_value(rec).unwrap(),
                        };
                        send_ctrl(&out_tx, serde_json::to_string(&out).unwrap()).await;
                    }
                    Err(e) => {
                        send_ctrl(&out_tx, make_ws_error(env.op_id, &e)).await;
                    }
                }
            }
            MsgType::ActionStatus => {
                let res = WspEngine::check_scope(&authed_scopes, "actions:write")
                    .and_then(|_| {
                        serde_json::from_value::<ActionStatusQuery>(env.payload)
                            .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("status: {e}")))
                    })
                    .and_then(|q| engine.query_action_status(principal, &q.operation_id));
                match res {
                    Ok(rec) => {
                        let out = WsEnvelope {
                            v: WIRE_VERSION,
                            msg_type: MsgType::ActionStatus,
                            op_id: env.op_id,
                            extensions: Vec::new(),
                            payload: serde_json::to_value(rec).unwrap(),
                        };
                        send_ctrl(&out_tx, serde_json::to_string(&out).unwrap()).await;
                    }
                    Err(e) => {
                        send_ctrl(&out_tx, make_ws_error(env.op_id, &e)).await;
                    }
                }
            }
            MsgType::AiContextOp => {
                let res = WspEngine::check_scope(&authed_scopes, "ai:invoke")
                    .and_then(|_| {
                        serde_json::from_value::<AiContextOpReq>(env.payload)
                            .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("ai ctx: {e}")))
                    })
                    .and_then(|r| engine.ai_context_op(principal, &r));
                match res {
                    Ok(rev) => {
                        let out = WsEnvelope {
                            v: WIRE_VERSION,
                            msg_type: MsgType::AiContextOp,
                            op_id: env.op_id,
                            extensions: Vec::new(),
                            payload: serde_json::to_value(rev).unwrap(),
                        };
                        send_ctrl(&out_tx, serde_json::to_string(&out).unwrap()).await;
                    }
                    Err(e) => {
                        send_ctrl(&out_tx, make_ws_error(env.op_id, &e)).await;
                    }
                }
            }
            MsgType::AiInvoke => {
                let res = WspEngine::check_scope(&authed_scopes, "ai:invoke")
                    .and_then(|_| {
                        serde_json::from_value::<AiInvokeReq>(env.payload)
                            .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("ai inv: {e}")))
                    })
                    .and_then(|r| engine.ai_invoke(principal, &r));
                match res {
                    Ok(events) => {
                        for ev in events {
                            let out = WsEnvelope {
                                v: WIRE_VERSION,
                                msg_type: MsgType::AiEvent,
                                op_id: env.op_id,
                                extensions: Vec::new(),
                                payload: serde_json::to_value(ev).unwrap(),
                            };
                            send_ctrl(&out_tx, serde_json::to_string(&out).unwrap()).await;
                        }
                    }
                    Err(e) => {
                        send_ctrl(&out_tx, make_ws_error(env.op_id, &e)).await;
                    }
                }
            }
            MsgType::AiCancel => {
                let res = WspEngine::check_scope(&authed_scopes, "ai:invoke")
                    .and_then(|_| {
                        serde_json::from_value::<AiCancelReq>(env.payload).map_err(|e| {
                            WspError::new(ErrorCode::InvalidFrame, format!("ai cancel: {e}"))
                        })
                    })
                    .and_then(|r| engine.ai_cancel(principal, &r.invocation_id));
                match res {
                    Ok(events) => {
                        for ev in events {
                            let out = WsEnvelope {
                                v: WIRE_VERSION,
                                msg_type: MsgType::AiEvent,
                                op_id: env.op_id,
                                extensions: Vec::new(),
                                payload: serde_json::to_value(ev).unwrap(),
                            };
                            send_ctrl(&out_tx, serde_json::to_string(&out).unwrap()).await;
                        }
                    }
                    Err(e) => {
                        send_ctrl(&out_tx, make_ws_error(env.op_id, &e)).await;
                    }
                }
            }
            other => {
                send_ctrl(
                    &out_tx,
                    make_ws_error(
                        env.op_id,
                        &WspError::new(ErrorCode::InvalidFrame, format!("unexpected {other:?}")),
                    ),
                )
                .await;
            }
        }
    }

    for (_, h) in active_sub_tasks {
        h.abort();
    }
    drop(out_tx);
    let _ = writer_task.await;
}

// ============================================================================
// wsp.v1.bin Server Implementation (3-Lane PriorityOutboundQueue + Chunking)
// ============================================================================

#[derive(Clone)]
enum WsV1OutboundPayload {
    StreamItem(OutboundItem),
    ActionRecord(ActionRecord),
    AiContextRev(AiContextRevision),
    AiEvent(AiEvent),
    Heartbeat(HeartbeatMsg),
    Error(WspError),
    AuthOk(AuthOkRespV1),
}

struct WsV1OutboundMsg {
    op_id: u64,
    class: TrafficClass,
    private_principal: Option<Principal>,
    payload: WsV1OutboundPayload,
}

struct WsPriorityQueueInner {
    control: VecDeque<WsV1OutboundMsg>,
    interactive: VecDeque<WsV1OutboundMsg>,
    bulk: VecDeque<WsV1OutboundMsg>,
    closed: bool,
    revoked: bool,
}

/// Connection-level 3-lane priority outbound queue (`Control` > `Interactive` > `Bulk`)
/// for `wss-bin` with synchronous revocation purge across all lanes.
struct WsPriorityQueue {
    inner: StdMutex<WsPriorityQueueInner>,
    notify: Notify,
    isolation_enabled: StdMutex<bool>,
}

impl WsPriorityQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: StdMutex::new(WsPriorityQueueInner {
                control: VecDeque::new(),
                interactive: VecDeque::new(),
                bulk: VecDeque::new(),
                closed: false,
                revoked: false,
            }),
            notify: Notify::new(),
            isolation_enabled: StdMutex::new(true),
        })
    }

    fn set_isolation(&self, enabled: bool) {
        *self.isolation_enabled.lock().unwrap() = enabled;
    }

    fn push(&self, msg: WsV1OutboundMsg) {
        let iso = *self.isolation_enabled.lock().unwrap();
        let mut inner = self.inner.lock().unwrap();
        if inner.closed {
            return;
        }
        if inner.revoked && msg.private_principal.is_some() {
            return;
        }
        if !iso {
            // Without stream_isolation, preserve single-lane FIFO ordering
            inner.interactive.push_back(msg);
        } else {
            match msg.class {
                TrafficClass::Control => inner.control.push_back(msg),
                TrafficClass::Interactive => inner.interactive.push_back(msg),
                TrafficClass::Bulk => inner.bulk.push_back(msg),
            }
        }
        self.notify.notify_one();
    }

    fn purge_revoked(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.revoked = true;
        inner.control.retain(|m| m.private_principal.is_none());
        inner.interactive.retain(|m| m.private_principal.is_none());
        inner.bulk.retain(|m| m.private_principal.is_none());
        self.notify.notify_waiters();
    }

    fn close(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.closed = true;
        self.notify.notify_waiters();
    }

    async fn pop(&self) -> Option<WsV1OutboundMsg> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock().unwrap();
                if let Some(m) = inner.control.pop_front() {
                    return Some(m);
                }
                if let Some(m) = inner.interactive.pop_front() {
                    return Some(m);
                }
                if let Some(m) = inner.bulk.pop_front() {
                    return Some(m);
                }
                if inner.closed {
                    return None;
                }
            }
            notified.await;
        }
    }
}

struct WsV1WriterConfig {
    codec: CodecStreamState,
    s2c_mac: Option<FrameMacContext>,
}

async fn handle_ws_v1_loop(
    mut ws_write: futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>,
        Message,
    >,
    mut ws_read: futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>,
    >,
    first_bin: Option<Vec<u8>>,
    engine: WspEngine,
    mut tls_diag: crate::contract::TlsDiagnostics,
) {
    tls_diag.binding = "wss-bin".to_string();

    let out_q = WsPriorityQueue::new();
    let writer_cfg: Arc<StdMutex<Option<WsV1WriterConfig>>> = Arc::new(StdMutex::new(None));
    let writer_cfg_c = writer_cfg.clone();
    let out_q_c = out_q.clone();
    let auth_for_writer = engine.auth.clone();
    let default_limits = engine.limits.clone();

    let writer_task = tokio::spawn(async move {
        let mut fallback_codec = CodecStreamState::new(OptimizationFlags::default(), default_limits);
        while let Some(msg) = out_q_c.pop().await {
            // Per-writer revocation gate!
            if let Some(ref p) = msg.private_principal {
                if auth_for_writer.check_authorized(p).is_err() {
                    continue;
                }
            }

            let bytes_res = {
                match msg.payload {
                    WsV1OutboundPayload::AuthOk(resp) => {
                        let mut auth_c = CodecStreamState::new(
                            OptimizationFlags {
                                compact_binary_delta: resp.negotiated.compact_binary_delta,
                                compression_mode: CompressionMode::None,
                                stream_isolation: resp.negotiated.stream_isolation,
                            },
                            fallback_codec.limits.clone(),
                        );
                        encode_auth_ok_v1(&mut auth_c, msg.op_id, &resp)
                    }
                    other_payload => {
                        let mut guard = writer_cfg_c.lock().unwrap();
                        let (codec, mac) = match guard.as_mut() {
                            Some(cfg) => (&mut cfg.codec, cfg.s2c_mac.as_ref()),
                            None => (&mut fallback_codec, None),
                        };
                        match other_payload {
                            WsV1OutboundPayload::AuthOk(_) => unreachable!(),
                            WsV1OutboundPayload::StreamItem(item) => {
                                encode_outbound_item_v1(codec, &item, msg.op_id, mac)
                            }
                            WsV1OutboundPayload::ActionRecord(rec) => {
                                encode_action_record_v1(codec, msg.op_id, &rec, mac)
                            }
                            WsV1OutboundPayload::AiContextRev(rev) => {
                                encode_ai_context_rev_v1(codec, msg.op_id, &rev, mac)
                            }
                            WsV1OutboundPayload::AiEvent(ev) => {
                                encode_ai_event_v1(codec, msg.op_id, &ev, mac)
                            }
                            WsV1OutboundPayload::Heartbeat(hb) => {
                                encode_heartbeat_v1(codec, msg.op_id, &hb, mac)
                            }
                            WsV1OutboundPayload::Error(err) => {
                                encode_error_v1(codec, msg.op_id, &err, mac)
                            }
                        }
                    }
                }
            };

            if let Ok(bytes) = bytes_res {
                if ws_write.send(Message::Binary(bytes.into())).await.is_err() {
                    break;
                }
            }
        }
    });

    let push_err = |op_id: u64, err: WspError| {
        out_q.push(WsV1OutboundMsg {
            op_id,
            class: TrafficClass::Control,
            private_principal: None,
            payload: WsV1OutboundPayload::Error(err),
        });
    };

    let mut authed: Option<(
        Principal,
        Vec<String>,
        NegotiatedCapabilities,
        Option<FrameMacContext>,
    )> = None;
    let mut recv_codec: Option<CodecStreamState> = None;
    let mut rev_inv_id: Option<(String, u64)> = None;
    let mut active_sub_tasks: HashMap<u64, Vec<tokio::task::JoinHandle<()>>> = HashMap::new();
    let mut pending_first = first_bin;

    loop {
        let raw_bytes = if let Some(b) = pending_first.take() {
            b
        } else {
            let Some(Ok(msg)) = ws_read.next().await else {
                break;
            };
            match msg {
                Message::Binary(b) => b.to_vec(),
                Message::Text(t) => t.as_bytes().to_vec(),
                Message::Close(_) => break,
                _ => continue,
            }
        };

        let c2s_mac = authed.as_ref().and_then(|(_, _, _, m)| m.as_ref());
        let frame = match WireFrameV1::decode_slice_with_mac(&raw_bytes, &engine.limits, c2s_mac) {
            Ok(f) => f,
            Err(e) => {
                push_err(0, e);
                continue;
            }
        };

        if authed.is_none() {
            if frame.msg_type == MsgType::Auth {
                let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;
                let mut tmp_codec = engine.codec_for_session(OptimizationFlags::default());
                let raw_payload = match tmp_codec.decode_frame_payload(&frame) {
                    Ok(p) => p,
                    Err(e) => {
                        push_err(frame.stream_op_id, e);
                        continue;
                    }
                };
                let req = match decode_auth_req_v1(is_bin, &raw_payload, &engine.limits) {
                    Ok(r) => r,
                    Err(e) => {
                        push_err(frame.stream_op_id, e);
                        continue;
                    }
                };
                let (principal, epoch, scopes) =
                    match engine.auth.authenticate_with_scopes(&req.token, None) {
                        Ok(ok) => ok,
                        Err(e) => {
                            push_err(frame.stream_op_id, e);
                            continue;
                        }
                    };
                let negotiated = req
                    .capabilities
                    .unwrap_or_default()
                    .negotiate(&server_v1_policy());
                let (session_id, resume_token, mac_key) =
                    match engine.auth.issue_session(&principal, epoch, None, 3_600_000) {
                        Ok(s) => s,
                        Err(e) => {
                            push_err(frame.stream_op_id, e);
                            continue;
                        }
                    };
                let (s2c_mac, c2s_mac) = if negotiated.auth_mac {
                    let (s, c) = build_mac_pair(mac_key, &session_id, epoch, true);
                    (Some(s), Some(c))
                } else {
                    (None, None)
                };

                out_q.set_isolation(negotiated.stream_isolation);
                let out_q_inv = out_q.clone();
                let inv_id = engine.auth.register_invalidator(
                    &principal.principal_id,
                    Arc::new(move || {
                        out_q_inv.purge_revoked();
                    }),
                );
                rev_inv_id = Some((principal.principal_id.clone(), inv_id));

                let opts = negotiated.to_flags();
                let mut rc = engine.codec_for_session(opts);
                rc.expected_recv_seq = 1; // already consumed seq 0 on Auth
                recv_codec = Some(rc);

                let mut wc = engine.codec_for_session(opts);
                wc.send_seq = 1; // seq 0 used for uncompressed AuthOk
                *writer_cfg.lock().unwrap() = Some(WsV1WriterConfig {
                    codec: wc,
                    s2c_mac,
                });

                let resp = AuthOkRespV1 {
                    principal_id: principal.principal_id.clone(),
                    tenant_id: principal.tenant_id.clone(),
                    auth_epoch: epoch,
                    tls: tls_diag.clone(),
                    session_id,
                    resume_token,
                    negotiated: negotiated.clone(),
                    frame_mac_key_b64: if negotiated.auth_mac {
                        Some(encode_mac_key_b64(&mac_key))
                    } else {
                        None
                    },
                };
                authed = Some((principal, scopes, negotiated, c2s_mac));
                out_q.push(WsV1OutboundMsg {
                    op_id: frame.stream_op_id,
                    class: TrafficClass::Control,
                    private_principal: None,
                    payload: WsV1OutboundPayload::AuthOk(resp),
                });
                continue;
            } else {
                push_err(
                    frame.stream_op_id,
                    WspError::new(ErrorCode::Unauthorized, "authenticate first"),
                );
                continue;
            }
        }

        let (ref principal, ref scopes, ref negotiated, _) = authed.as_ref().unwrap();
        let opts = negotiated.to_flags();
        let rc = recv_codec.as_mut().unwrap();
        let raw_payload = match rc.decode_frame_payload(&frame) {
            Ok(p) => p,
            Err(e) => {
                push_err(frame.stream_op_id, e);
                continue;
            }
        };
        let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;

        match frame.msg_type {
            MsgType::Subscribe => {
                let req = match decode_subscribe_v1(is_bin, &raw_payload, &engine.limits) {
                    Ok(r) => r,
                    Err(e) => {
                        push_err(frame.stream_op_id, e);
                        continue;
                    }
                };
                let req_scope = match req.resource {
                    ResourceKind::Quotes => "quotes:read",
                    ResourceKind::Positions => "positions:read",
                };
                if let Err(e) = WspEngine::check_scope(scopes, req_scope) {
                    push_err(frame.stream_op_id, e);
                    continue;
                }
                if let Some(old) = active_sub_tasks.remove(&frame.stream_op_id) {
                    for h in old {
                        h.abort();
                    }
                }
                let slot = match engine.acquire_stream_slot(&principal.principal_id) {
                    Ok(g) => g,
                    Err(e) => {
                        push_err(frame.stream_op_id, e);
                        continue;
                    }
                };
                let sub = match engine.subscribe_with_options(principal, &req, opts) {
                    Ok(s) => s,
                    Err(e) => {
                        push_err(frame.stream_op_id, e);
                        continue;
                    }
                };
                let q_tx = out_q.clone();
                let op_id = frame.stream_op_id;
                let priv_p = if sub.queue.is_private() {
                    Some(principal.clone())
                } else {
                    None
                };
                let handle = tokio::spawn(async move {
                    let _slot = slot;
                    let mut assembling_snapshot = false;
                    let mut deferred_patches: Vec<StreamEvent> = Vec::new();
                    loop {
                        match sub.queue.next_admitted().await {
                            Ok(Some(item)) => {
                                match &item {
                                    OutboundItem::Stream(StreamEvent::Patch(_))
                                        if assembling_snapshot
                                            || sub.queue.lane_counts().2 > 0 =>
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
                                        assembling_snapshot = c.chunk_index + 1 < c.total_chunks;
                                    }
                                    OutboundItem::Stream(StreamEvent::Snapshot(_)) => {
                                        assembling_snapshot = false;
                                    }
                                    _ => {}
                                }

                                let class = item.traffic_class();
                                q_tx.push(WsV1OutboundMsg {
                                    op_id,
                                    class,
                                    private_principal: priv_p.clone(),
                                    payload: WsV1OutboundPayload::StreamItem(item),
                                });
                                if class == TrafficClass::Bulk {
                                    tokio::task::yield_now().await;
                                }

                                if !assembling_snapshot
                                    && sub.queue.lane_counts().2 == 0
                                    && !deferred_patches.is_empty()
                                {
                                    for ev in deferred_patches.drain(..) {
                                        q_tx.push(WsV1OutboundMsg {
                                            op_id,
                                            class: TrafficClass::Interactive,
                                            private_principal: priv_p.clone(),
                                            payload: WsV1OutboundPayload::StreamItem(
                                                OutboundItem::Stream(ev),
                                            ),
                                        });
                                    }
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                q_tx.push(WsV1OutboundMsg {
                                    op_id,
                                    class: TrafficClass::Control,
                                    private_principal: None,
                                    payload: WsV1OutboundPayload::Error(e),
                                });
                                break;
                            }
                        }
                    }
                });
                active_sub_tasks.insert(frame.stream_op_id, vec![handle]);
            }
            MsgType::SessionResume => {
                let req = match decode_session_resume_v1(is_bin, &raw_payload, &engine.limits) {
                    Ok(r) => r,
                    Err(e) => {
                        push_err(frame.stream_op_id, e);
                        continue;
                    }
                };
                let resume_res = if let Some(ref tok) = req.token {
                    engine.auth.authenticate_with_scopes(tok, None).and_then(|(p, ep, sc)| {
                        for cur in &req.cursors {
                            let req_scope = match cur.resource {
                                ResourceKind::Quotes => "quotes:read",
                                ResourceKind::Positions => "positions:read",
                            };
                            WspEngine::check_scope(&sc, req_scope)?;
                        }
                        let mut subs = Vec::with_capacity(req.cursors.len());
                        for cur in &req.cursors {
                            let sreq = SubscribeReq {
                                resource: cur.resource.clone(),
                                since_revision: Some(cur.since_revision),
                                epoch: Some(cur.epoch.clone()),
                            };
                            subs.push(engine.subscribe_with_options(&p, &sreq, opts)?);
                        }
                        Ok((p, ep, subs))
                    })
                } else {
                    let mut scope_ok = Ok(());
                    for cur in &req.cursors {
                        let req_scope = match cur.resource {
                            ResourceKind::Quotes => "quotes:read",
                            ResourceKind::Positions => "positions:read",
                        };
                        if let Err(e) = WspEngine::check_scope(scopes, req_scope) {
                            scope_ok = Err(e);
                            break;
                        }
                    }
                    scope_ok.and_then(|_| {
                        engine
                            .session_resume(&req, opts)
                            .map(|(p, ep, _, subs)| (p, ep, subs))
                    })
                };
                match resume_res {
                    Ok((p, _, subs)) => {
                        if let Some(old) = active_sub_tasks.remove(&frame.stream_op_id) {
                            for h in old {
                                h.abort();
                            }
                        }
                        let mut slots = Vec::with_capacity(subs.len());
                        let mut slot_err = None;
                        for _ in 0..subs.len() {
                            match engine.acquire_stream_slot(&p.principal_id) {
                                Ok(g) => slots.push(g),
                                Err(e) => {
                                    slot_err = Some(e);
                                    break;
                                }
                            }
                        }
                        if let Some(e) = slot_err {
                            push_err(frame.stream_op_id, e);
                            continue;
                        }

                        let op_id = frame.stream_op_id;
                        let mut handles = Vec::with_capacity(subs.len());
                        for (sub, slot) in subs.into_iter().zip(slots.into_iter()) {
                            let q_tx = out_q.clone();
                            let priv_p = if sub.queue.is_private() {
                                Some(p.clone())
                            } else {
                                None
                            };
                            handles.push(tokio::spawn(async move {
                                let _slot = slot;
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
                                                OutboundItem::Stream(StreamEvent::Snapshot(_)) => {
                                                    assembling_snapshot = false;
                                                }
                                                _ => {}
                                            }
                                            let class = item.traffic_class();
                                            q_tx.push(WsV1OutboundMsg {
                                                op_id,
                                                class,
                                                private_principal: priv_p.clone(),
                                                payload: WsV1OutboundPayload::StreamItem(item),
                                            });
                                            if class == TrafficClass::Bulk {
                                                tokio::task::yield_now().await;
                                            }
                                            if !assembling_snapshot
                                                && _keep.queue.lane_counts().2 == 0
                                                && !deferred_patches.is_empty()
                                            {
                                                for ev in deferred_patches.drain(..) {
                                                    q_tx.push(WsV1OutboundMsg {
                                                        op_id,
                                                        class: TrafficClass::Interactive,
                                                        private_principal: priv_p.clone(),
                                                        payload: WsV1OutboundPayload::StreamItem(
                                                            OutboundItem::Stream(ev),
                                                        ),
                                                    });
                                                }
                                            }
                                        }
                                        Ok(None) => break,
                                        Err(e) => {
                                            q_tx.push(WsV1OutboundMsg {
                                                op_id,
                                                class: TrafficClass::Control,
                                                private_principal: None,
                                                payload: WsV1OutboundPayload::Error(e),
                                            });
                                            break;
                                        }
                                    }
                                }
                            }));
                        }
                        active_sub_tasks.insert(frame.stream_op_id, handles);
                    }
                    Err(e) => push_err(frame.stream_op_id, e),
                }
            }
            MsgType::Unsubscribe => {
                let _ = decode_unsubscribe_v1(is_bin, &raw_payload, &engine.limits);
                if let Some(old) = active_sub_tasks.remove(&frame.stream_op_id) {
                    for h in old {
                        h.abort();
                    }
                }
            }
            MsgType::Invoke => {
                let res = WspEngine::check_scope(scopes, "actions:write")
                    .and_then(|_| decode_invoke_v1(is_bin, &raw_payload, &engine.limits))
                    .and_then(|r| engine.invoke_action(principal, &r));
                match res {
                    Ok(rec) => out_q.push(WsV1OutboundMsg {
                        op_id: frame.stream_op_id,
                        class: TrafficClass::Interactive,
                        private_principal: Some(principal.clone()),
                        payload: WsV1OutboundPayload::ActionRecord(rec),
                    }),
                    Err(e) => push_err(frame.stream_op_id, e),
                }
            }
            MsgType::ActionStatus => {
                let res = WspEngine::check_scope(scopes, "actions:write")
                    .and_then(|_| {
                        decode_action_status_query_v1(is_bin, &raw_payload, &engine.limits)
                    })
                    .and_then(|q| engine.query_action_status(principal, &q.operation_id));
                match res {
                    Ok(rec) => out_q.push(WsV1OutboundMsg {
                        op_id: frame.stream_op_id,
                        class: TrafficClass::Interactive,
                        private_principal: Some(principal.clone()),
                        payload: WsV1OutboundPayload::ActionRecord(rec),
                    }),
                    Err(e) => push_err(frame.stream_op_id, e),
                }
            }
            MsgType::AiContextOp => {
                let class = if raw_payload.len() > SNAPSHOT_CHUNK_MAX_BYTES {
                    TrafficClass::Bulk
                } else {
                    TrafficClass::Interactive
                };
                let res = WspEngine::check_scope(scopes, "ai:invoke")
                    .and_then(|_| decode_ai_context_req_v1(is_bin, &raw_payload, &engine.limits))
                    .and_then(|r| engine.ai_context_op(principal, &r));
                match res {
                    Ok(rev) => out_q.push(WsV1OutboundMsg {
                        op_id: frame.stream_op_id,
                        class,
                        private_principal: Some(principal.clone()),
                        payload: WsV1OutboundPayload::AiContextRev(rev),
                    }),
                    Err(e) => push_err(frame.stream_op_id, e),
                }
            }
            MsgType::AiInvoke => {
                let res = WspEngine::check_scope(scopes, "ai:invoke")
                    .and_then(|_| decode_ai_invoke_v1(is_bin, &raw_payload, &engine.limits))
                    .and_then(|r| engine.ai_invoke(principal, &r));
                match res {
                    Ok(events) => {
                        for ev in events {
                            out_q.push(WsV1OutboundMsg {
                                op_id: frame.stream_op_id,
                                class: TrafficClass::Interactive,
                                private_principal: Some(principal.clone()),
                                payload: WsV1OutboundPayload::AiEvent(ev),
                            });
                        }
                    }
                    Err(e) => push_err(frame.stream_op_id, e),
                }
            }
            MsgType::AiCancel => {
                let res = WspEngine::check_scope(scopes, "ai:invoke")
                    .and_then(|_| decode_ai_cancel_v1(is_bin, &raw_payload, &engine.limits))
                    .and_then(|r| engine.ai_cancel(principal, &r.invocation_id));
                match res {
                    Ok(events) => {
                        for ev in events {
                            out_q.push(WsV1OutboundMsg {
                                op_id: frame.stream_op_id,
                                class: TrafficClass::Control,
                                private_principal: Some(principal.clone()),
                                payload: WsV1OutboundPayload::AiEvent(ev),
                            });
                        }
                    }
                    Err(e) => push_err(frame.stream_op_id, e),
                }
            }
            MsgType::Heartbeat => {
                match decode_heartbeat_v1(is_bin, &raw_payload, &engine.limits) {
                    Ok(hb) => out_q.push(WsV1OutboundMsg {
                        op_id: frame.stream_op_id,
                        class: TrafficClass::Control,
                        private_principal: None,
                        payload: WsV1OutboundPayload::Heartbeat(HeartbeatMsg {
                            seq: hb.seq,
                            sent_ms: hb.sent_ms,
                            is_pong: true,
                            cursor_digest: hb.cursor_digest,
                        }),
                    }),
                    Err(e) => push_err(frame.stream_op_id, e),
                }
            }
            MsgType::FlowCredit => {
                if let Err(e) = decode_flow_credit_v1(is_bin, &raw_payload, &engine.limits) {
                    push_err(frame.stream_op_id, e);
                }
            }
            MsgType::CursorAck => {
                if let Err(e) = decode_cursor_ack_v1(is_bin, &raw_payload, &engine.limits) {
                    push_err(frame.stream_op_id, e);
                }
            }
            other => {
                push_err(
                    frame.stream_op_id,
                    WspError::new(
                        ErrorCode::InvalidFrame,
                        format!("unexpected v1 ws msg_type {other:?}"),
                    ),
                );
            }
        }
    }

    if let Some((pid, inv_id)) = rev_inv_id {
        engine.auth.unregister_invalidator(&pid, inv_id);
    }
    for (_, handles) in active_sub_tasks {
        for h in handles {
            h.abort();
        }
    }
    out_q.close();
    let _ = writer_task.await;
}

// ============================================================================
// Matched Native Secure WebSocket Client (`wss-json` & `wss-bin`)
// ============================================================================

#[derive(Debug, Clone)]
enum WsInboundMsg {
    V0(WsEnvelope),
    V1Stream(ClientStreamItem),
    V1Action(ActionRecord),
    V1AiCtx(AiContextRevision),
    V1AiEvent(AiEvent),
    V1Heartbeat(HeartbeatMsg),
    V1Error(ErrorMsg),
}

enum WsClientOutCmd {
    Text(String),
    BinInvoke {
        op_id: u64,
        req: InvokeReq,
        exts: Vec<ExtensionTlv>,
    },
    BinStatus {
        op_id: u64,
        q: ActionStatusQuery,
    },
    BinSubscribe {
        op_id: u64,
        req: SubscribeReq,
        exts: Vec<ExtensionTlv>,
    },
    BinAiCtx {
        op_id: u64,
        req: AiContextOpReq,
    },
    BinAiInvoke {
        op_id: u64,
        req: AiInvokeReq,
    },
    BinAiCancel {
        op_id: u64,
        req: AiCancelReq,
    },
    BinHeartbeat {
        op_id: u64,
        hb: HeartbeatMsg,
    },
    BinRaw(Vec<u8>),
}

pub struct WsWspClient {
    pub auth_ok: AuthOkResp,
    pub auth_ok_v1: Option<AuthOkRespV1>,
    out_tx: mpsc::Sender<WsClientOutCmd>,
    pending_rpc: Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<WsInboundMsg>>>>,
    next_op_id: AtomicU64,
    is_v1: bool,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

pub struct WsSubStream {
    rx: mpsc::UnboundedReceiver<WsInboundMsg>,
    reassembler: SnapshotReassembler,
    pending_items: VecDeque<ClientStreamItem>,
}

impl WsSubStream {
    pub async fn next_item(&mut self) -> Result<Option<ClientStreamItem>, WspError> {
        if let Some(item) = self.pending_items.pop_front() {
            return Ok(Some(item));
        }
        while let Some(msg) = self.rx.recv().await {
            match msg {
                WsInboundMsg::V0(env) => match env.msg_type {
                    MsgType::Snapshot => {
                        let s: SnapshotMsg = serde_json::from_value(env.payload).map_err(|e| {
                            WspError::new(ErrorCode::InvalidFrame, format!("snap: {e}"))
                        })?;
                        return Ok(Some(ClientStreamItem::Snapshot(s)));
                    }
                    MsgType::Patch => {
                        let p: PatchMsg = serde_json::from_value(env.payload).map_err(|e| {
                            WspError::new(ErrorCode::InvalidFrame, format!("patch: {e}"))
                        })?;
                        return Ok(Some(ClientStreamItem::Patch(p)));
                    }
                    MsgType::Reset => {
                        let r: ResetMsg = serde_json::from_value(env.payload).map_err(|e| {
                            WspError::new(ErrorCode::InvalidFrame, format!("reset: {e}"))
                        })?;
                        return Ok(Some(ClientStreamItem::Reset(r)));
                    }
                    MsgType::Error => {
                        let e: ErrorMsg = serde_json::from_value(env.payload).map_err(|e| {
                            WspError::new(ErrorCode::InvalidFrame, format!("err: {e}"))
                        })?;
                        return Ok(Some(ClientStreamItem::Error(e)));
                    }
                    other => {
                        return Err(WspError::new(
                            ErrorCode::InvalidFrame,
                            format!("unexpected ws stream msg {other:?}"),
                        ))
                    }
                },
                WsInboundMsg::V1Stream(item) => match item {
                    ClientStreamItem::Patch(p) => {
                        if let Some(ready) = self.reassembler.push_patch(p) {
                            return Ok(Some(ClientStreamItem::Patch(ready)));
                        }
                    }
                    other => return Ok(Some(other)),
                },
                WsInboundMsg::V1Error(e) => return Ok(Some(ClientStreamItem::Error(e))),
                _ => {
                    return Err(WspError::new(
                        ErrorCode::InvalidFrame,
                        "unexpected non-stream ws inbound item",
                    ))
                }
            }
        }
        Ok(None)
    }
}

impl WsWspClient {
    pub async fn connect(
        server_addr: SocketAddr,
        token: &str,
        tls: &LabTlsMaterial,
    ) -> Result<Self, WspError> {
        let tcp = TcpStream::connect(server_addr)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ws tcp connect: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let tls_cfg = tls.build_client_config(vec![ALPN_HTTP11.to_vec()]);
        let connector = TlsConnector::from(tls_cfg);
        let tls_stream = connector
            .connect(LabTlsMaterial::server_name(), tcp)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ws tls handshake: {e}")))?;
        let url = format!("wss://localhost:{}/ws", server_addr.port());
        let (ws_stream, _resp) = tokio_tungstenite::client_async(url, tls_stream)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ws upgrade: {e}")))?;

        let (mut write, mut read) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::channel::<WsClientOutCmd>(256);
        let pending_rpc: Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<WsInboundMsg>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let writer_task = tokio::spawn(async move {
            while let Some(cmd) = out_rx.recv().await {
                if let WsClientOutCmd::Text(txt) = cmd {
                    if write.send(Message::Text(txt.into())).await.is_err() {
                        break;
                    }
                }
            }
            let _ = write.close().await;
        });

        let pending_clone = pending_rpc.clone();
        let reader_task = tokio::spawn(async move {
            while let Some(Ok(msg)) = read.next().await {
                if let Message::Text(t) = msg {
                    if let Ok(env) = serde_json::from_str::<WsEnvelope>(&t) {
                        let map = pending_clone.lock().await;
                        if let Some(tx) = map.get(&env.op_id) {
                            let _ = tx.send(WsInboundMsg::V0(env));
                        }
                    }
                }
            }
            pending_clone.lock().await.clear();
        });

        // Authenticate with op_id = 1
        let (tx, mut rx) = mpsc::unbounded_channel();
        pending_rpc.lock().await.insert(1, tx);
        let auth_env = WsEnvelope {
            v: WIRE_VERSION,
            msg_type: MsgType::Auth,
            op_id: 1,
            extensions: Vec::new(),
            payload: serde_json::to_value(AuthReq {
                token: token.to_string(),
            })
            .unwrap(),
        };
        out_tx
            .send(WsClientOutCmd::Text(serde_json::to_string(&auth_env).unwrap()))
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send auth"))?;

        let Some(WsInboundMsg::V0(resp)) = rx.recv().await else {
            return Err(WspError::new(ErrorCode::Unauthorized, "ws auth eof"));
        };
        pending_rpc.lock().await.remove(&1);

        let auth_ok = match resp.msg_type {
            MsgType::AuthOk => serde_json::from_value::<AuthOkResp>(resp.payload)
                .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("auth ok: {e}")))?,
            MsgType::Error => {
                let err: ErrorMsg = serde_json::from_value(resp.payload).unwrap();
                return Err(WspError::new(err.code, err.message));
            }
            other => {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected auth resp {other:?}"),
                ))
            }
        };

        Ok(Self {
            auth_ok,
            auth_ok_v1: None,
            out_tx,
            pending_rpc,
            next_op_id: AtomicU64::new(2),
            is_v1: false,
            reader_task,
            writer_task,
        })
    }

    pub async fn connect_v1(
        server_addr: SocketAddr,
        token: &str,
        tls: &LabTlsMaterial,
        limits: Limits,
        capabilities: Capabilities,
    ) -> Result<Self, WspError> {
        let tcp = TcpStream::connect(server_addr)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ws tcp connect: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let tls_cfg = tls.build_client_config(vec![ALPN_HTTP11.to_vec()]);
        let connector = TlsConnector::from(tls_cfg);
        let tls_stream = connector
            .connect(LabTlsMaterial::server_name(), tcp)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ws tls handshake: {e}")))?;

        let req = tokio_tungstenite::tungstenite::http::Request::builder()
            .uri(format!("wss://localhost:{}/ws", server_addr.port()))
            .header("Host", format!("localhost:{}", server_addr.port()))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header(
                "Sec-WebSocket-Key",
                tokio_tungstenite::tungstenite::handshake::client::generate_key(),
            )
            .header("Sec-WebSocket-Protocol", WS_SUBPROTOCOL_V1_BIN)
            .body(())
            .unwrap();
        let (ws_stream, _) = tokio_tungstenite::client_async(req, tls_stream)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ws v1 upgrade: {e}")))?;

        let (mut write, mut read) = ws_stream.split();

        // Send AuthReqV1 on op_id = 1 directly before spawning reader/writer loops
        let mut init_codec = CodecStreamState::new(
            OptimizationFlags {
                compact_binary_delta: capabilities.compact_binary_delta,
                compression_mode: CompressionMode::None,
                stream_isolation: capabilities.stream_isolation,
            },
            limits.clone(),
        );
        let auth_bytes = encode_auth_req_v1(
            &mut init_codec,
            1,
            &AuthReqV1 {
                token: token.to_string(),
                capabilities: Some(capabilities.clone()),
            },
            Vec::new(),
        )?;
        write
            .send(Message::Binary(auth_bytes.into()))
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws v1 send auth"))?;

        let auth_resp_raw = loop {
            match read.next().await {
                Some(Ok(Message::Binary(b))) => break b.to_vec(),
                Some(Ok(Message::Close(_))) | None => {
                    return Err(WspError::new(ErrorCode::Unauthorized, "ws v1 auth eof"));
                }
                Some(Ok(_)) => continue,
                Some(Err(e)) => {
                    return Err(WspError::new(
                        ErrorCode::InvalidFrame,
                        format!("ws v1 auth read: {e}"),
                    ))
                }
            }
        };

        let resp_frame = WireFrameV1::decode_slice(&auth_resp_raw, &limits)?;
        let resp_payload = init_codec.decode_frame_payload(&resp_frame)?;
        let is_bin = (resp_frame.flags & FLAG_BINARY_PAYLOAD) != 0;
        let auth_ok_v1 = match resp_frame.msg_type {
            MsgType::AuthOk => decode_auth_ok_v1(is_bin, &resp_payload, &limits)?,
            MsgType::Error => {
                let err = decode_error_v1(is_bin, &resp_payload, &limits)?;
                return Err(WspError::new(err.code, err.message));
            }
            other => {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected ws v1 auth resp {other:?}"),
                ))
            }
        };

        let negotiated = auth_ok_v1.negotiated.clone();
        let (c2s_mac, s2c_mac) = if negotiated.auth_mac {
            let b64 = auth_ok_v1.frame_mac_key_b64.as_deref().ok_or_else(|| {
                WspError::new(ErrorCode::Unauthorized, "missing frame_mac_key_b64 in wss-bin AuthOk")
            })?;
            let key = decode_mac_key_b64(b64)?;
            let (c, s) = build_mac_pair(key, &auth_ok_v1.session_id, auth_ok_v1.auth_epoch, false);
            (Some(c), Some(s))
        } else {
            (None, None)
        };

        let opts = negotiated.to_flags();
        let mut c2s_codec = CodecStreamState::new(opts, limits.clone());
        c2s_codec.send_seq = 1; // seq 0 used for Auth

        let mut s2c_codec = CodecStreamState::new(opts, limits.clone());
        s2c_codec.expected_recv_seq = 1; // seq 0 used for AuthOk

        let (out_tx, mut out_rx) = mpsc::channel::<WsClientOutCmd>(256);
        let pending_rpc: Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<WsInboundMsg>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let writer_task = tokio::spawn(async move {
            while let Some(cmd) = out_rx.recv().await {
                let bytes_res = match cmd {
                    WsClientOutCmd::BinSubscribe { op_id, req, exts } => {
                        encode_subscribe_v1(&mut c2s_codec, op_id, &req, exts, c2s_mac.as_ref())
                    }
                    WsClientOutCmd::BinInvoke { op_id, req, exts } => {
                        encode_invoke_v1(&mut c2s_codec, op_id, &req, exts, c2s_mac.as_ref())
                    }
                    WsClientOutCmd::BinStatus { op_id, q } => encode_action_status_query_v1(
                        &mut c2s_codec,
                        op_id,
                        &q,
                        c2s_mac.as_ref(),
                    ),
                    WsClientOutCmd::BinAiCtx { op_id, req } => {
                        encode_ai_context_req_v1(&mut c2s_codec, op_id, &req, c2s_mac.as_ref())
                    }
                    WsClientOutCmd::BinAiInvoke { op_id, req } => {
                        encode_ai_invoke_v1(&mut c2s_codec, op_id, &req, c2s_mac.as_ref())
                    }
                    WsClientOutCmd::BinAiCancel { op_id, req } => {
                        encode_ai_cancel_v1(&mut c2s_codec, op_id, &req, c2s_mac.as_ref())
                    }
                    WsClientOutCmd::BinHeartbeat { op_id, hb } => {
                        encode_heartbeat_v1(&mut c2s_codec, op_id, &hb, c2s_mac.as_ref())
                    }
                    WsClientOutCmd::BinRaw(raw) => Ok(raw),
                    WsClientOutCmd::Text(_) => continue,
                };
                if let Ok(bytes) = bytes_res {
                    if write.send(Message::Binary(bytes.into())).await.is_err() {
                        break;
                    }
                }
            }
            let _ = write.close().await;
        });

        let pending_clone = pending_rpc.clone();
        let reader_task = tokio::spawn(async move {
            let mut reassemblers: HashMap<(u64, ResourceKind), SnapshotReassembler> = HashMap::new();
            while let Some(Ok(msg)) = read.next().await {
                let Message::Binary(b) = msg else {
                    continue;
                };
                let frame = match WireFrameV1::decode_slice_with_mac(&b, &limits, s2c_mac.as_ref()) {
                    Ok(f) => f,
                    Err(e) => {
                        let err_msg = WsInboundMsg::V1Error(ErrorMsg {
                            code: e.code,
                            message: e.message,
                        });
                        let map = pending_clone.lock().await;
                        for tx in map.values() {
                            let _ = tx.send(err_msg.clone());
                        }
                        continue;
                    }
                };
                let op_id = frame.stream_op_id;
                let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;

                let inbound_items: Vec<WsInboundMsg> = match frame.msg_type {
                    MsgType::Snapshot | MsgType::Patch | MsgType::Reset => {
                        match s2c_codec.decode_stream_event_v1(&frame) {
                            Ok(StreamEvent::Snapshot(s)) => {
                                let ready = reassemblers
                                    .entry((op_id, s.resource.clone()))
                                    .or_default()
                                    .complete_snapshot(&s);
                                let mut items = vec![WsInboundMsg::V1Stream(
                                    ClientStreamItem::Snapshot(s),
                                )];
                                for p in ready {
                                    items.push(WsInboundMsg::V1Stream(ClientStreamItem::Patch(p)));
                                }
                                items
                            }
                            Ok(StreamEvent::Patch(p)) => {
                                let reasm =
                                    reassemblers.entry((op_id, p.resource.clone())).or_default();
                                match reasm.push_patch(p) {
                                    Some(ready) => {
                                        vec![WsInboundMsg::V1Stream(ClientStreamItem::Patch(ready))]
                                    }
                                    None => vec![],
                                }
                            }
                            Ok(StreamEvent::Reset(r)) => {
                                reassemblers
                                    .entry((op_id, r.resource.clone()))
                                    .or_default()
                                    .mark_awaiting_snapshot();
                                vec![WsInboundMsg::V1Stream(ClientStreamItem::Reset(r))]
                            }
                            Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                                code: e.code,
                                message: e.message,
                            })],
                        }
                    }
                    MsgType::SnapshotChunk => match s2c_codec.decode_frame_payload(&frame) {
                        Ok(raw) => match decode_snapshot_chunk_v1(is_bin, &raw, &limits) {
                            Ok(chunk) => {
                                s2c_codec
                                    .recv_deltas
                                    .seed_from_snapshot(&chunk.resource, &chunk.records);
                                let reasm = reassemblers
                                    .entry((op_id, chunk.resource.clone()))
                                    .or_default();
                                match reasm.push_chunk(chunk) {
                                    Ok(Some((snap, patches))) => {
                                        let mut items = vec![WsInboundMsg::V1Stream(
                                            ClientStreamItem::Snapshot(snap),
                                        )];
                                        for p in patches {
                                            items.push(WsInboundMsg::V1Stream(
                                                ClientStreamItem::Patch(p),
                                            ));
                                        }
                                        items
                                    }
                                    Ok(None) => vec![],
                                    Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                                        code: e.code,
                                        message: e.message,
                                    })],
                                }
                            }
                            Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                                code: e.code,
                                message: e.message,
                            })],
                        },
                        Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                            code: e.code,
                            message: e.message,
                        })],
                    },
                    MsgType::ActionStatus => match s2c_codec.decode_frame_payload(&frame) {
                        Ok(raw) => match decode_action_record_v1(is_bin, &raw, &limits) {
                            Ok(rec) => vec![WsInboundMsg::V1Action(rec)],
                            Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                                code: e.code,
                                message: e.message,
                            })],
                        },
                        Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                            code: e.code,
                            message: e.message,
                        })],
                    },
                    MsgType::AiContextOp => match s2c_codec.decode_frame_payload(&frame) {
                        Ok(raw) => match decode_ai_context_rev_v1(is_bin, &raw, &limits) {
                            Ok(rev) => vec![WsInboundMsg::V1AiCtx(rev)],
                            Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                                code: e.code,
                                message: e.message,
                            })],
                        },
                        Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                            code: e.code,
                            message: e.message,
                        })],
                    },
                    MsgType::AiEvent => match s2c_codec.decode_frame_payload(&frame) {
                        Ok(raw) => match decode_ai_event_v1(is_bin, &raw, &limits) {
                            Ok(ev) => vec![WsInboundMsg::V1AiEvent(ev)],
                            Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                                code: e.code,
                                message: e.message,
                            })],
                        },
                        Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                            code: e.code,
                            message: e.message,
                        })],
                    },
                    MsgType::Heartbeat => match s2c_codec.decode_frame_payload(&frame) {
                        Ok(raw) => match decode_heartbeat_v1(is_bin, &raw, &limits) {
                            Ok(hb) => vec![WsInboundMsg::V1Heartbeat(hb)],
                            Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                                code: e.code,
                                message: e.message,
                            })],
                        },
                        Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                            code: e.code,
                            message: e.message,
                        })],
                    },
                    MsgType::Error => match s2c_codec.decode_frame_payload(&frame) {
                        Ok(raw) => match decode_error_v1(is_bin, &raw, &limits) {
                            Ok(err) => vec![WsInboundMsg::V1Error(err)],
                            Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                                code: e.code,
                                message: e.message,
                            })],
                        },
                        Err(e) => vec![WsInboundMsg::V1Error(ErrorMsg {
                            code: e.code,
                            message: e.message,
                        })],
                    },
                    _ => vec![],
                };

                if !inbound_items.is_empty() {
                    let map = pending_clone.lock().await;
                    if let Some(tx) = map.get(&op_id) {
                        for item in inbound_items {
                            let _ = tx.send(item);
                        }
                    } else if op_id == 0 {
                        // Broadcast connection-level error to any waiting streams
                        for tx in map.values() {
                            for item in &inbound_items {
                                let _ = tx.send(item.clone());
                            }
                        }
                    }
                }
            }
            pending_clone.lock().await.clear();
        });

        let auth_ok = auth_ok_v1_to_v0(&auth_ok_v1);
        Ok(Self {
            auth_ok,
            auth_ok_v1: Some(auth_ok_v1),
            out_tx,
            pending_rpc,
            next_op_id: AtomicU64::new(2),
            is_v1: true,
            reader_task,
            writer_task,
        })
    }

    pub async fn subscribe(
        &self,
        req: &SubscribeReq,
        extensions: Vec<ExtensionTlv>,
    ) -> Result<WsSubStream, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
        if self.is_v1 {
            self.out_tx
                .send(WsClientOutCmd::BinSubscribe {
                    op_id,
                    req: req.clone(),
                    exts: extensions,
                })
                .await
                .map_err(|_| WspError::new(ErrorCode::InternalError, "ws v1 send sub"))?;
        } else {
            let env = WsEnvelope {
                v: WIRE_VERSION,
                msg_type: MsgType::Subscribe,
                op_id,
                extensions,
                payload: serde_json::to_value(req).unwrap(),
            };
            self.out_tx
                .send(WsClientOutCmd::Text(serde_json::to_string(&env).unwrap()))
                .await
                .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send sub"))?;
        }
        Ok(WsSubStream {
            rx,
            reassembler: SnapshotReassembler::new(),
            pending_items: VecDeque::new(),
        })
    }

    pub async fn heartbeat(
        &self,
        seq: u64,
        cursor_digest: Option<String>,
    ) -> Result<HeartbeatMsg, WspError> {
        if !self.is_v1 {
            return Err(WspError::new(
                ErrorCode::UnsupportedRequiredFeature,
                "heartbeat requires wss-bin v1",
            ));
        }
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
        let hb = HeartbeatMsg {
            seq,
            sent_ms: crate::storage::now_ms(),
            is_pong: false,
            cursor_digest,
        };
        self.out_tx
            .send(WsClientOutCmd::BinHeartbeat { op_id, hb })
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws v1 send hb"))?;
        let resp = rx
            .recv()
            .await
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "ws hb eof"))?;
        self.pending_rpc.lock().await.remove(&op_id);
        match resp {
            WsInboundMsg::V1Heartbeat(h) => Ok(h),
            WsInboundMsg::V1Error(e) => Err(WspError::new(e.code, e.message)),
            _ => Err(WspError::new(ErrorCode::InvalidFrame, "unexpected hb resp")),
        }
    }

    pub async fn send_raw_v1_bytes(&self, raw: Vec<u8>) -> Result<(), WspError> {
        self.out_tx
            .send(WsClientOutCmd::BinRaw(raw))
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send raw"))
    }

    pub async fn invoke_action(
        &self,
        req: &InvokeReq,
        extensions: Vec<ExtensionTlv>,
    ) -> Result<ActionRecord, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
        if self.is_v1 {
            self.out_tx
                .send(WsClientOutCmd::BinInvoke {
                    op_id,
                    req: req.clone(),
                    exts: extensions,
                })
                .await
                .map_err(|_| WspError::new(ErrorCode::InternalError, "ws v1 send invoke"))?;
            let resp = rx
                .recv()
                .await
                .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "ws invoke eof"))?;
            self.pending_rpc.lock().await.remove(&op_id);
            return match resp {
                WsInboundMsg::V1Action(r) => Ok(r),
                WsInboundMsg::V1Error(e) => Err(WspError::new(e.code, e.message)),
                _ => Err(WspError::new(ErrorCode::InvalidFrame, "unexpected invoke resp")),
            };
        }

        let env = WsEnvelope {
            v: WIRE_VERSION,
            msg_type: MsgType::Invoke,
            op_id,
            extensions,
            payload: serde_json::to_value(req).unwrap(),
        };
        self.out_tx
            .send(WsClientOutCmd::Text(serde_json::to_string(&env).unwrap()))
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send invoke"))?;
        let resp = rx
            .recv()
            .await
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "ws invoke eof"))?;
        self.pending_rpc.lock().await.remove(&op_id);
        match resp {
            WsInboundMsg::V0(env) => match env.msg_type {
                MsgType::ActionStatus => serde_json::from_value(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("rec: {e}"))),
                MsgType::Error => {
                    let err: ErrorMsg = serde_json::from_value(env.payload).unwrap();
                    Err(WspError::new(err.code, err.message))
                }
                other => Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected {other:?}"),
                )),
            },
            _ => Err(WspError::new(ErrorCode::InvalidFrame, "unexpected resp")),
        }
    }

    pub async fn query_action_status(&self, operation_id: &str) -> Result<ActionRecord, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
        if self.is_v1 {
            self.out_tx
                .send(WsClientOutCmd::BinStatus {
                    op_id,
                    q: ActionStatusQuery {
                        operation_id: operation_id.to_string(),
                    },
                })
                .await
                .map_err(|_| WspError::new(ErrorCode::InternalError, "ws v1 send status"))?;
            let resp = rx
                .recv()
                .await
                .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "ws status eof"))?;
            self.pending_rpc.lock().await.remove(&op_id);
            return match resp {
                WsInboundMsg::V1Action(r) => Ok(r),
                WsInboundMsg::V1Error(e) => Err(WspError::new(e.code, e.message)),
                _ => Err(WspError::new(ErrorCode::InvalidFrame, "unexpected status resp")),
            };
        }

        let env = WsEnvelope {
            v: WIRE_VERSION,
            msg_type: MsgType::ActionStatus,
            op_id,
            extensions: Vec::new(),
            payload: serde_json::to_value(ActionStatusQuery {
                operation_id: operation_id.to_string(),
            })
            .unwrap(),
        };
        self.out_tx
            .send(WsClientOutCmd::Text(serde_json::to_string(&env).unwrap()))
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send status"))?;
        let resp = rx
            .recv()
            .await
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "ws status eof"))?;
        self.pending_rpc.lock().await.remove(&op_id);
        match resp {
            WsInboundMsg::V0(env) => match env.msg_type {
                MsgType::ActionStatus => serde_json::from_value(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("rec: {e}"))),
                MsgType::Error => {
                    let err: ErrorMsg = serde_json::from_value(env.payload).unwrap();
                    Err(WspError::new(err.code, err.message))
                }
                other => Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected {other:?}"),
                )),
            },
            _ => Err(WspError::new(ErrorCode::InvalidFrame, "unexpected resp")),
        }
    }

    pub async fn ai_context_op(
        &self,
        req: &AiContextOpReq,
    ) -> Result<AiContextRevision, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
        if self.is_v1 {
            self.out_tx
                .send(WsClientOutCmd::BinAiCtx {
                    op_id,
                    req: req.clone(),
                })
                .await
                .map_err(|_| WspError::new(ErrorCode::InternalError, "ws v1 send ai ctx"))?;
            let resp = rx
                .recv()
                .await
                .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "ws ai ctx eof"))?;
            self.pending_rpc.lock().await.remove(&op_id);
            return match resp {
                WsInboundMsg::V1AiCtx(r) => Ok(r),
                WsInboundMsg::V1Error(e) => Err(WspError::new(e.code, e.message)),
                _ => Err(WspError::new(ErrorCode::InvalidFrame, "unexpected ai ctx resp")),
            };
        }

        let env = WsEnvelope {
            v: WIRE_VERSION,
            msg_type: MsgType::AiContextOp,
            op_id,
            extensions: Vec::new(),
            payload: serde_json::to_value(req).unwrap(),
        };
        self.out_tx
            .send(WsClientOutCmd::Text(serde_json::to_string(&env).unwrap()))
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send ai ctx"))?;
        let resp = rx
            .recv()
            .await
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "ws ai ctx eof"))?;
        self.pending_rpc.lock().await.remove(&op_id);
        match resp {
            WsInboundMsg::V0(env) => match env.msg_type {
                MsgType::AiContextOp => serde_json::from_value(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("ctx: {e}"))),
                MsgType::Error => {
                    let err: ErrorMsg = serde_json::from_value(env.payload).unwrap();
                    Err(WspError::new(err.code, err.message))
                }
                other => Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("unexpected {other:?}"),
                )),
            },
            _ => Err(WspError::new(ErrorCode::InvalidFrame, "unexpected resp")),
        }
    }

    pub async fn ai_invoke(&self, req: &AiInvokeReq) -> Result<Vec<AiEvent>, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
        if self.is_v1 {
            self.out_tx
                .send(WsClientOutCmd::BinAiInvoke {
                    op_id,
                    req: req.clone(),
                })
                .await
                .map_err(|_| WspError::new(ErrorCode::InternalError, "ws v1 send ai inv"))?;
            let mut events = Vec::new();
            while let Some(resp) = rx.recv().await {
                match resp {
                    WsInboundMsg::V1AiEvent(ev) => {
                        let done = matches!(ev.kind, AiEventKind::Done | AiEventKind::Cancelled);
                        events.push(ev);
                        if done {
                            break;
                        }
                    }
                    WsInboundMsg::V1Error(e) => {
                        self.pending_rpc.lock().await.remove(&op_id);
                        return Err(WspError::new(e.code, e.message));
                    }
                    _ => break,
                }
            }
            self.pending_rpc.lock().await.remove(&op_id);
            return Ok(events);
        }

        let env = WsEnvelope {
            v: WIRE_VERSION,
            msg_type: MsgType::AiInvoke,
            op_id,
            extensions: Vec::new(),
            payload: serde_json::to_value(req).unwrap(),
        };
        self.out_tx
            .send(WsClientOutCmd::Text(serde_json::to_string(&env).unwrap()))
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send ai inv"))?;
        let mut events = Vec::new();
        while let Some(resp) = rx.recv().await {
            match resp {
                WsInboundMsg::V0(env) => match env.msg_type {
                    MsgType::AiEvent => {
                        let ev: AiEvent = serde_json::from_value(env.payload).map_err(|e| {
                            WspError::new(ErrorCode::InvalidFrame, format!("ai ev: {e}"))
                        })?;
                        let is_terminal =
                            matches!(ev.kind, AiEventKind::Done | AiEventKind::Cancelled);
                        events.push(ev);
                        if is_terminal {
                            break;
                        }
                    }
                    MsgType::Error => {
                        let err: ErrorMsg = serde_json::from_value(env.payload).unwrap();
                        self.pending_rpc.lock().await.remove(&op_id);
                        return Err(WspError::new(err.code, err.message));
                    }
                    _ => break,
                },
                _ => break,
            }
        }
        self.pending_rpc.lock().await.remove(&op_id);
        Ok(events)
    }

    pub async fn ai_cancel(&self, invocation_id: &str) -> Result<Vec<AiEvent>, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
        if self.is_v1 {
            self.out_tx
                .send(WsClientOutCmd::BinAiCancel {
                    op_id,
                    req: AiCancelReq {
                        invocation_id: invocation_id.to_string(),
                    },
                })
                .await
                .map_err(|_| WspError::new(ErrorCode::InternalError, "ws v1 send ai cancel"))?;
            let mut events = Vec::new();
            while let Some(resp) = rx.recv().await {
                match resp {
                    WsInboundMsg::V1AiEvent(ev) => {
                        let done = ev.kind == AiEventKind::Cancelled;
                        events.push(ev);
                        if done {
                            break;
                        }
                    }
                    WsInboundMsg::V1Error(e) => {
                        self.pending_rpc.lock().await.remove(&op_id);
                        return Err(WspError::new(e.code, e.message));
                    }
                    _ => break,
                }
            }
            self.pending_rpc.lock().await.remove(&op_id);
            return Ok(events);
        }

        let env = WsEnvelope {
            v: WIRE_VERSION,
            msg_type: MsgType::AiCancel,
            op_id,
            extensions: Vec::new(),
            payload: serde_json::to_value(AiCancelReq {
                invocation_id: invocation_id.to_string(),
            })
            .unwrap(),
        };
        self.out_tx
            .send(WsClientOutCmd::Text(serde_json::to_string(&env).unwrap()))
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send ai cancel"))?;
        let mut events = Vec::new();
        while let Some(resp) = rx.recv().await {
            match resp {
                WsInboundMsg::V0(env) => match env.msg_type {
                    MsgType::AiEvent => {
                        let ev: AiEvent = serde_json::from_value(env.payload).unwrap();
                        let done = ev.kind == AiEventKind::Cancelled;
                        events.push(ev);
                        if done {
                            break;
                        }
                    }
                    MsgType::Error => {
                        let err: ErrorMsg = serde_json::from_value(env.payload).unwrap();
                        self.pending_rpc.lock().await.remove(&op_id);
                        return Err(WspError::new(err.code, err.message));
                    }
                    _ => break,
                },
                _ => break,
            }
        }
        self.pending_rpc.lock().await.remove(&op_id);
        Ok(events)
    }

    pub fn close(self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}
