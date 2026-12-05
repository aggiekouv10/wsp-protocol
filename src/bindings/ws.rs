use crate::bindings::{encode_stream_event, ClientStreamItem};
use crate::contract::{
    check_json_depth, validate_extensions, ActionRecord, ActionStatusQuery, AiCancelReq,
    AiContextOpReq, AiContextRevision, AiEvent, AiInvokeReq, AuthOkResp, AuthReq, ErrorCode,
    ErrorMsg, ExtensionTlv, InvokeReq, Limits, MsgType, PatchMsg, ResetMsg, SnapshotMsg,
    SubscribeReq, WspError, WsEnvelope, ALPN_HTTP11, WIRE_VERSION,
};
use crate::engine::WspEngine;
use crate::tls::{diagnostics_from_rustls_server, LabTlsMaterial};
use futures_util::{SinkExt, StreamExt};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_rustls::{TlsAcceptor, TlsConnector};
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
                            if let Ok(ws_stream) = tokio_tungstenite::accept_async_with_config(tls_stream, Some(ws_cfg)).await {
                                handle_ws_connection(ws_stream, eng, diag).await;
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
    private_principal: Option<crate::auth::Principal>,
}

async fn handle_ws_connection(
    ws: tokio_tungstenite::WebSocketStream<tokio_rustls::server::TlsStream<TcpStream>>,
    engine: WspEngine,
    tls_diag: crate::contract::TlsDiagnostics,
) {
    let (mut ws_write, mut ws_read) = ws.split();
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
    let mut active_sub_tasks: HashMap<u64, tokio::task::JoinHandle<()>> = HashMap::new();

    while let Some(Ok(msg)) = ws_read.next().await {
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Binary(b) => match String::from_utf8(b.to_vec()) {
                Ok(s) => s,
                Err(_) => continue,
            },
            Message::Close(_) => break,
            _ => continue,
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
                .and_then(|r| engine.auth.authenticate(&r.token));
            match auth_res {
                Ok((p, epoch)) => {
                    let resp = AuthOkResp {
                        principal_id: p.principal_id.clone(),
                        tenant_id: p.tenant_id.clone(),
                        auth_epoch: epoch,
                        tls: tls_diag.clone(),
                    };
                    authed_principal = Some(p);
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
                let res = serde_json::from_value::<InvokeReq>(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("invoke: {e}")))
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
                let res = serde_json::from_value::<ActionStatusQuery>(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("status: {e}")))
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
                let res = serde_json::from_value::<AiContextOpReq>(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("ai ctx: {e}")))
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
                let res = serde_json::from_value::<AiInvokeReq>(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("ai inv: {e}")))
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
                let res = serde_json::from_value::<AiCancelReq>(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("ai cancel: {e}")))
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
// Matched Native Secure WebSocket Client
// ============================================================================

pub struct WsWspClient {
    pub auth_ok: AuthOkResp,
    out_tx: mpsc::Sender<String>,
    pending_rpc: Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<WsEnvelope>>>>,
    next_op_id: AtomicU64,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

pub struct WsSubStream {
    rx: mpsc::UnboundedReceiver<WsEnvelope>,
}

impl WsSubStream {
    pub async fn next_item(&mut self) -> Result<Option<ClientStreamItem>, WspError> {
        let Some(env) = self.rx.recv().await else {
            return Ok(None);
        };
        match env.msg_type {
            MsgType::Snapshot => {
                let s: SnapshotMsg = serde_json::from_value(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("snap: {e}")))?;
                Ok(Some(ClientStreamItem::Snapshot(s)))
            }
            MsgType::Patch => {
                let p: PatchMsg = serde_json::from_value(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("patch: {e}")))?;
                Ok(Some(ClientStreamItem::Patch(p)))
            }
            MsgType::Reset => {
                let r: ResetMsg = serde_json::from_value(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("reset: {e}")))?;
                Ok(Some(ClientStreamItem::Reset(r)))
            }
            MsgType::Error => {
                let e: ErrorMsg = serde_json::from_value(env.payload)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("err: {e}")))?;
                Ok(Some(ClientStreamItem::Error(e)))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected ws stream msg {other:?}"),
            )),
        }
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
        let (out_tx, mut out_rx) = mpsc::channel::<String>(256);
        let pending_rpc: Arc<Mutex<HashMap<u64, mpsc::UnboundedSender<WsEnvelope>>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let writer_task = tokio::spawn(async move {
            while let Some(txt) = out_rx.recv().await {
                if write.send(Message::Text(txt.into())).await.is_err() {
                    break;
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
                            let _ = tx.send(env);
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
            .send(serde_json::to_string(&auth_env).unwrap())
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send auth"))?;

        let resp = rx
            .recv()
            .await
            .ok_or_else(|| WspError::new(ErrorCode::Unauthorized, "ws auth eof"))?;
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
            out_tx,
            pending_rpc,
            next_op_id: AtomicU64::new(2),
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
        let env = WsEnvelope {
            v: WIRE_VERSION,
            msg_type: MsgType::Subscribe,
            op_id,
            extensions,
            payload: serde_json::to_value(req).unwrap(),
        };
        self.out_tx
            .send(serde_json::to_string(&env).unwrap())
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send sub"))?;
        Ok(WsSubStream { rx })
    }

    pub async fn invoke_action(
        &self,
        req: &InvokeReq,
        extensions: Vec<ExtensionTlv>,
    ) -> Result<ActionRecord, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
        let env = WsEnvelope {
            v: WIRE_VERSION,
            msg_type: MsgType::Invoke,
            op_id,
            extensions,
            payload: serde_json::to_value(req).unwrap(),
        };
        self.out_tx
            .send(serde_json::to_string(&env).unwrap())
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send invoke"))?;
        let resp = rx
            .recv()
            .await
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "ws invoke eof"))?;
        self.pending_rpc.lock().await.remove(&op_id);
        match resp.msg_type {
            MsgType::ActionStatus => serde_json::from_value(resp.payload)
                .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("rec: {e}"))),
            MsgType::Error => {
                let err: ErrorMsg = serde_json::from_value(resp.payload).unwrap();
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected {other:?}"),
            )),
        }
    }

    pub async fn query_action_status(&self, operation_id: &str) -> Result<ActionRecord, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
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
            .send(serde_json::to_string(&env).unwrap())
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send status"))?;
        let resp = rx
            .recv()
            .await
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "ws status eof"))?;
        self.pending_rpc.lock().await.remove(&op_id);
        match resp.msg_type {
            MsgType::ActionStatus => serde_json::from_value(resp.payload)
                .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("rec: {e}"))),
            MsgType::Error => {
                let err: ErrorMsg = serde_json::from_value(resp.payload).unwrap();
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected {other:?}"),
            )),
        }
    }

    pub async fn ai_context_op(
        &self,
        req: &AiContextOpReq,
    ) -> Result<AiContextRevision, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
        let env = WsEnvelope {
            v: WIRE_VERSION,
            msg_type: MsgType::AiContextOp,
            op_id,
            extensions: Vec::new(),
            payload: serde_json::to_value(req).unwrap(),
        };
        self.out_tx
            .send(serde_json::to_string(&env).unwrap())
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send ai ctx"))?;
        let resp = rx
            .recv()
            .await
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "ws ai ctx eof"))?;
        self.pending_rpc.lock().await.remove(&op_id);
        match resp.msg_type {
            MsgType::AiContextOp => serde_json::from_value(resp.payload)
                .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("ctx: {e}"))),
            MsgType::Error => {
                let err: ErrorMsg = serde_json::from_value(resp.payload).unwrap();
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected {other:?}"),
            )),
        }
    }

    pub async fn ai_invoke(&self, req: &AiInvokeReq) -> Result<Vec<AiEvent>, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel();
        self.pending_rpc.lock().await.insert(op_id, tx);
        let env = WsEnvelope {
            v: WIRE_VERSION,
            msg_type: MsgType::AiInvoke,
            op_id,
            extensions: Vec::new(),
            payload: serde_json::to_value(req).unwrap(),
        };
        self.out_tx
            .send(serde_json::to_string(&env).unwrap())
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send ai inv"))?;
        let mut events = Vec::new();
        while let Some(resp) = rx.recv().await {
            match resp.msg_type {
                MsgType::AiEvent => {
                    let ev: AiEvent = serde_json::from_value(resp.payload).map_err(|e| {
                        WspError::new(ErrorCode::InvalidFrame, format!("ai ev: {e}"))
                    })?;
                    let is_terminal = matches!(
                        ev.kind,
                        crate::contract::AiEventKind::Done
                            | crate::contract::AiEventKind::Cancelled
                    );
                    events.push(ev);
                    if is_terminal {
                        break;
                    }
                }
                MsgType::Error => {
                    let err: ErrorMsg = serde_json::from_value(resp.payload).unwrap();
                    self.pending_rpc.lock().await.remove(&op_id);
                    return Err(WspError::new(err.code, err.message));
                }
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
            .send(serde_json::to_string(&env).unwrap())
            .await
            .map_err(|_| WspError::new(ErrorCode::InternalError, "ws send ai cancel"))?;
        let mut events = Vec::new();
        while let Some(resp) = rx.recv().await {
            match resp.msg_type {
                MsgType::AiEvent => {
                    let ev: AiEvent = serde_json::from_value(resp.payload).unwrap();
                    let done = ev.kind == crate::contract::AiEventKind::Cancelled;
                    events.push(ev);
                    if done {
                        break;
                    }
                }
                MsgType::Error => {
                    let err: ErrorMsg = serde_json::from_value(resp.payload).unwrap();
                    self.pending_rpc.lock().await.remove(&op_id);
                    return Err(WspError::new(err.code, err.message));
                }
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
