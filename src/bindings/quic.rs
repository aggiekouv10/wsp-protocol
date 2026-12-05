use crate::bindings::{encode_stream_event, ClientStreamItem};
use crate::contract::{
    parse_bounded_json, ActionRecord, ActionStatusQuery, AiCancelReq, AiContextOpReq,
    AiContextRevision, AiEvent, AiInvokeReq, AuthOkResp, AuthReq, ErrorCode, ErrorMsg,
    ExtensionTlv, InvokeReq, Limits, MsgType, PatchMsg, ResetMsg, SnapshotMsg, SubscribeReq,
    TlsDiagnostics, WireFrame, WspError, ALPN_WSP_LAB, WIRE_VERSION,
};
use crate::engine::WspEngine;
use crate::tls::{diagnostics_from_quinn, LabTlsMaterial};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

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
    let rustls_cfg = tls.build_server_config(vec![ALPN_WSP_LAB.to_vec()]);
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_cfg)
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic server tls: {e}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(60).try_into().expect("idle timeout"),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    server_cfg.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(server_cfg, bind_addr)
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic bind: {e}")))?;
    let addr = endpoint
        .local_addr()
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic addr: {e}")))?;

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let ep_clone = endpoint.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                incoming = ep_clone.accept() => {
                    let Some(inc) = incoming else { break; };
                    let eng = engine.clone();
                    tokio::spawn(async move {
                        if let Ok(conn) = inc.await {
                            handle_quic_connection(conn, eng).await;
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

async fn handle_quic_connection(conn: quinn::Connection, engine: WspEngine) {
    let tls_diag = diagnostics_from_quinn("quic-wsp", &conn);

    // First bidirectional stream authenticates the session.
    let Ok((mut auth_send, mut auth_recv)) = conn.accept_bi().await else {
        return;
    };
    let principal = match WireFrame::read_from(&mut auth_recv, &engine.limits).await {
        Ok(Some(frame)) if frame.msg_type == MsgType::Auth => {
            match parse_bounded_json::<AuthReq>(&frame.payload, &engine.limits) {
                Ok(req) => match engine.auth.authenticate(&req.token) {
                    Ok((p, epoch)) => {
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
                        p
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
                    let res = parse_bounded_json::<InvokeReq>(&frame.payload, &eng.limits)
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
                    let res = parse_bounded_json::<ActionStatusQuery>(&frame.payload, &eng.limits)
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
                    let res = parse_bounded_json::<AiContextOpReq>(&frame.payload, &eng.limits)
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
                    let res = parse_bounded_json::<AiInvokeReq>(&frame.payload, &eng.limits)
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
                    let res = parse_bounded_json::<AiCancelReq>(&frame.payload, &eng.limits)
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
// Matched Native QUIC WSP Client
// ============================================================================

pub struct QuicWspClient {
    pub endpoint: quinn::Endpoint,
    pub conn: quinn::Connection,
    pub auth_ok: AuthOkResp,
    pub limits: Limits,
    next_op_id: AtomicU64,
}

pub struct QuicSubStream {
    pub recv: quinn::RecvStream,
    pub limits: Limits,
}

impl QuicSubStream {
    pub async fn next_item(&mut self) -> Result<Option<ClientStreamItem>, WspError> {
        match WireFrame::read_from(&mut self.recv, &self.limits).await? {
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
        }
    }
}

impl QuicWspClient {
    pub async fn connect(
        server_addr: SocketAddr,
        token: &str,
        tls: &LabTlsMaterial,
        limits: Limits,
        connect_timeout: Duration,
    ) -> Result<Self, WspError> {
        let rustls_cfg = tls.build_client_config(vec![ALPN_WSP_LAB.to_vec()]);
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic client tls: {e}")))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            Duration::from_secs(60).try_into().expect("idle timeout"),
        ));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        client_cfg.transport_config(Arc::new(transport));

        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("quic client ep: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(server_addr, "localhost")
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
