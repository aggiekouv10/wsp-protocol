use crate::bindings::webtransport::{
    handle_h3_wt_connection, QuinnH3BidiStream, QuinnH3Connection, QuinnH3OpenStreams,
};
use crate::bindings::ClientStreamItem;
use crate::contract::{
    parse_bounded_json, ActionRecord, AiCancelReq, AiContextOpReq, AiContextRevision, AiEvent,
    AiInvokeReq, AuthOkResp, ErrorCode, ErrorMsg, ExtensionTlv, InvokeReq, Limits, PatchMsg,
    ResetMsg, ResourceKind, SnapshotMsg, SubscribeReq, TrafficClass, WspError, ALPN_H3,
};
use crate::engine::WspEngine;
use crate::tls::{diagnostics_from_quinn, LabTlsMaterial};
use bytes::{Buf, Bytes};
use http::{Method, Request, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

pub struct H3ServerHandle {
    pub addr: SocketAddr,
    pub endpoint: quinn::Endpoint,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl H3ServerHandle {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.endpoint.close(0u32.into(), b"h3 server shutdown");
    }
}

impl Drop for H3ServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub async fn start_h3_server(
    bind_addr: SocketAddr,
    engine: WspEngine,
    tls: &LabTlsMaterial,
) -> Result<H3ServerHandle, WspError> {
    let rustls_cfg = tls.build_server_config(vec![ALPN_H3.to_vec()]);
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_cfg)
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 server tls: {e}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(60).try_into().expect("idle timeout"),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    server_cfg.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(server_cfg, bind_addr)
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 bind: {e}")))?;
    let addr = endpoint
        .local_addr()
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 addr: {e}")))?;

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
                            handle_h3_wt_connection(conn, eng, "h3-sse").await;
                        }
                    });
                }
            }
        }
    });

    Ok(H3ServerHandle {
        addr,
        endpoint,
        shutdown_tx: Some(shutdown_tx),
    })
}

// ============================================================================
// Matched Native Verified HTTP/3 + SSE Client
// ============================================================================

pub struct H3SseClient {
    pub endpoint: quinn::Endpoint,
    pub conn: quinn::Connection,
    pub auth_ok: AuthOkResp,
    pub limits: Limits,
    token: String,
    send_request: h3::client::SendRequest<QuinnH3OpenStreams, Bytes>,
    driver_task: tokio::task::JoinHandle<()>,
}

pub struct H3SseStream {
    stream: h3::client::RequestStream<QuinnH3BidiStream, Bytes>,
    buf: Vec<u8>,
    limits: Limits,
}

impl H3SseStream {
    pub async fn next_item(&mut self) -> Result<Option<ClientStreamItem>, WspError> {
        loop {
            if let Some(pos) = find_double_newline(&self.buf) {
                let raw_event = self.buf[..pos].to_vec();
                self.buf.drain(..pos + 2);
                let text = String::from_utf8(raw_event)
                    .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("sse utf8: {e}")))?;
                let mut event_name = String::new();
                let mut data_str = String::new();
                for line in text.lines() {
                    if let Some(ev) = line.strip_prefix("event: ") {
                        event_name = ev.trim().to_string();
                    } else if let Some(d) = line.strip_prefix("data: ") {
                        data_str.push_str(d);
                    }
                }
                if data_str.is_empty() {
                    continue;
                }
                match event_name.as_str() {
                    "snapshot" => {
                        let s: SnapshotMsg =
                            parse_bounded_json(data_str.as_bytes(), &self.limits)?;
                        return Ok(Some(ClientStreamItem::Snapshot(s)));
                    }
                    "patch" => {
                        let p: PatchMsg = parse_bounded_json(data_str.as_bytes(), &self.limits)?;
                        return Ok(Some(ClientStreamItem::Patch(p)));
                    }
                    "reset" => {
                        let r: ResetMsg = parse_bounded_json(data_str.as_bytes(), &self.limits)?;
                        return Ok(Some(ClientStreamItem::Reset(r)));
                    }
                    "error" => {
                        let e: ErrorMsg = parse_bounded_json(data_str.as_bytes(), &self.limits)?;
                        return Ok(Some(ClientStreamItem::Error(e)));
                    }
                    _ => continue,
                }
            }

            match self.stream.recv_data().await {
                Ok(Some(mut chunk)) => {
                    if self.buf.len() + chunk.remaining() > self.limits.max_frame_bytes * 2 {
                        return Err(WspError::new(
                            ErrorCode::FrameTooLarge,
                            "h3 sse stream buffer exceeds limit before allocation",
                        ));
                    }
                    while chunk.has_remaining() {
                        let slice = chunk.chunk();
                        self.buf.extend_from_slice(slice);
                        let n = slice.len();
                        chunk.advance(n);
                    }
                }
                Ok(None) => return Ok(None),
                Err(e) => {
                    return Err(WspError::new(
                        ErrorCode::InvalidFrame,
                        format!("h3 sse recv: {e}"),
                    ))
                }
            }
        }
    }
}

fn find_double_newline(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\n\n")
}

impl H3SseClient {
    pub async fn connect(
        server_addr: SocketAddr,
        token: &str,
        tls: &LabTlsMaterial,
        limits: Limits,
        connect_timeout: Duration,
    ) -> Result<Self, WspError> {
        let rustls_cfg = tls.build_client_config(vec![ALPN_H3.to_vec()]);
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 client tls: {e}")))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            Duration::from_secs(60).try_into().expect("idle timeout"),
        ));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        client_cfg.transport_config(Arc::new(transport));

        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 client ep: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(server_addr, "localhost")
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 connect: {e}")))?;

        let conn = match tokio::time::timeout(connect_timeout, connecting).await {
            Ok(Ok(c)) => c,
            _ => {
                endpoint.close(0u32.into(), b"h3 connect timeout");
                return Err(WspError::new(
                    ErrorCode::TransportUdpBlockedUnsupported,
                    "HTTP/3 QUIC handshake timed out",
                ));
            }
        };

        // Verify actual HTTP/3 ALPN negotiation!
        let diag = diagnostics_from_quinn("h3-sse", &conn);
        if diag.alpn != "h3" {
            conn.close(1u32.into(), b"h3 alpn mismatch");
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("HTTP/3 verification failed: negotiated ALPN='{}'", diag.alpn),
            ));
        }

        let (mut driver, mut send_request) =
            h3::client::new(QuinnH3Connection::new(conn.clone()))
                .await
                .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 init: {e}")))?;

        let driver_task = tokio::spawn(async move {
            let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        // Verify auth via GET /v1/auth over the verified HTTP/3 connection
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://localhost/v1/auth")
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(())
            .unwrap();
        let mut req_stream = send_request
            .send_request(req)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 auth req: {e}")))?;
        req_stream
            .finish()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 auth fin: {e}")))?;
        let resp = req_stream
            .recv_response()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 auth resp: {e}")))?;
        let body = read_client_body(&mut req_stream, &limits).await?;
        if resp.status() != StatusCode::OK {
            let err: ErrorMsg = serde_json::from_slice(&body)
                .unwrap_or(ErrorMsg {
                    code: ErrorCode::Unauthorized,
                    message: format!("status {}", resp.status()),
                });
            return Err(WspError::new(err.code, err.message));
        }
        let auth_ok: AuthOkResp = parse_bounded_json(&body, &limits)?;

        Ok(Self {
            endpoint,
            conn,
            auth_ok,
            limits,
            token: token.to_string(),
            send_request,
            driver_task,
        })
    }

    pub async fn subscribe_pair(
        &self,
        req1: &SubscribeReq,
        req2: &SubscribeReq,
    ) -> Result<(H3SseStream, H3SseStream), WspError> {
        let mut sr1 = self.send_request.clone();
        let mut sr2 = self.send_request.clone();
        let tok1 = self.token.clone();
        let tok2 = self.token.clone();
        let lim1 = self.limits.clone();
        let lim2 = self.limits.clone();
        let f1 = open_h3_sse_stream(&mut sr1, &tok1, &lim1, req1, Vec::new(), false);
        let f2 = open_h3_sse_stream(&mut sr2, &tok2, &lim2, req2, Vec::new(), false);
        let (r1, r2) = tokio::join!(f1, f2);
        Ok((r1?, r2?))
    }

    pub async fn subscribe(
        &mut self,
        req: &SubscribeReq,
        extensions: Vec<ExtensionTlv>,
    ) -> Result<H3SseStream, WspError> {
        open_h3_sse_stream(
            &mut self.send_request,
            &self.token,
            &self.limits,
            req,
            extensions,
            false,
        )
        .await
    }

    pub async fn subscribe_with_isolation(
        &mut self,
        req: &SubscribeReq,
        extensions: Vec<ExtensionTlv>,
        stream_isolation: bool,
    ) -> Result<H3SseStream, WspError> {
        open_h3_sse_stream(
            &mut self.send_request,
            &self.token,
            &self.limits,
            req,
            extensions,
            stream_isolation,
        )
        .await
    }

    pub async fn invoke_action(
        &mut self,
        req: &InvokeReq,
        extensions: Vec<ExtensionTlv>,
    ) -> Result<ActionRecord, WspError> {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/v1/actions")
            .header(http::header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(http::header::CONTENT_TYPE, "application/json");
        if !extensions.is_empty() {
            builder = builder.header(
                "x-wsp-extensions",
                serde_json::to_string(&extensions).unwrap(),
            );
        }
        let mut req_stream = self
            .send_request
            .send_request(builder.body(()).unwrap())
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 post: {e}")))?;
        req_stream
            .send_data(Bytes::from(serde_json::to_vec(req).unwrap()))
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 post body: {e}")))?;
        req_stream
            .finish()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 post fin: {e}")))?;
        let resp = req_stream
            .recv_response()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 post resp: {e}")))?;
        let body = read_client_body(&mut req_stream, &self.limits).await?;
        if resp.status() != StatusCode::OK {
            let err: ErrorMsg = serde_json::from_slice(&body).unwrap_or(ErrorMsg {
                code: ErrorCode::InternalError,
                message: format!("status {}", resp.status()),
            });
            return Err(WspError::new(err.code, err.message));
        }
        parse_bounded_json(&body, &self.limits)
    }

    pub async fn query_action_status(
        &mut self,
        operation_id: &str,
    ) -> Result<ActionRecord, WspError> {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("https://localhost/v1/actions/{operation_id}"))
            .header(http::header::AUTHORIZATION, format!("Bearer {}", self.token))
            .body(())
            .unwrap();
        let mut req_stream = self
            .send_request
            .send_request(req)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 get act: {e}")))?;
        req_stream.finish().await.ok();
        let resp = req_stream
            .recv_response()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 get resp: {e}")))?;
        let body = read_client_body(&mut req_stream, &self.limits).await?;
        if resp.status() != StatusCode::OK {
            let err: ErrorMsg = serde_json::from_slice(&body).unwrap_or(ErrorMsg {
                code: ErrorCode::NotFound,
                message: format!("status {}", resp.status()),
            });
            return Err(WspError::new(err.code, err.message));
        }
        parse_bounded_json(&body, &self.limits)
    }

    pub async fn ai_context_op(
        &mut self,
        req: &AiContextOpReq,
    ) -> Result<AiContextRevision, WspError> {
        let http_req = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/v1/ai/context")
            .header(http::header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(())
            .unwrap();
        let mut req_stream = self
            .send_request
            .send_request(http_req)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 ai ctx: {e}")))?;
        req_stream
            .send_data(Bytes::from(serde_json::to_vec(req).unwrap()))
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 ai ctx body: {e}")))?;
        req_stream.finish().await.ok();
        let resp = req_stream
            .recv_response()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 ai ctx resp: {e}")))?;
        let body = read_client_body(&mut req_stream, &self.limits).await?;
        if resp.status() != StatusCode::OK {
            let err: ErrorMsg = serde_json::from_slice(&body).unwrap_or(ErrorMsg {
                code: ErrorCode::InternalError,
                message: format!("status {}", resp.status()),
            });
            return Err(WspError::new(err.code, err.message));
        }
        parse_bounded_json(&body, &self.limits)
    }

    pub async fn ai_invoke(&mut self, req: &AiInvokeReq) -> Result<Vec<AiEvent>, WspError> {
        let http_req = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/v1/ai/invocations")
            .header(http::header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(())
            .unwrap();
        let mut req_stream = self
            .send_request
            .send_request(http_req)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 ai inv: {e}")))?;
        req_stream
            .send_data(Bytes::from(serde_json::to_vec(req).unwrap()))
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 ai inv body: {e}")))?;
        req_stream.finish().await.ok();
        let resp = req_stream
            .recv_response()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 ai inv resp: {e}")))?;
        let body = read_client_body(&mut req_stream, &self.limits).await?;
        if resp.status() != StatusCode::OK {
            let err: ErrorMsg = serde_json::from_slice(&body).unwrap_or(ErrorMsg {
                code: ErrorCode::InternalError,
                message: format!("status {}", resp.status()),
            });
            return Err(WspError::new(err.code, err.message));
        }
        let text = String::from_utf8_lossy(&body);
        let mut events = Vec::new();
        for block in text.split("\n\n") {
            for line in block.lines() {
                if let Some(d) = line.strip_prefix("data: ") {
                    if let Ok(ev) = serde_json::from_str::<AiEvent>(d) {
                        events.push(ev);
                    }
                }
            }
        }
        Ok(events)
    }

    pub async fn ai_cancel(&mut self, invocation_id: &str) -> Result<Vec<AiEvent>, WspError> {
        let http_req = Request::builder()
            .method(Method::POST)
            .uri("https://localhost/v1/ai/cancel")
            .header(http::header::AUTHORIZATION, format!("Bearer {}", self.token))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(())
            .unwrap();
        let mut req_stream = self
            .send_request
            .send_request(http_req)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 ai cancel: {e}")))?;
        req_stream
            .send_data(Bytes::from(
                serde_json::to_vec(&AiCancelReq {
                    invocation_id: invocation_id.to_string(),
                })
                .unwrap(),
            ))
            .await
            .ok();
        req_stream.finish().await.ok();
        let resp = req_stream
            .recv_response()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 cancel resp: {e}")))?;
        let body = read_client_body(&mut req_stream, &self.limits).await?;
        if resp.status() != StatusCode::OK {
            let err: ErrorMsg = serde_json::from_slice(&body).unwrap_or(ErrorMsg {
                code: ErrorCode::InternalError,
                message: format!("status {}", resp.status()),
            });
            return Err(WspError::new(err.code, err.message));
        }
        parse_bounded_json(&body, &self.limits)
    }

    pub fn close(self) {
        self.conn.close(0u32.into(), b"h3 client close");
        self.endpoint.close(0u32.into(), b"h3 client close");
        self.driver_task.abort();
    }
}

async fn open_h3_sse_stream(
    send_request: &mut h3::client::SendRequest<QuinnH3OpenStreams, Bytes>,
    token: &str,
    limits: &Limits,
    req: &SubscribeReq,
    extensions: Vec<ExtensionTlv>,
    stream_isolation: bool,
) -> Result<H3SseStream, WspError> {
    let res_name = match req.resource {
        ResourceKind::Quotes => "quotes",
        ResourceKind::Positions => "positions",
    };
    let mut uri = format!("https://localhost/v1/stream?resource={res_name}");
    if let Some(s) = req.since_revision {
        uri.push_str(&format!("&since_revision={s}"));
    }
    if let Some(ref ep) = req.epoch {
        uri.push_str(&format!("&epoch={ep}"));
    }
    if stream_isolation {
        uri.push_str("&stream_isolation=1");
    }
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(http::header::AUTHORIZATION, format!("Bearer {token}"));
    if !extensions.is_empty() {
        builder = builder.header(
            "x-wsp-extensions",
            serde_json::to_string(&extensions).unwrap(),
        );
    }
    let mut req_stream = send_request
        .send_request(builder.body(()).unwrap())
        .await
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 sub req: {e}")))?;
    if stream_isolation {
        let _ = TrafficClass::Interactive.priority();
    }
    req_stream
        .finish()
        .await
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 sub fin: {e}")))?;
    let resp = req_stream
        .recv_response()
        .await
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("h3 sub resp: {e}")))?;
    if resp.status() != StatusCode::OK {
        let body = read_client_body(&mut req_stream, limits).await?;
        let err: ErrorMsg = serde_json::from_slice(&body).unwrap_or(ErrorMsg {
            code: ErrorCode::InvalidFrame,
            message: format!("h3 status {}", resp.status()),
        });
        return Err(WspError::new(err.code, err.message));
    }
    Ok(H3SseStream {
        stream: req_stream,
        buf: Vec::new(),
        limits: limits.clone(),
    })
}

async fn read_client_body(
    stream: &mut h3::client::RequestStream<QuinnH3BidiStream, Bytes>,
    limits: &Limits,
) -> Result<Vec<u8>, WspError> {
    let mut out = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("h3 body: {e}")))?
    {
        if out.len() + chunk.remaining() > limits.max_frame_bytes * 2 {
            return Err(WspError::new(
                ErrorCode::FrameTooLarge,
                "h3 client response body exceeds limit",
            ));
        }
        while chunk.has_remaining() {
            let s = chunk.chunk();
            out.extend_from_slice(s);
            let n = s.len();
            chunk.advance(n);
        }
    }
    Ok(out)
}
