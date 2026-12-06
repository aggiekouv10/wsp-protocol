use crate::auth::Principal;
use crate::bindings::{
    auth_ok_v1_to_v0, build_mac_pair, decode_action_record_v1, decode_action_status_query_v1,
    decode_ai_cancel_v1, decode_ai_context_req_v1, decode_ai_context_rev_v1, decode_ai_event_v1,
    decode_ai_invoke_v1, decode_auth_ok_v1, decode_auth_req_v1, decode_cursor_ack_v1,
    decode_error_v1, decode_flow_credit_v1, decode_heartbeat_v1, decode_invoke_v1,
    decode_mac_key_b64, decode_session_resume_v1, decode_snapshot_chunk_v1, decode_subscribe_v1,
    decode_unsubscribe_v1, encode_action_record_v1, encode_action_status_query_v1,
    encode_ai_context_req_v1, encode_ai_context_rev_v1, encode_ai_event_v1,
    encode_ai_invoke_v1, encode_auth_ok_v1, encode_auth_req_v1, encode_error_v1,
    encode_heartbeat_v1, encode_invoke_v1, encode_mac_key_b64, encode_outbound_item_v1,
    encode_stream_event, encode_subscribe_v1, server_v1_policy, ClientStreamItem,
};
use crate::codec::CodecStreamState;
use crate::contract::{
    parse_bounded_json, read_raw_frame_bytes_opt, validate_extensions, ActionRecord,
    ActionStatusQuery, AiCancelReq, AiContextOpReq, AiContextRevision, AiEvent, AiEventKind,
    AiInvokeReq, AuthOkResp, AuthOkRespV1, AuthReqV1, Capabilities, ErrorCode, ErrorMsg,
    ExtensionTlv, FrameMacContext, HeartbeatMsg, InvokeReq, Limits, MsgType,
    NegotiatedCapabilities, OptimizationFlags, ResourceKind, SubscribeReq, TlsDiagnostics,
    TrafficClass, WireFrameV1, WspError, ALPN_H3, FLAG_AUTHENTICATED_MAC, FLAG_BINARY_PAYLOAD,
    MAX_PREAUTH_STREAMS, PREAUTH_TIMEOUT_MS, SNAPSHOT_CHUNK_MAX_BYTES,
};
use crate::engine::{OutboundItem, SnapshotReassembler, StreamEvent, WspEngine};
use crate::tls::{diagnostics_from_quinn, export_keying_material_quinn, LabTlsMaterial};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{ready, stream, Stream, StreamExt};
use h3::error::Code;
use h3::ext::Protocol;
use h3::frame::FrameStream;
use h3::proto::frame::Frame;
use h3::quic::{
    self, ConnectionErrorIncoming, SendStream as _, StreamErrorIncoming, StreamId, WriteBuf,
};
use h3::stream::{BufRecvStream, UniStreamHeader};
use h3::webtransport::SessionId;
use http::{Method, Request, Response, StatusCode};
use std::collections::{HashMap, VecDeque};
use std::future::{poll_fn, Future};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{self, Poll};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot, watch};

// ============================================================================
// Lightweight Local quinn -> h3::quic::* Wrapper
// Exposes set_priority(), open_bi(), open_uni(), and export_keying_material()
// ============================================================================

const PRIO_UNSET: i32 = i32::MIN;

#[derive(Clone)]
pub struct StreamPriorityHandle(Arc<AtomicI32>);

impl Default for StreamPriorityHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamPriorityHandle {
    pub fn new() -> Self {
        Self(Arc::new(AtomicI32::new(PRIO_UNSET)))
    }

    pub fn set(&self, priority: i32) {
        self.0.store(priority, Ordering::Release);
    }

    fn take_pending(&self) -> Option<i32> {
        let v = self.0.swap(PRIO_UNSET, Ordering::AcqRel);
        if v == PRIO_UNSET {
            None
        } else {
            Some(v)
        }
    }
}

#[derive(Clone, Default)]
pub struct StreamPriorityMap {
    map: Arc<StdMutex<HashMap<u64, StreamPriorityHandle>>>,
}

impl StreamPriorityMap {
    pub fn new() -> Self {
        Self::default()
    }

    fn register(&self, id: u64, handle: StreamPriorityHandle) {
        self.map.lock().unwrap().insert(id, handle);
    }

    pub fn set_priority(&self, stream_id: u64, priority: i32) {
        if let Some(h) = self.map.lock().unwrap().get(&stream_id) {
            h.set(priority);
        }
    }
}

type BoxStreamSync<'a, T> = Pin<Box<dyn Stream<Item = T> + Sync + Send + 'a>>;
type ReadChunkFuture = Pin<
    Box<
        dyn Future<Output = (quinn::RecvStream, Result<Option<quinn::Chunk>, quinn::ReadError>)>
            + Send
            + Sync,
    >,
>;

pub struct QuinnH3SendStream<B: Buf> {
    stream: quinn::SendStream,
    id: StreamId,
    writing: Option<WriteBuf<B>>,
    prio_handle: StreamPriorityHandle,
}

impl<B: Buf> QuinnH3SendStream<B> {
    pub fn new(stream: quinn::SendStream) -> Self {
        let num: u64 = stream.id().into();
        let id = num.try_into().expect("valid stream id");
        Self {
            stream,
            id,
            writing: None,
            prio_handle: StreamPriorityHandle::new(),
        }
    }

    pub fn set_priority(&self, priority: i32) {
        let _ = self.stream.set_priority(priority);
        self.prio_handle.set(priority);
    }

    pub fn priority_handle(&self) -> StreamPriorityHandle {
        self.prio_handle.clone()
    }

    pub fn quinn_stream(&self) -> &quinn::SendStream {
        &self.stream
    }

    pub fn into_inner(self) -> quinn::SendStream {
        self.stream
    }

    #[inline]
    fn apply_pending_priority(&self) {
        if let Some(p) = self.prio_handle.take_pending() {
            let _ = self.stream.set_priority(p);
        }
    }
}

impl<B: Buf> quic::SendStream<B> for QuinnH3SendStream<B> {
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.apply_pending_priority();
        if let Some(ref mut data) = self.writing {
            while data.has_remaining() {
                let written = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk()))
                    .map_err(convert_write_error)?;
                data.advance(written);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<B>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.apply_pending_priority();
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "send_data called while stream not ready".to_string(),
                ),
            });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(
        &mut self,
        _cx: &mut task::Context<'_>,
    ) -> Poll<Result<(), StreamErrorIncoming>> {
        self.apply_pending_priority();
        Poll::Ready(
            self.stream
                .finish()
                .map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))),
        )
    }

    fn reset(&mut self, reset_code: u64) {
        let _ = self
            .stream
            .reset(quinn::VarInt::from_u64(reset_code).unwrap_or(quinn::VarInt::MAX));
    }

    fn send_id(&self) -> StreamId {
        self.id
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for QuinnH3SendStream<B> {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut task::Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.apply_pending_priority();
        if self.writing.is_some() {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "poll_send called while framed write pending".to_string(),
                ),
            }));
        }
        let written =
            ready!(Pin::new(&mut self.stream).poll_write(cx, buf.chunk())).map_err(convert_write_error)?;
        buf.advance(written);
        Poll::Ready(Ok(written))
    }
}

pub struct QuinnH3RecvStream {
    stream: Option<quinn::RecvStream>,
    id: StreamId,
    prefix: Bytes,
    read_fut: Option<ReadChunkFuture>,
}

impl QuinnH3RecvStream {
    pub fn new(stream: quinn::RecvStream) -> Self {
        let num: u64 = stream.id().into();
        let id = num.try_into().expect("valid recv stream id");
        Self {
            stream: Some(stream),
            id,
            prefix: Bytes::new(),
            read_fut: None,
        }
    }

    pub fn with_prefix(stream: quinn::RecvStream, prefix: Bytes) -> Self {
        let num: u64 = stream.id().into();
        let id = num.try_into().expect("valid recv stream id");
        Self {
            stream: Some(stream),
            id,
            prefix,
            read_fut: None,
        }
    }
}

impl quic::RecvStream for QuinnH3RecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        if !self.prefix.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::take(&mut self.prefix))));
        }
        if self.read_fut.is_none() {
            let Some(mut s) = self.stream.take() else {
                return Poll::Ready(Ok(None));
            };
            self.read_fut = Some(Box::pin(async move {
                let res = s.read_chunk(usize::MAX, true).await;
                (s, res)
            }));
        }
        let fut = self.read_fut.as_mut().unwrap();
        let (s, res) = ready!(fut.as_mut().poll(cx));
        self.read_fut = None;
        self.stream = Some(s);
        Poll::Ready(Ok(res.map_err(convert_read_error)?.map(|c| c.bytes)))
    }

    fn stop_sending(&mut self, error_code: u64) {
        if let Some(ref mut s) = self.stream {
            let _ = s.stop(quinn::VarInt::from_u64(error_code).unwrap_or(quinn::VarInt::MAX));
        }
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

pub struct QuinnH3BidiStream {
    pub send: QuinnH3SendStream<Bytes>,
    pub recv: QuinnH3RecvStream,
}

impl QuinnH3BidiStream {
    pub fn set_priority(&self, priority: i32) {
        self.send.set_priority(priority);
    }
}

impl quic::BidiStream<Bytes> for QuinnH3BidiStream {
    type SendStream = QuinnH3SendStream<Bytes>;
    type RecvStream = QuinnH3RecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl quic::RecvStream for QuinnH3BidiStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl quic::SendStream<Bytes> for QuinnH3BidiStream {
    fn poll_ready(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut task::Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl quic::SendStreamUnframed<Bytes> for QuinnH3BidiStream {
    fn poll_send<D: Buf>(
        &mut self,
        cx: &mut task::Context<'_>,
        buf: &mut D,
    ) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

pub struct QuinnH3OpenStreams {
    conn: quinn::Connection,
    opening_bi: Option<BoxStreamSync<'static, Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>>>,
    opening_uni: Option<BoxStreamSync<'static, Result<quinn::SendStream, quinn::ConnectionError>>>,
    priority_map: StreamPriorityMap,
}

impl Clone for QuinnH3OpenStreams {
    fn clone(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            opening_bi: None,
            opening_uni: None,
            priority_map: self.priority_map.clone(),
        }
    }
}

impl QuinnH3OpenStreams {
    pub fn quinn_conn(&self) -> &quinn::Connection {
        &self.conn
    }

    pub async fn open_bi(
        &self,
    ) -> Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError> {
        self.conn.open_bi().await
    }

    pub async fn open_uni(&self) -> Result<quinn::SendStream, quinn::ConnectionError> {
        self.conn.open_uni().await
    }

    pub fn set_stream_priority(&self, stream_id: u64, priority: i32) {
        self.priority_map.set_priority(stream_id, priority);
    }
}

impl quic::OpenStreams<Bytes> for QuinnH3OpenStreams {
    type BidiStream = QuinnH3BidiStream;
    type SendStream = QuinnH3SendStream<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_bi().await, conn))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("unfold never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_conn_error(e),
            })?;
        let s = QuinnH3SendStream::new(send);
        self.priority_map
            .register(s.send_id().into_inner(), s.priority_handle());
        Poll::Ready(Ok(QuinnH3BidiStream {
            send: s,
            recv: QuinnH3RecvStream::new(recv),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_uni().await, conn))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("unfold never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_conn_error(e),
            })?;
        let s = QuinnH3SendStream::new(send);
        self.priority_map
            .register(s.send_id().into_inner(), s.priority_handle());
        Poll::Ready(Ok(s))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            quinn::VarInt::from_u64(code.value()).unwrap_or(quinn::VarInt::MAX),
            reason,
        );
    }
}

async fn read_quinn_varint_prefix(
    recv: &mut quinn::RecvStream,
) -> Result<(Option<u64>, Bytes), quinn::ReadError> {
    let mut first = [0u8; 1];
    match recv.read_exact(&mut first).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(_)) => return Ok((None, Bytes::new())),
        Err(quinn::ReadExactError::ReadError(e)) => return Err(e),
    }
    let len = 1usize << (first[0] >> 6);
    let mut buf = [0u8; 8];
    buf[0] = first[0];
    if len > 1 {
        match recv.read_exact(&mut buf[1..len]).await {
            Ok(()) => {}
            Err(quinn::ReadExactError::FinishedEarly(n)) => {
                return Ok((None, Bytes::copy_from_slice(&buf[..1 + n])));
            }
            Err(quinn::ReadExactError::ReadError(e)) => return Err(e),
        }
    }
    let mut v = (buf[0] & 0x3F) as u64;
    for &b in &buf[1..len] {
        v = (v << 8) | (b as u64);
    }
    Ok((Some(v), Bytes::copy_from_slice(&buf[..len])))
}

pub struct QuinnH3Connection {
    conn: quinn::Connection,
    incoming_bi: BoxStreamSync<'static, Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>>,
    incoming_uni: BoxStreamSync<'static, Result<QuinnH3RecvStream, quinn::ConnectionError>>,
    opening_bi: Option<BoxStreamSync<'static, Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>>>,
    opening_uni: Option<BoxStreamSync<'static, Result<quinn::SendStream, quinn::ConnectionError>>>,
    priority_map: StreamPriorityMap,
}

impl QuinnH3Connection {
    pub fn new(conn: quinn::Connection) -> Self {
        Self::new_with_wt_uni_intercept(conn, None)
    }

    pub fn new_with_wt_uni_intercept(
        conn: quinn::Connection,
        wt_uni_tx: Option<mpsc::UnboundedSender<(SessionId, QuinnH3RecvStream)>>,
    ) -> Self {
        let incoming_bi = Box::pin(stream::unfold(conn.clone(), |c| async {
            Some((c.accept_bi().await, c))
        }));
        let incoming_uni = Box::pin(stream::unfold((conn.clone(), wt_uni_tx), |(c, tx)| async move {
            loop {
                match c.accept_uni().await {
                    Ok(mut recv) => {
                        if let Some(ref sender) = tx {
                            match read_quinn_varint_prefix(&mut recv).await {
                                Ok((Some(0x54), _)) => {
                                    // WEBTRANSPORT_UNI (0x54): read session_id varint and route directly!
                                    if let Ok((Some(sid), _)) =
                                        read_quinn_varint_prefix(&mut recv).await
                                    {
                                        if let Ok(session_id) = SessionId::try_from(sid) {
                                            let _ = sender.send((
                                                session_id,
                                                QuinnH3RecvStream::new(recv),
                                            ));
                                            continue;
                                        }
                                    }
                                    continue;
                                }
                                Ok((_, prefix)) => {
                                    return Some((
                                        Ok(QuinnH3RecvStream::with_prefix(recv, prefix)),
                                        (c, tx),
                                    ));
                                }
                                Err(_) => {
                                    return Some((Ok(QuinnH3RecvStream::new(recv)), (c, tx)));
                                }
                            }
                        } else {
                            return Some((Ok(QuinnH3RecvStream::new(recv)), (c, tx)));
                        }
                    }
                    Err(e) => return Some((Err(e), (c, tx))),
                }
            }
        }));

        Self {
            conn,
            incoming_bi,
            incoming_uni,
            opening_bi: None,
            opening_uni: None,
            priority_map: StreamPriorityMap::new(),
        }
    }

    pub fn quinn_conn(&self) -> &quinn::Connection {
        &self.conn
    }

    pub fn priority_map(&self) -> StreamPriorityMap {
        self.priority_map.clone()
    }

    pub fn set_stream_priority(&self, stream_id: u64, priority: i32) {
        self.priority_map.set_priority(stream_id, priority);
    }

    pub async fn open_bi(
        &self,
    ) -> Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError> {
        self.conn.open_bi().await
    }

    pub async fn open_uni(&self) -> Result<quinn::SendStream, quinn::ConnectionError> {
        self.conn.open_uni().await
    }

    pub fn export_keying_material(&self, label: &[u8], context: &[u8]) -> Result<[u8; 32], WspError> {
        export_keying_material_quinn(&self.conn, label, context)
    }
}

impl quic::OpenStreams<Bytes> for QuinnH3Connection {
    type BidiStream = QuinnH3BidiStream;
    type SendStream = QuinnH3SendStream<Bytes>;

    fn poll_open_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let bi = self.opening_bi.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_bi().await, conn))
            }))
        });
        let (send, recv) = ready!(bi.poll_next_unpin(cx))
            .expect("unfold never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_conn_error(e),
            })?;
        let s = QuinnH3SendStream::new(send);
        self.priority_map
            .register(s.send_id().into_inner(), s.priority_handle());
        Poll::Ready(Ok(QuinnH3BidiStream {
            send: s,
            recv: QuinnH3RecvStream::new(recv),
        }))
    }

    fn poll_open_send(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let uni = self.opening_uni.get_or_insert_with(|| {
            Box::pin(stream::unfold(self.conn.clone(), |conn| async {
                Some((conn.open_uni().await, conn))
            }))
        });
        let send = ready!(uni.poll_next_unpin(cx))
            .expect("unfold never ends")
            .map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: convert_conn_error(e),
            })?;
        let s = QuinnH3SendStream::new(send);
        self.priority_map
            .register(s.send_id().into_inner(), s.priority_handle());
        Poll::Ready(Ok(s))
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(
            quinn::VarInt::from_u64(code.value()).unwrap_or(quinn::VarInt::MAX),
            reason,
        );
    }
}

impl quic::Connection<Bytes> for QuinnH3Connection {
    type RecvStream = QuinnH3RecvStream;
    type OpenStreams = QuinnH3OpenStreams;

    fn poll_accept_recv(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let recv = ready!(self.incoming_uni.poll_next_unpin(cx))
            .expect("unfold never ends")
            .map_err(convert_conn_error)?;
        Poll::Ready(Ok(recv))
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut task::Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let (send, recv) = ready!(self.incoming_bi.poll_next_unpin(cx))
            .expect("unfold never ends")
            .map_err(convert_conn_error)?;
        let s = QuinnH3SendStream::new(send);
        self.priority_map
            .register(s.send_id().into_inner(), s.priority_handle());
        Poll::Ready(Ok(QuinnH3BidiStream {
            send: s,
            recv: QuinnH3RecvStream::new(recv),
        }))
    }

    fn opener(&self) -> Self::OpenStreams {
        QuinnH3OpenStreams {
            conn: self.conn.clone(),
            opening_bi: None,
            opening_uni: None,
            priority_map: self.priority_map.clone(),
        }
    }
}

fn convert_conn_error(e: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match e {
        quinn::ConnectionError::ApplicationClosed(ac) => ConnectionErrorIncoming::ApplicationClose {
            error_code: ac.error_code.into(),
        },
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(Arc::new(other)),
    }
}

fn convert_read_error(e: quinn::ReadError) -> StreamErrorIncoming {
    match e {
        quinn::ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::ReadError::ConnectionLost(c) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_conn_error(c),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

fn convert_write_error(e: quinn::WriteError) -> StreamErrorIncoming {
    match e {
        quinn::WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated {
            error_code: code.into_inner(),
        },
        quinn::WriteError::ConnectionLost(c) => StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: convert_conn_error(c),
        },
        other => StreamErrorIncoming::Unknown(Box::new(other)),
    }
}

// ============================================================================
// WebTransport Server (`start_webtransport_server` + Shared H3/WT Driver)
// ============================================================================

pub struct WebTransportServerHandle {
    pub addr: SocketAddr,
    pub endpoint: quinn::Endpoint,
    pub wt_cert_sha256_base64: String,
    pub wt_cert_sha256_hex: String,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl WebTransportServerHandle {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.endpoint.close(0u32.into(), b"wt server shutdown");
    }
}

impl Drop for WebTransportServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub async fn start_webtransport_server(
    bind_addr: SocketAddr,
    engine: WspEngine,
    tls: &LabTlsMaterial,
) -> Result<WebTransportServerHandle, WspError> {
    let rustls_cfg = tls.build_wt_server_config(vec![ALPN_H3.to_vec()]);
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_cfg)
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt server tls: {e}")))?;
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
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt bind: {e}")))?;
    let addr = endpoint
        .local_addr()
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt addr: {e}")))?;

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
                            handle_h3_wt_connection(conn, eng, "webtransport").await;
                        }
                    });
                }
            }
        }
    });

    Ok(WebTransportServerHandle {
        addr,
        endpoint,
        wt_cert_sha256_base64: tls.wt_cert_sha256_base64.clone(),
        wt_cert_sha256_hex: tls.wt_cert_sha256_hex.clone(),
        shutdown_tx: Some(shutdown_tx),
    })
}

#[derive(Clone)]
struct WtAuthedSession {
    principal: Principal,
    scopes: Vec<String>,
    negotiated: NegotiatedCapabilities,
    s2c_mac: Option<FrameMacContext>,
    c2s_mac: Option<FrameMacContext>,
}

#[derive(Clone)]
enum WtAuthState {
    Pending,
    Ready(Arc<WtAuthedSession>),
    Failed(WspError),
}

struct WtSessionEntry {
    session_id: SessionId,
    conn: quinn::Connection,
    tls_diag: TlsDiagnostics,
    auth_tx: watch::Sender<WtAuthState>,
    auth_rx: watch::Receiver<WtAuthState>,
    preauth_active: Arc<AtomicUsize>,
}

struct WtPreauthGuard(Arc<AtomicUsize>);
impl Drop for WtPreauthGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

enum H3WtEvent {
    Bidi(Box<QuinnH3BidiStream>),
    Uni(SessionId, BufRecvStream<QuinnH3RecvStream, Bytes>),
    Closed,
}

/// Unified HTTP/3 + Extended CONNECT WebTransport server connection driver.
/// Serves both ordinary HTTP/3+SSE requests (`Frame::Headers`) and WebTransport
/// (`CONNECT :protocol=webtransport` -> `200 OK`, `Frame::WebTransportStream`, `wt_uni_streams`).
pub async fn handle_h3_wt_connection(
    conn: quinn::Connection,
    engine: WspEngine,
    binding_name: &str,
) {
    let tls_diag = diagnostics_from_quinn(binding_name, &conn);
    if tls_diag.alpn != "h3" {
        conn.close(1u32.into(), b"expected h3 alpn");
        return;
    }

    let qh3_conn = QuinnH3Connection::new(conn.clone());
    let prio_map = qh3_conn.priority_map();

    let Ok(mut h3_conn) = h3::server::builder()
        .enable_webtransport(true)
        .enable_extended_connect(true)
        .max_webtransport_sessions(64)
        .enable_datagram(false)
        .send_grease(false)
        .build(qh3_conn)
        .await
    else {
        return;
    };

    let sessions: Arc<StdMutex<HashMap<u64, Arc<WtSessionEntry>>>> =
        Arc::new(StdMutex::new(HashMap::new()));
    let sess_notify = Arc::new(tokio::sync::Notify::new());

    loop {
        let next_ev = poll_fn(|cx| {
            if let Some((sid, uni)) = h3_conn.inner.accepted_streams_mut().wt_uni_streams.pop() {
                return Poll::Ready(Ok(H3WtEvent::Uni(sid, uni)));
            }
            match h3_conn.poll_accept_request_stream(cx) {
                Poll::Ready(Ok(Some(bidi))) => Poll::Ready(Ok(H3WtEvent::Bidi(Box::new(bidi)))),
                Poll::Ready(Ok(None)) => Poll::Ready(Ok(H3WtEvent::Closed)),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => {
                    if let Some((sid, uni)) =
                        h3_conn.inner.accepted_streams_mut().wt_uni_streams.pop()
                    {
                        Poll::Ready(Ok(H3WtEvent::Uni(sid, uni)))
                    } else {
                        Poll::Pending
                    }
                }
            }
        })
        .await;

        match next_ev {
            Ok(H3WtEvent::Closed) | Err(_) => break,
            Ok(H3WtEvent::Uni(sid, uni_recv)) => {
                let sessions_c = sessions.clone();
                let notify_c = sess_notify.clone();
                let eng_c = engine.clone();
                tokio::spawn(async move {
                    if let Some(sess) =
                        wait_for_wt_session(&sessions_c, &notify_c, StreamId::from(sid).into_inner()).await
                    {
                        handle_wt_uni_stream(uni_recv, sess, eng_c).await;
                    }
                });
            }
            Ok(H3WtEvent::Bidi(bidi)) => {
                // Capture all sessions still in Pending auth state BEFORE spawning so post-auth
                // streams cannot race into pre-auth MAC bypass.
                let pending_sids: Vec<u64> = sessions
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(_, e)| matches!(*e.auth_rx.borrow(), WtAuthState::Pending))
                    .map(|(&k, _)| k)
                    .collect();

                let fs = FrameStream::new(BufRecvStream::new(*bidi));
                let mut resolver = h3_conn.create_resolver(fs);
                let eng = engine.clone();
                let diag = tls_diag.clone();
                let pmap = prio_map.clone();
                let sessions_c = sessions.clone();
                let notify_c = sess_notify.clone();
                let conn_c = conn.clone();

                tokio::spawn(async move {
                    let frame = poll_fn(|cx| resolver.frame_stream.poll_next(cx)).await;
                    match frame {
                        Ok(Some(Frame::WebTransportStream(session_id))) => {
                            let stream_id_u64 = resolver.frame_stream.id().into_inner();
                            let stream = resolver.frame_stream.into_inner();
                            let raw_sid = StreamId::from(session_id).into_inner();
                            let accepted_preauth = pending_sids.contains(&raw_sid);
                            if let Some(sess) = wait_for_wt_session(
                                &sessions_c,
                                &notify_c,
                                raw_sid,
                            )
                            .await
                            {
                                handle_wt_bidi_stream(
                                    stream,
                                    stream_id_u64,
                                    sess,
                                    eng,
                                    pmap,
                                    accepted_preauth,
                                )
                                .await;
                            }
                        }
                        other => {
                            let Ok(resolved) = resolver.accept_with_frame(other) else {
                                return;
                            };
                            let Ok((req, mut req_stream)) = resolved.resolve().await else {
                                return;
                            };
                            if req.method() == Method::CONNECT
                                && req.extensions().get::<Protocol>() == Some(&Protocol::WEB_TRANSPORT)
                            {
                                let raw_sid = req_stream.id().into_inner();
                                let Ok(session_id) = SessionId::try_from(raw_sid) else {
                                    return;
                                };
                                let (auth_tx, auth_rx) = watch::channel(WtAuthState::Pending);
                                let mut wt_diag = diag.clone();
                                wt_diag.binding = "webtransport".to_string();
                                let entry = Arc::new(WtSessionEntry {
                                    session_id,
                                    conn: conn_c,
                                    tls_diag: wt_diag,
                                    auth_tx,
                                    auth_rx,
                                    preauth_active: Arc::new(AtomicUsize::new(0)),
                                });
                                sessions_c.lock().unwrap().insert(raw_sid, entry);
                                notify_c.notify_waiters();

                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("sec-webtransport-http3-draft", "draft02")
                                    .body(())
                                    .unwrap();
                                if req_stream.send_response(resp).await.is_err() {
                                    sessions_c.lock().unwrap().remove(&raw_sid);
                                    return;
                                }
                                // Keep CONNECT stream open for session lifetime
                                while let Ok(Some(_)) = req_stream.recv_data().await {}
                                sessions_c.lock().unwrap().remove(&raw_sid);
                            } else {
                                handle_h3_http_request(req, req_stream, eng, diag, pmap).await;
                            }
                        }
                    }
                });
            }
        }
    }
}

async fn wait_for_wt_session(
    sessions: &Arc<StdMutex<HashMap<u64, Arc<WtSessionEntry>>>>,
    notify: &Arc<tokio::sync::Notify>,
    sid: u64,
) -> Option<Arc<WtSessionEntry>> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(PREAUTH_TIMEOUT_MS);
    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(s) = sessions.lock().unwrap().get(&sid).cloned() {
            return Some(s);
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return None;
        }
    }
}

async fn write_wt_v1_error(
    stream: &mut BufRecvStream<QuinnH3BidiStream, Bytes>,
    stream_id_u64: u64,
    pmap: &StreamPriorityMap,
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    err: &WspError,
    mac_ctx: Option<&FrameMacContext>,
) {
    if codec.flags.stream_isolation {
        pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
    }
    if let Ok(bytes) = encode_error_v1(codec, stream_op_id, err, mac_ctx) {
        let _ = stream.write_all(&bytes).await;
    }
    let _ = stream.shutdown().await;
}

#[allow(clippy::too_many_arguments)]
async fn open_wt_uni_and_send(
    conn: &quinn::Connection,
    session_id: SessionId,
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    msg_type: MsgType,
    payload: &[u8],
    flags: u8,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<(), WspError> {
    let mut uni = conn
        .open_uni()
        .await
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt open_uni: {e}")))?;
    if codec.flags.stream_isolation {
        let _ = uni.set_priority(msg_type.traffic_class(payload.len()).priority());
    }
    let mut hdr = WriteBuf::<Bytes>::from(UniStreamHeader::WebTransportUni(session_id));
    let mut hdr_bytes = Vec::with_capacity(hdr.remaining());
    while hdr.has_remaining() {
        let c = hdr.chunk();
        hdr_bytes.extend_from_slice(c);
        let n = c.len();
        hdr.advance(n);
    }
    uni.write_all(&hdr_bytes)
        .await
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt uni hdr: {e}")))?;
    let frame_bytes = codec.encode_frame(msg_type, stream_op_id, payload, flags, Vec::new(), mac_ctx)?;
    uni.write_all(&frame_bytes)
        .await
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt uni data: {e}")))?;
    let _ = uni.finish();
    Ok(())
}

async fn handle_wt_uni_stream(
    mut uni_recv: BufRecvStream<QuinnH3RecvStream, Bytes>,
    entry: Arc<WtSessionEntry>,
    eng: WspEngine,
) {
    let sess = match wait_wt_auth(&entry).await {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut codec = eng.codec_for_session(sess.negotiated.to_flags());
    while let Ok(Some(frame)) =
        WireFrameV1::read_from_with_mac(&mut uni_recv, &eng.limits, sess.c2s_mac.as_ref()).await
    {
        let Ok(raw) = codec.decode_frame_payload(&frame) else {
            break;
        };
        let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;
        match frame.msg_type {
            MsgType::Heartbeat => {
                if let Ok(hb) = decode_heartbeat_v1(is_bin, &raw, &eng.limits) {
                    let pong = HeartbeatMsg {
                        seq: hb.seq,
                        sent_ms: hb.sent_ms,
                        is_pong: true,
                        cursor_digest: hb.cursor_digest,
                    };
                    let mut uni_codec = eng.codec_for_session(sess.negotiated.to_flags());
                    let (p_bytes, p_flags) = if uni_codec.flags.compact_binary_delta {
                        (
                            crate::codec::binary::encode_heartbeat(&pong),
                            FLAG_BINARY_PAYLOAD,
                        )
                    } else {
                        (serde_json::to_vec(&pong).unwrap(), 0)
                    };
                    let _ = open_wt_uni_and_send(
                        &entry.conn,
                        entry.session_id,
                        &mut uni_codec,
                        frame.stream_op_id,
                        MsgType::Heartbeat,
                        &p_bytes,
                        p_flags,
                        sess.s2c_mac.as_ref(),
                    )
                    .await;
                }
            }
            MsgType::CursorAck => {
                let _ = decode_cursor_ack_v1(is_bin, &raw, &eng.limits);
            }
            MsgType::FlowCredit => {
                let _ = decode_flow_credit_v1(is_bin, &raw, &eng.limits);
            }
            MsgType::Unsubscribe => {
                let _ = decode_unsubscribe_v1(is_bin, &raw, &eng.limits);
            }
            _ => {}
        }
    }
}

async fn wait_wt_auth(entry: &WtSessionEntry) -> Result<Arc<WtAuthedSession>, WspError> {
    let mut rx = entry.auth_rx.clone();
    tokio::time::timeout(Duration::from_millis(PREAUTH_TIMEOUT_MS), async {
        loop {
            let state = rx.borrow().clone();
            match state {
                WtAuthState::Ready(s) => return Ok(s),
                WtAuthState::Failed(e) => return Err(e),
                WtAuthState::Pending => {
                    if rx.changed().await.is_err() {
                        return Err(WspError::new(ErrorCode::Unauthorized, "wt auth closed"));
                    }
                }
            }
        }
    })
    .await
    .map_err(|_| WspError::new(ErrorCode::Unauthorized, "wt pre-auth timeout"))?
}

async fn send_wt_v1_error_keepopen(
    stream: &mut BufRecvStream<QuinnH3BidiStream, Bytes>,
    stream_id_u64: u64,
    pmap: &StreamPriorityMap,
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    err: &WspError,
    mac_ctx: Option<&FrameMacContext>,
) -> bool {
    if codec.flags.stream_isolation {
        pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
    }
    if let Ok(bytes) = encode_error_v1(codec, stream_op_id, err, mac_ctx) {
        return stream.write_all(&bytes).await.is_ok();
    }
    false
}

async fn handle_wt_bidi_stream(
    mut stream: BufRecvStream<QuinnH3BidiStream, Bytes>,
    stream_id_u64: u64,
    entry: Arc<WtSessionEntry>,
    eng: WspEngine,
    pmap: StreamPriorityMap,
    accepted_preauth: bool,
) {
    let cur_auth = entry.auth_rx.borrow().clone();
    let preauth_guard = match cur_auth {
        WtAuthState::Failed(e) => {
            let mut c = eng.codec_for_session(OptimizationFlags::default());
            write_wt_v1_error(&mut stream, stream_id_u64, &pmap, &mut c, 0, &e, None).await;
            return;
        }
        WtAuthState::Pending => {
            let prev = entry.preauth_active.fetch_add(1, Ordering::AcqRel);
            if prev >= MAX_PREAUTH_STREAMS {
                entry.preauth_active.fetch_sub(1, Ordering::AcqRel);
                let mut c = eng.codec_for_session(OptimizationFlags::default());
                write_wt_v1_error(
                    &mut stream,
                    stream_id_u64,
                    &pmap,
                    &mut c,
                    0,
                    &WspError::new(ErrorCode::StreamLimitExceeded, "max_preauth_streams exceeded"),
                    None,
                )
                .await;
                return;
            }
            Some(WtPreauthGuard(entry.preauth_active.clone()))
        }
        WtAuthState::Ready(_) => None,
    };
    let _guard = preauth_guard;

    let post_auth_sess = match cur_auth {
        WtAuthState::Ready(s) => Some(s),
        _ => None,
    };

    let (raw_bytes_opt, frame) = if accepted_preauth {
        match tokio::time::timeout(
            Duration::from_millis(PREAUTH_TIMEOUT_MS),
            read_raw_frame_bytes_opt(&mut stream, &eng.limits),
        )
        .await
        {
            Ok(Ok(Some(raw_bytes))) => {
                let f = match WireFrameV1::decode_slice(&raw_bytes, &eng.limits) {
                    Ok(f) => f,
                    Err(e) => {
                        let mut c = eng.codec_for_session(OptimizationFlags::default());
                        write_wt_v1_error(&mut stream, stream_id_u64, &pmap, &mut c, 0, &e, None)
                            .await;
                        return;
                    }
                };
                (Some(raw_bytes), f)
            }
            Ok(Ok(None)) => return,
            Ok(Err(e)) => {
                let mut c = eng.codec_for_session(OptimizationFlags::default());
                write_wt_v1_error(&mut stream, stream_id_u64, &pmap, &mut c, 0, &e, None).await;
                return;
            }
            Err(_) => {
                let mut c = eng.codec_for_session(OptimizationFlags::default());
                write_wt_v1_error(
                    &mut stream,
                    stream_id_u64,
                    &pmap,
                    &mut c,
                    0,
                    &WspError::new(ErrorCode::Unauthorized, "wt pre-auth stream read timeout"),
                    None,
                )
                .await;
                return;
            }
        }
    } else {
        let Some(ref s) = post_auth_sess else {
            let mut c = eng.codec_for_session(OptimizationFlags::default());
            write_wt_v1_error(
                &mut stream,
                stream_id_u64,
                &pmap,
                &mut c,
                0,
                &WspError::new(ErrorCode::Unauthorized, "wt stream rejected prior to auth"),
                None,
            )
            .await;
            return;
        };
        match WireFrameV1::read_from_with_mac(&mut stream, &eng.limits, s.c2s_mac.as_ref()).await
        {
            Ok(Some(f)) => (None, f),
            Ok(None) => return,
            Err(e) => {
                let mut c = eng.codec_for_session(s.negotiated.to_flags());
                write_wt_v1_error(
                    &mut stream,
                    stream_id_u64,
                    &pmap,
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

    // Track whether this stream started with in-band Auth (browser persistent ctrlStream)
    let mut persistent_ctrl_codecs: Option<(CodecStreamState, CodecStreamState)> = None;
    let mut initial_frame: Option<WireFrameV1> = None;

    // In-band MsgType::Auth on first WT bidi stream (browser compatible!)
    let sess = if accepted_preauth && frame.msg_type == MsgType::Auth {
        let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;
        let req = match decode_auth_req_v1(is_bin, &frame.payload, &eng.limits) {
            Ok(r) => r,
            Err(e) => {
                let _ = entry.auth_tx.send(WtAuthState::Failed(e.clone()));
                let mut c = eng.codec_for_session(OptimizationFlags::default());
                write_wt_v1_error(
                    &mut stream,
                    stream_id_u64,
                    &pmap,
                    &mut c,
                    frame.stream_op_id,
                    &e,
                    None,
                )
                .await;
                return;
            }
        };
        let (principal, epoch, scopes) = match eng.auth.authenticate_with_scopes(&req.token, None)
        {
            Ok(ok) => ok,
            Err(e) => {
                let _ = entry.auth_tx.send(WtAuthState::Failed(e.clone()));
                let mut c = eng.codec_for_session(OptimizationFlags::default());
                write_wt_v1_error(
                    &mut stream,
                    stream_id_u64,
                    &pmap,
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
        let (session_id, resume_token, mac_key) =
            match eng.auth.issue_session(&principal, epoch, None, 3_600_000) {
                Ok(s) => s,
                Err(e) => {
                    let _ = entry.auth_tx.send(WtAuthState::Failed(e.clone()));
                    let mut c = eng.codec_for_session(OptimizationFlags::default());
                    write_wt_v1_error(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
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
        let sess = Arc::new(WtAuthedSession {
            principal: principal.clone(),
            scopes,
            negotiated: negotiated.clone(),
            s2c_mac,
            c2s_mac,
        });
        let _ = entry.auth_tx.send(WtAuthState::Ready(sess.clone()));

        let resp = AuthOkRespV1 {
            principal_id: principal.principal_id,
            tenant_id: principal.tenant_id,
            auth_epoch: epoch,
            tls: entry.tls_diag.clone(),
            session_id,
            resume_token,
            negotiated: negotiated.clone(),
            frame_mac_key_b64: if negotiated.auth_mac {
                Some(encode_mac_key_b64(&mac_key))
            } else {
                None
            },
        };
        let mut s2c_c = eng.codec_for_session(negotiated.to_flags());
        let mut c2s_c = eng.codec_for_session(negotiated.to_flags());
        c2s_c.expected_recv_seq = 1; // seq 0 consumed by Auth
        if negotiated.stream_isolation {
            pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
        }
        if let Ok(bytes) = encode_auth_ok_v1(&mut s2c_c, frame.stream_op_id, &resp) {
            if stream.write_all(&bytes).await.is_err() {
                let _ = stream.shutdown().await;
                return;
            }
        }
        persistent_ctrl_codecs = Some((c2s_c, s2c_c));
        sess
    } else {
        if accepted_preauth && !matches!(frame.msg_type, MsgType::Subscribe | MsgType::Heartbeat) {
            let mut c = eng.codec_for_session(OptimizationFlags::default());
            write_wt_v1_error(
                &mut stream,
                stream_id_u64,
                &pmap,
                &mut c,
                frame.stream_op_id,
                &WspError::new(
                    ErrorCode::Unauthorized,
                    format!("pre-auth {:?} rejected on WebTransport", frame.msg_type),
                ),
                None,
            )
            .await;
            return;
        }

        let s = if let Some(s) = post_auth_sess {
            s
        } else {
            match wait_wt_auth(&entry).await {
                Ok(s) => {
                    if frame.msg_type == MsgType::Subscribe && !s.negotiated.fast_resume_pipelining
                    {
                        let mut c = eng.codec_for_session(s.negotiated.to_flags());
                        write_wt_v1_error(
                            &mut stream,
                            stream_id_u64,
                            &pmap,
                            &mut c,
                            frame.stream_op_id,
                            &WspError::new(
                                ErrorCode::Unauthorized,
                                "pipelined WT subscribe rejected when fast_resume_pipelining=false",
                            ),
                            s.s2c_mac.as_ref(),
                        )
                        .await;
                        return;
                    }
                    s
                }
                Err(e) => {
                    let mut c = eng.codec_for_session(OptimizationFlags::default());
                    write_wt_v1_error(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut c,
                        frame.stream_op_id,
                        &e,
                        None,
                    )
                    .await;
                    return;
                }
            }
        };

        if accepted_preauth {
            if let Some(ref mac) = s.c2s_mac {
                let stream_idx = (stream_id_u64 >> 2) as usize;
                let allow_1rtt_preauth = s.negotiated.fast_resume_pipelining
                    && matches!(frame.msg_type, MsgType::Subscribe | MsgType::Heartbeat)
                    && (frame.flags & FLAG_AUTHENTICATED_MAC) == 0
                    && stream_idx <= MAX_PREAUTH_STREAMS + 1;
                if !allow_1rtt_preauth {
                    let raw_bytes = raw_bytes_opt.as_deref().unwrap_or(&[]);
                    if let Err(e) =
                        WireFrameV1::decode_slice_with_mac(raw_bytes, &eng.limits, Some(mac))
                    {
                        let mut c = eng.codec_for_session(s.negotiated.to_flags());
                        write_wt_v1_error(
                            &mut stream,
                            stream_id_u64,
                            &pmap,
                            &mut c,
                            frame.stream_op_id,
                            &e,
                            s.s2c_mac.as_ref(),
                        )
                        .await;
                        return;
                    }
                }
            }
        }
        initial_frame = Some(frame);
        s
    };

    let opts = sess.negotiated.to_flags();
    let (mut c2s_codec, mut s2c_codec) = match persistent_ctrl_codecs {
        Some(pair) => pair,
        None => (eng.codec_for_session(opts), eng.codec_for_session(opts)),
    };
    let p = &sess.principal;
    let s2c_mac = sess.s2c_mac.as_ref();

    let _slot = match eng.acquire_stream_slot(&p.principal_id) {
        Ok(g) => g,
        Err(e) => {
            let op_id = initial_frame.as_ref().map(|f| f.stream_op_id).unwrap_or(0);
            write_wt_v1_error(
                &mut stream,
                stream_id_u64,
                &pmap,
                &mut s2c_codec,
                op_id,
                &e,
                s2c_mac,
            )
            .await;
            return;
        }
    };

    let mut pending_frame = initial_frame;
    loop {
        let frame = match pending_frame.take() {
            Some(f) => f,
            None => match WireFrameV1::read_from_with_mac(
                &mut stream,
                &eng.limits,
                sess.c2s_mac.as_ref(),
            )
            .await
            {
                Ok(Some(f)) => f,
                Ok(None) => {
                    let _ = stream.shutdown().await;
                    return;
                }
                Err(e) => {
                    write_wt_v1_error(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut s2c_codec,
                        0,
                        &e,
                        s2c_mac,
                    )
                    .await;
                    return;
                }
            },
        };

        let raw_payload = match c2s_codec.decode_frame_payload(&frame) {
            Ok(b) => b,
            Err(e) => {
                write_wt_v1_error(
                    &mut stream,
                    stream_id_u64,
                    &pmap,
                    &mut s2c_codec,
                    frame.stream_op_id,
                    &e,
                    s2c_mac,
                )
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
                    write_wt_v1_error(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut s2c_codec,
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
                write_wt_v1_error(
                    &mut stream,
                    stream_id_u64,
                    &pmap,
                    &mut s2c_codec,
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
                    write_wt_v1_error(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut s2c_codec,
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
                                    pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
                                }
                            }
                            OutboundItem::SnapshotChunk(c) => {
                                assembling_snapshot = c.chunk_index + 1 < c.total_chunks;
                                if opts.stream_isolation {
                                    pmap.set_priority(stream_id_u64, TrafficClass::Bulk.priority());
                                }
                            }
                            OutboundItem::Stream(StreamEvent::Snapshot(_)) => {
                                assembling_snapshot = false;
                                if opts.stream_isolation {
                                    pmap.set_priority(stream_id_u64, TrafficClass::Bulk.priority());
                                }
                            }
                            _ => {
                                if opts.stream_isolation {
                                    pmap.set_priority(
                                        stream_id_u64,
                                        TrafficClass::Interactive.priority(),
                                    );
                                }
                            }
                        }

                        let bytes = match encode_outbound_item_v1(
                            &mut s2c_codec,
                            &item,
                            frame.stream_op_id,
                            s2c_mac,
                        ) {
                            Ok(b) => b,
                            Err(e) => {
                                write_wt_v1_error(
                                    &mut stream,
                                    stream_id_u64,
                                    &pmap,
                                    &mut s2c_codec,
                                    frame.stream_op_id,
                                    &e,
                                    s2c_mac,
                                )
                                .await;
                                return;
                            }
                        };
                        if stream.write_all(&bytes).await.is_err() {
                            return;
                        }

                        if !assembling_snapshot
                            && sub.queue.lane_counts().2 == 0
                            && !deferred_patches.is_empty()
                        {
                            if opts.stream_isolation {
                                pmap.set_priority(
                                    stream_id_u64,
                                    TrafficClass::Interactive.priority(),
                                );
                            }
                            for ev in deferred_patches.drain(..) {
                                match s2c_codec.encode_stream_event_v1(&ev, frame.stream_op_id, s2c_mac)
                                {
                                    Ok(pb) => {
                                        if stream.write_all(&pb).await.is_err() {
                                            return;
                                        }
                                    }
                                    Err(e) => {
                                        write_wt_v1_error(
                                            &mut stream,
                                            stream_id_u64,
                                            &pmap,
                                            &mut s2c_codec,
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
                        write_wt_v1_error(
                            &mut stream,
                            stream_id_u64,
                            &pmap,
                            &mut s2c_codec,
                            frame.stream_op_id,
                            &e,
                            s2c_mac,
                        )
                        .await;
                        return;
                    }
                }
            }
            let _ = stream.shutdown().await;
            return;
        }
        MsgType::Invoke => {
            if opts.stream_isolation {
                pmap.set_priority(stream_id_u64, TrafficClass::Interactive.priority());
            }
            let res = WspEngine::check_scope(&sess.scopes, "actions:write")
                .and_then(|_| decode_invoke_v1(is_bin, &raw_payload, &eng.limits))
                .and_then(|r| eng.invoke_action(p, &r));
            match res {
                Ok(rec) => {
                    if let Ok(bytes) =
                        encode_action_record_v1(&mut s2c_codec, frame.stream_op_id, &rec, s2c_mac)
                    {
                        if stream.write_all(&bytes).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    if !send_wt_v1_error_keepopen(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut s2c_codec,
                        frame.stream_op_id,
                        &e,
                        s2c_mac,
                    )
                    .await
                    {
                        return;
                    }
                }
            }
        }
        MsgType::ActionStatus => {
            if opts.stream_isolation {
                pmap.set_priority(stream_id_u64, TrafficClass::Interactive.priority());
            }
            let res = WspEngine::check_scope(&sess.scopes, "actions:write")
                .and_then(|_| {
                    decode_action_status_query_v1(is_bin, &raw_payload, &eng.limits)
                })
                .and_then(|q| eng.query_action_status(p, &q.operation_id));
            match res {
                Ok(rec) => {
                    if let Ok(bytes) =
                        encode_action_record_v1(&mut s2c_codec, frame.stream_op_id, &rec, s2c_mac)
                    {
                        if stream.write_all(&bytes).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    if !send_wt_v1_error_keepopen(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut s2c_codec,
                        frame.stream_op_id,
                        &e,
                        s2c_mac,
                    )
                    .await
                    {
                        return;
                    }
                }
            }
        }
        MsgType::AiContextOp => {
            if opts.stream_isolation {
                let prio = if raw_payload.len() > SNAPSHOT_CHUNK_MAX_BYTES {
                    TrafficClass::Bulk.priority()
                } else {
                    TrafficClass::Interactive.priority()
                };
                pmap.set_priority(stream_id_u64, prio);
            }
            let res = WspEngine::check_scope(&sess.scopes, "ai:invoke")
                .and_then(|_| decode_ai_context_req_v1(is_bin, &raw_payload, &eng.limits))
                .and_then(|r| eng.ai_context_op(p, &r));
            match res {
                Ok(rev) => {
                    if let Ok(bytes) = encode_ai_context_rev_v1(
                        &mut s2c_codec,
                        frame.stream_op_id,
                        &rev,
                        s2c_mac,
                    ) {
                        if stream.write_all(&bytes).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    if !send_wt_v1_error_keepopen(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut s2c_codec,
                        frame.stream_op_id,
                        &e,
                        s2c_mac,
                    )
                    .await
                    {
                        return;
                    }
                }
            }
        }
        MsgType::AiInvoke => {
            if opts.stream_isolation {
                pmap.set_priority(stream_id_u64, TrafficClass::Interactive.priority());
            }
            let res = WspEngine::check_scope(&sess.scopes, "ai:invoke")
                .and_then(|_| decode_ai_invoke_v1(is_bin, &raw_payload, &eng.limits))
                .and_then(|r| eng.ai_invoke(p, &r));
            match res {
                Ok(events) => {
                    for ev in events {
                        if let Ok(bytes) =
                            encode_ai_event_v1(&mut s2c_codec, frame.stream_op_id, &ev, s2c_mac)
                        {
                            if stream.write_all(&bytes).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    if !send_wt_v1_error_keepopen(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut s2c_codec,
                        frame.stream_op_id,
                        &e,
                        s2c_mac,
                    )
                    .await
                    {
                        return;
                    }
                }
            }
        }
        MsgType::AiCancel => {
            if opts.stream_isolation {
                pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
            }
            let res = WspEngine::check_scope(&sess.scopes, "ai:invoke")
                .and_then(|_| decode_ai_cancel_v1(is_bin, &raw_payload, &eng.limits))
                .and_then(|r| eng.ai_cancel(p, &r.invocation_id));
            match res {
                Ok(events) => {
                    for ev in events {
                        if let Ok(bytes) =
                            encode_ai_event_v1(&mut s2c_codec, frame.stream_op_id, &ev, s2c_mac)
                        {
                            if stream.write_all(&bytes).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    if !send_wt_v1_error_keepopen(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut s2c_codec,
                        frame.stream_op_id,
                        &e,
                        s2c_mac,
                    )
                    .await
                    {
                        return;
                    }
                }
            }
        }
        MsgType::Heartbeat => {
            if opts.stream_isolation {
                pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
            }
            match decode_heartbeat_v1(is_bin, &raw_payload, &eng.limits) {
                Ok(hb) => {
                    let pong = HeartbeatMsg {
                        seq: hb.seq,
                        sent_ms: hb.sent_ms,
                        is_pong: true,
                        cursor_digest: hb.cursor_digest.clone(),
                    };
                    // If client requests server-initiated WEBTRANSPORT_UNI push ("uni-push"), emit via 0x54!
                    if hb.cursor_digest.as_deref() == Some("uni-push") {
                        let mut uni_codec = eng.codec_for_session(opts);
                        let (p_bytes, p_flags) = if uni_codec.flags.compact_binary_delta {
                            (
                                crate::codec::binary::encode_heartbeat(&pong),
                                FLAG_BINARY_PAYLOAD,
                            )
                        } else {
                            (serde_json::to_vec(&pong).unwrap(), 0)
                        };
                        let _ = open_wt_uni_and_send(
                            &entry.conn,
                            entry.session_id,
                            &mut uni_codec,
                            frame.stream_op_id,
                            MsgType::Heartbeat,
                            &p_bytes,
                            p_flags,
                            s2c_mac,
                        )
                        .await;
                    }
                    if let Ok(bytes) =
                        encode_heartbeat_v1(&mut s2c_codec, frame.stream_op_id, &pong, s2c_mac)
                    {
                        if stream.write_all(&bytes).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    if !send_wt_v1_error_keepopen(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut s2c_codec,
                        frame.stream_op_id,
                        &e,
                        s2c_mac,
                    )
                    .await
                    {
                        return;
                    }
                }
            }
        }
        MsgType::Unsubscribe => {
            let _ = decode_unsubscribe_v1(is_bin, &raw_payload, &eng.limits);
        }
        MsgType::SessionResume => {
            match decode_session_resume_v1(is_bin, &raw_payload, &eng.limits) {
                Ok(req) => {
                    let mut scope_ok = Ok(());
                    for cur in &req.cursors {
                        let req_scope = match cur.resource {
                            ResourceKind::Quotes => "quotes:read",
                            ResourceKind::Positions => "positions:read",
                        };
                        if let Err(e) = WspEngine::check_scope(&sess.scopes, req_scope) {
                            scope_ok = Err(e);
                            break;
                        }
                    }
                    let resume_res = if let Some(ref tok) = req.token {
                        scope_ok.and_then(|_| {
                            eng.auth.authenticate_with_scopes(tok, None).and_then(
                                |(pr, ep, sc)| {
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
                                        subs.push(eng.subscribe_with_options(&pr, &sreq, opts)?);
                                    }
                                    Ok((pr, ep, [0u8; 32], subs))
                                },
                            )
                        })
                    } else {
                        scope_ok.and_then(|_| {
                            eng.session_resume(&req, opts)
                                .map(|(pr, ep, _k, subs)| (pr, ep, [0u8; 32], subs))
                        })
                    };
                    match resume_res {
                        Ok((pr, _, _, subs)) => {
                            let mut _slots = Vec::with_capacity(subs.len());
                            let mut slot_err = None;
                            for _ in 0..subs.len() {
                                match eng.acquire_stream_slot(&pr.principal_id) {
                                    Ok(g) => _slots.push(g),
                                    Err(e) => {
                                        slot_err = Some(e);
                                        break;
                                    }
                                }
                            }
                            if let Some(e) = slot_err {
                                write_wt_v1_error(
                                    &mut stream,
                                    stream_id_u64,
                                    &pmap,
                                    &mut s2c_codec,
                                    frame.stream_op_id,
                                    &e,
                                    s2c_mac,
                                )
                                .await;
                                return;
                            }
                            let (mux_tx, mut mux_rx) =
                                mpsc::channel::<Result<OutboundItem, WspError>>(64);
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
                                        if opts.stream_isolation {
                                            pmap.set_priority(
                                                stream_id_u64,
                                                item.traffic_class().priority(),
                                            );
                                        }
                                        if let Ok(bytes) = encode_outbound_item_v1(
                                            &mut s2c_codec,
                                            &item,
                                            frame.stream_op_id,
                                            s2c_mac,
                                        ) {
                                            if stream.write_all(&bytes).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        write_wt_v1_error(
                                            &mut stream,
                                            stream_id_u64,
                                            &pmap,
                                            &mut s2c_codec,
                                            frame.stream_op_id,
                                            &e,
                                            s2c_mac,
                                        )
                                        .await;
                                        break;
                                    }
                                }
                            }
                            for pm in pumps {
                                pm.abort();
                            }
                            let _ = stream.shutdown().await;
                            return;
                        }
                        Err(e) => {
                            if !send_wt_v1_error_keepopen(
                                &mut stream,
                                stream_id_u64,
                                &pmap,
                                &mut s2c_codec,
                                frame.stream_op_id,
                                &e,
                                s2c_mac,
                            )
                            .await
                            {
                                return;
                            }
                        }
                    }
                }
                Err(e) => {
                    if !send_wt_v1_error_keepopen(
                        &mut stream,
                        stream_id_u64,
                        &pmap,
                        &mut s2c_codec,
                        frame.stream_op_id,
                        &e,
                        s2c_mac,
                    )
                    .await
                    {
                        return;
                    }
                }
            }
        }
        other => {
            if !send_wt_v1_error_keepopen(
                &mut stream,
                stream_id_u64,
                &pmap,
                &mut s2c_codec,
                frame.stream_op_id,
                &WspError::new(ErrorCode::InvalidFrame, format!("unexpected wt msg {other:?}")),
                s2c_mac,
            )
            .await
            {
                return;
            }
        }
        }
    }
}

// ============================================================================
// Shared HTTP/3 + SSE Request Handler (using QuinnH3BidiStream + set_priority)
// ============================================================================

fn extract_bearer(req: &Request<()>) -> Option<String> {
    req.headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|s| s.to_string())
}

fn check_h3_extensions(req: &Request<()>, limits: &Limits) -> Result<(), WspError> {
    if let Some(val) = req.headers().get("x-wsp-extensions") {
        let raw = val
            .to_str()
            .map_err(|_| WspError::new(ErrorCode::InvalidFrame, "bad x-wsp-extensions header"))?;
        if raw.len() > limits.max_frame_bytes {
            return Err(WspError::new(
                ErrorCode::ExtensionLimitExceeded,
                "x-wsp-extensions header exceeds frame limit",
            ));
        }
        let exts: Vec<ExtensionTlv> = parse_bounded_json(raw.as_bytes(), limits)?;
        validate_extensions(&exts, limits)?;
    }
    Ok(())
}

async fn read_h3_body(
    stream: &mut h3::server::RequestStream<QuinnH3BidiStream, Bytes>,
    limits: &Limits,
) -> Result<Vec<u8>, WspError> {
    let mut body = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("h3 recv body: {e}")))?
    {
        let remaining = chunk.remaining();
        if body.len() + remaining > limits.max_frame_bytes {
            return Err(WspError::new(
                ErrorCode::FrameTooLarge,
                format!("h3 body exceeds {}", limits.max_frame_bytes),
            ));
        }
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            body.extend_from_slice(slice);
            let n = slice.len();
            chunk.advance(n);
        }
    }
    Ok(body)
}

async fn send_h3_json(
    stream: &mut h3::server::RequestStream<QuinnH3BidiStream, Bytes>,
    status: StatusCode,
    payload: Vec<u8>,
) {
    let resp = Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(())
        .unwrap();
    if stream.send_response(resp).await.is_ok() {
        let _ = stream.send_data(Bytes::from(payload)).await;
        let _ = stream.finish().await;
    }
}

async fn send_h3_error(
    stream: &mut h3::server::RequestStream<QuinnH3BidiStream, Bytes>,
    err: &WspError,
) {
    let status = match err.code {
        ErrorCode::Unauthorized | ErrorCode::Revoked => StatusCode::UNAUTHORIZED,
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::OperationConflict => StatusCode::CONFLICT,
        ErrorCode::LedgerFull | ErrorCode::QueueOverflow | ErrorCode::StreamLimitExceeded => {
            StatusCode::TOO_MANY_REQUESTS
        }
        ErrorCode::FrameTooLarge | ErrorCode::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        ErrorCode::UnsupportedRequiredFeature | ErrorCode::TokenizerMismatch => {
            StatusCode::NOT_IMPLEMENTED
        }
        _ => StatusCode::BAD_REQUEST,
    };
    let payload = serde_json::to_vec(&ErrorMsg {
        code: err.code,
        message: err.message.clone(),
    })
    .unwrap();
    send_h3_json(stream, status, payload).await;
}

fn parse_query_params(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

pub async fn handle_h3_http_request(
    req: Request<()>,
    mut stream: h3::server::RequestStream<QuinnH3BidiStream, Bytes>,
    engine: WspEngine,
    tls_diag: TlsDiagnostics,
    pmap: StreamPriorityMap,
) {
    let stream_id_u64 = stream.id().into_inner();
    if let Err(e) = check_h3_extensions(&req, &engine.limits) {
        pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
        send_h3_error(&mut stream, &e).await;
        return;
    }

    let Some(token) = extract_bearer(&req) else {
        pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
        send_h3_error(
            &mut stream,
            &WspError::new(ErrorCode::Unauthorized, "missing Bearer token"),
        )
        .await;
        return;
    };

    let (principal, auth_epoch, scopes) = match engine.auth.authenticate_with_scopes(&token, None) {
        Ok(ok) => ok,
        Err(e) => {
            pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
            send_h3_error(&mut stream, &e).await;
            return;
        }
    };

    let path = req.uri().path();
    let method = req.method().clone();

    match (method, path) {
        (Method::GET, "/v1/auth") => {
            pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
            let resp = AuthOkResp {
                principal_id: principal.principal_id,
                tenant_id: principal.tenant_id,
                auth_epoch,
                tls: tls_diag,
            };
            send_h3_json(&mut stream, StatusCode::OK, serde_json::to_vec(&resp).unwrap()).await;
        }
        (Method::GET, "/v1/stream") => {
            let params = parse_query_params(req.uri().query());
            let resource = match params.get("resource").map(|s| s.as_str()) {
                Some("positions") => ResourceKind::Positions,
                _ => ResourceKind::Quotes,
            };
            let req_scope = match resource {
                ResourceKind::Quotes => "quotes:read",
                ResourceKind::Positions => "positions:read",
            };
            if let Err(e) = WspEngine::check_scope(&scopes, req_scope) {
                pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
                send_h3_error(&mut stream, &e).await;
                return;
            }
            let _slot = match engine.acquire_stream_slot(&principal.principal_id) {
                Ok(g) => g,
                Err(e) => {
                    send_h3_error(&mut stream, &e).await;
                    return;
                }
            };
            let since_revision = params
                .get("since_revision")
                .and_then(|s| s.parse::<u64>().ok());
            let epoch = params.get("epoch").cloned();
            let stream_isolation = params
                .get("stream_isolation")
                .map(|v| v == "1" || v == "true")
                .unwrap_or_else(|| {
                    req.headers()
                        .get("x-wsp-stream-isolation")
                        .and_then(|v| v.to_str().ok())
                        .map(|v| v == "1" || v == "true")
                        .unwrap_or(false)
                });

            let sub_req = SubscribeReq {
                resource,
                since_revision,
                epoch,
            };
            let sub = match engine.subscribe_or_resume(&principal, &sub_req) {
                Ok(s) => s,
                Err(e) => {
                    send_h3_error(&mut stream, &e).await;
                    return;
                }
            };

            let resp = Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "text/event-stream")
                .header(http::header::CACHE_CONTROL, "no-cache")
                .header("x-accel-buffering", "no")
                .body(())
                .unwrap();
            if stream.send_response(resp).await.is_err() {
                return;
            }

            loop {
                match sub.queue.next_admitted().await {
                    Ok(Some(ev)) => {
                        if stream_isolation {
                            let prio = match &ev {
                                StreamEvent::Reset(_) => TrafficClass::Control.priority(),
                                StreamEvent::Snapshot(_) => TrafficClass::Bulk.priority(),
                                StreamEvent::Patch(_) => TrafficClass::Interactive.priority(),
                            };
                            pmap.set_priority(stream_id_u64, prio);
                        }
                        let (_, event_name, raw_json) = encode_stream_event(&ev);
                        let mut sse = Vec::with_capacity(raw_json.len() + 32);
                        sse.extend_from_slice(b"event: ");
                        sse.extend_from_slice(event_name.as_bytes());
                        sse.extend_from_slice(b"\ndata: ");
                        sse.extend_from_slice(&raw_json);
                        sse.extend_from_slice(b"\n\n");

                        if stream_isolation && sse.len() > SNAPSHOT_CHUNK_MAX_BYTES {
                            for chunk in sse.chunks(SNAPSHOT_CHUNK_MAX_BYTES) {
                                if stream.send_data(Bytes::copy_from_slice(chunk)).await.is_err() {
                                    return;
                                }
                                tokio::task::yield_now().await;
                            }
                        } else if stream.send_data(Bytes::from(sse)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        if stream_isolation {
                            pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
                        }
                        let err_json = serde_json::to_vec(&ErrorMsg {
                            code: e.code,
                            message: e.message,
                        })
                        .unwrap();
                        let mut sse = Vec::with_capacity(err_json.len() + 32);
                        sse.extend_from_slice(b"event: error\ndata: ");
                        sse.extend_from_slice(&err_json);
                        sse.extend_from_slice(b"\n\n");
                        let _ = stream.send_data(Bytes::from(sse)).await;
                        let _ = stream.finish().await;
                        break;
                    }
                }
            }
        }
        (Method::POST, "/v1/actions") => {
            pmap.set_priority(stream_id_u64, TrafficClass::Interactive.priority());
            let body = match read_h3_body(&mut stream, &engine.limits).await {
                Ok(b) => b,
                Err(e) => {
                    send_h3_error(&mut stream, &e).await;
                    return;
                }
            };
            let res = WspEngine::check_scope(&scopes, "actions:write")
                .and_then(|_| parse_bounded_json::<InvokeReq>(&body, &engine.limits))
                .and_then(|r| engine.invoke_action(&principal, &r));
            match res {
                Ok(rec) => {
                    send_h3_json(&mut stream, StatusCode::OK, serde_json::to_vec(&rec).unwrap())
                        .await;
                }
                Err(e) => send_h3_error(&mut stream, &e).await,
            }
        }
        (Method::GET, p) if p.starts_with("/v1/actions/") => {
            pmap.set_priority(stream_id_u64, TrafficClass::Interactive.priority());
            if let Err(e) = WspEngine::check_scope(&scopes, "actions:write") {
                send_h3_error(&mut stream, &e).await;
                return;
            }
            let op_id = &p["/v1/actions/".len()..];
            match engine.query_action_status(&principal, op_id) {
                Ok(rec) => {
                    send_h3_json(&mut stream, StatusCode::OK, serde_json::to_vec(&rec).unwrap())
                        .await;
                }
                Err(e) => send_h3_error(&mut stream, &e).await,
            }
        }
        (Method::POST, "/v1/ai/context") => {
            let body = match read_h3_body(&mut stream, &engine.limits).await {
                Ok(b) => b,
                Err(e) => {
                    send_h3_error(&mut stream, &e).await;
                    return;
                }
            };
            let prio = if body.len() > SNAPSHOT_CHUNK_MAX_BYTES {
                TrafficClass::Bulk.priority()
            } else {
                TrafficClass::Interactive.priority()
            };
            pmap.set_priority(stream_id_u64, prio);
            let res = WspEngine::check_scope(&scopes, "ai:invoke")
                .and_then(|_| parse_bounded_json::<AiContextOpReq>(&body, &engine.limits))
                .and_then(|r| engine.ai_context_op(&principal, &r));
            match res {
                Ok(rev) => {
                    send_h3_json(&mut stream, StatusCode::OK, serde_json::to_vec(&rev).unwrap())
                        .await;
                }
                Err(e) => send_h3_error(&mut stream, &e).await,
            }
        }
        (Method::POST, "/v1/ai/invocations") => {
            pmap.set_priority(stream_id_u64, TrafficClass::Interactive.priority());
            let body = match read_h3_body(&mut stream, &engine.limits).await {
                Ok(b) => b,
                Err(e) => {
                    send_h3_error(&mut stream, &e).await;
                    return;
                }
            };
            let res = WspEngine::check_scope(&scopes, "ai:invoke")
                .and_then(|_| parse_bounded_json::<AiInvokeReq>(&body, &engine.limits))
                .and_then(|r| engine.ai_invoke(&principal, &r));
            match res {
                Ok(events) => {
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "text/event-stream")
                        .header(http::header::CACHE_CONTROL, "no-cache")
                        .header("x-accel-buffering", "no")
                        .body(())
                        .unwrap();
                    if stream.send_response(resp).await.is_ok() {
                        for ev in events {
                            let j = serde_json::to_vec(&ev).unwrap();
                            let mut sse = Vec::with_capacity(j.len() + 32);
                            sse.extend_from_slice(b"event: ai\ndata: ");
                            sse.extend_from_slice(&j);
                            sse.extend_from_slice(b"\n\n");
                            if stream.send_data(Bytes::from(sse)).await.is_err() {
                                break;
                            }
                        }
                        let _ = stream.finish().await;
                    }
                }
                Err(e) => send_h3_error(&mut stream, &e).await,
            }
        }
        (Method::POST, "/v1/ai/cancel") => {
            pmap.set_priority(stream_id_u64, TrafficClass::Control.priority());
            let body = match read_h3_body(&mut stream, &engine.limits).await {
                Ok(b) => b,
                Err(e) => {
                    send_h3_error(&mut stream, &e).await;
                    return;
                }
            };
            let res = WspEngine::check_scope(&scopes, "ai:invoke")
                .and_then(|_| parse_bounded_json::<AiCancelReq>(&body, &engine.limits))
                .and_then(|r| engine.ai_cancel(&principal, &r.invocation_id));
            match res {
                Ok(events) => {
                    send_h3_json(
                        &mut stream,
                        StatusCode::OK,
                        serde_json::to_vec(&events).unwrap(),
                    )
                    .await;
                }
                Err(e) => send_h3_error(&mut stream, &e).await,
            }
        }
        _ => {
            send_h3_error(
                &mut stream,
                &WspError::new(ErrorCode::NotFound, format!("unknown route {path}")),
            )
            .await;
        }
    }
}

// ============================================================================
// Matched Native WebTransport Client (`wsp/1` over HTTP/3 Extended CONNECT)
// ============================================================================

pub struct WebTransportClient {
    pub endpoint: quinn::Endpoint,
    pub conn: quinn::Connection,
    pub session_id: SessionId,
    pub auth_ok: AuthOkResp,
    pub auth_ok_v1: AuthOkRespV1,
    pub negotiated: NegotiatedCapabilities,
    pub limits: Limits,
    c2s_mac: Option<FrameMacContext>,
    s2c_mac: Option<FrameMacContext>,
    next_op_id: AtomicU64,
    uni_rx: mpsc::UnboundedReceiver<(SessionId, QuinnH3RecvStream)>,
    _connect_stream: h3::client::RequestStream<QuinnH3BidiStream, Bytes>,
    _send_request: h3::client::SendRequest<QuinnH3OpenStreams, Bytes>,
    driver_task: tokio::task::JoinHandle<()>,
}

pub struct WtSubStream {
    recv: quinn::RecvStream,
    limits: Limits,
    codec: CodecStreamState,
    mac: Option<FrameMacContext>,
    reassemblers: HashMap<ResourceKind, SnapshotReassembler>,
    pending_items: VecDeque<ClientStreamItem>,
}

impl WtSubStream {
    pub async fn next_item(&mut self) -> Result<Option<ClientStreamItem>, WspError> {
        if let Some(item) = self.pending_items.pop_front() {
            return Ok(Some(item));
        }

        loop {
            let Some(frame) =
                WireFrameV1::read_from_with_mac(&mut self.recv, &self.limits, self.mac.as_ref())
                    .await?
            else {
                return Ok(None);
            };
            let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;

            match frame.msg_type {
                MsgType::Snapshot | MsgType::Patch | MsgType::Reset => {
                    match self.codec.decode_stream_event_v1(&frame)? {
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
                    let raw = self.codec.decode_frame_payload(&frame)?;
                    let chunk = decode_snapshot_chunk_v1(is_bin, &raw, &self.limits)?;
                    self.codec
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
                    let raw = self.codec.decode_frame_payload(&frame)?;
                    let e = decode_error_v1(is_bin, &raw, &self.limits)?;
                    return Ok(Some(ClientStreamItem::Error(e)));
                }
                other => {
                    return Err(WspError::new(
                        ErrorCode::InvalidFrame,
                        format!("unexpected wt stream frame {other:?}"),
                    ))
                }
            }
        }
    }
}

async fn write_wt_bidi_header(
    send: &mut quinn::SendStream,
    session_id: SessionId,
) -> Result<(), WspError> {
    let mut wb = WriteBuf::<Bytes>::from(Frame::WebTransportStream(session_id));
    let mut hdr = BytesMut::with_capacity(wb.remaining());
    while wb.has_remaining() {
        let c = wb.chunk();
        hdr.extend_from_slice(c);
        let n = c.len();
        wb.advance(n);
    }
    send.write_all(&hdr)
        .await
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt bi hdr: {e}")))
}

impl WebTransportClient {
    pub async fn connect(
        server_addr: SocketAddr,
        token: &str,
        tls: &LabTlsMaterial,
        limits: Limits,
        connect_timeout: Duration,
        capabilities: Capabilities,
    ) -> Result<Self, WspError> {
        let (client, _) = Self::connect_pipelined(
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

    pub async fn connect_pipelined(
        server_addr: SocketAddr,
        token: &str,
        tls: &LabTlsMaterial,
        limits: Limits,
        connect_timeout: Duration,
        capabilities: Capabilities,
        pipelined_subs: &[SubscribeReq],
    ) -> Result<(Self, Vec<WtSubStream>), WspError> {
        let rustls_cfg = tls.build_client_config(vec![ALPN_H3.to_vec()]);
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt client tls: {e}")))?;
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

        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt ep: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(server_addr, "localhost")
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt connect: {e}")))?;

        let conn = match tokio::time::timeout(connect_timeout, connecting).await {
            Ok(Ok(c)) => c,
            _ => {
                endpoint.close(0u32.into(), b"wt timeout");
                return Err(WspError::new(
                    ErrorCode::TransportUdpBlockedUnsupported,
                    "WebTransport QUIC handshake timed out",
                ));
            }
        };

        let diag = diagnostics_from_quinn("webtransport", &conn);
        if diag.alpn != "h3" {
            conn.close(1u32.into(), b"wt alpn mismatch");
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("WebTransport expected ALPN h3, got '{}'", diag.alpn),
            ));
        }

        let (uni_tx, uni_rx) = mpsc::unbounded_channel();
        let qh3_conn = QuinnH3Connection::new_with_wt_uni_intercept(conn.clone(), Some(uni_tx));
        let (mut driver, mut send_request) = h3::client::builder()
            .enable_extended_connect(true)
            .send_grease(false)
            .build(qh3_conn)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt h3 init: {e}")))?;

        let driver_task = tokio::spawn(async move {
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut connect_req = Request::builder()
            .method(Method::CONNECT)
            .uri("https://localhost/wsp")
            .body(())
            .unwrap();
        connect_req.extensions_mut().insert(Protocol::WEB_TRANSPORT);

        let mut connect_stream = send_request
            .send_request(connect_req)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt connect req: {e}")))?;
        let resp = connect_stream
            .recv_response()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt connect resp: {e}")))?;
        if resp.status() != StatusCode::OK {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                format!("WebTransport Extended CONNECT rejected: {}", resp.status()),
            ));
        }

        let session_id = SessionId::try_from(connect_stream.id().into_inner())
            .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("wt session id: {e}")))?;

        // In-band MsgType::Auth on the first WT bidi stream (browser compatible)
        let (mut auth_send, mut auth_recv) = conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt open auth bi: {e}")))?;
        if capabilities.stream_isolation {
            let _ = auth_send.set_priority(TrafficClass::Control.priority());
        }
        write_wt_bidi_header(&mut auth_send, session_id).await?;
        let mut auth_codec = CodecStreamState::new(capabilities.to_flags(), limits.clone());
        let auth_bytes = encode_auth_req_v1(
            &mut auth_codec,
            1,
            &AuthReqV1 {
                token: token.to_string(),
                capabilities: Some(capabilities.clone()),
            },
            Vec::new(),
        )?;

        // Pipeline initial Subscribe streams before finishing Auth so they travel in the same 1-RTT flight
        let mut next_op = 2u64;
        let mut sub_recvs = Vec::with_capacity(pipelined_subs.len());
        for sreq in pipelined_subs {
            let op_id = next_op;
            next_op += 1;
            let (mut s_send, s_recv) = conn.open_bi().await.map_err(|e| {
                WspError::new(ErrorCode::InternalError, format!("wt open pipe sub: {e}"))
            })?;
            if capabilities.stream_isolation {
                let _ = s_send.set_priority(TrafficClass::Interactive.priority());
            }
            write_wt_bidi_header(&mut s_send, session_id).await?;
            let mut sc = CodecStreamState::new(capabilities.to_flags(), limits.clone());
            let sb = encode_subscribe_v1(&mut sc, op_id, sreq, Vec::new(), None)?;
            s_send
                .write_all(&sb)
                .await
                .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt pipe sub: {e}")))?;
            let _ = s_send.finish();
            sub_recvs.push(s_recv);
        }

        auth_send
            .write_all(&auth_bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt write auth: {e}")))?;
        let _ = auth_send.finish();

        let resp_frame = WireFrameV1::read_from(&mut auth_recv, &limits)
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::Unauthorized, "eof on wt auth"))?;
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
                    format!("unexpected wt auth resp {other:?}"),
                ))
            }
        };

        let negotiated = auth_ok_v1.negotiated.clone();
        let (c2s_mac, s2c_mac) = if negotiated.auth_mac {
            let b64 = auth_ok_v1.frame_mac_key_b64.as_deref().ok_or_else(|| {
                WspError::new(ErrorCode::Unauthorized, "missing frame_mac_key_b64 in WT AuthOk")
            })?;
            let key = decode_mac_key_b64(b64)?;
            let (c, s) = build_mac_pair(key, &auth_ok_v1.session_id, auth_ok_v1.auth_epoch, false);
            (Some(c), Some(s))
        } else {
            (None, None)
        };

        let auth_ok = auth_ok_v1_to_v0(&auth_ok_v1);
        let mut streams = Vec::with_capacity(sub_recvs.len());
        for recv in sub_recvs {
            streams.push(WtSubStream {
                recv,
                limits: limits.clone(),
                codec: CodecStreamState::new(negotiated.to_flags(), limits.clone()),
                mac: s2c_mac.clone(),
                reassemblers: HashMap::new(),
                pending_items: VecDeque::new(),
            });
        }

        Ok((
            Self {
                endpoint,
                conn,
                session_id,
                auth_ok,
                auth_ok_v1,
                negotiated,
                limits,
                c2s_mac,
                s2c_mac,
                next_op_id: AtomicU64::new(next_op),
                uni_rx,
                _connect_stream: connect_stream,
                _send_request: send_request,
                driver_task,
            },
            streams,
        ))
    }

    pub async fn subscribe(
        &self,
        req: &SubscribeReq,
        extensions: Vec<ExtensionTlv>,
    ) -> Result<WtSubStream, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt sub bi: {e}")))?;
        if self.negotiated.stream_isolation {
            let _ = send.set_priority(TrafficClass::Interactive.priority());
        }
        write_wt_bidi_header(&mut send, self.session_id).await?;
        let mut codec = CodecStreamState::new(self.negotiated.to_flags(), self.limits.clone());
        let bytes = encode_subscribe_v1(&mut codec, op_id, req, extensions, self.c2s_mac.as_ref())?;
        send.write_all(&bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt write sub: {e}")))?;
        let _ = send.finish();
        Ok(WtSubStream {
            recv,
            limits: self.limits.clone(),
            codec,
            mac: self.s2c_mac.clone(),
            reassemblers: HashMap::new(),
            pending_items: VecDeque::new(),
        })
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
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt invoke bi: {e}")))?;
        if self.negotiated.stream_isolation {
            let _ = send.set_priority(TrafficClass::Interactive.priority());
        }
        write_wt_bidi_header(&mut send, self.session_id).await?;
        let mut codec = CodecStreamState::new(self.negotiated.to_flags(), self.limits.clone());
        let bytes = encode_invoke_v1(&mut codec, op_id, req, extensions, self.c2s_mac.as_ref())?;
        send.write_all(&bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt write inv: {e}")))?;
        let _ = send.finish();

        let resp = WireFrameV1::read_from_with_mac(&mut recv, &self.limits, self.s2c_mac.as_ref())
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof wt invoke"))?;
        let raw = codec.decode_frame_payload(&resp)?;
        let is_bin = (resp.flags & FLAG_BINARY_PAYLOAD) != 0;
        match resp.msg_type {
            MsgType::ActionStatus => decode_action_record_v1(is_bin, &raw, &self.limits),
            MsgType::Error => {
                let err = decode_error_v1(is_bin, &raw, &self.limits)?;
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected wt invoke resp {other:?}"),
            )),
        }
    }

    pub async fn query_action_status(&self, operation_id: &str) -> Result<ActionRecord, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt status bi: {e}")))?;
        if self.negotiated.stream_isolation {
            let _ = send.set_priority(TrafficClass::Interactive.priority());
        }
        write_wt_bidi_header(&mut send, self.session_id).await?;
        let mut codec = CodecStreamState::new(self.negotiated.to_flags(), self.limits.clone());
        let bytes = encode_action_status_query_v1(
            &mut codec,
            op_id,
            &ActionStatusQuery {
                operation_id: operation_id.to_string(),
            },
            self.c2s_mac.as_ref(),
        )?;
        send.write_all(&bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt write st: {e}")))?;
        let _ = send.finish();

        let resp = WireFrameV1::read_from_with_mac(&mut recv, &self.limits, self.s2c_mac.as_ref())
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof wt status"))?;
        let raw = codec.decode_frame_payload(&resp)?;
        let is_bin = (resp.flags & FLAG_BINARY_PAYLOAD) != 0;
        match resp.msg_type {
            MsgType::ActionStatus => decode_action_record_v1(is_bin, &raw, &self.limits),
            MsgType::Error => {
                let err = decode_error_v1(is_bin, &raw, &self.limits)?;
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected wt status resp {other:?}"),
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
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt ai ctx bi: {e}")))?;
        write_wt_bidi_header(&mut send, self.session_id).await?;
        let mut codec = CodecStreamState::new(self.negotiated.to_flags(), self.limits.clone());
        let bytes = encode_ai_context_req_v1(&mut codec, op_id, req, self.c2s_mac.as_ref())?;
        if self.negotiated.stream_isolation {
            let prio = if bytes.len() > SNAPSHOT_CHUNK_MAX_BYTES {
                TrafficClass::Bulk.priority()
            } else {
                TrafficClass::Interactive.priority()
            };
            let _ = send.set_priority(prio);
        }
        send.write_all(&bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt write ctx: {e}")))?;
        let _ = send.finish();

        let resp = WireFrameV1::read_from_with_mac(&mut recv, &self.limits, self.s2c_mac.as_ref())
            .await?
            .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof wt ai ctx"))?;
        let raw = codec.decode_frame_payload(&resp)?;
        let is_bin = (resp.flags & FLAG_BINARY_PAYLOAD) != 0;
        match resp.msg_type {
            MsgType::AiContextOp => decode_ai_context_rev_v1(is_bin, &raw, &self.limits),
            MsgType::Error => {
                let err = decode_error_v1(is_bin, &raw, &self.limits)?;
                Err(WspError::new(err.code, err.message))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected wt ai ctx resp {other:?}"),
            )),
        }
    }

    pub async fn ai_invoke(&self, req: &AiInvokeReq) -> Result<Vec<AiEvent>, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt ai inv bi: {e}")))?;
        if self.negotiated.stream_isolation {
            let _ = send.set_priority(TrafficClass::Interactive.priority());
        }
        write_wt_bidi_header(&mut send, self.session_id).await?;
        let mut codec = CodecStreamState::new(self.negotiated.to_flags(), self.limits.clone());
        let bytes = encode_ai_invoke_v1(&mut codec, op_id, req, self.c2s_mac.as_ref())?;
        send.write_all(&bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt write ai: {e}")))?;
        let _ = send.finish();

        let mut events = Vec::new();
        while let Some(frame) =
            WireFrameV1::read_from_with_mac(&mut recv, &self.limits, self.s2c_mac.as_ref()).await?
        {
            let raw = codec.decode_frame_payload(&frame)?;
            let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;
            match frame.msg_type {
                MsgType::AiEvent => {
                    let ev = decode_ai_event_v1(is_bin, &raw, &self.limits)?;
                    let done = matches!(ev.kind, AiEventKind::Done | AiEventKind::Cancelled);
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
                        format!("unexpected wt ai frame {other:?}"),
                    ))
                }
            }
        }
        Ok(events)
    }

    pub async fn heartbeat(
        &self,
        seq: u64,
        cursor_digest: Option<String>,
    ) -> Result<HeartbeatMsg, WspError> {
        let op_id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt hb bi: {e}")))?;
        if self.negotiated.stream_isolation {
            let _ = send.set_priority(TrafficClass::Control.priority());
        }
        write_wt_bidi_header(&mut send, self.session_id).await?;
        let mut codec = CodecStreamState::new(self.negotiated.to_flags(), self.limits.clone());
        let hb = HeartbeatMsg {
            seq,
            sent_ms: crate::storage::now_ms(),
            is_pong: false,
            cursor_digest,
        };
        let bytes = encode_heartbeat_v1(&mut codec, op_id, &hb, self.c2s_mac.as_ref())?;
        send.write_all(&bytes)
            .await
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("wt write hb: {e}")))?;
        let _ = send.finish();

        let resp =
            WireFrameV1::read_from_with_mac(&mut recv, &self.limits, self.s2c_mac.as_ref())
                .await?
                .ok_or_else(|| WspError::new(ErrorCode::InvalidFrame, "eof wt hb"))?;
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
                format!("unexpected wt hb resp {other:?}"),
            )),
        }
    }

    /// Receive a server-initiated `WEBTRANSPORT_UNI` (`0x54`) frame without hitting `H3_STREAM_CREATION_ERROR`.
    pub async fn next_uni_heartbeat(&mut self) -> Result<Option<HeartbeatMsg>, WspError> {
        let Some((sid, recv)) = self.uni_rx.recv().await else {
            return Ok(None);
        };
        if sid != self.session_id {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "received WEBTRANSPORT_UNI for wrong session_id",
            ));
        }
        let mut buf_recv: BufRecvStream<_, Bytes> = BufRecvStream::new(recv);
        let Some(frame) =
            WireFrameV1::read_from_with_mac(&mut buf_recv, &self.limits, self.s2c_mac.as_ref())
                .await?
        else {
            return Ok(None);
        };
        let mut codec = CodecStreamState::new(self.negotiated.to_flags(), self.limits.clone());
        let raw = codec.decode_frame_payload(&frame)?;
        let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;
        Ok(Some(decode_heartbeat_v1(is_bin, &raw, &self.limits)?))
    }

    pub fn close(self) {
        self.conn.close(0u32.into(), b"wt client close");
        self.endpoint.close(0u32.into(), b"wt client close");
        self.driver_task.abort();
    }
}
