//! Mass-Adoption Transport Layer for **WSP-TP** (`#![forbid(unsafe_code)]`).
//!
//! Provides drop-in, zero-code-change production engines built atop live async
//! Post-Quantum (`X25519 + ML-KEM-768`), GF(256) Cauchy FEC, and GDVC/Kalman
//! [`WspTpClient`] / [`WspTpServer`]:
//!
//! - **Universal TCP/HTTP Accelerator** ([`WspEdgeTunnel`] + [`WspEdgeExit`]):
//!   Accepts unmodified local TCP/HTTP clients, compresses payloads via
//!   [`LzRansSuperCodec`], transports them over live `WSP-TP`, and forwards
//!   to any upstream TCP/HTTP service.
//! - **Drop-In OpenAI `/v1/chat/completions` AI Gateway** ([`WspAiGateway`] +
//!   [`WspAiBackend`]): Streams compact binary [`AiTokenFrame`]s over `WSP-TP`
//!   with optional Padmé-Geodesic Whisper-Leak immunity ([`PrivacyShaper`]),
//!   emitting 100% OpenAI-compliant `text/event-stream` SSE chunks on the edge.
//! - **Happy-Eyeballs Firewall Auto-Fallback** ([`WspAutoDialer`] +
//!   [`WspAutoSession`] + [`WspTcpFallbackServer`]): Races native `WSP-TP` UDP
//!   and seamlessly falls back to full Post-Quantum (`X25519 + NIST FIPS 203
//!   ML-KEM-768` + `AES-256-GCM`) AEAD-encrypted, `LzRansSuperCodec`-framed TCP
//!   whenever a corporate firewall blocks or blackholes UDP.

#![forbid(unsafe_code)]

use crate::ai_stream::{AiTokenFrame, FinishReason};
use crate::crypto::{
    CLIENT_HELLO_WIRE_LEN, ClientHandshake1Rtt, PQ_KEM_NAME, SERVER_HELLO_WIRE_LEN,
    ServerCryptoState, SessionKeys,
};
use crate::hyper_frontier::{
    LzRansSuperCodec, PrivacyShaper, PrivacyShaperConfig, SuperCodecMode,
};
use crate::packet::{AEAD_TAG_LEN, CipherSuite, Direction, PacketError};
use crate::transport::{
    ServerHandler, ServerStats, TransportError, WspTpClient, WspTpConfig, WspTpServer,
};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use wsp_varint::{decode_uleb128, encode_uleb128_vec};

/// Tunnel wire opcode for a single-shot `LzRansSuperCodec`-compressed TCP/HTTP request or response:
/// `[0x01][LzRansSuperCodec wire bytes]`.
pub const TUNNEL_FRAME_REQUEST: u8 = 0x01;

/// Tunnel wire opcode for a chunked upload fragment when a compressed request exceeds
/// [`MAX_SINGLE_UDP_TUNNEL_BYTES`]:
/// `[0x02][transfer_id: u64 BE][chunk_idx: u32 BE][total_chunks: u32 BE][chunk bytes]`.
const TUNNEL_FRAME_CHUNKED_REQ: u8 = 0x02;

/// Tunnel wire opcode for the first chunk of a large compressed response:
/// `[0x03][transfer_id: u64 BE][total_chunks: u32 BE][chunk_0 bytes]`.
const TUNNEL_FRAME_CHUNKED_RESP_START: u8 = 0x03;

/// Tunnel wire opcode to fetch subsequent chunks of a large compressed response:
/// `[0x04][transfer_id: u64 BE][chunk_idx: u32 BE]`.
const TUNNEL_FRAME_CHUNKED_RESP_FETCH: u8 = 0x04;

/// Tunnel wire opcode indicating a chunk acknowledgement during multi-chunk upload.
const TUNNEL_FRAME_CHUNK_ACK: u8 = 0x05;

/// Tunnel wire opcode carrying an error message: `[0xFF][UTF-8 error text]`.
pub const TUNNEL_FRAME_ERROR: u8 = 0xFF;

/// Hard decompression ceiling (16 MiB) enforced BEFORE heap allocation.
pub const MAX_TUNNEL_DECODE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum compressed payload shipped inside a single UDP tunnel RPC frame (32 KiB).
const MAX_SINGLE_UDP_TUNNEL_BYTES: usize = 32 * 1024;

/// Hard cap on in-flight multi-chunk tunnel transfers retained on `WspEdgeExit` (bounded RAM).
const MAX_ACTIVE_CHUNK_TRANSFERS: usize = 64;

/// Hard ceiling for incoming HTTP request bodies on [`WspAiGateway`] (1 MiB).
pub const MAX_AI_GATEWAY_BODY_BYTES: usize = 1024 * 1024;

/// 2-byte magic prefix for [`WspTcpFallbackServer`] AEAD-encrypted TCP data frames.
const TCP_FALLBACK_MAGIC: &[u8; 2] = b"WT";

/// 2-byte magic prefix for [`WspTcpFallbackServer`] 1-RTT PQ handshake frames (`X25519 + ML-KEM-768`).
const TCP_FALLBACK_HS_MAGIC: &[u8; 2] = b"WH";

/// Fixed wire header length (14 bytes, authenticated as AEAD AAD) for encrypted TCP fallback frames:
/// `[magic: 2B ("WT")][ct_len: u32 BE (4B)][seq: u64 BE (8B)]`.
const TCP_FALLBACK_HDR_LEN: usize = 14;

/// Server-side timeout for completing the 1-RTT hybrid PQ handshake on an accepted TCP fallback socket.
const TCP_FALLBACK_HS_TIMEOUT: Duration = Duration::from_secs(10);

/// Binary magic tag for [`AiGatewayRequest`] frames over `WSP-TP`.
const AI_GW_REQ_TAG: u8 = 0xA8;

/// Binary magic tag for packed [`WspAiBackend`] token-stream responses over `WSP-TP`.
const AI_GW_RESP_TAG: u8 = 0xA9;

/// Response flag bit 0: individual `AiTokenFrame`s are Padmé-Geodesic padded via [`PrivacyShaper`].
const AI_GW_FLAG_PRIVACY_SHAPED: u8 = 1 << 0;

/// Response flag bit 1: token-stream payload is wrapped with [`LzRansSuperCodec`].
const AI_GW_FLAG_SUPER_COMPRESSED: u8 = 1 << 1;

/// Maximum retained per-token telemetry history on [`WspAiGateway`] for exact MI calculation.
const MAX_AI_TELEMETRY_SAMPLES: usize = 16_384;

/// Default upstream TCP connect + I/O timeout for [`WspEdgeExit`].
const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(10);

// ============================================================================
// Pure Tunnel Wire Framing Helpers (LzRansSuperCodec)
// ============================================================================

/// Encodes raw TCP/HTTP payload bytes into a single-shot `WSP-TP` tunnel frame:
/// `[0x01][LzRansSuperCodec::encode(raw_payload).wire]`.
///
/// Returns `(framed_bytes, selected_supercodec_mode)`.
pub fn encode_tunnel_request_frame(raw_payload: &[u8]) -> (Vec<u8>, SuperCodecMode) {
    let encoded = LzRansSuperCodec::encode(raw_payload);
    let mut frame = Vec::with_capacity(1 + encoded.wire.len());
    frame.push(TUNNEL_FRAME_REQUEST);
    frame.extend_from_slice(&encoded.wire);
    (frame, encoded.mode)
}

/// Decodes a single-shot `[0x01][LzRansSuperCodec wire]` tunnel frame fail-closed,
/// enforcing [`MAX_TUNNEL_DECODE_BYTES`] (16 MiB) before heap allocation.
pub fn decode_tunnel_frame(frame: &[u8]) -> Result<Vec<u8>, TransportError> {
    let Some(&tag) = frame.first() else {
        return Err(TransportError::Protocol("empty tunnel frame".into()));
    };
    match tag {
        TUNNEL_FRAME_REQUEST => {
            LzRansSuperCodec::decode(&frame[1..], MAX_TUNNEL_DECODE_BYTES).map_err(|e| {
                TransportError::Protocol(format!("LzRansSuperCodec decode failed: {e}"))
            })
        }
        TUNNEL_FRAME_ERROR => {
            let msg = String::from_utf8_lossy(&frame[1..]).into_owned();
            Err(TransportError::Protocol(format!("tunnel exit error: {msg}")))
        }
        other => Err(TransportError::Protocol(format!(
            "unexpected tunnel frame opcode: 0x{other:02x}"
        ))),
    }
}

fn encode_tunnel_error_frame(msg: &str) -> Vec<u8> {
    let msg_bytes = msg.as_bytes();
    let take = msg_bytes.len().min(1024);
    let mut out = Vec::with_capacity(1 + take);
    out.push(TUNNEL_FRAME_ERROR);
    out.extend_from_slice(&msg_bytes[..take]);
    out
}

// ============================================================================
// Engine C: WspAutoDialer (Happy-Eyeballs Enterprise Firewall Auto-Fallback)
// ============================================================================

/// Active underlying transport path selected by [`WspAutoDialer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportPath {
    /// Native post-quantum WSP-TP over UDP (`X25519 + ML-KEM-768`, Cauchy GF(256) FEC, GDVC/Kalman).
    WspTpUdp,
    /// Enterprise firewall fallback over TCP protected by 1-RTT hybrid PQ (`X25519 + ML-KEM-768`)
    /// + `AES-256-GCM` AEAD encryption and `LzRansSuperCodec` framing.
    TcpFallback,
}

/// Derives a deterministic 96-bit AEAD nonce for TCP fallback frames:
/// `b"WTP" (3B) || dir (1B) || seq (u64 BE, 8B)`.
///
/// Combined with distinct directional keys (`c2s_raw` vs `s2c_raw`) and strictly
/// monotonic 64-bit sequence numbers, nonces can never collide or repeat.
#[inline]
fn derive_tcp_fallback_nonce(dir: Direction, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..3].copy_from_slice(b"WTP");
    nonce[3] = dir as u8;
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

/// Directional post-quantum AEAD cipher state (`X25519 + ML-KEM-768` derived `SessionKeys`)
/// with strict monotonic 64-bit sequence enforcement for TCP fallback connections.
struct TcpFallbackCipher {
    suite: CipherSuite,
    tx_dir: Direction,
    rx_dir: Direction,
    tx_key: LessSafeKey,
    rx_key: LessSafeKey,
    next_tx_seq: u64,
    expected_rx_seq: u64,
}

impl TcpFallbackCipher {
    fn from_session_keys(keys: &SessionKeys, tx_dir: Direction) -> Result<Self, TransportError> {
        let (rx_dir, tx_raw, rx_raw) = match tx_dir {
            Direction::ClientToServer => (
                Direction::ServerToClient,
                keys.c2s_raw.as_bytes(),
                keys.s2c_raw.as_bytes(),
            ),
            Direction::ServerToClient => (
                Direction::ClientToServer,
                keys.s2c_raw.as_bytes(),
                keys.c2s_raw.as_bytes(),
            ),
        };
        let alg = keys.cipher.ring_algorithm();
        let tx_unbound =
            UnboundKey::new(alg, tx_raw).map_err(|_| TransportError::Packet(PacketError::InvalidKey))?;
        let rx_unbound =
            UnboundKey::new(alg, rx_raw).map_err(|_| TransportError::Packet(PacketError::InvalidKey))?;
        Ok(Self {
            suite: keys.cipher,
            tx_dir,
            rx_dir,
            tx_key: LessSafeKey::new(tx_unbound),
            rx_key: LessSafeKey::new(rx_unbound),
            next_tx_seq: 0,
            expected_rx_seq: 0,
        })
    }

    #[inline]
    fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// Compresses `payload` with [`LzRansSuperCodec`], encrypts and authenticates it under
    /// the directional PQ-derived AEAD key using the 14-byte frame header (`magic || len || seq`)
    /// as AAD, and returns the complete wire frame `[14B hdr][ciphertext || 16B tag]`.
    fn seal_frame(&mut self, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        if self.next_tx_seq == u64::MAX {
            return Err(TransportError::Protocol(
                "TCP fallback tx sequence exhausted; reconnect required".into(),
            ));
        }
        let encoded = LzRansSuperCodec::encode(payload);
        if encoded.wire.len() > MAX_TUNNEL_DECODE_BYTES + 4096 {
            return Err(TransportError::Protocol(
                "TCP fallback frame exceeds hard 16 MiB limit".into(),
            ));
        }
        let ct_len = encoded.wire.len().saturating_add(AEAD_TAG_LEN);
        let ct_len_u32 = u32::try_from(ct_len).map_err(|_| {
            TransportError::Protocol("TCP fallback frame exceeds u32 length".into())
        })?;

        let seq = self.next_tx_seq;
        let mut hdr = [0u8; TCP_FALLBACK_HDR_LEN];
        hdr[0..2].copy_from_slice(TCP_FALLBACK_MAGIC);
        hdr[2..6].copy_from_slice(&ct_len_u32.to_be_bytes());
        hdr[6..14].copy_from_slice(&seq.to_be_bytes());

        let mut out = Vec::with_capacity(TCP_FALLBACK_HDR_LEN + ct_len);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&encoded.wire);

        let nonce = Nonce::assume_unique_for_key(derive_tcp_fallback_nonce(self.tx_dir, seq));
        let tag = self
            .tx_key
            .seal_in_place_separate_tag(
                nonce,
                Aad::from(hdr.as_slice()),
                &mut out[TCP_FALLBACK_HDR_LEN..],
            )
            .map_err(|_| TransportError::Packet(PacketError::SealFailed))?;
        out.extend_from_slice(tag.as_ref());

        self.next_tx_seq = seq + 1;
        Ok(out)
    }

    /// Authenticates the 14-byte header AAD + monotonic sequence number, decrypts
    /// `ct_and_tag` in place (fail-closed on any 1-bit tamper, replay, or reordering),
    /// and decodes the inner [`LzRansSuperCodec`] payload.
    fn open_frame(
        &mut self,
        hdr: &[u8; TCP_FALLBACK_HDR_LEN],
        ct_and_tag: &mut [u8],
    ) -> Result<Vec<u8>, TransportError> {
        if &hdr[0..2] != TCP_FALLBACK_MAGIC {
            return Err(TransportError::Protocol(
                "invalid TCP fallback frame magic".into(),
            ));
        }
        let declared_len = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
        if !(AEAD_TAG_LEN..=MAX_TUNNEL_DECODE_BYTES + 4096 + AEAD_TAG_LEN).contains(&declared_len) {
            return Err(TransportError::Protocol(format!(
                "TCP fallback frame length {declared_len}B outside valid AEAD bounds"
            )));
        }
        if ct_and_tag.len() != declared_len {
            return Err(TransportError::Protocol(
                "TCP fallback ciphertext length mismatch".into(),
            ));
        }
        let wire_seq = u64::from_be_bytes([
            hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13],
        ]);
        if wire_seq != self.expected_rx_seq {
            return Err(TransportError::Protocol(format!(
                "TCP fallback out-of-order or replayed nonce sequence: got {wire_seq}, expected {}",
                self.expected_rx_seq
            )));
        }
        let next_expected = self.expected_rx_seq.checked_add(1).ok_or_else(|| {
            TransportError::Protocol("TCP fallback rx sequence exhausted".into())
        })?;

        let nonce = Nonce::assume_unique_for_key(derive_tcp_fallback_nonce(self.rx_dir, wire_seq));
        let pt = self
            .rx_key
            .open_in_place(nonce, Aad::from(hdr.as_slice()), ct_and_tag)
            .map_err(|_| TransportError::Packet(PacketError::AuthFailed))?;

        // Advance expected sequence ONLY after AEAD authentication succeeds.
        self.expected_rx_seq = next_expected;

        LzRansSuperCodec::decode(pt, MAX_TUNNEL_DECODE_BYTES).map_err(|e| {
            TransportError::Protocol(format!("TCP fallback SuperCodec decode failed: {e}"))
        })
    }
}

async fn write_tcp_handshake_msg(
    stream: &mut TcpStream,
    msg: &[u8],
) -> Result<usize, TransportError> {
    let len_u32 = u32::try_from(msg.len()).map_err(|_| {
        TransportError::Protocol("TCP fallback handshake message exceeds u32 length".into())
    })?;
    let mut hdr = [0u8; 6];
    hdr[0..2].copy_from_slice(TCP_FALLBACK_HS_MAGIC);
    hdr[2..6].copy_from_slice(&len_u32.to_be_bytes());
    stream.write_all(&hdr).await?;
    stream.write_all(msg).await?;
    stream.flush().await?;
    Ok(6 + msg.len())
}

async fn read_tcp_handshake_msg(
    stream: &mut TcpStream,
    expected_len: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut hdr = [0u8; 6];
    stream.read_exact(&mut hdr).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            TransportError::ConnectionClosed
        } else {
            TransportError::Io(e)
        }
    })?;
    if &hdr[0..2] != TCP_FALLBACK_HS_MAGIC {
        return Err(TransportError::Protocol(
            "invalid TCP fallback PQ handshake magic".into(),
        ));
    }
    let len = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
    if len != expected_len {
        return Err(TransportError::Protocol(format!(
            "unexpected TCP fallback PQ handshake length: got {len}B, expected {expected_len}B"
        )));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            TransportError::ConnectionClosed
        } else {
            TransportError::Io(e)
        }
    })?;
    Ok(buf)
}

async fn write_tcp_fallback_frame(
    stream: &mut TcpStream,
    cipher: &mut TcpFallbackCipher,
    payload: &[u8],
) -> Result<usize, TransportError> {
    let wire = cipher.seal_frame(payload)?;
    stream.write_all(&wire).await?;
    stream.flush().await?;
    Ok(wire.len())
}

async fn read_tcp_fallback_frame(
    stream: &mut TcpStream,
    cipher: &mut TcpFallbackCipher,
) -> Result<Option<(Vec<u8>, usize)>, TransportError> {
    let mut hdr = [0u8; TCP_FALLBACK_HDR_LEN];
    match stream.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(TransportError::Io(e)),
    }
    if &hdr[0..2] != TCP_FALLBACK_MAGIC {
        return Err(TransportError::Protocol(
            "invalid TCP fallback frame magic".into(),
        ));
    }
    let ct_len = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]) as usize;
    if !(AEAD_TAG_LEN..=MAX_TUNNEL_DECODE_BYTES + 4096 + AEAD_TAG_LEN).contains(&ct_len) {
        return Err(TransportError::Protocol(format!(
            "TCP fallback frame length {ct_len}B outside valid AEAD bounds"
        )));
    }
    let mut ct_buf = vec![0u8; ct_len];
    stream.read_exact(&mut ct_buf).await?;
    let decoded = cipher.open_frame(&hdr, &mut ct_buf)?;
    Ok(Some((decoded, TCP_FALLBACK_HDR_LEN + ct_len)))
}

/// Enterprise firewall TCP fallback server speaking the exact same [`ServerHandler`]
/// RPC interface as [`WspTpServer::bind_with_handler`], protected by a 1-RTT hybrid
/// Post-Quantum handshake (`X25519 + NIST FIPS 203 ML-KEM-768`), per-frame `AES-256-GCM`
/// AEAD encryption with monotonic 64-bit nonces, and [`LzRansSuperCodec`] framing.
pub struct WspTcpFallbackServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl WspTcpFallbackServer {
    /// Binds a live async Post-Quantum encrypted TCP fallback server on `addr`, executing
    /// a 1-RTT `X25519 + ML-KEM-768` handshake on every connection before dispatching
    /// AEAD-authenticated requests to `handler`.
    pub async fn bind(addr: SocketAddr, handler: ServerHandler) -> io::Result<Self> {
        let crypto_state = Arc::new(Mutex::new(
            ServerCryptoState::new(4096).map_err(io::Error::other)?,
        ));
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut stream, _peer)) = accepted else {
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let h = Arc::clone(&handler);
                        let crypto = Arc::clone(&crypto_state);
                        tokio::spawn(async move {
                            // 1. Execute 1-RTT Hybrid PQ handshake (X25519 + NIST FIPS 203 ML-KEM-768).
                            let hs_res = tokio::time::timeout(TCP_FALLBACK_HS_TIMEOUT, async {
                                let ch_wire =
                                    read_tcp_handshake_msg(&mut stream, CLIENT_HELLO_WIRE_LEN)
                                        .await?;
                                let (sh_wire, keys) = {
                                    let mut guard = crypto.lock().await;
                                    guard.handle_client_hello_1rtt(&ch_wire)?
                                };
                                write_tcp_handshake_msg(&mut stream, &sh_wire).await?;
                                TcpFallbackCipher::from_session_keys(
                                    &keys,
                                    Direction::ServerToClient,
                                )
                            })
                            .await;

                            let Ok(Ok(mut cipher)) = hs_res else {
                                let _ = stream.shutdown().await;
                                return;
                            };

                            // 2. Serve AEAD-encrypted, replay-protected LzRansSuperCodec frames.
                            // Fail closed immediately on any AEAD tamper, replay, or framing error.
                            while let Ok(Some((req, _wire_rx))) =
                                read_tcp_fallback_frame(&mut stream, &mut cipher).await
                            {
                                let resp = (h)(req).await;
                                if write_tcp_fallback_frame(&mut stream, &mut cipher, &resp)
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            let _ = stream.shutdown().await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
            task: Some(task),
        })
    }

    /// Returns the bound local TCP socket address.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Cleanly shuts down the TCP fallback accept loop.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for WspTcpFallbackServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

/// Persistent Post-Quantum (`X25519 + NIST FIPS 203 ML-KEM-768` + `AES-256-GCM`)
/// AEAD-encrypted, `LzRansSuperCodec`-framed TCP fallback client paired with
/// [`WspTcpFallbackServer`].
pub struct TcpFallbackClient {
    stream: TcpStream,
    peer_addr: SocketAddr,
    cipher: TcpFallbackCipher,
    wire_bytes_tx: u64,
    wire_bytes_rx: u64,
}

impl TcpFallbackClient {
    /// Connects to `addr` over TCP and completes a 1-RTT hybrid Post-Quantum
    /// (`X25519 + ML-KEM-768`, `AES-256-GCM`) handshake within `timeout_ms` milliseconds.
    pub async fn connect(addr: SocketAddr, timeout_ms: u64) -> Result<Self, TransportError> {
        Self::connect_with_cipher(addr, timeout_ms, CipherSuite::Aes256Gcm).await
    }

    /// Connects to `addr` over TCP and completes a 1-RTT hybrid Post-Quantum
    /// (`X25519 + ML-KEM-768`) handshake negotiating `cipher_suite` within `timeout_ms` milliseconds.
    pub async fn connect_with_cipher(
        addr: SocketAddr,
        timeout_ms: u64,
        cipher_suite: CipherSuite,
    ) -> Result<Self, TransportError> {
        let dur = Duration::from_millis(timeout_ms.max(10));
        tokio::time::timeout(dur, async {
            let mut stream = TcpStream::connect(addr).await.map_err(TransportError::Io)?;
            let _ = stream.set_nodelay(true);

            let (cli_hs, ch_wire) = ClientHandshake1Rtt::initiate(cipher_suite)?;
            let hs_tx = write_tcp_handshake_msg(&mut stream, &ch_wire).await?;
            let sh_wire = read_tcp_handshake_msg(&mut stream, SERVER_HELLO_WIRE_LEN).await?;
            let hs_rx = 6 + sh_wire.len();

            let (keys, _ticket, _hs_wire_bytes) = cli_hs.finish(&sh_wire)?;
            let cipher =
                TcpFallbackCipher::from_session_keys(&keys, Direction::ClientToServer)?;

            Ok(Self {
                stream,
                peer_addr: addr,
                cipher,
                wire_bytes_tx: hs_tx as u64,
                wire_bytes_rx: hs_rx as u64,
            })
        })
        .await
        .map_err(|_| TransportError::HandshakeTimeout)?
    }

    /// Compresses `payload` with [`LzRansSuperCodec`], seals it with the directional
    /// PQ-derived AEAD key, sends it over TCP, and returns the authenticated, decoded response.
    pub async fn request(&mut self, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        let tx_bytes = write_tcp_fallback_frame(&mut self.stream, &mut self.cipher, payload).await?;
        self.wire_bytes_tx = self.wire_bytes_tx.saturating_add(tx_bytes as u64);
        match read_tcp_fallback_frame(&mut self.stream, &mut self.cipher).await? {
            Some((resp, rx_bytes)) => {
                self.wire_bytes_rx = self.wire_bytes_rx.saturating_add(rx_bytes as u64);
                Ok(resp)
            }
            None => Err(TransportError::ConnectionClosed),
        }
    }

    /// Returns the negotiated hybrid Post-Quantum KEM name (`X25519+ML-KEM-768 (FIPS 203 aws-lc-rs)`).
    #[inline]
    pub fn pq_kem_name(&self) -> &'static str {
        PQ_KEM_NAME
    }

    /// Returns `true`, confirming every TCP fallback frame is protected by Post-Quantum
    /// `X25519 + ML-KEM-768` derived AEAD encryption.
    #[inline]
    pub fn is_pq_encrypted(&self) -> bool {
        true
    }

    /// Returns the negotiated AEAD cipher suite (`AES-256-GCM` or `ChaCha20-Poly1305`).
    #[inline]
    pub fn cipher_suite(&self) -> CipherSuite {
        self.cipher.suite()
    }

    /// Returns the remote TCP fallback server address.
    #[inline]
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Returns total encrypted + compressed wire bytes transmitted over TCP.
    #[inline]
    pub fn wire_bytes_tx(&self) -> u64 {
        self.wire_bytes_tx
    }

    /// Returns total encrypted + compressed wire bytes received over TCP.
    #[inline]
    pub fn wire_bytes_rx(&self) -> u64 {
        self.wire_bytes_rx
    }

    /// Shuts down the TCP fallback connection cleanly.
    pub async fn close(&mut self) {
        let _ = self.stream.shutdown().await;
    }
}

/// Active transport session returned by [`WspAutoDialer::connect`], offering an identical
/// `request(&[u8]) -> Result<Vec<u8>, TransportError>` API over either native PQ UDP or
/// PQ-encrypted TCP fallback.
#[allow(clippy::large_enum_variant)]
pub enum WspAutoSession {
    /// Native post-quantum WSP-TP UDP session (`X25519 + ML-KEM-768`, Cauchy FEC, GDVC/Kalman).
    NativeUdp(WspTpClient),
    /// Seamless enterprise firewall TCP fallback session (`X25519 + ML-KEM-768` + `AES-256-GCM` + `LzRansSuperCodec`).
    TcpFallback(TcpFallbackClient),
}

impl WspAutoSession {
    /// Returns which underlying transport path is active for this session.
    #[inline]
    pub fn transport_path(&self) -> TransportPath {
        match self {
            Self::NativeUdp(_) => TransportPath::WspTpUdp,
            Self::TcpFallback(_) => TransportPath::TcpFallback,
        }
    }

    /// Returns the negotiated hybrid Post-Quantum KEM identifier (`X25519 + ML-KEM-768`)
    /// across both native `WSP-TP` UDP and PQ-encrypted TCP fallback paths.
    #[inline]
    pub fn pq_kem_name(&self) -> &'static str {
        match self {
            Self::NativeUdp(_) => PQ_KEM_NAME,
            Self::TcpFallback(tcp) => tcp.pq_kem_name(),
        }
    }

    /// Returns `true`, confirming every frame on this session (native UDP or TCP fallback)
    /// is authenticated and encrypted with Post-Quantum `X25519 + ML-KEM-768` derived AEAD keys.
    #[inline]
    pub fn is_pq_encrypted(&self) -> bool {
        match self {
            Self::NativeUdp(_) => true,
            Self::TcpFallback(tcp) => tcp.is_pq_encrypted(),
        }
    }

    /// Sends a request payload and awaits the application response identically across
    /// both native `WSP-TP` UDP and PQ-encrypted TCP fallback paths.
    pub async fn request(&mut self, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        match self {
            Self::NativeUdp(client) => client.request(payload).await,
            Self::TcpFallback(tcp) => tcp.request(payload).await,
        }
    }

    /// Gracefully closes the active session.
    pub async fn close(&mut self) {
        match self {
            Self::NativeUdp(client) => client.close().await,
            Self::TcpFallback(tcp) => tcp.close().await,
        }
    }
}

/// Happy-Eyeballs enterprise firewall auto-dialer: attempts native post-quantum
/// `WSP-TP` UDP first and seamlessly falls back to PQ-encrypted [`WspTcpFallbackServer`]
/// if UDP is blocked, blackholed, or exceeds `race_timeout_ms`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WspAutoDialer;

impl WspAutoDialer {
    /// Connects to `udp_addr` using native `WSP-TP` (`X25519 + ML-KEM-768`) with a
    /// `race_timeout_ms` budget (e.g. 120 ms). If UDP fails or times out, seamlessly
    /// connects to `tcp_fallback_addr` with a 1-RTT PQ `X25519 + ML-KEM-768` handshake
    /// and returns [`WspAutoSession::TcpFallback`].
    pub async fn connect(
        udp_addr: SocketAddr,
        tcp_fallback_addr: SocketAddr,
        config: WspTpConfig,
        race_timeout_ms: u64,
    ) -> Result<WspAutoSession, TransportError> {
        let race_ms = race_timeout_ms.max(10);
        let mut udp_cfg = config.clone();
        udp_cfg.handshake_timeout_ms = race_ms;

        if let Ok(Ok(udp_client)) = tokio::time::timeout(
            Duration::from_millis(race_ms),
            WspTpClient::connect(udp_addr, udp_cfg),
        )
        .await
        {
            return Ok(WspAutoSession::NativeUdp(udp_client));
        }

        let tcp_client = TcpFallbackClient::connect_with_cipher(
            tcp_fallback_addr,
            config.handshake_timeout_ms.max(1_000),
            config.cipher,
        )
        .await?;
        Ok(WspAutoSession::TcpFallback(tcp_client))
    }
}

// ============================================================================
// HTTP/1.1 & Raw TCP Message Framing Helpers (Zero External Dependencies)
// ============================================================================

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn looks_like_http_request(buf: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"PATCH ",
        b"OPTIONS ",
        b"CONNECT ",
        b"TRACE ",
    ];
    METHODS.iter().any(|m| buf.starts_with(m))
}

fn looks_like_http_response(buf: &[u8]) -> bool {
    buf.starts_with(b"HTTP/")
}

#[derive(Debug, Clone, Copy)]
struct HttpHeaderMeta {
    content_length: Option<usize>,
    is_chunked: bool,
    status_no_body: bool,
}

fn parse_http_header_meta(header_bytes: &[u8], is_response: bool) -> HttpHeaderMeta {
    let text = String::from_utf8_lossy(header_bytes);
    let mut lines = text.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let status_no_body = if is_response {
        let code = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(200);
        (100..200).contains(&code) || code == 204 || code == 304
    } else {
        false
    };

    let mut content_length = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name_trim = name.trim();
            let val_trim = value.trim();
            if name_trim.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val_trim.parse::<usize>() {
                    content_length = Some(len);
                }
            } else if name_trim.eq_ignore_ascii_case("transfer-encoding")
                && val_trim.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    HttpHeaderMeta {
        content_length,
        is_chunked,
        status_no_body,
    }
}

/// Checks whether a chunked-transfer HTTP body starting at `body` has received
/// its terminating `0\r\n...\r\n` chunk cleanly.
fn is_chunked_body_complete(body: &[u8]) -> bool {
    let mut pos = 0usize;
    loop {
        let Some(crlf_rel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let size_line = &body[pos..pos + crlf_rel];
        let size_hex = size_line.split(|&b| b == b';').next().unwrap_or(size_line);
        let Ok(size_str) = std::str::from_utf8(size_hex) else {
            return true; // Malformed chunk line -> stop waiting
        };
        let Ok(chunk_size) = usize::from_str_radix(size_str.trim(), 16) else {
            return true;
        };
        pos += crlf_rel + 2;
        if chunk_size == 0 {
            // Terminal chunk ends with either immediate "\r\n" or trailers + "\r\n\r\n".
            if body.len() >= pos + 2 && &body[pos..pos + 2] == b"\r\n" {
                return true;
            }
            return body[pos..].windows(4).any(|w| w == b"\r\n\r\n");
        }
        let Some(next_pos) = pos.checked_add(chunk_size).and_then(|p| p.checked_add(2)) else {
            return true;
        };
        if body.len() < next_pos {
            return false;
        }
        pos = next_pos;
    }
}

/// Reads one complete HTTP/1.1 or raw TCP request from `stream` without hanging on keep-alive.
async fn read_http_or_tcp_request(
    stream: &mut TcpStream,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let deadline = Instant::now() + UPSTREAM_IO_TIMEOUT;

    loop {
        if let Some(hdr_end) = find_header_end(&buf) {
            if looks_like_http_request(&buf) {
                let meta = parse_http_header_meta(&buf[..hdr_end], false);
                if meta.is_chunked {
                    if is_chunked_body_complete(&buf[hdr_end..]) {
                        return Ok(buf);
                    }
                } else if let Some(cl) = meta.content_length {
                    if hdr_end.saturating_add(cl) > max_bytes {
                        return Err(TransportError::Protocol(
                            "HTTP request Content-Length exceeds ceiling".into(),
                        ));
                    }
                    if buf.len() >= hdr_end + cl {
                        buf.truncate(hdr_end + cl);
                        return Ok(buf);
                    }
                } else {
                    // HTTP request without Content-Length or chunked TE (e.g. GET/HEAD)
                    return Ok(buf);
                }
            }
        }

        let now = Instant::now();
        if now >= deadline {
            if !buf.is_empty() {
                return Ok(buf);
            }
            return Err(TransportError::Timeout);
        }

        // If we already received non-HTTP bytes, use a short idle flush window in case the
        // client didn't half-close its TCP write side.
        let wait = if !buf.is_empty() && !looks_like_http_request(&buf) {
            Duration::from_millis(50).min(deadline.saturating_duration_since(now))
        } else {
            deadline.saturating_duration_since(now)
        };

        match tokio::time::timeout(wait, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Ok(buf),
            Ok(Ok(n)) => {
                if buf.len().saturating_add(n) > max_bytes {
                    return Err(TransportError::Protocol(
                        "TCP/HTTP request exceeds max tunnel payload ceiling".into(),
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Err(e)) => return Err(TransportError::Io(e)),
            Err(_) => {
                if !buf.is_empty() && !looks_like_http_request(&buf) {
                    return Ok(buf);
                }
                return Err(TransportError::Timeout);
            }
        }
    }
}

/// Reads the full upstream HTTP/1.1 or raw TCP response from `stream`, handling
/// `Content-Length`, `Transfer-Encoding: chunked`, `Connection: close`, and EOF cleanly.
async fn read_http_or_tcp_response(
    stream: &mut TcpStream,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 16_384];
    let deadline = Instant::now() + UPSTREAM_IO_TIMEOUT;

    loop {
        if let Some(hdr_end) = find_header_end(&buf) {
            if looks_like_http_response(&buf) {
                let meta = parse_http_header_meta(&buf[..hdr_end], true);
                if meta.status_no_body {
                    buf.truncate(hdr_end);
                    return Ok(buf);
                }
                if meta.is_chunked {
                    if is_chunked_body_complete(&buf[hdr_end..]) {
                        return Ok(buf);
                    }
                } else if let Some(cl) = meta.content_length {
                    if hdr_end.saturating_add(cl) > max_bytes {
                        return Err(TransportError::Protocol(
                            "upstream HTTP response exceeds max tunnel ceiling".into(),
                        ));
                    }
                    if buf.len() >= hdr_end + cl {
                        buf.truncate(hdr_end + cl);
                        return Ok(buf);
                    }
                }
            }
        }

        let now = Instant::now();
        if now >= deadline {
            if !buf.is_empty() {
                return Ok(buf);
            }
            return Err(TransportError::Timeout);
        }

        let wait = deadline.saturating_duration_since(now);
        match tokio::time::timeout(wait, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => return Ok(buf),
            Ok(Ok(n)) => {
                if buf.len().saturating_add(n) > max_bytes {
                    return Err(TransportError::Protocol(
                        "upstream TCP/HTTP response exceeds max tunnel payload ceiling".into(),
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(Err(e)) => return Err(TransportError::Io(e)),
            Err(_) => {
                if !buf.is_empty() {
                    return Ok(buf);
                }
                return Err(TransportError::Timeout);
            }
        }
    }
}

// ============================================================================
// Engine A: WspEdgeExit & WspEdgeTunnel (Zero-Code-Change Universal TCP/HTTP Accelerator)
// ============================================================================

/// Live telemetry snapshot for [`WspEdgeTunnel`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelStats {
    pub requests_served: u64,
    pub raw_bytes_total: u64,
    pub wire_bytes_compressed: u64,
    pub compression_savings_pct: f64,
    pub active_transport: TransportPath,
}

struct AtomicTunnelStats {
    requests_served: AtomicU64,
    raw_bytes_total: AtomicU64,
    wire_bytes_compressed: AtomicU64,
}

impl AtomicTunnelStats {
    fn new() -> Self {
        Self {
            requests_served: AtomicU64::new(0),
            raw_bytes_total: AtomicU64::new(0),
            wire_bytes_compressed: AtomicU64::new(0),
        }
    }

    fn snapshot(&self, active_transport: TransportPath) -> TunnelStats {
        let requests_served = self.requests_served.load(Ordering::Relaxed);
        let raw_bytes_total = self.raw_bytes_total.load(Ordering::Relaxed);
        let wire_bytes_compressed = self.wire_bytes_compressed.load(Ordering::Relaxed);
        let compression_savings_pct = if raw_bytes_total > 0 {
            ((raw_bytes_total as f64 - wire_bytes_compressed as f64) / raw_bytes_total as f64)
                * 100.0
        } else {
            0.0
        };
        TunnelStats {
            requests_served,
            raw_bytes_total,
            wire_bytes_compressed,
            compression_savings_pct,
            active_transport,
        }
    }
}

/// Bounded in-memory chunk transfer buffer for large (> 32 KiB compressed) UDP tunnel messages.
struct ExitChunkCache {
    next_transfer_id: u64,
    upload_bufs: HashMap<u64, Vec<Option<Vec<u8>>>>,
    upload_order: VecDeque<u64>,
    download_chunks: HashMap<u64, Vec<Vec<u8>>>,
    download_order: VecDeque<u64>,
}

impl ExitChunkCache {
    fn new() -> Self {
        Self {
            next_transfer_id: 1,
            upload_bufs: HashMap::new(),
            upload_order: VecDeque::new(),
            download_chunks: HashMap::new(),
            download_order: VecDeque::new(),
        }
    }

    fn store_download(&mut self, chunks: Vec<Vec<u8>>) -> u64 {
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);
        self.download_chunks.insert(id, chunks);
        self.download_order.push_back(id);
        while self.download_chunks.len() > MAX_ACTIVE_CHUNK_TRANSFERS {
            if let Some(old) = self.download_order.pop_front() {
                self.download_chunks.remove(&old);
            } else {
                break;
            }
        }
        id
    }

    fn take_download_chunk(&mut self, id: u64, idx: usize) -> Option<Vec<u8>> {
        let chunks = self.download_chunks.get(&id)?;
        let out = chunks.get(idx)?.clone();
        if idx + 1 == chunks.len() {
            self.download_chunks.remove(&id);
        }
        Some(out)
    }

    fn insert_upload_chunk(
        &mut self,
        id: u64,
        idx: usize,
        total: usize,
        data: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        if total == 0 || total > 1024 || idx >= total {
            return Err("invalid chunk index or count");
        }
        if let std::collections::hash_map::Entry::Vacant(e) = self.upload_bufs.entry(id) {
            e.insert(vec![None; total]);
            self.upload_order.push_back(id);
            while self.upload_bufs.len() > MAX_ACTIVE_CHUNK_TRANSFERS {
                if let Some(old) = self.upload_order.pop_front() {
                    self.upload_bufs.remove(&old);
                } else {
                    break;
                }
            }
        }
        let slots = self.upload_bufs.get_mut(&id).ok_or("missing upload slot")?;
        if slots.len() != total {
            return Err("mismatched chunk total");
        }
        slots[idx] = Some(data);
        if slots.iter().all(Option::is_some) {
            let assembled_slots = self.upload_bufs.remove(&id).unwrap_or_default();
            let total_len: usize = assembled_slots
                .iter()
                .filter_map(|s| s.as_ref().map(Vec::len))
                .sum();
            if total_len > MAX_TUNNEL_DECODE_BYTES + 4096 {
                return Err("assembled chunked upload exceeds ceiling");
            }
            let mut full = Vec::with_capacity(total_len);
            for part in assembled_slots.into_iter().flatten() {
                full.extend_from_slice(&part);
            }
            Ok(Some(full))
        } else {
            Ok(None)
        }
    }
}

async fn forward_to_upstream_tcp(
    upstream_addr: SocketAddr,
    raw_request: &[u8],
) -> Result<Vec<u8>, String> {
    let mut upstream = tokio::time::timeout(UPSTREAM_IO_TIMEOUT, TcpStream::connect(upstream_addr))
        .await
        .map_err(|_| "upstream TCP connect timed out".to_string())?
        .map_err(|e| format!("upstream TCP connect failed: {e}"))?;
    let _ = upstream.set_nodelay(true);
    upstream
        .write_all(raw_request)
        .await
        .map_err(|e| format!("upstream TCP write failed: {e}"))?;
    upstream
        .flush()
        .await
        .map_err(|e| format!("upstream TCP flush failed: {e}"))?;
    // For non-HTTP raw TCP streams, half-close write side so upstream sees clean EOF on request.
    if !looks_like_http_request(raw_request) {
        let _ = upstream.shutdown().await;
    }
    read_http_or_tcp_response(&mut upstream, MAX_TUNNEL_DECODE_BYTES)
        .await
        .map_err(|e| format!("upstream TCP read failed: {e}"))
}

fn build_edge_exit_handler(upstream_addr: SocketAddr) -> ServerHandler {
    let chunk_cache = Arc::new(Mutex::new(ExitChunkCache::new()));
    Arc::new(move |frame: Vec<u8>| {
        let cache = Arc::clone(&chunk_cache);
        Box::pin(async move {
            let Some(&opcode) = frame.first() else {
                return encode_tunnel_error_frame("empty request frame");
            };

            match opcode {
                TUNNEL_FRAME_REQUEST => {
                    let raw_req = match LzRansSuperCodec::decode(&frame[1..], MAX_TUNNEL_DECODE_BYTES)
                    {
                        Ok(raw) => raw,
                        Err(e) => {
                            return encode_tunnel_error_frame(&format!(
                                "supercodec decode failed: {e}"
                            ));
                        }
                    };
                    execute_and_pack_upstream_reply(upstream_addr, &raw_req, &cache).await
                }
                TUNNEL_FRAME_CHUNKED_REQ => {
                    if frame.len() < 1 + 8 + 4 + 4 {
                        return encode_tunnel_error_frame("truncated chunked request");
                    }
                    let tid = u64::from_be_bytes([
                        frame[1], frame[2], frame[3], frame[4], frame[5], frame[6], frame[7],
                        frame[8],
                    ]);
                    let chunk_idx =
                        u32::from_be_bytes([frame[9], frame[10], frame[11], frame[12]]) as usize;
                    let total_chunks =
                        u32::from_be_bytes([frame[13], frame[14], frame[15], frame[16]]) as usize;
                    let assembled = {
                        let mut guard = cache.lock().await;
                        match guard.insert_upload_chunk(
                            tid,
                            chunk_idx,
                            total_chunks,
                            frame[17..].to_vec(),
                        ) {
                            Ok(opt) => opt,
                            Err(msg) => return encode_tunnel_error_frame(msg),
                        }
                    };
                    if let Some(compressed_req) = assembled {
                        let raw_req =
                            match LzRansSuperCodec::decode(&compressed_req, MAX_TUNNEL_DECODE_BYTES)
                            {
                                Ok(raw) => raw,
                                Err(e) => {
                                    return encode_tunnel_error_frame(&format!(
                                        "chunked supercodec decode failed: {e}"
                                    ));
                                }
                            };
                        execute_and_pack_upstream_reply(upstream_addr, &raw_req, &cache).await
                    } else {
                        vec![TUNNEL_FRAME_CHUNK_ACK]
                    }
                }
                TUNNEL_FRAME_CHUNKED_RESP_FETCH => {
                    if frame.len() < 1 + 8 + 4 {
                        return encode_tunnel_error_frame("truncated chunk fetch");
                    }
                    let tid = u64::from_be_bytes([
                        frame[1], frame[2], frame[3], frame[4], frame[5], frame[6], frame[7],
                        frame[8],
                    ]);
                    let chunk_idx =
                        u32::from_be_bytes([frame[9], frame[10], frame[11], frame[12]]) as usize;
                    let mut guard = cache.lock().await;
                    match guard.take_download_chunk(tid, chunk_idx) {
                        Some(chunk) => {
                            let mut out = Vec::with_capacity(1 + chunk.len());
                            out.push(TUNNEL_FRAME_REQUEST);
                            out.extend_from_slice(&chunk);
                            out
                        }
                        None => encode_tunnel_error_frame("chunk transfer not found"),
                    }
                }
                other => encode_tunnel_error_frame(&format!("unknown tunnel opcode 0x{other:02x}")),
            }
        })
    })
}

async fn execute_and_pack_upstream_reply(
    upstream_addr: SocketAddr,
    raw_req: &[u8],
    cache: &Arc<Mutex<ExitChunkCache>>,
) -> Vec<u8> {
    let raw_resp = match forward_to_upstream_tcp(upstream_addr, raw_req).await {
        Ok(resp) => resp,
        Err(msg) => return encode_tunnel_error_frame(&msg),
    };
    let compressed = LzRansSuperCodec::encode(&raw_resp);
    if compressed.wire.len() <= MAX_SINGLE_UDP_TUNNEL_BYTES {
        let mut out = Vec::with_capacity(1 + compressed.wire.len());
        out.push(TUNNEL_FRAME_REQUEST);
        out.extend_from_slice(&compressed.wire);
        out
    } else {
        let chunks: Vec<Vec<u8>> = compressed
            .wire
            .chunks(MAX_SINGLE_UDP_TUNNEL_BYTES)
            .map(|c| c.to_vec())
            .collect();
        let total_chunks = chunks.len() as u32;
        let first_chunk = chunks[0].clone();
        let tid = {
            let mut guard = cache.lock().await;
            guard.store_download(chunks)
        };
        let mut out = Vec::with_capacity(1 + 8 + 4 + first_chunk.len());
        out.push(TUNNEL_FRAME_CHUNKED_RESP_START);
        out.extend_from_slice(&tid.to_be_bytes());
        out.extend_from_slice(&total_chunks.to_be_bytes());
        out.extend_from_slice(&first_chunk);
        out
    }
}

/// Edge exit server running atop a programmable [`WspTpServer`] (with optional
/// [`WspTcpFallbackServer`]) that decodes `LzRansSuperCodec`-compressed TCP/HTTP
/// requests, proxies them to `upstream_addr`, and returns compressed responses.
pub struct WspEdgeExit {
    udp_server: WspTpServer,
    tcp_fallback_server: Option<WspTcpFallbackServer>,
    upstream_addr: SocketAddr,
}

impl WspEdgeExit {
    /// Starts a live [`WspEdgeExit`] listening for `WSP-TP` UDP tunnels on `bind_addr`
    /// and forwarding decoded requests to `upstream_addr`.
    pub async fn start(
        bind_addr: SocketAddr,
        upstream_addr: SocketAddr,
        config: WspTpConfig,
    ) -> io::Result<Self> {
        let handler = build_edge_exit_handler(upstream_addr);
        let udp_server = WspTpServer::bind_with_handler(bind_addr, config, handler).await?;
        Ok(Self {
            udp_server,
            tcp_fallback_server: None,
            upstream_addr,
        })
    }

    /// Starts a live [`WspEdgeExit`] exposing both native `WSP-TP` UDP and an
    /// enterprise firewall [`WspTcpFallbackServer`] sharing the exact same handler.
    pub async fn start_with_tcp_fallback(
        udp_bind_addr: SocketAddr,
        tcp_fallback_bind_addr: SocketAddr,
        upstream_addr: SocketAddr,
        config: WspTpConfig,
    ) -> io::Result<Self> {
        let handler = build_edge_exit_handler(upstream_addr);
        let udp_server =
            WspTpServer::bind_with_handler(udp_bind_addr, config, Arc::clone(&handler)).await?;
        let tcp_fallback_server =
            WspTcpFallbackServer::bind(tcp_fallback_bind_addr, handler).await?;
        Ok(Self {
            udp_server,
            tcp_fallback_server: Some(tcp_fallback_server),
            upstream_addr,
        })
    }

    /// Returns the bound `WSP-TP` UDP address.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.udp_server.local_addr()
    }

    /// Returns the bound TCP fallback address, if started with [`Self::start_with_tcp_fallback`].
    #[inline]
    pub fn tcp_fallback_addr(&self) -> Option<SocketAddr> {
        self.tcp_fallback_server.as_ref().map(|s| s.local_addr())
    }

    /// Returns the configured upstream TCP/HTTP service address.
    #[inline]
    pub fn upstream_addr(&self) -> SocketAddr {
        self.upstream_addr
    }

    /// Returns live [`WspTpServer`] telemetry counters.
    #[inline]
    pub fn server_stats(&self) -> ServerStats {
        self.udp_server.stats()
    }

    /// Cleanly shuts down the UDP (and optional TCP fallback) exit listeners.
    pub async fn shutdown(self) {
        self.udp_server.shutdown().await;
        if let Some(tcp) = self.tcp_fallback_server {
            tcp.shutdown().await;
        }
    }
}

/// Sends a compressed request over `session` (using `[0x01][wire]` single-shot when it fits,
/// or automatic chunked upload/download when > 32 KiB compressed) and returns
/// `(raw_response_bytes, total_compressed_wire_bytes_exchanged)`.
async fn exchange_tunnel_payload(
    session: &mut WspAutoSession,
    raw_req: &[u8],
    transfer_counter: &AtomicU64,
) -> Result<(Vec<u8>, u64), TransportError> {
    let encoded_req = LzRansSuperCodec::encode(raw_req);
    let mut wire_bytes: u64 = 0;

    let first_resp = if encoded_req.wire.len() <= MAX_SINGLE_UDP_TUNNEL_BYTES {
        let mut frame = Vec::with_capacity(1 + encoded_req.wire.len());
        frame.push(TUNNEL_FRAME_REQUEST);
        frame.extend_from_slice(&encoded_req.wire);
        wire_bytes = wire_bytes.saturating_add(frame.len() as u64);
        session.request(&frame).await?
    } else {
        let tid = transfer_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let chunks: Vec<&[u8]> = encoded_req
            .wire
            .chunks(MAX_SINGLE_UDP_TUNNEL_BYTES)
            .collect();
        let total_chunks = chunks.len() as u32;
        let mut final_resp = Vec::new();
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mut frame = Vec::with_capacity(1 + 8 + 4 + 4 + chunk.len());
            frame.push(TUNNEL_FRAME_CHUNKED_REQ);
            frame.extend_from_slice(&tid.to_be_bytes());
            frame.extend_from_slice(&(idx as u32).to_be_bytes());
            frame.extend_from_slice(&total_chunks.to_be_bytes());
            frame.extend_from_slice(chunk);
            wire_bytes = wire_bytes.saturating_add(frame.len() as u64);
            let resp = session.request(&frame).await?;
            if idx + 1 == total_chunks as usize {
                final_resp = resp;
            }
        }
        final_resp
    };

    wire_bytes = wire_bytes.saturating_add(first_resp.len() as u64);
    let Some(&tag) = first_resp.first() else {
        return Err(TransportError::Protocol(
            "empty response from WspEdgeExit".into(),
        ));
    };

    match tag {
        TUNNEL_FRAME_REQUEST => {
            let raw_resp = decode_tunnel_frame(&first_resp)?;
            Ok((raw_resp, wire_bytes))
        }
        TUNNEL_FRAME_ERROR => {
            let msg = String::from_utf8_lossy(&first_resp[1..]).into_owned();
            Err(TransportError::Protocol(format!(
                "WspEdgeExit error: {msg}"
            )))
        }
        TUNNEL_FRAME_CHUNKED_RESP_START => {
            if first_resp.len() < 1 + 8 + 4 {
                return Err(TransportError::Protocol(
                    "truncated chunked response header".into(),
                ));
            }
            let tid = u64::from_be_bytes([
                first_resp[1],
                first_resp[2],
                first_resp[3],
                first_resp[4],
                first_resp[5],
                first_resp[6],
                first_resp[7],
                first_resp[8],
            ]);
            let total_chunks = u32::from_be_bytes([
                first_resp[9],
                first_resp[10],
                first_resp[11],
                first_resp[12],
            ]) as usize;
            if total_chunks == 0 || total_chunks > 1024 {
                return Err(TransportError::Protocol(
                    "invalid chunked response count".into(),
                ));
            }
            let mut compressed_resp = first_resp[13..].to_vec();
            for chunk_idx in 1..total_chunks {
                let mut req = [0u8; 13];
                req[0] = TUNNEL_FRAME_CHUNKED_RESP_FETCH;
                req[1..9].copy_from_slice(&tid.to_be_bytes());
                req[9..13].copy_from_slice(&(chunk_idx as u32).to_be_bytes());
                let chunk_resp = session.request(&req).await?;
                wire_bytes = wire_bytes.saturating_add(chunk_resp.len() as u64);
                if chunk_resp.first().copied() != Some(TUNNEL_FRAME_REQUEST) {
                    return Err(TransportError::Protocol(
                        "unexpected chunk continuation frame".into(),
                    ));
                }
                if compressed_resp.len().saturating_add(chunk_resp.len() - 1)
                    > MAX_TUNNEL_DECODE_BYTES + 4096
                {
                    return Err(TransportError::Protocol(
                        "chunked response exceeded ceiling".into(),
                    ));
                }
                compressed_resp.extend_from_slice(&chunk_resp[1..]);
            }
            let raw_resp = LzRansSuperCodec::decode(&compressed_resp, MAX_TUNNEL_DECODE_BYTES)
                .map_err(|e| {
                    TransportError::Protocol(format!(
                        "chunked LzRansSuperCodec decode failed: {e}"
                    ))
                })?;
            Ok((raw_resp, wire_bytes))
        }
        other => Err(TransportError::Protocol(format!(
            "unexpected tunnel exit opcode: 0x{other:02x}"
        ))),
    }
}

/// Zero-code-change universal TCP/HTTP accelerator listening locally on TCP
/// (`127.0.0.1:local_port`), compressing every request/response with [`LzRansSuperCodec`],
/// and tunneling over a live PQ+FEC+GDVC [`WspTpClient`] (or [`WspAutoSession`]).
pub struct WspEdgeTunnel {
    local_addr: SocketAddr,
    exit_addr: SocketAddr,
    active_transport: TransportPath,
    stats: Arc<AtomicTunnelStats>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl WspEdgeTunnel {
    /// Starts a local TCP listener on `local_bind_addr` backed by a live native `WSP-TP`
    /// UDP connection to `exit_udp_addr`.
    pub async fn start(
        local_bind_addr: SocketAddr,
        exit_udp_addr: SocketAddr,
        config: WspTpConfig,
    ) -> Result<Self, TransportError> {
        let client = WspTpClient::connect(exit_udp_addr, config).await?;
        let session = WspAutoSession::NativeUdp(client);
        Self::start_with_session(local_bind_addr, exit_udp_addr, session).await
    }

    /// Starts a local TCP listener on `local_bind_addr` using [`WspAutoDialer`] to race
    /// native `WSP-TP` UDP against `exit_tcp_fallback_addr`.
    pub async fn start_with_auto_fallback(
        local_bind_addr: SocketAddr,
        exit_udp_addr: SocketAddr,
        exit_tcp_fallback_addr: SocketAddr,
        config: WspTpConfig,
        race_timeout_ms: u64,
    ) -> Result<Self, TransportError> {
        let session = WspAutoDialer::connect(
            exit_udp_addr,
            exit_tcp_fallback_addr,
            config,
            race_timeout_ms,
        )
        .await?;
        let effective_exit = match session.transport_path() {
            TransportPath::WspTpUdp => exit_udp_addr,
            TransportPath::TcpFallback => exit_tcp_fallback_addr,
        };
        Self::start_with_session(local_bind_addr, effective_exit, session).await
    }

    async fn start_with_session(
        local_bind_addr: SocketAddr,
        exit_addr: SocketAddr,
        session: WspAutoSession,
    ) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(local_bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let active_transport = session.transport_path();
        let stats = Arc::new(AtomicTunnelStats::new());
        let shared_session = Arc::new(Mutex::new(session));
        let transfer_counter = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let stats_loop = Arc::clone(&stats);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut tcp_stream, _peer)) = accepted else {
                            continue;
                        };
                        let _ = tcp_stream.set_nodelay(true);
                        let sess = Arc::clone(&shared_session);
                        let st = Arc::clone(&stats_loop);
                        let tc = Arc::clone(&transfer_counter);
                        tokio::spawn(async move {
                            let Ok(raw_req) = read_http_or_tcp_request(&mut tcp_stream, MAX_TUNNEL_DECODE_BYTES).await else {
                                return;
                            };
                            if raw_req.is_empty() {
                                return;
                            }
                            let result = {
                                let mut guard = sess.lock().await;
                                exchange_tunnel_payload(&mut guard, &raw_req, &tc).await
                            };
                            if let Ok((raw_resp, wire_bytes)) = result {
                                let total_raw = (raw_req.len() as u64).saturating_add(raw_resp.len() as u64);
                                st.requests_served.fetch_add(1, Ordering::Relaxed);
                                st.raw_bytes_total.fetch_add(total_raw, Ordering::Relaxed);
                                st.wire_bytes_compressed.fetch_add(wire_bytes, Ordering::Relaxed);
                                let _ = tcp_stream.write_all(&raw_resp).await;
                                let _ = tcp_stream.flush().await;
                                let _ = tcp_stream.shutdown().await;
                            }
                        });
                    }
                }
            }
            let mut guard = shared_session.lock().await;
            guard.close().await;
        });

        Ok(Self {
            local_addr,
            exit_addr,
            active_transport,
            stats,
            shutdown_tx,
            task: Some(task),
        })
    }

    /// Returns the local TCP listener address that unmodified TCP/HTTP clients connect to.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the remote [`WspEdgeExit`] address currently in use.
    #[inline]
    pub fn exit_addr(&self) -> SocketAddr {
        self.exit_addr
    }

    /// Returns live [`TunnelStats`] including exact raw vs compressed bytes and savings %.
    #[inline]
    pub fn stats(&self) -> TunnelStats {
        self.stats.snapshot(self.active_transport)
    }

    /// Cleanly shuts down the local TCP listener and underlying `WSP-TP` session.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for WspEdgeTunnel {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

// ============================================================================
// Engine B: WspAiGateway & WspAiBackend (Drop-In OpenAI /v1/chat/completions
//           SSE-over-WSP-TP Accelerator with Whisper-Leak Immunity)
// ============================================================================

/// Compact binary AI inference request sent from [`WspAiGateway`] to [`WspAiBackend`]
/// over live `WSP-TP`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiGatewayRequest {
    pub stream_id: u32,
    pub model: String,
    pub prompt: String,
    pub max_tokens: u32,
    pub stream: bool,
    pub privacy_shaper: bool,
}

impl AiGatewayRequest {
    /// Encodes this request into a compact canonical ULEB128 binary frame.
    pub fn encode(&self) -> Vec<u8> {
        let flags = u8::from(self.stream) | (u8::from(self.privacy_shaper) << 1);
        let model_bytes = self.model.as_bytes();
        let prompt_bytes = self.prompt.as_bytes();
        let mut out = Vec::with_capacity(16 + model_bytes.len() + prompt_bytes.len());
        out.push(AI_GW_REQ_TAG);
        out.push(flags);
        encode_uleb128_vec(u64::from(self.stream_id), &mut out);
        encode_uleb128_vec(u64::from(self.max_tokens), &mut out);
        encode_uleb128_vec(model_bytes.len() as u64, &mut out);
        out.extend_from_slice(model_bytes);
        encode_uleb128_vec(prompt_bytes.len() as u64, &mut out);
        out.extend_from_slice(prompt_bytes);
        out
    }

    /// Decodes a binary [`AiGatewayRequest`] fail-closed, enforcing strict length
    /// bounds BEFORE heap allocation.
    pub fn decode(input: &[u8]) -> Result<Self, TransportError> {
        if input.len() < 2 || input[0] != AI_GW_REQ_TAG {
            return Err(TransportError::Protocol(
                "invalid AiGatewayRequest magic tag".into(),
            ));
        }
        let flags = input[1];
        let stream = (flags & 1) != 0;
        let privacy_shaper = (flags & 2) != 0;
        let mut off = 2usize;

        let (stream_id_u64, n) = decode_uleb128(&input[off..])
            .map_err(|_| TransportError::Protocol("invalid AiGatewayRequest stream_id".into()))?;
        off += n;
        let stream_id = u32::try_from(stream_id_u64)
            .map_err(|_| TransportError::Protocol("stream_id overflow".into()))?;

        let (max_tokens_u64, n) = decode_uleb128(&input[off..])
            .map_err(|_| TransportError::Protocol("invalid AiGatewayRequest max_tokens".into()))?;
        off += n;
        let max_tokens = u32::try_from(max_tokens_u64)
            .map_err(|_| TransportError::Protocol("max_tokens overflow".into()))?;

        let (model_len_u64, n) = decode_uleb128(&input[off..])
            .map_err(|_| TransportError::Protocol("invalid AiGatewayRequest model_len".into()))?;
        off += n;
        if model_len_u64 > 256 {
            return Err(TransportError::Protocol(
                "AiGatewayRequest model exceeds 256B".into(),
            ));
        }
        let model_len = model_len_u64 as usize;
        if input.len() - off < model_len {
            return Err(TransportError::Protocol(
                "truncated AiGatewayRequest model".into(),
            ));
        }
        let model = std::str::from_utf8(&input[off..off + model_len])
            .map_err(|_| TransportError::Protocol("invalid UTF-8 model".into()))?
            .to_owned();
        off += model_len;

        let (prompt_len_u64, n) = decode_uleb128(&input[off..])
            .map_err(|_| TransportError::Protocol("invalid AiGatewayRequest prompt_len".into()))?;
        off += n;
        if prompt_len_u64 > 65_536 {
            return Err(TransportError::Protocol(
                "AiGatewayRequest prompt exceeds 64 KiB".into(),
            ));
        }
        let prompt_len = prompt_len_u64 as usize;
        if input.len() - off < prompt_len {
            return Err(TransportError::Protocol(
                "truncated AiGatewayRequest prompt".into(),
            ));
        }
        let prompt = std::str::from_utf8(&input[off..off + prompt_len])
            .map_err(|_| TransportError::Protocol("invalid UTF-8 prompt".into()))?
            .to_owned();

        Ok(Self {
            stream_id,
            model,
            prompt,
            max_tokens,
            stream,
            privacy_shaper,
        })
    }

    /// Parses an OpenAI-compatible `POST /v1/chat/completions` JSON request body
    /// (extracting `"model"`, `"messages"`, `"stream"`, and `"max_tokens"`) in pure safe Rust.
    pub fn from_openai_json(
        json_body: &str,
        stream_id: u32,
        privacy_shaper: bool,
    ) -> Result<Self, TransportError> {
        let trimmed = json_body.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return Err(TransportError::Protocol(
                "expected JSON object in /v1/chat/completions body".into(),
            ));
        }
        let model = json_extract_string_field(trimmed, "model")
            .unwrap_or_else(|| "wsp-frontier-1".to_string());
        let stream = json_extract_bool_field(trimmed, "stream").unwrap_or(true);
        let max_tokens = json_extract_u32_field(trimmed, "max_tokens")
            .unwrap_or(32)
            .clamp(1, 512);
        let prompt = json_extract_messages_content(trimmed);
        Ok(Self {
            stream_id,
            model,
            prompt,
            max_tokens,
            stream,
            privacy_shaper,
        })
    }
}

/// Pure safe Rust JSON string escaper for OpenAI-compliant SSE JSON chunks.
fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Parses a JSON string literal starting at `bytes[pos] == b'"'`, returning
/// `(unescaped_string, index_after_closing_quote)`.
fn parse_json_string_at(s: &str, start_quote: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(start_quote).copied() != Some(b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start_quote + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'u' => {
                    let hex = s.get(i + 1..i + 5)?;
                    let code = u32::from_str_radix(hex, 16).ok()?;
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                    i += 4;
                }
                other => out.push(other as char),
            }
            i += 1;
        } else {
            let ch = s[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

/// Finds the byte offset of the JSON value immediately after `"key":` at top-level
/// or nested object scan, skipping string contents properly.
fn find_json_field_value_offset(s: &str, key: &str, start_from: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start_from;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let (parsed, next_i) = parse_json_string_at(s, i)?;
            let mut j = next_i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b':' && parsed == key {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                return Some(j);
            }
            i = next_i;
        } else {
            i += 1;
        }
    }
    None
}

fn json_extract_string_field(s: &str, key: &str) -> Option<String> {
    let val_off = find_json_field_value_offset(s, key, 0)?;
    parse_json_string_at(s, val_off).map(|(v, _)| v)
}

fn json_extract_bool_field(s: &str, key: &str) -> Option<bool> {
    let val_off = find_json_field_value_offset(s, key, 0)?;
    if s[val_off..].starts_with("true") {
        Some(true)
    } else if s[val_off..].starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn json_extract_u32_field(s: &str, key: &str) -> Option<u32> {
    let val_off = find_json_field_value_offset(s, key, 0)?;
    let digits: String = s[val_off..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u32>().ok()
}

fn json_extract_messages_content(s: &str) -> String {
    let Some(arr_off) = find_json_field_value_offset(s, "messages", 0) else {
        return json_extract_string_field(s, "prompt").unwrap_or_default();
    };
    let bytes = s.as_bytes();
    if bytes.get(arr_off).copied() != Some(b'[') {
        return String::new();
    }
    // Find matching closing ']' while respecting JSON string literals.
    let mut depth = 0usize;
    let mut i = arr_off;
    let mut arr_end = bytes.len();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                if let Some((_, next_i)) = parse_json_string_at(s, i) {
                    i = next_i;
                    continue;
                }
                break;
            }
            b'[' => depth += 1,
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    arr_end = i + 1;
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let slice = &s[arr_off..arr_end];
    let mut contents = Vec::new();
    let mut cursor = 0usize;
    while let Some(val_off) = find_json_field_value_offset(slice, "content", cursor) {
        if let Some((text, next_i)) = parse_json_string_at(slice, val_off) {
            contents.push(text);
            cursor = next_i;
        } else {
            cursor = val_off.saturating_add(1);
        }
    }
    contents.join("\n")
}

/// Formats a decoded [`AiTokenFrame`] as a 100% OpenAI-compliant `text/event-stream`
/// SSE `chat.completion.chunk` line terminated by `\n\n`.
pub fn format_openai_sse_chunk(frame: &AiTokenFrame, model: &str) -> String {
    let content = String::from_utf8_lossy(&frame.delta_utf8);
    let escaped_content = json_escape(&content);
    let escaped_model = json_escape(model);
    let finish_reason = match frame.finish {
        FinishReason::None => "null",
        FinishReason::Stop => "\"stop\"",
        FinishReason::Length => "\"length\"",
        FinishReason::ToolCall => "\"tool_calls\"",
        FinishReason::Cancelled => "\"cancelled\"",
        FinishReason::Error => "\"error\"",
    };
    format!(
        "data: {{\"id\":\"wsp-{stream_id}-{seq}\",\"object\":\"chat.completion.chunk\",\"model\":\"{model}\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{content}\"}},\"finish_reason\":{finish}}}]}}\n\n",
        stream_id = frame.stream_id,
        seq = frame.seq,
        model = escaped_model,
        content = escaped_content,
        finish = finish_reason,
    )
}

/// Realistic cl100k/Llama-3 BPE vocabulary spanning 1..=14 UTF-8 bytes (~90% short
/// 1..=8B tokens, ~10% long 10..=14B technical tokens) for built-in [`WspAiBackend`] streaming.
const DEFAULT_LLM_TOKENS: &[(&str, u32)] = &[
    ("WSP", 1042),
    ("-TP", 2048),
    (" is", 374),
    (" a", 264),
    (" fast", 4944),
    (" post", 1775),
    ("-quantum", 31204),
    (" UDP", 19381),
    (" link", 2751),
    (" with", 449),
    (" live", 3974),
    (" FEC", 28410),
    (",", 11),
    (" low", 3428),
    (" tail", 7941),
    (" RTT", 24109),
    (",", 11),
    (" and", 323),
    (" zero", 7317),
    (" HOL", 29512),
    (" stall", 15903),
    (".", 13),
    (" It", 1102),
    (" packs", 20812),
    (" AI", 15592),
    (" token", 4037),
    (" deltas", 38411),
    (" in", 304),
    (" tight", 11384),
    (" binary", 9473),
    (" frames", 14291),
    (" while", 1418),
    (" Padme", 44120),
    (" shaping", 35812),
    (" masks", 23108),
    (" length", 3160),
    (" side", 3185),
    ("-channels", 42915),
    (" against", 2403),
    (" Whisper", 38114),
    ("-Leak", 41203),
    (" traffic", 9482),
    (" analysis", 6492),
    (".\n", 627),
    (" cryptographic", 48201),
    (" architecture", 18944),
    (" throughput", 29712),
    (" quantization", 49102),
];

/// Packs `tokens` into the compact binary [`WspAiBackend`] wire response format.
///
/// When `privacy_shaper` is `true`, every [`AiTokenFrame`] is individually padded
/// with [`PrivacyShaper::pad_frame`] so wire frame lengths collapse to Padmé-Geodesic
/// buckets (preventing Whisper-Leak side-channel reconstruction). When `false`, raw
/// binary frames are optionally compressed with [`LzRansSuperCodec`] for minimum bytes.
pub fn encode_ai_token_stream_response(
    stream_id: u32,
    tokens: &[(u32, String)],
    privacy_shaper: bool,
    shaper_cfg: PrivacyShaperConfig,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(tokens.len() * if privacy_shaper { 24 } else { 14 });
    let mut scratch = Vec::with_capacity(64);
    for (idx, (token_id, text)) in tokens.iter().enumerate() {
        let finish = if idx + 1 == tokens.len() {
            FinishReason::Stop
        } else {
            FinishReason::None
        };
        let frame = AiTokenFrame {
            stream_id,
            seq: idx as u32,
            token_id: *token_id,
            logprob_q16: 0,
            finish,
            delta_utf8: text.as_bytes().to_vec(),
        };
        scratch.clear();
        frame.encode_into(&mut scratch);
        if privacy_shaper {
            let padded = PrivacyShaper::pad_frame(&scratch, shaper_cfg);
            encode_uleb128_vec(padded.len() as u64, &mut body);
            body.extend_from_slice(&padded);
        } else {
            body.extend_from_slice(&scratch);
        }
    }

    let mut flags = if privacy_shaper {
        AI_GW_FLAG_PRIVACY_SHAPED
    } else {
        0
    };
    let final_payload = if !privacy_shaper {
        let compressed = LzRansSuperCodec::encode(&body);
        if compressed.wire.len() < body.len() {
            flags |= AI_GW_FLAG_SUPER_COMPRESSED;
            compressed.wire
        } else {
            body
        }
    } else {
        body
    };

    let mut out = Vec::with_capacity(8 + final_payload.len());
    out.push(AI_GW_RESP_TAG);
    out.push(flags);
    encode_uleb128_vec(tokens.len() as u64, &mut out);
    out.extend_from_slice(&final_payload);
    out
}

/// Decoded token stream along with exact per-token raw vs shaped wire sizes for
/// information-theoretic mutual information accounting.
#[derive(Debug, Clone)]
pub struct DecodedAiTokenStream {
    pub frames: Vec<AiTokenFrame>,
    pub raw_frame_sizes: Vec<usize>,
    pub shaped_frame_sizes: Vec<usize>,
    pub privacy_shaped: bool,
}

/// Decodes a [`WspAiBackend`] wire response into [`AiTokenFrame`]s, unpadding
/// Padmé-Geodesic frames when `AI_GW_FLAG_PRIVACY_SHAPED` is set.
pub fn decode_ai_token_stream_response(
    wire: &[u8],
) -> Result<DecodedAiTokenStream, TransportError> {
    if wire.len() < 3 || wire[0] != AI_GW_RESP_TAG {
        return Err(TransportError::Protocol(
            "invalid AI backend response tag".into(),
        ));
    }
    let flags = wire[1];
    let privacy_shaped = (flags & AI_GW_FLAG_PRIVACY_SHAPED) != 0;
    let super_compressed = (flags & AI_GW_FLAG_SUPER_COMPRESSED) != 0;

    let (token_count_u64, consumed) = decode_uleb128(&wire[2..])
        .map_err(|_| TransportError::Protocol("invalid AI token count varint".into()))?;
    if token_count_u64 > 65_536 {
        return Err(TransportError::Protocol(
            "AI response token count exceeds 65536 ceiling".into(),
        ));
    }
    let token_count = token_count_u64 as usize;
    let payload_slice = &wire[2 + consumed..];

    let owned_payload;
    let body: &[u8] = if super_compressed {
        owned_payload = LzRansSuperCodec::decode(payload_slice, MAX_TUNNEL_DECODE_BYTES)
            .map_err(|e| {
                TransportError::Protocol(format!("AI SuperCodec decode failed: {e}"))
            })?;
        &owned_payload
    } else {
        payload_slice
    };

    let mut frames = Vec::with_capacity(token_count);
    let mut raw_frame_sizes = Vec::with_capacity(token_count);
    let mut shaped_frame_sizes = Vec::with_capacity(token_count);
    let mut off = 0usize;

    for _ in 0..token_count {
        if privacy_shaped {
            let (padded_len_u64, n) = decode_uleb128(&body[off..]).map_err(|_| {
                TransportError::Protocol("invalid padded AI frame length".into())
            })?;
            off += n;
            let padded_len = usize::try_from(padded_len_u64)
                .map_err(|_| TransportError::Protocol("padded length overflow".into()))?;
            if body.len() - off < padded_len {
                return Err(TransportError::Protocol(
                    "truncated padded AI token frame".into(),
                ));
            }
            let padded = &body[off..off + padded_len];
            off += padded_len;
            let raw_frame = PrivacyShaper::unpad_frame(padded).map_err(|e| {
                TransportError::Protocol(format!("PrivacyShaper unpad failed: {e}"))
            })?;
            let (frame, used) = AiTokenFrame::decode(&raw_frame)
                .map_err(|e| TransportError::Protocol(format!("AiTokenFrame decode failed: {e}")))?;
            if used != raw_frame.len() {
                return Err(TransportError::Protocol(
                    "trailing bytes inside padded AiTokenFrame".into(),
                ));
            }
            raw_frame_sizes.push(raw_frame.len());
            shaped_frame_sizes.push(padded_len);
            frames.push(frame);
        } else {
            let (frame, used) = AiTokenFrame::decode(&body[off..])
                .map_err(|e| TransportError::Protocol(format!("AiTokenFrame decode failed: {e}")))?;
            off += used;
            raw_frame_sizes.push(used);
            shaped_frame_sizes.push(used);
            frames.push(frame);
        }
    }

    Ok(DecodedAiTokenStream {
        frames,
        raw_frame_sizes,
        shaped_frame_sizes,
        privacy_shaped,
    })
}

/// Live telemetry for [`WspAiGateway`] measuring OpenAI SSE wire savings and
/// exact Shannon mutual information Whisper-Leak reduction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiGatewayStats {
    pub tokens_streamed: u64,
    pub wsp_wire_bytes: u64,
    pub sse_json_bytes: u64,
    pub wire_savings_pct: f64,
    pub privacy_shaper_enabled: bool,
    pub distinct_shaped_sizes: usize,
    pub raw_mi_bits: f64,
    pub shaped_mi_bits: f64,
    pub mi_reduction_pct: f64,
}

/// Configuration for [`WspAiGateway`].
#[derive(Debug, Clone)]
pub struct WspAiGatewayConfig {
    pub transport_config: WspTpConfig,
    pub privacy_shaper: bool,
    pub shaper_config: PrivacyShaperConfig,
}

impl Default for WspAiGatewayConfig {
    fn default() -> Self {
        Self {
            transport_config: WspTpConfig::default(),
            privacy_shaper: true,
            shaper_config: PrivacyShaperConfig::default(),
        }
    }
}

/// Programmable AI token-stream backend running atop [`WspTpServer`].
pub struct WspAiBackend {
    server: WspTpServer,
}

impl WspAiBackend {
    /// Starts a live [`WspAiBackend`] on `bind_addr` using the default realistic
    /// BPE LLM token generator and [`PrivacyShaperConfig::default`].
    pub async fn start(bind_addr: SocketAddr, config: WspTpConfig) -> io::Result<Self> {
        Self::start_with_shaper(bind_addr, config, PrivacyShaperConfig::default()).await
    }

    /// Starts a live [`WspAiBackend`] on `bind_addr` with an explicit [`PrivacyShaperConfig`].
    pub async fn start_with_shaper(
        bind_addr: SocketAddr,
        config: WspTpConfig,
        shaper_cfg: PrivacyShaperConfig,
    ) -> io::Result<Self> {
        Self::start_with_custom_generator(bind_addr, config, shaper_cfg, |req| {
            let count = (req.max_tokens as usize).clamp(1, 512);
            let mut tokens = Vec::with_capacity(count);
            for i in 0..count {
                let (text, tid) = DEFAULT_LLM_TOKENS[i % DEFAULT_LLM_TOKENS.len()];
                tokens.push((tid, text.to_string()));
            }
            tokens
        })
        .await
    }

    /// Starts a live [`WspAiBackend`] on `bind_addr` backed by a custom token generator
    /// closure (for plugging in vLLM, llama.cpp, Ollama, or deterministic test streams).
    pub async fn start_with_custom_generator<F>(
        bind_addr: SocketAddr,
        config: WspTpConfig,
        shaper_cfg: PrivacyShaperConfig,
        generator: F,
    ) -> io::Result<Self>
    where
        F: Fn(&AiGatewayRequest) -> Vec<(u32, String)> + Send + Sync + 'static,
    {
        let gen_arc = Arc::new(generator);
        let handler: ServerHandler = Arc::new(move |req_bytes: Vec<u8>| {
            let gen_fn = Arc::clone(&gen_arc);
            Box::pin(async move {
                let req = match AiGatewayRequest::decode(&req_bytes) {
                    Ok(r) => r,
                    Err(e) => return encode_tunnel_error_frame(&e.to_string()),
                };
                let tokens = (gen_fn)(&req);
                encode_ai_token_stream_response(
                    req.stream_id,
                    &tokens,
                    req.privacy_shaper,
                    shaper_cfg,
                )
            })
        });
        let server = WspTpServer::bind_with_handler(bind_addr, config, handler).await?;
        Ok(Self { server })
    }

    /// Returns the bound `WSP-TP` UDP socket address.
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.server.local_addr()
    }

    /// Returns live [`WspTpServer`] telemetry counters.
    #[inline]
    pub fn server_stats(&self) -> ServerStats {
        self.server.stats()
    }

    /// Cleanly shuts down the AI backend UDP server.
    pub async fn shutdown(self) {
        self.server.shutdown().await;
    }
}

struct AiGatewayTelemetry {
    tokens_streamed: u64,
    wsp_wire_bytes: u64,
    sse_json_bytes: u64,
    token_classes: Vec<usize>,
    raw_frame_sizes: Vec<usize>,
    shaped_frame_sizes: Vec<usize>,
}

impl AiGatewayTelemetry {
    fn new() -> Self {
        Self {
            tokens_streamed: 0,
            wsp_wire_bytes: 0,
            sse_json_bytes: 0,
            token_classes: Vec::new(),
            raw_frame_sizes: Vec::new(),
            shaped_frame_sizes: Vec::new(),
        }
    }

    fn record(
        &mut self,
        decoded: &DecodedAiTokenStream,
        wsp_wire_len: usize,
        sse_json_len: usize,
    ) {
        self.tokens_streamed = self
            .tokens_streamed
            .saturating_add(decoded.frames.len() as u64);
        self.wsp_wire_bytes = self.wsp_wire_bytes.saturating_add(wsp_wire_len as u64);
        self.sse_json_bytes = self.sse_json_bytes.saturating_add(sse_json_len as u64);

        for (i, frame) in decoded.frames.iter().enumerate() {
            if self.token_classes.len() >= MAX_AI_TELEMETRY_SAMPLES {
                break;
            }
            // Semantic token-length class (the exact target of Whisper-Leak attacks).
            self.token_classes.push(frame.delta_utf8.len());
            self.raw_frame_sizes.push(decoded.raw_frame_sizes[i]);
            self.shaped_frame_sizes.push(decoded.shaped_frame_sizes[i]);
        }
    }

    fn snapshot(&self, privacy_shaper_enabled: bool) -> AiGatewayStats {
        let wire_savings_pct = if self.sse_json_bytes > 0 {
            ((self.sse_json_bytes as f64 - self.wsp_wire_bytes as f64)
                / self.sse_json_bytes as f64)
                * 100.0
        } else {
            0.0
        };
        let distinct_shaped_sizes = self
            .shaped_frame_sizes
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len();
        let raw_mi_bits =
            PrivacyShaper::exact_mutual_information_bits(&self.token_classes, &self.raw_frame_sizes);
        let shaped_mi_bits = PrivacyShaper::exact_mutual_information_bits(
            &self.token_classes,
            &self.shaped_frame_sizes,
        );
        let mi_reduction_pct = if raw_mi_bits > 1e-12 {
            ((raw_mi_bits - shaped_mi_bits) / raw_mi_bits * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };

        AiGatewayStats {
            tokens_streamed: self.tokens_streamed,
            wsp_wire_bytes: self.wsp_wire_bytes,
            sse_json_bytes: self.sse_json_bytes,
            wire_savings_pct,
            privacy_shaper_enabled,
            distinct_shaped_sizes,
            raw_mi_bits,
            shaped_mi_bits,
            mi_reduction_pct,
        }
    }
}

/// Drop-in OpenAI `/v1/chat/completions` HTTP/1.1 SSE edge gateway accelerated over
/// live post-quantum `WSP-TP` with optional Padmé-Geodesic Whisper-Leak immunity.
pub struct WspAiGateway {
    local_addr: SocketAddr,
    backend_addr: SocketAddr,
    privacy_shaper: bool,
    telemetry: Arc<std::sync::Mutex<AiGatewayTelemetry>>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl WspAiGateway {
    /// Starts an HTTP/1.1 OpenAI-compatible gateway on `http_bind_addr` connected over
    /// live `WSP-TP` UDP to `backend_udp_addr`.
    pub async fn start(
        http_bind_addr: SocketAddr,
        backend_udp_addr: SocketAddr,
        config: WspAiGatewayConfig,
    ) -> Result<Self, TransportError> {
        let client = WspTpClient::connect(backend_udp_addr, config.transport_config.clone()).await?;
        let listener = TcpListener::bind(http_bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let shared_client = Arc::new(Mutex::new(client));
        let telemetry = Arc::new(std::sync::Mutex::new(AiGatewayTelemetry::new()));
        let next_stream_id = Arc::new(AtomicU64::new(1));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let privacy_shaper = config.privacy_shaper;

        let telemetry_loop = Arc::clone(&telemetry);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut stream, _peer)) = accepted else {
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let cli = Arc::clone(&shared_client);
                        let tel = Arc::clone(&telemetry_loop);
                        let sid_gen = Arc::clone(&next_stream_id);
                        tokio::spawn(async move {
                            handle_ai_gateway_http_conn(
                                &mut stream,
                                cli,
                                tel,
                                sid_gen,
                                privacy_shaper,
                            )
                            .await;
                        });
                    }
                }
            }
            let mut guard = shared_client.lock().await;
            guard.close().await;
        });

        Ok(Self {
            local_addr,
            backend_addr: backend_udp_addr,
            privacy_shaper,
            telemetry,
            shutdown_tx,
            task: Some(task),
        })
    }

    /// Returns the local HTTP/1.1 listener address (`http://<local_addr>/v1/chat/completions`).
    #[inline]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the connected [`WspAiBackend`] `WSP-TP` UDP address.
    #[inline]
    pub fn backend_addr(&self) -> SocketAddr {
        self.backend_addr
    }

    /// Returns a point-in-time [`AiGatewayStats`] snapshot including exact SSE savings
    /// and Shannon mutual-information Whisper-Leak reduction.
    pub fn stats(&self) -> AiGatewayStats {
        match self.telemetry.lock() {
            Ok(guard) => guard.snapshot(self.privacy_shaper),
            Err(poisoned) => poisoned.into_inner().snapshot(self.privacy_shaper),
        }
    }

    /// Cleanly shuts down the HTTP gateway listener and underlying `WSP-TP` client.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for WspAiGateway {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

async fn write_http_error(stream: &mut TcpStream, status: &str, msg: &str) {
    let body = format!("{{\"error\":{{\"message\":\"{}\"}}}}", json_escape(msg));
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
}

async fn handle_ai_gateway_http_conn(
    stream: &mut TcpStream,
    client: Arc<Mutex<WspTpClient>>,
    telemetry: Arc<std::sync::Mutex<AiGatewayTelemetry>>,
    next_stream_id: Arc<AtomicU64>,
    privacy_shaper: bool,
) {
    let Ok(raw_http) = read_http_or_tcp_request(stream, MAX_AI_GATEWAY_BODY_BYTES).await else {
        write_http_error(stream, "400 Bad Request", "malformed HTTP request").await;
        return;
    };
    let Some(hdr_end) = find_header_end(&raw_http) else {
        write_http_error(stream, "400 Bad Request", "missing HTTP header terminator").await;
        return;
    };
    let head_str = String::from_utf8_lossy(&raw_http[..hdr_end]);
    let request_line = head_str.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    if method != "POST" || !path.starts_with("/v1/chat/completions") {
        write_http_error(
            stream,
            "404 Not Found",
            "only POST /v1/chat/completions is supported",
        )
        .await;
        return;
    }

    let body_str = match std::str::from_utf8(&raw_http[hdr_end..]) {
        Ok(s) => s,
        Err(_) => {
            write_http_error(stream, "400 Bad Request", "request body must be valid UTF-8").await;
            return;
        }
    };

    let stream_id = (next_stream_id.fetch_add(1, Ordering::Relaxed) as u32).max(1);
    let ai_req = match AiGatewayRequest::from_openai_json(body_str, stream_id, privacy_shaper) {
        Ok(req) => req,
        Err(e) => {
            write_http_error(stream, "400 Bad Request", &e.to_string()).await;
            return;
        }
    };

    let req_wire = ai_req.encode();
    let resp_wire = {
        let mut guard = client.lock().await;
        match guard.request(&req_wire).await {
            Ok(resp) => resp,
            Err(e) => {
                write_http_error(stream, "502 Bad Gateway", &e.to_string()).await;
                return;
            }
        }
    };

    let decoded = match decode_ai_token_stream_response(&resp_wire) {
        Ok(d) => d,
        Err(e) => {
            write_http_error(stream, "502 Bad Gateway", &e.to_string()).await;
            return;
        }
    };

    // Always compute exact OpenAI SSE JSON byte footprint for accurate wire-savings telemetry.
    let mut sse_chunks = Vec::with_capacity(decoded.frames.len());
    let mut sse_json_bytes: usize = 0;
    for frame in &decoded.frames {
        let chunk = format_openai_sse_chunk(frame, &ai_req.model);
        sse_json_bytes = sse_json_bytes.saturating_add(chunk.len());
        sse_chunks.push(chunk);
    }
    const DONE_LINE: &str = "data: [DONE]\n\n";
    sse_json_bytes = sse_json_bytes.saturating_add(DONE_LINE.len());

    if let Ok(mut tel) = telemetry.lock() {
        tel.record(&decoded, resp_wire.len(), sse_json_bytes);
    }

    if ai_req.stream {
        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\nX-WSP-Transport: WSP-TP-PQ\r\n\r\n";
        if stream.write_all(headers.as_bytes()).await.is_err() {
            return;
        }
        for chunk in &sse_chunks {
            if stream.write_all(chunk.as_bytes()).await.is_err() {
                return;
            }
        }
        let _ = stream.write_all(DONE_LINE.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    } else {
        let mut full_content = String::new();
        for frame in &decoded.frames {
            full_content.push_str(&String::from_utf8_lossy(&frame.delta_utf8));
        }
        let json_resp = format!(
            "{{\"id\":\"wsp-{}\",\"object\":\"chat.completion\",\"model\":\"{}\",\"choices\":[{{\"index\":0,\"message\":{{\"role\":\"assistant\",\"content\":\"{}\"}},\"finish_reason\":\"stop\"}}]}}",
            ai_req.stream_id,
            json_escape(&ai_req.model),
            json_escape(&full_content),
        );
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-WSP-Transport: WSP-TP-PQ\r\n\r\n{json_resp}",
            json_resp.len()
        );
        let _ = stream.write_all(http_resp.as_bytes()).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    }
}

// ============================================================================
// Self-Contained Unit & End-to-End Async Integration Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    #[test]
    fn test_lz_rans_tunnel_framing_roundtrip_and_fail_closed() {
        let mut sample_http = String::from(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[",
        );
        for i in 0..80u32 {
            if i > 0 {
                sample_http.push(',');
            }
            let _ = write!(
                &mut sample_http,
                "{{\"id\":{},\"symbol\":\"NVDA\",\"bid\":142.{:02},\"status\":\"OPEN\"}}",
                1000 + i,
                i % 100
            );
        }
        sample_http.push(']');

        let (frame, mode) = encode_tunnel_request_frame(sample_http.as_bytes());
        assert_eq!(frame[0], TUNNEL_FRAME_REQUEST);
        assert_eq!(mode, SuperCodecMode::Lz77MultiRans);
        assert!(
            frame.len() * 4 < sample_http.len(),
            "expected >4x compression on JSON HTTP response: raw={} wire={}",
            sample_http.len(),
            frame.len()
        );

        let decoded = decode_tunnel_frame(&frame).unwrap();
        assert_eq!(decoded, sample_http.as_bytes());

        // Fail-closed checks: empty frame, unknown opcode, and error frame.
        assert!(decode_tunnel_frame(&[]).is_err());
        assert!(decode_tunnel_frame(&[0x77, 0x00]).is_err());
        let err_frame = encode_tunnel_error_frame("upstream refused");
        assert!(decode_tunnel_frame(&err_frame).is_err());
    }

    #[test]
    fn test_ai_gateway_sse_and_privacy_shaper_mi_unit() {
        let req_json = r#"{"model":"gpt-4o-mini","messages":[{"role":"system","content":"Be concise."},{"role":"user","content":"Explain \"WSP-TP\" briefly"}],"stream":true,"max_tokens":48}"#;
        let parsed = AiGatewayRequest::from_openai_json(req_json, 7, true).unwrap();
        assert_eq!(parsed.model, "gpt-4o-mini");
        assert!(parsed.stream);
        assert_eq!(parsed.max_tokens, 48);
        assert!(parsed.prompt.contains("Explain \"WSP-TP\" briefly"));
        assert_eq!(AiGatewayRequest::decode(&parsed.encode()).unwrap(), parsed);

        // Encode 48 realistic tokens with PrivacyShaper enabled, decode, and audit MI + SSE savings.
        let tokens: Vec<(u32, String)> = (0..48)
            .map(|i| {
                let (txt, tid) = DEFAULT_LLM_TOKENS[i % DEFAULT_LLM_TOKENS.len()];
                (tid, txt.to_string())
            })
            .collect();
        let shaper_cfg = PrivacyShaperConfig::default();
        let resp_wire = encode_ai_token_stream_response(7, &tokens, true, shaper_cfg);
        let decoded = decode_ai_token_stream_response(&resp_wire).unwrap();
        assert!(decoded.privacy_shaped);
        assert_eq!(decoded.frames.len(), 48);

        let mut sse_bytes = 0usize;
        for (i, frame) in decoded.frames.iter().enumerate() {
            let chunk = format_openai_sse_chunk(frame, "gpt-4o-mini");
            assert!(chunk.starts_with(&format!(
                "data: {{\"id\":\"wsp-7-{i}\",\"object\":\"chat.completion.chunk\""
            )));
            assert!(chunk.ends_with("\n\n"));
            if i + 1 == 48 {
                assert!(chunk.contains("\"finish_reason\":\"stop\""));
            } else {
                assert!(chunk.contains("\"finish_reason\":null"));
            }
            sse_bytes += chunk.len();
        }
        sse_bytes += "data: [DONE]\n\n".len();

        let mut tel = AiGatewayTelemetry::new();
        tel.record(&decoded, resp_wire.len(), sse_bytes);
        let st = tel.snapshot(true);
        assert_eq!(st.tokens_streamed, 48);
        assert!(st.wire_savings_pct > 75.0, "got {:.2}%", st.wire_savings_pct);
        assert!(st.distinct_shaped_sizes <= 2, "got {}", st.distinct_shaped_sizes);
        assert!(st.mi_reduction_pct > 75.0, "got {:.2}%", st.mi_reduction_pct);

        // Unshaped mode with LzRansSuperCodec achieves even higher wire savings (>90%).
        let raw_wire = encode_ai_token_stream_response(7, &tokens, false, shaper_cfg);
        let decoded_raw = decode_ai_token_stream_response(&raw_wire).unwrap();
        assert!(!decoded_raw.privacy_shaped);
        assert_eq!(decoded_raw.frames.len(), 48);
        assert!(raw_wire.len() * 10 < sse_bytes);
    }

    #[test]
    fn test_http_header_meta_and_chunked_completeness_unit() {
        let req = b"POST /v1/chat/completions HTTP/1.1\r\nHost: local\r\nContent-Length: 15\r\n\r\n{\"stream\":true}";
        let hdr_end = find_header_end(req).unwrap();
        assert!(looks_like_http_request(req));
        let meta = parse_http_header_meta(&req[..hdr_end], false);
        assert_eq!(meta.content_length, Some(15));
        assert!(!meta.is_chunked);

        let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let r_end = find_header_end(resp).unwrap();
        assert!(looks_like_http_response(resp));
        let r_meta = parse_http_header_meta(&resp[..r_end], true);
        assert!(r_meta.is_chunked);
        assert!(is_chunked_body_complete(&resp[r_end..]));
        assert!(!is_chunked_body_complete(b"5\r\nhello\r\n"));
    }

    #[tokio::test]
    async fn test_edge_tunnel_and_exit_end_to_end_http_and_compression() {
        // 1. Start a real local mock upstream HTTP/1.1 JSON API server.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        let mut json_body = String::from("[");
        for i in 0..64u32 {
            if i > 0 {
                json_body.push(',');
            }
            let _ = write!(
                &mut json_body,
                "{{\"order_id\":{},\"venue\":\"WSP-EDGE\",\"ticker\":\"AAPL\",\"px\":195.{:02},\"qty\":100}}",
                5000 + i,
                i % 100
            );
        }
        json_body.push(']');
        let expected_http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
            json_body.len()
        );
        let resp_for_srv = expected_http_resp.clone();

        let upstream_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = upstream_listener.accept().await {
                    let req = read_http_or_tcp_request(&mut sock, MAX_TUNNEL_DECODE_BYTES)
                        .await
                        .unwrap();
                    assert!(String::from_utf8_lossy(&req).starts_with("GET /api/quotes HTTP/1.1"));
                    sock.write_all(resp_for_srv.as_bytes()).await.unwrap();
                    sock.flush().await.unwrap();
                    let _ = sock.shutdown().await;
                }
            }
        });

        // 2. Start WspEdgeExit + WspEdgeTunnel over live PQ+FEC+GDVC WSP-TP UDP.
        let cfg = WspTpConfig::default();
        let exit = WspEdgeExit::start("127.0.0.1:0".parse().unwrap(), upstream_addr, cfg.clone())
            .await
            .unwrap();
        let tunnel = WspEdgeTunnel::start(
            "127.0.0.1:0".parse().unwrap(),
            exit.local_addr(),
            cfg,
        )
        .await
        .unwrap();

        // 3. Send 2 unmodified raw HTTP/1.1 requests through the local TCP tunnel.
        for _ in 0..2 {
            let mut client_tcp = TcpStream::connect(tunnel.local_addr()).await.unwrap();
            client_tcp
                .write_all(b"GET /api/quotes HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            client_tcp.flush().await.unwrap();
            let mut resp_bytes = Vec::new();
            client_tcp.read_to_end(&mut resp_bytes).await.unwrap();
            assert_eq!(resp_bytes, expected_http_resp.as_bytes());
        }

        let st = tunnel.stats();
        assert_eq!(st.requests_served, 2);
        assert_eq!(st.active_transport, TransportPath::WspTpUdp);
        assert!(st.raw_bytes_total > st.wire_bytes_compressed);
        assert!(
            st.compression_savings_pct > 75.0,
            "expected >75% compression savings over WspEdgeTunnel, got {:.2}%",
            st.compression_savings_pct
        );

        tunnel.shutdown().await;
        exit.shutdown().await;
        let _ = upstream_task.await;
    }

    #[tokio::test]
    async fn test_auto_dialer_native_udp_and_firewall_tcp_fallback() {
        let handler: ServerHandler = Arc::new(|req: Vec<u8>| {
            Box::pin(async move {
                let mut reply = b"ECHO:".to_vec();
                reply.extend_from_slice(&req);
                reply
            })
        });

        let cfg = WspTpConfig::default();
        let udp_srv = WspTpServer::bind_with_handler(
            "127.0.0.1:0".parse().unwrap(),
            cfg.clone(),
            Arc::clone(&handler),
        )
        .await
        .unwrap();
        let tcp_srv =
            WspTcpFallbackServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&handler))
                .await
                .unwrap();

        // 1. Open UDP network -> WspAutoDialer MUST select NativeUdp!
        let mut udp_sess = WspAutoDialer::connect(
            udp_srv.local_addr(),
            tcp_srv.local_addr(),
            cfg.clone(),
            200,
        )
        .await
        .unwrap();
        assert_eq!(udp_sess.transport_path(), TransportPath::WspTpUdp);
        assert!(udp_sess.is_pq_encrypted());
        assert_eq!(udp_sess.pq_kem_name(), PQ_KEM_NAME);
        assert_eq!(
            udp_sess.request(b"over-native-pq-udp").await.unwrap(),
            b"ECHO:over-native-pq-udp"
        );
        udp_sess.close().await;

        // 2. Corporate firewall blackholing UDP -> WspAutoDialer seamlessly falls back to PQ-encrypted TcpFallback!
        // Bind a silent UDP socket that never replies to simulate firewall UDP drop.
        let blackhole_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole_udp.local_addr().unwrap();

        let mut tcp_sess = WspAutoDialer::connect(
            blackhole_addr,
            tcp_srv.local_addr(),
            cfg,
            80,
        )
        .await
        .unwrap();
        assert_eq!(tcp_sess.transport_path(), TransportPath::TcpFallback);
        assert!(tcp_sess.is_pq_encrypted());
        assert_eq!(tcp_sess.pq_kem_name(), PQ_KEM_NAME);
        assert_eq!(
            tcp_sess.request(b"through-corp-firewall").await.unwrap(),
            b"ECHO:through-corp-firewall"
        );
        // Verify persistent keep-alive second request on the same PQ-encrypted fallback session.
        assert_eq!(
            tcp_sess.request(b"second-request-ok").await.unwrap(),
            b"ECHO:second-request-ok"
        );
        tcp_sess.close().await;

        drop(blackhole_udp);
        tcp_srv.shutdown().await;
        udp_srv.shutdown().await;
    }

    #[tokio::test]
    async fn test_tcp_fallback_pq_aead_tamper_and_replay_fail_closed() {
        // 1. Direct cryptographic unit checks on TcpFallbackCipher derived from real 1-RTT PQ handshake.
        let mut srv_crypto = ServerCryptoState::new(1024).unwrap();
        let (cli_hs, ch_wire) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
        let (sh_wire, srv_keys) = srv_crypto.handle_client_hello_1rtt(&ch_wire).unwrap();
        let (cli_keys, _ticket, _hs_bytes) = cli_hs.finish(&sh_wire).unwrap();

        let mut cli_cipher =
            TcpFallbackCipher::from_session_keys(&cli_keys, Direction::ClientToServer).unwrap();
        let mut srv_cipher =
            TcpFallbackCipher::from_session_keys(&srv_keys, Direction::ServerToClient).unwrap();

        let secret = b"TOP-SECRET-POST-QUANTUM-TCP-FALLBACK-PAYLOAD-2026";
        let wire0 = cli_cipher.seal_frame(secret).unwrap();
        // Verify plaintext is encrypted (never leaked on the wire).
        assert!(
            !wire0.windows(10).any(|w| w == b"TOP-SECRET"),
            "ciphertext must not contain plaintext bytes"
        );

        let hdr0: [u8; TCP_FALLBACK_HDR_LEN] = wire0[..TCP_FALLBACK_HDR_LEN].try_into().unwrap();
        let ct0 = &wire0[TCP_FALLBACK_HDR_LEN..];

        // 1a. 1-bit flip in ciphertext body -> MUST fail closed with AuthFailed!
        let mut tampered_ct = ct0.to_vec();
        tampered_ct[0] ^= 0x01;
        let err = srv_cipher.open_frame(&hdr0, &mut tampered_ct).unwrap_err();
        assert!(
            matches!(err, TransportError::Packet(PacketError::AuthFailed)),
            "1-bit ciphertext tamper must fail closed with AuthFailed, got {err:?}"
        );

        // 1b. 1-bit flip in 16-byte AEAD tag -> MUST fail closed with AuthFailed!
        let mut tampered_tag = ct0.to_vec();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x80;
        let err = srv_cipher.open_frame(&hdr0, &mut tampered_tag).unwrap_err();
        assert!(
            matches!(err, TransportError::Packet(PacketError::AuthFailed)),
            "1-bit AEAD tag tamper must fail closed with AuthFailed, got {err:?}"
        );

        // 1c. Authentic frame 0 decrypts cleanly and advances expected_rx_seq to 1.
        let mut valid_ct0 = ct0.to_vec();
        assert_eq!(srv_cipher.open_frame(&hdr0, &mut valid_ct0).unwrap(), secret);

        // 1d. Replaying authentic frame 0 (seq=0 when expecting seq=1) -> MUST fail closed!
        let mut replay_ct0 = ct0.to_vec();
        assert!(
            srv_cipher.open_frame(&hdr0, &mut replay_ct0).is_err(),
            "replayed TCP fallback frame must fail closed"
        );

        // 1e. Out-of-order frame (seq=2 when expecting seq=1) -> MUST fail closed!
        let _wire1 = cli_cipher.seal_frame(b"frame-1").unwrap();
        let wire2 = cli_cipher.seal_frame(b"frame-2").unwrap();
        let hdr2: [u8; TCP_FALLBACK_HDR_LEN] = wire2[..TCP_FALLBACK_HDR_LEN].try_into().unwrap();
        let mut ct2 = wire2[TCP_FALLBACK_HDR_LEN..].to_vec();
        assert!(
            srv_cipher.open_frame(&hdr2, &mut ct2).is_err(),
            "out-of-order TCP fallback sequence must fail closed"
        );

        // 2. Live end-to-end TCP MITM proxy: pass 1-RTT PQ handshake, then flip 1 bit in
        //    the encrypted server response ciphertext -> TcpFallbackClient MUST fail closed!
        let handler: ServerHandler = Arc::new(|req: Vec<u8>| {
            Box::pin(async move {
                let mut reply = b"PQ-OK:".to_vec();
                reply.extend_from_slice(&req);
                reply
            })
        });
        let tcp_srv =
            WspTcpFallbackServer::bind("127.0.0.1:0".parse().unwrap(), handler)
                .await
                .unwrap();
        let real_srv_addr = tcp_srv.local_addr();

        let mitm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mitm_addr = mitm_listener.local_addr().unwrap();

        let mitm_task = tokio::spawn(async move {
            let (mut cli_sock, _) = mitm_listener.accept().await.unwrap();
            let mut srv_sock = TcpStream::connect(real_srv_addr).await.unwrap();

            // Forward 1-RTT PQ ClientHello intact: [6B WH hdr][CLIENT_HELLO_WIRE_LEN]
            let mut ch_buf = vec![0u8; 6 + CLIENT_HELLO_WIRE_LEN];
            cli_sock.read_exact(&mut ch_buf).await.unwrap();
            srv_sock.write_all(&ch_buf).await.unwrap();
            srv_sock.flush().await.unwrap();

            // Forward 1-RTT PQ ServerHello intact: [6B WH hdr][SERVER_HELLO_WIRE_LEN]
            let mut sh_buf = vec![0u8; 6 + SERVER_HELLO_WIRE_LEN];
            srv_sock.read_exact(&mut sh_buf).await.unwrap();
            cli_sock.write_all(&sh_buf).await.unwrap();
            cli_sock.flush().await.unwrap();

            // Forward encrypted client request intact, while verifying plaintext is NOT visible on wire.
            let mut req_hdr = [0u8; TCP_FALLBACK_HDR_LEN];
            cli_sock.read_exact(&mut req_hdr).await.unwrap();
            let req_ct_len =
                u32::from_be_bytes([req_hdr[2], req_hdr[3], req_hdr[4], req_hdr[5]]) as usize;
            let mut req_ct = vec![0u8; req_ct_len];
            cli_sock.read_exact(&mut req_ct).await.unwrap();
            assert!(
                !req_ct.windows(10).any(|w| w == b"MITM-CHECK"),
                "live TCP fallback request must be AEAD-encrypted on the wire"
            );
            srv_sock.write_all(&req_hdr).await.unwrap();
            srv_sock.write_all(&req_ct).await.unwrap();
            srv_sock.flush().await.unwrap();

            // Read encrypted server response and flip 1 single bit in the ciphertext!
            let mut resp_hdr = [0u8; TCP_FALLBACK_HDR_LEN];
            srv_sock.read_exact(&mut resp_hdr).await.unwrap();
            let resp_ct_len =
                u32::from_be_bytes([resp_hdr[2], resp_hdr[3], resp_hdr[4], resp_hdr[5]]) as usize;
            let mut resp_ct = vec![0u8; resp_ct_len];
            srv_sock.read_exact(&mut resp_ct).await.unwrap();
            resp_ct[0] ^= 0x01; // 1-bit ciphertext tamper!
            cli_sock.write_all(&resp_hdr).await.unwrap();
            cli_sock.write_all(&resp_ct).await.unwrap();
            cli_sock.flush().await.unwrap();
        });

        let mut cli = TcpFallbackClient::connect(mitm_addr, 2_000).await.unwrap();
        assert!(cli.is_pq_encrypted());
        assert_eq!(cli.pq_kem_name(), PQ_KEM_NAME);
        assert_eq!(cli.cipher_suite(), CipherSuite::Aes256Gcm);

        let err = cli
            .request(b"MITM-CHECK-LIVE-PQ-TCP-PAYLOAD")
            .await
            .unwrap_err();
        assert!(
            matches!(err, TransportError::Packet(PacketError::AuthFailed)),
            "live 1-bit response ciphertext tamper MUST fail closed with AuthFailed, got {err:?}"
        );

        cli.close().await;
        let _ = mitm_task.await;
        tcp_srv.shutdown().await;
    }

    #[tokio::test]
    async fn test_ai_gateway_openai_sse_serialization_and_whisper_leak_immunity() {
        // 1. Unit-test AiGatewayRequest JSON parser & OpenAI SSE formatter.
        let req_json = r#"{"model":"gpt-4o-mini","messages":[{"role":"system","content":"Be concise."},{"role":"user","content":"Explain \"WSP-TP\" briefly"}],"stream":true,"max_tokens":48}"#;
        let parsed = AiGatewayRequest::from_openai_json(req_json, 7, true).unwrap();
        assert_eq!(parsed.model, "gpt-4o-mini");
        assert!(parsed.stream);
        assert_eq!(parsed.max_tokens, 48);
        assert!(parsed.prompt.contains("Explain \"WSP-TP\" briefly"));

        let wire = parsed.encode();
        let roundtrip = AiGatewayRequest::decode(&wire).unwrap();
        assert_eq!(roundtrip, parsed);

        let sample_frame = AiTokenFrame {
            stream_id: 7,
            seq: 0,
            token_id: 1042,
            logprob_q16: 0,
            finish: FinishReason::None,
            delta_utf8: b"hello \"world\"\n".to_vec(),
        };
        let sse_line = format_openai_sse_chunk(&sample_frame, "gpt-4o-mini");
        assert!(sse_line.starts_with("data: {\"id\":\"wsp-7-0\",\"object\":\"chat.completion.chunk\""));
        assert!(sse_line.contains("\"delta\":{\"content\":\"hello \\\"world\\\"\\n\"}"));
        assert!(sse_line.contains("\"finish_reason\":null"));
        assert!(sse_line.ends_with("\n\n"));

        // 2. Live end-to-end OpenAI POST /v1/chat/completions over WspAiGateway -> WspAiBackend!
        let backend = WspAiBackend::start("127.0.0.1:0".parse().unwrap(), WspTpConfig::default())
            .await
            .unwrap();
        let gw_cfg = WspAiGatewayConfig {
            privacy_shaper: true,
            ..WspAiGatewayConfig::default()
        };
        let gateway = WspAiGateway::start(
            "127.0.0.1:0".parse().unwrap(),
            backend.local_addr(),
            gw_cfg,
        )
        .await
        .unwrap();

        let http_req = format!(
            "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_json}",
            req_json.len()
        );
        let mut client_tcp = TcpStream::connect(gateway.local_addr()).await.unwrap();
        client_tcp.write_all(http_req.as_bytes()).await.unwrap();
        client_tcp.flush().await.unwrap();

        let mut resp_bytes = Vec::new();
        client_tcp.read_to_end(&mut resp_bytes).await.unwrap();
        let resp_str = String::from_utf8(resp_bytes).unwrap();

        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_str.contains("Content-Type: text/event-stream\r\n"));
        assert!(resp_str.contains("\"object\":\"chat.completion.chunk\""));
        assert!(resp_str.contains("\"finish_reason\":\"stop\""));
        assert!(resp_str.ends_with("data: [DONE]\n\n"));

        let st = gateway.stats();
        assert_eq!(st.tokens_streamed, 48);
        assert!(st.privacy_shaper_enabled);
        assert!(
            st.wire_savings_pct > 75.0,
            "expected >75% wire savings vs OpenAI SSE JSON even with PrivacyShaper, got {:.2}% (wsp={}B vs sse={}B)",
            st.wire_savings_pct,
            st.wsp_wire_bytes,
            st.sse_json_bytes
        );
        assert!(
            st.distinct_shaped_sizes <= 2,
            "Padme PrivacyShaper should collapse token sizes to <= 2 buckets, got {}",
            st.distinct_shaped_sizes
        );
        assert!(
            st.mi_reduction_pct > 75.0,
            "expected >75% Shannon MI Whisper-Leak reduction, got {:.2}% (raw={:.3}b shaped={:.3}b)",
            st.mi_reduction_pct,
            st.raw_mi_bits,
            st.shaped_mi_bits
        );

        gateway.shutdown().await;
        backend.shutdown().await;
    }
}
