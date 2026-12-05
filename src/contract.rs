use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;

/// Provisional, unregistered laboratory ALPN for native QUIC WSP.
/// Wire representation: 0x09 "wsp-lab/0" (RFC 7301; lab-only).
pub const ALPN_WSP_LAB: &[u8] = b"wsp-lab/0";
pub const ALPN_H3: &[u8] = b"h3";
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

pub const ENVELOPE_MAGIC: [u8; 2] = [0x57, 0x53]; // "WS"
pub const WIRE_VERSION: u8 = 0x01;
pub const FLAG_HAS_EXTENSIONS: u8 = 0x01;
pub const EXT_REQUIRED_BIT: u16 = 0x8000;

/// Reserved optional extension IDs rotated in tolerance tests
/// (GREASE-inspired precedent per RFC 8701; distinct from TLS GREASE codepoints).
pub const RESERVED_OPTIONAL_EXT_IDS: [u16; 8] = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
];

/// Frozen Phase 0 finite limits table (see docs/contract.md Section 3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limits {
    pub max_frame_bytes: usize,
    pub max_decoded_bytes: usize,
    pub max_json_depth: usize,
    pub max_extensions_per_frame: usize,
    pub max_extension_value_bytes: usize,
    pub max_concurrent_streams: usize,
    pub max_client_queue_bytes: usize,
    pub max_replay_events: usize,
    pub max_replay_bytes: usize,
    pub max_replay_age_ms: u64,
    pub max_context_bytes: usize,
    pub max_context_revisions_per_tenant: usize,
    pub max_operation_records: usize,
    pub max_ai_retained_events: usize,
    pub ai_event_retention_ms: u64,
    pub batch_deadline_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_frame_bytes: 262_144,
            max_decoded_bytes: 262_144,
            max_json_depth: 16,
            max_extensions_per_frame: 16,
            max_extension_value_bytes: 1_024,
            max_concurrent_streams: 32,
            max_client_queue_bytes: 524_288,
            max_replay_events: 2_000,
            max_replay_bytes: 4_194_304,
            max_replay_age_ms: 30_000,
            max_context_bytes: 65_536,
            max_context_revisions_per_tenant: 64,
            max_operation_records: 10_000,
            max_ai_retained_events: 256,
            ai_event_retention_ms: 60_000,
            batch_deadline_ms: 20,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    FrameTooLarge,
    PayloadTooLarge,
    JsonDepthExceeded,
    ExtensionLimitExceeded,
    UnsupportedRequiredFeature,
    StreamLimitExceeded,
    QueueOverflow,
    ReplayExpired,
    Unauthorized,
    Revoked,
    OperationConflict,
    LedgerFull,
    NotFound,
    ContextLimitExceeded,
    TokenizerMismatch,
    RetentionExpired,
    TransportUdpBlockedUnsupported,
    InvalidFrame,
    InternalError,
}

#[derive(Debug, Error, Clone)]
#[error("{code:?}: {message}")]
pub struct WspError {
    pub code: ErrorCode,
    pub message: String,
}

impl WspError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum MsgType {
    Auth = 0x01,
    AuthOk = 0x02,
    Subscribe = 0x03,
    Snapshot = 0x04,
    Patch = 0x05,
    Reset = 0x06,
    Unsubscribe = 0x07,
    Invoke = 0x08,
    ActionStatus = 0x09,
    AiContextOp = 0x0A,
    AiInvoke = 0x0B,
    AiEvent = 0x0C,
    AiCancel = 0x0D,
    CursorAck = 0x0E,
    Error = 0x0F,
}

impl TryFrom<u8> for MsgType {
    type Error = WspError;
    fn try_from(v: u8) -> Result<Self, WspError> {
        match v {
            0x01 => Ok(Self::Auth),
            0x02 => Ok(Self::AuthOk),
            0x03 => Ok(Self::Subscribe),
            0x04 => Ok(Self::Snapshot),
            0x05 => Ok(Self::Patch),
            0x06 => Ok(Self::Reset),
            0x07 => Ok(Self::Unsubscribe),
            0x08 => Ok(Self::Invoke),
            0x09 => Ok(Self::ActionStatus),
            0x0A => Ok(Self::AiContextOp),
            0x0B => Ok(Self::AiInvoke),
            0x0C => Ok(Self::AiEvent),
            0x0D => Ok(Self::AiCancel),
            0x0E => Ok(Self::CursorAck),
            0x0F => Ok(Self::Error),
            _ => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unknown msg_type 0x{v:02x}"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionTlv {
    pub id: u16,
    pub value: Vec<u8>,
}

impl ExtensionTlv {
    pub fn is_required(&self) -> bool {
        (self.id & EXT_REQUIRED_BIT) != 0
    }
}

/// Validate extensions against Phase 0 rules:
/// - Bound count and individual value sizes
/// - Reject any unknown required extension (bit 15 set)
/// - Skip unknown optional extensions within bounds
pub fn validate_extensions(exts: &[ExtensionTlv], limits: &Limits) -> Result<(), WspError> {
    if exts.len() > limits.max_extensions_per_frame {
        return Err(WspError::new(
            ErrorCode::ExtensionLimitExceeded,
            format!(
                "extension count {} exceeds limit {}",
                exts.len(),
                limits.max_extensions_per_frame
            ),
        ));
    }
    for ext in exts {
        if ext.value.len() > limits.max_extension_value_bytes {
            return Err(WspError::new(
                ErrorCode::ExtensionLimitExceeded,
                format!(
                    "extension 0x{:04x} length {} exceeds limit {}",
                    ext.id,
                    ext.value.len(),
                    limits.max_extension_value_bytes
                ),
            ));
        }
        if ext.is_required() {
            return Err(WspError::new(
                ErrorCode::UnsupportedRequiredFeature,
                format!("unsupported required extension 0x{:04x}", ext.id),
            ));
        }
    }
    Ok(())
}

/// Binary length-delimited envelope used by the native QUIC (`wsp-lab/0`) binding.
#[derive(Debug, Clone)]
pub struct WireFrame {
    pub version: u8,
    pub msg_type: MsgType,
    pub stream_op_id: u64,
    pub extensions: Vec<ExtensionTlv>,
    pub payload: Vec<u8>,
}

impl WireFrame {
    pub fn encode(&self, limits: &Limits) -> Result<Vec<u8>, WspError> {
        if self.extensions.len() > limits.max_extensions_per_frame {
            return Err(WspError::new(
                ErrorCode::ExtensionLimitExceeded,
                "too many extensions",
            ));
        }
        let mut ext_bytes = 0usize;
        for ext in &self.extensions {
            if ext.value.len() > limits.max_extension_value_bytes {
                return Err(WspError::new(
                    ErrorCode::ExtensionLimitExceeded,
                    "extension value too large",
                ));
            }
            ext_bytes += 4 + ext.value.len();
        }
        let total = 19 + ext_bytes + self.payload.len();
        if total > limits.max_frame_bytes || self.payload.len() > limits.max_decoded_bytes {
            return Err(WspError::new(
                ErrorCode::FrameTooLarge,
                format!("encoded frame {total} exceeds limit {}", limits.max_frame_bytes),
            ));
        }
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&ENVELOPE_MAGIC);
        buf.push(self.version);
        buf.push(self.msg_type as u8);
        let flags = if self.extensions.is_empty() {
            0
        } else {
            FLAG_HAS_EXTENSIONS
        };
        buf.push(flags);
        buf.extend_from_slice(&self.stream_op_id.to_be_bytes());
        buf.extend_from_slice(&(self.extensions.len() as u16).to_be_bytes());
        for ext in &self.extensions {
            buf.extend_from_slice(&ext.id.to_be_bytes());
            buf.extend_from_slice(&(ext.value.len() as u16).to_be_bytes());
            buf.extend_from_slice(&ext.value);
        }
        buf.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(&self.payload);
        Ok(buf)
    }

    pub async fn read_from<R: tokio::io::AsyncRead + Unpin>(
        reader: &mut R,
        limits: &Limits,
    ) -> Result<Option<Self>, WspError> {
        use tokio::io::AsyncReadExt;

        let mut hdr = [0u8; 15];
        match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    format!("header read error: {e}"),
                ))
            }
        }
        if hdr[0..2] != ENVELOPE_MAGIC {
            return Err(WspError::new(ErrorCode::InvalidFrame, "bad envelope magic"));
        }
        let version = hdr[2];
        if version != WIRE_VERSION {
            return Err(WspError::new(
                ErrorCode::UnsupportedRequiredFeature,
                format!("unsupported wire version {version}"),
            ));
        }
        let msg_type = MsgType::try_from(hdr[3])?;
        let flags = hdr[4];
        let stream_op_id = u64::from_be_bytes(hdr[5..13].try_into().unwrap());
        let ext_count = u16::from_be_bytes(hdr[13..15].try_into().unwrap()) as usize;
        if (flags & FLAG_HAS_EXTENSIONS) == 0 && ext_count > 0 {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                "ext_count non-zero without HAS_EXTENSIONS flag",
            ));
        }
        if ext_count > limits.max_extensions_per_frame {
            return Err(WspError::new(
                ErrorCode::ExtensionLimitExceeded,
                format!("ext_count {ext_count} exceeds limit"),
            ));
        }
        let mut extensions = Vec::with_capacity(ext_count);
        let mut consumed = 15usize;
        for _ in 0..ext_count {
            let mut ehdr = [0u8; 4];
            reader
                .read_exact(&mut ehdr)
                .await
                .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("ext hdr: {e}")))?;
            let id = u16::from_be_bytes([ehdr[0], ehdr[1]]);
            let len = u16::from_be_bytes([ehdr[2], ehdr[3]]) as usize;
            if len > limits.max_extension_value_bytes {
                return Err(WspError::new(
                    ErrorCode::ExtensionLimitExceeded,
                    format!("ext value len {len} exceeds limit"),
                ));
            }
            consumed = consumed.saturating_add(4 + len);
            if consumed > limits.max_frame_bytes {
                return Err(WspError::new(ErrorCode::FrameTooLarge, "frame exceeds limit"));
            }
            let mut val = vec![0u8; len];
            if len > 0 {
                reader.read_exact(&mut val).await.map_err(|e| {
                    WspError::new(ErrorCode::InvalidFrame, format!("ext val: {e}"))
                })?;
            }
            extensions.push(ExtensionTlv { id, value: val });
        }
        let mut plen_buf = [0u8; 4];
        reader
            .read_exact(&mut plen_buf)
            .await
            .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("payload len: {e}")))?;
        let plen = u32::from_be_bytes(plen_buf) as usize;
        consumed = consumed.saturating_add(4 + plen);
        // Bounds check BEFORE allocation!
        if consumed > limits.max_frame_bytes || plen > limits.max_decoded_bytes {
            return Err(WspError::new(
                ErrorCode::FrameTooLarge,
                format!(
                    "frame size {consumed} (payload {plen}) exceeds limit {}",
                    limits.max_frame_bytes
                ),
            ));
        }
        let mut payload = vec![0u8; plen];
        if plen > 0 {
            reader
                .read_exact(&mut payload)
                .await
                .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("payload: {e}")))?;
        }
        validate_extensions(&extensions, limits)?;
        Ok(Some(Self {
            version,
            msg_type,
            stream_op_id,
            extensions,
            payload,
        }))
    }
}

/// WebSocket JSON wrapper around the common JSON payload (RFC 6455 baseline).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsEnvelope {
    pub v: u8,
    #[serde(rename = "type")]
    pub msg_type: MsgType,
    pub op_id: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<ExtensionTlv>,
    pub payload: serde_json::Value,
}

/// Validate JSON byte size and nesting depth before deserializing into domain structs.
pub fn parse_bounded_json<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    limits: &Limits,
) -> Result<T, WspError> {
    if bytes.len() > limits.max_decoded_bytes {
        return Err(WspError::new(
            ErrorCode::PayloadTooLarge,
            format!("payload {} exceeds {}", bytes.len(), limits.max_decoded_bytes),
        ));
    }
    let val: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("invalid json: {e}")))?;
    check_json_depth(&val, limits.max_json_depth)?;
    serde_json::from_value(val)
        .map_err(|e| WspError::new(ErrorCode::InvalidFrame, format!("schema mismatch: {e}")))
}

pub fn check_json_depth(val: &serde_json::Value, max_depth: usize) -> Result<(), WspError> {
    fn walk(v: &serde_json::Value, depth: usize, max_depth: usize) -> Result<(), WspError> {
        if depth > max_depth {
            return Err(WspError::new(
                ErrorCode::JsonDepthExceeded,
                format!("json depth exceeded limit {max_depth}"),
            ));
        }
        match v {
            serde_json::Value::Array(arr) => {
                for item in arr {
                    walk(item, depth + 1, max_depth)?;
                }
            }
            serde_json::Value::Object(map) => {
                for item in map.values() {
                    walk(item, depth + 1, max_depth)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    walk(val, 1, max_depth)
}

/// Canonical JSON serialization (sorted object keys recursively) for deterministic payload hashing.
pub fn canonicalize_json(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

pub fn payload_fingerprint(action: &str, payload: &serde_json::Value) -> String {
    let canonical = serde_json::json!({
        "action": action,
        "payload": canonicalize_json(payload),
    });
    let bytes = serde_json::to_vec(&canonical).expect("canonical json serialization");
    let digest = Sha256::digest(&bytes);
    hex::encode(digest)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ============================================================================
// Common JSON Payloads (identical across QUIC WSP, Secure WebSocket, HTTP/3+SSE)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthReq {
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthOkResp {
    pub principal_id: String,
    pub tenant_id: String,
    pub auth_epoch: u64,
    pub tls: TlsDiagnostics,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsDiagnostics {
    pub binding: String,
    pub alpn: String,
    pub tls_version: String,
    pub cipher_suite: String,
    pub key_exchange_group: String,
    pub early_data_enabled: bool,
    pub hybrid_pq_observed: bool,
    pub evidence_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Quotes,
    Positions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscribeReq {
    pub resource: ResourceKind,
    #[serde(default)]
    pub since_revision: Option<u64>,
    #[serde(default)]
    pub epoch: Option<String>,
}

/// Shared quote record (~184 bytes JSON, fixed schema).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuoteRecord {
    pub symbol: String,
    pub bid_cents: i64,
    pub ask_cents: i64,
    pub last_cents: i64,
    pub volume: u64,
    pub ts_ms: u64,
    pub seq: u64,
    pub note: String,
}

/// Private position record (~204 bytes JSON, fixed schema).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PositionRecord {
    pub account_id: String,
    pub tenant_id: String,
    pub symbol: String,
    pub qty: i64,
    pub avg_price_cents: i64,
    pub unrealized_pnl_cents: i64,
    pub margin_used_cents: i64,
    pub updated_rev: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecordValue {
    Quote(QuoteRecord),
    Position(PositionRecord),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotMsg {
    pub resource: ResourceKind,
    pub epoch: String,
    pub revision: u64,
    pub records: Vec<RecordValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchOp {
    pub revision: u64,
    pub key: String,
    pub value: RecordValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchMsg {
    pub resource: ResourceKind,
    pub epoch: String,
    pub base_revision: u64,
    pub end_revision: u64,
    pub ops: Vec<PatchOp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResetMsg {
    pub resource: ResourceKind,
    pub reason: String,
    pub current_epoch: String,
    pub current_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorMsg {
    pub code: ErrorCode,
    pub message: String,
}

// --- Durable Simulated Actions ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Pending,
    Executing,
    Committed,
    Failed,
    Cancelled,
    Unknown,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvokeReq {
    pub operation_id: String,
    pub action: String,
    pub payload: serde_json::Value,
    #[serde(default)]
    pub inject_fault: Option<ActionFaultMode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionFaultMode {
    None,
    FailBeforePersist,
    DropReplyAfterCommit,
    AmbiguousUnknownOutcome,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionStatusQuery {
    pub operation_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRecord {
    pub operation_id: String,
    pub tenant_id: String,
    pub principal_id: String,
    pub action: String,
    pub payload_fingerprint: String,
    pub status: ActionStatus,
    pub effect_count: u64,
    pub result: Option<serde_json::Value>,
    pub updated_at_ms: u64,
}

// --- Native AI Deterministic Fixture (Simulated) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AiContextOpReq {
    Upload {
        context_id: String,
        content: String,
    },
    Append {
        context_id: String,
        parent_revision_id: String,
        delta: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiContextRevision {
    pub context_id: String,
    pub revision_id: String,
    pub parent_revision_id: Option<String>,
    pub tenant_id: String,
    pub principal_id: String,
    pub sha256_digest: String,
    pub bytes: usize,
    pub simulated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiInvokeReq {
    pub invocation_id: String,
    pub context_id: String,
    pub revision_id: String,
    pub prompt: String,
    /// "utf8_text" (supported) or "token_ids" (rejected if tokenizer_id incompatible)
    #[serde(default = "default_output_mode")]
    pub output_mode: String,
    #[serde(default)]
    pub tokenizer_id: Option<String>,
    /// If Some(seq), replay retained events strictly after seq without re-invoking
    #[serde(default)]
    pub since_seq: Option<u64>,
}

fn default_output_mode() -> String {
    "utf8_text".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiCancelReq {
    pub invocation_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiEventKind {
    TextDelta,
    ToolCallPartial,
    ToolCallCommitted,
    CancelAccepted,
    Cancelled,
    Done,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiEvent {
    pub invocation_id: String,
    pub seq: u64,
    pub kind: AiEventKind,
    pub text: String,
    pub committed: bool,
    pub simulated: bool,
    pub provider: String,
}
