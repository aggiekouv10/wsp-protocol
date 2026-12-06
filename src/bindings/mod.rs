pub mod h3;
pub mod quic;
pub mod webtransport;
pub mod ws;

use crate::auth::{b64url_decode, b64url_encode};
use crate::codec::binary::{
    decode_action_status, decode_ai_cancel, decode_ai_context, decode_ai_event, decode_ai_invoke,
    decode_auth_ok, decode_auth_req, decode_cursor_ack, decode_error, decode_flow_credit,
    decode_heartbeat, decode_invoke, decode_reset, decode_session_resume, decode_snapshot,
    decode_snapshot_chunk, decode_subscribe, decode_unsubscribe, encode_action_record,
    encode_action_status_query, encode_ai_cancel, encode_ai_context_req, encode_ai_context_rev,
    encode_ai_event, encode_ai_invoke, encode_auth_ok, encode_auth_req, encode_cursor_ack,
    encode_error, encode_flow_credit, encode_heartbeat, encode_invoke,
    encode_session_resume, encode_snapshot_chunk, encode_subscribe,
    encode_unsubscribe, ActionStatusPayload, AiContextPayload,
};
use crate::codec::CodecStreamState;
use crate::contract::{
    parse_bounded_json, ActionRecord, ActionStatusQuery, AiCancelReq, AiContextOpReq,
    AiContextRevision, AiEvent, AiInvokeReq, AuthOkResp, AuthOkRespV1, AuthReqV1, Capabilities,
    CursorAckMsg, ErrorCode, ErrorMsg, ExtensionTlv, FlowCreditMsg, FrameMacContext, HeartbeatMsg,
    InvokeReq, Limits, MacDirection, MsgType, OptimizationFlags, PatchMsg, ResetMsg, ResourceKind,
    SessionResumeReq, SnapshotChunkMsg, SnapshotMsg, SubscribeReq, WspError, FLAG_BINARY_PAYLOAD,
};
use crate::engine::{OutboundItem, StreamEvent};

/// Convert a StreamEvent into its common (MsgType, JSON bytes) representation
/// so all three bindings serialize identical JSON payloads.
pub fn encode_stream_event(ev: &StreamEvent) -> (MsgType, &'static str, Vec<u8>) {
    match ev {
        StreamEvent::Snapshot(s) => (
            MsgType::Snapshot,
            "snapshot",
            serde_json::to_vec(s).expect("snapshot json"),
        ),
        StreamEvent::Patch(p) => (
            MsgType::Patch,
            "patch",
            serde_json::to_vec(p).expect("patch json"),
        ),
        StreamEvent::Reset(r) => (
            MsgType::Reset,
            "reset",
            serde_json::to_vec(r).expect("reset json"),
        ),
    }
}

/// Client-side received stream item (uniform across QUIC WSP, WSS, HTTP/3+SSE, and WebTransport).
#[derive(Debug, Clone)]
pub enum ClientStreamItem {
    Snapshot(SnapshotMsg),
    Patch(PatchMsg),
    Reset(ResetMsg),
    Error(ErrorMsg),
}

/// Build `(send_mac, recv_mac)` contexts with direction binding (`0x01` C2S, `0x02` S2C).
pub fn build_mac_pair(
    key: [u8; 32],
    session_id: &str,
    auth_epoch: u64,
    is_server: bool,
) -> (FrameMacContext, FrameMacContext) {
    let sid_bytes = session_id.as_bytes().to_vec();
    let c2s = FrameMacContext {
        key,
        session_id: sid_bytes.clone(),
        auth_epoch,
        direction: MacDirection::ClientToServer,
    };
    let s2c = FrameMacContext {
        key,
        session_id: sid_bytes,
        auth_epoch,
        direction: MacDirection::ServerToClient,
    };
    if is_server {
        (s2c, c2s)
    } else {
        (c2s, s2c)
    }
}

pub fn encode_mac_key_b64(key: &[u8; 32]) -> String {
    b64url_encode(key)
}

pub fn decode_mac_key_b64(b64: &str) -> Result<[u8; 32], WspError> {
    let normalized = b64
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    let bytes = b64url_decode(&normalized)?;
    if bytes.len() != 32 {
        return Err(WspError::new(
            ErrorCode::Unauthorized,
            format!("invalid frame_mac_key length {}", bytes.len()),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn auth_ok_v1_to_v0(v1: &AuthOkRespV1) -> AuthOkResp {
    AuthOkResp {
        principal_id: v1.principal_id.clone(),
        tenant_id: v1.tenant_id.clone(),
        auth_epoch: v1.auth_epoch,
        tls: v1.tls.clone(),
    }
}

/// Server-side `Capabilities` policy used to intersect client proposals.
pub fn server_v1_policy() -> Capabilities {
    Capabilities::full_v1()
}

pub fn encode_v1_payload<T: serde::Serialize>(
    compact_binary: bool,
    val: &T,
    bin_fn: impl FnOnce(&T) -> Vec<u8>,
) -> (Vec<u8>, u8) {
    if compact_binary {
        (bin_fn(val), FLAG_BINARY_PAYLOAD)
    } else {
        (serde_json::to_vec(val).expect("json serialize"), 0)
    }
}

pub fn encode_v1_payload_res<T: serde::Serialize>(
    compact_binary: bool,
    val: &T,
    bin_fn: impl FnOnce(&T) -> Result<Vec<u8>, WspError>,
) -> Result<(Vec<u8>, u8), WspError> {
    if compact_binary {
        Ok((bin_fn(val)?, FLAG_BINARY_PAYLOAD))
    } else {
        Ok((serde_json::to_vec(val).expect("json serialize"), 0))
    }
}

pub fn decode_v1_payload<T: for<'de> serde::Deserialize<'de>>(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
    bin_fn: impl FnOnce(&[u8]) -> Result<T, WspError>,
) -> Result<T, WspError> {
    if is_bin {
        bin_fn(raw)
    } else {
        parse_bounded_json(raw, limits)
    }
}

pub fn encode_outbound_item_v1(
    codec: &mut CodecStreamState,
    item: &OutboundItem,
    stream_op_id: u64,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    match item {
        OutboundItem::Stream(ev) => codec.encode_stream_event_v1(ev, stream_op_id, mac_ctx),
        OutboundItem::SnapshotChunk(chunk) => {
            if codec.flags.compact_binary_delta {
                codec
                    .send_deltas
                    .seed_from_snapshot(&chunk.resource, &chunk.records);
                let raw = encode_snapshot_chunk(chunk);
                codec.encode_frame(
                    MsgType::SnapshotChunk,
                    stream_op_id,
                    &raw,
                    FLAG_BINARY_PAYLOAD,
                    Vec::new(),
                    mac_ctx,
                )
            } else {
                let raw = serde_json::to_vec(chunk).expect("snapshot chunk json");
                codec.encode_frame(
                    MsgType::SnapshotChunk,
                    stream_op_id,
                    &raw,
                    0,
                    Vec::new(),
                    mac_ctx,
                )
            }
        }
        OutboundItem::RawControl {
            msg_type,
            stream_op_id: op_id,
            payload,
        }
        | OutboundItem::RawInteractive {
            msg_type,
            stream_op_id: op_id,
            payload,
        }
        | OutboundItem::RawBulk {
            msg_type,
            stream_op_id: op_id,
            payload,
        } => {
            let flags = if codec.flags.compact_binary_delta {
                FLAG_BINARY_PAYLOAD
            } else {
                0
            };
            codec.encode_frame(*msg_type, *op_id, payload, flags, Vec::new(), mac_ctx)
        }
    }
}

pub fn encode_error_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    err: &WspError,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let msg = ErrorMsg {
        code: err.code,
        message: err.message.clone(),
    };
    let (raw, flags) = encode_v1_payload(codec.flags.compact_binary_delta, &msg, encode_error);
    codec.encode_frame(MsgType::Error, stream_op_id, &raw, flags, Vec::new(), mac_ctx)
}

pub fn encode_auth_req_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    req: &AuthReqV1,
    extensions: Vec<ExtensionTlv>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload(codec.flags.compact_binary_delta, req, encode_auth_req);
    codec.encode_frame(MsgType::Auth, stream_op_id, &raw, flags, extensions, None)
}

pub fn decode_auth_req_v1(is_bin: bool, raw: &[u8], limits: &Limits) -> Result<AuthReqV1, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_auth_req)
}

pub fn encode_auth_ok_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    resp: &AuthOkRespV1,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload(codec.flags.compact_binary_delta, resp, encode_auth_ok);
    let mut auth_codec = CodecStreamState::new(
        OptimizationFlags {
            compact_binary_delta: codec.flags.compact_binary_delta,
            compression_mode: crate::contract::CompressionMode::None,
            stream_isolation: codec.flags.stream_isolation,
        },
        codec.limits.clone(),
    );
    auth_codec.send_seq = codec.send_seq;
    codec.send_seq = codec.send_seq.saturating_add(1);
    auth_codec.encode_frame(MsgType::AuthOk, stream_op_id, &raw, flags, Vec::new(), None)
}

pub fn decode_auth_ok_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<AuthOkRespV1, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_auth_ok)
}

pub fn decode_subscribe_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<SubscribeReq, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_subscribe)
}

pub fn encode_subscribe_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    req: &SubscribeReq,
    extensions: Vec<ExtensionTlv>,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload(codec.flags.compact_binary_delta, req, encode_subscribe);
    codec.encode_frame(
        MsgType::Subscribe,
        stream_op_id,
        &raw,
        flags,
        extensions,
        mac_ctx,
    )
}

pub fn decode_snapshot_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<SnapshotMsg, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_snapshot)
}

pub fn decode_snapshot_chunk_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<SnapshotChunkMsg, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_snapshot_chunk)
}

pub fn decode_reset_v1(is_bin: bool, raw: &[u8], limits: &Limits) -> Result<ResetMsg, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_reset)
}

pub fn decode_unsubscribe_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<ResourceKind, WspError> {
    if is_bin {
        decode_unsubscribe(raw)
    } else {
        #[derive(serde::Deserialize)]
        struct UnsubJson {
            resource: ResourceKind,
        }
        if let Ok(r) = parse_bounded_json::<ResourceKind>(raw, limits) {
            return Ok(r);
        }
        Ok(parse_bounded_json::<UnsubJson>(raw, limits)?.resource)
    }
}

pub fn encode_unsubscribe_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    resource: &ResourceKind,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = if codec.flags.compact_binary_delta {
        (encode_unsubscribe(resource), FLAG_BINARY_PAYLOAD)
    } else {
        (serde_json::to_vec(resource).expect("unsub json"), 0)
    };
    codec.encode_frame(
        MsgType::Unsubscribe,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn decode_invoke_v1(is_bin: bool, raw: &[u8], limits: &Limits) -> Result<InvokeReq, WspError> {
    if is_bin {
        decode_invoke(raw, limits)
    } else {
        parse_bounded_json(raw, limits)
    }
}

pub fn encode_invoke_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    req: &InvokeReq,
    extensions: Vec<ExtensionTlv>,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload_res(codec.flags.compact_binary_delta, req, |r| {
        encode_invoke(r, &codec.limits)
    })?;
    codec.encode_frame(
        MsgType::Invoke,
        stream_op_id,
        &raw,
        flags,
        extensions,
        mac_ctx,
    )
}

pub fn decode_action_status_query_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<ActionStatusQuery, WspError> {
    if is_bin {
        match decode_action_status(raw, limits)? {
            ActionStatusPayload::Query(q) => Ok(q),
            ActionStatusPayload::Record(_) => Err(WspError::new(
                ErrorCode::InvalidFrame,
                "expected ActionStatusQuery, got ActionRecord",
            )),
        }
    } else {
        parse_bounded_json(raw, limits)
    }
}

pub fn decode_action_record_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<ActionRecord, WspError> {
    if is_bin {
        match decode_action_status(raw, limits)? {
            ActionStatusPayload::Record(r) => Ok(r),
            ActionStatusPayload::Query(_) => Err(WspError::new(
                ErrorCode::InvalidFrame,
                "expected ActionRecord, got ActionStatusQuery",
            )),
        }
    } else {
        parse_bounded_json(raw, limits)
    }
}

pub fn encode_action_status_query_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    q: &ActionStatusQuery,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) =
        encode_v1_payload(codec.flags.compact_binary_delta, q, encode_action_status_query);
    codec.encode_frame(
        MsgType::ActionStatus,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn encode_action_record_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    rec: &ActionRecord,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload_res(codec.flags.compact_binary_delta, rec, |r| {
        encode_action_record(r, &codec.limits)
    })?;
    codec.encode_frame(
        MsgType::ActionStatus,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn decode_ai_context_req_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<AiContextOpReq, WspError> {
    if is_bin {
        match decode_ai_context(raw)? {
            AiContextPayload::Req(r) => Ok(r),
            AiContextPayload::Rev(_) => Err(WspError::new(
                ErrorCode::InvalidFrame,
                "expected AiContextOpReq, got AiContextRevision",
            )),
        }
    } else {
        parse_bounded_json(raw, limits)
    }
}

pub fn decode_ai_context_rev_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<AiContextRevision, WspError> {
    if is_bin {
        match decode_ai_context(raw)? {
            AiContextPayload::Rev(r) => Ok(r),
            AiContextPayload::Req(_) => Err(WspError::new(
                ErrorCode::InvalidFrame,
                "expected AiContextRevision, got AiContextOpReq",
            )),
        }
    } else {
        parse_bounded_json(raw, limits)
    }
}

pub fn encode_ai_context_req_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    req: &AiContextOpReq,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) =
        encode_v1_payload(codec.flags.compact_binary_delta, req, encode_ai_context_req);
    codec.encode_frame(
        MsgType::AiContextOp,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn encode_ai_context_rev_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    rev: &AiContextRevision,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) =
        encode_v1_payload(codec.flags.compact_binary_delta, rev, encode_ai_context_rev);
    codec.encode_frame(
        MsgType::AiContextOp,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn decode_ai_invoke_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<AiInvokeReq, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_ai_invoke)
}

pub fn encode_ai_invoke_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    req: &AiInvokeReq,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload(codec.flags.compact_binary_delta, req, encode_ai_invoke);
    codec.encode_frame(
        MsgType::AiInvoke,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn decode_ai_event_v1(is_bin: bool, raw: &[u8], limits: &Limits) -> Result<AiEvent, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_ai_event)
}

pub fn encode_ai_event_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    ev: &AiEvent,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload(codec.flags.compact_binary_delta, ev, encode_ai_event);
    codec.encode_frame(
        MsgType::AiEvent,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn decode_ai_cancel_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<AiCancelReq, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_ai_cancel)
}

pub fn encode_ai_cancel_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    req: &AiCancelReq,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload(codec.flags.compact_binary_delta, req, encode_ai_cancel);
    codec.encode_frame(
        MsgType::AiCancel,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn decode_cursor_ack_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<CursorAckMsg, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_cursor_ack)
}

pub fn encode_cursor_ack_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    ack: &CursorAckMsg,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload(codec.flags.compact_binary_delta, ack, encode_cursor_ack);
    codec.encode_frame(
        MsgType::CursorAck,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn decode_error_v1(is_bin: bool, raw: &[u8], limits: &Limits) -> Result<ErrorMsg, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_error)
}

pub fn decode_heartbeat_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<HeartbeatMsg, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_heartbeat)
}

pub fn encode_heartbeat_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    hb: &HeartbeatMsg,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload(codec.flags.compact_binary_delta, hb, encode_heartbeat);
    codec.encode_frame(
        MsgType::Heartbeat,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn decode_flow_credit_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<FlowCreditMsg, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_flow_credit)
}

pub fn encode_flow_credit_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    fc: &FlowCreditMsg,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload(codec.flags.compact_binary_delta, fc, encode_flow_credit);
    codec.encode_frame(
        MsgType::FlowCredit,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

pub fn decode_session_resume_v1(
    is_bin: bool,
    raw: &[u8],
    limits: &Limits,
) -> Result<SessionResumeReq, WspError> {
    decode_v1_payload(is_bin, raw, limits, decode_session_resume)
}

pub fn encode_session_resume_v1(
    codec: &mut CodecStreamState,
    stream_op_id: u64,
    req: &SessionResumeReq,
    mac_ctx: Option<&FrameMacContext>,
) -> Result<Vec<u8>, WspError> {
    let (raw, flags) = encode_v1_payload(
        codec.flags.compact_binary_delta,
        req,
        encode_session_resume,
    );
    codec.encode_frame(
        MsgType::SessionResume,
        stream_op_id,
        &raw,
        flags,
        Vec::new(),
        mac_ctx,
    )
}

/// Pure helper to apply an `OptimizationFlags` configuration to `Capabilities`.
pub fn caps_from_opts(opts: OptimizationFlags, auth_mac: bool, fast_resume: bool) -> Capabilities {
    Capabilities::from_flags(opts, auth_mac, fast_resume)
}
