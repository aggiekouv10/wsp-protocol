pub mod binary;
pub mod deflate;
pub mod fast_path;
pub mod varint;

use crate::codec::binary::{
    decode_reset, decode_snapshot, encode_patch_full, encode_reset, encode_snapshot,
    DeltaBaselineCache,
};
use crate::codec::deflate::{
    deflate_frame_compress, deflate_frame_decompress, DeflateStreamDecoder, DeflateStreamEncoder,
};
use crate::contract::{
    parse_bounded_json, CompressionMode, ErrorCode, ExtensionTlv, FrameMacContext, Limits,
    MsgType, OptimizationFlags, PatchMsg, ResetMsg, SnapshotMsg, TrafficClass, WireFrameV1,
    WspError, FLAG_BINARY_PAYLOAD, FLAG_COMPRESSED, FLAG_DELTA_RECORD, FLAG_INTERACTIVE_PRIORITY,
    WIRE_VERSION_V1,
};
use crate::engine::StreamEvent;

/// Per-stream codec state managing `epoch_seq` verification, RFC 1951 compression state,
/// and per-session delta baseline caching for `wsp/1`.
#[derive(Clone)]
pub struct CodecStreamState {
    pub flags: OptimizationFlags,
    pub limits: Limits,
    pub send_seq: u64,
    pub expected_recv_seq: u64,
    pub deflate_enc: DeflateStreamEncoder,
    pub deflate_dec: DeflateStreamDecoder,
    pub send_deltas: DeltaBaselineCache,
    pub recv_deltas: DeltaBaselineCache,
}

impl CodecStreamState {
    pub fn new(flags: OptimizationFlags, limits: Limits) -> Self {
        Self {
            flags,
            limits,
            send_seq: 0,
            expected_recv_seq: 0,
            deflate_enc: DeflateStreamEncoder::new(),
            deflate_dec: DeflateStreamDecoder::new(),
            send_deltas: DeltaBaselineCache::new(),
            recv_deltas: DeltaBaselineCache::new(),
        }
    }

    pub fn reset_stream(&mut self) {
        self.send_seq = 0;
        self.expected_recv_seq = 0;
        self.deflate_enc.reset();
        self.deflate_dec.reset();
    }

    pub fn encode_frame(
        &mut self,
        msg_type: MsgType,
        stream_op_id: u64,
        raw_payload: &[u8],
        extra_flags: u8,
        extensions: Vec<ExtensionTlv>,
        mac_ctx: Option<&FrameMacContext>,
    ) -> Result<Vec<u8>, WspError> {
        if raw_payload.len() > self.limits.max_decoded_bytes {
            return Err(WspError::new(
                ErrorCode::PayloadTooLarge,
                format!(
                    "raw payload {} exceeds max_decoded_bytes {}",
                    raw_payload.len(),
                    self.limits.max_decoded_bytes
                ),
            ));
        }

        let (payload, compressed) = match self.flags.compression_mode {
            CompressionMode::None => (raw_payload.to_vec(), false),
            CompressionMode::DeflateStream => self.deflate_enc.compress_frame(msg_type, raw_payload),
            CompressionMode::DeflateFrame => deflate_frame_compress(msg_type, raw_payload),
        };

        let mut frame_flags = extra_flags;
        if compressed {
            frame_flags |= FLAG_COMPRESSED;
        } else {
            frame_flags &= !FLAG_COMPRESSED;
        }
        if msg_type.traffic_class(raw_payload.len()) != TrafficClass::Bulk {
            frame_flags |= FLAG_INTERACTIVE_PRIORITY;
        }

        let seq = self.send_seq;

        let frame = WireFrameV1 {
            version: WIRE_VERSION_V1,
            msg_type,
            flags: frame_flags,
            stream_op_id,
            epoch_seq: seq,
            extensions,
            payload,
            mac_tag: None,
        };
        let encoded = frame.encode_with_mac(&self.limits, mac_ctx)?;
        self.send_seq = self.send_seq.saturating_add(1);
        Ok(encoded)
    }

    pub fn decode_frame_payload(&mut self, frame: &WireFrameV1) -> Result<Vec<u8>, WspError> {
        if frame.epoch_seq != self.expected_recv_seq {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!(
                    "epoch_seq mismatch: expected {}, got {}",
                    self.expected_recv_seq, frame.epoch_seq
                ),
            ));
        }

        let decoded = if (frame.flags & FLAG_COMPRESSED) != 0 {
            if frame.msg_type == MsgType::Auth {
                return Err(WspError::new(
                    ErrorCode::InvalidFrame,
                    "Auth frame must never be compressed",
                ));
            }
            match self.flags.compression_mode {
                CompressionMode::None => {
                    return Err(WspError::new(
                        ErrorCode::InvalidFrame,
                        "received compressed frame when compression_mode is none",
                    ))
                }
                CompressionMode::DeflateStream => self
                    .deflate_dec
                    .decompress_frame(&frame.payload, self.limits.max_decoded_bytes)?,
                CompressionMode::DeflateFrame => {
                    deflate_frame_decompress(&frame.payload, self.limits.max_decoded_bytes)?
                }
            }
        } else {
            if frame.payload.len() > self.limits.max_decoded_bytes {
                return Err(WspError::new(
                    ErrorCode::PayloadTooLarge,
                    format!(
                        "payload {} exceeds max_decoded_bytes {}",
                        frame.payload.len(),
                        self.limits.max_decoded_bytes
                    ),
                ));
            }
            frame.payload.clone()
        };

        self.expected_recv_seq = self.expected_recv_seq.saturating_add(1);
        Ok(decoded)
    }

    pub fn encode_stream_event_v1(
        &mut self,
        ev: &StreamEvent,
        stream_op_id: u64,
        mac_ctx: Option<&FrameMacContext>,
    ) -> Result<Vec<u8>, WspError> {
        if self.flags.compact_binary_delta {
            match ev {
                StreamEvent::Snapshot(s) => {
                    self.send_deltas.seed_from_snapshot(&s.resource, &s.records);
                    let raw = encode_snapshot(s);
                    self.encode_frame(
                        MsgType::Snapshot,
                        stream_op_id,
                        &raw,
                        FLAG_BINARY_PAYLOAD,
                        Vec::new(),
                        mac_ctx,
                    )
                }
                StreamEvent::Patch(p) => {
                    let (raw, used_delta) = self.send_deltas.encode_patch(p, true)?;
                    let mut flags = FLAG_BINARY_PAYLOAD;
                    if used_delta {
                        flags |= FLAG_DELTA_RECORD;
                    }
                    self.encode_frame(
                        MsgType::Patch,
                        stream_op_id,
                        &raw,
                        flags,
                        Vec::new(),
                        mac_ctx,
                    )
                }
                StreamEvent::Reset(r) => {
                    self.send_deltas.clear();
                    let raw = encode_reset(r);
                    self.encode_frame(
                        MsgType::Reset,
                        stream_op_id,
                        &raw,
                        FLAG_BINARY_PAYLOAD,
                        Vec::new(),
                        mac_ctx,
                    )
                }
            }
        } else {
            let (msg_type, raw) = match ev {
                StreamEvent::Snapshot(s) => (
                    MsgType::Snapshot,
                    serde_json::to_vec(s).expect("snapshot json"),
                ),
                StreamEvent::Patch(p) => (
                    MsgType::Patch,
                    serde_json::to_vec(p).expect("patch json"),
                ),
                StreamEvent::Reset(r) => (
                    MsgType::Reset,
                    serde_json::to_vec(r).expect("reset json"),
                ),
            };
            self.encode_frame(msg_type, stream_op_id, &raw, 0, Vec::new(), mac_ctx)
        }
    }

    pub fn encode_patch_full_binary(
        &mut self,
        patch: &PatchMsg,
        stream_op_id: u64,
        mac_ctx: Option<&FrameMacContext>,
    ) -> Result<Vec<u8>, WspError> {
        let raw = encode_patch_full(patch);
        self.encode_frame(
            MsgType::Patch,
            stream_op_id,
            &raw,
            FLAG_BINARY_PAYLOAD,
            Vec::new(),
            mac_ctx,
        )
    }

    pub fn decode_stream_event_v1(&mut self, frame: &WireFrameV1) -> Result<StreamEvent, WspError> {
        let raw = self.decode_frame_payload(frame)?;
        let is_bin = (frame.flags & FLAG_BINARY_PAYLOAD) != 0;
        match frame.msg_type {
            MsgType::Snapshot => {
                let s: SnapshotMsg = if is_bin {
                    decode_snapshot(&raw)?
                } else {
                    parse_bounded_json(&raw, &self.limits)?
                };
                self.recv_deltas.seed_from_snapshot(&s.resource, &s.records);
                Ok(StreamEvent::Snapshot(s))
            }
            MsgType::Patch => {
                let p: PatchMsg = if is_bin {
                    self.recv_deltas.decode_patch(&raw)?
                } else {
                    parse_bounded_json(&raw, &self.limits)?
                };
                Ok(StreamEvent::Patch(p))
            }
            MsgType::Reset => {
                let r: ResetMsg = if is_bin {
                    decode_reset(&raw)?
                } else {
                    parse_bounded_json(&raw, &self.limits)?
                };
                self.recv_deltas.clear();
                Ok(StreamEvent::Reset(r))
            }
            other => Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!("unexpected stream event msg_type {other:?}"),
            )),
        }
    }
}
