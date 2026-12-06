//! Ultra-fast, fail-closed binary framing for AI / LLM token streaming,
//! idempotent agent tool-call RPCs (gRPC/MCP replacement), and universal
//! multiplexed sockets over **WSP-TP**.
//!
//! All length-prefixed integers use canonical unsigned LEB128 via [`wsp_varint`],
//! rejecting truncated, non-minimal (overlong), and overflowing varints, and
//! enforcing payload size ceilings **before** any heap allocation.

#![forbid(unsafe_code)]

use std::fmt;
use wsp_varint::{VarintError, decode_uleb128, encode_uleb128_vec};

/// Maximum permitted payload size (64 KiB) for AI token deltas, agent RPC
/// bodies, and multiplexed socket records.
pub const MAX_AI_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum permitted UTF-8 byte length for [`AgentRpcFrame::tool_name`].
pub const MAX_TOOL_NAME_BYTES: usize = 256;

/// Magic high nibble (`0xA0`) for [`AiTokenFrame`] tag bytes.
const TAG_MAGIC_AI_TOKEN: u8 = 0xA0;
/// Bit 3 of [`AiTokenFrame`] tag byte indicating a 2-byte big-endian `logprob_q16` follows.
const TAG_FLAG_HAS_LOGPROB: u8 = 1 << 3;

/// Magic high nibble (`0xB0`) for [`AgentRpcFrame`] tag bytes.
const TAG_MAGIC_AGENT_RPC: u8 = 0xB0;
/// Bit 0 of [`AgentRpcFrame`] tag byte indicating a tool-call response.
const TAG_FLAG_RPC_RESPONSE: u8 = 1 << 0;
/// Bit 1 of [`AgentRpcFrame`] tag byte indicating an error response.
const TAG_FLAG_RPC_ERROR: u8 = 1 << 1;

/// Magic high nibble (`0xC0`) for [`SocketRecord`] tag bytes.
const TAG_MAGIC_SOCKET_RECORD: u8 = 0xC0;

/// Fail-closed framing and validation errors for AI token streams, agent RPCs,
/// and universal multiplexed socket records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiStreamError {
    Truncated,
    InvalidTag(u8),
    InvalidFinishReason(u8),
    InvalidLane(u8),
    InvalidUtf8,
    VarintError,
    OversizedPayload { len: usize, max: usize },
}

impl fmt::Display for AiStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("AI stream frame truncated"),
            Self::InvalidTag(tag) => write!(f, "invalid AI stream frame tag: 0x{tag:02x}"),
            Self::InvalidFinishReason(v) => write!(f, "invalid AI finish reason: {v}"),
            Self::InvalidLane(v) => write!(f, "invalid AI scheduling lane: {v}"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in AI stream frame"),
            Self::VarintError => f.write_str("invalid or non-canonical varint in AI stream frame"),
            Self::OversizedPayload { len, max } => {
                write!(f, "AI stream payload of {len}B exceeds max {max}B")
            }
        }
    }
}

impl std::error::Error for AiStreamError {}

/// Priority scheduling lanes for universal WSP-TP AI & agent multiplexing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum AiLane {
    /// Cancel / Safety-Stop / Auth / KeyUpdate.
    CriticalControl = 0,
    /// Live LLM Token Streaming (TTFT + ITL).
    TokenStream = 1,
    /// Idempotent Agent Tool Calls & gRPC-style RPCs.
    AgentRpc = 2,
    /// Embeddings, KV-cache, RAG chunks, files.
    BulkTensor = 3,
}

impl TryFrom<u8> for AiLane {
    type Error = AiStreamError;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::CriticalControl),
            1 => Ok(Self::TokenStream),
            2 => Ok(Self::AgentRpc),
            3 => Ok(Self::BulkTensor),
            other => Err(AiStreamError::InvalidLane(other)),
        }
    }
}

/// Terminal or continuation state for a streamed LLM token frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum FinishReason {
    None = 0,
    Stop = 1,
    Length = 2,
    ToolCall = 3,
    Cancelled = 4,
    Error = 5,
}

impl FinishReason {
    #[inline]
    const fn as_sse_json_literal(self) -> &'static str {
        match self {
            Self::None => "null",
            Self::Stop => "\"stop\"",
            Self::Length => "\"length\"",
            Self::ToolCall => "\"tool_calls\"",
            Self::Cancelled => "\"cancelled\"",
            Self::Error => "\"error\"",
        }
    }
}

impl TryFrom<u8> for FinishReason {
    type Error = AiStreamError;

    #[inline]
    fn try_from(value: u8) -> Result<Self, AiStreamError> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::Stop),
            2 => Ok(Self::Length),
            3 => Ok(Self::ToolCall),
            4 => Ok(Self::Cancelled),
            5 => Ok(Self::Error),
            other => Err(AiStreamError::InvalidFinishReason(other)),
        }
    }
}

#[inline]
fn decode_varint_u64(input: &[u8]) -> Result<(u64, usize), AiStreamError> {
    if input.is_empty() {
        return Err(AiStreamError::Truncated);
    }
    decode_uleb128(input).map_err(|e| match e {
        VarintError::Truncated => AiStreamError::Truncated,
        VarintError::NonMinimal | VarintError::Overflow | VarintError::BufferTooSmall => {
            AiStreamError::VarintError
        }
    })
}

#[inline]
fn decode_varint_u32(input: &[u8]) -> Result<(u32, usize), AiStreamError> {
    let (val, consumed) = decode_varint_u64(input)?;
    let narrowed = u32::try_from(val).map_err(|_| AiStreamError::VarintError)?;
    Ok((narrowed, consumed))
}

#[inline]
fn check_bounded_len(len_u64: u64, max: usize) -> Result<usize, AiStreamError> {
    if len_u64 > max as u64 {
        return Err(AiStreamError::OversizedPayload {
            len: usize::try_from(len_u64).unwrap_or(usize::MAX),
            max,
        });
    }
    Ok(len_u64 as usize)
}

/// Ultra-compact binary AI / LLM token stream frame.
///
/// Wire layout:
/// - Byte `0`: `0xA0 | (has_logprob << 3) | (finish as u8)`
/// - Canonical ULEB128: `stream_id`
/// - Canonical ULEB128: `seq`
/// - Canonical ULEB128: `token_id`
/// - Optional 2-byte big-endian `logprob_q16` (present iff `has_logprob == 1`)
/// - Canonical ULEB128: `delta_utf8.len()`
/// - Raw UTF-8 bytes: `delta_utf8`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiTokenFrame {
    pub stream_id: u32,
    pub seq: u32,
    pub token_id: u32,
    pub logprob_q16: i16,
    pub finish: FinishReason,
    pub delta_utf8: Vec<u8>,
}

impl AiTokenFrame {
    /// Appends the compact binary wire encoding of this token frame into `out`
    /// and returns the exact number of bytes written.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> usize {
        let start = out.len();
        let has_logprob = u8::from(self.logprob_q16 != 0);
        let tag = TAG_MAGIC_AI_TOKEN | (has_logprob << 3) | (self.finish as u8);
        out.push(tag);
        encode_uleb128_vec(u64::from(self.stream_id), out);
        encode_uleb128_vec(u64::from(self.seq), out);
        encode_uleb128_vec(u64::from(self.token_id), out);
        if has_logprob != 0 {
            out.extend_from_slice(&self.logprob_q16.to_be_bytes());
        }
        encode_uleb128_vec(self.delta_utf8.len() as u64, out);
        out.extend_from_slice(&self.delta_utf8);
        out.len() - start
    }

    /// Decodes a single [`AiTokenFrame`] from the front of `input`, returning
    /// `(frame, bytes_consumed)`.
    ///
    /// Strictly validates magic nibble `0xA0`, [`FinishReason`], canonical
    /// ULEB128 varints, `delta_utf8.len() <= MAX_AI_PAYLOAD_BYTES` **before**
    /// allocating, and valid UTF-8.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), AiStreamError> {
        let Some(&tag) = input.first() else {
            return Err(AiStreamError::Truncated);
        };
        if (tag & 0xF0) != TAG_MAGIC_AI_TOKEN {
            return Err(AiStreamError::InvalidTag(tag));
        }
        let has_logprob = (tag & TAG_FLAG_HAS_LOGPROB) != 0;
        let finish = FinishReason::try_from(tag & 0x07)?;

        let mut off = 1usize;
        let (stream_id, n) = decode_varint_u32(&input[off..])?;
        off += n;
        let (seq, n) = decode_varint_u32(&input[off..])?;
        off += n;
        let (token_id, n) = decode_varint_u32(&input[off..])?;
        off += n;

        let logprob_q16 = if has_logprob {
            if input.len() - off < 2 {
                return Err(AiStreamError::Truncated);
            }
            let val = i16::from_be_bytes([input[off], input[off + 1]]);
            off += 2;
            val
        } else {
            0
        };

        let (delta_len_u64, n) = decode_varint_u64(&input[off..])?;
        off += n;
        let delta_len = check_bounded_len(delta_len_u64, MAX_AI_PAYLOAD_BYTES)?;
        if input.len() - off < delta_len {
            return Err(AiStreamError::Truncated);
        }

        let delta_slice = &input[off..off + delta_len];
        if std::str::from_utf8(delta_slice).is_err() {
            return Err(AiStreamError::InvalidUtf8);
        }
        let delta_utf8 = delta_slice.to_vec();
        off += delta_len;

        Ok((
            Self {
                stream_id,
                seq,
                token_id,
                logprob_q16,
                finish,
                delta_utf8,
            },
            off,
        ))
    }

    /// Produces a realistic standard OpenAI/Gemini-style HTTP SSE JSON line
    /// carrying the equivalent chunk fields for wire-efficiency benchmarking.
    pub fn encode_sse_json_equivalent(&self) -> Vec<u8> {
        let text = String::from_utf8_lossy(&self.delta_utf8);
        let mut escaped = String::with_capacity(text.len() + 8);
        for ch in text.chars() {
            match ch {
                '"' => escaped.push_str("\\\""),
                '\\' => escaped.push_str("\\\\"),
                '\n' => escaped.push_str("\\n"),
                '\r' => escaped.push_str("\\r"),
                '\t' => escaped.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = fmt::Write::write_fmt(&mut escaped, format_args!("\\u{:04x}", c as u32));
                }
                c => escaped.push(c),
            }
        }
        format!(
            "data: {{\"id\":\"chatcmpl-wsp\",\"object\":\"chat.completion.chunk\",\"stream\":{},\"seq\":{},\"token_id\":{},\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{}\"}},\"finish_reason\":{}}}]}}\n\n",
            self.stream_id,
            self.seq,
            self.token_id,
            escaped,
            self.finish.as_sse_json_literal(),
        )
        .into_bytes()
    }
}

/// Idempotent agent tool-call / gRPC-replacement binary frame.
///
/// Wire layout:
/// - Byte `0`: `0xB0 | is_response | (is_error << 1)` (bits `2..=3` reserved `0`)
/// - Canonical ULEB128: `op_id`
/// - Canonical ULEB128: `tool_name.len()` (`<= 256`) + UTF-8 bytes
/// - Canonical ULEB128: `payload.len()` (`<= MAX_AI_PAYLOAD_BYTES`) + raw bytes
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRpcFrame {
    pub op_id: u64,
    pub is_response: bool,
    pub is_error: bool,
    pub tool_name: String,
    pub payload: Vec<u8>,
}

impl AgentRpcFrame {
    /// Appends the binary wire encoding of this agent RPC frame into `out` and
    /// returns the exact number of bytes written.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> usize {
        let start = out.len();
        let flags = u8::from(self.is_response) | (u8::from(self.is_error) << 1);
        out.push(TAG_MAGIC_AGENT_RPC | flags);
        encode_uleb128_vec(self.op_id, out);
        let name_bytes = self.tool_name.as_bytes();
        encode_uleb128_vec(name_bytes.len() as u64, out);
        out.extend_from_slice(name_bytes);
        encode_uleb128_vec(self.payload.len() as u64, out);
        out.extend_from_slice(&self.payload);
        out.len() - start
    }

    /// Decodes a single [`AgentRpcFrame`] from the front of `input`, enforcing
    /// `tool_name.len() <= 256` and `payload.len() <= MAX_AI_PAYLOAD_BYTES`
    /// **before** any heap allocation.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), AiStreamError> {
        let Some(&tag) = input.first() else {
            return Err(AiStreamError::Truncated);
        };
        if (tag & 0xFC) != TAG_MAGIC_AGENT_RPC {
            return Err(AiStreamError::InvalidTag(tag));
        }
        let is_response = (tag & TAG_FLAG_RPC_RESPONSE) != 0;
        let is_error = (tag & TAG_FLAG_RPC_ERROR) != 0;

        let mut off = 1usize;
        let (op_id, n) = decode_varint_u64(&input[off..])?;
        off += n;

        let (tool_len_u64, n) = decode_varint_u64(&input[off..])?;
        off += n;
        let tool_len = check_bounded_len(tool_len_u64, MAX_TOOL_NAME_BYTES)?;
        if input.len() - off < tool_len {
            return Err(AiStreamError::Truncated);
        }
        let tool_name = std::str::from_utf8(&input[off..off + tool_len])
            .map_err(|_| AiStreamError::InvalidUtf8)?
            .to_owned();
        off += tool_len;

        let (payload_len_u64, n) = decode_varint_u64(&input[off..])?;
        off += n;
        let payload_len = check_bounded_len(payload_len_u64, MAX_AI_PAYLOAD_BYTES)?;
        if input.len() - off < payload_len {
            return Err(AiStreamError::Truncated);
        }
        let payload = input[off..off + payload_len].to_vec();
        off += payload_len;

        Ok((
            Self {
                op_id,
                is_response,
                is_error,
                tool_name,
                payload,
            },
            off,
        ))
    }
}

/// Universal multiplexed socket record carrying any priority lane and logical
/// channel over a single WSP-TP transport connection.
///
/// Wire layout:
/// - Byte `0`: `0xC0 | (lane as u8)`
/// - Bytes `1..3`: `channel_id: u16` (big-endian)
/// - Canonical ULEB128: `payload.len()` (`<= MAX_AI_PAYLOAD_BYTES`)
/// - Raw bytes: `payload`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketRecord {
    pub lane: AiLane,
    pub channel_id: u16,
    pub payload: Vec<u8>,
}

impl SocketRecord {
    /// Appends the binary wire encoding of this multiplexed socket record into
    /// `out` and returns the exact number of bytes written.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> usize {
        let start = out.len();
        out.push(TAG_MAGIC_SOCKET_RECORD | (self.lane as u8));
        out.extend_from_slice(&self.channel_id.to_be_bytes());
        encode_uleb128_vec(self.payload.len() as u64, out);
        out.extend_from_slice(&self.payload);
        out.len() - start
    }

    /// Decodes a single [`SocketRecord`] from the front of `input`, enforcing
    /// valid [`AiLane`] and `payload.len() <= MAX_AI_PAYLOAD_BYTES` **before**
    /// any heap allocation.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), AiStreamError> {
        let Some(&tag) = input.first() else {
            return Err(AiStreamError::Truncated);
        };
        if (tag & 0xF0) != TAG_MAGIC_SOCKET_RECORD {
            return Err(AiStreamError::InvalidTag(tag));
        }
        let lane = AiLane::try_from(tag & 0x0F)?;
        if input.len() < 3 {
            return Err(AiStreamError::Truncated);
        }
        let channel_id = u16::from_be_bytes([input[1], input[2]]);

        let mut off = 3usize;
        let (payload_len_u64, n) = decode_varint_u64(&input[off..])?;
        off += n;
        let payload_len = check_bounded_len(payload_len_u64, MAX_AI_PAYLOAD_BYTES)?;
        if input.len() - off < payload_len {
            return Err(AiStreamError::Truncated);
        }
        let payload = input[off..off + payload_len].to_vec();
        off += payload_len;

        Ok((
            Self {
                lane,
                channel_id,
                payload,
            },
            off,
        ))
    }
}

/// Benchmarks wire footprint of `num_tokens` realistic English + code LLM
/// tokens encoded as [`AiTokenFrame`] versus standard HTTP/3+SSE JSON chunks.
///
/// Returns `(wsp_bytes, sse_bytes, reduction_pct)`.
pub fn benchmark_ai_token_wire_vs_sse(num_tokens: usize) -> (usize, usize, f64) {
    if num_tokens == 0 {
        return (0, 0, 0.0);
    }

    const SAMPLE_TOKENS: &[(&str, u32)] = &[
        ("The", 791),
        (" post", 1775),
        ("-quantum", 31204),
        (" transport", 6815),
        (" streams", 12194),
        (" tokens", 11460),
        (" with", 449),
        (" minimal", 12056),
        (" wire", 7406),
        (" overhead", 21803),
        (".\n", 627),
        ("pub", 482),
        (" async", 6099),
        (" fn", 1689),
        (" infer", 18312),
        ("(", 7),
        ("ctx", 2309),
        (":", 25),
        (" &", 612),
        ("Session", 10432),
        (")", 8),
        (" ->", 1485),
        (" Result", 3145),
        ("<", 27),
        ("usize", 19022),
        (">", 29),
        (" {\n", 341),
        ("   ", 256),
        (" let", 1095),
        (" mut", 5979),
        (" count", 1797),
        (" =", 284),
        (" 0", 220),
        (";\n", 280),
        ("   ", 256),
        (" while", 1418),
        (" let", 1095),
        (" Some", 4476),
        ("(", 7),
        ("tok", 7094),
        (")", 8),
        (" =", 284),
        (" ctx", 6994),
        (".next", 3022),
        ("()", 368),
        (".await", 18422),
        (" {\n", 341),
        ("       ", 262),
        (" count", 1797),
        (" +=", 6400),
        (" tok", 11220),
        (".len", 3495),
        ("()", 368),
        (";\n", 280),
        ("   ", 256),
        (" }\n", 1423),
        ("   ", 256),
        (" Ok", 8635),
        ("(", 7),
        ("count", 1042),
        (")\n", 756),
        ("}\n", 1363),
        (" and", 323),
        (" the", 279),
    ];

    let mut wsp_buf = Vec::with_capacity(num_tokens * 14);
    let mut sse_bytes = 0usize;

    for i in 0..num_tokens {
        let (text, token_id) = SAMPLE_TOKENS[i % SAMPLE_TOKENS.len()];
        let finish = if i + 1 == num_tokens {
            FinishReason::Stop
        } else {
            FinishReason::None
        };
        let frame = AiTokenFrame {
            stream_id: 1,
            seq: i as u32,
            token_id,
            logprob_q16: 0,
            finish,
            delta_utf8: text.as_bytes().to_vec(),
        };
        frame.encode_into(&mut wsp_buf);
        sse_bytes += frame.encode_sse_json_equivalent().len();
    }

    let wsp_bytes = wsp_buf.len();
    let reduction_pct = if sse_bytes > 0 {
        ((sse_bytes as f64 - wsp_bytes as f64) / (sse_bytes as f64)) * 100.0
    } else {
        0.0
    };
    (wsp_bytes, sse_bytes, reduction_pct)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic SplitMix64 PRNG for zero-dependency adversarial fuzzing.
    struct FuzzRng(u64);

    impl FuzzRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_usize(&mut self, upper: usize) -> usize {
            (self.next_u64() as usize) % upper
        }

        fn fill_bytes(&mut self, buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = (self.next_u64() & 0xFF) as u8;
            }
        }
    }

    #[test]
    fn ai_token_frame_compact_roundtrip_and_9_byte_typical_size() {
        // Typical 4-byte token with small token_id encodes in 9 bytes; BPE 262 encodes in 10 bytes.
        let compact = AiTokenFrame {
            stream_id: 1,
            seq: 42,
            token_id: 99,
            logprob_q16: 0,
            finish: FinishReason::None,
            delta_utf8: b" the".to_vec(),
        };
        let mut buf = Vec::new();
        let written = compact.encode_into(&mut buf);
        assert_eq!(written, 9);
        assert_eq!(buf.len(), 9);
        let (decoded, consumed) = AiTokenFrame::decode(&buf).unwrap();
        assert_eq!(decoded, compact);
        assert_eq!(consumed, 9);

        // With non-zero logprob_q16 and non-None FinishReason + trailing bytes untouched.
        let with_lp = AiTokenFrame {
            stream_id: 12_345,
            seq: 987_654,
            token_id: 128_000,
            logprob_q16: -4321,
            finish: FinishReason::ToolCall,
            delta_utf8: "hello \"world\"\n\t\\🚀".as_bytes().to_vec(),
        };
        let mut buf2 = Vec::new();
        let w2 = with_lp.encode_into(&mut buf2);
        buf2.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let (dec2, c2) = AiTokenFrame::decode(&buf2).unwrap();
        assert_eq!(dec2, with_lp);
        assert_eq!(c2, w2);

        // Verify SSE JSON escaping works cleanly.
        let sse = String::from_utf8(with_lp.encode_sse_json_equivalent()).unwrap();
        assert!(sse.starts_with("data: {\"id\":\"chatcmpl-wsp\""));
        assert!(sse.contains("\\\"world\\\"\\n\\t\\\\"));
        assert!(sse.contains("\"finish_reason\":\"tool_calls\""));
        assert!(sse.ends_with("\n\n"));
    }

    #[test]
    fn ai_token_wire_savings_exceeds_90_percent_vs_sse() {
        let (wsp_bytes, sse_bytes, reduction_pct) = benchmark_ai_token_wire_vs_sse(1_000);
        assert!(wsp_bytes > 0 && sse_bytes > wsp_bytes);
        assert!(
            reduction_pct > 90.0,
            "expected >90% wire savings over SSE JSON, got {reduction_pct:.2}% ({wsp_bytes}B vs {sse_bytes}B)"
        );
        assert_eq!(benchmark_ai_token_wire_vs_sse(0), (0, 0, 0.0));
    }

    #[test]
    fn agent_rpc_frame_roundtrip_and_bounds() {
        let req = AgentRpcFrame {
            op_id: 0x0123_4567_89AB_CDEF,
            is_response: false,
            is_error: false,
            tool_name: "workspace.search_files".to_string(),
            payload: br#"{"query":"ML-KEM-768"}"#.to_vec(),
        };
        let resp_err = AgentRpcFrame {
            op_id: 42,
            is_response: true,
            is_error: true,
            tool_name: "db.query".to_string(),
            payload: b"permission denied".to_vec(),
        };

        let mut wire = Vec::new();
        let n1 = req.encode_into(&mut wire);
        let n2 = resp_err.encode_into(&mut wire);

        let (d1, c1) = AgentRpcFrame::decode(&wire).unwrap();
        assert_eq!(d1, req);
        assert_eq!(c1, n1);

        let (d2, c2) = AgentRpcFrame::decode(&wire[c1..]).unwrap();
        assert_eq!(d2, resp_err);
        assert_eq!(c2, n2);

        // Oversized tool_name (> 256B) fails closed BEFORE allocation!
        let mut bad_tool = vec![TAG_MAGIC_AGENT_RPC, 0x01]; // op_id = 1
        encode_uleb128_vec(257, &mut bad_tool);
        assert_eq!(
            AgentRpcFrame::decode(&bad_tool),
            Err(AiStreamError::OversizedPayload { len: 257, max: 256 })
        );

        // Oversized payload (> 64 KiB) fails closed BEFORE allocation!
        let mut bad_payload = vec![TAG_MAGIC_AGENT_RPC, 0x01, 0x01, b'x'];
        encode_uleb128_vec((MAX_AI_PAYLOAD_BYTES + 1) as u64, &mut bad_payload);
        assert_eq!(
            AgentRpcFrame::decode(&bad_payload),
            Err(AiStreamError::OversizedPayload {
                len: MAX_AI_PAYLOAD_BYTES + 1,
                max: MAX_AI_PAYLOAD_BYTES,
            })
        );

        // Reserved tag bits 2..=3 must fail closed!
        assert_eq!(
            AgentRpcFrame::decode(&[0xB4, 0x01, 0x00, 0x00]),
            Err(AiStreamError::InvalidTag(0xB4))
        );
    }

    #[test]
    fn socket_record_all_lanes_roundtrip_and_fail_closed() {
        for (idx, lane) in [
            AiLane::CriticalControl,
            AiLane::TokenStream,
            AiLane::AgentRpc,
            AiLane::BulkTensor,
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(AiLane::try_from(idx as u8), Ok(lane));
            let rec = SocketRecord {
                lane,
                channel_id: 0x1000 + idx as u16,
                payload: vec![idx as u8; 32],
            };
            let mut wire = Vec::new();
            let written = rec.encode_into(&mut wire);
            let (decoded, consumed) = SocketRecord::decode(&wire).unwrap();
            assert_eq!(decoded, rec);
            assert_eq!(consumed, written);
        }

        // Invalid lanes 4..=15 fail closed!
        for bad_lane in 4u8..=15 {
            assert_eq!(
                AiLane::try_from(bad_lane),
                Err(AiStreamError::InvalidLane(bad_lane))
            );
            assert_eq!(
                SocketRecord::decode(&[0xC0 | bad_lane, 0x00, 0x01, 0x00]),
                Err(AiStreamError::InvalidLane(bad_lane))
            );
        }

        // Oversized payload fails closed BEFORE allocation!
        let mut huge = vec![0xC1, 0x00, 0x07];
        encode_uleb128_vec(u64::MAX, &mut huge);
        assert_eq!(
            SocketRecord::decode(&huge),
            Err(AiStreamError::OversizedPayload {
                len: usize::MAX,
                max: MAX_AI_PAYLOAD_BYTES,
            })
        );
    }

    #[test]
    fn fail_closed_invalid_utf8_overlong_varint_bad_finish_and_u32_overflow() {
        // Invalid FinishReason (6 and 7)
        assert_eq!(
            AiTokenFrame::decode(&[0xA6, 0x01, 0x01, 0x01, 0x00]),
            Err(AiStreamError::InvalidFinishReason(6))
        );
        assert_eq!(
            AiTokenFrame::decode(&[0xAF, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00]),
            Err(AiStreamError::InvalidFinishReason(7))
        );

        // Overlong (non-minimal) varint [0x80, 0x00] must fail closed!
        assert_eq!(
            AiTokenFrame::decode(&[0xA0, 0x80, 0x00, 0x01, 0x01, 0x00]),
            Err(AiStreamError::VarintError)
        );
        assert_eq!(
            AgentRpcFrame::decode(&[0xB0, 0x80, 0x00, 0x00, 0x00]),
            Err(AiStreamError::VarintError)
        );
        assert_eq!(
            SocketRecord::decode(&[0xC0, 0x00, 0x01, 0x80, 0x00]),
            Err(AiStreamError::VarintError)
        );

        // u32 overflow in stream_id (2^32) must fail closed!
        let mut overflow_stream = vec![0xA0];
        encode_uleb128_vec((u32::MAX as u64) + 1, &mut overflow_stream);
        overflow_stream.extend_from_slice(&[0x00, 0x00, 0x00]);
        assert_eq!(
            AiTokenFrame::decode(&overflow_stream),
            Err(AiStreamError::VarintError)
        );

        // Invalid UTF-8 in AiTokenFrame delta_utf8
        assert_eq!(
            AiTokenFrame::decode(&[0xA0, 0x01, 0x01, 0x01, 0x02, 0xFF, 0xFE]),
            Err(AiStreamError::InvalidUtf8)
        );

        // Invalid UTF-8 in AgentRpcFrame tool_name
        assert_eq!(
            AgentRpcFrame::decode(&[0xB0, 0x01, 0x02, 0xFF, 0xFE, 0x00]),
            Err(AiStreamError::InvalidUtf8)
        );

        // Oversized AiTokenFrame delta_utf8 (before allocation)
        let mut huge_tok = vec![0xA0, 0x01, 0x01, 0x01];
        encode_uleb128_vec((MAX_AI_PAYLOAD_BYTES + 1) as u64, &mut huge_tok);
        assert_eq!(
            AiTokenFrame::decode(&huge_tok),
            Err(AiStreamError::OversizedPayload {
                len: MAX_AI_PAYLOAD_BYTES + 1,
                max: MAX_AI_PAYLOAD_BYTES,
            })
        );
    }

    #[test]
    fn adversarial_fuzz_20000_corrupt_inputs_zero_panics() {
        let mut rng = FuzzRng::new(0xA157_EA11_C0DE_BEEF);
        let mut scratch = vec![0u8; 512];

        for i in 0..20_000usize {
            let len = match i % 5 {
                0 => rng.next_usize(16),
                1 => rng.next_usize(64),
                2 => rng.next_usize(256),
                3 => rng.next_usize(512),
                _ => 0,
            };
            let slice = &mut scratch[..len];
            rng.fill_bytes(slice);

            // Force valid magic nibbles on half the iterations to exercise deep parsing paths.
            if len > 0 && (i & 1) == 0 {
                let magic = match (i >> 1) % 3 {
                    0 => TAG_MAGIC_AI_TOKEN,
                    1 => TAG_MAGIC_AGENT_RPC,
                    _ => TAG_MAGIC_SOCKET_RECORD,
                };
                slice[0] = magic | (slice[0] & 0x0F);
            }

            if let Ok((tok, consumed)) = AiTokenFrame::decode(slice) {
                assert!(consumed <= slice.len());
                assert!(tok.delta_utf8.len() <= MAX_AI_PAYLOAD_BYTES);
                assert!(std::str::from_utf8(&tok.delta_utf8).is_ok());
                let mut re = Vec::new();
                tok.encode_into(&mut re);
                let (tok2, c2) = AiTokenFrame::decode(&re).unwrap();
                assert_eq!(tok2, tok);
                assert_eq!(c2, re.len());
            }

            if let Ok((rpc, consumed)) = AgentRpcFrame::decode(slice) {
                assert!(consumed <= slice.len());
                assert!(rpc.tool_name.len() <= MAX_TOOL_NAME_BYTES);
                assert!(rpc.payload.len() <= MAX_AI_PAYLOAD_BYTES);
                let mut re = Vec::new();
                rpc.encode_into(&mut re);
                let (rpc2, c2) = AgentRpcFrame::decode(&re).unwrap();
                assert_eq!(rpc2, rpc);
                assert_eq!(c2, re.len());
            }

            if let Ok((rec, consumed)) = SocketRecord::decode(slice) {
                assert!(consumed <= slice.len());
                assert!(rec.payload.len() <= MAX_AI_PAYLOAD_BYTES);
                let mut re = Vec::new();
                rec.encode_into(&mut re);
                let (rec2, c2) = SocketRecord::decode(&re).unwrap();
                assert_eq!(rec2, rec);
                assert_eq!(c2, re.len());
            }
        }
    }
}
