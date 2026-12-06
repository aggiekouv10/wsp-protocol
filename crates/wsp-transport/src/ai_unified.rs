//! Breakthrough 17 — **`UnifiedAgentMux`** (`#![forbid(unsafe_code)]`):
//! Single-Connection Multi-Agent Coalesced Token Streaming, Compact Binary MCP
//! Tool-Call Framing, and Strict 4-Lane Zero-HoL Preemptive Multiplexing.
//!
//! This module implements three production-grade, fail-closed engines in pure
//! safe Rust with zero additional dependencies:
//!
//! 1. **Zero-Copy Coalesced Token Batcher ([`AiTokenBatch`], [`CoalescedTokenItem`])**:
//!    Amortizes wire headers across up to [`MAX_BATCH_TOKENS`] (`64`) LLM tokens
//!    per batch with canonical ULEB128 fields, a zero-reallocation
//!    [`AiTokenBatch::encode_into_scratch`] hot path (>10M tokens/sec), and an
//!    MDL-optimal [`AiTokenBatch::encode_mdl`] mode that automatically engages
//!    [`LzRansSuperCodec`] strictly when smaller than raw packing.
//!
//! 2. **Compact Binary MCP / Agent Tool-Call Codec ([`AgentToolOpcode`],
//!    [`BinaryAgentToolCall`], [`BinaryToolResult`])**:
//!    Replaces verbose JSON-RPC 2.0 MCP tool-call envelopes with 1-byte static
//!    opcodes for 16 real AI IDE & agent-swarm tools plus MDL-gated
//!    [`LzRansSuperCodec`] argument/result compression (70–90% wire reduction on
//!    structured JSON payloads, 0B compression expansion on tiny payloads).
//!
//! 3. **Strict 4-Lane Preemptive Multi-Agent Multiplexer ([`UnifiedAgentMux`],
//!    [`MuxLane`], [`MuxFrame`], [`UnifiedMuxStats`])**:
//!    Enforces strict preemption `Lane 0 (CriticalControl) > Lane 1
//!    (InteractiveFimToken) > Lane 2 (AgentToolRpc) > Lane 3 (BulkContextTensor)`,
//!    automatically slices bulk context uploads into `1,024 B` non-blocking
//!    quanta, performs $O(n)$ Lane-1 stale-token purging on Lane-0
//!    [`CancelEpochFrame`] injection, and schedules concurrent subagents in
//!    Lane 2 via Deficit-Weighted Round-Robin (DRR) with Jain Fairness Index
//!    $\mathrm{JFI} > 0.99$.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use wsp_varint::{decode_uleb128, encode_uleb128_vec};

use crate::frontier::FrontierError;
use crate::hyper_frontier::{LzRansSuperCodec, LzRansSuperCodecScratch};
use crate::ide_frontier::{
    CancelEpochFrame, CANCEL_EPOCH_FLAG_PREEMPT_LANE0, CANCEL_EPOCH_WIRE_LEN,
};

// ============================================================================
// Shared Constants & Canonical ULEB128 Helpers
// ============================================================================

/// 2-byte wire magic prefix for [`AiTokenBatch`] (`"TB"`).
pub const TOKEN_BATCH_MAGIC: [u8; 2] = *b"TB";

/// Maximum number of coalesced tokens permitted in a single [`AiTokenBatch`].
pub const MAX_BATCH_TOKENS: usize = 64;

/// [`AiTokenBatch`] header flag indicating the packed token body is compressed
/// via [`LzRansSuperCodec`].
const TOKEN_BATCH_FLAG_COMPRESSED: u8 = 0x01;

/// 2-byte wire magic prefix for [`BinaryAgentToolCall`] (`"TC"`).
pub const TOOL_CALL_MAGIC: [u8; 2] = *b"TC";

/// 2-byte wire magic prefix for [`BinaryToolResult`] (`"TR"`).
pub const TOOL_RESULT_MAGIC: [u8; 2] = *b"TR";

/// Maximum permitted UTF-8 byte length for [`BinaryAgentToolCall::custom_name`].
pub const MAX_CUSTOM_TOOL_NAME_BYTES: usize = 256;

/// [`BinaryAgentToolCall`] tag bit indicating a custom tool name string follows.
const TOOL_CALL_FLAG_CUSTOM_NAME: u8 = 1 << 4;
/// [`BinaryAgentToolCall`] tag bit indicating `args_payload` is compressed via
/// [`LzRansSuperCodec`].
const TOOL_CALL_FLAG_COMPRESSED: u8 = 1 << 5;
/// Reserved upper bits in [`BinaryAgentToolCall`] tag byte (must be zero).
const TOOL_CALL_RESERVED_MASK: u8 = 0xC0;

/// [`BinaryToolResult`] flag bit indicating `ok == true`.
const TOOL_RESULT_FLAG_OK: u8 = 1 << 0;
/// [`BinaryToolResult`] flag bit indicating `result_payload` is compressed via
/// [`LzRansSuperCodec`].
const TOOL_RESULT_FLAG_COMPRESSED: u8 = 1 << 1;
/// Reserved upper bits in [`BinaryToolResult`] flags byte (must be zero).
const TOOL_RESULT_RESERVED_MASK: u8 = !(TOOL_RESULT_FLAG_OK | TOOL_RESULT_FLAG_COMPRESSED);

/// Default anti-HoL slicing quantum for Lane-3 bulk context tensors (1,024 B).
pub const DEFAULT_BULK_QUANTUM_BYTES: usize = 1024;

#[inline]
fn decode_varint_u64(input: &[u8]) -> Result<(u64, usize), FrontierError> {
    if input.is_empty() {
        return Err(FrontierError::CorruptInput);
    }
    decode_uleb128(input).map_err(|_| FrontierError::CorruptInput)
}

#[inline]
fn decode_varint_u32(input: &[u8]) -> Result<(u32, usize), FrontierError> {
    let (v, n) = decode_varint_u64(input)?;
    let narrowed = u32::try_from(v).map_err(|_| FrontierError::CorruptInput)?;
    Ok((narrowed, n))
}

#[inline]
fn decode_varint_u16(input: &[u8]) -> Result<(u16, usize), FrontierError> {
    let (v, n) = decode_varint_u64(input)?;
    let narrowed = u16::try_from(v).map_err(|_| FrontierError::CorruptInput)?;
    Ok((narrowed, n))
}

#[inline]
fn decode_varint_usize(input: &[u8]) -> Result<(usize, usize), FrontierError> {
    let (v, n) = decode_varint_u64(input)?;
    let narrowed = usize::try_from(v).map_err(|_| FrontierError::CorruptInput)?;
    Ok((narrowed, n))
}

#[inline]
const fn decimal_len_u64(mut n: u64) -> usize {
    let mut len = 1usize;
    while n >= 10 {
        n /= 10;
        len += 1;
    }
    len
}

// ============================================================================
// Engine 1: Zero-Copy Coalesced Token Batcher
// ============================================================================

/// Single coalesced LLM token delta carried inside an [`AiTokenBatch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescedTokenItem {
    pub token_id: u32,
    pub text: String,
    pub finish: u8,
}

/// Coalesced multi-token binary frame sharing a single stream/agent header.
///
/// Wire layout:
/// - `[b"TB"]` (2 bytes)
/// - `[flags: u8]` (`bit 0` = compressed via [`LzRansSuperCodec`], bits `1..=7` reserved `0`)
/// - `[stream_id: uleb128]`
/// - `[agent_id: uleb128]`
/// - `[base_seq: uleb128]`
/// - `[count: u8]` (`<= MAX_BATCH_TOKENS`)
/// - Packed body (raw or [`LzRansSuperCodec`] compressed): `count` entries of
///   `[finish: u8][token_id: uleb128][text_len: uleb128][utf8_bytes]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiTokenBatch {
    pub stream_id: u32,
    pub agent_id: u16,
    pub base_seq: u32,
    pub compressed: bool,
    pub tokens: Vec<CoalescedTokenItem>,
}

impl AiTokenBatch {
    /// Total UTF-8 text byte length across all tokens in this batch.
    #[inline]
    pub fn total_text_bytes(&self) -> usize {
        self.tokens.iter().map(|t| t.text.len()).sum()
    }

    #[inline]
    fn write_header(&self, flags: u8, out: &mut Vec<u8>) {
        out.extend_from_slice(&TOKEN_BATCH_MAGIC);
        out.push(flags);
        encode_uleb128_vec(u64::from(self.stream_id), out);
        encode_uleb128_vec(u64::from(self.agent_id), out);
        encode_uleb128_vec(u64::from(self.base_seq), out);
        out.push(self.tokens.len() as u8);
    }

    #[inline]
    fn pack_tokens_into(&self, out: &mut Vec<u8>) {
        for tok in &self.tokens {
            out.push(tok.finish);
            encode_uleb128_vec(u64::from(tok.token_id), out);
            encode_uleb128_vec(tok.text.len() as u64, out);
            out.extend_from_slice(tok.text.as_bytes());
        }
    }

    /// Encode this batch into a newly allocated wire buffer.
    ///
    /// Honors `self.compressed`: when `false`, emits raw packed tokens; when
    /// `true`, compresses the packed token body with [`LzRansSuperCodec`].
    /// Fails with [`FrontierError::InvalidParams`] if `tokens.len() > MAX_BATCH_TOKENS`.
    pub fn encode(&self) -> Result<Vec<u8>, FrontierError> {
        let est = 16 + self.tokens.len() * 6 + self.total_text_bytes();
        let mut out = Vec::with_capacity(est);
        self.encode_into_scratch(&mut out)?;
        Ok(out)
    }

    /// Zero-reallocation hot-path encoder for high-throughput single-connection
    /// token streaming.
    ///
    /// Clears `out` while preserving its existing heap capacity, writes the
    /// complete wire frame directly into `out`, and returns the exact byte
    /// length written. When `self.compressed == false` and `out.capacity()` is
    /// already sufficient, this performs **zero heap allocations**.
    pub fn encode_into_scratch(&self, out: &mut Vec<u8>) -> Result<usize, FrontierError> {
        if !self.compressed {
            if self.tokens.len() > MAX_BATCH_TOKENS {
                return Err(FrontierError::InvalidParams);
            }
            out.clear();
            let est = 16 + self.tokens.len() * 4 + self.total_text_bytes();
            if out.capacity() < est {
                out.reserve(est - out.capacity());
            }
            self.write_header(0, out);
            self.pack_tokens_into(out);
            return Ok(out.len());
        }
        let mut raw_body_scratch = Vec::new();
        let mut codec_scratch = LzRansSuperCodecScratch::new();
        self.encode_into_scratch_with_codec(out, &mut raw_body_scratch, &mut codec_scratch)
    }

    /// Scratch-reusing variant of [`Self::encode_into_scratch`] that also
    /// reuses `raw_body_scratch` and `codec_scratch` when `self.compressed == true`.
    pub fn encode_into_scratch_with_codec(
        &self,
        out: &mut Vec<u8>,
        raw_body_scratch: &mut Vec<u8>,
        codec_scratch: &mut LzRansSuperCodecScratch,
    ) -> Result<usize, FrontierError> {
        if self.tokens.len() > MAX_BATCH_TOKENS {
            return Err(FrontierError::InvalidParams);
        }
        out.clear();

        if !self.compressed {
            let est = 16 + self.tokens.len() * 4 + self.total_text_bytes();
            if out.capacity() < est {
                out.reserve(est - out.capacity());
            }
            self.write_header(0, out);
            self.pack_tokens_into(out);
            return Ok(out.len());
        }

        let est_body = self.tokens.len() * 4 + self.total_text_bytes();
        raw_body_scratch.clear();
        if raw_body_scratch.capacity() < est_body {
            raw_body_scratch.reserve(est_body - raw_body_scratch.capacity());
        }
        self.pack_tokens_into(raw_body_scratch);
        let compressed = LzRansSuperCodec::encode_with_scratch(raw_body_scratch, codec_scratch);
        let est_out = 16 + compressed.wire.len();
        if out.capacity() < est_out {
            out.reserve(est_out - out.capacity());
        }
        self.write_header(TOKEN_BATCH_FLAG_COMPRESSED, out);
        out.extend_from_slice(&compressed.wire);
        Ok(out.len())
    }

    /// Minimum Description Length (MDL) encoder: automatically compresses the
    /// packed token body with [`LzRansSuperCodec`] **if and only if** the
    /// compressed body is strictly smaller than the raw packed token body.
    ///
    /// Guarantees zero wire expansion on small or high-entropy batches while
    /// achieving maximal shrinkage on larger structured/code batches.
    pub fn encode_mdl(&self) -> Result<Vec<u8>, FrontierError> {
        let mut out = Vec::with_capacity(16 + self.tokens.len() * 4 + self.total_text_bytes());
        let mut raw_body_scratch = Vec::new();
        let mut codec_scratch = LzRansSuperCodecScratch::new();
        self.encode_mdl_into_scratch(&mut out, &mut raw_body_scratch, &mut codec_scratch)?;
        Ok(out)
    }

    /// Zero-reallocation MDL encoder reusing `out`, `raw_body_scratch`, and
    /// `codec_scratch` across consecutive batches.
    pub fn encode_mdl_into_scratch(
        &self,
        out: &mut Vec<u8>,
        raw_body_scratch: &mut Vec<u8>,
        codec_scratch: &mut LzRansSuperCodecScratch,
    ) -> Result<usize, FrontierError> {
        if self.tokens.len() > MAX_BATCH_TOKENS {
            return Err(FrontierError::InvalidParams);
        }

        let est_body = self.tokens.len() * 4 + self.total_text_bytes();
        raw_body_scratch.clear();
        if raw_body_scratch.capacity() < est_body {
            raw_body_scratch.reserve(est_body - raw_body_scratch.capacity());
        }
        self.pack_tokens_into(raw_body_scratch);

        let compressed_opt = if !raw_body_scratch.is_empty() {
            let res = LzRansSuperCodec::encode_with_scratch(raw_body_scratch, codec_scratch);
            if res.wire.len() < raw_body_scratch.len() {
                Some(res.wire)
            } else {
                None
            }
        } else {
            None
        };

        let (flags, body): (u8, &[u8]) = match compressed_opt.as_deref() {
            Some(cwire) => (TOKEN_BATCH_FLAG_COMPRESSED, cwire),
            None => (0, raw_body_scratch.as_slice()),
        };

        out.clear();
        let est_out = 16 + body.len();
        if out.capacity() < est_out {
            out.reserve(est_out - out.capacity());
        }
        self.write_header(flags, out);
        out.extend_from_slice(body);
        Ok(out.len())
    }

    /// Strictly fail-closed decoder for [`AiTokenBatch`] wire frames.
    ///
    /// Validates magic `"TB"`, reserved flag bits, canonical ULEB128 headers,
    /// token count (`<= max_tokens` and `<= MAX_BATCH_TOKENS`) **before**
    /// allocation, cumulative text byte ceiling (`<= max_bytes`) **before**
    /// allocation, strict UTF-8, and exact trailing-byte consumption.
    pub fn decode(wire: &[u8], max_tokens: usize, max_bytes: usize) -> Result<Self, FrontierError> {
        if wire.len() < 3 || wire[0..2] != TOKEN_BATCH_MAGIC {
            return Err(FrontierError::CorruptInput);
        }

        let flags = wire[2];
        if (flags & !TOKEN_BATCH_FLAG_COMPRESSED) != 0 {
            return Err(FrontierError::CorruptInput);
        }
        let compressed = (flags & TOKEN_BATCH_FLAG_COMPRESSED) != 0;

        let mut cursor = 3usize;
        let (stream_id, n) = decode_varint_u32(&wire[cursor..])?;
        cursor += n;
        let (agent_id, n) = decode_varint_u16(&wire[cursor..])?;
        cursor += n;
        let (base_seq, n) = decode_varint_u32(&wire[cursor..])?;
        cursor += n;

        let Some(&count_u8) = wire.get(cursor) else {
            return Err(FrontierError::CorruptInput);
        };
        cursor += 1;
        let count = count_u8 as usize;

        if count > max_tokens {
            return Err(FrontierError::BufferTooSmall);
        }
        if count > MAX_BATCH_TOKENS {
            return Err(FrontierError::CorruptInput);
        }

        let body_wire = &wire[cursor..];
        let owned_body: Vec<u8>;
        let body: &[u8] = if compressed {
            // Maximum unpacked overhead per token: 1B finish + 5B token_id + 5B text_len = 11B.
            let max_unpacked = max_bytes.saturating_add(count.saturating_mul(11));
            owned_body = LzRansSuperCodec::decode(body_wire, max_unpacked)?;
            &owned_body
        } else {
            body_wire
        };

        // Each packed token needs at least 3 bytes: [finish: 1B][token_id >= 1B][text_len >= 1B].
        if body.len() < count.saturating_mul(3) {
            return Err(FrontierError::CorruptInput);
        }

        let mut tokens = Vec::with_capacity(count);
        let mut pos = 0usize;
        let mut total_text_bytes = 0usize;

        for _ in 0..count {
            let Some(&finish) = body.get(pos) else {
                return Err(FrontierError::CorruptInput);
            };
            pos += 1;

            let (token_id, n) = decode_varint_u32(&body[pos..])?;
            pos += n;

            let (text_len, n) = decode_varint_usize(&body[pos..])?;
            pos += n;

            let next_total = total_text_bytes
                .checked_add(text_len)
                .ok_or(FrontierError::BufferTooSmall)?;
            if next_total > max_bytes {
                return Err(FrontierError::BufferTooSmall);
            }

            let text_end = pos.checked_add(text_len).ok_or(FrontierError::CorruptInput)?;
            if text_end > body.len() {
                return Err(FrontierError::CorruptInput);
            }

            let text_str =
                std::str::from_utf8(&body[pos..text_end]).map_err(|_| FrontierError::CorruptInput)?;
            tokens.push(CoalescedTokenItem {
                token_id,
                text: text_str.to_owned(),
                finish,
            });
            pos = text_end;
            total_text_bytes = next_total;
        }

        if pos != body.len() {
            return Err(FrontierError::CorruptInput);
        }

        Ok(Self {
            stream_id,
            agent_id,
            base_seq,
            compressed,
            tokens,
        })
    }
}

// ============================================================================
// Engine 2: Compact Binary MCP / Agent Tool-Call Codec
// ============================================================================

/// 16 compact 1-byte opcodes covering real AI IDE & multi-agent swarm tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum AgentToolOpcode {
    ReadFile = 0,
    EditFile = 1,
    WriteFile = 2,
    RunCommand = 3,
    GrepSearch = 4,
    ListDir = 5,
    WebSearch = 6,
    BrowserAction = 7,
    SqlQuery = 8,
    HttpFetch = 9,
    VectorSearch = 10,
    GitOp = 11,
    TestRun = 12,
    LspDiag = 13,
    SubagentSpawn = 14,
    Custom = 15,
}

impl AgentToolOpcode {
    /// Canonical MCP tool name associated with this static opcode.
    #[inline]
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::ReadFile => "read_file",
            Self::EditFile => "edit_file",
            Self::WriteFile => "write_file",
            Self::RunCommand => "run_command",
            Self::GrepSearch => "grep_search",
            Self::ListDir => "list_dir",
            Self::WebSearch => "web_search",
            Self::BrowserAction => "browser_action",
            Self::SqlQuery => "sql_query",
            Self::HttpFetch => "http_fetch",
            Self::VectorSearch => "vector_search",
            Self::GitOp => "git_op",
            Self::TestRun => "test_run",
            Self::LspDiag => "lsp_diag",
            Self::SubagentSpawn => "subagent_spawn",
            Self::Custom => "custom",
        }
    }
}

impl TryFrom<u8> for AgentToolOpcode {
    type Error = FrontierError;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::ReadFile),
            1 => Ok(Self::EditFile),
            2 => Ok(Self::WriteFile),
            3 => Ok(Self::RunCommand),
            4 => Ok(Self::GrepSearch),
            5 => Ok(Self::ListDir),
            6 => Ok(Self::WebSearch),
            7 => Ok(Self::BrowserAction),
            8 => Ok(Self::SqlQuery),
            9 => Ok(Self::HttpFetch),
            10 => Ok(Self::VectorSearch),
            11 => Ok(Self::GitOp),
            12 => Ok(Self::TestRun),
            13 => Ok(Self::LspDiag),
            14 => Ok(Self::SubagentSpawn),
            15 => Ok(Self::Custom),
            _ => Err(FrontierError::CorruptInput),
        }
    }
}

/// Compact binary MCP / agent tool-call request frame.
///
/// Wire layout:
/// - `[b"TC"]` (2 bytes)
/// - `[flags_and_op: u8]`:
///   - `bits 0..=3`: [`AgentToolOpcode`] (`0..=15`)
///   - `bit 4`: `has_custom_name`
///   - `bit 5`: `args_compressed` (MDL-gated [`LzRansSuperCodec`]; `0` = raw with 0B expansion)
///   - `bits 6..=7`: reserved `0`
/// - `[op_id: uleb128]`
/// - `[agent_id: uleb128]`
/// - Optional (iff `has_custom_name`): `[name_len: uleb128][utf8_name]`
/// - `[args_wire_len: uleb128][args_wire_bytes]`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryAgentToolCall {
    pub op_id: u64,
    pub agent_id: u16,
    pub opcode: AgentToolOpcode,
    pub custom_name: Option<String>,
    pub args_payload: Vec<u8>,
}

impl BinaryAgentToolCall {
    /// Encode this tool call into its compact binary wire representation.
    ///
    /// Applies [`LzRansSuperCodec::encode`] to `args_payload` under MDL:
    /// emits compressed bytes strictly when smaller than raw `args_payload`,
    /// otherwise emits raw bytes with **0B compression expansion**.
    pub fn encode(&self) -> Result<Vec<u8>, FrontierError> {
        if let Some(ref name) = self.custom_name {
            if name.len() > MAX_CUSTOM_TOOL_NAME_BYTES {
                return Err(FrontierError::InvalidParams);
            }
        }

        let compressed_opt = if !self.args_payload.is_empty() {
            let res = LzRansSuperCodec::encode(&self.args_payload);
            if res.wire.len() < self.args_payload.len() {
                Some(res.wire)
            } else {
                None
            }
        } else {
            None
        };

        let mut tag = self.opcode as u8;
        if self.custom_name.is_some() {
            tag |= TOOL_CALL_FLAG_CUSTOM_NAME;
        }
        let args_wire: &[u8] = match compressed_opt.as_deref() {
            Some(cwire) => {
                tag |= TOOL_CALL_FLAG_COMPRESSED;
                cwire
            }
            None => &self.args_payload,
        };

        let name_len = self.custom_name.as_ref().map_or(0, String::len);
        let mut out = Vec::with_capacity(16 + name_len + args_wire.len());
        out.extend_from_slice(&TOOL_CALL_MAGIC);
        out.push(tag);
        encode_uleb128_vec(self.op_id, &mut out);
        encode_uleb128_vec(u64::from(self.agent_id), &mut out);
        if let Some(ref name) = self.custom_name {
            encode_uleb128_vec(name.len() as u64, &mut out);
            out.extend_from_slice(name.as_bytes());
        }
        encode_uleb128_vec(args_wire.len() as u64, &mut out);
        out.extend_from_slice(args_wire);
        Ok(out)
    }

    /// Strictly fail-closed decoder for [`BinaryAgentToolCall`].
    ///
    /// Enforces `"TC"` magic, zero reserved bits, valid [`AgentToolOpcode`],
    /// `custom_name.len() <= MAX_CUSTOM_TOOL_NAME_BYTES`, `args_payload.len()
    /// <= max_args` **before** allocation, strict UTF-8 for `custom_name`, and
    /// exact trailing-byte check.
    pub fn decode(wire: &[u8], max_args: usize) -> Result<Self, FrontierError> {
        if wire.len() < 3 || wire[0..2] != TOOL_CALL_MAGIC {
            return Err(FrontierError::CorruptInput);
        }

        let tag = wire[2];
        if (tag & TOOL_CALL_RESERVED_MASK) != 0 {
            return Err(FrontierError::CorruptInput);
        }
        let opcode = AgentToolOpcode::try_from(tag & 0x0F)?;
        let has_custom_name = (tag & TOOL_CALL_FLAG_CUSTOM_NAME) != 0;
        let args_compressed = (tag & TOOL_CALL_FLAG_COMPRESSED) != 0;

        let mut cursor = 3usize;
        let (op_id, n) = decode_varint_u64(&wire[cursor..])?;
        cursor += n;
        let (agent_id, n) = decode_varint_u16(&wire[cursor..])?;
        cursor += n;

        let custom_name = if has_custom_name {
            let (name_len, n) = decode_varint_usize(&wire[cursor..])?;
            cursor += n;
            if name_len > MAX_CUSTOM_TOOL_NAME_BYTES {
                return Err(FrontierError::BufferTooSmall);
            }
            let name_end = cursor.checked_add(name_len).ok_or(FrontierError::CorruptInput)?;
            if name_end > wire.len() {
                return Err(FrontierError::CorruptInput);
            }
            let s = std::str::from_utf8(&wire[cursor..name_end])
                .map_err(|_| FrontierError::CorruptInput)?
                .to_owned();
            cursor = name_end;
            Some(s)
        } else {
            None
        };

        let (args_wire_len, n) = decode_varint_usize(&wire[cursor..])?;
        cursor += n;
        let args_end = cursor
            .checked_add(args_wire_len)
            .ok_or(FrontierError::CorruptInput)?;
        if args_end != wire.len() {
            return Err(FrontierError::CorruptInput);
        }
        let args_wire = &wire[cursor..args_end];

        let args_payload = if args_compressed {
            LzRansSuperCodec::decode(args_wire, max_args)?
        } else {
            if args_wire.len() > max_args {
                return Err(FrontierError::BufferTooSmall);
            }
            args_wire.to_vec()
        };

        Ok(Self {
            op_id,
            agent_id,
            opcode,
            custom_name,
            args_payload,
        })
    }

    /// Exact byte length of the equivalent standard MCP JSON-RPC 2.0
    /// `tools/call` envelope:
    ///
    /// `{"jsonrpc":"2.0","id":<op_id>,"method":"tools/call","params":{"agent_id":<agent_id>,"name":"<tool_name>","arguments":<args>}}`
    pub fn json_rpc_mcp_equivalent_len(&self) -> usize {
        // Fixed JSON-RPC 2.0 MCP envelope syntax:
        // `{"jsonrpc":"2.0","id":` (22)
        // `,"method":"tools/call","params":{"agent_id":` (44)
        // `,"name":"` (9)
        // `","arguments":` (14)
        // `}}` (2)
        // Sum = 91 bytes.
        const FIXED_MCP_OVERHEAD: usize = 91;
        let name_len = self
            .custom_name
            .as_deref()
            .unwrap_or_else(|| self.opcode.canonical_name())
            .len();
        FIXED_MCP_OVERHEAD
            + decimal_len_u64(self.op_id)
            + decimal_len_u64(u64::from(self.agent_id))
            + name_len
            + self.args_payload.len()
    }
}

/// Compact binary MCP / agent tool-call result frame.
///
/// Wire layout:
/// - `[b"TR"]` (2 bytes)
/// - `[flags: u8]` (`bit 0` = `ok`, `bit 1` = `result_compressed`, bits `2..=7` reserved `0`)
/// - `[op_id: uleb128]`
/// - `[agent_id: uleb128]`
/// - `[latency_us: uleb128]`
/// - `[result_wire_len: uleb128][result_wire_bytes]`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryToolResult {
    pub op_id: u64,
    pub agent_id: u16,
    pub ok: bool,
    pub latency_us: u32,
    pub result_payload: Vec<u8>,
}

impl BinaryToolResult {
    /// Encode this tool result into its compact binary wire representation,
    /// applying MDL-gated [`LzRansSuperCodec`] compression to `result_payload`
    /// with 0B expansion on tiny payloads.
    pub fn encode(&self) -> Result<Vec<u8>, FrontierError> {
        let compressed_opt = if !self.result_payload.is_empty() {
            let res = LzRansSuperCodec::encode(&self.result_payload);
            if res.wire.len() < self.result_payload.len() {
                Some(res.wire)
            } else {
                None
            }
        } else {
            None
        };

        let mut flags = u8::from(self.ok);
        let result_wire: &[u8] = match compressed_opt.as_deref() {
            Some(cwire) => {
                flags |= TOOL_RESULT_FLAG_COMPRESSED;
                cwire
            }
            None => &self.result_payload,
        };

        let mut out = Vec::with_capacity(20 + result_wire.len());
        out.extend_from_slice(&TOOL_RESULT_MAGIC);
        out.push(flags);
        encode_uleb128_vec(self.op_id, &mut out);
        encode_uleb128_vec(u64::from(self.agent_id), &mut out);
        encode_uleb128_vec(u64::from(self.latency_us), &mut out);
        encode_uleb128_vec(result_wire.len() as u64, &mut out);
        out.extend_from_slice(result_wire);
        Ok(out)
    }

    /// Strictly fail-closed decoder for [`BinaryToolResult`].
    ///
    /// Enforces `"TR"` magic, zero reserved flag bits, canonical ULEB128
    /// fields, `result_payload.len() <= max_bytes` **before** allocation, and
    /// exact trailing-byte consumption.
    pub fn decode(wire: &[u8], max_bytes: usize) -> Result<Self, FrontierError> {
        if wire.len() < 3 || wire[0..2] != TOOL_RESULT_MAGIC {
            return Err(FrontierError::CorruptInput);
        }

        let flags = wire[2];
        if (flags & TOOL_RESULT_RESERVED_MASK) != 0 {
            return Err(FrontierError::CorruptInput);
        }
        let ok = (flags & TOOL_RESULT_FLAG_OK) != 0;
        let compressed = (flags & TOOL_RESULT_FLAG_COMPRESSED) != 0;

        let mut cursor = 3usize;
        let (op_id, n) = decode_varint_u64(&wire[cursor..])?;
        cursor += n;
        let (agent_id, n) = decode_varint_u16(&wire[cursor..])?;
        cursor += n;
        let (latency_us, n) = decode_varint_u32(&wire[cursor..])?;
        cursor += n;
        let (result_wire_len, n) = decode_varint_usize(&wire[cursor..])?;
        cursor += n;

        let result_end = cursor
            .checked_add(result_wire_len)
            .ok_or(FrontierError::CorruptInput)?;
        if result_end != wire.len() {
            return Err(FrontierError::CorruptInput);
        }
        let result_wire = &wire[cursor..result_end];

        let result_payload = if compressed {
            LzRansSuperCodec::decode(result_wire, max_bytes)?
        } else {
            if result_wire.len() > max_bytes {
                return Err(FrontierError::BufferTooSmall);
            }
            result_wire.to_vec()
        };

        Ok(Self {
            op_id,
            agent_id,
            ok,
            latency_us,
            result_payload,
        })
    }

    /// Exact byte length of the equivalent standard MCP JSON-RPC 2.0 tool
    /// response envelope.
    pub fn json_rpc_mcp_equivalent_len(&self) -> usize {
        if self.ok {
            // `{"jsonrpc":"2.0","id":` (22)
            // `,"result":{"agent_id":` (22)
            // `,"isError":false,"latency_us":` (30)
            // `,"content":[{"type":"text","text":` (34)
            // `}]}}` (4)
            // Sum = 112 bytes.
            112 + decimal_len_u64(self.op_id)
                + decimal_len_u64(u64::from(self.agent_id))
                + decimal_len_u64(u64::from(self.latency_us))
                + self.result_payload.len()
        } else {
            // `{"jsonrpc":"2.0","id":` (22)
            // `,"error":{"code":-32000,"agent_id":` (35)
            // `,"latency_us":` (14)
            // `,"message":` (11)
            // `}}` (2)
            // Sum = 84 bytes.
            84 + decimal_len_u64(self.op_id)
                + decimal_len_u64(u64::from(self.agent_id))
                + decimal_len_u64(u64::from(self.latency_us))
                + self.result_payload.len()
        }
    }
}

// ============================================================================
// Engine 3: Strict 4-Lane Preemptive Multi-Agent Single-Connection Multiplexer
// ============================================================================

/// Strict priority lanes for [`UnifiedAgentMux`].
///
/// Ordered by descending urgency (`CriticalControl < InteractiveFimToken <
/// AgentToolRpc < BulkContextTensor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum MuxLane {
    /// Lane 0: `CancelEpoch`, safety-stop, auth/key rotation, flow control.
    CriticalControl = 0,
    /// Lane 1: Interactive FIM autocomplete & live LLM token batches.
    InteractiveFimToken = 1,
    /// Lane 2: Concurrent multi-agent MCP tool calls & results (DRR fair).
    AgentToolRpc = 2,
    /// Lane 3: Bulk context snapshots, KV-cache & embeddings (quantum-sliced).
    BulkContextTensor = 3,
}

impl MuxLane {
    /// Numeric array index `0..=3` for this lane.
    #[inline]
    pub const fn as_index(self) -> usize {
        self as usize
    }
}

impl TryFrom<u8> for MuxLane {
    type Error = FrontierError;

    #[inline]
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::CriticalControl),
            1 => Ok(Self::InteractiveFimToken),
            2 => Ok(Self::AgentToolRpc),
            3 => Ok(Self::BulkContextTensor),
            _ => Err(FrontierError::CorruptInput),
        }
    }
}

/// Single scheduled frame carried through [`UnifiedAgentMux`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MuxFrame {
    pub lane: MuxLane,
    pub agent_id: u16,
    pub stream_id: u32,
    pub seq: u64,
    pub enqueued_us: u64,
    pub payload: Vec<u8>,
}

/// Telemetry snapshot returned by [`UnifiedAgentMux::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UnifiedMuxStats {
    pub total_enqueued: u64,
    pub total_dequeued: u64,
    pub lane_counts: [u64; 4],
    pub purged_stale_frames: u64,
    pub max_lane0_wait_us: u64,
    pub max_lane1_wait_us: u64,
    pub active_agents: usize,
}

#[derive(Debug, Clone)]
struct AgentDrrQueue {
    frames: VecDeque<MuxFrame>,
    deficit: usize,
    weight: usize,
    in_active_list: bool,
}

impl AgentDrrQueue {
    fn new(weight: usize) -> Self {
        Self {
            frames: VecDeque::new(),
            deficit: 0,
            weight: weight.max(1),
            in_active_list: false,
        }
    }
}

/// Strict 4-lane preemptive multi-agent multiplexer over a single WSP-TP
/// connection.
///
/// Guarantees:
/// - **Zero Head-of-Line Blocking**: Lane-3 bulk payloads exceeding
///   `bulk_quantum_bytes` (default `1,024 B`) are sliced into non-blocking
///   quanta on enqueue; Lanes 0, 1, and 2 strictly preempt Lane 3.
/// - **$O(n)$ Stale-Token Purge on Preemption**: [`Self::enqueue_cancel_epoch`]
///   pushes a 12-byte [`CancelEpochFrame`] into Lane 0 and immediately purges
///   queued stale Lane-1 frames for `(agent_id, stream_id)`.
/// - **Deficit-Weighted Round-Robin (DRR) Fairness in Lane 2**: Concurrent
///   subagents share Lane 2 fairly ($\mathrm{JFI} > 0.99$) regardless of burst
///   imbalance.
#[derive(Debug, Clone)]
pub struct UnifiedAgentMux {
    bulk_quantum_bytes: usize,
    drr_quantum_bytes: usize,
    next_seq: u64,
    lane0: VecDeque<MuxFrame>,
    lane1: VecDeque<MuxFrame>,
    lane2_queues: HashMap<u16, AgentDrrQueue>,
    lane2_active: VecDeque<u16>,
    lane2_len: usize,
    lane3: VecDeque<MuxFrame>,
    seen_agents: BTreeSet<u16>,
    lane2_dequeued_per_agent: BTreeMap<u16, u64>,
    total_enqueued: u64,
    total_dequeued: u64,
    lane_counts: [u64; 4],
    purged_stale_frames: u64,
    max_lane0_wait_us: u64,
    max_lane1_wait_us: u64,
}

impl Default for UnifiedAgentMux {
    fn default() -> Self {
        Self::new(DEFAULT_BULK_QUANTUM_BYTES)
    }
}

impl UnifiedAgentMux {
    /// Construct a new [`UnifiedAgentMux`] with the given Lane-3 bulk slicing
    /// quantum in bytes (`0` falls back to [`DEFAULT_BULK_QUANTUM_BYTES`] = `1024`).
    pub fn new(bulk_quantum_bytes: usize) -> Self {
        let quantum = if bulk_quantum_bytes == 0 {
            DEFAULT_BULK_QUANTUM_BYTES
        } else {
            bulk_quantum_bytes
        };
        Self {
            bulk_quantum_bytes: quantum,
            drr_quantum_bytes: quantum.max(DEFAULT_BULK_QUANTUM_BYTES),
            next_seq: 1,
            lane0: VecDeque::new(),
            lane1: VecDeque::new(),
            lane2_queues: HashMap::new(),
            lane2_active: VecDeque::new(),
            lane2_len: 0,
            lane3: VecDeque::new(),
            seen_agents: BTreeSet::new(),
            lane2_dequeued_per_agent: BTreeMap::new(),
            total_enqueued: 0,
            total_dequeued: 0,
            lane_counts: [0; 4],
            purged_stale_frames: 0,
            max_lane0_wait_us: 0,
            max_lane1_wait_us: 0,
        }
    }

    /// Configured Lane-3 anti-HoL slicing quantum in bytes.
    #[inline]
    pub fn bulk_quantum_bytes(&self) -> usize {
        self.bulk_quantum_bytes
    }

    /// Total frames/quanta currently buffered across all four lanes.
    #[inline]
    pub fn queued_len(&self) -> usize {
        self.lane0.len() + self.lane1.len() + self.lane2_len + self.lane3.len()
    }

    /// Current buffered frame count in a specific [`MuxLane`].
    #[inline]
    pub fn lane_depth(&self, lane: MuxLane) -> usize {
        match lane {
            MuxLane::CriticalControl => self.lane0.len(),
            MuxLane::InteractiveFimToken => self.lane1.len(),
            MuxLane::AgentToolRpc => self.lane2_len,
            MuxLane::BulkContextTensor => self.lane3.len(),
        }
    }

    /// Configure the DRR scheduling weight (`>= 1`) for an `agent_id` in Lane 2.
    pub fn set_agent_weight(&mut self, agent_id: u16, weight: usize) {
        let w = weight.max(1);
        self.seen_agents.insert(agent_id);
        let q = self
            .lane2_queues
            .entry(agent_id)
            .or_insert_with(|| AgentDrrQueue::new(w));
        q.weight = w;
    }

    #[inline]
    fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    /// Enqueue a frame into `lane` for `(agent_id, stream_id)` at `now_us`.
    ///
    /// For [`MuxLane::BulkContextTensor`], payloads larger than
    /// `bulk_quantum_bytes` are automatically sliced into non-blocking quanta
    /// of at most `bulk_quantum_bytes` bytes each. Returns the starting
    /// monotonic sequence number assigned to this enqueue.
    pub fn enqueue(
        &mut self,
        lane: MuxLane,
        agent_id: u16,
        stream_id: u32,
        now_us: u64,
        payload: Vec<u8>,
    ) -> u64 {
        self.seen_agents.insert(agent_id);

        if lane == MuxLane::BulkContextTensor && payload.len() > self.bulk_quantum_bytes {
            let first_seq = self.next_seq;
            for chunk in payload.chunks(self.bulk_quantum_bytes) {
                let seq = self.alloc_seq();
                self.lane3.push_back(MuxFrame {
                    lane,
                    agent_id,
                    stream_id,
                    seq,
                    enqueued_us: now_us,
                    payload: chunk.to_vec(),
                });
                self.total_enqueued = self.total_enqueued.saturating_add(1);
            }
            return first_seq;
        }

        let seq = self.alloc_seq();
        let frame = MuxFrame {
            lane,
            agent_id,
            stream_id,
            seq,
            enqueued_us: now_us,
            payload,
        };

        match lane {
            MuxLane::CriticalControl => self.lane0.push_back(frame),
            MuxLane::InteractiveFimToken => self.lane1.push_back(frame),
            MuxLane::AgentToolRpc => {
                self.lane2_dequeued_per_agent.entry(agent_id).or_insert(0);
                let q = self
                    .lane2_queues
                    .entry(agent_id)
                    .or_insert_with(|| AgentDrrQueue::new(1));
                q.frames.push_back(frame);
                if !q.in_active_list {
                    q.in_active_list = true;
                    self.lane2_active.push_back(agent_id);
                }
                self.lane2_len += 1;
            }
            MuxLane::BulkContextTensor => self.lane3.push_back(frame),
        }

        self.total_enqueued = self.total_enqueued.saturating_add(1);
        seq
    }

    /// Push a 12-byte [`CancelEpochFrame`] into Lane 0 (`CriticalControl`) AND
    /// immediately purge all queued stale Lane-1 (`InteractiveFimToken`) frames
    /// belonging to `(agent_id, stream_id)` in $O(n)$.
    pub fn enqueue_cancel_epoch(
        &mut self,
        agent_id: u16,
        stream_id: u32,
        new_gen_epoch: u32,
        now_us: u64,
    ) -> [u8; CANCEL_EPOCH_WIRE_LEN] {
        let before = self.lane1.len();
        self.lane1
            .retain(|f| !(f.agent_id == agent_id && f.stream_id == stream_id));
        let purged = before.saturating_sub(self.lane1.len()) as u64;
        self.purged_stale_frames = self.purged_stale_frames.saturating_add(purged);

        let frame = CancelEpochFrame::new(stream_id, new_gen_epoch, CANCEL_EPOCH_FLAG_PREEMPT_LANE0);
        let wire = frame.encode();
        self.enqueue(
            MuxLane::CriticalControl,
            agent_id,
            stream_id,
            now_us,
            wire.to_vec(),
        );
        wire
    }

    /// Dequeue the next highest-priority frame according to strict 4-lane
    /// preemption:
    /// 1. Lane 0 (`CriticalControl`) — always first (FIFO).
    /// 2. Lane 1 (`InteractiveFimToken`) — strictly before Lanes 2 & 3 (FIFO).
    /// 3. Lane 2 (`AgentToolRpc`) — Deficit-Weighted Round-Robin across active
    ///    `agent_id`s.
    /// 4. Lane 3 (`BulkContextTensor`) — ONLY when Lanes 0, 1, and 2 are empty.
    pub fn dequeue_next(&mut self, now_us: u64) -> Option<MuxFrame> {
        if let Some(frame) = self.lane0.pop_front() {
            let wait = now_us.saturating_sub(frame.enqueued_us);
            if wait > self.max_lane0_wait_us {
                self.max_lane0_wait_us = wait;
            }
            self.total_dequeued = self.total_dequeued.saturating_add(1);
            self.lane_counts[MuxLane::CriticalControl.as_index()] += 1;
            return Some(frame);
        }

        if let Some(frame) = self.lane1.pop_front() {
            let wait = now_us.saturating_sub(frame.enqueued_us);
            if wait > self.max_lane1_wait_us {
                self.max_lane1_wait_us = wait;
            }
            self.total_dequeued = self.total_dequeued.saturating_add(1);
            self.lane_counts[MuxLane::InteractiveFimToken.as_index()] += 1;
            return Some(frame);
        }

        if self.lane2_len > 0 {
            if let Some(frame) = self.dequeue_lane2_drr() {
                self.total_dequeued = self.total_dequeued.saturating_add(1);
                self.lane_counts[MuxLane::AgentToolRpc.as_index()] += 1;
                *self
                    .lane2_dequeued_per_agent
                    .entry(frame.agent_id)
                    .or_insert(0) += 1;
                return Some(frame);
            }
        }

        if let Some(frame) = self.lane3.pop_front() {
            self.total_dequeued = self.total_dequeued.saturating_add(1);
            self.lane_counts[MuxLane::BulkContextTensor.as_index()] += 1;
            return Some(frame);
        }

        None
    }

    fn dequeue_lane2_drr(&mut self) -> Option<MuxFrame> {
        let mut sweep_visited = 0usize;

        while let Some(agent_id) = self.lane2_active.pop_front() {
            let Some(q) = self.lane2_queues.get_mut(&agent_id) else {
                continue;
            };
            let Some(front) = q.frames.front() else {
                q.in_active_list = false;
                q.deficit = 0;
                continue;
            };

            let cost = front.payload.len().max(1);
            let quantum = self.drr_quantum_bytes.saturating_mul(q.weight.max(1));

            if q.deficit < cost {
                q.deficit = q.deficit.saturating_add(quantum);
            }

            if q.deficit >= cost {
                let frame = q.frames.pop_front()?;
                q.deficit -= cost;
                self.lane2_len -= 1;
                if q.frames.is_empty() {
                    q.in_active_list = false;
                    q.deficit = 0;
                } else {
                    self.lane2_active.push_back(agent_id);
                }
                return Some(frame);
            }

            // Frame is larger than current accumulated deficit: preserve credit
            // and rotate agent to the back of the active DRR ring.
            self.lane2_active.push_back(agent_id);
            sweep_visited += 1;

            // Fast-forward bounded O(active_agents) jump if every active agent
            // currently has a jumbo frame exceeding a single DRR quantum.
            if sweep_visited >= self.lane2_active.len() {
                let mut min_extra_rounds = usize::MAX;
                for &aid in &self.lane2_active {
                    if let Some(aq) = self.lane2_queues.get(&aid) {
                        if let Some(af) = aq.frames.front() {
                            let c = af.payload.len().max(1);
                            let qtm = self
                                .drr_quantum_bytes
                                .saturating_mul(aq.weight.max(1))
                                .max(1);
                            let need = c.saturating_sub(aq.deficit);
                            let rounds = need.div_ceil(qtm);
                            if rounds < min_extra_rounds {
                                min_extra_rounds = rounds;
                            }
                        }
                    }
                }
                if min_extra_rounds > 0 && min_extra_rounds < usize::MAX {
                    // Advance by (min_extra_rounds - 1) full rounds so the very
                    // next loop visit pushes the nearest agent over threshold.
                    let jump = min_extra_rounds.saturating_sub(1);
                    if jump > 0 {
                        for &aid in &self.lane2_active {
                            if let Some(aq) = self.lane2_queues.get_mut(&aid) {
                                let qtm = self
                                    .drr_quantum_bytes
                                    .saturating_mul(aq.weight.max(1));
                                aq.deficit = aq.deficit.saturating_add(qtm.saturating_mul(jump));
                            }
                        }
                    }
                }
                sweep_visited = 0;
            }
        }

        None
    }

    /// Return a point-in-time telemetry snapshot of this multiplexer.
    pub fn stats(&self) -> UnifiedMuxStats {
        UnifiedMuxStats {
            total_enqueued: self.total_enqueued,
            total_dequeued: self.total_dequeued,
            lane_counts: self.lane_counts,
            purged_stale_frames: self.purged_stale_frames,
            max_lane0_wait_us: self.max_lane0_wait_us,
            max_lane1_wait_us: self.max_lane1_wait_us,
            active_agents: self.seen_agents.len(),
        }
    }

    /// Compute Jain's Fairness Index across per-agent dequeued counts in Lane 2:
    ///
    /// $$J(x_1, \dots, x_n) = \frac{\left(\sum_{i=1}^n x_i\right)^2}{n \sum_{i=1}^n x_i^2} \in \left[\frac{1}{n}, 1\right]$$
    ///
    /// Returns `1.0` when no Lane-2 frames have been dequeued yet.
    pub fn compute_agent_jain_fairness(&self) -> f64 {
        let n = self.lane2_dequeued_per_agent.len();
        if n == 0 {
            return 1.0;
        }
        let mut sum = 0.0f64;
        let mut sum_sq = 0.0f64;
        for &count in self.lane2_dequeued_per_agent.values() {
            let x = count as f64;
            sum += x;
            sum_sq += x * x;
        }
        if sum_sq == 0.0 {
            return 1.0;
        }
        ((sum * sum) / ((n as f64) * sum_sq)).clamp(0.0, 1.0)
    }
}

// ============================================================================
// Comprehensive Unit & Adversarial Fuzz Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic SplitMix64 PRNG for reproducible adversarial fuzzing.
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
            if upper == 0 {
                return 0;
            }
            (self.next_u64() as usize) % upper
        }

        fn fill_bytes(&mut self, buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = (self.next_u64() & 0xFF) as u8;
            }
        }
    }

    fn sample_code_batch(count: usize) -> AiTokenBatch {
        const TOKENS: &[(&str, u32)] = &[
            ("pub", 482),
            (" async", 6099),
            (" fn", 1689),
            (" dispatch_agent", 18312),
            ("(", 7),
            ("mux", 2309),
            (":", 25),
            (" &mut", 612),
            (" UnifiedAgentMux", 10432),
            (")", 8),
            (" ->", 1485),
            (" Result", 3145),
            ("<", 27),
            ("usize", 19022),
            (">", 29),
            (" {\n", 341),
        ];
        let mut tokens = Vec::with_capacity(count);
        for i in 0..count {
            let (text, token_id) = TOKENS[i % TOKENS.len()];
            tokens.push(CoalescedTokenItem {
                token_id,
                text: text.to_owned(),
                finish: if i + 1 == count { 1 } else { 0 },
            });
        }
        AiTokenBatch {
            stream_id: 77,
            agent_id: 5,
            base_seq: 1024,
            compressed: false,
            tokens,
        }
    }

    #[test]
    fn ai_token_batch_lossless_roundtrip_mdl_and_zero_realloc_scratch() {
        let batch = sample_code_batch(MAX_BATCH_TOKENS);

        // Standard raw encode/decode roundtrip.
        let raw_wire = batch.encode().expect("raw encode should succeed");
        let decoded = AiTokenBatch::decode(&raw_wire, MAX_BATCH_TOKENS, 16 * 1024)
            .expect("raw decode should succeed");
        assert_eq!(decoded, batch);
        assert!(!decoded.compressed);

        // MDL encode shrinks repetitive code batches strictly below raw_wire.
        let mdl_wire = batch.encode_mdl().expect("MDL encode should succeed");
        assert!(
            mdl_wire.len() < raw_wire.len(),
            "expected MDL batch ({}B) to beat raw batch ({}B)",
            mdl_wire.len(),
            raw_wire.len()
        );
        let decoded_mdl = AiTokenBatch::decode(&mdl_wire, MAX_BATCH_TOKENS, 16 * 1024)
            .expect("MDL decode should succeed");
        assert!(decoded_mdl.compressed);
        assert_eq!(decoded_mdl.stream_id, batch.stream_id);
        assert_eq!(decoded_mdl.agent_id, batch.agent_id);
        assert_eq!(decoded_mdl.base_seq, batch.base_seq);
        assert_eq!(decoded_mdl.tokens, batch.tokens);

        // Tiny 2-token batch stays raw under MDL with 0B compression expansion.
        let tiny = sample_code_batch(2);
        let tiny_raw = tiny.encode().unwrap();
        let tiny_mdl = tiny.encode_mdl().unwrap();
        assert_eq!(tiny_mdl.len(), tiny_raw.len());
        assert_eq!(
            AiTokenBatch::decode(&tiny_mdl, MAX_BATCH_TOKENS, 1024).unwrap(),
            tiny
        );

        // Explicit compressed=true roundtrip + empty batch roundtrip.
        let mut forced_comp = batch.clone();
        forced_comp.compressed = true;
        let forced_wire = forced_comp.encode().unwrap();
        assert_eq!(
            AiTokenBatch::decode(&forced_wire, MAX_BATCH_TOKENS, 16 * 1024).unwrap(),
            forced_comp
        );

        let empty = AiTokenBatch {
            stream_id: 0,
            agent_id: 0,
            base_seq: 0,
            compressed: false,
            tokens: Vec::new(),
        };
        let empty_wire = empty.encode().unwrap();
        assert_eq!(AiTokenBatch::decode(&empty_wire, 64, 0).unwrap(), empty);

        // Scratch-reused encode_mdl_into_scratch matches encode_mdl byte-for-byte.
        let mut mdl_out = Vec::new();
        let mut raw_body_scratch = Vec::new();
        let mut codec_scratch = LzRansSuperCodecScratch::new();
        let len_written = batch
            .encode_mdl_into_scratch(&mut mdl_out, &mut raw_body_scratch, &mut codec_scratch)
            .unwrap();
        assert_eq!(len_written, mdl_out.len());
        assert_eq!(mdl_out, mdl_wire);

        // Scratch-reused encode_into_scratch_with_codec matches encode byte-for-byte.
        let mut enc_out = Vec::new();
        forced_comp
            .encode_into_scratch_with_codec(
                &mut enc_out,
                &mut raw_body_scratch,
                &mut codec_scratch,
            )
            .unwrap();
        assert_eq!(enc_out, forced_wire);

        // Zero-reallocation scratch hot path across 1,000 consecutive encodes.
        let mut scratch = Vec::with_capacity(4096);
        let initial_ptr = scratch.as_ptr();
        let initial_cap = scratch.capacity();
        for seq in 0..1_000u32 {
            let mut b = sample_code_batch(32);
            b.base_seq = seq * 32;
            let written = b.encode_into_scratch(&mut scratch).unwrap();
            assert_eq!(written, scratch.len());
            assert_eq!(scratch.as_ptr(), initial_ptr, "scratch must not reallocate");
            assert_eq!(scratch.capacity(), initial_cap);
            if seq == 999 {
                let dec = AiTokenBatch::decode(&scratch, 64, 8192).unwrap();
                assert_eq!(dec, b);
            }
        }
    }

    #[test]
    fn ai_token_batch_fail_closed_corrupt_and_bomb_inputs() {
        // Oversized batch on encode (> MAX_BATCH_TOKENS) fails with InvalidParams.
        let too_many = sample_code_batch(MAX_BATCH_TOKENS + 1);
        assert_eq!(too_many.encode(), Err(FrontierError::InvalidParams));
        assert_eq!(too_many.encode_mdl(), Err(FrontierError::InvalidParams));

        // Bad magic, reserved flag bits, trailing garbage.
        let valid = sample_code_batch(4).encode().unwrap();
        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            AiTokenBatch::decode(&bad_magic, 64, 4096),
            Err(FrontierError::CorruptInput)
        );

        let mut bad_flags = valid.clone();
        bad_flags[2] = 0x02;
        assert_eq!(
            AiTokenBatch::decode(&bad_flags, 64, 4096),
            Err(FrontierError::CorruptInput)
        );

        let mut trailing = valid.clone();
        trailing.push(0x00);
        assert_eq!(
            AiTokenBatch::decode(&trailing, 64, 4096),
            Err(FrontierError::CorruptInput)
        );

        // Count > max_tokens fails closed BEFORE allocation.
        assert_eq!(
            AiTokenBatch::decode(&valid, 3, 4096),
            Err(FrontierError::BufferTooSmall)
        );

        // Count > MAX_BATCH_TOKENS fails closed BEFORE allocation.
        let oversized_count = [b'T', b'B', 0x00, 0x01, 0x01, 0x01, (MAX_BATCH_TOKENS + 1) as u8];
        assert_eq!(
            AiTokenBatch::decode(&oversized_count, 255, 65536),
            Err(FrontierError::CorruptInput)
        );

        // Bomb text_len (1 GiB) fails closed BEFORE allocation.
        let mut bomb = vec![b'T', b'B', 0x00, 0x01, 0x01, 0x01, 0x01, 0x00, 0x05];
        encode_uleb128_vec(1 << 30, &mut bomb);
        assert_eq!(
            AiTokenBatch::decode(&bomb, 64, 4096),
            Err(FrontierError::BufferTooSmall)
        );

        // Invalid UTF-8 rejected fail-closed.
        let bad_utf8 = [b'T', b'B', 0x00, 0x01, 0x01, 0x01, 0x01, 0x00, 0x05, 0x02, 0xFF, 0xFE];
        assert_eq!(
            AiTokenBatch::decode(&bad_utf8, 64, 4096),
            Err(FrontierError::CorruptInput)
        );

        // Decompression bomb: compressed batch with max_bytes too small fails closed.
        let big_batch = sample_code_batch(MAX_BATCH_TOKENS);
        let big_mdl = big_batch.encode_mdl().unwrap();
        assert_eq!(
            AiTokenBatch::decode(&big_mdl, MAX_BATCH_TOKENS, 16),
            Err(FrontierError::BufferTooSmall)
        );
    }

    #[test]
    fn binary_mcp_tool_call_and_result_exceed_70_percent_wire_savings() {
        // Realistic structured multi-file JSON arguments payload (typical MCP edit/grep call).
        let mut args_json = String::from(r#"{"workspace":"/repo/wsp-protocol","edits":["#);
        for i in 0..12 {
            if i > 0 {
                args_json.push(',');
            }
            args_json.push_str(&format!(
                r#"{{"path":"crates/wsp-transport/src/ai_unified.rs","line":{},"old":"pub fn dispatch_lane(mux: &mut UnifiedAgentMux)","new":"pub fn dispatch_lane_preemptive(mux: &mut UnifiedAgentMux)"}}"#,
                100 + i * 10
            ));
        }
        args_json.push_str("]}");

        let call = BinaryAgentToolCall {
            op_id: 98_765,
            agent_id: 7,
            opcode: AgentToolOpcode::EditFile,
            custom_name: None,
            args_payload: args_json.into_bytes(),
        };
        let call_wire = call.encode().expect("tool call encode should succeed");
        let mcp_call_len = call.json_rpc_mcp_equivalent_len();
        let call_savings_pct =
            ((mcp_call_len as f64 - call_wire.len() as f64) / mcp_call_len as f64) * 100.0;
        assert!(
            call_savings_pct > 70.0,
            "expected >70% wire savings on BinaryAgentToolCall vs JSON-RPC MCP, got {call_savings_pct:.2}% ({}B vs {mcp_call_len}B)",
            call_wire.len()
        );
        let decoded_call = BinaryAgentToolCall::decode(&call_wire, 64 * 1024).unwrap();
        assert_eq!(decoded_call, call);

        // Realistic structured JSON tool result payload (e.g., grep / test output).
        let mut result_json = String::from(r#"{"status":"passed","matches":["#);
        for i in 0..16 {
            if i > 0 {
                result_json.push(',');
            }
            result_json.push_str(&format!(
                r#"{{"file":"crates/wsp-transport/src/ai_unified.rs","line":{},"symbol":"UnifiedAgentMux::dequeue_next","ok":true}}"#,
                200 + i * 5
            ));
        }
        result_json.push_str("]}");

        let result = BinaryToolResult {
            op_id: 98_765,
            agent_id: 7,
            ok: true,
            latency_us: 420,
            result_payload: result_json.into_bytes(),
        };
        let result_wire = result.encode().expect("tool result encode should succeed");
        let mcp_res_len = result.json_rpc_mcp_equivalent_len();
        let res_savings_pct =
            ((mcp_res_len as f64 - result_wire.len() as f64) / mcp_res_len as f64) * 100.0;
        assert!(
            res_savings_pct > 70.0,
            "expected >70% wire savings on BinaryToolResult vs JSON-RPC MCP, got {res_savings_pct:.2}% ({}B vs {mcp_res_len}B)",
            result_wire.len()
        );
        let decoded_result = BinaryToolResult::decode(&result_wire, 64 * 1024).unwrap();
        assert_eq!(decoded_result, result);

        // Tiny args stay raw with 0B compression expansion + all 16 opcodes & Custom roundtrip.
        for op_u8 in 0u8..=15 {
            let opcode = AgentToolOpcode::try_from(op_u8).unwrap();
            let custom_name = if opcode == AgentToolOpcode::Custom {
                Some("mcp.custom_kernel_profiler".to_owned())
            } else {
                None
            };
            let tiny = BinaryAgentToolCall {
                op_id: u64::from(op_u8),
                agent_id: u16::from(op_u8),
                opcode,
                custom_name,
                args_payload: b"{}".to_vec(),
            };
            let w = tiny.encode().unwrap();
            assert_eq!(w[2] & TOOL_CALL_FLAG_COMPRESSED, 0, "tiny args must stay raw");
            assert_eq!(BinaryAgentToolCall::decode(&w, 1024).unwrap(), tiny);
        }

        // Error result roundtrip + fail-closed bounds.
        let err_res = BinaryToolResult {
            op_id: 42,
            agent_id: 3,
            ok: false,
            latency_us: 15_000,
            result_payload: b"permission denied".to_vec(),
        };
        let err_wire = err_res.encode().unwrap();
        assert_eq!(BinaryToolResult::decode(&err_wire, 64).unwrap(), err_res);
        assert_eq!(
            BinaryToolResult::decode(&err_wire, 4),
            Err(FrontierError::BufferTooSmall)
        );
        assert_eq!(
            BinaryAgentToolCall::decode(&call_wire, 64),
            Err(FrontierError::BufferTooSmall)
        );
    }

    #[test]
    fn strict_zero_hol_preemption_16_agents_32kib_bulk_vs_lane0_and_lane1() {
        let mut mux = UnifiedAgentMux::new(DEFAULT_BULK_QUANTUM_BYTES);
        let t0 = 1_000_000u64;

        // 16 agents blast 16 x 32 KiB Lane-3 context uploads (512 KiB = 512 x 1024 B quanta).
        for agent_id in 0..16u16 {
            let bulk = vec![agent_id as u8; 32 * 1024];
            mux.enqueue(
                MuxLane::BulkContextTensor,
                agent_id,
                u32::from(agent_id) + 100,
                t0,
                bulk,
            );
        }
        assert_eq!(mux.lane_depth(MuxLane::BulkContextTensor), 16 * 32);

        // Enqueue 5 stale Lane-1 FIM tokens for (agent 3, stream 99) and 3 fresh Lane-1 FIM tokens
        // for (agent 7, stream 200).
        for i in 0..5u8 {
            mux.enqueue(
                MuxLane::InteractiveFimToken,
                3,
                99,
                t0 + 10,
                vec![0xA0, i],
            );
        }
        for i in 0..3u8 {
            mux.enqueue(
                MuxLane::InteractiveFimToken,
                7,
                200,
                t0 + 15,
                vec![0xB0, i],
            );
        }

        // Inject Lane-0 CancelEpoch for (agent 3, stream 99): MUST purge all 5 stale Lane-1 tokens
        // immediately AND dequeue strictly first!
        let cancel_wire = mux.enqueue_cancel_epoch(3, 99, 42, t0 + 20);
        let decoded_cancel = CancelEpochFrame::decode(&cancel_wire).unwrap();
        assert_eq!(decoded_cancel.stream_id, 99);
        assert_eq!(decoded_cancel.new_gen_epoch, 42);
        assert_eq!(mux.lane_depth(MuxLane::InteractiveFimToken), 3);

        // 1st dequeue MUST be the Lane-0 CancelEpoch frame.
        let f0 = mux.dequeue_next(t0 + 25).expect("lane 0 must dequeue first");
        assert_eq!(f0.lane, MuxLane::CriticalControl);
        assert_eq!(f0.payload, cancel_wire);

        // Next 3 dequeues MUST be the 3 surviving Lane-1 FIM tokens for (agent 7, stream 200).
        for i in 0..3u8 {
            let f1 = mux.dequeue_next(t0 + 30 + u64::from(i)).unwrap();
            assert_eq!(f1.lane, MuxLane::InteractiveFimToken);
            assert_eq!(f1.agent_id, 7);
            assert_eq!(f1.stream_id, 200);
            assert_eq!(f1.payload, vec![0xB0, i]);
        }

        // Only now may Lane-3 bulk quanta begin dequeuing, each strictly <= 1024 B.
        let f3 = mux.dequeue_next(t0 + 50).unwrap();
        assert_eq!(f3.lane, MuxLane::BulkContextTensor);
        assert_eq!(f3.payload.len(), DEFAULT_BULK_QUANTUM_BYTES);

        // Mid-bulk-transfer arrival of a new Lane-1 FIM token immediately preempts remaining 511 bulk quanta!
        mux.enqueue(MuxLane::InteractiveFimToken, 11, 500, t0 + 55, b"tok".to_vec());
        let preempt = mux.dequeue_next(t0 + 60).unwrap();
        assert_eq!(preempt.lane, MuxLane::InteractiveFimToken);
        assert_eq!(preempt.agent_id, 11);

        let st = mux.stats();
        assert_eq!(st.purged_stale_frames, 5);
        assert_eq!(st.lane_counts[0], 1);
        assert_eq!(st.lane_counts[1], 4);
        assert_eq!(st.lane_counts[3], 1);
        assert_eq!(st.max_lane0_wait_us, 5);
        assert_eq!(st.max_lane1_wait_us, 17);
        assert_eq!(st.active_agents, 16);
    }

    #[test]
    fn lane2_16_agent_drr_fairness_exceeds_0_99() {
        let mut mux = UnifiedAgentMux::new(DEFAULT_BULK_QUANTUM_BYTES);

        // 16 concurrent subagents submit imbalanced backlogs to Lane 2:
        // Agent 0 floods 400 calls while Agents 1..15 submit 40 calls each.
        for i in 0..400u32 {
            mux.enqueue(
                MuxLane::AgentToolRpc,
                0,
                i,
                1000,
                vec![0xAA; 128],
            );
        }
        for agent_id in 1..16u16 {
            for i in 0..40u32 {
                mux.enqueue(
                    MuxLane::AgentToolRpc,
                    agent_id,
                    i,
                    1000,
                    vec![agent_id as u8; 128 + usize::from(agent_id) * 8],
                );
            }
        }

        // Dequeue 320 frames (20 rounds across 16 agents) while all 16 agents are backlogged.
        let mut per_agent = [0u64; 16];
        for step in 0..320u64 {
            let f = mux.dequeue_next(2000 + step).unwrap();
            assert_eq!(f.lane, MuxLane::AgentToolRpc);
            per_agent[usize::from(f.agent_id)] += 1;
        }

        let jfi = mux.compute_agent_jain_fairness();
        assert!(
            jfi > 0.99,
            "expected 16-agent Lane-2 DRR Jain Fairness Index > 0.99, got {jfi:.6} (counts: {per_agent:?})"
        );
        for (aid, &cnt) in per_agent.iter().enumerate() {
            assert_eq!(cnt, 20, "agent {aid} should have received exactly 20 fair turns");
        }

        let st = mux.stats();
        assert_eq!(st.active_agents, 16);
        assert_eq!(st.lane_counts[MuxLane::AgentToolRpc.as_index()], 320);
    }

    #[test]
    fn lane2_drr_jumbo_frames_and_weighted_fairness() {
        let mut mux = UnifiedAgentMux::new(1024);
        // Agent 1 has weight 2, Agent 2 has weight 1; both enqueue jumbo 4 KiB tool calls.
        mux.set_agent_weight(1, 2);
        mux.set_agent_weight(2, 1);

        for i in 0..4u32 {
            mux.enqueue(MuxLane::AgentToolRpc, 1, i, 100, vec![1u8; 4096]);
            mux.enqueue(MuxLane::AgentToolRpc, 2, i, 100, vec![2u8; 4096]);
        }

        // First 3 dequeues should serve weight-2 Agent 1 twice for every once Agent 2 is served.
        let mut a1 = 0u32;
        let mut a2 = 0u32;
        for step in 0..6u64 {
            let f = mux.dequeue_next(200 + step).unwrap();
            assert_eq!(f.lane, MuxLane::AgentToolRpc);
            assert_eq!(f.payload.len(), 4096);
            if f.agent_id == 1 {
                a1 += 1;
            } else {
                a2 += 1;
            }
        }
        assert_eq!(a1, 4);
        assert_eq!(a2, 2);

        // Remaining 2 frames belong to Agent 2.
        for step in 6..8u64 {
            let f = mux.dequeue_next(200 + step).unwrap();
            assert_eq!(f.agent_id, 2);
        }
        assert!(mux.dequeue_next(300).is_none());
        assert_eq!(mux.queued_len(), 0);
        assert_eq!(mux.compute_agent_jain_fairness(), 1.0);
    }

    #[test]
    fn tool_call_result_and_enum_fail_closed_validation() {
        // Invalid enum discriminants fail closed.
        assert_eq!(AgentToolOpcode::try_from(16), Err(FrontierError::CorruptInput));
        assert_eq!(MuxLane::try_from(4), Err(FrontierError::CorruptInput));

        // BinaryAgentToolCall oversized custom_name rejected on encode & decode before alloc.
        let bad_name_call = BinaryAgentToolCall {
            op_id: 1,
            agent_id: 1,
            opcode: AgentToolOpcode::Custom,
            custom_name: Some("a".repeat(MAX_CUSTOM_TOOL_NAME_BYTES + 1)),
            args_payload: Vec::new(),
        };
        assert_eq!(bad_name_call.encode(), Err(FrontierError::InvalidParams));

        let mut wire_bad_name_len = vec![b'T', b'C', TOOL_CALL_FLAG_CUSTOM_NAME | 15, 0x01, 0x01];
        encode_uleb128_vec((MAX_CUSTOM_TOOL_NAME_BYTES + 1) as u64, &mut wire_bad_name_len);
        assert_eq!(
            BinaryAgentToolCall::decode(&wire_bad_name_len, 1024),
            Err(FrontierError::BufferTooSmall)
        );

        // Invalid UTF-8 in custom_name rejected fail-closed.
        let bad_utf8_name = [b'T', b'C', TOOL_CALL_FLAG_CUSTOM_NAME | 15, 0x01, 0x01, 0x02, 0xFF, 0xFE, 0x00];
        assert_eq!(
            BinaryAgentToolCall::decode(&bad_utf8_name, 1024),
            Err(FrontierError::CorruptInput)
        );

        // Reserved tag bits in BinaryAgentToolCall and BinaryToolResult rejected fail-closed.
        assert_eq!(
            BinaryAgentToolCall::decode(&[b'T', b'C', 0x40, 0x01, 0x01, 0x00], 1024),
            Err(FrontierError::CorruptInput)
        );
        assert_eq!(
            BinaryToolResult::decode(&[b'T', b'R', 0x04, 0x01, 0x01, 0x01, 0x00], 1024),
            Err(FrontierError::CorruptInput)
        );

        // Trailing bytes rejected fail-closed.
        let ok_call = BinaryAgentToolCall {
            op_id: 7,
            agent_id: 2,
            opcode: AgentToolOpcode::ReadFile,
            custom_name: None,
            args_payload: b"{}".to_vec(),
        };
        let mut call_trail = ok_call.encode().unwrap();
        call_trail.push(0x99);
        assert_eq!(
            BinaryAgentToolCall::decode(&call_trail, 1024),
            Err(FrontierError::CorruptInput)
        );

        let ok_res = BinaryToolResult {
            op_id: 7,
            agent_id: 2,
            ok: true,
            latency_us: 10,
            result_payload: b"ok".to_vec(),
        };
        let mut res_trail = ok_res.encode().unwrap();
        res_trail.push(0x99);
        assert_eq!(
            BinaryToolResult::decode(&res_trail, 1024),
            Err(FrontierError::CorruptInput)
        );
    }

    #[test]
    fn adversarial_fuzz_2000_inputs_zero_panics() {
        let mut rng = FuzzRng::new(0xA1_0017_F022_C0DE);

        for iter in 0..2_000usize {
            let len = rng.next_usize(384);
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);

            // Inject valid magic prefixes on half the iterations to push deep into parser paths.
            if len >= 2 {
                match iter % 6 {
                    0 => {
                        buf[0] = TOKEN_BATCH_MAGIC[0];
                        buf[1] = TOKEN_BATCH_MAGIC[1];
                    }
                    1 => {
                        buf[0] = TOOL_CALL_MAGIC[0];
                        buf[1] = TOOL_CALL_MAGIC[1];
                    }
                    2 => {
                        buf[0] = TOOL_RESULT_MAGIC[0];
                        buf[1] = TOOL_RESULT_MAGIC[1];
                    }
                    _ => {}
                }
            }

            if let Ok(batch) = AiTokenBatch::decode(&buf, MAX_BATCH_TOKENS, 4096) {
                assert!(batch.tokens.len() <= MAX_BATCH_TOKENS);
                let re = batch.encode().expect("decoded batch must re-encode cleanly");
                let re_dec = AiTokenBatch::decode(&re, MAX_BATCH_TOKENS, 4096)
                    .expect("re-encoded batch must decode cleanly");
                assert_eq!(re_dec, batch);
            }

            if let Ok(call) = BinaryAgentToolCall::decode(&buf, 4096) {
                assert!(call.args_payload.len() <= 4096);
                let re = call.encode().expect("decoded tool call must re-encode cleanly");
                let re_dec = BinaryAgentToolCall::decode(&re, 4096)
                    .expect("re-encoded tool call must decode cleanly");
                assert_eq!(re_dec, call);
            }

            if let Ok(res) = BinaryToolResult::decode(&buf, 4096) {
                assert!(res.result_payload.len() <= 4096);
                let re = res.encode().expect("decoded tool result must re-encode cleanly");
                let re_dec = BinaryToolResult::decode(&re, 4096)
                    .expect("re-encoded tool result must decode cleanly");
                assert_eq!(re_dec, res);
            }
        }
    }
}
