/**
 * Independent TypeScript/ESM Wire Codec & Unified Client SDK for WSP (`wsp/1` & `wsp-lab/0`).
 *
 * Implements both:
 * - Frozen Phase 0 `wsp-lab/0` (`WIRE_VERSION = 0x01`) wire envelope & `wss-json` contract
 * - Full-force modern `wsp/1` (`WIRE_VERSION_V1 = 0x02`) compact varint envelope,
 *   compact binary & field-level delta codec across all 19 MsgTypes,
 *   pure-JS RFC 1951 (`deflate-raw`) streaming + per-frame compression with continuous
 *   `maxDecodedBytes` bomb guard, HKDF-SHA256 + truncated HMAC-SHA256 frame authentication,
 *   `wsp1.*` capability token parser/verifier, and unified `WspBrowserClient` / `WspClient`
 *   supporting `WebTransport`, `wss-bin` (`wsp.v1.bin`), `wss-json` (`wsp.v0.json`), and `h3-sse`.
 *
 * Zero external runtime dependencies. Runs natively in Node.js v22+ and Chromium MV3 extensions.
 */

export const ALPN_WSP_LAB = "wsp-lab/0";
export const ALPN_WSP_V1 = "wsp/1";
export const ALPN_H3 = "h3";
export const ALPN_HTTP11 = "http/1.1";

export const WS_SUBPROTOCOL_V1_BIN = "wsp.v1.bin";
export const WS_SUBPROTOCOL_V0_JSON = "wsp.v0.json";

/** Exact ALPN wire bytes (RFC 7301 length-prefixed): 0x09 "wsp-lab/0" */
export const ALPN_WSP_LAB_WIRE_BYTES = new Uint8Array([
  0x09, 0x77, 0x73, 0x70, 0x2d, 0x6c, 0x61, 0x62, 0x2f, 0x30,
]);

/** Exact ALPN wire bytes (RFC 7301 length-prefixed): 0x05 "wsp/1" */
export const ALPN_WSP_V1_WIRE_BYTES = new Uint8Array([
  0x05, 0x77, 0x73, 0x70, 0x2f, 0x31,
]);

export const ENVELOPE_MAGIC = new Uint8Array([0x57, 0x53]); // "WS"
export const WIRE_VERSION = 0x01;
export const WIRE_VERSION_V1 = 0x02;

export const WSP_ABI_VERSION = 0x00010003;
export const WSP_CAP_CODEC = 1 << 0;
export const WSP_CAP_PQ_TOKENS = 1 << 1;
export const WSP_CAP_QUIC_CLIENT = 1 << 2;
export const WSP_CAP_BATCH_DELTA = 1 << 3;
export const WSP_CAP_WSP_TP = 1 << 4;
export const WSP_CAP_HYPER_FRONTIER = 1 << 5;

export const SuperCodecMode = Object.freeze({
  RawBypass: 0,
  Order0Rans: 1,
  DeltaZigZagRans: 2,
  Lz77MultiRans: 3,
});

export const AiLane = Object.freeze({
  CriticalControl: 0,
  TokenStream: 1,
  AgentRpc: 2,
  BulkTensor: 3,
});

export const AiFinishReason = Object.freeze({
  None: 0,
  Stop: 1,
  Length: 2,
  ToolCall: 3,
  Cancelled: 4,
  Error: 5,
});

export const MAX_AI_PAYLOAD_BYTES = 65_536;
export const CANCEL_EPOCH_MAGIC = new Uint8Array([0x57, 0x45]); // "WE"
export const CANCEL_EPOCH_WIRE_LEN = 12;
export const CANCEL_EPOCH_FLAG_PREEMPT_LANE0 = 0x0001;

export const FLAG_HAS_EXTENSIONS = 0x01;
export const FLAG_BINARY_PAYLOAD = 0x02;
export const FLAG_COMPRESSED = 0x04;
export const FLAG_DELTA_RECORD = 0x08;
export const FLAG_INTERACTIVE_PRIORITY = 0x10;
export const FLAG_AUTHENTICATED_MAC = 0x20;
export const V1_RESERVED_FLAGS_MASK = 0xc0;

export const SNAPSHOT_CHUNK_MAX_BYTES = 4096;
export const FRAME_MAC_TAG_LEN = 16;
export const EXT_REQUIRED_BIT = 0x8000;

/** Fixed Phase 0 envelope overhead: 15-byte header + 4-byte PayloadLen = 19 bytes */
export const ENVELOPE_FIXED_OVERHEAD = 19;

/**
 * Reserved optional extension IDs exercised and rotated in tolerance tests
 * (GREASE-inspired precedent per RFC 8701; distinct from TLS GREASE codepoints).
 */
export const RESERVED_OPTIONAL_EXT_IDS = Object.freeze([
  0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
]);

/** Frozen finite limits table (`docs/contract.md` Section 3 / `src/contract.rs`). */
export const DEFAULT_LIMITS = Object.freeze({
  maxFrameBytes: 262_144,
  maxDecodedBytes: 262_144,
  maxJsonDepth: 16,
  maxExtensionsPerFrame: 16,
  maxExtensionValueBytes: 1_024,
  maxConcurrentStreams: 32,
  maxClientQueueBytes: 524_288,
  maxReplayEvents: 2_000,
  maxReplayBytes: 4_194_304,
  maxReplayAgeMs: 30_000,
  maxContextBytes: 65_536,
  maxContextRevisionsPerTenant: 64,
  maxOperationRecords: 10_000,
  maxAiRetainedEvents: 256,
  aiEventRetentionMs: 60_000,
  batchDeadlineMs: 20,
});

/** Phase 0 message type wire bytes (`0x01..0x0F`). */
export const MsgType = Object.freeze({
  Auth: 0x01,
  AuthOk: 0x02,
  Subscribe: 0x03,
  Snapshot: 0x04,
  Patch: 0x05,
  Reset: 0x06,
  Unsubscribe: 0x07,
  Invoke: 0x08,
  ActionStatus: 0x09,
  AiContextOp: 0x0a,
  AiInvoke: 0x0b,
  AiEvent: 0x0c,
  AiCancel: 0x0d,
  CursorAck: 0x0e,
  Error: 0x0f,
});

/** All `wsp/1` message type wire bytes (`0x01..0x13`). */
export const MsgTypeV1 = Object.freeze({
  ...MsgType,
  Heartbeat: 0x10,
  FlowCredit: 0x11,
  SessionResume: 0x12,
  SnapshotChunk: 0x13,
});

export const MSG_TYPE_NAMES = Object.freeze({
  0x01: "Auth",
  0x02: "AuthOk",
  0x03: "Subscribe",
  0x04: "Snapshot",
  0x05: "Patch",
  0x06: "Reset",
  0x07: "Unsubscribe",
  0x08: "Invoke",
  0x09: "ActionStatus",
  0x0a: "AiContextOp",
  0x0b: "AiInvoke",
  0x0c: "AiEvent",
  0x0d: "AiCancel",
  0x0e: "CursorAck",
  0x0f: "Error",
});

export const MSG_TYPE_NAMES_V1 = Object.freeze({
  ...MSG_TYPE_NAMES,
  0x10: "Heartbeat",
  0x11: "FlowCredit",
  0x12: "SessionResume",
  0x13: "SnapshotChunk",
});

export const CompressionMode = Object.freeze({
  NONE: "none",
  DEFLATE_STREAM: "deflate-stream",
  DEFLATE_FRAME: "deflate-frame",
});

export const TrafficClass = Object.freeze({
  BULK: 0,
  INTERACTIVE: 50,
  CONTROL: 100,
});

export const MacDirection = Object.freeze({
  ClientToServer: 0x01,
  ServerToClient: 0x02,
});

/** Frozen SCREAMING_SNAKE_CASE error codes (`src/contract.rs`). */
export const ErrorCode = Object.freeze({
  FRAME_TOO_LARGE: "FRAME_TOO_LARGE",
  PAYLOAD_TOO_LARGE: "PAYLOAD_TOO_LARGE",
  JSON_DEPTH_EXCEEDED: "JSON_DEPTH_EXCEEDED",
  EXTENSION_LIMIT_EXCEEDED: "EXTENSION_LIMIT_EXCEEDED",
  UNSUPPORTED_REQUIRED_FEATURE: "UNSUPPORTED_REQUIRED_FEATURE",
  STREAM_LIMIT_EXCEEDED: "STREAM_LIMIT_EXCEEDED",
  QUEUE_OVERFLOW: "QUEUE_OVERFLOW",
  REPLAY_EXPIRED: "REPLAY_EXPIRED",
  UNAUTHORIZED: "UNAUTHORIZED",
  REVOKED: "REVOKED",
  OPERATION_CONFLICT: "OPERATION_CONFLICT",
  LEDGER_FULL: "LEDGER_FULL",
  NOT_FOUND: "NOT_FOUND",
  CONTEXT_LIMIT_EXCEEDED: "CONTEXT_LIMIT_EXCEEDED",
  TOKENIZER_MISMATCH: "TOKENIZER_MISMATCH",
  RETENTION_EXPIRED: "RETENTION_EXPIRED",
  TRANSPORT_UDP_BLOCKED_UNSUPPORTED: "TRANSPORT_UDP_BLOCKED_UNSUPPORTED",
  INVALID_FRAME: "INVALID_FRAME",
  INTERNAL_ERROR: "INTERNAL_ERROR",
});

const ERROR_CODE_ORDER = Object.freeze([
  ErrorCode.FRAME_TOO_LARGE,
  ErrorCode.PAYLOAD_TOO_LARGE,
  ErrorCode.JSON_DEPTH_EXCEEDED,
  ErrorCode.EXTENSION_LIMIT_EXCEEDED,
  ErrorCode.UNSUPPORTED_REQUIRED_FEATURE,
  ErrorCode.STREAM_LIMIT_EXCEEDED,
  ErrorCode.QUEUE_OVERFLOW,
  ErrorCode.REPLAY_EXPIRED,
  ErrorCode.UNAUTHORIZED,
  ErrorCode.REVOKED,
  ErrorCode.OPERATION_CONFLICT,
  ErrorCode.LEDGER_FULL,
  ErrorCode.NOT_FOUND,
  ErrorCode.CONTEXT_LIMIT_EXCEEDED,
  ErrorCode.TOKENIZER_MISMATCH,
  ErrorCode.RETENTION_EXPIRED,
  ErrorCode.TRANSPORT_UDP_BLOCKED_UNSUPPORTED,
  ErrorCode.INVALID_FRAME,
  ErrorCode.INTERNAL_ERROR,
]);

const ERROR_CODE_TO_BYTE = Object.freeze(
  Object.fromEntries(ERROR_CODE_ORDER.map((code, idx) => [code, idx]))
);

const ACTION_STATUS_ORDER = Object.freeze([
  "pending",
  "executing",
  "committed",
  "failed",
  "cancelled",
  "unknown",
  "rejected",
]);

const AI_EVENT_KIND_ORDER = Object.freeze([
  "text_delta",
  "tool_call_partial",
  "tool_call_committed",
  "cancel_accepted",
  "cancelled",
  "done",
]);

const FAULT_MODE_ORDER = Object.freeze([
  null,
  "none",
  "fail_before_persist",
  "drop_reply_after_commit",
  "ambiguous_unknown_outcome",
]);

const QUOTE_FIXED_NOTE = "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001";

export class WspError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   */
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "WspError";
    this.code = code;
    this.detail = message;
  }
}

const textEncoder = new TextEncoder();
const textDecoderStrict = new TextDecoder("utf-8", { fatal: true });

// ============================================================================
// Pure-JS Synchronous SHA-256, HMAC-SHA256, HKDF-SHA256 & Base64url Utilities
// ============================================================================

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_W = new Uint32Array(64);

export function sha256BytesSync(input) {
  const bytes = input instanceof Uint8Array ? input : textEncoder.encode(String(input));
  const len = bytes.byteLength;
  const totalLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(totalLen);
  padded.set(bytes, 0);
  padded[len] = 0x80;

  const bitLenHi = Math.floor((len * 8) / 0x1_0000_0000);
  const bitLenLo = (len * 8) >>> 0;
  const dv = new DataView(padded.buffer);
  dv.setUint32(totalLen - 8, bitLenHi, false);
  dv.setUint32(totalLen - 4, bitLenLo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  for (let off = 0; off < totalLen; off += 64) {
    for (let i = 0; i < 16; i++) {
      SHA256_W[i] = dv.getUint32(off + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const w15 = SHA256_W[i - 15];
      const w2 = SHA256_W[i - 2];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      SHA256_W[i] = (SHA256_W[i - 16] + s0 + SHA256_W[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + SHA256_W[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false);
  odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false);
  odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false);
  odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false);
  odv.setUint32(28, h7, false);
  return out;
}

export function hmacSha256Sync(keyBytes, dataBytes) {
  const k = keyBytes instanceof Uint8Array ? keyBytes : textEncoder.encode(String(keyBytes));
  const data = dataBytes instanceof Uint8Array ? dataBytes : textEncoder.encode(String(dataBytes));
  const block = new Uint8Array(64);
  if (k.byteLength > 64) {
    block.set(sha256BytesSync(k), 0);
  } else {
    block.set(k, 0);
  }

  const inner = new Uint8Array(64 + data.byteLength);
  for (let i = 0; i < 64; i++) {
    inner[i] = block[i] ^ 0x36;
  }
  inner.set(data, 64);
  const innerHash = sha256BytesSync(inner);

  const outer = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    outer[i] = block[i] ^ 0x5c;
  }
  outer.set(innerHash, 64);
  return sha256BytesSync(outer);
}

/**
 * Derive a 32-byte `frame_mac_key` matching `src/auth.rs::derive_frame_mac_key`:
 * HKDF-SHA256(salt = session_id || auth_epoch_be, ikm = ikm, info = "wsp1-frame-mac").
 */
export function deriveFrameMacKey(ikm, sessionId, authEpoch) {
  const ikmBytes = ikm instanceof Uint8Array ? ikm : textEncoder.encode(String(ikm));
  const sidBytes = sessionId instanceof Uint8Array ? sessionId : textEncoder.encode(String(sessionId));
  const salt = new Uint8Array(sidBytes.byteLength + 8);
  salt.set(sidBytes, 0);
  new DataView(salt.buffer).setBigUint64(sidBytes.byteLength, coerceU64(authEpoch), false);
  const prk = hmacSha256Sync(salt, ikmBytes);
  const info = textEncoder.encode("wsp1-frame-mac");
  const t1Input = new Uint8Array(info.byteLength + 1);
  t1Input.set(info, 0);
  t1Input[info.byteLength] = 0x01;
  return hmacSha256Sync(prk, t1Input);
}

const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function base64UrlEncode(bytes) {
  const input = bytes instanceof Uint8Array ? bytes : textEncoder.encode(String(bytes));
  let out = "";
  let i = 0;
  while (i + 3 <= input.byteLength) {
    const n = (input[i] << 16) | (input[i + 1] << 8) | input[i + 2];
    out +=
      B64URL_ALPHABET[(n >>> 18) & 0x3f] +
      B64URL_ALPHABET[(n >>> 12) & 0x3f] +
      B64URL_ALPHABET[(n >>> 6) & 0x3f] +
      B64URL_ALPHABET[n & 0x3f];
    i += 3;
  }
  const rem = input.byteLength - i;
  if (rem === 1) {
    const n = input[i] << 16;
    out += B64URL_ALPHABET[(n >>> 18) & 0x3f] + B64URL_ALPHABET[(n >>> 12) & 0x3f];
  } else if (rem === 2) {
    const n = (input[i] << 16) | (input[i + 1] << 8);
    out +=
      B64URL_ALPHABET[(n >>> 18) & 0x3f] +
      B64URL_ALPHABET[(n >>> 12) & 0x3f] +
      B64URL_ALPHABET[(n >>> 6) & 0x3f];
  }
  return out;
}

export function base64UrlDecode(str) {
  if (typeof str !== "string" || str.length % 4 === 1) {
    throw new WspError(ErrorCode.UNAUTHORIZED, "invalid base64url encoding");
  }
  const vals = new Int16Array(str.length);
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c >= 65 && c <= 90) vals[i] = c - 65;
    else if (c >= 97 && c <= 122) vals[i] = c - 97 + 26;
    else if (c >= 48 && c <= 57) vals[i] = c - 48 + 52;
    else if (c === 45) vals[i] = 62;
    else if (c === 95) vals[i] = 63;
    else throw new WspError(ErrorCode.UNAUTHORIZED, "invalid base64url character");
  }
  const outLen = Math.floor((str.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let i = 0;
  let o = 0;
  while (i + 4 <= str.length) {
    const n = (vals[i] << 18) | (vals[i + 1] << 12) | (vals[i + 2] << 6) | vals[i + 3];
    out[o++] = (n >>> 16) & 0xff;
    out[o++] = (n >>> 8) & 0xff;
    out[o++] = n & 0xff;
    i += 4;
  }
  const rem = str.length - i;
  if (rem === 2) {
    const n = (vals[i] << 18) | (vals[i + 1] << 12);
    out[o++] = (n >>> 16) & 0xff;
  } else if (rem === 3) {
    const n = (vals[i] << 18) | (vals[i + 1] << 12) | (vals[i + 2] << 6);
    out[o++] = (n >>> 16) & 0xff;
    out[o++] = (n >>> 8) & 0xff;
  }
  return out;
}

export function base64Decode(str) {
  if (typeof str !== "string") {
    throw new WspError(ErrorCode.INVALID_FRAME, "base64 input must be string");
  }
  let end = str.length;
  while (end > 0 && str.charCodeAt(end - 1) === 61) {
    end -= 1;
  }
  const norm = str.slice(0, end).replace(/\+/g, "-").replace(/\//g, "_");
  return base64UrlDecode(norm);
}

export function base64Encode(bytes) {
  const b64 = base64UrlEncode(bytes).replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (b64.length % 4)) % 4;
  return b64 + "=".repeat(pad);
}

// ============================================================================
// Limits, MsgType & Extension Validation
// ============================================================================

/**
 * Normalize camelCase or snake_case partial limit overrides against DEFAULT_LIMITS.
 */
export function normalizeLimits(overrides = {}) {
  if (!overrides || typeof overrides !== "object") {
    return { ...DEFAULT_LIMITS };
  }
  return {
    maxFrameBytes:
      overrides.maxFrameBytes ?? overrides.max_frame_bytes ?? DEFAULT_LIMITS.maxFrameBytes,
    maxDecodedBytes:
      overrides.maxDecodedBytes ?? overrides.max_decoded_bytes ?? DEFAULT_LIMITS.maxDecodedBytes,
    maxJsonDepth:
      overrides.maxJsonDepth ?? overrides.max_json_depth ?? DEFAULT_LIMITS.maxJsonDepth,
    maxExtensionsPerFrame:
      overrides.maxExtensionsPerFrame ??
      overrides.max_extensions_per_frame ??
      DEFAULT_LIMITS.maxExtensionsPerFrame,
    maxExtensionValueBytes:
      overrides.maxExtensionValueBytes ??
      overrides.max_extension_value_bytes ??
      DEFAULT_LIMITS.maxExtensionValueBytes,
    maxConcurrentStreams:
      overrides.maxConcurrentStreams ??
      overrides.max_concurrent_streams ??
      DEFAULT_LIMITS.maxConcurrentStreams,
    maxClientQueueBytes:
      overrides.maxClientQueueBytes ??
      overrides.max_client_queue_bytes ??
      DEFAULT_LIMITS.maxClientQueueBytes,
    maxReplayEvents:
      overrides.maxReplayEvents ?? overrides.max_replay_events ?? DEFAULT_LIMITS.maxReplayEvents,
    maxReplayBytes:
      overrides.maxReplayBytes ?? overrides.max_replay_bytes ?? DEFAULT_LIMITS.maxReplayBytes,
    maxReplayAgeMs:
      overrides.maxReplayAgeMs ?? overrides.max_replay_age_ms ?? DEFAULT_LIMITS.maxReplayAgeMs,
    maxContextBytes:
      overrides.maxContextBytes ?? overrides.max_context_bytes ?? DEFAULT_LIMITS.maxContextBytes,
    maxContextRevisionsPerTenant:
      overrides.maxContextRevisionsPerTenant ??
      overrides.max_context_revisions_per_tenant ??
      DEFAULT_LIMITS.maxContextRevisionsPerTenant,
    maxOperationRecords:
      overrides.maxOperationRecords ??
      overrides.max_operation_records ??
      DEFAULT_LIMITS.maxOperationRecords,
    maxAiRetainedEvents:
      overrides.maxAiRetainedEvents ??
      overrides.max_ai_retained_events ??
      DEFAULT_LIMITS.maxAiRetainedEvents,
    aiEventRetentionMs:
      overrides.aiEventRetentionMs ??
      overrides.ai_event_retention_ms ??
      DEFAULT_LIMITS.aiEventRetentionMs,
    batchDeadlineMs:
      overrides.batchDeadlineMs ?? overrides.batch_deadline_ms ?? DEFAULT_LIMITS.batchDeadlineMs,
  };
}

/**
 * Resolve a Phase 0 MsgType byte or name to its numeric byte value (`0x01..0x0F`).
 */
export function resolveMsgType(msgType) {
  if (typeof msgType === "number") {
    if (Number.isInteger(msgType) && MSG_TYPE_NAMES[msgType] !== undefined) {
      return msgType;
    }
    throw new WspError(
      ErrorCode.INVALID_FRAME,
      `unknown msg_type 0x${Number(msgType).toString(16).padStart(2, "0")}`
    );
  }
  if (typeof msgType === "string" && Object.prototype.hasOwnProperty.call(MsgType, msgType)) {
    return MsgType[msgType];
  }
  throw new WspError(ErrorCode.INVALID_FRAME, `unknown msg_type ${String(msgType)}`);
}

/**
 * Resolve a `wsp/1` MsgType byte or name to its numeric byte value (`0x01..0x13`).
 */
export function resolveMsgTypeV1(msgType) {
  if (typeof msgType === "number") {
    if (Number.isInteger(msgType) && MSG_TYPE_NAMES_V1[msgType] !== undefined) {
      return msgType;
    }
    throw new WspError(
      ErrorCode.INVALID_FRAME,
      `unknown msg_type 0x${Number(msgType).toString(16).padStart(2, "0")}`
    );
  }
  if (typeof msgType === "string" && Object.prototype.hasOwnProperty.call(MsgTypeV1, msgType)) {
    return MsgTypeV1[msgType];
  }
  throw new WspError(ErrorCode.INVALID_FRAME, `unknown msg_type ${String(msgType)}`);
}

export function trafficClassForMsgType(msgType, payloadLen = 0) {
  const code = resolveMsgTypeV1(msgType);
  switch (code) {
    case MsgTypeV1.Auth:
    case MsgTypeV1.AuthOk:
    case MsgTypeV1.Error:
    case MsgTypeV1.AiCancel:
    case MsgTypeV1.Heartbeat:
    case MsgTypeV1.SessionResume:
    case MsgTypeV1.Reset:
      return TrafficClass.CONTROL;
    case MsgTypeV1.Snapshot:
    case MsgTypeV1.SnapshotChunk:
      return TrafficClass.BULK;
    case MsgTypeV1.AiContextOp:
      return payloadLen > SNAPSHOT_CHUNK_MAX_BYTES ? TrafficClass.BULK : TrafficClass.INTERACTIVE;
    default:
      return TrafficClass.INTERACTIVE;
  }
}

export function isRequiredExtension(extId) {
  return (extId & EXT_REQUIRED_BIT) !== 0;
}

function coerceExtensionBytes(value) {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (Array.isArray(value)) {
    const out = new Uint8Array(value.length);
    for (let i = 0; i < value.length; i++) {
      const b = value[i];
      if (!Number.isInteger(b) || b < 0 || b > 255) {
        throw new WspError(ErrorCode.INVALID_FRAME, `invalid extension byte at index ${i}`);
      }
      out[i] = b;
    }
    return out;
  }
  if (typeof value === "string") {
    return textEncoder.encode(value);
  }
  throw new WspError(ErrorCode.INVALID_FRAME, "extension value must be Uint8Array, byte array, or string");
}

export function validateExtensions(extensions, limitsInput = DEFAULT_LIMITS) {
  const limits = normalizeLimits(limitsInput);
  if (!Array.isArray(extensions)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "extensions must be an array");
  }
  if (extensions.length > limits.maxExtensionsPerFrame) {
    throw new WspError(
      ErrorCode.EXTENSION_LIMIT_EXCEEDED,
      `extension count ${extensions.length} exceeds limit ${limits.maxExtensionsPerFrame}`
    );
  }
  const skippedOptional = [];
  for (const ext of extensions) {
    if (!ext || typeof ext !== "object" || !Number.isInteger(ext.id) || ext.id < 0 || ext.id > 0xffff) {
      throw new WspError(ErrorCode.INVALID_FRAME, `invalid extension id ${String(ext?.id)}`);
    }
    const bytes = coerceExtensionBytes(ext.value);
    if (bytes.byteLength > limits.maxExtensionValueBytes) {
      throw new WspError(
        ErrorCode.EXTENSION_LIMIT_EXCEEDED,
        `extension 0x${ext.id.toString(16).padStart(4, "0")} length ${bytes.byteLength} exceeds limit ${limits.maxExtensionValueBytes}`
      );
    }
    if (isRequiredExtension(ext.id)) {
      throw new WspError(
        ErrorCode.UNSUPPORTED_REQUIRED_FEATURE,
        `unsupported required extension 0x${ext.id.toString(16).padStart(4, "0")}`
      );
    }
    skippedOptional.push({ id: ext.id, byteLength: bytes.byteLength });
  }
  return skippedOptional;
}

export function checkJsonDepth(value, maxDepth = DEFAULT_LIMITS.maxJsonDepth) {
  const stack = [{ v: value, depth: 1 }];
  while (stack.length > 0) {
    const { v, depth } = stack.pop();
    if (depth > maxDepth) {
      throw new WspError(
        ErrorCode.JSON_DEPTH_EXCEEDED,
        `json depth exceeded limit ${maxDepth}`
      );
    }
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) {
        stack.push({ v: v[i], depth: depth + 1 });
      }
    } else if (v !== null && typeof v === "object") {
      const vals = Object.values(v);
      for (let i = 0; i < vals.length; i++) {
        stack.push({ v: vals[i], depth: depth + 1 });
      }
    }
  }
}

export function parseBoundedJson(bytes, limitsInput = DEFAULT_LIMITS) {
  const limits = normalizeLimits(limitsInput);
  if (!(bytes instanceof Uint8Array)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "payload bytes must be a Uint8Array");
  }
  if (bytes.byteLength > limits.maxDecodedBytes) {
    throw new WspError(
      ErrorCode.PAYLOAD_TOO_LARGE,
      `payload ${bytes.byteLength} exceeds ${limits.maxDecodedBytes}`
    );
  }
  let text;
  try {
    text = textDecoderStrict.decode(bytes);
  } catch (err) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid utf-8 payload: ${err.message}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid json: ${err.message}`);
  }
  checkJsonDepth(parsed, limits.maxJsonDepth);
  return parsed;
}

export function canonicalizeJson(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalizeJson);
  }
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort();
    const out = {};
    for (const k of keys) {
      if (value[k] !== undefined) {
        out[k] = canonicalizeJson(value[k]);
      }
    }
    return out;
  }
  return value;
}

export async function sha256Hex(bytes) {
  const input = bytes instanceof Uint8Array ? bytes : textEncoder.encode(String(bytes));
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const digest = await subtle.digest("SHA-256", input);
    return bytesToHex(new Uint8Array(digest));
  }
  return bytesToHex(sha256BytesSync(input));
}

export async function payloadFingerprint(action, payload) {
  const canonical = {
    action: String(action),
    payload: canonicalizeJson(payload),
  };
  const encoded = textEncoder.encode(JSON.stringify(canonical));
  return sha256Hex(encoded);
}

function coerceU64(value) {
  if (typeof value === "bigint") {
    if (value < 0n || value > 0xffff_ffff_ffff_ffffn) {
      throw new WspError(ErrorCode.INVALID_FRAME, "u64 value out of range");
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0 || !Number.isSafeInteger(value)) {
      throw new WspError(
        ErrorCode.INVALID_FRAME,
        "numeric u64 value must be a non-negative safe integer (use BigInt for > 2^53-1)"
      );
    }
    return BigInt(value);
  }
  throw new WspError(ErrorCode.INVALID_FRAME, "u64 value must be a BigInt or safe integer");
}

function coerceI64(value) {
  if (typeof value === "bigint") {
    if (value < -0x8000_0000_0000_0000n || value > 0x7fff_ffff_ffff_ffffn) {
      throw new WspError(ErrorCode.INVALID_FRAME, "i64 value out of range");
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw new WspError(
        ErrorCode.INVALID_FRAME,
        "numeric i64 value must be a safe integer (use BigInt for full i64)"
      );
    }
    return BigInt(value);
  }
  throw new WspError(ErrorCode.INVALID_FRAME, "i64 value must be a BigInt or safe integer");
}

function bigIntToSafeOrBigInt(v) {
  if (v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)) {
    return Number(v);
  }
  return v;
}

// ============================================================================
// Canonical LEB128 Varints & ZigZag (`src/codec/varint.rs` 100% Parity)
// ============================================================================

export function uleb128Len(value) {
  let v = coerceU64(value);
  let len = 1;
  while (v >= 0x80n) {
    v >>= 7n;
    len += 1;
  }
  return len;
}

export function writeUleb128(value, out) {
  let v = coerceU64(value);
  for (;;) {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) {
      byte |= 0x80;
    }
    out.push(byte);
    if (v === 0n) {
      break;
    }
  }
}

export function encodeUleb128(value) {
  const out = [];
  writeUleb128(value, out);
  return new Uint8Array(out);
}

/**
 * Decode canonical unsigned LEB128 (`u64`) starting at `offset`.
 * Rejects empty/truncated inputs, >10 bytes, 10th byte > 0x01, and non-minimal encodings.
 */
export function decodeUleb128(bytes, offset = 0) {
  if (!(bytes instanceof Uint8Array)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "uleb128 input must be Uint8Array");
  }
  let result = 0n;
  let shift = 0n;
  for (let idx = 0; offset + idx < bytes.byteLength; idx++) {
    if (idx >= 10) {
      throw new WspError(ErrorCode.INVALID_FRAME, "uleb128 exceeds maximum 10 bytes");
    }
    const byte = bytes[offset + idx];
    if (idx === 9 && byte > 0x01) {
      throw new WspError(ErrorCode.INVALID_FRAME, "uleb128 overflows u64");
    }
    if (idx > 0 && byte === 0x00) {
      throw new WspError(ErrorCode.INVALID_FRAME, "non-minimal (overlong) uleb128 encoding");
    }
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result, bytesRead: idx + 1 };
    }
    shift += 7n;
  }
  throw new WspError(ErrorCode.INVALID_FRAME, "truncated uleb128 encoding");
}

export function zigzagEncode(n) {
  const s = coerceI64(n);
  return BigInt.asUintN(64, (s << 1n) ^ (s >> 63n));
}

export function zigzagDecode(u) {
  const uv = coerceU64(u);
  return BigInt.asIntN(64, (uv >> 1n) ^ -(uv & 1n));
}

// ============================================================================
// Phase 0 (`wsp-lab/0`) Binary Envelope & `wss-json` Envelope
// ============================================================================

export function encodeFrame(frame, limitsInput = DEFAULT_LIMITS) {
  const limits = normalizeLimits(limitsInput);
  const version = frame.version ?? WIRE_VERSION;
  if (!Number.isInteger(version) || version < 0 || version > 0xff) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid wire version ${String(version)}`);
  }
  const msgType = resolveMsgType(frame.msgType ?? frame.msg_type);
  const streamOpId = coerceU64(frame.streamOpId ?? frame.stream_op_id ?? 0n);
  const rawExtensions = frame.extensions ?? [];
  if (!Array.isArray(rawExtensions)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "extensions must be an array");
  }
  if (rawExtensions.length > limits.maxExtensionsPerFrame) {
    throw new WspError(
      ErrorCode.EXTENSION_LIMIT_EXCEEDED,
      `extension count ${rawExtensions.length} exceeds limit ${limits.maxExtensionsPerFrame}`
    );
  }

  let extBytesTotal = 0;
  const normalizedExts = new Array(rawExtensions.length);
  for (let i = 0; i < rawExtensions.length; i++) {
    const ext = rawExtensions[i];
    if (!ext || !Number.isInteger(ext.id) || ext.id < 0 || ext.id > 0xffff) {
      throw new WspError(ErrorCode.INVALID_FRAME, `invalid extension id at index ${i}`);
    }
    const valBytes = coerceExtensionBytes(ext.value);
    if (valBytes.byteLength > limits.maxExtensionValueBytes) {
      throw new WspError(
        ErrorCode.EXTENSION_LIMIT_EXCEEDED,
        `extension 0x${ext.id.toString(16).padStart(4, "0")} length ${valBytes.byteLength} exceeds limit ${limits.maxExtensionValueBytes}`
      );
    }
    extBytesTotal += 4 + valBytes.byteLength;
    normalizedExts[i] = { id: ext.id, value: valBytes };
  }

  let payloadBytes;
  if (frame.payload instanceof Uint8Array) {
    payloadBytes = frame.payload;
  } else if (typeof frame.payload === "string" && frame.rawPayloadString === true) {
    payloadBytes = textEncoder.encode(frame.payload);
  } else {
    checkJsonDepth(frame.payload, limits.maxJsonDepth);
    payloadBytes = textEncoder.encode(JSON.stringify(frame.payload ?? {}));
  }

  const totalBytes = ENVELOPE_FIXED_OVERHEAD + extBytesTotal + payloadBytes.byteLength;
  if (totalBytes > limits.maxFrameBytes) {
    throw new WspError(
      ErrorCode.FRAME_TOO_LARGE,
      `encoded frame ${totalBytes} exceeds limit ${limits.maxFrameBytes}`
    );
  }
  if (payloadBytes.byteLength > limits.maxDecodedBytes) {
    throw new WspError(
      ErrorCode.PAYLOAD_TOO_LARGE,
      `encoded payload ${payloadBytes.byteLength} exceeds limit ${limits.maxDecodedBytes}`
    );
  }

  const out = new Uint8Array(totalBytes);
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);

  out[0] = ENVELOPE_MAGIC[0];
  out[1] = ENVELOPE_MAGIC[1];
  out[2] = version;
  out[3] = msgType;
  out[4] = normalizedExts.length === 0 ? 0 : FLAG_HAS_EXTENSIONS;
  dv.setBigUint64(5, streamOpId, false);
  dv.setUint16(13, normalizedExts.length, false);

  let offset = 15;
  for (const ext of normalizedExts) {
    dv.setUint16(offset, ext.id, false);
    dv.setUint16(offset + 2, ext.value.byteLength, false);
    out.set(ext.value, offset + 4);
    offset += 4 + ext.value.byteLength;
  }

  dv.setUint32(offset, payloadBytes.byteLength, false);
  out.set(payloadBytes, offset + 4);

  return out;
}

export function decodeFrame(bytes, limitsInput = DEFAULT_LIMITS, options = {}) {
  const limits = normalizeLimits(limitsInput);
  const parseJson = options.parseJson !== false;
  const exactLength = options.exactLength === true;

  if (!(bytes instanceof Uint8Array)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "input must be a Uint8Array");
  }
  if (bytes.byteLength < 15) {
    throw new WspError(
      ErrorCode.INVALID_FRAME,
      `truncated header: expected at least 15 bytes, got ${bytes.byteLength}`
    );
  }

  if (bytes[0] !== ENVELOPE_MAGIC[0] || bytes[1] !== ENVELOPE_MAGIC[1]) {
    throw new WspError(ErrorCode.INVALID_FRAME, "bad envelope magic");
  }

  const version = bytes[2];
  if (version !== WIRE_VERSION) {
    throw new WspError(
      ErrorCode.UNSUPPORTED_REQUIRED_FEATURE,
      `unsupported wire version ${version}`
    );
  }

  const msgType = resolveMsgType(bytes[3]);
  const flags = bytes[4];

  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const streamOpId = dv.getBigUint64(5, false);
  const extCount = dv.getUint16(13, false);

  if ((flags & FLAG_HAS_EXTENSIONS) === 0 && extCount > 0) {
    throw new WspError(
      ErrorCode.INVALID_FRAME,
      "ext_count non-zero without HAS_EXTENSIONS flag"
    );
  }

  if (extCount > limits.maxExtensionsPerFrame) {
    throw new WspError(
      ErrorCode.EXTENSION_LIMIT_EXCEEDED,
      `ext_count ${extCount} exceeds limit ${limits.maxExtensionsPerFrame}`
    );
  }

  let offset = 15;
  const extensions = [];

  for (let i = 0; i < extCount; i++) {
    if (offset + 4 > bytes.byteLength) {
      throw new WspError(ErrorCode.INVALID_FRAME, `truncated extension header at index ${i}`);
    }
    const id = dv.getUint16(offset, false);
    const len = dv.getUint16(offset + 2, false);

    if (len > limits.maxExtensionValueBytes) {
      throw new WspError(
        ErrorCode.EXTENSION_LIMIT_EXCEEDED,
        `ext 0x${id.toString(16).padStart(4, "0")} value len ${len} exceeds limit ${limits.maxExtensionValueBytes}`
      );
    }
    const nextOffset = offset + 4 + len;
    if (nextOffset > limits.maxFrameBytes) {
      throw new WspError(
        ErrorCode.FRAME_TOO_LARGE,
        `frame header+extensions size ${nextOffset} exceeds limit ${limits.maxFrameBytes}`
      );
    }
    if (nextOffset > bytes.byteLength) {
      throw new WspError(ErrorCode.INVALID_FRAME, `truncated extension value at index ${i}`);
    }
    const value = bytes.slice(offset + 4, nextOffset);
    extensions.push({ id, value });
    offset = nextOffset;
  }

  if (offset + 4 > bytes.byteLength) {
    throw new WspError(ErrorCode.INVALID_FRAME, "truncated payload length field");
  }
  const payloadLen = dv.getUint32(offset, false);
  const consumed = offset + 4 + payloadLen;

  if (consumed > limits.maxFrameBytes) {
    throw new WspError(
      ErrorCode.FRAME_TOO_LARGE,
      `frame size ${consumed} (payload ${payloadLen}) exceeds limit ${limits.maxFrameBytes}`
    );
  }
  if (payloadLen > limits.maxDecodedBytes) {
    throw new WspError(
      ErrorCode.PAYLOAD_TOO_LARGE,
      `payload size ${payloadLen} exceeds limit ${limits.maxDecodedBytes}`
    );
  }
  if (consumed > bytes.byteLength) {
    throw new WspError(
      ErrorCode.INVALID_FRAME,
      `truncated payload: need ${payloadLen} bytes, only ${bytes.byteLength - (offset + 4)} available`
    );
  }
  if (exactLength && consumed !== bytes.byteLength) {
    throw new WspError(
      ErrorCode.INVALID_FRAME,
      `trailing bytes after frame: consumed ${consumed}, total ${bytes.byteLength}`
    );
  }

  const skippedOptionalExtensions = validateExtensions(extensions, limits);

  const payloadBytes = bytes.slice(offset + 4, consumed);
  const payload = parseJson ? parseBoundedJson(payloadBytes, limits) : undefined;

  return {
    version,
    msgType,
    msgTypeName: MSG_TYPE_NAMES[msgType],
    flags,
    streamOpId,
    extensions,
    skippedOptionalExtensions,
    payloadBytes,
    payload,
    bytesConsumed: consumed,
  };
}

export function decodeWsEnvelope(rawText, limitsInput = DEFAULT_LIMITS) {
  const limits = normalizeLimits(limitsInput);
  const byteLen = textEncoder.encode(rawText).byteLength;
  if (byteLen > limits.maxFrameBytes) {
    throw new WspError(
      ErrorCode.FRAME_TOO_LARGE,
      `ws frame ${byteLen} exceeds limit ${limits.maxFrameBytes}`
    );
  }
  if (byteLen > limits.maxDecodedBytes) {
    throw new WspError(
      ErrorCode.PAYLOAD_TOO_LARGE,
      `ws payload ${byteLen} exceeds limit ${limits.maxDecodedBytes}`
    );
  }
  let obj;
  try {
    obj = JSON.parse(rawText);
  } catch (err) {
    throw new WspError(ErrorCode.INVALID_FRAME, `ws json: ${err.message}`);
  }
  checkJsonDepth(obj, limits.maxJsonDepth);
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "ws envelope must be a JSON object");
  }
  if (obj.v !== WIRE_VERSION) {
    throw new WspError(
      ErrorCode.UNSUPPORTED_REQUIRED_FEATURE,
      `unsupported ws version ${String(obj.v)}`
    );
  }
  const msgType = resolveMsgType(obj.type);
  if (!Number.isInteger(obj.op_id) || obj.op_id < 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, "ws envelope op_id must be a non-negative integer");
  }
  const extensions = obj.extensions ?? [];
  const skippedOptionalExtensions = validateExtensions(extensions, limits);
  return {
    v: obj.v,
    type: MSG_TYPE_NAMES[msgType],
    msgType,
    op_id: obj.op_id,
    extensions,
    skippedOptionalExtensions,
    payload: obj.payload,
  };
}

export function encodeWsEnvelope(envelope, limitsInput = DEFAULT_LIMITS) {
  const limits = normalizeLimits(limitsInput);
  const msgType = resolveMsgType(envelope.type ?? envelope.msgType);
  const opId = envelope.op_id ?? envelope.opId ?? 0;
  if (!Number.isInteger(opId) || opId < 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, "ws envelope op_id must be a non-negative integer");
  }
  const extensions = (envelope.extensions ?? []).map((ext) => ({
    id: ext.id,
    value: Array.from(coerceExtensionBytes(ext.value)),
  }));
  if (extensions.length > limits.maxExtensionsPerFrame) {
    throw new WspError(ErrorCode.EXTENSION_LIMIT_EXCEEDED, "too many extensions");
  }
  for (const ext of extensions) {
    if (ext.value.length > limits.maxExtensionValueBytes) {
      throw new WspError(ErrorCode.EXTENSION_LIMIT_EXCEEDED, "extension value too large");
    }
  }
  const wireObj = {
    v: envelope.v ?? WIRE_VERSION,
    type: MSG_TYPE_NAMES[msgType],
    op_id: opId,
    ...(extensions.length > 0 ? { extensions } : {}),
    payload: envelope.payload ?? {},
  };
  checkJsonDepth(wireObj, limits.maxJsonDepth);
  const text = JSON.stringify(wireObj);
  const byteLen = textEncoder.encode(text).byteLength;
  if (byteLen > limits.maxFrameBytes) {
    throw new WspError(
      ErrorCode.FRAME_TOO_LARGE,
      `ws encoded frame ${byteLen} exceeds limit ${limits.maxFrameBytes}`
    );
  }
  return text;
}

// ============================================================================
// `wsp/1` (`0x02`) Frame MAC & WireFrameV1 Envelope (`src/contract.rs`)
// ============================================================================

/**
 * Compute 16-byte truncated HMAC-SHA256 frame authentication tag:
 * `HMAC_SHA256(key, direction_byte || header_and_payload || session_id || auth_epoch_be)[0..16]`.
 */
export function computeFrameMacSync(macCtx, headerAndPayload) {
  const key = macCtx.key instanceof Uint8Array ? macCtx.key : base64Decode(macCtx.key);
  const sid =
    macCtx.sessionId instanceof Uint8Array
      ? macCtx.sessionId
      : textEncoder.encode(String(macCtx.sessionId ?? macCtx.session_id ?? ""));
  const epoch = coerceU64(macCtx.authEpoch ?? macCtx.auth_epoch ?? 0n);
  const direction = macCtx.direction ?? MacDirection.ClientToServer;
  if (direction !== MacDirection.ClientToServer && direction !== MacDirection.ServerToClient) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid MAC direction ${String(direction)}`);
  }

  const msg = new Uint8Array(1 + headerAndPayload.byteLength + sid.byteLength + 8);
  msg[0] = direction;
  msg.set(headerAndPayload, 1);
  msg.set(sid, 1 + headerAndPayload.byteLength);
  new DataView(msg.buffer).setBigUint64(
    1 + headerAndPayload.byteLength + sid.byteLength,
    epoch,
    false
  );
  return hmacSha256Sync(key, msg).slice(0, FRAME_MAC_TAG_LEN);
}

export async function computeFrameMac(macCtx, headerAndPayload) {
  return computeFrameMacSync(macCtx, headerAndPayload);
}

export function verifyFrameMacSync(macCtx, headerAndPayload, tag) {
  if (!(tag instanceof Uint8Array) || tag.byteLength !== FRAME_MAC_TAG_LEN) {
    throw new WspError(ErrorCode.UNAUTHORIZED, "invalid frame MAC tag length");
  }
  const expected = computeFrameMacSync(macCtx, headerAndPayload);
  let diff = 0;
  for (let i = 0; i < FRAME_MAC_TAG_LEN; i++) {
    diff |= expected[i] ^ tag[i];
  }
  if (diff !== 0) {
    throw new WspError(ErrorCode.UNAUTHORIZED, "frame MAC verification failed");
  }
}

export async function verifyFrameMac(macCtx, headerAndPayload, tag) {
  verifyFrameMacSync(macCtx, headerAndPayload, tag);
}

/**
 * Encode a `wsp/1` (`WIRE_VERSION_V1 = 0x02`) compact binary envelope frame.
 * Matches `src/contract.rs::WireFrameV1::encode_with_mac` byte-for-byte.
 */
export function encodeFrameV1(frame, limitsInput = DEFAULT_LIMITS, macCtx = null) {
  const limits = normalizeLimits(limitsInput);
  const version = frame.version ?? WIRE_VERSION_V1;
  if (version !== WIRE_VERSION_V1) {
    throw new WspError(
      ErrorCode.UNSUPPORTED_REQUIRED_FEATURE,
      `unsupported v1 wire version ${String(version)}`
    );
  }
  const msgType = resolveMsgTypeV1(frame.msgType ?? frame.msg_type);
  const rawFlags = frame.flags ?? 0;
  if (!Number.isInteger(rawFlags) || rawFlags < 0 || rawFlags > 0xff) {
    throw new WspError(ErrorCode.INVALID_FRAME, "invalid v1 frame flags");
  }
  if ((rawFlags & V1_RESERVED_FLAGS_MASK) !== 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, "reserved v1 header flag bits must be zero");
  }
  if (msgType === MsgTypeV1.Auth && (rawFlags & FLAG_COMPRESSED) !== 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, "Auth frames must never be compressed");
  }

  const streamOpId = coerceU64(frame.streamOpId ?? frame.stream_op_id ?? 0n);
  const epochSeq = coerceU64(frame.epochSeq ?? frame.epoch_seq ?? 0n);
  const rawExtensions = frame.extensions ?? [];
  if (!Array.isArray(rawExtensions)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "extensions must be an array");
  }
  if (rawExtensions.length > limits.maxExtensionsPerFrame) {
    throw new WspError(ErrorCode.EXTENSION_LIMIT_EXCEEDED, "too many extensions");
  }

  let extBytesTotal = 0;
  const normalizedExts = new Array(rawExtensions.length);
  if (rawExtensions.length > 0) {
    extBytesTotal += uleb128Len(rawExtensions.length);
    for (let i = 0; i < rawExtensions.length; i++) {
      const ext = rawExtensions[i];
      if (!ext || !Number.isInteger(ext.id) || ext.id < 0 || ext.id > 0xffff) {
        throw new WspError(ErrorCode.INVALID_FRAME, `invalid extension id at index ${i}`);
      }
      const valBytes = coerceExtensionBytes(ext.value);
      if (valBytes.byteLength > limits.maxExtensionValueBytes) {
        throw new WspError(ErrorCode.EXTENSION_LIMIT_EXCEEDED, "extension value too large");
      }
      extBytesTotal += 2 + uleb128Len(valBytes.byteLength) + valBytes.byteLength;
      normalizedExts[i] = { id: ext.id, value: valBytes };
    }
  }

  let payloadBytes;
  if (frame.payload instanceof Uint8Array) {
    payloadBytes = frame.payload;
  } else if (typeof frame.payload === "string" && frame.rawPayloadString === true) {
    payloadBytes = textEncoder.encode(frame.payload);
  } else {
    checkJsonDepth(frame.payload, limits.maxJsonDepth);
    payloadBytes = textEncoder.encode(JSON.stringify(frame.payload ?? {}));
  }

  if (payloadBytes.byteLength > limits.maxDecodedBytes) {
    throw new WspError(
      ErrorCode.PAYLOAD_TOO_LARGE,
      `payload ${payloadBytes.byteLength} exceeds max_decoded_bytes ${limits.maxDecodedBytes}`
    );
  }

  let flags = rawFlags & ~FLAG_HAS_EXTENSIONS;
  if (normalizedExts.length > 0) {
    flags |= FLAG_HAS_EXTENSIONS;
  }
  const hasMac = Boolean(macCtx) || (flags & FLAG_AUTHENTICATED_MAC) !== 0;
  if (hasMac) {
    flags |= FLAG_AUTHENTICATED_MAC;
  }
  const macLen = hasMac ? FRAME_MAC_TAG_LEN : 0;

  const headerAndPayloadLen =
    5 +
    uleb128Len(streamOpId) +
    uleb128Len(epochSeq) +
    extBytesTotal +
    uleb128Len(payloadBytes.byteLength) +
    payloadBytes.byteLength;
  const totalBytes = headerAndPayloadLen + macLen;
  if (totalBytes > limits.maxFrameBytes) {
    throw new WspError(
      ErrorCode.FRAME_TOO_LARGE,
      `encoded v1 frame ${totalBytes} exceeds limit ${limits.maxFrameBytes}`
    );
  }

  const out = new Uint8Array(totalBytes);
  out[0] = ENVELOPE_MAGIC[0];
  out[1] = ENVELOPE_MAGIC[1];
  out[2] = version;
  out[3] = msgType;
  out[4] = flags;

  const varBuf = [];
  writeUleb128(streamOpId, varBuf);
  writeUleb128(epochSeq, varBuf);
  if (normalizedExts.length > 0) {
    writeUleb128(normalizedExts.length, varBuf);
    for (const ext of normalizedExts) {
      varBuf.push((ext.id >>> 8) & 0xff, ext.id & 0xff);
      writeUleb128(ext.value.byteLength, varBuf);
      for (let j = 0; j < ext.value.byteLength; j++) {
        varBuf.push(ext.value[j]);
      }
    }
  }
  writeUleb128(payloadBytes.byteLength, varBuf);
  out.set(varBuf, 5);
  out.set(payloadBytes, 5 + varBuf.length);

  if (macCtx) {
    const tag = computeFrameMacSync(macCtx, out.subarray(0, headerAndPayloadLen));
    out.set(tag, headerAndPayloadLen);
  } else if ((flags & FLAG_AUTHENTICATED_MAC) !== 0) {
    const tag = frame.macTag ?? frame.mac_tag;
    if (!(tag instanceof Uint8Array) || tag.byteLength !== FRAME_MAC_TAG_LEN) {
      throw new WspError(
        ErrorCode.INVALID_FRAME,
        "FLAG_AUTHENTICATED_MAC set without macTag or macCtx"
      );
    }
    out.set(tag, headerAndPayloadLen);
  }
  return out;
}

/**
 * Decode a `wsp/1` (`0x02`) wire frame with pre-allocation bounds & optional MAC verification.
 * Matches `src/contract.rs::WireFrameV1::decode_slice_with_mac`.
 */
export function decodeFrameV1(bytes, limitsInput = DEFAULT_LIMITS, options = {}) {
  const limits = normalizeLimits(limitsInput);
  const macCtx = options.macCtx ?? null;
  const exactLength = options.exactLength !== false;
  const parseJson = options.parseJson === true;

  if (!(bytes instanceof Uint8Array)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "input must be a Uint8Array");
  }
  if (bytes.byteLength > limits.maxFrameBytes) {
    throw new WspError(
      ErrorCode.FRAME_TOO_LARGE,
      `frame size ${bytes.byteLength} exceeds limit ${limits.maxFrameBytes}`
    );
  }
  if (bytes.byteLength < 5) {
    throw new WspError(ErrorCode.INVALID_FRAME, "truncated v1 frame header");
  }
  if (bytes[0] !== ENVELOPE_MAGIC[0] || bytes[1] !== ENVELOPE_MAGIC[1]) {
    throw new WspError(ErrorCode.INVALID_FRAME, "bad envelope magic");
  }
  const version = bytes[2];
  if (version !== WIRE_VERSION_V1) {
    throw new WspError(
      ErrorCode.UNSUPPORTED_REQUIRED_FEATURE,
      `unsupported wire version ${version}`
    );
  }
  const msgType = resolveMsgTypeV1(bytes[3]);
  const flags = bytes[4];
  if ((flags & V1_RESERVED_FLAGS_MASK) !== 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, "reserved v1 flag bits set");
  }
  if (msgType === MsgTypeV1.Auth && (flags & FLAG_COMPRESSED) !== 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, "compressed Auth frame rejected");
  }
  if (macCtx && (flags & FLAG_AUTHENTICATED_MAC) === 0) {
    throw new WspError(ErrorCode.UNAUTHORIZED, "missing required authenticated frame MAC");
  }

  let pos = 5;
  const sop = decodeUleb128(bytes, pos);
  const streamOpId = sop.value;
  pos += sop.bytesRead;

  const eseq = decodeUleb128(bytes, pos);
  const epochSeq = eseq.value;
  pos += eseq.bytesRead;

  const extensions = [];
  if ((flags & FLAG_HAS_EXTENSIONS) !== 0) {
    const ec = decodeUleb128(bytes, pos);
    pos += ec.bytesRead;
    if (ec.value > BigInt(limits.maxExtensionsPerFrame)) {
      throw new WspError(
        ErrorCode.EXTENSION_LIMIT_EXCEEDED,
        `ext_count ${ec.value} exceeds limit ${limits.maxExtensionsPerFrame}`
      );
    }
    const extCount = Number(ec.value);
    for (let i = 0; i < extCount; i++) {
      if (pos + 2 > bytes.byteLength) {
        throw new WspError(ErrorCode.INVALID_FRAME, "truncated extension header");
      }
      const id = (bytes[pos] << 8) | bytes[pos + 1];
      pos += 2;
      const el = decodeUleb128(bytes, pos);
      pos += el.bytesRead;
      if (el.value > BigInt(limits.maxExtensionValueBytes)) {
        throw new WspError(
          ErrorCode.EXTENSION_LIMIT_EXCEEDED,
          `ext value len ${el.value} exceeds limit ${limits.maxExtensionValueBytes}`
        );
      }
      const extLen = Number(el.value);
      if (pos + extLen > bytes.byteLength) {
        throw new WspError(ErrorCode.INVALID_FRAME, "truncated extension value");
      }
      extensions.push({ id, value: bytes.slice(pos, pos + extLen) });
      pos += extLen;
    }
  }

  const pl = decodeUleb128(bytes, pos);
  pos += pl.bytesRead;
  const macLen = (flags & FLAG_AUTHENTICATED_MAC) !== 0 ? FRAME_MAC_TAG_LEN : 0;
  if (pl.value > BigInt(limits.maxDecodedBytes)) {
    throw new WspError(
      ErrorCode.PAYLOAD_TOO_LARGE,
      `payload len ${pl.value} exceeds limit ${limits.maxDecodedBytes}`
    );
  }
  const plen = Number(pl.value);
  if (pos + plen + macLen > limits.maxFrameBytes) {
    throw new WspError(ErrorCode.FRAME_TOO_LARGE, "frame exceeds max_frame_bytes");
  }
  if (exactLength ? pos + plen + macLen !== bytes.byteLength : pos + plen + macLen > bytes.byteLength) {
    throw new WspError(ErrorCode.INVALID_FRAME, "v1 frame length mismatch or trailing bytes");
  }

  const headerAndPayloadEnd = pos + plen;
  const payloadBytes = bytes.slice(pos, headerAndPayloadEnd);

  let macTag = null;
  if ((flags & FLAG_AUTHENTICATED_MAC) !== 0) {
    const tagSlice = bytes.subarray(headerAndPayloadEnd, headerAndPayloadEnd + FRAME_MAC_TAG_LEN);
    if (macCtx) {
      verifyFrameMacSync(macCtx, bytes.subarray(0, headerAndPayloadEnd), tagSlice);
    }
    macTag = new Uint8Array(tagSlice);
  }

  const skippedOptionalExtensions = validateExtensions(extensions, limits);

  let payload;
  if (parseJson && (flags & FLAG_BINARY_PAYLOAD) === 0 && (flags & FLAG_COMPRESSED) === 0) {
    payload = parseBoundedJson(payloadBytes, limits);
  }

  return {
    version,
    msgType,
    msgTypeName: MSG_TYPE_NAMES_V1[msgType],
    flags,
    streamOpId,
    epochSeq,
    extensions,
    skippedOptionalExtensions,
    payloadBytes,
    payload,
    macTag,
    bytesConsumed: headerAndPayloadEnd + macLen,
  };
}

// ============================================================================
// Compact Binary & Field-Level Delta Codec (`src/codec/binary.rs` Parity)
// ============================================================================

class BinaryWriter {
  constructor() {
    this.buf = [];
  }
  pushU8(b) {
    this.buf.push(b & 0xff);
  }
  pushBytes(bytes) {
    for (let i = 0; i < bytes.byteLength; i++) {
      this.buf.push(bytes[i]);
    }
  }
  pushUleb(v) {
    writeUleb128(v, this.buf);
  }
  pushZigzag(v) {
    writeUleb128(zigzagEncode(v), this.buf);
  }
  pushBool(b) {
    this.buf.push(b ? 1 : 0);
  }
  pushStr(s) {
    const encoded = textEncoder.encode(String(s));
    writeUleb128(encoded.byteLength, this.buf);
    this.pushBytes(encoded);
  }
  pushOptStr(s) {
    if (s === null || s === undefined) {
      this.buf.push(0);
    } else {
      this.buf.push(1);
      this.pushStr(s);
    }
  }
  pushOptU64(v) {
    if (v === null || v === undefined) {
      this.buf.push(0);
    } else {
      this.buf.push(1);
      this.pushUleb(v);
    }
  }
  toUint8Array() {
    return new Uint8Array(this.buf);
  }
}

class BinaryCursor {
  constructor(bytes) {
    if (!(bytes instanceof Uint8Array)) {
      throw new WspError(ErrorCode.INVALID_FRAME, "binary payload must be Uint8Array");
    }
    this.buf = bytes;
    this.pos = 0;
  }
  remaining() {
    return Math.max(0, this.buf.byteLength - this.pos);
  }
  readU8() {
    if (this.pos >= this.buf.byteLength) {
      throw new WspError(ErrorCode.INVALID_FRAME, "unexpected EOF in binary payload");
    }
    return this.buf[this.pos++];
  }
  readBytes(n) {
    if (n > this.remaining()) {
      throw new WspError(ErrorCode.INVALID_FRAME, "truncated bytes in binary payload");
    }
    const s = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return s;
  }
  readUleb() {
    const { value, bytesRead } = decodeUleb128(this.buf, this.pos);
    this.pos += bytesRead;
    return value;
  }
  readLength() {
    const v = this.readUleb();
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new WspError(ErrorCode.PAYLOAD_TOO_LARGE, "binary length overflow");
    }
    return Number(v);
  }
  readZigzag() {
    return zigzagDecode(this.readUleb());
  }
  readBool() {
    const b = this.readU8();
    if (b === 0) return false;
    if (b === 1) return true;
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid binary bool 0x${b.toString(16).padStart(2, "0")}`);
  }
  readStr() {
    const len = this.readLength();
    const slice = this.readBytes(len);
    try {
      return textDecoderStrict.decode(slice);
    } catch (err) {
      throw new WspError(ErrorCode.INVALID_FRAME, `invalid utf-8: ${err.message}`);
    }
  }
  readOptStr() {
    return this.readBool() ? this.readStr() : null;
  }
  readOptU64() {
    return this.readBool() ? bigIntToSafeOrBigInt(this.readUleb()) : null;
  }
  ensureExhausted() {
    if (this.pos !== this.buf.byteLength) {
      throw new WspError(ErrorCode.INVALID_FRAME, "trailing bytes in binary payload");
    }
  }
}

function parseSymFast(s) {
  if (typeof s !== "string" || s.length !== 6 || !s.startsWith("SYM")) return null;
  for (let i = 3; i < 6; i++) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) return null;
  }
  return Number(s.slice(3));
}

function parsePosFast(s) {
  if (typeof s !== "string" || s.length !== 5 || !s.startsWith("POS")) return null;
  for (let i = 3; i < 5; i++) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) return null;
  }
  return Number(s.slice(3));
}

function writeQuoteSymbol(sym, w) {
  const idx = parseSymFast(sym);
  if (idx !== null) {
    w.pushU8(0x01);
    w.pushUleb(idx);
  } else {
    w.pushU8(0x00);
    w.pushStr(sym);
  }
}

function readQuoteSymbol(cur) {
  const tag = cur.readU8();
  if (tag === 0x01) {
    const idx = cur.readUleb();
    if (idx > 999n) {
      throw new WspError(ErrorCode.INVALID_FRAME, "SYM fast tag index > 999");
    }
    return `SYM${String(Number(idx)).padStart(3, "0")}`;
  }
  if (tag === 0x00) {
    return cur.readStr();
  }
  throw new WspError(ErrorCode.INVALID_FRAME, `invalid quote symbol tag 0x${tag.toString(16)}`);
}

function writePosSymbol(sym, w) {
  const idx = parsePosFast(sym);
  if (idx !== null) {
    w.pushU8(0x01);
    w.pushUleb(idx);
  } else {
    w.pushU8(0x00);
    w.pushStr(sym);
  }
}

function readPosSymbol(cur) {
  const tag = cur.readU8();
  if (tag === 0x01) {
    const idx = cur.readUleb();
    if (idx > 99n) {
      throw new WspError(ErrorCode.INVALID_FRAME, "POS fast tag index > 99");
    }
    return `POS${String(Number(idx)).padStart(2, "0")}`;
  }
  if (tag === 0x00) {
    return cur.readStr();
  }
  throw new WspError(ErrorCode.INVALID_FRAME, `invalid position symbol tag 0x${tag.toString(16)}`);
}

function writeQuoteNote(note, w) {
  if (note === QUOTE_FIXED_NOTE) {
    w.pushU8(0x01);
  } else {
    w.pushU8(0x00);
    w.pushStr(note);
  }
}

function readQuoteNote(cur) {
  const tag = cur.readU8();
  if (tag === 0x01) return QUOTE_FIXED_NOTE;
  if (tag === 0x00) return cur.readStr();
  throw new WspError(ErrorCode.INVALID_FRAME, `invalid quote note tag 0x${tag.toString(16)}`);
}

function encodeJsonValueInto(val, depth, maxDepth, w) {
  if (depth > maxDepth) {
    throw new WspError(ErrorCode.JSON_DEPTH_EXCEEDED, `json depth exceeded limit ${maxDepth}`);
  }
  if (val === null || val === undefined) {
    w.pushU8(0);
    return;
  }
  if (val === false) {
    w.pushU8(1);
    return;
  }
  if (val === true) {
    w.pushU8(2);
    return;
  }
  if (typeof val === "bigint") {
    if (val >= 0n && val <= 0xffff_ffff_ffff_ffffn) {
      w.pushU8(4);
      w.pushUleb(val);
    } else {
      w.pushU8(3);
      w.pushZigzag(val);
    }
    return;
  }
  if (typeof val === "number") {
    if (!Number.isFinite(val)) {
      throw new WspError(ErrorCode.INVALID_FRAME, "unsupported non-finite number");
    }
    if (Number.isInteger(val)) {
      if (val >= 0 && Number.isSafeInteger(val)) {
        w.pushU8(4);
        w.pushUleb(BigInt(val));
        return;
      }
      if (val < 0 && Number.isSafeInteger(val)) {
        w.pushU8(3);
        w.pushZigzag(BigInt(val));
        return;
      }
    }
    w.pushU8(5);
    const fbuf = new Uint8Array(8);
    new DataView(fbuf.buffer).setFloat64(0, val, false);
    w.pushBytes(fbuf);
    return;
  }
  if (typeof val === "string") {
    w.pushU8(6);
    w.pushStr(val);
    return;
  }
  if (Array.isArray(val)) {
    w.pushU8(7);
    w.pushUleb(val.length);
    for (let i = 0; i < val.length; i++) {
      encodeJsonValueInto(val[i], depth + 1, maxDepth, w);
    }
    return;
  }
  if (typeof val === "object") {
    const entries = Object.entries(val).filter(([, v]) => v !== undefined);
    w.pushU8(8);
    w.pushUleb(entries.length);
    for (const [k, v] of entries) {
      w.pushStr(k);
      encodeJsonValueInto(v, depth + 1, maxDepth, w);
    }
    return;
  }
  throw new WspError(ErrorCode.INVALID_FRAME, `unsupported json value type ${typeof val}`);
}

function decodeJsonValueFrom(cur, depth, maxDepth) {
  if (depth > maxDepth) {
    throw new WspError(ErrorCode.JSON_DEPTH_EXCEEDED, `json depth exceeded limit ${maxDepth}`);
  }
  const tag = cur.readU8();
  switch (tag) {
    case 0:
      return null;
    case 1:
      return false;
    case 2:
      return true;
    case 3:
      return bigIntToSafeOrBigInt(cur.readZigzag());
    case 4:
      return bigIntToSafeOrBigInt(cur.readUleb());
    case 5: {
      const b = cur.readBytes(8);
      const f = new DataView(b.buffer, b.byteOffset, 8).getFloat64(0, false);
      if (!Number.isFinite(f)) {
        throw new WspError(ErrorCode.INVALID_FRAME, "non-finite f64 in binary json");
      }
      return f;
    }
    case 6:
      return cur.readStr();
    case 7: {
      const count = cur.readLength();
      if (count > cur.remaining()) {
        throw new WspError(ErrorCode.INVALID_FRAME, "binary json array count exceeds remaining bytes");
      }
      const arr = new Array(count);
      for (let i = 0; i < count; i++) {
        arr[i] = decodeJsonValueFrom(cur, depth + 1, maxDepth);
      }
      return arr;
    }
    case 8: {
      const count = cur.readLength();
      if (count * 2 > cur.remaining()) {
        throw new WspError(ErrorCode.INVALID_FRAME, "binary json map count exceeds remaining bytes");
      }
      const obj = {};
      for (let i = 0; i < count; i++) {
        const k = cur.readStr();
        obj[k] = decodeJsonValueFrom(cur, depth + 1, maxDepth);
      }
      return obj;
    }
    default:
      throw new WspError(ErrorCode.INVALID_FRAME, `unknown binary json tag 0x${tag.toString(16).padStart(2, "0")}`);
  }
}

export function encodeBinaryJsonValue(val, maxDepth = DEFAULT_LIMITS.maxJsonDepth) {
  const w = new BinaryWriter();
  encodeJsonValueInto(val, 1, maxDepth, w);
  return w.toUint8Array();
}

export function decodeBinaryJsonValue(bytes, maxDepth = DEFAULT_LIMITS.maxJsonDepth) {
  const cur = new BinaryCursor(bytes);
  const val = decodeJsonValueFrom(cur, 1, maxDepth);
  cur.ensureExhausted();
  return val;
}

function encodeResourceKindByte(r) {
  if (r === "quotes") return 0x00;
  if (r === "positions") return 0x01;
  throw new WspError(ErrorCode.INVALID_FRAME, `invalid resource kind ${String(r)}`);
}

function decodeResourceKindByte(b) {
  if (b === 0x00) return "quotes";
  if (b === 0x01) return "positions";
  throw new WspError(ErrorCode.INVALID_FRAME, `invalid resource kind 0x${b.toString(16)}`);
}

function unwrapQuote(rec) {
  return rec && rec.kind === "quote" ? rec : rec;
}

function unwrapPosition(rec) {
  return rec && rec.kind === "position" ? rec : rec;
}

function recordKindOf(rec) {
  if (rec?.kind === "quote") return "quote";
  if (rec?.kind === "position") return "position";
  if (rec && "bid_cents" in rec) return "quote";
  if (rec && "qty" in rec) return "position";
  throw new WspError(ErrorCode.INVALID_FRAME, "unknown record value kind");
}

function encodeQuoteFullInto(qRaw, w) {
  const q = unwrapQuote(qRaw);
  const bid = coerceI64(q.bid_cents);
  const ask = coerceI64(q.ask_cents);
  const last = coerceI64(q.last_cents);
  writeQuoteSymbol(q.symbol, w);
  w.pushZigzag(bid);
  w.pushZigzag(BigInt.asIntN(64, ask - bid));
  w.pushZigzag(BigInt.asIntN(64, last - bid));
  w.pushUleb(coerceU64(q.volume));
  w.pushUleb(coerceU64(q.ts_ms));
  w.pushUleb(coerceU64(q.seq));
  writeQuoteNote(q.note ?? QUOTE_FIXED_NOTE, w);
}

function decodeQuoteFullFrom(cur) {
  const symbol = readQuoteSymbol(cur);
  const bid = cur.readZigzag();
  const ask = BigInt.asIntN(64, bid + cur.readZigzag());
  const last = BigInt.asIntN(64, bid + cur.readZigzag());
  const volume = cur.readUleb();
  const tsMs = cur.readUleb();
  const seq = cur.readUleb();
  const note = readQuoteNote(cur);
  return {
    kind: "quote",
    symbol,
    bid_cents: bigIntToSafeOrBigInt(bid),
    ask_cents: bigIntToSafeOrBigInt(ask),
    last_cents: bigIntToSafeOrBigInt(last),
    volume: bigIntToSafeOrBigInt(volume),
    ts_ms: bigIntToSafeOrBigInt(tsMs),
    seq: bigIntToSafeOrBigInt(seq),
    note,
  };
}

function encodeQuoteDeltaInto(qRaw, prevRaw, w) {
  const q = unwrapQuote(qRaw);
  const prev = unwrapQuote(prevRaw);
  writeQuoteSymbol(q.symbol, w);
  let mask = 0;
  const qBid = coerceI64(q.bid_cents);
  const pBid = coerceI64(prev.bid_cents);
  const qAsk = coerceI64(q.ask_cents);
  const pAsk = coerceI64(prev.ask_cents);
  const qLast = coerceI64(q.last_cents);
  const pLast = coerceI64(prev.last_cents);
  const qVol = coerceU64(q.volume);
  const pVol = coerceU64(prev.volume);
  const qTs = coerceU64(q.ts_ms);
  const pTs = coerceU64(prev.ts_ms);
  const qSeq = coerceU64(q.seq);
  const pSeq = coerceU64(prev.seq);
  const qNote = q.note ?? QUOTE_FIXED_NOTE;
  const pNote = prev.note ?? QUOTE_FIXED_NOTE;

  if (qBid !== pBid) mask |= 0x01;
  if (qAsk !== pAsk) mask |= 0x02;
  if (qLast !== pLast) mask |= 0x04;
  if (qVol !== pVol) mask |= 0x08;
  if (qTs !== pTs) mask |= 0x10;
  if (qSeq !== pSeq) mask |= 0x20;
  if (qNote !== pNote) mask |= 0x40;

  w.pushU8(mask);
  if (mask & 0x01) w.pushZigzag(BigInt.asIntN(64, qBid - pBid));
  if (mask & 0x02) w.pushZigzag(BigInt.asIntN(64, qAsk - pAsk));
  if (mask & 0x04) w.pushZigzag(BigInt.asIntN(64, qLast - pLast));
  if (mask & 0x08) w.pushZigzag(BigInt.asIntN(64, qVol - pVol));
  if (mask & 0x10) w.pushZigzag(BigInt.asIntN(64, qTs - pTs));
  if (mask & 0x20) w.pushZigzag(BigInt.asIntN(64, qSeq - pSeq));
  if (mask & 0x40) writeQuoteNote(qNote, w);
}

export function encodeQuoteDelta(quote, prevQuote) {
  const w = new BinaryWriter();
  encodeQuoteDeltaInto(quote, prevQuote, w);
  return w.toUint8Array();
}

function decodeQuoteDeltaAfterSymbol(cur, symbol, prevRaw) {
  const prev = unwrapQuote(prevRaw);
  const mask = cur.readU8();
  const bid =
    mask & 0x01 ? BigInt.asIntN(64, coerceI64(prev.bid_cents) + cur.readZigzag()) : coerceI64(prev.bid_cents);
  const ask =
    mask & 0x02 ? BigInt.asIntN(64, coerceI64(prev.ask_cents) + cur.readZigzag()) : coerceI64(prev.ask_cents);
  const last =
    mask & 0x04 ? BigInt.asIntN(64, coerceI64(prev.last_cents) + cur.readZigzag()) : coerceI64(prev.last_cents);
  const volume =
    mask & 0x08 ? BigInt.asUintN(64, coerceU64(prev.volume) + cur.readZigzag()) : coerceU64(prev.volume);
  const tsMs =
    mask & 0x10 ? BigInt.asUintN(64, coerceU64(prev.ts_ms) + cur.readZigzag()) : coerceU64(prev.ts_ms);
  const seq =
    mask & 0x20 ? BigInt.asUintN(64, coerceU64(prev.seq) + cur.readZigzag()) : coerceU64(prev.seq);
  const note = mask & 0x40 ? readQuoteNote(cur) : (prev.note ?? QUOTE_FIXED_NOTE);
  return {
    kind: "quote",
    symbol,
    bid_cents: bigIntToSafeOrBigInt(bid),
    ask_cents: bigIntToSafeOrBigInt(ask),
    last_cents: bigIntToSafeOrBigInt(last),
    volume: bigIntToSafeOrBigInt(volume),
    ts_ms: bigIntToSafeOrBigInt(tsMs),
    seq: bigIntToSafeOrBigInt(seq),
    note,
  };
}

export function decodeQuoteDelta(bytes, prevQuote) {
  const cur = new BinaryCursor(bytes);
  const sym = readQuoteSymbol(cur);
  const q = decodeQuoteDeltaAfterSymbol(cur, sym, prevQuote);
  cur.ensureExhausted();
  return q;
}

function encodePositionFullInto(pRaw, w) {
  const p = unwrapPosition(pRaw);
  writePosSymbol(p.symbol, w);
  w.pushStr(p.account_id);
  w.pushStr(p.tenant_id);
  w.pushZigzag(coerceI64(p.qty));
  w.pushZigzag(coerceI64(p.avg_price_cents));
  w.pushZigzag(coerceI64(p.unrealized_pnl_cents));
  w.pushZigzag(coerceI64(p.margin_used_cents));
  w.pushUleb(coerceU64(p.updated_rev));
}

function decodePositionFullFrom(cur) {
  const symbol = readPosSymbol(cur);
  const accountId = cur.readStr();
  const tenantId = cur.readStr();
  const qty = cur.readZigzag();
  const avg = cur.readZigzag();
  const upnl = cur.readZigzag();
  const margin = cur.readZigzag();
  const updatedRev = cur.readUleb();
  return {
    kind: "position",
    account_id: accountId,
    tenant_id: tenantId,
    symbol,
    qty: bigIntToSafeOrBigInt(qty),
    avg_price_cents: bigIntToSafeOrBigInt(avg),
    unrealized_pnl_cents: bigIntToSafeOrBigInt(upnl),
    margin_used_cents: bigIntToSafeOrBigInt(margin),
    updated_rev: bigIntToSafeOrBigInt(updatedRev),
  };
}

function encodePositionDeltaInto(pRaw, prevRaw, w) {
  const p = unwrapPosition(pRaw);
  const prev = unwrapPosition(prevRaw);
  writePosSymbol(p.symbol, w);
  let mask = 0;
  const pQty = coerceI64(p.qty);
  const prQty = coerceI64(prev.qty);
  const pAvg = coerceI64(p.avg_price_cents);
  const prAvg = coerceI64(prev.avg_price_cents);
  const pUpnl = coerceI64(p.unrealized_pnl_cents);
  const prUpnl = coerceI64(prev.unrealized_pnl_cents);
  const pMargin = coerceI64(p.margin_used_cents);
  const prMargin = coerceI64(prev.margin_used_cents);
  const pRev = coerceU64(p.updated_rev);
  const prRev = coerceU64(prev.updated_rev);

  if (pQty !== prQty) mask |= 0x01;
  if (pAvg !== prAvg) mask |= 0x02;
  if (pUpnl !== prUpnl) mask |= 0x04;
  if (pMargin !== prMargin) mask |= 0x08;
  if (pRev !== prRev) mask |= 0x10;
  if (p.account_id !== prev.account_id || p.tenant_id !== prev.tenant_id) mask |= 0x20;

  w.pushU8(mask);
  if (mask & 0x01) w.pushZigzag(BigInt.asIntN(64, pQty - prQty));
  if (mask & 0x02) w.pushZigzag(BigInt.asIntN(64, pAvg - prAvg));
  if (mask & 0x04) w.pushZigzag(BigInt.asIntN(64, pUpnl - prUpnl));
  if (mask & 0x08) w.pushZigzag(BigInt.asIntN(64, pMargin - prMargin));
  if (mask & 0x10) w.pushZigzag(BigInt.asIntN(64, pRev - prRev));
  if (mask & 0x20) {
    w.pushStr(p.account_id);
    w.pushStr(p.tenant_id);
  }
}

export function encodePositionDelta(pos, prevPos) {
  const w = new BinaryWriter();
  encodePositionDeltaInto(pos, prevPos, w);
  return w.toUint8Array();
}

function decodePositionDeltaAfterSymbol(cur, symbol, prevRaw) {
  const prev = unwrapPosition(prevRaw);
  const mask = cur.readU8();
  const qty = mask & 0x01 ? BigInt.asIntN(64, coerceI64(prev.qty) + cur.readZigzag()) : coerceI64(prev.qty);
  const avg =
    mask & 0x02
      ? BigInt.asIntN(64, coerceI64(prev.avg_price_cents) + cur.readZigzag())
      : coerceI64(prev.avg_price_cents);
  const upnl =
    mask & 0x04
      ? BigInt.asIntN(64, coerceI64(prev.unrealized_pnl_cents) + cur.readZigzag())
      : coerceI64(prev.unrealized_pnl_cents);
  const margin =
    mask & 0x08
      ? BigInt.asIntN(64, coerceI64(prev.margin_used_cents) + cur.readZigzag())
      : coerceI64(prev.margin_used_cents);
  const updatedRev =
    mask & 0x10
      ? BigInt.asUintN(64, coerceU64(prev.updated_rev) + cur.readZigzag())
      : coerceU64(prev.updated_rev);
  const accountId = mask & 0x20 ? cur.readStr() : prev.account_id;
  const tenantId = mask & 0x20 ? cur.readStr() : prev.tenant_id;
  return {
    kind: "position",
    account_id: accountId,
    tenant_id: tenantId,
    symbol,
    qty: bigIntToSafeOrBigInt(qty),
    avg_price_cents: bigIntToSafeOrBigInt(avg),
    unrealized_pnl_cents: bigIntToSafeOrBigInt(upnl),
    margin_used_cents: bigIntToSafeOrBigInt(margin),
    updated_rev: bigIntToSafeOrBigInt(updatedRev),
  };
}

export function decodePositionDelta(bytes, prevPos) {
  const cur = new BinaryCursor(bytes);
  const sym = readPosSymbol(cur);
  const p = decodePositionDeltaAfterSymbol(cur, sym, prevPos);
  cur.ensureExhausted();
  return p;
}

function writeRecordValue(rec, w) {
  const kind = recordKindOf(rec);
  if (kind === "quote") {
    w.pushU8(0x00);
    encodeQuoteFullInto(rec, w);
  } else {
    w.pushU8(0x01);
    encodePositionFullInto(rec, w);
  }
}

function readRecordValue(cur) {
  const tag = cur.readU8();
  if (tag === 0x00) return decodeQuoteFullFrom(cur);
  if (tag === 0x01) return decodePositionFullFrom(cur);
  throw new WspError(ErrorCode.INVALID_FRAME, `invalid record kind 0x${tag.toString(16)}`);
}

export class DeltaBaselineCache {
  constructor() {
    this.baselines = new Map();
    this.lastEpoch = new Map();
    this.lastRev = new Map();
  }
  clear() {
    this.baselines.clear();
    this.lastEpoch.clear();
    this.lastRev.clear();
  }
  seedFromSnapshot(resource, records) {
    for (const rec of records) {
      this.baselines.set(`${resource}:${rec.symbol}`, rec);
    }
  }
  get(resource, key) {
    return this.baselines.get(`${resource}:${key}`);
  }
  encodePatch(patch, allowDelta = true) {
    const w = new BinaryWriter();
    const baseBig = BigInt(patch.base_revision);
    const endBig = BigInt(patch.end_revision);
    const contiguous =
      endBig === baseBig + BigInt(patch.ops.length) &&
      patch.ops.every(
        (op, i) => BigInt(op.revision) === baseBig + BigInt(i + 1) && op.key === op.value.symbol,
      );
    const canCompact = allowDelta && contiguous && this.lastEpoch.get(patch.resource) === patch.epoch;

    let usedDelta = false;
    if (canCompact) {
      w.pushU8(encodeResourceKindByte(patch.resource) | 0x80);
      const prevRev = this.lastRev.get(patch.resource) ?? 0n;
      w.pushZigzag(BigInt.asIntN(64, baseBig - prevRev));
      w.pushUleb(patch.ops.length);
      for (const op of patch.ops) {
        const cacheKey = `${patch.resource}:${op.key}`;
        const prev = this.baselines.get(cacheKey);
        const valKind = recordKindOf(op.value);
        if (prev && recordKindOf(prev) === valKind) {
          if (valKind === "quote") {
            w.pushU8(0x01);
            encodeQuoteDeltaInto(op.value, prev, w);
            usedDelta = true;
          } else {
            w.pushU8(0x02);
            encodePositionDeltaInto(op.value, prev, w);
            usedDelta = true;
          }
        } else {
          w.pushU8(0x00);
          writeRecordValue(op.value, w);
        }
        this.baselines.set(cacheKey, op.value);
      }
    } else {
      w.pushU8(encodeResourceKindByte(patch.resource));
      w.pushStr(patch.epoch);
      w.pushUleb(patch.base_revision);
      w.pushUleb(patch.end_revision);
      w.pushUleb(patch.ops.length);

      for (const op of patch.ops) {
        w.pushUleb(op.revision);
        const sym = op.value.symbol;
        if (op.key === sym) {
          w.pushU8(0x01);
        } else {
          w.pushU8(0x00);
          w.pushStr(op.key);
        }
        const cacheKey = `${patch.resource}:${op.key}`;
        const prev = this.baselines.get(cacheKey);
        const valKind = recordKindOf(op.value);
        if (allowDelta && prev && recordKindOf(prev) === valKind) {
          if (valKind === "quote") {
            w.pushU8(0x01);
            encodeQuoteDeltaInto(op.value, prev, w);
            usedDelta = true;
          } else {
            w.pushU8(0x02);
            encodePositionDeltaInto(op.value, prev, w);
            usedDelta = true;
          }
        } else {
          w.pushU8(0x00);
          writeRecordValue(op.value, w);
        }
        this.baselines.set(cacheKey, op.value);
      }
    }
    this.lastEpoch.set(patch.resource, patch.epoch);
    this.lastRev.set(patch.resource, endBig);
    return { bytes: w.toUint8Array(), usedDelta };
  }
  decodePatch(bytes) {
    const cur = new BinaryCursor(bytes);
    const rawRes = cur.readU8();
    const isCompact = (rawRes & 0x80) !== 0;
    const resource = decodeResourceKindByte(rawRes & 0x7f);
    let epoch;
    let baseBig;
    let endBig;
    let count;
    if (isCompact) {
      epoch = this.lastEpoch.get(resource);
      if (epoch === undefined) {
        throw new WspError(ErrorCode.INVALID_FRAME, "compact patch received before epoch baseline");
      }
      const prevRev = this.lastRev.get(resource) ?? 0n;
      const revDelta = cur.readZigzag();
      baseBig = BigInt.asUintN(64, prevRev + revDelta);
      count = cur.readLength();
      endBig = baseBig + BigInt(count);
    } else {
      epoch = cur.readStr();
      baseBig = cur.readUleb();
      endBig = cur.readUleb();
      count = cur.readLength();
    }
    const baseRevision = bigIntToSafeOrBigInt(baseBig);
    const endRevision = bigIntToSafeOrBigInt(endBig);
    if (count > cur.remaining()) {
      throw new WspError(ErrorCode.INVALID_FRAME, "patch op count exceeds remaining bytes");
    }
    const ops = new Array(count);
    for (let i = 0; i < count; i++) {
      let revision;
      let keyOverride = null;
      if (isCompact) {
        revision = bigIntToSafeOrBigInt(baseBig + BigInt(i + 1));
      } else {
        revision = bigIntToSafeOrBigInt(cur.readUleb());
        const keyFlag = cur.readU8();
        if (keyFlag === 0x00) {
          keyOverride = cur.readStr();
        } else if (keyFlag !== 0x01) {
          throw new WspError(ErrorCode.INVALID_FRAME, `invalid key_flag 0x${keyFlag.toString(16)}`);
        }
      }
      const mode = cur.readU8();
      let value;
      if (mode === 0x00) {
        value = readRecordValue(cur);
      } else if (mode === 0x01) {
        const sym = readQuoteSymbol(cur);
        const lookupKey = keyOverride ?? sym;
        const prev = this.baselines.get(`${resource}:${lookupKey}`);
        if (!prev || recordKindOf(prev) !== "quote") {
          throw new WspError(ErrorCode.INVALID_FRAME, `missing quote delta baseline for ${lookupKey}`);
        }
        value = decodeQuoteDeltaAfterSymbol(cur, sym, prev);
      } else if (mode === 0x02) {
        const sym = readPosSymbol(cur);
        const lookupKey = keyOverride ?? sym;
        const prev = this.baselines.get(`${resource}:${lookupKey}`);
        if (!prev || recordKindOf(prev) !== "position") {
          throw new WspError(ErrorCode.INVALID_FRAME, `missing position delta baseline for ${lookupKey}`);
        }
        value = decodePositionDeltaAfterSymbol(cur, sym, prev);
      } else {
        throw new WspError(ErrorCode.INVALID_FRAME, `invalid patch op mode 0x${mode.toString(16)}`);
      }
      const key = keyOverride ?? value.symbol;
      this.baselines.set(`${resource}:${key}`, value);
      ops[i] = { revision, key, value };
    }
    cur.ensureExhausted();
    this.lastEpoch.set(resource, epoch);
    this.lastRev.set(resource, endBig);
    return {
      resource,
      epoch,
      base_revision: baseRevision,
      end_revision: endRevision,
      ops,
    };
  }
}

export class SnapshotReassembler {
  constructor() {
    this.pending = null;
    this.bufferedPatches = [];
  }
  isAssembling() {
    return this.pending !== null;
  }
  reset() {
    this.pending = null;
    this.bufferedPatches = [];
  }
  pushChunk(chunk) {
    if (!Number.isInteger(chunk.total_chunks) || chunk.total_chunks === 0 || chunk.chunk_index >= chunk.total_chunks) {
      throw new WspError(
        ErrorCode.INVALID_FRAME,
        `invalid snapshot chunk ${chunk.chunk_index}/${chunk.total_chunks}`
      );
    }
    const needNew =
      !this.pending ||
      this.pending.resource !== chunk.resource ||
      this.pending.epoch !== chunk.epoch ||
      this.pending.revision !== chunk.revision ||
      this.pending.totalChunks !== chunk.total_chunks;
    if (needNew) {
      this.pending = {
        resource: chunk.resource,
        epoch: chunk.epoch,
        revision: chunk.revision,
        totalChunks: chunk.total_chunks,
        chunks: new Map(),
      };
    }
    this.pending.chunks.set(chunk.chunk_index, chunk.records);
    if (this.pending.chunks.size === this.pending.totalChunks) {
      const done = this.pending;
      this.pending = null;
      const records = [];
      for (let i = 0; i < done.totalChunks; i++) {
        const part = done.chunks.get(i);
        if (!part) {
          throw new WspError(ErrorCode.INVALID_FRAME, "missing snapshot chunk index");
        }
        for (const r of part) records.push(r);
      }
      const snapshot = {
        resource: done.resource,
        epoch: done.epoch,
        revision: done.revision,
        records,
      };
      const readyPatches = this.bufferedPatches
        .filter((p) => p.end_revision > snapshot.revision)
        .sort((a, b) => a.base_revision - b.base_revision);
      this.bufferedPatches = [];
      return { snapshot, readyPatches };
    }
    return null;
  }
  pushPatch(patch) {
    if (this.pending !== null) {
      this.bufferedPatches.push(patch);
      return null;
    }
    return patch;
  }
}

function encodeCapabilitiesInto(c, w) {
  let bits = 0;
  if (c.compact_binary_delta) bits |= 0x01;
  if (c.stream_isolation) bits |= 0x02;
  if (c.auth_mac) bits |= 0x04;
  if (c.fast_resume_pipelining) bits |= 0x08;
  w.pushU8(bits);
  const cm = c.compression_mode ?? CompressionMode.NONE;
  if (cm === CompressionMode.NONE) w.pushU8(0x00);
  else if (cm === CompressionMode.DEFLATE_STREAM) w.pushU8(0x01);
  else if (cm === CompressionMode.DEFLATE_FRAME) w.pushU8(0x02);
  else throw new WspError(ErrorCode.INVALID_FRAME, `invalid compression mode ${String(cm)}`);
}

function decodeCapabilitiesFrom(cur) {
  const bits = cur.readU8();
  const cmByte = cur.readU8();
  let compressionMode;
  if (cmByte === 0x00) compressionMode = CompressionMode.NONE;
  else if (cmByte === 0x01) compressionMode = CompressionMode.DEFLATE_STREAM;
  else if (cmByte === 0x02) compressionMode = CompressionMode.DEFLATE_FRAME;
  else throw new WspError(ErrorCode.INVALID_FRAME, `invalid compression mode 0x${cmByte.toString(16)}`);
  return {
    compact_binary_delta: (bits & 0x01) !== 0,
    compression_mode: compressionMode,
    stream_isolation: (bits & 0x02) !== 0,
    auth_mac: (bits & 0x04) !== 0,
    fast_resume_pipelining: (bits & 0x08) !== 0,
  };
}

// --- All 19 MsgType Binary Payload Encoders & Decoders ---

export function encodeAuthReqBinary(req) {
  const w = new BinaryWriter();
  w.pushStr(req.token);
  if (req.capabilities) {
    w.pushU8(1);
    encodeCapabilitiesInto(req.capabilities, w);
  } else {
    w.pushU8(0);
  }
  return w.toUint8Array();
}

export function decodeAuthReqBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const token = cur.readStr();
  const capabilities = cur.readBool() ? decodeCapabilitiesFrom(cur) : null;
  cur.ensureExhausted();
  return { token, capabilities };
}

export function encodeAuthOkBinary(resp) {
  const w = new BinaryWriter();
  w.pushStr(resp.principal_id);
  w.pushStr(resp.tenant_id);
  w.pushUleb(resp.auth_epoch);
  w.pushStr(resp.tls.binding);
  w.pushStr(resp.tls.alpn);
  w.pushStr(resp.tls.tls_version);
  w.pushStr(resp.tls.cipher_suite);
  w.pushStr(resp.tls.key_exchange_group);
  w.pushBool(resp.tls.early_data_enabled);
  w.pushBool(resp.tls.hybrid_pq_observed);
  w.pushStr(resp.tls.evidence_source);
  w.pushStr(resp.session_id);
  w.pushStr(resp.resume_token);
  encodeCapabilitiesInto(resp.negotiated, w);
  w.pushOptStr(resp.frame_mac_key_b64 ?? null);
  return w.toUint8Array();
}

export function decodeAuthOkBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const principal_id = cur.readStr();
  const tenant_id = cur.readStr();
  const auth_epoch = bigIntToSafeOrBigInt(cur.readUleb());
  const tls = {
    binding: cur.readStr(),
    alpn: cur.readStr(),
    tls_version: cur.readStr(),
    cipher_suite: cur.readStr(),
    key_exchange_group: cur.readStr(),
    early_data_enabled: cur.readBool(),
    hybrid_pq_observed: cur.readBool(),
    evidence_source: cur.readStr(),
  };
  const session_id = cur.readStr();
  const resume_token = cur.readStr();
  const negotiated = decodeCapabilitiesFrom(cur);
  const frame_mac_key_b64 = cur.readOptStr();
  cur.ensureExhausted();
  const out = {
    principal_id,
    tenant_id,
    auth_epoch,
    tls,
    session_id,
    resume_token,
    negotiated,
  };
  if (frame_mac_key_b64 !== null) {
    out.frame_mac_key_b64 = frame_mac_key_b64;
  }
  return out;
}

export function encodeSubscribeBinary(req) {
  const w = new BinaryWriter();
  w.pushU8(encodeResourceKindByte(req.resource));
  w.pushOptU64(req.since_revision ?? null);
  w.pushOptStr(req.epoch ?? null);
  return w.toUint8Array();
}

export function decodeSubscribeBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const resource = decodeResourceKindByte(cur.readU8());
  const since_revision = cur.readOptU64();
  const epoch = cur.readOptStr();
  cur.ensureExhausted();
  return { resource, since_revision, epoch };
}

export function encodeSnapshotBinary(snap) {
  const w = new BinaryWriter();
  w.pushU8(encodeResourceKindByte(snap.resource));
  w.pushStr(snap.epoch);
  w.pushUleb(snap.revision);
  w.pushUleb(snap.records.length);
  for (const rec of snap.records) {
    writeRecordValue(rec, w);
  }
  return w.toUint8Array();
}

export function decodeSnapshotBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const resource = decodeResourceKindByte(cur.readU8());
  const epoch = cur.readStr();
  const revision = bigIntToSafeOrBigInt(cur.readUleb());
  const count = cur.readLength();
  if (count > cur.remaining()) {
    throw new WspError(ErrorCode.INVALID_FRAME, "snapshot record count exceeds remaining bytes");
  }
  const records = new Array(count);
  for (let i = 0; i < count; i++) {
    records[i] = readRecordValue(cur);
  }
  cur.ensureExhausted();
  return { resource, epoch, revision, records };
}

export function encodePatchFullBinary(patch) {
  const cache = new DeltaBaselineCache();
  return cache.encodePatch(patch, false).bytes;
}

export function decodePatchStatelessBinary(bytes) {
  const cache = new DeltaBaselineCache();
  return cache.decodePatch(bytes);
}

export function encodeResetBinary(r) {
  const w = new BinaryWriter();
  w.pushU8(encodeResourceKindByte(r.resource));
  w.pushStr(r.reason);
  w.pushStr(r.current_epoch);
  w.pushUleb(r.current_revision);
  return w.toUint8Array();
}

export function decodeResetBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const resource = decodeResourceKindByte(cur.readU8());
  const reason = cur.readStr();
  const current_epoch = cur.readStr();
  const current_revision = bigIntToSafeOrBigInt(cur.readUleb());
  cur.ensureExhausted();
  return { resource, reason, current_epoch, current_revision };
}

export function encodeUnsubscribeBinary(resource) {
  return new Uint8Array([encodeResourceKindByte(resource)]);
}

export function decodeUnsubscribeBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const r = decodeResourceKindByte(cur.readU8());
  cur.ensureExhausted();
  return r;
}

export function encodeInvokeBinary(req, limitsInput = DEFAULT_LIMITS) {
  const limits = normalizeLimits(limitsInput);
  const w = new BinaryWriter();
  w.pushStr(req.operation_id);
  w.pushStr(req.action);
  encodeJsonValueInto(req.payload ?? null, 1, limits.maxJsonDepth, w);
  const faultIdx = FAULT_MODE_ORDER.indexOf(req.inject_fault ?? null);
  if (faultIdx < 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid fault mode ${String(req.inject_fault)}`);
  }
  w.pushU8(faultIdx);
  return w.toUint8Array();
}

export function decodeInvokeBinary(bytes, limitsInput = DEFAULT_LIMITS) {
  const limits = normalizeLimits(limitsInput);
  const cur = new BinaryCursor(bytes);
  const operation_id = cur.readStr();
  const action = cur.readStr();
  const payload = decodeJsonValueFrom(cur, 1, limits.maxJsonDepth);
  const fb = cur.readU8();
  if (fb >= FAULT_MODE_ORDER.length) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid fault mode 0x${fb.toString(16)}`);
  }
  cur.ensureExhausted();
  const out = { operation_id, action, payload };
  if (FAULT_MODE_ORDER[fb] !== null) {
    out.inject_fault = FAULT_MODE_ORDER[fb];
  } else {
    out.inject_fault = null;
  }
  return out;
}

export function encodeActionStatusQueryBinary(q) {
  const w = new BinaryWriter();
  w.pushU8(0x00);
  w.pushStr(q.operation_id);
  return w.toUint8Array();
}

export function encodeActionRecordBinary(rec, limitsInput = DEFAULT_LIMITS) {
  const limits = normalizeLimits(limitsInput);
  const w = new BinaryWriter();
  w.pushU8(0x01);
  w.pushStr(rec.operation_id);
  w.pushStr(rec.tenant_id);
  w.pushStr(rec.principal_id);
  w.pushStr(rec.action);
  w.pushStr(rec.payload_fingerprint);
  const statusIdx = ACTION_STATUS_ORDER.indexOf(rec.status);
  if (statusIdx < 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid action status ${String(rec.status)}`);
  }
  w.pushU8(statusIdx);
  w.pushUleb(rec.effect_count);
  if (rec.result !== null && rec.result !== undefined) {
    w.pushU8(1);
    encodeJsonValueInto(rec.result, 1, limits.maxJsonDepth, w);
  } else {
    w.pushU8(0);
  }
  w.pushUleb(rec.updated_at_ms);
  return w.toUint8Array();
}

export function decodeActionStatusBinary(bytes, limitsInput = DEFAULT_LIMITS) {
  const limits = normalizeLimits(limitsInput);
  const cur = new BinaryCursor(bytes);
  const subtype = cur.readU8();
  if (subtype === 0x00) {
    const operation_id = cur.readStr();
    cur.ensureExhausted();
    return { kind: "query", operation_id };
  }
  if (subtype === 0x01) {
    const operation_id = cur.readStr();
    const tenant_id = cur.readStr();
    const principal_id = cur.readStr();
    const action = cur.readStr();
    const payload_fingerprint = cur.readStr();
    const statusByte = cur.readU8();
    if (statusByte >= ACTION_STATUS_ORDER.length) {
      throw new WspError(ErrorCode.INVALID_FRAME, `invalid action status 0x${statusByte.toString(16)}`);
    }
    const effect_count = bigIntToSafeOrBigInt(cur.readUleb());
    const result = cur.readBool() ? decodeJsonValueFrom(cur, 1, limits.maxJsonDepth) : null;
    const updated_at_ms = bigIntToSafeOrBigInt(cur.readUleb());
    cur.ensureExhausted();
    return {
      kind: "record",
      operation_id,
      tenant_id,
      principal_id,
      action,
      payload_fingerprint,
      status: ACTION_STATUS_ORDER[statusByte],
      effect_count,
      result,
      updated_at_ms,
    };
  }
  throw new WspError(ErrorCode.INVALID_FRAME, `invalid action status subtype 0x${subtype.toString(16)}`);
}

export function encodeAiContextReqBinary(req) {
  const w = new BinaryWriter();
  if (req.op === "upload") {
    w.pushU8(0x00);
    w.pushStr(req.context_id);
    w.pushStr(req.content);
  } else if (req.op === "append") {
    w.pushU8(0x01);
    w.pushStr(req.context_id);
    w.pushStr(req.parent_revision_id);
    w.pushStr(req.delta);
  } else {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid ai context op ${String(req.op)}`);
  }
  return w.toUint8Array();
}

export function encodeAiContextRevBinary(rev) {
  const w = new BinaryWriter();
  w.pushU8(0x02);
  w.pushStr(rev.context_id);
  w.pushStr(rev.revision_id);
  w.pushOptStr(rev.parent_revision_id ?? null);
  w.pushStr(rev.tenant_id);
  w.pushStr(rev.principal_id);
  w.pushStr(rev.sha256_digest);
  w.pushUleb(rev.bytes);
  w.pushBool(rev.simulated);
  return w.toUint8Array();
}

export function decodeAiContextBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const sub = cur.readU8();
  if (sub === 0x00) {
    const context_id = cur.readStr();
    const content = cur.readStr();
    cur.ensureExhausted();
    return { op: "upload", context_id, content };
  }
  if (sub === 0x01) {
    const context_id = cur.readStr();
    const parent_revision_id = cur.readStr();
    const delta = cur.readStr();
    cur.ensureExhausted();
    return { op: "append", context_id, parent_revision_id, delta };
  }
  if (sub === 0x02) {
    const context_id = cur.readStr();
    const revision_id = cur.readStr();
    const parent_revision_id = cur.readOptStr();
    const tenant_id = cur.readStr();
    const principal_id = cur.readStr();
    const sha256_digest = cur.readStr();
    const byteCount = cur.readLength();
    const simulated = cur.readBool();
    cur.ensureExhausted();
    return {
      context_id,
      revision_id,
      parent_revision_id,
      tenant_id,
      principal_id,
      sha256_digest,
      bytes: byteCount,
      simulated,
    };
  }
  throw new WspError(ErrorCode.INVALID_FRAME, `invalid ai context subtype 0x${sub.toString(16)}`);
}

export function encodeAiInvokeBinary(req) {
  const w = new BinaryWriter();
  w.pushStr(req.invocation_id);
  w.pushStr(req.context_id);
  w.pushStr(req.revision_id);
  w.pushStr(req.prompt);
  w.pushStr(req.output_mode ?? "utf8_text");
  w.pushOptStr(req.tokenizer_id ?? null);
  w.pushOptU64(req.since_seq ?? null);
  return w.toUint8Array();
}

export function decodeAiInvokeBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const invocation_id = cur.readStr();
  const context_id = cur.readStr();
  const revision_id = cur.readStr();
  const prompt = cur.readStr();
  const output_mode = cur.readStr();
  const tokenizer_id = cur.readOptStr();
  const since_seq = cur.readOptU64();
  cur.ensureExhausted();
  return { invocation_id, context_id, revision_id, prompt, output_mode, tokenizer_id, since_seq };
}

export function encodeAiEventBinary(ev) {
  const w = new BinaryWriter();
  w.pushStr(ev.invocation_id);
  w.pushUleb(ev.seq);
  const kindIdx = AI_EVENT_KIND_ORDER.indexOf(ev.kind);
  if (kindIdx < 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid ai event kind ${String(ev.kind)}`);
  }
  w.pushU8(kindIdx);
  w.pushStr(ev.text);
  w.pushBool(ev.committed);
  w.pushBool(ev.simulated);
  w.pushStr(ev.provider);
  return w.toUint8Array();
}

export function decodeAiEventBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const invocation_id = cur.readStr();
  const seq = bigIntToSafeOrBigInt(cur.readUleb());
  const kindByte = cur.readU8();
  if (kindByte >= AI_EVENT_KIND_ORDER.length) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid ai event kind 0x${kindByte.toString(16)}`);
  }
  const text = cur.readStr();
  const committed = cur.readBool();
  const simulated = cur.readBool();
  const provider = cur.readStr();
  cur.ensureExhausted();
  return {
    invocation_id,
    seq,
    kind: AI_EVENT_KIND_ORDER[kindByte],
    text,
    committed,
    simulated,
    provider,
  };
}

export function encodeAiCancelBinary(req) {
  const w = new BinaryWriter();
  w.pushStr(req.invocation_id);
  return w.toUint8Array();
}

export function decodeAiCancelBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const invocation_id = cur.readStr();
  cur.ensureExhausted();
  return { invocation_id };
}

export function encodeCursorAckBinary(ack) {
  const w = new BinaryWriter();
  w.pushU8(encodeResourceKindByte(ack.resource));
  w.pushStr(ack.epoch);
  w.pushUleb(ack.revision);
  return w.toUint8Array();
}

export function decodeCursorAckBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const resource = decodeResourceKindByte(cur.readU8());
  const epoch = cur.readStr();
  const revision = bigIntToSafeOrBigInt(cur.readUleb());
  cur.ensureExhausted();
  return { resource, epoch, revision };
}

export function encodeErrorBinary(err) {
  const w = new BinaryWriter();
  const codeIdx = ERROR_CODE_TO_BYTE[err.code];
  if (codeIdx === undefined) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid error code ${String(err.code)}`);
  }
  w.pushU8(codeIdx);
  w.pushStr(err.message);
  return w.toUint8Array();
}

export function decodeErrorBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const codeByte = cur.readU8();
  if (codeByte >= ERROR_CODE_ORDER.length) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid error code 0x${codeByte.toString(16)}`);
  }
  const message = cur.readStr();
  cur.ensureExhausted();
  return { code: ERROR_CODE_ORDER[codeByte], message };
}

export function encodeHeartbeatBinary(hb) {
  const w = new BinaryWriter();
  w.pushUleb(hb.seq);
  w.pushUleb(hb.sent_ms);
  w.pushBool(Boolean(hb.is_pong));
  w.pushOptStr(hb.cursor_digest ?? null);
  return w.toUint8Array();
}

export function decodeHeartbeatBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const seq = bigIntToSafeOrBigInt(cur.readUleb());
  const sent_ms = bigIntToSafeOrBigInt(cur.readUleb());
  const is_pong = cur.readBool();
  const cursor_digest = cur.readOptStr();
  cur.ensureExhausted();
  return { seq, sent_ms, is_pong, cursor_digest };
}

export function encodeFlowCreditBinary(fc) {
  const w = new BinaryWriter();
  w.pushUleb(fc.stream_op_id);
  w.pushUleb(fc.credit_bytes);
  w.pushZigzag(fc.priority);
  return w.toUint8Array();
}

export function decodeFlowCreditBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const stream_op_id = bigIntToSafeOrBigInt(cur.readUleb());
  const credit_bytes = bigIntToSafeOrBigInt(cur.readUleb());
  const prioBig = cur.readZigzag();
  if (prioBig < -0x8000_0000n || prioBig > 0x7fff_ffffn) {
    throw new WspError(ErrorCode.INVALID_FRAME, "flow credit priority out of i32");
  }
  cur.ensureExhausted();
  return { stream_op_id, credit_bytes, priority: Number(prioBig) };
}

export function encodeSessionResumeBinary(req) {
  const w = new BinaryWriter();
  w.pushStr(req.session_id);
  w.pushUleb(req.auth_epoch);
  w.pushStr(req.resume_token);
  w.pushOptStr(req.token ?? null);
  const cursors = req.cursors ?? [];
  w.pushUleb(cursors.length);
  for (const c of cursors) {
    w.pushU8(encodeResourceKindByte(c.resource));
    w.pushStr(c.epoch);
    w.pushUleb(c.since_revision);
  }
  return w.toUint8Array();
}

export function decodeSessionResumeBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const session_id = cur.readStr();
  const auth_epoch = bigIntToSafeOrBigInt(cur.readUleb());
  const resume_token = cur.readStr();
  const token = cur.readOptStr();
  const count = cur.readLength();
  if (count > cur.remaining()) {
    throw new WspError(ErrorCode.INVALID_FRAME, "session resume cursor count exceeds remaining bytes");
  }
  const cursors = new Array(count);
  for (let i = 0; i < count; i++) {
    const resource = decodeResourceKindByte(cur.readU8());
    const epoch = cur.readStr();
    const since_revision = bigIntToSafeOrBigInt(cur.readUleb());
    cursors[i] = { resource, epoch, since_revision };
  }
  cur.ensureExhausted();
  return { session_id, auth_epoch, resume_token, token, cursors };
}

export function encodeSnapshotChunkBinary(chunk) {
  const w = new BinaryWriter();
  w.pushU8(encodeResourceKindByte(chunk.resource));
  w.pushStr(chunk.epoch);
  w.pushUleb(chunk.revision);
  w.pushUleb(chunk.chunk_index);
  w.pushUleb(chunk.total_chunks);
  w.pushUleb(chunk.records.length);
  for (const rec of chunk.records) {
    writeRecordValue(rec, w);
  }
  return w.toUint8Array();
}

export function decodeSnapshotChunkBinary(bytes) {
  const cur = new BinaryCursor(bytes);
  const resource = decodeResourceKindByte(cur.readU8());
  const epoch = cur.readStr();
  const revision = bigIntToSafeOrBigInt(cur.readUleb());
  const idxBig = cur.readUleb();
  if (idxBig > 0xffff_ffffn) {
    throw new WspError(ErrorCode.INVALID_FRAME, "chunk_index overflow");
  }
  const totalBig = cur.readUleb();
  if (totalBig > 0xffff_ffffn) {
    throw new WspError(ErrorCode.INVALID_FRAME, "total_chunks overflow");
  }
  const count = cur.readLength();
  if (count > cur.remaining()) {
    throw new WspError(ErrorCode.INVALID_FRAME, "snapshot chunk record count exceeds remaining bytes");
  }
  const records = new Array(count);
  for (let i = 0; i < count; i++) {
    records[i] = readRecordValue(cur);
  }
  cur.ensureExhausted();
  return {
    resource,
    epoch,
    revision,
    chunk_index: Number(idxBig),
    total_chunks: Number(totalBig),
    records,
  };
}

// ============================================================================
// Pure-JS RFC 1951 (`deflate-raw`) Streaming & Frame Compression (`src/codec/deflate.rs` Parity)
// ============================================================================

const DEFLATE_WINDOW_SIZE = 32_768;
const DEFLATE_WINDOW_MASK = DEFLATE_WINDOW_SIZE - 1;
const DEFLATE_MAX_DIST = DEFLATE_WINDOW_SIZE - 1;
const DEFLATE_HASH_SIZE = 1 << 13; // 8192
const DEFLATE_HASH_MASK = DEFLATE_HASH_SIZE - 1;
const DEFLATE_MIN_MATCH = 3;
const DEFLATE_MAX_MATCH = 258;
const DEFLATE_MAX_CHAIN = 16;

const LEN_BASE = [
  3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
  163, 195, 227, 258,
];
const LEN_EXTRA = [
  0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE = [
  1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
  2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA = [
  0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
  13,
];
const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

class DeflateBitWriter {
  constructor() {
    this.out = [];
    this.bitBuf = 0;
    this.bitCount = 0;
  }
  writeBitsLsb(val, nbits) {
    this.bitBuf |= val << this.bitCount;
    this.bitCount += nbits;
    while (this.bitCount >= 8) {
      this.out.push(this.bitBuf & 0xff);
      this.bitBuf >>>= 8;
      this.bitCount -= 8;
    }
  }
  writeBitsMsb(code, nbits) {
    let rev = 0;
    for (let i = 0; i < nbits; i++) {
      if ((code >>> (nbits - 1 - i)) & 1) {
        rev |= 1 << i;
      }
    }
    this.writeBitsLsb(rev, nbits);
  }
  alignByte() {
    if (this.bitCount > 0) {
      this.out.push(this.bitBuf & 0xff);
      this.bitBuf = 0;
      this.bitCount = 0;
    }
  }
  finishSyncFlush() {
    this.writeBitsLsb(0, 1); // BFINAL = 0
    this.writeBitsLsb(0, 2); // BTYPE = 00
    this.alignByte();
    this.out.push(0x00, 0x00, 0xff, 0xff);
    return new Uint8Array(this.out);
  }
  finishFinal() {
    this.alignByte();
    return new Uint8Array(this.out);
  }
}

function encodeFixedLit(bw, sym) {
  if (sym <= 143) bw.writeBitsMsb(0x30 + sym, 8);
  else if (sym <= 255) bw.writeBitsMsb(0x190 + (sym - 144), 9);
  else if (sym <= 279) bw.writeBitsMsb(sym - 256, 7);
  else bw.writeBitsMsb(0xc0 + (sym - 280), 8);
}

function encodeFixedDist(bw, dcode) {
  bw.writeBitsMsb(dcode, 5);
}

function lengthCodeAndExtra(len) {
  for (let i = LEN_BASE.length - 1; i >= 0; i--) {
    const base = LEN_BASE[i];
    if (len >= base) {
      return [257 + i, len - base, LEN_EXTRA[i]];
    }
  }
  return [257, 0, 0];
}

function distCodeAndExtra(dist) {
  for (let i = DIST_BASE.length - 1; i >= 0; i--) {
    const base = DIST_BASE[i];
    if (dist >= base) {
      return [i, dist - base, DIST_EXTRA[i]];
    }
  }
  return [0, 0, 0];
}

function hash3(b0, b1, b2) {
  return ((b0 << 10) ^ (b1 << 5) ^ b2) & DEFLATE_HASH_MASK;
}

export class DeflateStreamEncoder {
  constructor() {
    this.window = new Uint8Array(DEFLATE_WINDOW_SIZE);
    this.prev = new Uint32Array(DEFLATE_WINDOW_SIZE);
    this.head = new Uint32Array(DEFLATE_HASH_SIZE);
    this.totalPos = 0;
  }
  reset() {
    this.window.fill(0);
    this.prev.fill(0);
    this.head.fill(0);
    this.totalPos = 0;
  }
  compressFrame(msgType, rawBytes) {
    const code = typeof msgType === "number" || typeof msgType === "string" ? resolveMsgTypeV1(msgType) : 0;
    if (code === MsgTypeV1.Auth || rawBytes.byteLength === 0) {
      return { bytes: rawBytes.slice(), compressed: false };
    }
    if (this.totalPos + rawBytes.byteLength + 16 >= 0xffff_fff0) {
      this.reset();
    }

    const useSnapshot = rawBytes.byteLength > 8192;
    const snapWindow = useSnapshot ? this.window.slice() : null;
    const snapPrev = useSnapshot ? this.prev.slice() : null;
    const snapHead = useSnapshot ? this.head.slice() : null;
    const snapPos = this.totalPos;
    const undo = useSnapshot ? null : [];

    const basePos = this.totalPos;
    const bw = new DeflateBitWriter();
    bw.writeBitsLsb(0, 1); // BFINAL = 0
    bw.writeBitsLsb(1, 2); // BTYPE = 01 (Fixed Huffman)

    let i = 0;
    while (i < rawBytes.byteLength) {
      const curPos = basePos + i;
      let bestLen = 0;
      let bestDist = 0;

      if (i + DEFLATE_MIN_MATCH <= rawBytes.byteLength) {
        const h = hash3(rawBytes[i], rawBytes[i + 1], rawBytes[i + 2]);
        let chainPtr = this.head[h];
        let steps = 0;
        const maxLen = Math.min(rawBytes.byteLength - i, DEFLATE_MAX_MATCH);

        while (chainPtr !== 0 && steps < DEFLATE_MAX_CHAIN) {
          const candPos = chainPtr - 1;
          const dist = curPos - candPos;
          if (dist <= 0 || dist > DEFLATE_MAX_DIST) break;

          let mlen = 0;
          while (mlen < maxLen) {
            const refPos = candPos + mlen;
            const refByte =
              refPos < curPos
                ? this.window[refPos & DEFLATE_WINDOW_MASK]
                : rawBytes[refPos - basePos];
            if (refByte !== rawBytes[i + mlen]) break;
            mlen += 1;
          }
          if (mlen >= DEFLATE_MIN_MATCH && mlen > bestLen) {
            bestLen = mlen;
            bestDist = dist;
            if (bestLen === maxLen) break;
          }
          chainPtr = this.prev[candPos & DEFLATE_WINDOW_MASK];
          steps += 1;
        }
      }

      if (bestLen >= DEFLATE_MIN_MATCH) {
        const [lcode, lextra, lebits] = lengthCodeAndExtra(bestLen);
        encodeFixedLit(bw, lcode);
        if (lebits > 0) bw.writeBitsLsb(lextra, lebits);
        const [dcode, dextra, debits] = distCodeAndExtra(bestDist);
        encodeFixedDist(bw, dcode);
        if (debits > 0) bw.writeBitsLsb(dextra, debits);

        for (let k = 0; k < bestLen; k++) {
          const idx = i + k;
          const pos = basePos + idx;
          const rIdx = pos & DEFLATE_WINDOW_MASK;
          const oldByte = this.window[rIdx];
          const oldPrev = this.prev[rIdx];
          let hIdx = 0xffff;
          let oldHead = 0;
          if (idx + DEFLATE_MIN_MATCH <= rawBytes.byteLength) {
            hIdx = hash3(rawBytes[idx], rawBytes[idx + 1], rawBytes[idx + 2]);
            oldHead = this.head[hIdx];
            this.prev[rIdx] = oldHead;
            this.head[hIdx] = pos + 1;
          } else {
            this.prev[rIdx] = 0;
          }
          this.window[rIdx] = rawBytes[idx];
          if (undo) {
            undo.push({ rIdx, oldByte, oldPrev, hIdx, oldHead });
          }
        }
        i += bestLen;
      } else {
        encodeFixedLit(bw, rawBytes[i]);
        const pos = basePos + i;
        const rIdx = pos & DEFLATE_WINDOW_MASK;
        const oldByte = this.window[rIdx];
        const oldPrev = this.prev[rIdx];
        let hIdx = 0xffff;
        let oldHead = 0;
        if (i + DEFLATE_MIN_MATCH <= rawBytes.byteLength) {
          hIdx = hash3(rawBytes[i], rawBytes[i + 1], rawBytes[i + 2]);
          oldHead = this.head[hIdx];
          this.prev[rIdx] = oldHead;
          this.head[hIdx] = pos + 1;
        } else {
          this.prev[rIdx] = 0;
        }
        this.window[rIdx] = rawBytes[i];
        if (undo) {
          undo.push({ rIdx, oldByte, oldPrev, hIdx, oldHead });
        }
        i += 1;
      }
    }

    encodeFixedLit(bw, 256); // End-Of-Block
    const out = bw.finishSyncFlush();

    if (out.byteLength >= rawBytes.byteLength) {
      if (useSnapshot) {
        this.window = snapWindow;
        this.prev = snapPrev;
        this.head = snapHead;
        this.totalPos = snapPos;
      } else {
        for (let k = undo.length - 1; k >= 0; k--) {
          const e = undo[k];
          this.window[e.rIdx] = e.oldByte;
          this.prev[e.rIdx] = e.oldPrev;
          if (e.hIdx !== 0xffff) {
            this.head[e.hIdx] = e.oldHead;
          }
        }
        this.totalPos = snapPos;
      }
      return { bytes: rawBytes.slice(), compressed: false };
    }

    this.totalPos = basePos + rawBytes.byteLength;
    return { bytes: out, compressed: true };
  }
}

export function deflateFrameCompress(msgType, rawBytes) {
  const code = typeof msgType === "number" || typeof msgType === "string" ? resolveMsgTypeV1(msgType) : 0;
  if (code === MsgTypeV1.Auth || rawBytes.byteLength === 0) {
    return { bytes: rawBytes.slice(), compressed: false };
  }
  const head = new Uint32Array(DEFLATE_HASH_SIZE);
  const prev = new Uint32Array(DEFLATE_WINDOW_SIZE);
  const bw = new DeflateBitWriter();
  bw.writeBitsLsb(1, 1); // BFINAL = 1
  bw.writeBitsLsb(1, 2); // BTYPE = 01

  let i = 0;
  while (i < rawBytes.byteLength) {
    let bestLen = 0;
    let bestDist = 0;
    if (i + DEFLATE_MIN_MATCH <= rawBytes.byteLength) {
      const h = hash3(rawBytes[i], rawBytes[i + 1], rawBytes[i + 2]);
      let chainPtr = head[h];
      let steps = 0;
      const maxLen = Math.min(rawBytes.byteLength - i, DEFLATE_MAX_MATCH);
      while (chainPtr !== 0 && steps < DEFLATE_MAX_CHAIN) {
        const cand = chainPtr - 1;
        const dist = i - cand;
        if (dist <= 0 || dist > DEFLATE_MAX_DIST) break;
        let mlen = 0;
        while (mlen < maxLen && rawBytes[cand + mlen] === rawBytes[i + mlen]) {
          mlen += 1;
        }
        if (mlen >= DEFLATE_MIN_MATCH && mlen > bestLen) {
          bestLen = mlen;
          bestDist = dist;
          if (bestLen === maxLen) break;
        }
        chainPtr = prev[cand & DEFLATE_WINDOW_MASK];
        steps += 1;
      }
    }
    if (bestLen >= DEFLATE_MIN_MATCH) {
      const [lcode, lextra, lebits] = lengthCodeAndExtra(bestLen);
      encodeFixedLit(bw, lcode);
      if (lebits > 0) bw.writeBitsLsb(lextra, lebits);
      const [dcode, dextra, debits] = distCodeAndExtra(bestDist);
      encodeFixedDist(bw, dcode);
      if (debits > 0) bw.writeBitsLsb(dextra, debits);
      for (let k = 0; k < bestLen; k++) {
        const idx = i + k;
        if (idx + DEFLATE_MIN_MATCH <= rawBytes.byteLength) {
          const h = hash3(rawBytes[idx], rawBytes[idx + 1], rawBytes[idx + 2]);
          prev[idx & DEFLATE_WINDOW_MASK] = head[h];
          head[h] = idx + 1;
        }
      }
      i += bestLen;
    } else {
      encodeFixedLit(bw, rawBytes[i]);
      if (i + DEFLATE_MIN_MATCH <= rawBytes.byteLength) {
        const h = hash3(rawBytes[i], rawBytes[i + 1], rawBytes[i + 2]);
        prev[i & DEFLATE_WINDOW_MASK] = head[h];
        head[h] = i + 1;
      }
      i += 1;
    }
  }
  encodeFixedLit(bw, 256);
  const out = bw.finishFinal();
  if (out.byteLength >= rawBytes.byteLength) {
    return { bytes: rawBytes.slice(), compressed: false };
  }
  return { bytes: out, compressed: true };
}

class DeflateBitReader {
  constructor(data) {
    this.data = data;
    this.bytePos = 0;
    this.bitBuf = 0;
    this.bitCount = 0;
  }
  ensureBits(n) {
    while (this.bitCount < n) {
      if (this.bytePos >= this.data.byteLength) {
        throw new WspError(ErrorCode.INVALID_FRAME, "unexpected EOF in deflate stream");
      }
      this.bitBuf |= this.data[this.bytePos++] << this.bitCount;
      this.bitCount += 8;
    }
  }
  readBits(n) {
    if (n === 0) return 0;
    this.ensureBits(n);
    const val = this.bitBuf & ((1 << n) - 1);
    this.bitBuf >>>= n;
    this.bitCount -= n;
    return val;
  }
  readBit() {
    this.ensureBits(1);
    const val = this.bitBuf & 1;
    this.bitBuf >>>= 1;
    this.bitCount -= 1;
    return val;
  }
  alignByte() {
    const discard = this.bitCount % 8;
    if (discard > 0) {
      this.bitBuf >>>= discard;
      this.bitCount -= discard;
    }
  }
  readAlignedBytes(n) {
    this.alignByte();
    const bufferedBytes = Math.floor(this.bitCount / 8);
    this.bytePos -= bufferedBytes;
    this.bitBuf = 0;
    this.bitCount = 0;
    if (this.bytePos + n > this.data.byteLength) {
      throw new WspError(ErrorCode.INVALID_FRAME, "truncated stored deflate block");
    }
    const slice = this.data.subarray(this.bytePos, this.bytePos + n);
    this.bytePos += n;
    return slice;
  }
  isByteAlignedAtEnd() {
    const bufferedBytes = Math.floor(this.bitCount / 8);
    return this.bytePos - bufferedBytes === this.data.byteLength;
  }
}

class HuffmanTree {
  constructor(counts, firstCode, firstSym, symbols, maxBits) {
    this.counts = counts;
    this.firstCode = firstCode;
    this.firstSym = firstSym;
    this.symbols = symbols;
    this.maxBits = maxBits;
  }
  static fromLengths(lengths) {
    const counts = new Uint16Array(16);
    let maxBits = 0;
    for (let i = 0; i < lengths.length; i++) {
      const len = lengths[i];
      if (len > 15) {
        throw new WspError(ErrorCode.INVALID_FRAME, "huffman code length > 15");
      }
      if (len > 0) {
        counts[len] += 1;
        if (len > maxBits) maxBits = len;
      }
    }
    if (maxBits === 0) {
      return new HuffmanTree(counts, new Int32Array(16), new Uint16Array(16), new Uint16Array(0), 0);
    }
    let left = 1;
    for (let bits = 1; bits <= 15; bits++) {
      left <<= 1;
      left -= counts[bits];
      if (left < 0) {
        throw new WspError(ErrorCode.INVALID_FRAME, "oversubscribed huffman tree");
      }
    }
    const offsets = new Uint16Array(16);
    const firstCode = new Int32Array(16);
    const firstSym = new Uint16Array(16);
    let code = 0;
    let totalSyms = 0;
    for (let bits = 1; bits <= 15; bits++) {
      code = (code + counts[bits - 1]) << 1;
      firstCode[bits] = code;
      firstSym[bits] = totalSyms;
      offsets[bits] = totalSyms;
      totalSyms += counts[bits];
    }
    const symbols = new Uint16Array(totalSyms);
    for (let sym = 0; sym < lengths.length; sym++) {
      const len = lengths[sym];
      if (len > 0) {
        symbols[offsets[len]++] = sym;
      }
    }
    return new HuffmanTree(counts, firstCode, firstSym, symbols, maxBits);
  }
  decode(br) {
    let code = 0;
    for (let len = 1; len <= this.maxBits; len++) {
      code = (code << 1) | br.readBit();
      const count = this.counts[len];
      const fc = this.firstCode[len];
      if (code - count < fc) {
        return this.symbols[this.firstSym[len] + (code - fc)];
      }
    }
    throw new WspError(ErrorCode.INVALID_FRAME, "invalid huffman symbol in deflate stream");
  }
}

const FIXED_LIT_TREE = (() => {
  const lens = new Uint8Array(288);
  lens.fill(8, 0, 144);
  lens.fill(9, 144, 256);
  lens.fill(7, 256, 280);
  lens.fill(8, 280, 288);
  return HuffmanTree.fromLengths(lens);
})();

const FIXED_DIST_TREE = HuffmanTree.fromLengths(new Uint8Array(32).fill(5));

export class DeflateStreamDecoder {
  constructor() {
    this.history = new Uint8Array(DEFLATE_WINDOW_SIZE);
    this.writeIdx = 0;
    this.historyLen = 0;
  }
  reset() {
    this.history.fill(0);
    this.writeIdx = 0;
    this.historyLen = 0;
  }
  _historyBack(distIntoHistory) {
    if (distIntoHistory <= 0 || distIntoHistory > this.historyLen) {
      throw new WspError(ErrorCode.INVALID_FRAME, "deflate back-reference exceeds window history");
    }
    return this.history[(this.writeIdx + DEFLATE_WINDOW_SIZE - distIntoHistory) & DEFLATE_WINDOW_MASK];
  }
  _commitHistory(bytes) {
    for (let i = 0; i < bytes.length; i++) {
      this.history[this.writeIdx] = bytes[i];
      this.writeIdx = (this.writeIdx + 1) & DEFLATE_WINDOW_MASK;
      if (this.historyLen < DEFLATE_WINDOW_SIZE) {
        this.historyLen += 1;
      }
    }
  }
  decompressFrame(compressed, maxDecodedBytes = DEFAULT_LIMITS.maxDecodedBytes) {
    if (!(compressed instanceof Uint8Array)) {
      throw new WspError(ErrorCode.INVALID_FRAME, "compressed input must be Uint8Array");
    }
    const br = new DeflateBitReader(compressed);
    const out = [];

    for (;;) {
      const bfinal = br.readBits(1);
      const btype = br.readBits(2);

      if (btype === 0) {
        const hdr = br.readAlignedBytes(4);
        const len = hdr[0] | (hdr[1] << 8);
        const nlen = hdr[2] | (hdr[3] << 8);
        if (len !== (~nlen & 0xffff)) {
          throw new WspError(ErrorCode.INVALID_FRAME, "stored deflate block LEN/NLEN mismatch");
        }
        if (out.length + len > maxDecodedBytes) {
          throw new WspError(
            ErrorCode.PAYLOAD_TOO_LARGE,
            `deflate stored block exceeds max_decoded_bytes ${maxDecodedBytes}`
          );
        }
        if (len > 0) {
          const data = br.readAlignedBytes(len);
          for (let i = 0; i < data.byteLength; i++) out.push(data[i]);
        } else if (bfinal === 0 && br.isByteAlignedAtEnd()) {
          // Z_SYNC_FLUSH trailer (00 00 FF FF)
          break;
        }
      } else if (btype === 1 || btype === 2) {
        let litTree = FIXED_LIT_TREE;
        let distTree = FIXED_DIST_TREE;
        if (btype === 2) {
          const hlit = br.readBits(5) + 257;
          const hdist = br.readBits(5) + 1;
          const hclen = br.readBits(4) + 4;
          if (hlit > 286 || hdist > 30) {
            throw new WspError(ErrorCode.INVALID_FRAME, "invalid dynamic huffman table sizes");
          }
          const clLens = new Uint8Array(19);
          for (let i = 0; i < hclen; i++) {
            clLens[CL_ORDER[i]] = br.readBits(3);
          }
          const clTree = HuffmanTree.fromLengths(clLens);
          const totalCodes = hlit + hdist;
          const codeLens = new Uint8Array(totalCodes);
          let idx = 0;
          while (idx < totalCodes) {
            const sym = clTree.decode(br);
            if (sym <= 15) {
              codeLens[idx++] = sym;
            } else if (sym === 16) {
              if (idx === 0) {
                throw new WspError(ErrorCode.INVALID_FRAME, "repeat code 16 at index 0");
              }
              const rep = br.readBits(2) + 3;
              const val = codeLens[idx - 1];
              if (idx + rep > totalCodes) {
                throw new WspError(ErrorCode.INVALID_FRAME, "dynamic huffman repeat overflow");
              }
              for (let r = 0; r < rep; r++) codeLens[idx++] = val;
            } else if (sym === 17) {
              const rep = br.readBits(3) + 3;
              if (idx + rep > totalCodes) {
                throw new WspError(ErrorCode.INVALID_FRAME, "dynamic huffman zero repeat overflow");
              }
              idx += rep;
            } else if (sym === 18) {
              const rep = br.readBits(7) + 11;
              if (idx + rep > totalCodes) {
                throw new WspError(ErrorCode.INVALID_FRAME, "dynamic huffman long zero repeat overflow");
              }
              idx += rep;
            } else {
              throw new WspError(ErrorCode.INVALID_FRAME, "invalid code-length symbol");
            }
          }
          litTree = HuffmanTree.fromLengths(codeLens.subarray(0, hlit));
          distTree = HuffmanTree.fromLengths(codeLens.subarray(hlit));
        }

        for (;;) {
          const sym = litTree.decode(br);
          if (sym < 256) {
            if (out.length + 1 > maxDecodedBytes) {
              throw new WspError(
                ErrorCode.PAYLOAD_TOO_LARGE,
                `decompressed size exceeds max_decoded_bytes ${maxDecodedBytes}`
              );
            }
            out.push(sym);
          } else if (sym === 256) {
            break;
          } else {
            const lidx = sym - 257;
            if (lidx >= LEN_BASE.length) {
              throw new WspError(ErrorCode.INVALID_FRAME, "invalid deflate length code");
            }
            const extraLen = br.readBits(LEN_EXTRA[lidx]);
            const matchLen = LEN_BASE[lidx] + extraLen;
            if (out.length + matchLen > maxDecodedBytes) {
              throw new WspError(
                ErrorCode.PAYLOAD_TOO_LARGE,
                `decompressed match exceeds max_decoded_bytes ${maxDecodedBytes}`
              );
            }
            const dsym = distTree.decode(br);
            if (dsym >= DIST_BASE.length) {
              throw new WspError(ErrorCode.INVALID_FRAME, "invalid deflate distance code");
            }
            const extraDist = br.readBits(DIST_EXTRA[dsym]);
            const dist = DIST_BASE[dsym] + extraDist;
            if (dist === 0 || dist > out.length + this.historyLen) {
              throw new WspError(ErrorCode.INVALID_FRAME, "deflate distance beyond available history");
            }
            for (let m = 0; m < matchLen; m++) {
              const b = dist <= out.length ? out[out.length - dist] : this._historyBack(dist - out.length);
              out.push(b);
            }
          }
        }
      } else {
        throw new WspError(ErrorCode.INVALID_FRAME, "reserved deflate block type 11");
      }

      if (bfinal === 1) {
        break;
      }
    }

    const result = new Uint8Array(out);
    this._commitHistory(result);
    return result;
  }
}

export function deflateFrameDecompress(compressed, maxDecodedBytes = DEFAULT_LIMITS.maxDecodedBytes) {
  const dec = new DeflateStreamDecoder();
  return dec.decompressFrame(compressed, maxDecodedBytes);
}

/**
 * Optional async Web CompressionStream('deflate-raw') helper for `deflate-frame` mode,
 * with automatic fallback to synchronous pure-JS RFC 1951 when `CompressionStream` is absent
 * and continuous `maxDecodedBytes` bomb protection on decompression.
 */
export async function webDeflateFrameCompress(msgType, rawBytes) {
  const code = resolveMsgTypeV1(msgType);
  if (code === MsgTypeV1.Auth || rawBytes.byteLength === 0) {
    return { bytes: rawBytes.slice(), compressed: false };
  }
  if (typeof globalThis.CompressionStream === "function") {
    try {
      const cs = new globalThis.CompressionStream("deflate-raw");
      const writer = cs.writable.getWriter();
      writer.write(rawBytes);
      writer.close();
      const resp = new Response(cs.readable);
      const out = new Uint8Array(await resp.arrayBuffer());
      if (out.byteLength >= rawBytes.byteLength) {
        return { bytes: rawBytes.slice(), compressed: false };
      }
      return { bytes: out, compressed: true };
    } catch {
      // Fallback to pure-JS RFC 1951 if runtime lacks 'deflate-raw'
    }
  }
  return deflateFrameCompress(msgType, rawBytes);
}

export async function webDeflateFrameDecompress(compressed, maxDecodedBytes = DEFAULT_LIMITS.maxDecodedBytes) {
  if (typeof globalThis.DecompressionStream === "function") {
    try {
      const ds = new globalThis.DecompressionStream("deflate-raw");
      const writer = ds.writable.getWriter();
      writer.write(compressed);
      writer.close();
      const reader = ds.readable.getReader();
      const chunks = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxDecodedBytes) {
          await reader.cancel().catch(() => {});
          throw new WspError(
            ErrorCode.PAYLOAD_TOO_LARGE,
            `decompressed stream exceeds max_decoded_bytes ${maxDecodedBytes}`
          );
        }
        chunks.push(value);
      }
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.byteLength;
      }
      return out;
    } catch (err) {
      if (err instanceof WspError) throw err;
    }
  }
  return deflateFrameDecompress(compressed, maxDecodedBytes);
}

/**
 * Optional Node `node:zlib` interop helper (returns null in browsers / MV3 extensions).
 */
export function getNodeZlibInterop() {
  try {
    const getBuiltin = globalThis.process?.getBuiltinModule;
    if (typeof getBuiltin === "function") {
      return getBuiltin("node:zlib") ?? null;
    }
  } catch {
    // ignore in non-Node runtimes
  }
  return null;
}

// ============================================================================
// Per-Stream Codec State (`src/codec/mod.rs::CodecStreamState` Parity)
// ============================================================================

export class CodecStreamState {
  constructor(options = {}, limitsInput = DEFAULT_LIMITS) {
    this.flags = {
      compact_binary_delta: Boolean(options.compact_binary_delta ?? options.compactBinaryDelta ?? false),
      compression_mode: options.compression_mode ?? options.compressionMode ?? CompressionMode.NONE,
      stream_isolation: Boolean(options.stream_isolation ?? options.streamIsolation ?? false),
      auth_mac: Boolean(options.auth_mac ?? options.authMac ?? false),
      fast_resume_pipelining: Boolean(
        options.fast_resume_pipelining ?? options.fastResumePipelining ?? false
      ),
    };
    this.limits = normalizeLimits(limitsInput);
    this.sendSeq = 0n;
    this.expectedRecvSeq = 0n;
    this.deflateEnc = new DeflateStreamEncoder();
    this.deflateDec = new DeflateStreamDecoder();
    this.sendDeltas = new DeltaBaselineCache();
    this.recvDeltas = new DeltaBaselineCache();
  }

  resetStream() {
    this.sendSeq = 0n;
    this.expectedRecvSeq = 0n;
    this.deflateEnc.reset();
    this.deflateDec.reset();
  }

  encodeFrame(msgType, streamOpId, rawPayload, extraFlags = 0, extensions = [], macCtx = null) {
    const code = resolveMsgTypeV1(msgType);
    let compRes;
    if (this.flags.compression_mode === CompressionMode.DEFLATE_STREAM) {
      compRes = this.deflateEnc.compressFrame(code, rawPayload);
    } else if (this.flags.compression_mode === CompressionMode.DEFLATE_FRAME) {
      compRes = deflateFrameCompress(code, rawPayload);
    } else {
      compRes = { bytes: rawPayload, compressed: false };
    }

    let frameFlags = extraFlags;
    if (compRes.compressed) frameFlags |= FLAG_COMPRESSED;
    else frameFlags &= ~FLAG_COMPRESSED;

    if (trafficClassForMsgType(code, rawPayload.byteLength) !== TrafficClass.BULK) {
      frameFlags |= FLAG_INTERACTIVE_PRIORITY;
    }

    const seq = this.sendSeq;
    this.sendSeq += 1n;

    return encodeFrameV1(
      {
        version: WIRE_VERSION_V1,
        msgType: code,
        flags: frameFlags,
        streamOpId,
        epochSeq: seq,
        extensions,
        payload: compRes.bytes,
      },
      this.limits,
      macCtx
    );
  }

  decodeFramePayload(frame) {
    const gotSeq = coerceU64(frame.epochSeq ?? frame.epoch_seq);
    if (gotSeq !== this.expectedRecvSeq) {
      throw new WspError(
        ErrorCode.INVALID_FRAME,
        `epoch_seq mismatch: expected ${this.expectedRecvSeq}, got ${gotSeq}`
      );
    }
    this.expectedRecvSeq += 1n;

    if ((frame.flags & FLAG_COMPRESSED) !== 0) {
      if (frame.msgType === MsgTypeV1.Auth) {
        throw new WspError(ErrorCode.INVALID_FRAME, "Auth frame must never be compressed");
      }
      if (this.flags.compression_mode === CompressionMode.NONE) {
        throw new WspError(
          ErrorCode.INVALID_FRAME,
          "received compressed frame when compression_mode is none"
        );
      }
      if (this.flags.compression_mode === CompressionMode.DEFLATE_STREAM) {
        return this.deflateDec.decompressFrame(frame.payloadBytes, this.limits.maxDecodedBytes);
      }
      return deflateFrameDecompress(frame.payloadBytes, this.limits.maxDecodedBytes);
    }

    if (frame.payloadBytes.byteLength > this.limits.maxDecodedBytes) {
      throw new WspError(
        ErrorCode.PAYLOAD_TOO_LARGE,
        `payload ${frame.payloadBytes.byteLength} exceeds max_decoded_bytes ${this.limits.maxDecodedBytes}`
      );
    }
    return frame.payloadBytes;
  }

  encodePayload(msgType, obj) {
    const code = resolveMsgTypeV1(msgType);
    if (!this.flags.compact_binary_delta) {
      checkJsonDepth(obj, this.limits.maxJsonDepth);
      return { bytes: textEncoder.encode(JSON.stringify(obj)), flags: 0 };
    }
    switch (code) {
      case MsgTypeV1.Auth:
        return { bytes: encodeAuthReqBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.AuthOk:
        return { bytes: encodeAuthOkBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.Subscribe:
        return { bytes: encodeSubscribeBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.Snapshot:
        this.sendDeltas.seedFromSnapshot(obj.resource, obj.records);
        return { bytes: encodeSnapshotBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.Patch: {
        const { bytes, usedDelta } = this.sendDeltas.encodePatch(obj, true);
        return {
          bytes,
          flags: FLAG_BINARY_PAYLOAD | (usedDelta ? FLAG_DELTA_RECORD : 0),
        };
      }
      case MsgTypeV1.Reset:
        this.sendDeltas.clear();
        return { bytes: encodeResetBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.Unsubscribe:
        return { bytes: encodeUnsubscribeBinary(obj.resource ?? obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.Invoke:
        return { bytes: encodeInvokeBinary(obj, this.limits), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.ActionStatus:
        return {
          bytes:
            obj && "tenant_id" in obj
              ? encodeActionRecordBinary(obj, this.limits)
              : encodeActionStatusQueryBinary(obj),
          flags: FLAG_BINARY_PAYLOAD,
        };
      case MsgTypeV1.AiContextOp:
        return {
          bytes:
            obj && "revision_id" in obj && !("op" in obj)
              ? encodeAiContextRevBinary(obj)
              : encodeAiContextReqBinary(obj),
          flags: FLAG_BINARY_PAYLOAD,
        };
      case MsgTypeV1.AiInvoke:
        return { bytes: encodeAiInvokeBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.AiEvent:
        return { bytes: encodeAiEventBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.AiCancel:
        return { bytes: encodeAiCancelBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.CursorAck:
        return { bytes: encodeCursorAckBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.Error:
        return { bytes: encodeErrorBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.Heartbeat:
        return { bytes: encodeHeartbeatBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.FlowCredit:
        return { bytes: encodeFlowCreditBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.SessionResume:
        return { bytes: encodeSessionResumeBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      case MsgTypeV1.SnapshotChunk:
        this.sendDeltas.seedFromSnapshot(obj.resource, obj.records);
        return { bytes: encodeSnapshotChunkBinary(obj), flags: FLAG_BINARY_PAYLOAD };
      default:
        throw new WspError(ErrorCode.INVALID_FRAME, `unsupported msgType ${code}`);
    }
  }

  encodeMessage(msgType, streamOpId, obj, extensions = [], macCtx = null) {
    const { bytes, flags } = this.encodePayload(msgType, obj);
    return this.encodeFrame(msgType, streamOpId, bytes, flags, extensions, macCtx);
  }

  decodeMessage(frame) {
    const raw = this.decodeFramePayload(frame);
    const isBin = (frame.flags & FLAG_BINARY_PAYLOAD) !== 0;
    if (!isBin) {
      const payload = parseBoundedJson(raw, this.limits);
      if (frame.msgType === MsgTypeV1.Snapshot && payload?.resource && Array.isArray(payload?.records)) {
        this.recvDeltas.seedFromSnapshot(payload.resource, payload.records);
      } else if (frame.msgType === MsgTypeV1.SnapshotChunk && payload?.resource && Array.isArray(payload?.records)) {
        this.recvDeltas.seedFromSnapshot(payload.resource, payload.records);
      } else if (frame.msgType === MsgTypeV1.Reset) {
        this.recvDeltas.clear();
      }
      return payload;
    }

    switch (frame.msgType) {
      case MsgTypeV1.Auth:
        return decodeAuthReqBinary(raw);
      case MsgTypeV1.AuthOk:
        return decodeAuthOkBinary(raw);
      case MsgTypeV1.Subscribe:
        return decodeSubscribeBinary(raw);
      case MsgTypeV1.Snapshot: {
        const s = decodeSnapshotBinary(raw);
        this.recvDeltas.seedFromSnapshot(s.resource, s.records);
        return s;
      }
      case MsgTypeV1.Patch:
        return this.recvDeltas.decodePatch(raw);
      case MsgTypeV1.Reset: {
        const r = decodeResetBinary(raw);
        this.recvDeltas.clear();
        return r;
      }
      case MsgTypeV1.Unsubscribe:
        return { resource: decodeUnsubscribeBinary(raw) };
      case MsgTypeV1.Invoke:
        return decodeInvokeBinary(raw, this.limits);
      case MsgTypeV1.ActionStatus:
        return decodeActionStatusBinary(raw, this.limits);
      case MsgTypeV1.AiContextOp:
        return decodeAiContextBinary(raw);
      case MsgTypeV1.AiInvoke:
        return decodeAiInvokeBinary(raw);
      case MsgTypeV1.AiEvent:
        return decodeAiEventBinary(raw);
      case MsgTypeV1.AiCancel:
        return decodeAiCancelBinary(raw);
      case MsgTypeV1.CursorAck:
        return decodeCursorAckBinary(raw);
      case MsgTypeV1.Error:
        return decodeErrorBinary(raw);
      case MsgTypeV1.Heartbeat:
        return decodeHeartbeatBinary(raw);
      case MsgTypeV1.FlowCredit:
        return decodeFlowCreditBinary(raw);
      case MsgTypeV1.SessionResume:
        return decodeSessionResumeBinary(raw);
      case MsgTypeV1.SnapshotChunk: {
        const sc = decodeSnapshotChunkBinary(raw);
        this.recvDeltas.seedFromSnapshot(sc.resource, sc.records);
        return sc;
      }
      default:
        throw new WspError(ErrorCode.INVALID_FRAME, `unsupported msgType ${frame.msgType}`);
    }
  }
}

// ============================================================================
// Capability Token Parser & Verifier (`wsp1.<b64url_claims>.<b64url_sig>`)
// ============================================================================

/**
 * Parse and validate `wsp1.<b64url_claims>.<b64url_sig>` claims, expiry, scopes, and algorithm pinning.
 * Does not require secret keys when inspecting tokens in browser/dev tools.
 */
export function parseCapabilityToken(token, options = {}) {
  if (typeof token !== "string") {
    throw new WspError(ErrorCode.UNAUTHORIZED, "token must be a string");
  }
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "wsp1" || !parts[1] || !parts[2]) {
    throw new WspError(ErrorCode.UNAUTHORIZED, "invalid wsp1 token format");
  }
  const claimsBytes = base64UrlDecode(parts[1]);
  const claims = parseBoundedJson(claimsBytes, DEFAULT_LIMITS);
  if (!claims || typeof claims !== "object" || Array.isArray(claims)) {
    throw new WspError(ErrorCode.UNAUTHORIZED, "invalid token claims object");
  }
  if (claims.v !== 1) {
    throw new WspError(ErrorCode.UNAUTHORIZED, `unsupported token version ${String(claims.v)}`);
  }
  if (claims.alg !== "HS256" && claims.alg !== "EdDSA") {
    throw new WspError(ErrorCode.UNAUTHORIZED, `unpinned/rejected token alg '${String(claims.alg)}'`);
  }
  if (options.pinnedAlg && claims.alg !== options.pinnedAlg) {
    throw new WspError(
      ErrorCode.UNAUTHORIZED,
      `token alg '${claims.alg}' does not match pinned '${options.pinnedAlg}'`
    );
  }
  if (!claims.sub || !claims.tid || !claims.jti) {
    throw new WspError(ErrorCode.UNAUTHORIZED, "token missing required sub/tid/jti claims");
  }
  if (options.expectedAud && claims.aud !== options.expectedAud) {
    throw new WspError(ErrorCode.UNAUTHORIZED, "token audience mismatch");
  }
  const nowMs = options.nowMs ?? Date.now();
  if (
    typeof claims.iat_ms !== "number" ||
    !Number.isFinite(claims.iat_ms) ||
    typeof claims.exp_ms !== "number" ||
    !Number.isFinite(claims.exp_ms)
  ) {
    throw new WspError(ErrorCode.UNAUTHORIZED, "token missing numeric iat_ms/exp_ms claims");
  }
  const expired = claims.exp_ms <= nowMs || claims.iat_ms > claims.exp_ms;
  if (expired && options.allowExpired !== true) {
    throw new WspError(ErrorCode.UNAUTHORIZED, "capability token expired");
  }
  if (options.requiredScope) {
    const scopes = Array.isArray(claims.scopes) ? claims.scopes : [];
    if (!scopes.includes(options.requiredScope) && !scopes.includes("*")) {
      throw new WspError(ErrorCode.UNAUTHORIZED, `missing required scope '${options.requiredScope}'`);
    }
  }
  const signatureBytes = base64UrlDecode(parts[2]);
  return {
    claims,
    signingInput: `wsp1.${parts[1]}`,
    signatureBytes,
    expired,
    remainingTtlMs: typeof claims.exp_ms === "number" ? Math.max(0, claims.exp_ms - nowMs) : 0,
  };
}

/**
 * Cryptographically verify a `wsp1.*` token (`HS256` via HMAC-SHA256 or `EdDSA` via Web Crypto Ed25519).
 */
export async function verifyCapabilityToken(token, options = {}) {
  const parsed = parseCapabilityToken(token, options);
  const inputBytes = textEncoder.encode(parsed.signingInput);

  if (parsed.claims.alg === "HS256") {
    if (!options.hmacKey) {
      throw new WspError(ErrorCode.UNAUTHORIZED, "hmacKey required to verify HS256 token");
    }
    const expected = hmacSha256Sync(options.hmacKey, inputBytes);
    if (expected.byteLength !== parsed.signatureBytes.byteLength) {
      throw new WspError(ErrorCode.UNAUTHORIZED, "HS256 token signature invalid");
    }
    let diff = 0;
    for (let i = 0; i < expected.byteLength; i++) {
      diff |= expected[i] ^ parsed.signatureBytes[i];
    }
    if (diff !== 0) {
      throw new WspError(ErrorCode.UNAUTHORIZED, "HS256 token signature invalid");
    }
    return parsed;
  }

  if (parsed.claims.alg === "EdDSA") {
    const pubRaw = options.ed25519PublicKey;
    if (!pubRaw) {
      throw new WspError(ErrorCode.UNAUTHORIZED, "ed25519PublicKey required to verify EdDSA token");
    }
    const subtle = globalThis.crypto?.subtle;
    if (!subtle) {
      throw new WspError(ErrorCode.INTERNAL_ERROR, "Web Crypto subtle unavailable for Ed25519 verify");
    }
    let cryptoKey = pubRaw;
    if (pubRaw instanceof Uint8Array) {
      cryptoKey = await subtle.importKey("raw", pubRaw, { name: "Ed25519" }, false, ["verify"]);
    }
    const ok = await subtle.verify({ name: "Ed25519" }, cryptoKey, parsed.signatureBytes, inputBytes);
    if (!ok) {
      throw new WspError(ErrorCode.UNAUTHORIZED, "EdDSA token signature invalid");
    }
    return parsed;
  }

  throw new WspError(ErrorCode.UNAUTHORIZED, `unsupported alg ${parsed.claims.alg}`);
}

// ============================================================================
// Hex Utilities
// ============================================================================

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex) {
  const cleaned = String(hex).replace(/\s+/g, "");
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(cleaned)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "invalid hex string");
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

// ============================================================================
// Unified Browser/Node WSP Client (`wsp/1` + `wsp-lab/0`)
// ============================================================================

function normalizeServerCertificateHashes(hashes) {
  if (!Array.isArray(hashes) || hashes.length === 0) return undefined;
  return hashes.map((h) => {
    if (h instanceof Uint8Array) {
      return { algorithm: "sha-256", value: h };
    }
    if (typeof h === "string") {
      const trimmed = h.trim();
      const val = /^[0-9a-fA-F]{64}$/.test(trimmed) ? hexToBytes(trimmed) : base64Decode(trimmed);
      return { algorithm: "sha-256", value: val };
    }
    if (h && typeof h === "object" && h.value) {
      const val =
        h.value instanceof Uint8Array
          ? h.value
          : typeof h.value === "string"
            ? /^[0-9a-fA-F]{64}$/.test(h.value.trim())
              ? hexToBytes(h.value.trim())
              : base64Decode(h.value.trim())
            : new Uint8Array(h.value);
      return { algorithm: h.algorithm ?? "sha-256", value: val };
    }
    throw new WspError(ErrorCode.INVALID_FRAME, "invalid serverCertificateHashes entry");
  });
}

function toUint8ArrayChunk(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  throw new WspError(ErrorCode.INVALID_FRAME, "expected binary frame data");
}

function concatBytes(a, b) {
  if (a.byteLength === 0) return b;
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

/**
 * Try reading one `wsp/1` frame from `buffer`. Returns `{ frame, rest }` or `null` if incomplete.
 */
function tryDecodeV1StreamFrame(buffer, limits, macCtx) {
  if (buffer.byteLength < 5) return null;
  if (buffer[0] !== ENVELOPE_MAGIC[0] || buffer[1] !== ENVELOPE_MAGIC[1]) {
    throw new WspError(ErrorCode.INVALID_FRAME, "bad envelope magic in v1 stream");
  }
  if (buffer[2] !== WIRE_VERSION_V1) {
    throw new WspError(
      ErrorCode.UNSUPPORTED_REQUIRED_FEATURE,
      `unsupported wire version ${buffer[2]}`
    );
  }
  const flags = buffer[4];
  if ((flags & V1_RESERVED_FLAGS_MASK) !== 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, "reserved v1 flag bits set");
  }

  let pos = 5;
  const tryVarint = () => {
    for (let idx = 0; pos + idx < buffer.byteLength; idx++) {
      if (idx >= 10) throw new WspError(ErrorCode.INVALID_FRAME, "uleb128 exceeds 10 bytes");
      if ((buffer[pos + idx] & 0x80) === 0) {
        const res = decodeUleb128(buffer, pos);
        pos += res.bytesRead;
        return res.value;
      }
    }
    return null;
  };

  if (tryVarint() === null) return null; // streamOpId
  if (tryVarint() === null) return null; // epochSeq

  if ((flags & FLAG_HAS_EXTENSIONS) !== 0) {
    const extCountBig = tryVarint();
    if (extCountBig === null) return null;
    if (extCountBig > BigInt(limits.maxExtensionsPerFrame)) {
      throw new WspError(ErrorCode.EXTENSION_LIMIT_EXCEEDED, "ext_count exceeds limit");
    }
    const extCount = Number(extCountBig);
    for (let i = 0; i < extCount; i++) {
      if (pos + 2 > buffer.byteLength) return null;
      pos += 2;
      const extLenBig = tryVarint();
      if (extLenBig === null) return null;
      if (extLenBig > BigInt(limits.maxExtensionValueBytes)) {
        throw new WspError(ErrorCode.EXTENSION_LIMIT_EXCEEDED, "ext value exceeds limit");
      }
      const extLen = Number(extLenBig);
      if (pos + extLen > limits.maxFrameBytes) {
        throw new WspError(ErrorCode.FRAME_TOO_LARGE, "frame exceeds max_frame_bytes");
      }
      if (pos + extLen > buffer.byteLength) return null;
      pos += extLen;
    }
  }

  const plenBig = tryVarint();
  if (plenBig === null) return null;
  if (plenBig > BigInt(limits.maxDecodedBytes)) {
    throw new WspError(ErrorCode.PAYLOAD_TOO_LARGE, "payload exceeds max_decoded_bytes");
  }
  const plen = Number(plenBig);
  const macLen = (flags & FLAG_AUTHENTICATED_MAC) !== 0 ? FRAME_MAC_TAG_LEN : 0;
  const total = pos + plen + macLen;
  if (total > limits.maxFrameBytes) {
    throw new WspError(ErrorCode.FRAME_TOO_LARGE, "frame exceeds max_frame_bytes");
  }
  if (total > buffer.byteLength) return null;

  const frame = decodeFrameV1(buffer.subarray(0, total), limits, { macCtx, exactLength: true });
  return { frame, rest: buffer.slice(total) };
}

export class WspBrowserClient {
  /**
   * @param {object} [options]
   * @param {object} [options.limits]
   * @param {typeof WebSocket} [options.WebSocketImpl]
   * @param {typeof WebTransport} [options.WebTransportImpl]
   * @param {typeof fetch} [options.fetchImpl]
   */
  constructor(options = {}) {
    this.limits = normalizeLimits(options.limits);
    this._WebSocketImpl = options.WebSocketImpl ?? globalThis.WebSocket;
    this._WebTransportImpl = options.WebTransportImpl ?? globalThis.WebTransport;
    this._fetchImpl = options.fetchImpl ?? globalThis.fetch?.bind(globalThis);
    this._ws = null;
    this._wt = null;
    this._wtActiveReaders = new Set();
    this._h3 = null;
    this._nextOpId = 2;
    this._pending = new Map();
    this._subscriptions = new Map();
    this._cursors = new Map();
    this._reassemblers = new Map();
    this._codec = null;
    this._c2sMacCtx = null;
    this._s2cMacCtx = null;
    this._token = null;
    this._capabilities = null;
    this.authOk = null;
    this.binding = null;
    this.wireMetrics = { bytesSent: 0, bytesReceived: 0, framesSent: 0, framesReceived: 0 };
  }

  static detectCapabilities(env = globalThis) {
    const webSocketAvailable = typeof env.WebSocket === "function";
    const webTransportAvailable = typeof env.WebTransport === "function";
    const secureContext = typeof env.isSecureContext === "boolean" ? env.isSecureContext : null;
    const webCryptoAvailable = typeof env.crypto?.subtle?.digest === "function";

    return {
      webSocketAvailable,
      webTransportAvailable,
      webTransportNote: webTransportAvailable
        ? "WebTransport constructor present; supports HTTP/3 Extended CONNECT + in-band MsgType::Auth and serverCertificateHashes. Does NOT expose raw QUIC ALPN negotiation or TLS internals to JS."
        : "WebTransport API unavailable in this runtime; use Secure WebSocket (wss-bin / wss-json) or HTTP/3+SSE.",
      nativeQuicWspSupported: false,
      nativeQuicWspNote:
        "Stock browsers do not support raw QUIC ALPN 'wsp/1' or 'wsp-lab/0'; native QUIC requires the Rust client or an experimental Chromium C++ build.",
      secureContext,
      webCryptoAvailable,
      tlsDiagnostics: {
        tlsVersion: "unknown",
        cipherSuite: "unknown",
        keyExchangeGroup: "unknown",
        alpn: "unknown",
        hybridPqObserved: false,
        evidenceSource: "browser_js_unavailable",
        note: "Browser JS cannot inspect or fabricate TLS handshake parameters; server-reported AuthOk.tls is distinct from direct client verification.",
      },
    };
  }

  async probeWebTransport(url, options = {}) {
    const caps = WspBrowserClient.detectCapabilities({
      WebSocket: this._WebSocketImpl,
      WebTransport: this._WebTransportImpl,
      isSecureContext: globalThis.isSecureContext,
      crypto: globalThis.crypto,
    });
    if (!caps.webTransportAvailable) {
      return {
        supported: false,
        connected: false,
        code: ErrorCode.UNSUPPORTED_REQUIRED_FEATURE,
        reason: "WebTransport API is not available in this JavaScript runtime",
        tlsDiagnostics: caps.tlsDiagnostics,
      };
    }
    if (!url) {
      return {
        supported: true,
        connected: false,
        reason: "WebTransport API is present; provide an https:// URL to attempt a session.",
        tlsDiagnostics: caps.tlsDiagnostics,
      };
    }
    if (!String(url).startsWith("https://")) {
      throw new WspError(
        ErrorCode.INVALID_FRAME,
        "WebTransport specification requires an https:// URL"
      );
    }
    let transport = null;
    try {
      const wtOpts = {};
      const hashes = normalizeServerCertificateHashes(options.serverCertificateHashes);
      if (hashes) wtOpts.serverCertificateHashes = hashes;
      transport =
        Object.keys(wtOpts).length > 0
          ? new this._WebTransportImpl(url, wtOpts)
          : new this._WebTransportImpl(url);
      await transport.ready;
      return {
        supported: true,
        connected: true,
        url,
        tlsDiagnostics: caps.tlsDiagnostics,
      };
    } catch (err) {
      return {
        supported: true,
        connected: false,
        url,
        code: ErrorCode.TRANSPORT_UDP_BLOCKED_UNSUPPORTED,
        reason: `WebTransport handshake failed (no silent downgrade performed): ${err?.message ?? String(err)}`,
        tlsDiagnostics: caps.tlsDiagnostics,
      };
    } finally {
      if (transport) {
        try {
          transport.close();
        } catch {
          // ignore close errors during probe
        }
      }
    }
  }

  getCursors() {
    const out = [];
    for (const [resource, cur] of this._cursors.entries()) {
      out.push({ resource, epoch: cur.epoch, since_revision: cur.revision });
    }
    return out;
  }

  _recordCursorFromMessage(msgType, payload) {
    if (!payload || typeof payload !== "object") return;
    if (msgType === MsgTypeV1.Snapshot && payload.resource) {
      this._cursors.set(payload.resource, { epoch: payload.epoch, revision: payload.revision });
    } else if (msgType === MsgTypeV1.Patch && payload.resource) {
      this._cursors.set(payload.resource, { epoch: payload.epoch, revision: payload.end_revision });
    } else if (msgType === MsgTypeV1.Reset && payload.resource) {
      this._cursors.set(payload.resource, {
        epoch: payload.current_epoch,
        revision: payload.current_revision,
      });
    }
  }

  _configureV1Session(authOkPayload) {
    const neg = authOkPayload.negotiated ?? {
      compact_binary_delta: false,
      compression_mode: CompressionMode.NONE,
      stream_isolation: false,
      auth_mac: false,
      fast_resume_pipelining: false,
    };
    this._codec = new CodecStreamState(neg, this.limits);
    if (neg.auth_mac && authOkPayload.frame_mac_key_b64 && authOkPayload.session_id) {
      const key = base64Decode(authOkPayload.frame_mac_key_b64);
      this._c2sMacCtx = {
        key,
        sessionId: authOkPayload.session_id,
        authEpoch: authOkPayload.auth_epoch,
        direction: MacDirection.ClientToServer,
      };
      this._s2cMacCtx = {
        key,
        sessionId: authOkPayload.session_id,
        authEpoch: authOkPayload.auth_epoch,
        direction: MacDirection.ServerToClient,
      };
    } else {
      this._c2sMacCtx = null;
      this._s2cMacCtx = null;
    }
  }

  /**
   * Unified transport selector with explicit no-silent-downgrade guarantee when `allowFallback === false`.
   */
  async connect(config) {
    const {
      url,
      urls = {},
      token,
      transports = ["webtransport", "wss-bin", "wss-json", "h3-sse"],
      allowFallback = false,
      serverCertificateHashes,
      capabilities,
    } = config ?? {};

    if (!Array.isArray(transports) || transports.length === 0) {
      throw new WspError(ErrorCode.INVALID_FRAME, "transports list must be non-empty");
    }

    const attempted = [];
    const errors = [];

    for (const t of transports) {
      attempted.push(t);
      try {
        if (t === "webtransport") {
          const target = urls.webtransport ?? url;
          const res = await this.connectWebTransport(target, token, {
            serverCertificateHashes,
            capabilities,
          });
          return { ...res, attemptedTransports: attempted };
        }
        if (t === "wss-bin") {
          const target = urls.wss ?? urls.wssBin ?? url;
          const res = await this.connectWebSocket(target, token, {
            binary: true,
            capabilities,
          });
          return { ...res, attemptedTransports: attempted };
        }
        if (t === "wss-json") {
          const target = urls.wss ?? urls.wssJson ?? url;
          const res = await this.connectWebSocket(target, token, { binary: false });
          return { ...res, attemptedTransports: attempted };
        }
        if (t === "h3-sse") {
          const target = urls.h3Sse ?? urls.h3 ?? url;
          const res = await this.connectH3Sse(target, token);
          return { ...res, attemptedTransports: attempted };
        }
        throw new WspError(ErrorCode.UNSUPPORTED_REQUIRED_FEATURE, `unknown transport '${t}'`);
      } catch (err) {
        const wspErr =
          err instanceof WspError
            ? err
            : new WspError(ErrorCode.INTERNAL_ERROR, err?.message ?? String(err));
        errors.push({ transport: t, code: wspErr.code, message: wspErr.message });
        if (!allowFallback) {
          throw wspErr;
        }
      }
    }

    const last = errors[errors.length - 1];
    throw new WspError(
      last?.code ?? ErrorCode.INTERNAL_ERROR,
      `All transports failed (${attempted.join(", ")}): ${errors.map((e) => `${e.transport}=${e.code}`).join("; ")}`
    );
  }

  /**
   * Connect to a `wsp/1` WebTransport endpoint using in-band `MsgType::Auth` on the first bidi stream.
   */
  async connectWebTransport(url, token, options = {}) {
    if (typeof this._WebTransportImpl !== "function") {
      throw new WspError(
        ErrorCode.TRANSPORT_UDP_BLOCKED_UNSUPPORTED,
        "WebTransport API is unavailable in this runtime (no silent downgrade performed)"
      );
    }
    if (!url || !String(url).startsWith("https://")) {
      throw new WspError(ErrorCode.INVALID_FRAME, "WebTransport requires an https:// URL");
    }
    if (!token || typeof token !== "string") {
      throw new WspError(ErrorCode.UNAUTHORIZED, "authentication token is required");
    }

    this.close();
    this._token = token;
    const reqCaps = options.capabilities ?? {
      compact_binary_delta: true,
      compression_mode: CompressionMode.DEFLATE_STREAM,
      stream_isolation: true,
      auth_mac: true,
      fast_resume_pipelining: true,
    };
    this._capabilities = reqCaps;

    const wtOpts = {};
    const hashes = normalizeServerCertificateHashes(options.serverCertificateHashes);
    if (hashes) wtOpts.serverCertificateHashes = hashes;

    let wt;
    try {
      wt =
        Object.keys(wtOpts).length > 0
          ? new this._WebTransportImpl(url, wtOpts)
          : new this._WebTransportImpl(url);
      await wt.ready;
    } catch (err) {
      throw new WspError(
        ErrorCode.TRANSPORT_UDP_BLOCKED_UNSUPPORTED,
        `WebTransport handshake failed (no silent downgrade performed): ${err?.message ?? String(err)}`
      );
    }

    this._wt = wt;
    this.binding = "webtransport";

    // Pre-auth CodecStreamState: Auth & AuthOk are ALWAYS uncompressed (FLAG_COMPRESSED = 0).
    const authCodec = new CodecStreamState(
      { compact_binary_delta: false, compression_mode: CompressionMode.NONE },
      this.limits
    );

    const authStream = await wt.createBidirectionalStream();
    const authWriter = authStream.writable.getWriter();
    const authReader = authStream.readable.getReader();

    const authBytes = authCodec.encodeMessage(MsgTypeV1.Auth, 1n, {
      token,
      capabilities: reqCaps,
    });
    this.wireMetrics.bytesSent += authBytes.byteLength;
    this.wireMetrics.framesSent += 1;
    await authWriter.write(authBytes);
    await authWriter.close().catch(() => {});

    // Read AuthOk response on the initial bidi stream (always uncompressed)
    let authBuf = new Uint8Array(0);
    let authFrame = null;
    try {
      while (!authFrame) {
        const { done, value } = await authReader.read();
        if (done) {
          throw new WspError(ErrorCode.UNAUTHORIZED, "WebTransport auth stream closed before AuthOk");
        }
        authBuf = concatBytes(authBuf, toUint8ArrayChunk(value));
        const parsed = tryDecodeV1StreamFrame(authBuf, this.limits, null);
        if (parsed) {
          this.wireMetrics.bytesReceived += authBuf.byteLength - parsed.rest.byteLength;
          this.wireMetrics.framesReceived += 1;
          authBuf = parsed.rest;
          authFrame = parsed.frame;
        }
      }
    } finally {
      await authReader.cancel().catch(() => {});
    }

    const authPayload = authCodec.decodeMessage(authFrame);
    if (authFrame.msgType === MsgTypeV1.Error) {
      this.close();
      throw new WspError(
        authPayload?.code ?? ErrorCode.UNAUTHORIZED,
        authPayload?.message ?? "authentication failed"
      );
    }
    if (authFrame.msgType !== MsgTypeV1.AuthOk) {
      this.close();
      throw new WspError(
        ErrorCode.INVALID_FRAME,
        `unexpected WebTransport auth response ${authFrame.msgTypeName}`
      );
    }

    this._configureV1Session(authPayload);

    this.authOk = {
      ...authPayload,
      browserVerifiedTls: false,
      tlsEvidenceBoundary:
        "Server-reported TLS diagnostics from AuthOk; browser JS cannot independently verify peer TLS parameters.",
    };

    if (wt.incomingUnidirectionalStreams) {
      this._acceptWtUniStreams(wt.incomingUnidirectionalStreams);
    }

    wt.closed
      ?.then(() => this._handleTransportClose("WebTransport closed"))
      .catch((err) => this._handleTransportClose(err?.message ?? "WebTransport closed"));

    return this.authOk;
  }

  async _acceptWtUniStreams(readable) {
    try {
      const reader = readable.getReader();
      this._wtActiveReaders.add(reader);
      try {
        for (;;) {
          const { done, value: uniReadable } = await reader.read();
          if (done) break;
          const streamCodec = new CodecStreamState(this._codec.flags, this.limits);
          const uniReader = uniReadable.getReader();
          this._wtActiveReaders.add(uniReader);
          void this._pumpWtReadable(uniReader, new Uint8Array(0), streamCodec, null);
        }
      } finally {
        this._wtActiveReaders.delete(reader);
      }
    } catch {
      // Transport closed
    }
  }

  async _pumpWtReadable(reader, initialBuf, streamCodec, subOpId = null) {
    let buf = initialBuf;
    this._wtActiveReaders.add(reader);
    try {
      for (;;) {
        let parsed = tryDecodeV1StreamFrame(buf, this.limits, this._s2cMacCtx);
        while (parsed) {
          this.wireMetrics.bytesReceived += buf.byteLength - parsed.rest.byteLength;
          this.wireMetrics.framesReceived += 1;
          buf = parsed.rest;
          this._dispatchV1Frame(parsed.frame, streamCodec);
          parsed = tryDecodeV1StreamFrame(buf, this.limits, this._s2cMacCtx);
        }
        const { done, value } = await reader.read();
        if (done) break;
        buf = concatBytes(buf, toUint8ArrayChunk(value));
      }
      if (subOpId !== null) {
        const sub = this._subscriptions.get(subOpId);
        if (sub) {
          this._subscriptions.delete(subOpId);
          this._reassemblers.delete(subOpId);
          sub.onClose?.();
        }
      }
    } catch (err) {
      const wspErr =
        err instanceof WspError
          ? err
          : new WspError(ErrorCode.INVALID_FRAME, err?.message ?? String(err));
      if (subOpId !== null) {
        const sub = this._subscriptions.get(subOpId);
        if (sub) {
          this._subscriptions.delete(subOpId);
          this._reassemblers.delete(subOpId);
          sub.onError?.(wspErr);
        }
      } else {
        for (const [, sub] of this._subscriptions) {
          sub.onError?.(wspErr);
        }
      }
    } finally {
      this._wtActiveReaders.delete(reader);
    }
  }

  async _openWtBidiStreamAndSend(opId, msgType, payload, extensions = [], finishWrite = true) {
    if (!this._wt || this.binding !== "webtransport") {
      throw new WspError(ErrorCode.INTERNAL_ERROR, "WebTransport is not open");
    }
    const streamCodec = new CodecStreamState(this._codec.flags, this.limits);
    const bytes = streamCodec.encodeMessage(
      msgType,
      BigInt(opId),
      payload,
      extensions,
      this._c2sMacCtx
    );
    const bidi = await this._wt.createBidirectionalStream();
    const writer = bidi.writable.getWriter();
    this.wireMetrics.bytesSent += bytes.byteLength;
    this.wireMetrics.framesSent += 1;
    await writer.write(bytes);
    if (finishWrite) {
      await writer.close().catch(() => {});
    } else {
      writer.releaseLock();
    }
    return { bidi, streamCodec };
  }

  async _sendWtRpc(opId, msgType, payload, extensions = [], streaming = false) {
    const { bidi, streamCodec } = await this._openWtBidiStreamAndSend(
      opId,
      msgType,
      payload,
      extensions,
      true
    );
    const reader = bidi.readable.getReader();
    this._wtActiveReaders.add(reader);
    let buf = new Uint8Array(0);
    const events = [];
    let closedEarlyResolve;
    const cancelToken = new Promise((resolve) => {
      closedEarlyResolve = resolve;
    });
    this._pending.set(opId, {
      resolve: () => {},
      reject: (err) => closedEarlyResolve(err),
      streaming,
      events: [],
    });

    try {
      for (;;) {
        let parsed = tryDecodeV1StreamFrame(buf, this.limits, this._s2cMacCtx);
        while (parsed) {
          this.wireMetrics.bytesReceived += buf.byteLength - parsed.rest.byteLength;
          this.wireMetrics.framesReceived += 1;
          buf = parsed.rest;
          const frame = parsed.frame;
          const decoded = streamCodec.decodeMessage(frame);
          const env = {
            v: WIRE_VERSION_V1,
            type: frame.msgTypeName,
            msgType: frame.msgType,
            op_id: Number(frame.streamOpId),
            streamOpId: frame.streamOpId,
            epochSeq: frame.epochSeq,
            flags: frame.flags,
            extensions: frame.extensions,
            skippedOptionalExtensions: frame.skippedOptionalExtensions,
            payload: decoded,
          };
          if (!streaming) {
            return env;
          }
          if (frame.msgType === MsgTypeV1.Error) {
            throw new WspError(decoded?.code ?? ErrorCode.INVALID_FRAME, decoded?.message ?? "error");
          }
          events.push(decoded);
          if (decoded?.kind === "done" || decoded?.kind === "cancelled") {
            return events;
          }
          parsed = tryDecodeV1StreamFrame(buf, this.limits, this._s2cMacCtx);
        }
        const readRes = await Promise.race([
          reader.read(),
          cancelToken.then((err) => {
            throw err;
          }),
        ]);
        if (readRes.done) {
          if (streaming) return events;
          throw new WspError(ErrorCode.INVALID_FRAME, "WebTransport RPC stream closed before reply");
        }
        buf = concatBytes(buf, toUint8ArrayChunk(readRes.value));
      }
    } finally {
      this._pending.delete(opId);
      this._wtActiveReaders.delete(reader);
      await reader.cancel().catch(() => {});
    }
  }

  /**
   * Connect to a WSP WebSocket endpoint (`wss-bin` via `wsp.v1.bin` or `wss-json` via `wsp.v0.json`).
   */
  async connectWebSocket(url, token, options = {}) {
    if (typeof this._WebSocketImpl !== "function") {
      throw new WspError(
        ErrorCode.UNSUPPORTED_REQUIRED_FEATURE,
        "WebSocket API is unavailable in this runtime"
      );
    }
    if (!token || typeof token !== "string") {
      throw new WspError(ErrorCode.UNAUTHORIZED, "authentication token is required");
    }

    this.close();
    this._token = token;
    const binaryMode = options.binary === true;
    const protocols = options.protocols ?? (binaryMode ? [WS_SUBPROTOCOL_V1_BIN, WS_SUBPROTOCOL_V0_JSON] : undefined);

    const ws = protocols ? new this._WebSocketImpl(url, protocols) : new this._WebSocketImpl(url);
    if (binaryMode) {
      ws.binaryType = "arraybuffer";
    }
    this._ws = ws;
    this.binding = binaryMode ? "wss-bin" : "wss-json";

    try {
      await new Promise((resolve, reject) => {
        const onOpen = () => {
          cleanup();
          resolve();
        };
        const onError = (ev) => {
          cleanup();
          reject(
            new WspError(
              ErrorCode.INTERNAL_ERROR,
              `WebSocket connection failed: ${ev?.message ?? "network/TLS error"}`
            )
          );
        };
        const onClose = (ev) => {
          cleanup();
          reject(
            new WspError(
              ErrorCode.INTERNAL_ERROR,
              `WebSocket closed before open (code=${ev?.code ?? "unknown"})`
            )
          );
        };
        const cleanup = () => {
          ws.removeEventListener("open", onOpen);
          ws.removeEventListener("error", onError);
          ws.removeEventListener("close", onClose);
        };
        ws.addEventListener("open", onOpen);
        ws.addEventListener("error", onError);
        ws.addEventListener("close", onClose);
      });
    } catch (err) {
      this.close();
      throw err;
    }

    ws.addEventListener("message", (event) => {
      if (this.binding === "wss-bin" && typeof event.data !== "string") {
        this._handleWsBinaryMessage(toUint8ArrayChunk(event.data));
      } else if (typeof event.data === "string") {
        this._handleWsMessage(event.data);
      }
    });
    ws.addEventListener("close", () => {
      this._handleTransportClose("WebSocket closed");
    });

    if (binaryMode) {
      const reqCaps = options.capabilities ?? {
        compact_binary_delta: true,
        compression_mode: CompressionMode.DEFLATE_STREAM,
        stream_isolation: true,
        auth_mac: true,
        fast_resume_pipelining: true,
      };
      this._capabilities = reqCaps;
      const authCodec = new CodecStreamState(
        { compact_binary_delta: false, compression_mode: CompressionMode.NONE },
        this.limits
      );
      this._codec = authCodec;
      const authBytes = authCodec.encodeMessage(MsgTypeV1.Auth, 1n, {
        token,
        capabilities: reqCaps,
      });
      const authFrame = await new Promise((resolve, reject) => {
        this._pending.set(1, { resolve, reject, streaming: false, events: [] });
        this.wireMetrics.bytesSent += authBytes.byteLength;
        this.wireMetrics.framesSent += 1;
        ws.send(authBytes);
      });
      if (authFrame.msgType === MsgTypeV1.Error) {
        this.close();
        throw new WspError(
          authFrame.payload?.code ?? ErrorCode.UNAUTHORIZED,
          authFrame.payload?.message ?? "authentication failed"
        );
      }
      if (authFrame.msgType !== MsgTypeV1.AuthOk) {
        this.close();
        throw new WspError(ErrorCode.INVALID_FRAME, `unexpected auth response ${authFrame.msgTypeName}`);
      }
      this._configureV1Session(authFrame.payload);
      this._codec.sendSeq = authCodec.sendSeq;
      this._codec.expectedRecvSeq = authCodec.expectedRecvSeq;

      this.authOk = {
        ...authFrame.payload,
        browserVerifiedTls: false,
        tlsEvidenceBoundary:
          "Server-reported TLS diagnostics from AuthOk; browser JS cannot independently verify peer TLS parameters.",
      };
      return this.authOk;
    }

    const authResp = await this._sendRpcWithOpId(1, MsgType.Auth, { token });
    if (authResp.msgType === MsgType.Error) {
      this.close();
      throw new WspError(
        authResp.payload?.code ?? ErrorCode.UNAUTHORIZED,
        authResp.payload?.message ?? "authentication failed"
      );
    }
    if (authResp.msgType !== MsgType.AuthOk) {
      this.close();
      throw new WspError(ErrorCode.INVALID_FRAME, `unexpected auth response ${authResp.type}`);
    }

    this.authOk = {
      ...authResp.payload,
      browserVerifiedTls: false,
      tlsEvidenceBoundary:
        "Server-reported TLS diagnostics from AuthOk; browser JS cannot independently verify peer TLS parameters.",
    };
    return this.authOk;
  }

  /**
   * Connect to HTTP/3+SSE endpoints (`/v1/auth`, `/v1/stream`, `/v1/actions`, `/v1/ai/*`).
   */
  async connectH3Sse(baseUrl, token) {
    if (typeof this._fetchImpl !== "function") {
      throw new WspError(ErrorCode.UNSUPPORTED_REQUIRED_FEATURE, "fetch API unavailable");
    }
    if (!token || typeof token !== "string") {
      throw new WspError(ErrorCode.UNAUTHORIZED, "authentication token is required");
    }
    this.close();
    const rawBase = String(baseUrl);
    let baseEnd = rawBase.length;
    while (baseEnd > 0 && rawBase.charCodeAt(baseEnd - 1) === 47) {
      baseEnd -= 1;
    }
    const cleanBase = rawBase.slice(0, baseEnd);
    const resp = await this._fetchImpl(`${cleanBase}/v1/auth`, {
      method: "GET",
      headers: { authorization: `Bearer ${token}` },
    });
    const text = await resp.text();
    const payload = parseBoundedJson(textEncoder.encode(text), this.limits);
    if (!resp.ok) {
      throw new WspError(payload?.code ?? ErrorCode.UNAUTHORIZED, payload?.message ?? `HTTP ${resp.status}`);
    }
    this._h3 = { baseUrl: cleanBase, token, controllers: new Set() };
    this._token = token;
    this.binding = "h3-sse";
    this.authOk = {
      ...payload,
      browserVerifiedTls: false,
      tlsEvidenceBoundary:
        "Server-reported TLS diagnostics from /v1/auth; browser JS cannot independently verify peer TLS parameters.",
    };
    return this.authOk;
  }

  _handleTransportClose(reason) {
    for (const [, pending] of this._pending) {
      pending.reject(new WspError(ErrorCode.INTERNAL_ERROR, reason));
    }
    this._pending.clear();
    for (const [, sub] of this._subscriptions) {
      sub.onClose?.();
    }
    this._subscriptions.clear();
  }

  _handleWsBinaryMessage(bytes) {
    this.wireMetrics.bytesReceived += bytes.byteLength;
    this.wireMetrics.framesReceived += 1;
    let frame;
    try {
      frame = decodeFrameV1(bytes, this.limits, { macCtx: this._s2cMacCtx, exactLength: true });
    } catch (err) {
      for (const [, sub] of this._subscriptions) {
        sub.onError?.(err);
      }
      return;
    }
    this._dispatchV1Frame(frame, this._codec);
  }

  _dispatchV1Frame(frame, streamCodec) {
    let payload;
    try {
      payload = streamCodec.decodeMessage(frame);
    } catch (err) {
      for (const [, sub] of this._subscriptions) {
        sub.onError?.(err);
      }
      return;
    }

    const opIdNum = Number(frame.streamOpId);
    const env = {
      v: WIRE_VERSION_V1,
      type: frame.msgTypeName,
      msgType: frame.msgType,
      op_id: opIdNum,
      streamOpId: frame.streamOpId,
      epochSeq: frame.epochSeq,
      flags: frame.flags,
      extensions: frame.extensions,
      skippedOptionalExtensions: frame.skippedOptionalExtensions,
      payload,
    };

    const pending = this._pending.get(opIdNum);
    if (pending) {
      if (pending.streaming) {
        pending.events.push(env);
        const kind = payload?.kind;
        if (frame.msgType === MsgTypeV1.Error || kind === "done" || kind === "cancelled") {
          this._pending.delete(opIdNum);
          if (frame.msgType === MsgTypeV1.Error) {
            pending.reject(new WspError(payload?.code ?? ErrorCode.INVALID_FRAME, payload?.message ?? "error"));
          } else {
            pending.resolve(pending.events.map((e) => e.payload));
          }
        }
      } else {
        this._pending.delete(opIdNum);
        pending.resolve(env);
      }
      return;
    }

    const sub = this._subscriptions.get(opIdNum);
    if (!sub) return;

    // Causal SnapshotChunk reassembly & early Patch buffering for Opt C
    if (frame.msgType === MsgTypeV1.SnapshotChunk) {
      let reasm = this._reassemblers.get(opIdNum);
      if (!reasm) {
        reasm = new SnapshotReassembler();
        this._reassemblers.set(opIdNum, reasm);
      }
      const completed = reasm.pushChunk(payload);
      if (completed) {
        this._recordCursorFromMessage(MsgTypeV1.Snapshot, completed.snapshot);
        sub.onEvent({
          ...env,
          type: "Snapshot",
          msgType: MsgTypeV1.Snapshot,
          payload: completed.snapshot,
        });
        for (const readyPatch of completed.readyPatches) {
          this._recordCursorFromMessage(MsgTypeV1.Patch, readyPatch);
          sub.onEvent({
            ...env,
            type: "Patch",
            msgType: MsgTypeV1.Patch,
            payload: readyPatch,
          });
        }
      }
      return;
    }

    if (frame.msgType === MsgTypeV1.Reset) {
      this._reassemblers.get(opIdNum)?.reset();
    }

    if (frame.msgType === MsgTypeV1.Patch) {
      const reasm = this._reassemblers.get(opIdNum);
      if (reasm && reasm.isAssembling()) {
        reasm.pushPatch(payload);
        return;
      }
    }

    this._recordCursorFromMessage(frame.msgType, payload);
    sub.onEvent(env);
  }

  _handleWsMessage(rawData) {
    if (typeof rawData !== "string") {
      return;
    }
    this.wireMetrics.bytesReceived += textEncoder.encode(rawData).byteLength;
    this.wireMetrics.framesReceived += 1;
    let env;
    try {
      env = decodeWsEnvelope(rawData, this.limits);
    } catch (err) {
      for (const [, sub] of this._subscriptions) {
        sub.onError?.(err);
      }
      return;
    }

    const pending = this._pending.get(env.op_id);
    if (pending) {
      if (pending.streaming) {
        pending.events.push(env);
        const kind = env.payload?.kind;
        if (env.msgType === MsgType.Error || kind === "done" || kind === "cancelled") {
          this._pending.delete(env.op_id);
          if (env.msgType === MsgType.Error) {
            pending.reject(new WspError(env.payload?.code ?? ErrorCode.INVALID_FRAME, env.payload?.message ?? "error"));
          } else {
            pending.resolve(pending.events.map((e) => e.payload));
          }
        }
      } else {
        this._pending.delete(env.op_id);
        pending.resolve(env);
      }
      return;
    }

    const sub = this._subscriptions.get(env.op_id);
    if (sub) {
      this._recordCursorFromMessage(env.msgType, env.payload);
      sub.onEvent(env);
    }
  }

  async _sendV1Frame(opId, msgType, payload, extensions = [], expectReply = false, streaming = false) {
    if (this.binding === "webtransport") {
      if (expectReply) {
        return this._sendWtRpc(opId, msgType, payload, extensions, streaming);
      }
      await this._openWtBidiStreamAndSend(opId, msgType, payload, extensions, true);
      return null;
    }
    const bytes = this._codec.encodeMessage(
      msgType,
      BigInt(opId),
      payload,
      extensions,
      this._c2sMacCtx
    );
    const sendPromise = expectReply
      ? new Promise((resolve, reject) => {
          this._pending.set(opId, { resolve, reject, streaming, events: [] });
        })
      : null;

    this.wireMetrics.bytesSent += bytes.byteLength;
    this.wireMetrics.framesSent += 1;

    if (this.binding === "wss-bin") {
      if (!this._ws || this._ws.readyState !== 1) {
        throw new WspError(ErrorCode.INTERNAL_ERROR, "WebSocket is not open");
      }
      this._ws.send(bytes);
    } else {
      throw new WspError(ErrorCode.INTERNAL_ERROR, "v1 transport is not connected");
    }

    return sendPromise;
  }

  _sendRpcWithOpId(opId, msgType, payload, extensions = [], streaming = false) {
    if (this.binding === "wss-bin" || this.binding === "webtransport") {
      return this._sendV1Frame(opId, msgType, payload, extensions, true, streaming);
    }
    if (!this._ws || this._ws.readyState !== 1) {
      return Promise.reject(new WspError(ErrorCode.INTERNAL_ERROR, "WebSocket is not open"));
    }
    const text = encodeWsEnvelope(
      { v: WIRE_VERSION, type: MSG_TYPE_NAMES[msgType], op_id: opId, extensions, payload },
      this.limits
    );
    this.wireMetrics.bytesSent += textEncoder.encode(text).byteLength;
    this.wireMetrics.framesSent += 1;
    return new Promise((resolve, reject) => {
      this._pending.set(opId, { resolve, reject, streaming, events: [] });
      this._ws.send(text);
    });
  }

  _allocOpId() {
    const id = this._nextOpId;
    this._nextOpId += 1;
    return id;
  }

  subscribe(req, handlers, extensions = []) {
    if (this.binding === "h3-sse" && this._h3) {
      return this._subscribeH3Sse(req, handlers);
    }
    const opId = this._allocOpId();
    const subEntry = {
      onEvent: handlers.onEvent ?? (() => {}),
      onError: handlers.onError ?? (() => {}),
      onClose: handlers.onClose ?? (() => {}),
      cancelStream: null,
    };
    this._subscriptions.set(opId, subEntry);

    const subPayload = {
      resource: req.resource,
      ...(req.since_revision !== undefined ? { since_revision: req.since_revision } : {}),
      ...(req.epoch !== undefined ? { epoch: req.epoch } : {}),
    };

    if (this.binding === "webtransport") {
      let abortedBeforeOpen = false;
      subEntry.cancelStream = () => {
        abortedBeforeOpen = true;
      };
      void (async () => {
        try {
          const { bidi, streamCodec } = await this._openWtBidiStreamAndSend(
            opId,
            MsgTypeV1.Subscribe,
            subPayload,
            extensions,
            true
          );
          if (abortedBeforeOpen) {
            await bidi.readable.cancel().catch(() => {});
            return;
          }
          const reader = bidi.readable.getReader();
          subEntry.cancelStream = () => {
            void reader.cancel().catch(() => {});
          };
          await this._pumpWtReadable(reader, new Uint8Array(0), streamCodec, opId);
        } catch (err) {
          const sub = this._subscriptions.get(opId);
          if (sub) {
            this._subscriptions.delete(opId);
            this._reassemblers.delete(opId);
            sub.onError?.(err);
          }
        }
      })();
    } else if (this.binding === "wss-bin") {
      void this._sendV1Frame(opId, MsgTypeV1.Subscribe, subPayload, extensions, false).catch((err) => {
        handlers.onError?.(err);
      });
    } else {
      if (!this._ws || this._ws.readyState !== 1) {
        this._subscriptions.delete(opId);
        throw new WspError(ErrorCode.INTERNAL_ERROR, "WebSocket is not open");
      }
      const jsonSubPayload = {
        resource: req.resource,
        ...(req.since_revision !== undefined
          ? {
              since_revision:
                typeof req.since_revision === "bigint"
                  ? (() => {
                      if (
                        req.since_revision < 0n ||
                        req.since_revision > BigInt(Number.MAX_SAFE_INTEGER)
                      ) {
                        throw new WspError(
                          ErrorCode.INVALID_FRAME,
                          "since_revision out of JSON safe integer range"
                        );
                      }
                      return Number(req.since_revision);
                    })()
                  : req.since_revision,
            }
          : {}),
        ...(req.epoch !== undefined ? { epoch: req.epoch } : {}),
      };
      const text = encodeWsEnvelope(
        {
          v: WIRE_VERSION,
          type: "Subscribe",
          op_id: opId,
          extensions,
          payload: jsonSubPayload,
        },
        this.limits
      );
      this.wireMetrics.bytesSent += textEncoder.encode(text).byteLength;
      this.wireMetrics.framesSent += 1;
      this._ws.send(text);
    }

    return {
      opId,
      unsubscribe: () => {
        this._subscriptions.delete(opId);
        this._reassemblers.delete(opId);
        if (this.binding === "webtransport") {
          subEntry.cancelStream?.();
        } else if (this.binding === "wss-bin") {
          void this._sendV1Frame(opId, MsgTypeV1.Unsubscribe, { resource: req.resource }, [], false).catch(() => {});
        } else if (this._ws && this._ws.readyState === 1) {
          const unsub = encodeWsEnvelope(
            { v: WIRE_VERSION, type: "Unsubscribe", op_id: opId, payload: {} },
            this.limits
          );
          this._ws.send(unsub);
        }
      },
    };
  }

  _subscribeH3Sse(req, handlers) {
    const opId = this._allocOpId();
    const ac = new AbortController();
    this._h3.controllers.add(ac);
    const params = new URLSearchParams({ resource: req.resource });
    if (req.since_revision !== undefined) params.set("since_revision", String(req.since_revision));
    if (req.epoch !== undefined) params.set("epoch", req.epoch);

    void (async () => {
      try {
        const resp = await this._fetchImpl(`${this._h3.baseUrl}/v1/stream?${params.toString()}`, {
          method: "GET",
          headers: { authorization: `Bearer ${this._h3.token}` },
          signal: ac.signal,
        });
        if (!resp.ok || !resp.body) {
          throw new WspError(ErrorCode.UNAUTHORIZED, `h3-sse stream failed (${resp.status})`);
        }
        const reader = resp.body.getReader();
        let buf = "";
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += textDecoderStrict.decode(value, { stream: true });
          let idx;
          while ((idx = buf.indexOf("\n\n")) !== -1) {
            const rawBlock = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            let eventName = "";
            let dataStr = "";
            for (const line of rawBlock.split(/\r?\n/)) {
              if (line.startsWith("event: ")) eventName = line.slice(7).trim();
              else if (line.startsWith("data: ")) dataStr += line.slice(6);
            }
            if (!dataStr) continue;
            const parsed = parseBoundedJson(textEncoder.encode(dataStr), this.limits);
            const map = { snapshot: MsgType.Snapshot, patch: MsgType.Patch, reset: MsgType.Reset, error: MsgType.Error };
            const msgType = map[eventName];
            if (msgType) {
              this._recordCursorFromMessage(msgType, parsed);
              handlers.onEvent?.({
                v: WIRE_VERSION,
                type: MSG_TYPE_NAMES[msgType],
                msgType,
                op_id: opId,
                payload: parsed,
              });
            }
          }
        }
        handlers.onClose?.();
      } catch (err) {
        if (!ac.signal.aborted) {
          handlers.onError?.(err);
        }
      } finally {
        this._h3?.controllers.delete(ac);
      }
    })();

    return {
      opId,
      unsubscribe: () => {
        ac.abort();
        this._h3?.controllers.delete(ac);
      },
    };
  }

  /**
   * Send a `SessionResume` frame carrying tracked cursors (for `wsp/1` fast reconnect).
   */
  async resumeSession(handlersMap = {}, options = {}) {
    if (this.binding !== "wss-bin" && this.binding !== "webtransport") {
      throw new WspError(ErrorCode.UNSUPPORTED_REQUIRED_FEATURE, "SessionResume requires wsp/1 transport");
    }
    if (!this.authOk?.session_id || !this.authOk?.resume_token) {
      throw new WspError(ErrorCode.UNAUTHORIZED, "no active session_id/resume_token to resume");
    }
    const opId = this._allocOpId();
    const cursors = options.cursors ?? this.getCursors();
    const routeByResource = (method, arg) => {
      const res = arg?.payload?.resource;
      if (res && handlersMap[res]?.[method]) {
        handlersMap[res][method](arg);
      } else if (handlersMap[method]) {
        handlersMap[method](arg);
      } else if (method === "onError" || method === "onClose") {
        for (const h of Object.values(handlersMap)) {
          h?.[method]?.(arg);
        }
      }
    };
    const subEntry = {
      onEvent: (env) => routeByResource("onEvent", env),
      onError: (err) => routeByResource("onError", err),
      onClose: () => routeByResource("onClose"),
      cancelStream: null,
    };
    this._subscriptions.set(opId, subEntry);
    const resumePayload = {
      session_id: this.authOk.session_id,
      auth_epoch: this.authOk.auth_epoch,
      resume_token: this.authOk.resume_token,
      token: options.token ?? null,
      cursors,
    };
    if (this.binding === "webtransport") {
      const { bidi, streamCodec } = await this._openWtBidiStreamAndSend(
        opId,
        MsgTypeV1.SessionResume,
        resumePayload,
        [],
        true
      );
      const reader = bidi.readable.getReader();
      subEntry.cancelStream = () => {
        void reader.cancel().catch(() => {});
      };
      void this._pumpWtReadable(reader, new Uint8Array(0), streamCodec, opId);
    } else {
      await this._sendV1Frame(opId, MsgTypeV1.SessionResume, resumePayload, [], false);
    }
    return { opId, cursors };
  }

  async sendHeartbeat(seq = 1, cursorDigest = null) {
    if (this.binding !== "wss-bin" && this.binding !== "webtransport") {
      throw new WspError(ErrorCode.UNSUPPORTED_REQUIRED_FEATURE, "Heartbeat requires wsp/1 transport");
    }
    const opId = this._allocOpId();
    const resp = await this._sendV1Frame(
      opId,
      MsgTypeV1.Heartbeat,
      { seq, sent_ms: Date.now(), is_pong: false, cursor_digest: cursorDigest },
      [],
      true
    );
    if (resp.msgType === MsgTypeV1.Error) {
      throw new WspError(resp.payload?.code ?? ErrorCode.INTERNAL_ERROR, resp.payload?.message ?? "heartbeat failed");
    }
    return resp.payload;
  }

  async sendCursorAck(resource, epoch, revision) {
    if (this.binding !== "wss-bin" && this.binding !== "webtransport") {
      return;
    }
    const opId = this._allocOpId();
    if (this.binding === "webtransport" && typeof this._wt?.createUnidirectionalStream === "function") {
      const streamCodec = new CodecStreamState(this._codec.flags, this.limits);
      const bytes = streamCodec.encodeMessage(
        MsgTypeV1.CursorAck,
        BigInt(opId),
        { resource, epoch, revision },
        [],
        this._c2sMacCtx
      );
      const uni = await this._wt.createUnidirectionalStream();
      const writer = uni.getWriter();
      this.wireMetrics.bytesSent += bytes.byteLength;
      this.wireMetrics.framesSent += 1;
      await writer.write(bytes);
      await writer.close().catch(() => {});
      return;
    }
    await this._sendV1Frame(opId, MsgTypeV1.CursorAck, { resource, epoch, revision }, [], false);
  }

  async invokeAction(req, extensions = []) {
    if (this.binding === "h3-sse" && this._h3) {
      const resp = await this._fetchImpl(`${this._h3.baseUrl}/v1/actions`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${this._h3.token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify(req),
      });
      const data = parseBoundedJson(textEncoder.encode(await resp.text()), this.limits);
      if (!resp.ok) throw new WspError(data?.code ?? ErrorCode.INTERNAL_ERROR, data?.message ?? "invoke failed");
      return data;
    }
    const resp = await this._sendRpcWithOpId(this._allocOpId(), MsgType.Invoke, req, extensions);
    if (resp.msgType === MsgType.Error) {
      throw new WspError(resp.payload?.code ?? ErrorCode.INTERNAL_ERROR, resp.payload?.message ?? "invoke failed");
    }
    if (resp.payload?.kind === "record") {
      const { kind: _k, ...rest } = resp.payload;
      return rest;
    }
    return resp.payload;
  }

  async queryActionStatus(operationId) {
    if (this.binding === "h3-sse" && this._h3) {
      const resp = await this._fetchImpl(
        `${this._h3.baseUrl}/v1/actions/${encodeURIComponent(operationId)}`,
        {
          method: "GET",
          headers: { authorization: `Bearer ${this._h3.token}` },
        }
      );
      const data = parseBoundedJson(textEncoder.encode(await resp.text()), this.limits);
      if (!resp.ok) throw new WspError(data?.code ?? ErrorCode.NOT_FOUND, data?.message ?? "status failed");
      return data;
    }
    const resp = await this._sendRpcWithOpId(this._allocOpId(), MsgType.ActionStatus, {
      operation_id: operationId,
    });
    if (resp.msgType === MsgType.Error) {
      throw new WspError(resp.payload?.code ?? ErrorCode.INTERNAL_ERROR, resp.payload?.message ?? "status failed");
    }
    if (resp.payload?.kind === "record") {
      const { kind: _k, ...rest } = resp.payload;
      return rest;
    }
    return resp.payload;
  }

  async aiContextOp(req) {
    if (this.binding === "h3-sse" && this._h3) {
      const resp = await this._fetchImpl(`${this._h3.baseUrl}/v1/ai/context`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${this._h3.token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify(req),
      });
      const data = parseBoundedJson(textEncoder.encode(await resp.text()), this.limits);
      if (!resp.ok) throw new WspError(data?.code ?? ErrorCode.INTERNAL_ERROR, data?.message ?? "ai context failed");
      return data;
    }
    const resp = await this._sendRpcWithOpId(this._allocOpId(), MsgType.AiContextOp, req);
    if (resp.msgType === MsgType.Error) {
      throw new WspError(resp.payload?.code ?? ErrorCode.INTERNAL_ERROR, resp.payload?.message ?? "ai context failed");
    }
    return resp.payload;
  }

  async aiInvoke(req) {
    if (this.binding === "h3-sse" && this._h3) {
      const resp = await this._fetchImpl(`${this._h3.baseUrl}/v1/ai/invocations`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${this._h3.token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify(req),
      });
      if (!resp.ok) {
        const data = parseBoundedJson(textEncoder.encode(await resp.text()), this.limits);
        throw new WspError(data?.code ?? ErrorCode.INTERNAL_ERROR, data?.message ?? "ai invoke failed");
      }
      const events = [];
      if (resp.body) {
        const reader = resp.body.getReader();
        let buf = "";
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          buf += textDecoderStrict.decode(value, { stream: true });
          let idx;
          while ((idx = buf.indexOf("\n\n")) !== -1) {
            const block = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            let dataStr = "";
            for (const line of block.split(/\r?\n/)) {
              if (line.startsWith("data: ")) dataStr += line.slice(6);
            }
            if (dataStr) {
              events.push(parseBoundedJson(textEncoder.encode(dataStr), this.limits));
            }
          }
        }
      }
      return events;
    }
    return this._sendRpcWithOpId(this._allocOpId(), MsgType.AiInvoke, req, [], true);
  }

  async aiCancel(invocationId) {
    if (this.binding === "h3-sse" && this._h3) {
      const resp = await this._fetchImpl(`${this._h3.baseUrl}/v1/ai/cancel`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${this._h3.token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ invocation_id: invocationId }),
      });
      const data = parseBoundedJson(textEncoder.encode(await resp.text()), this.limits);
      if (!resp.ok) throw new WspError(data?.code ?? ErrorCode.INTERNAL_ERROR, data?.message ?? "ai cancel failed");
      return data;
    }
    return this._sendRpcWithOpId(
      this._allocOpId(),
      MsgType.AiCancel,
      { invocation_id: invocationId },
      [],
      true
    );
  }

  close() {
    for (const [, pending] of this._pending) {
      pending.reject(new WspError(ErrorCode.INTERNAL_ERROR, "Client closed"));
    }
    this._pending.clear();
    for (const reader of this._wtActiveReaders) {
      try {
        void reader.cancel().catch(() => {});
      } catch {
        // ignore cancel errors
      }
    }
    this._wtActiveReaders.clear();
    if (this._ws) {
      try {
        this._ws.close();
      } catch {
        // ignore close errors
      }
      this._ws = null;
    }
    if (this._wt) {
      try {
        this._wt.close();
      } catch {
        // ignore close errors
      }
      this._wt = null;
    }
    if (this._h3) {
      for (const ac of this._h3.controllers) {
        ac.abort();
      }
      this._h3 = null;
    }
    this._subscriptions.clear();
    this._reassemblers.clear();
    this.binding = null;
  }
}

/** Alias matching `wsp/1` unified client naming. */
export const WspClient = WspBrowserClient;

// ============================================================================
// Hyper-Frontier ABI v1.3: Pure-JS/TS Padmé-Geodesic Privacy Shaper
// ============================================================================

/**
 * Compute the exact Padmé-Geodesic quantized bucket size matching Rust
 * `wsp_transport::hyper_frontier::PrivacyShaper::quantize_length`:
 *   `B(L) = ceil(L / 2^k(L)) * 2^k(L)` where `k(L) = max(kMinShift, floor(log2(max(L, 1))) - sigBits)`.
 *
 * Guaranteed `>= rawLen` and globally monotonic non-decreasing for all `rawLen >= 0`.
 *
 * @param {number} rawLen
 * @param {number} [kMinShift=4]
 * @param {number} [sigBits=0]
 * @returns {number}
 */
export function quantizePrivacyLength(rawLen, kMinShift = 4, sigBits = 0) {
  if (typeof rawLen !== "number" || !Number.isFinite(rawLen) || rawLen < 0) {
    throw new WspError(ErrorCode.INVALID_FRAME, "rawLen must be a non-negative finite number");
  }
  const len = Math.floor(rawLen);
  if (!Number.isSafeInteger(len)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "rawLen must be a safe integer");
  }
  const kMin = Math.min(Math.max(0, Math.floor(Number(kMinShift))), 30);
  const sig = Math.min(Math.max(0, Math.floor(Number(sigBits))), 30);
  const effLen = len < 1 ? 1 : len;
  let floorLog2;
  if (effLen <= 0xffff_ffff) {
    floorLog2 = 31 - Math.clz32(effLen >>> 0);
  } else {
    const hi = Math.floor(effLen / 0x1_0000_0000);
    floorLog2 = 32 + (31 - Math.clz32(hi >>> 0));
  }
  const k = Math.min(Math.max(kMin, Math.max(0, floorLog2 - sig)), 30);
  const step = 2 ** k;
  if (len === 0) {
    return step;
  }
  return (Math.floor((len - 1) / step) + 1) * step;
}

/**
 * Pad `payload` into a Padmé-Geodesic privacy frame `[u16 LE orig_len][payload][0x00 padding]`
 * of exact length `quantizePrivacyLength(payload.byteLength + 2, kMinShift, sigBits)`.
 *
 * @param {Uint8Array | string} payload
 * @param {number} [kMinShift=4]
 * @param {number} [sigBits=0]
 * @returns {Uint8Array}
 */
export function padPrivacyFrame(payload, kMinShift = 4, sigBits = 0) {
  const bytes = payload instanceof Uint8Array ? payload : textEncoder.encode(String(payload));
  const origLen = bytes.byteLength;
  if (origLen > 0xffff) {
    throw new WspError(
      ErrorCode.PAYLOAD_TOO_LARGE,
      `privacy frame payload ${origLen} exceeds 65535 bytes`
    );
  }
  const targetLen = quantizePrivacyLength(origLen + 2, kMinShift, sigBits);
  const out = new Uint8Array(targetLen);
  out[0] = origLen & 0xff;
  out[1] = (origLen >>> 8) & 0xff;
  out.set(bytes, 2);
  return out;
}

/**
 * Fail-closed unpadding of a Padmé-Geodesic privacy frame produced by `padPrivacyFrame`.
 *
 * Rejects truncated headers (< 2 bytes), out-of-bounds lengths, and any non-zero padding tamper byte.
 *
 * @param {Uint8Array} frame
 * @returns {Uint8Array}
 */
export function unpadPrivacyFrame(frame) {
  if (!(frame instanceof Uint8Array) || frame.byteLength < 2) {
    throw new WspError(ErrorCode.INVALID_FRAME, "truncated Padme-Geodesic privacy frame");
  }
  const origLen = frame[0] | (frame[1] << 8);
  const end = 2 + origLen;
  if (end > frame.byteLength) {
    throw new WspError(ErrorCode.INVALID_FRAME, "privacy frame orig_len exceeds frame length");
  }
  for (let i = end; i < frame.byteLength; i++) {
    if (frame[i] !== 0) {
      throw new WspError(
        ErrorCode.INVALID_FRAME,
        `non-zero privacy padding byte detected at offset ${i}`
      );
    }
  }
  return frame.slice(2, end);
}

// ============================================================================
// Hyper-Frontier ABI v1.3: Pure-JS/TS AI Token Stream & CancelEpoch Frames
//   Exact byte-for-byte parity with Rust `wsp_transport::ai_stream::AiTokenFrame`
//   and `wsp_transport::ide_frontier::CancelEpochFrame`
// ============================================================================

const TAG_MAGIC_AI_TOKEN = 0xa0;
const TAG_FLAG_AI_HAS_LOGPROB = 0x08;

function _uleb32Len(v) {
  if (v < 0x80) return 1;
  if (v < 0x4000) return 2;
  if (v < 0x20_0000) return 3;
  if (v < 0x1000_0000) return 4;
  return 5;
}

function _writeUleb32(buf, off, v) {
  let u = v >>> 0;
  while (u >= 0x80) {
    buf[off++] = (u & 0x7f) | 0x80;
    u >>>= 7;
  }
  buf[off++] = u;
  return off;
}

function _readUleb32(bytes, off) {
  const len = bytes.byteLength;
  if (off >= len) {
    throw new WspError(ErrorCode.INVALID_FRAME, "truncated uleb128 in AI token frame");
  }
  const b0 = bytes[off];
  if (b0 < 0x80) {
    return { value: b0, nextOff: off + 1 };
  }
  let result = b0 & 0x7f;
  let shift = 7;
  for (let idx = 1; off + idx < len; idx++) {
    if (idx >= 5) {
      throw new WspError(ErrorCode.INVALID_FRAME, "uleb128 overflows u32 in AI token frame");
    }
    const byte = bytes[off + idx];
    if (idx === 4 && byte > 0x0f) {
      throw new WspError(ErrorCode.INVALID_FRAME, "uleb128 overflows u32 in AI token frame");
    }
    if (byte === 0x00) {
      throw new WspError(ErrorCode.INVALID_FRAME, "non-minimal (overlong) uleb128 in AI token frame");
    }
    result = (result | ((byte & 0x7f) << shift)) >>> 0;
    if (byte < 0x80) {
      return { value: result, nextOff: off + idx + 1 };
    }
    shift += 7;
  }
  throw new WspError(ErrorCode.INVALID_FRAME, "truncated uleb128 in AI token frame");
}

function _assertU32(value, name) {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new WspError(ErrorCode.INVALID_FRAME, `${name} must be a uint32 integer`);
  }
}

/**
 * Encode an ultra-compact binary `AiTokenFrame` with exact byte-for-byte parity
 * with Rust `wsp_transport::ai_stream::AiTokenFrame::encode_into`:
 *   - Byte 0: `0xA0 | (has_logprob << 3) | (finish & 0x07)`
 *   - Canonical ULEB128: `streamId` (`u32`)
 *   - Canonical ULEB128: `tokenSeq` (`u32`)
 *   - Canonical ULEB128: `tokenId` (`u32`)
 *   - Optional 2-byte big-endian `logprobQ16` (`i16`, present iff `logprobQ16 !== 0`)
 *   - Canonical ULEB128: `deltaUtf8.byteLength` (`<= 65536`)
 *   - Raw UTF-8 bytes: `deltaUtf8`
 *
 * @param {number} streamId
 * @param {number} tokenSeq
 * @param {number} tokenId
 * @param {number} [finish=0]
 * @param {string | Uint8Array} [text=""]
 * @param {number} [logprobQ16=0]
 * @returns {Uint8Array}
 */
export function encodeAiTokenFrame(
  streamId,
  tokenSeq,
  tokenId,
  finish = AiFinishReason.None,
  text = "",
  logprobQ16 = 0
) {
  _assertU32(streamId, "streamId");
  _assertU32(tokenSeq, "tokenSeq");
  _assertU32(tokenId, "tokenId");
  if (!Number.isInteger(finish) || finish < 0 || finish > 5) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid AI finish reason ${String(finish)}`);
  }
  if (!Number.isInteger(logprobQ16) || logprobQ16 < -32768 || logprobQ16 > 32767) {
    throw new WspError(ErrorCode.INVALID_FRAME, "logprobQ16 must be an int16 (-32768..32767)");
  }

  let deltaBytes;
  if (text instanceof Uint8Array) {
    if (text.byteLength > MAX_AI_PAYLOAD_BYTES) {
      throw new WspError(
        ErrorCode.PAYLOAD_TOO_LARGE,
        `AI token payload ${text.byteLength} exceeds ${MAX_AI_PAYLOAD_BYTES} bytes`
      );
    }
    try {
      textDecoderStrict.decode(text);
    } catch {
      throw new WspError(ErrorCode.INVALID_FRAME, "invalid UTF-8 in AI token frame");
    }
    deltaBytes = text;
  } else {
    deltaBytes = textEncoder.encode(text === undefined || text === null ? "" : String(text));
    if (deltaBytes.byteLength > MAX_AI_PAYLOAD_BYTES) {
      throw new WspError(
        ErrorCode.PAYLOAD_TOO_LARGE,
        `AI token payload ${deltaBytes.byteLength} exceeds ${MAX_AI_PAYLOAD_BYTES} bytes`
      );
    }
  }

  const hasLogprob = logprobQ16 !== 0 ? 1 : 0;
  const deltaLen = deltaBytes.byteLength;
  const totalLen =
    1 +
    _uleb32Len(streamId) +
    _uleb32Len(tokenSeq) +
    _uleb32Len(tokenId) +
    (hasLogprob ? 2 : 0) +
    _uleb32Len(deltaLen) +
    deltaLen;

  const out = new Uint8Array(totalLen);
  let off = 0;
  out[off++] = TAG_MAGIC_AI_TOKEN | (hasLogprob << 3) | (finish & 0x07);
  off = _writeUleb32(out, off, streamId);
  off = _writeUleb32(out, off, tokenSeq);
  off = _writeUleb32(out, off, tokenId);
  if (hasLogprob) {
    const lp = logprobQ16 & 0xffff;
    out[off++] = (lp >>> 8) & 0xff;
    out[off++] = lp & 0xff;
  }
  off = _writeUleb32(out, off, deltaLen);
  if (deltaLen > 0) {
    out.set(deltaBytes, off);
  }
  return out;
}

/**
 * Fail-closed decoder for binary `AiTokenFrame` wire bytes matching Rust
 * `wsp_transport::ai_stream::AiTokenFrame::decode`.
 *
 * Strictly validates magic nibble `0xA0`, `FinishReason` (`0..=5`), canonical ULEB128
 * varints, `deltaLen <= 65536` BEFORE allocating, and strict UTF-8.
 *
 * @param {Uint8Array} bytes
 * @param {{ offset?: number; exactLength?: boolean }} [options]
 */
export function decodeAiTokenFrame(bytes, options = {}) {
  if (!(bytes instanceof Uint8Array)) {
    throw new WspError(ErrorCode.INVALID_FRAME, "AI token frame must be Uint8Array");
  }
  const startOff = options.offset ?? 0;
  const exactLength = options.exactLength ?? startOff === 0;
  if (startOff < 0 || startOff >= bytes.byteLength) {
    throw new WspError(ErrorCode.INVALID_FRAME, "truncated AI token frame");
  }

  const tag = bytes[startOff];
  if ((tag & 0xf0) !== TAG_MAGIC_AI_TOKEN) {
    throw new WspError(
      ErrorCode.INVALID_FRAME,
      `invalid AI token frame tag 0x${tag.toString(16).padStart(2, "0")}`
    );
  }
  const hasLogprob = (tag & TAG_FLAG_AI_HAS_LOGPROB) !== 0;
  const finish = tag & 0x07;
  if (finish > 5) {
    throw new WspError(ErrorCode.INVALID_FRAME, `invalid AI finish reason ${finish}`);
  }

  let off = startOff + 1;
  const s = _readUleb32(bytes, off);
  const streamId = s.value;
  off = s.nextOff;

  const q = _readUleb32(bytes, off);
  const tokenSeq = q.value;
  off = q.nextOff;

  const t = _readUleb32(bytes, off);
  const tokenId = t.value;
  off = t.nextOff;

  let logprobQ16 = 0;
  if (hasLogprob) {
    if (bytes.byteLength - off < 2) {
      throw new WspError(ErrorCode.INVALID_FRAME, "truncated AI token frame logprob");
    }
    const rawLp = (bytes[off] << 8) | bytes[off + 1];
    logprobQ16 = rawLp >= 0x8000 ? rawLp - 0x10000 : rawLp;
    off += 2;
  }

  let deltaLen;
  if (off < bytes.byteLength && bytes[off] < 0x80) {
    deltaLen = bytes[off++];
  } else {
    const dl = decodeUleb128(bytes, off);
    off += dl.bytesRead;
    if (dl.value > BigInt(MAX_AI_PAYLOAD_BYTES)) {
      throw new WspError(
        ErrorCode.PAYLOAD_TOO_LARGE,
        `AI token payload ${dl.value.toString()} exceeds ${MAX_AI_PAYLOAD_BYTES} bytes`
      );
    }
    deltaLen = Number(dl.value);
  }

  if (deltaLen > MAX_AI_PAYLOAD_BYTES) {
    throw new WspError(
      ErrorCode.PAYLOAD_TOO_LARGE,
      `AI token payload ${deltaLen} exceeds ${MAX_AI_PAYLOAD_BYTES} bytes`
    );
  }
  if (bytes.byteLength - off < deltaLen) {
    throw new WspError(ErrorCode.INVALID_FRAME, "truncated AI token frame text");
  }

  const deltaView = bytes.subarray(off, off + deltaLen);
  let text;
  try {
    text = textDecoderStrict.decode(deltaView);
  } catch {
    throw new WspError(ErrorCode.INVALID_FRAME, "invalid UTF-8 in AI token frame");
  }
  off += deltaLen;

  if (exactLength && off !== bytes.byteLength) {
    throw new WspError(
      ErrorCode.INVALID_FRAME,
      `trailing bytes in AI token frame: consumed ${off} of ${bytes.byteLength}`
    );
  }

  return {
    streamId,
    tokenSeq,
    seq: tokenSeq,
    tokenId,
    lane: AiLane.TokenStream,
    finish,
    flags: finish,
    logprobQ16,
    text,
    deltaUtf8: deltaView.slice(),
    bytesConsumed: off - startOff,
  };
}

/**
 * Encode a fixed 12-byte Lane-0 preemptive `CancelEpochFrame` matching Rust
 * `wsp_transport::ide_frontier::CancelEpochFrame::encode`:
 *   `[magic: "WE" (0x57, 0x45)][streamId: u32 BE][newGenEpoch: u32 BE][flags: u16 BE]`
 *
 * @param {number} streamId
 * @param {number} newGenEpoch
 * @param {number} [flags=0x0001]
 * @returns {Uint8Array}
 */
export function encodeCancelEpochFrame(
  streamId,
  newGenEpoch,
  flags = CANCEL_EPOCH_FLAG_PREEMPT_LANE0
) {
  _assertU32(streamId, "streamId");
  _assertU32(newGenEpoch, "newGenEpoch");
  if (!Number.isInteger(flags) || flags < 0 || flags > 0xffff) {
    throw new WspError(ErrorCode.INVALID_FRAME, "flags must be a uint16 integer");
  }
  const out = new Uint8Array(CANCEL_EPOCH_WIRE_LEN);
  out[0] = 0x57;
  out[1] = 0x45;
  out[2] = (streamId >>> 24) & 0xff;
  out[3] = (streamId >>> 16) & 0xff;
  out[4] = (streamId >>> 8) & 0xff;
  out[5] = streamId & 0xff;
  out[6] = (newGenEpoch >>> 24) & 0xff;
  out[7] = (newGenEpoch >>> 16) & 0xff;
  out[8] = (newGenEpoch >>> 8) & 0xff;
  out[9] = newGenEpoch & 0xff;
  out[10] = (flags >>> 8) & 0xff;
  out[11] = flags & 0xff;
  return out;
}

/**
 * Fail-closed decoder for exact 12-byte Lane-0 `CancelEpochFrame` matching Rust
 * `wsp_transport::ide_frontier::CancelEpochFrame::decode`.
 *
 * @param {Uint8Array} bytes
 * @returns {{ magic: "WE"; streamId: number; newGenEpoch: number; flags: number; preemptLane0: boolean }}
 */
export function decodeCancelEpochFrame(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== CANCEL_EPOCH_WIRE_LEN) {
    throw new WspError(
      ErrorCode.INVALID_FRAME,
      `CancelEpochFrame must be exactly ${CANCEL_EPOCH_WIRE_LEN} bytes`
    );
  }
  if (bytes[0] !== 0x57 || bytes[1] !== 0x45) {
    throw new WspError(ErrorCode.INVALID_FRAME, "invalid CancelEpochFrame magic (expected 'WE')");
  }
  const streamId =
    ((bytes[2] << 24) | (bytes[3] << 16) | (bytes[4] << 8) | bytes[5]) >>> 0;
  const newGenEpoch =
    ((bytes[6] << 24) | (bytes[7] << 16) | (bytes[8] << 8) | bytes[9]) >>> 0;
  const flags = (bytes[10] << 8) | bytes[11];
  return {
    magic: "WE",
    streamId,
    newGenEpoch,
    flags,
    preemptLane0: (flags & CANCEL_EPOCH_FLAG_PREEMPT_LANE0) !== 0,
  };
}
