/**
 * Independent TypeScript/ESM Wire Codec & Browser SDK for WSP Phase 0 (`wsp-lab/0`).
 *
 * Implements the frozen Phase 0 semantic and binary wire contract (`docs/contract.md`,
 * `src/contract.rs`) independently from scratch with zero runtime dependencies.
 * Runs natively in Node.js v22+ and Chromium Manifest V3 / modern browsers.
 */

export const ALPN_WSP_LAB = "wsp-lab/0";
export const ALPN_H3 = "h3";
export const ALPN_HTTP11 = "http/1.1";

/** Exact ALPN wire bytes (RFC 7301 length-prefixed): 0x09 "wsp-lab/0" */
export const ALPN_WSP_LAB_WIRE_BYTES = new Uint8Array([
  0x09, 0x77, 0x73, 0x70, 0x2d, 0x6c, 0x61, 0x62, 0x2f, 0x30,
]);

export const ENVELOPE_MAGIC = new Uint8Array([0x57, 0x53]); // "WS"
export const WIRE_VERSION = 0x01;
export const FLAG_HAS_EXTENSIONS = 0x01;
export const EXT_REQUIRED_BIT = 0x8000;

/** Fixed envelope overhead: 15-byte header + 4-byte PayloadLen = 19 bytes */
export const ENVELOPE_FIXED_OVERHEAD = 19;

/**
 * Reserved optional extension IDs exercised and rotated in tolerance tests
 * (GREASE-inspired precedent per RFC 8701; distinct from TLS GREASE codepoints).
 */
export const RESERVED_OPTIONAL_EXT_IDS = Object.freeze([
  0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
]);

/** Frozen Phase 0 finite limits table (`docs/contract.md` Section 3). */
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

/** Message type wire bytes (`0x01..0x0F`). */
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

/** Frozen Phase 0 SCREAMING_SNAKE_CASE error codes (`src/contract.rs`). */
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

/**
 * Normalize camelCase or snake_case partial limit overrides against DEFAULT_LIMITS.
 * Peer-supplied values should never be allowed to raise local safety ceilings; callers
 * enforcing negotiated limits should clamp with `Math.min`.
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
 * Resolve a MsgType byte or name to its numeric byte value (`0x01..0x0F`).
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
 * Return true if extension ID has bit 15 (`0x8000`) set (REQUIRED).
 */
export function isRequiredExtension(extId) {
  return (extId & EXT_REQUIRED_BIT) !== 0;
}

/**
 * Convert an extension value (`Uint8Array`, `number[]`, or `string`) to `Uint8Array`.
 */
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

/**
 * Validate decoded or outbound extensions against Phase 0 rules:
 * - Bound count and individual value sizes.
 * - Reject any unknown required extension (bit 15 set) with `UNSUPPORTED_REQUIRED_FEATURE`.
 * - Skip unknown optional extensions (including rotated `RESERVED_OPTIONAL_EXT_IDS`) within bounds.
 */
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

/**
 * Check JSON nesting depth matching `src/contract.rs::check_json_depth`:
 * Root value has depth 1; each nested array element or object property increments depth by 1.
 * Rejects with `JSON_DEPTH_EXCEEDED` when `depth > maxDepth`.
 */
export function checkJsonDepth(value, maxDepth = DEFAULT_LIMITS.maxJsonDepth) {
  // Iterative stack avoids JS call-stack overflow on hostile deep inputs.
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

/**
 * Validate UTF-8 byte length and JSON depth before returning parsed JSON value.
 * Matches `src/contract.rs::parse_bounded_json`.
 */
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

/**
 * Canonical JSON value transformation (recursively sorted object keys) matching
 * `src/contract.rs::canonicalize_json`.
 */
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

/**
 * Compute lowercase hex SHA-256 of raw bytes using Web Crypto (`crypto.subtle`).
 */
export async function sha256Hex(bytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new WspError(ErrorCode.INTERNAL_ERROR, "Web Crypto crypto.subtle is unavailable");
  }
  const input = bytes instanceof Uint8Array ? bytes : textEncoder.encode(String(bytes));
  const digest = await subtle.digest("SHA-256", input);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Compute canonical durable-action payload fingerprint matching
 * `src/contract.rs::payload_fingerprint(action, payload)`.
 */
export async function payloadFingerprint(action, payload) {
  const canonical = {
    action: String(action),
    payload: canonicalizeJson(payload),
  };
  const encoded = textEncoder.encode(JSON.stringify(canonical));
  return sha256Hex(encoded);
}

/**
 * Normalize `streamOpId` (number or bigint) into unsigned 64-bit BigInt.
 */
function coerceU64(value) {
  if (typeof value === "bigint") {
    if (value < 0n || value > 0xffff_ffff_ffff_ffffn) {
      throw new WspError(ErrorCode.INVALID_FRAME, "streamOpId out of u64 range");
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 0 || !Number.isSafeInteger(value)) {
      throw new WspError(
        ErrorCode.INVALID_FRAME,
        "numeric streamOpId must be a non-negative safe integer (use BigInt for > 2^53-1)"
      );
    }
    return BigInt(value);
  }
  throw new WspError(ErrorCode.INVALID_FRAME, "streamOpId must be a BigInt or safe integer");
}

/**
 * Encode a `wsp-lab/0` binary envelope frame.
 *
 * Frame layout (`docs/contract.md` Section 2 & `src/contract.rs::WireFrame::encode`):
 *   [0..2]   Magic: 0x57 0x53 ("WS")
 *   [2]      Version: 0x01
 *   [3]      MsgType: 0x01..0x0F
 *   [4]      Flags: bit 0 = HAS_EXTENSIONS (0x01 if extCount > 0 else 0x00)
 *   [5..13]  StreamOpId: u64 BE
 *   [13..15] ExtCount: u16 BE
 *   [15..]   ExtCount × (ext_id: u16 BE, ext_len: u16 BE, ext_val: [u8; ext_len])
 *   [..+4]   PayloadLen: u32 BE
 *   [..]     Common JSON payload (UTF-8)
 *
 * Note: Encoding permits encoding unknown required extensions so test harnesses can generate
 * negative conformance vectors; `decodeFrame` rejects them with `UNSUPPORTED_REQUIRED_FEATURE`.
 */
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

  // Allocate exact buffer only AFTER all bounds checks pass.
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

/**
 * Decode a `wsp-lab/0` binary envelope frame with strict bounds checks BEFORE allocation.
 *
 * @param {Uint8Array} bytes
 * @param {object} [limitsInput]
 * @param {object} [options]
 * @param {boolean} [options.parseJson=true] Parse UTF-8 JSON payload and enforce maxJsonDepth.
 * @param {boolean} [options.exactLength=false] Reject trailing bytes after the decoded frame.
 */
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

  // Bounds check extension count BEFORE allocating extension array.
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

    // Bounds check extension value length BEFORE slicing/allocating.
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

  // Strict bounds checks BEFORE allocating payload slice or decoding UTF-8/JSON!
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

  // Validate extensions: skip unknown optional (incl. GREASE rotation), reject unknown required.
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

/**
 * Decode a WebSocket JSON envelope (`wss-json` binding, `src/contract.rs::WsEnvelope`)
 * enforcing identical limits and extension rules as the binary envelope.
 */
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

/**
 * Encode a WebSocket JSON envelope (`wss-json` binding).
 */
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

/** Hex utilities */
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

/**
 * Browser SDK client supporting:
 * - Normal-browser compatibility binding over `WebSocket` (`wss-json`)
 * - Honest `WebTransport` feature detection (never fabricating TLS parameters in browser JS)
 */
export class WspBrowserClient {
  /**
   * @param {object} [options]
   * @param {object} [options.limits]
   * @param {typeof WebSocket} [options.WebSocketImpl]
   * @param {typeof WebTransport} [options.WebTransportImpl]
   */
  constructor(options = {}) {
    this.limits = normalizeLimits(options.limits);
    this._WebSocketImpl = options.WebSocketImpl ?? globalThis.WebSocket;
    this._WebTransportImpl = options.WebTransportImpl ?? globalThis.WebTransport;
    this._ws = null;
    this._nextOpId = 2;
    this._pending = new Map();
    this._subscriptions = new Map();
    this.authOk = null;
    this.binding = null;
  }

  /**
   * Inspect browser transport capabilities truthfully.
   * Per `WSP_MASTER_BUILD_PROMPT.md` Section 12, ordinary browser JavaScript cannot
   * choose or inspect every TLS parameter; unsupported observations are reported as `"unknown"`.
   */
  static detectCapabilities(env = globalThis) {
    const webSocketAvailable = typeof env.WebSocket === "function";
    const webTransportAvailable = typeof env.WebTransport === "function";
    const secureContext = typeof env.isSecureContext === "boolean" ? env.isSecureContext : null;
    const webCryptoAvailable = typeof env.crypto?.subtle?.digest === "function";

    return {
      webSocketAvailable,
      webTransportAvailable,
      webTransportNote: webTransportAvailable
        ? "WebTransport constructor present; requires HTTPS/HTTP3 endpoint and explicit authenticated WSP handshake (omitted credentials by default). Does NOT expose raw QUIC ALPN negotiation or TLS internals to JS."
        : "WebTransport API unavailable in this runtime; use Secure WebSocket (wss-json) compatibility binding or native Rust QUIC client.",
      nativeQuicWspSupported: false,
      nativeQuicWspNote:
        "Stock browsers do not support raw QUIC ALPN 'wsp-lab/0'; native QUIC requires the Rust client or an experimental Chromium C++ build.",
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

  /**
   * Probe whether WebTransport is available and optionally attempt a handshake to an HTTPS URL.
   * Never fabricates TLS parameters or silently falls back to WebSocket.
   */
  async probeWebTransport(url) {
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
      transport = new this._WebTransportImpl(url);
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

  /**
   * Connect to a WSP `wss-json` endpoint and complete the authenticated WSP handshake.
   */
  async connectWebSocket(url, token) {
    if (typeof this._WebSocketImpl !== "function") {
      throw new WspError(
        ErrorCode.UNSUPPORTED_REQUIRED_FEATURE,
        "WebSocket API is unavailable in this runtime"
      );
    }
    if (!token || typeof token !== "string") {
      throw new WspError(ErrorCode.UNAUTHORIZED, "authentication token is required");
    }

    const ws = new this._WebSocketImpl(url);
    this._ws = ws;
    this.binding = "wss-json";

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
      const cleanup = () => {
        ws.removeEventListener("open", onOpen);
        ws.removeEventListener("error", onError);
      };
      ws.addEventListener("open", onOpen);
      ws.addEventListener("error", onError);
    });

    ws.addEventListener("message", (event) => {
      this._handleWsMessage(event.data);
    });
    ws.addEventListener("close", () => {
      for (const [, pending] of this._pending) {
        pending.reject(new WspError(ErrorCode.INTERNAL_ERROR, "WebSocket closed"));
      }
      this._pending.clear();
      for (const [, sub] of this._subscriptions) {
        sub.onClose?.();
      }
      this._subscriptions.clear();
    });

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

    // Tag server-reported TLS metadata truthfully as server-reported, not browser-verified.
    this.authOk = {
      ...authResp.payload,
      browserVerifiedTls: false,
      tlsEvidenceBoundary:
        "Server-reported TLS diagnostics from AuthOk; browser JS cannot independently verify peer TLS parameters.",
    };
    return this.authOk;
  }

  _handleWsMessage(rawData) {
    if (typeof rawData !== "string") {
      return;
    }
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
      sub.onEvent(env);
    }
  }

  _sendRpcWithOpId(opId, msgType, payload, extensions = [], streaming = false) {
    if (!this._ws || this._ws.readyState !== 1) {
      return Promise.reject(new WspError(ErrorCode.INTERNAL_ERROR, "WebSocket is not open"));
    }
    const text = encodeWsEnvelope(
      { v: WIRE_VERSION, type: MSG_TYPE_NAMES[msgType], op_id: opId, extensions, payload },
      this.limits
    );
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

  /**
   * Subscribe to a resource (`"quotes"` or `"positions"`), optionally resuming from `(epoch, since_revision)`.
   * Returns an unsubscribe handle.
   */
  subscribe(req, handlers, extensions = []) {
    if (!this._ws || this._ws.readyState !== 1) {
      throw new WspError(ErrorCode.INTERNAL_ERROR, "WebSocket is not open");
    }
    const opId = this._allocOpId();
    this._subscriptions.set(opId, {
      onEvent: handlers.onEvent ?? (() => {}),
      onError: handlers.onError ?? (() => {}),
      onClose: handlers.onClose ?? (() => {}),
    });
    const text = encodeWsEnvelope(
      {
        v: WIRE_VERSION,
        type: "Subscribe",
        op_id: opId,
        extensions,
        payload: {
          resource: req.resource,
          ...(req.since_revision !== undefined ? { since_revision: req.since_revision } : {}),
          ...(req.epoch !== undefined ? { epoch: req.epoch } : {}),
        },
      },
      this.limits
    );
    this._ws.send(text);
    return {
      opId,
      unsubscribe: () => {
        this._subscriptions.delete(opId);
        if (this._ws && this._ws.readyState === 1) {
          const unsub = encodeWsEnvelope(
            { v: WIRE_VERSION, type: "Unsubscribe", op_id: opId, payload: {} },
            this.limits
          );
          this._ws.send(unsub);
        }
      },
    };
  }

  async invokeAction(req, extensions = []) {
    const resp = await this._sendRpcWithOpId(this._allocOpId(), MsgType.Invoke, req, extensions);
    if (resp.msgType === MsgType.Error) {
      throw new WspError(resp.payload?.code ?? ErrorCode.INTERNAL_ERROR, resp.payload?.message ?? "invoke failed");
    }
    return resp.payload;
  }

  async queryActionStatus(operationId) {
    const resp = await this._sendRpcWithOpId(this._allocOpId(), MsgType.ActionStatus, {
      operation_id: operationId,
    });
    if (resp.msgType === MsgType.Error) {
      throw new WspError(resp.payload?.code ?? ErrorCode.INTERNAL_ERROR, resp.payload?.message ?? "status failed");
    }
    return resp.payload;
  }

  async aiContextOp(req) {
    const resp = await this._sendRpcWithOpId(this._allocOpId(), MsgType.AiContextOp, req);
    if (resp.msgType === MsgType.Error) {
      throw new WspError(resp.payload?.code ?? ErrorCode.INTERNAL_ERROR, resp.payload?.message ?? "ai context failed");
    }
    return resp.payload;
  }

  async aiInvoke(req) {
    return this._sendRpcWithOpId(this._allocOpId(), MsgType.AiInvoke, req, [], true);
  }

  async aiCancel(invocationId) {
    return this._sendRpcWithOpId(
      this._allocOpId(),
      MsgType.AiCancel,
      { invocation_id: invocationId },
      [],
      true
    );
  }

  close() {
    if (this._ws) {
      try {
        this._ws.close();
      } catch {
        // ignore close errors
      }
      this._ws = null;
    }
    this._pending.clear();
    this._subscriptions.clear();
  }
}
