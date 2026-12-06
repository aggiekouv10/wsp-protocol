export declare const ALPN_WSP_LAB: "wsp-lab/0";
export declare const ALPN_WSP_V1: "wsp/1";
export declare const ALPN_H3: "h3";
export declare const ALPN_HTTP11: "http/1.1";
export declare const WS_SUBPROTOCOL_V1_BIN: "wsp.v1.bin";
export declare const WS_SUBPROTOCOL_V0_JSON: "wsp.v0.json";
export declare const ALPN_WSP_LAB_WIRE_BYTES: Uint8Array;
export declare const ALPN_WSP_V1_WIRE_BYTES: Uint8Array;

export declare const ENVELOPE_MAGIC: Uint8Array;
export declare const WIRE_VERSION: 1;
export declare const WIRE_VERSION_V1: 2;

export declare const WSP_ABI_VERSION: 0x00010003;
export declare const WSP_CAP_CODEC: 1;
export declare const WSP_CAP_PQ_TOKENS: 2;
export declare const WSP_CAP_QUIC_CLIENT: 4;
export declare const WSP_CAP_BATCH_DELTA: 8;
export declare const WSP_CAP_WSP_TP: 16;
export declare const WSP_CAP_HYPER_FRONTIER: 32;

export declare const SuperCodecMode: Readonly<{
  RawBypass: 0;
  Order0Rans: 1;
  DeltaZigZagRans: 2;
  Lz77MultiRans: 3;
}>;

export declare const AiLane: Readonly<{
  CriticalControl: 0;
  TokenStream: 1;
  AgentRpc: 2;
  BulkTensor: 3;
}>;

export type AiFinishReasonCode = 0 | 1 | 2 | 3 | 4 | 5;

export declare const AiFinishReason: Readonly<{
  None: 0;
  Stop: 1;
  Length: 2;
  ToolCall: 3;
  Cancelled: 4;
  Error: 5;
}>;

export declare const MAX_AI_PAYLOAD_BYTES: 65536;
export declare const CANCEL_EPOCH_MAGIC: Uint8Array;
export declare const CANCEL_EPOCH_WIRE_LEN: 12;
export declare const CANCEL_EPOCH_FLAG_PREEMPT_LANE0: 0x0001;
export declare const FLAG_HAS_EXTENSIONS: 0x01;
export declare const FLAG_BINARY_PAYLOAD: 0x02;
export declare const FLAG_COMPRESSED: 0x04;
export declare const FLAG_DELTA_RECORD: 0x08;
export declare const FLAG_INTERACTIVE_PRIORITY: 0x10;
export declare const FLAG_AUTHENTICATED_MAC: 0x20;
export declare const V1_RESERVED_FLAGS_MASK: 0xc0;
export declare const SNAPSHOT_CHUNK_MAX_BYTES: 4096;
export declare const FRAME_MAC_TAG_LEN: 16;
export declare const EXT_REQUIRED_BIT: 0x8000;
export declare const ENVELOPE_FIXED_OVERHEAD: 19;

export declare const RESERVED_OPTIONAL_EXT_IDS: readonly [
  0x0a0a,
  0x1a1a,
  0x2a2a,
  0x3a3a,
  0x4a4a,
  0x5a5a,
  0x6a6a,
  0x7a7a
];

export interface WspLimits {
  maxFrameBytes: number;
  maxDecodedBytes: number;
  maxJsonDepth: number;
  maxExtensionsPerFrame: number;
  maxExtensionValueBytes: number;
  maxConcurrentStreams: number;
  maxClientQueueBytes: number;
  maxReplayEvents: number;
  maxReplayBytes: number;
  maxReplayAgeMs: number;
  maxContextBytes: number;
  maxContextRevisionsPerTenant: number;
  maxOperationRecords: number;
  maxAiRetainedEvents: number;
  aiEventRetentionMs: number;
  batchDeadlineMs: number;
}

export declare const DEFAULT_LIMITS: Readonly<WspLimits>;

export type MsgTypeName =
  | "Auth"
  | "AuthOk"
  | "Subscribe"
  | "Snapshot"
  | "Patch"
  | "Reset"
  | "Unsubscribe"
  | "Invoke"
  | "ActionStatus"
  | "AiContextOp"
  | "AiInvoke"
  | "AiEvent"
  | "AiCancel"
  | "CursorAck"
  | "Error";

export type MsgTypeV1Name =
  | MsgTypeName
  | "Heartbeat"
  | "FlowCredit"
  | "SessionResume"
  | "SnapshotChunk";

export type MsgTypeCode =
  | 0x01
  | 0x02
  | 0x03
  | 0x04
  | 0x05
  | 0x06
  | 0x07
  | 0x08
  | 0x09
  | 0x0a
  | 0x0b
  | 0x0c
  | 0x0d
  | 0x0e
  | 0x0f;

export type MsgTypeV1Code = MsgTypeCode | 0x10 | 0x11 | 0x12 | 0x13;

export declare const MsgType: Readonly<Record<MsgTypeName, MsgTypeCode>>;
export declare const MsgTypeV1: Readonly<Record<MsgTypeV1Name, MsgTypeV1Code>>;
export declare const MSG_TYPE_NAMES: Readonly<Record<MsgTypeCode, MsgTypeName>>;
export declare const MSG_TYPE_NAMES_V1: Readonly<Record<MsgTypeV1Code, MsgTypeV1Name>>;

export type CompressionModeType = "none" | "deflate-stream" | "deflate-frame";

export declare const CompressionMode: Readonly<{
  NONE: "none";
  DEFLATE_STREAM: "deflate-stream";
  DEFLATE_FRAME: "deflate-frame";
}>;

export declare const TrafficClass: Readonly<{
  BULK: 0;
  INTERACTIVE: 50;
  CONTROL: 100;
}>;

export declare const MacDirection: Readonly<{
  ClientToServer: 0x01;
  ServerToClient: 0x02;
}>;

export type WspErrorCode =
  | "FRAME_TOO_LARGE"
  | "PAYLOAD_TOO_LARGE"
  | "JSON_DEPTH_EXCEEDED"
  | "EXTENSION_LIMIT_EXCEEDED"
  | "UNSUPPORTED_REQUIRED_FEATURE"
  | "STREAM_LIMIT_EXCEEDED"
  | "QUEUE_OVERFLOW"
  | "REPLAY_EXPIRED"
  | "UNAUTHORIZED"
  | "REVOKED"
  | "OPERATION_CONFLICT"
  | "LEDGER_FULL"
  | "NOT_FOUND"
  | "CONTEXT_LIMIT_EXCEEDED"
  | "TOKENIZER_MISMATCH"
  | "RETENTION_EXPIRED"
  | "TRANSPORT_UDP_BLOCKED_UNSUPPORTED"
  | "INVALID_FRAME"
  | "INTERNAL_ERROR";

export declare const ErrorCode: Readonly<Record<WspErrorCode, WspErrorCode>>;

export declare class WspError extends Error {
  readonly code: WspErrorCode;
  readonly detail: string;
  constructor(code: WspErrorCode, message: string);
}

export interface ExtensionTlvInput {
  id: number;
  value: Uint8Array | number[] | string;
}

export interface ExtensionTlv {
  id: number;
  value: Uint8Array;
}

export interface Capabilities {
  compact_binary_delta: boolean;
  compression_mode: CompressionModeType;
  stream_isolation: boolean;
  auth_mac: boolean;
  fast_resume_pipelining: boolean;
}

/** Optimization flags alias matching Rust `OptimizationFlags` / `wsp/1` capability negotiation. */
export type OptimizationFlags = Capabilities;

export interface FrameMacContext {
  key: Uint8Array | string;
  sessionId?: Uint8Array | string;
  session_id?: Uint8Array | string;
  authEpoch?: bigint | number;
  auth_epoch?: bigint | number;
  direction?: 0x01 | 0x02;
}

export interface EncodeFrameInput {
  version?: number;
  msgType?: MsgTypeCode | MsgTypeName;
  msg_type?: MsgTypeCode | MsgTypeName;
  streamOpId?: bigint | number;
  stream_op_id?: bigint | number;
  extensions?: ExtensionTlvInput[];
  payload?: unknown;
  rawPayloadString?: boolean;
}

export interface EncodeFrameV1Input {
  version?: number;
  msgType?: MsgTypeV1Code | MsgTypeV1Name;
  msg_type?: MsgTypeV1Code | MsgTypeV1Name;
  flags?: number;
  streamOpId?: bigint | number;
  stream_op_id?: bigint | number;
  epochSeq?: bigint | number;
  epoch_seq?: bigint | number;
  extensions?: ExtensionTlvInput[];
  payload?: unknown;
  rawPayloadString?: boolean;
  macTag?: Uint8Array;
  mac_tag?: Uint8Array;
}

export interface DecodedFrame {
  version: number;
  msgType: MsgTypeCode;
  msgTypeName: MsgTypeName;
  flags: number;
  streamOpId: bigint;
  extensions: ExtensionTlv[];
  skippedOptionalExtensions: Array<{ id: number; byteLength: number }>;
  payloadBytes: Uint8Array;
  payload: unknown;
  bytesConsumed: number;
}

export interface DecodedFrameV1 {
  version: number;
  msgType: MsgTypeV1Code;
  msgTypeName: MsgTypeV1Name;
  flags: number;
  streamOpId: bigint;
  epochSeq: bigint;
  extensions: ExtensionTlv[];
  skippedOptionalExtensions: Array<{ id: number; byteLength: number }>;
  payloadBytes: Uint8Array;
  payload: unknown;
  macTag: Uint8Array | null;
  bytesConsumed: number;
}

/** Decoded `wsp/1` binary wire frame (`WIRE_VERSION_V1 = 0x02`). */
export type WireFrameV1 = DecodedFrameV1;

export interface DecodeFrameOptions {
  parseJson?: boolean;
  exactLength?: boolean;
}

export interface DecodeFrameV1Options {
  macCtx?: FrameMacContext | null;
  exactLength?: boolean;
  parseJson?: boolean;
}

export interface WsEnvelope {
  v: number;
  type: MsgTypeName | MsgTypeV1Name;
  msgType: MsgTypeCode | MsgTypeV1Code;
  op_id: number;
  extensions: Array<{ id: number; value: number[] } | ExtensionTlv>;
  skippedOptionalExtensions: Array<{ id: number; byteLength: number }>;
  payload: unknown;
  streamOpId?: bigint;
  epochSeq?: bigint;
  flags?: number;
}

export type ResourceKind = "quotes" | "positions";

export interface QuoteRecord {
  kind?: "quote";
  symbol: string;
  bid_cents: number | bigint;
  ask_cents: number | bigint;
  last_cents: number | bigint;
  volume: number | bigint;
  ts_ms: number | bigint;
  seq: number | bigint;
  note: string;
}

export interface PositionRecord {
  kind?: "position";
  account_id: string;
  tenant_id: string;
  symbol: string;
  qty: number | bigint;
  avg_price_cents: number | bigint;
  unrealized_pnl_cents: number | bigint;
  margin_used_cents: number | bigint;
  updated_rev: number | bigint;
}

export type RecordValue = QuoteRecord | PositionRecord;

export interface SnapshotMsg {
  resource: ResourceKind;
  epoch: string;
  revision: number | bigint;
  records: RecordValue[];
}

export interface SnapshotChunkMsg {
  resource: ResourceKind;
  epoch: string;
  revision: number | bigint;
  chunk_index: number;
  total_chunks: number;
  records: RecordValue[];
}

export interface PatchOp {
  revision: number | bigint;
  key: string;
  value: RecordValue;
}

export interface PatchMsg {
  resource: ResourceKind;
  epoch: string;
  base_revision: number | bigint;
  end_revision: number | bigint;
  ops: PatchOp[];
}

export interface ResetMsg {
  resource: ResourceKind;
  reason: string;
  current_epoch: string;
  current_revision: number | bigint;
}

export type CapabilityTokenAlg =
  | "HS256"
  | "EdDSA"
  | "ML-DSA-65"
  | "Hybrid-Ed25519-ML-DSA-65";

export interface CapabilityTokenClaims {
  v: number;
  alg: CapabilityTokenAlg;
  sub: string;
  tid: string;
  aud: string;
  scopes: string[];
  auth_epoch: number;
  iat_ms: number;
  exp_ms: number;
  jti: string;
}

export interface ParsedCapabilityToken {
  claims: CapabilityTokenClaims;
  signingInput: string;
  signatureBytes: Uint8Array;
  expired: boolean;
  remainingTtlMs: number;
}

export interface BrowserCapabilities {
  webSocketAvailable: boolean;
  webTransportAvailable: boolean;
  webTransportNote: string;
  nativeQuicWspSupported: false;
  nativeQuicWspNote: string;
  secureContext: boolean | null;
  webCryptoAvailable: boolean;
  tlsDiagnostics: {
    tlsVersion: "unknown";
    cipherSuite: "unknown";
    keyExchangeGroup: "unknown";
    alpn: "unknown";
    hybridPqObserved: false;
    evidenceSource: "browser_js_unavailable";
    note: string;
  };
}

export interface WebTransportProbeResult {
  supported: boolean;
  connected: boolean;
  url?: string;
  code?: WspErrorCode;
  reason?: string;
  tlsDiagnostics: BrowserCapabilities["tlsDiagnostics"];
}

export declare function sha256BytesSync(input: Uint8Array | string): Uint8Array;
export declare function hmacSha256Sync(keyBytes: Uint8Array | string, dataBytes: Uint8Array | string): Uint8Array;
export declare function deriveFrameMacKey(
  ikm: Uint8Array | string,
  sessionId: Uint8Array | string,
  authEpoch: bigint | number
): Uint8Array;
export declare function base64UrlEncode(bytes: Uint8Array | string): string;
export declare function base64UrlDecode(str: string): Uint8Array;
export declare function base64Encode(bytes: Uint8Array | string): string;
export declare function base64Decode(str: string): Uint8Array;

export declare function normalizeLimits(overrides?: Partial<WspLimits> & Record<string, unknown>): WspLimits;
export declare function resolveMsgType(msgType: MsgTypeCode | MsgTypeName): MsgTypeCode;
export declare function resolveMsgTypeV1(msgType: MsgTypeV1Code | MsgTypeV1Name): MsgTypeV1Code;
export declare function trafficClassForMsgType(
  msgType: MsgTypeV1Code | MsgTypeV1Name,
  payloadLen?: number
): 0 | 50 | 100;
export declare function isRequiredExtension(extId: number): boolean;
export declare function validateExtensions(
  extensions: ExtensionTlvInput[],
  limits?: Partial<WspLimits>
): Array<{ id: number; byteLength: number }>;
export declare function checkJsonDepth(value: unknown, maxDepth?: number): void;
export declare function parseBoundedJson(bytes: Uint8Array, limits?: Partial<WspLimits>): unknown;
export declare function canonicalizeJson<T>(value: T): T;
export declare function sha256Hex(bytes: Uint8Array | string): Promise<string>;
export declare function payloadFingerprint(action: string, payload: unknown): Promise<string>;

export declare function uleb128Len(value: bigint | number): number;
export declare function writeUleb128(value: bigint | number, out: number[]): void;
export declare function encodeUleb128(value: bigint | number): Uint8Array;
export declare function decodeUleb128(bytes: Uint8Array, offset?: number): { value: bigint; bytesRead: number };
export declare function zigzagEncode(n: bigint | number): bigint;
export declare function zigzagDecode(u: bigint | number): bigint;

export declare function encodeFrame(frame: EncodeFrameInput, limits?: Partial<WspLimits>): Uint8Array;
export declare function decodeFrame(
  bytes: Uint8Array,
  limits?: Partial<WspLimits>,
  options?: DecodeFrameOptions
): DecodedFrame;
export declare function encodeWsEnvelope(
  envelope: {
    v?: number;
    type?: MsgTypeName;
    msgType?: MsgTypeCode;
    op_id?: number;
    opId?: number;
    extensions?: ExtensionTlvInput[];
    payload?: unknown;
  },
  limits?: Partial<WspLimits>
): string;
export declare function decodeWsEnvelope(rawText: string, limits?: Partial<WspLimits>): WsEnvelope;

export declare function computeFrameMacSync(macCtx: FrameMacContext, headerAndPayload: Uint8Array): Uint8Array;
export declare function computeFrameMac(macCtx: FrameMacContext, headerAndPayload: Uint8Array): Promise<Uint8Array>;
export declare function verifyFrameMacSync(
  macCtx: FrameMacContext,
  headerAndPayload: Uint8Array,
  tag: Uint8Array
): void;
export declare function verifyFrameMac(
  macCtx: FrameMacContext,
  headerAndPayload: Uint8Array,
  tag: Uint8Array
): Promise<void>;
export declare function encodeFrameV1(
  frame: EncodeFrameV1Input,
  limits?: Partial<WspLimits>,
  macCtx?: FrameMacContext | null
): Uint8Array;
export declare function decodeFrameV1(
  bytes: Uint8Array,
  limits?: Partial<WspLimits>,
  options?: DecodeFrameV1Options
): DecodedFrameV1;

export declare function encodeBinaryJsonValue(val: unknown, maxDepth?: number): Uint8Array;
export declare function decodeBinaryJsonValue(bytes: Uint8Array, maxDepth?: number): unknown;
export declare function encodeQuoteDelta(quote: QuoteRecord, prevQuote: QuoteRecord): Uint8Array;
export declare function decodeQuoteDelta(bytes: Uint8Array, prevQuote: QuoteRecord): QuoteRecord;
export declare function encodePositionDelta(pos: PositionRecord, prevPos: PositionRecord): Uint8Array;
export declare function decodePositionDelta(bytes: Uint8Array, prevPos: PositionRecord): PositionRecord;

export declare class DeltaBaselineCache {
  constructor();
  clear(): void;
  seedFromSnapshot(resource: ResourceKind, records: RecordValue[]): void;
  get(resource: ResourceKind, key: string): RecordValue | undefined;
  encodePatch(patch: PatchMsg, allowDelta?: boolean): { bytes: Uint8Array; usedDelta: boolean };
  decodePatch(bytes: Uint8Array): PatchMsg;
}

export declare class SnapshotReassembler {
  constructor();
  isAssembling(): boolean;
  reset(): void;
  pushChunk(chunk: SnapshotChunkMsg): { snapshot: SnapshotMsg; readyPatches: PatchMsg[] } | null;
  pushPatch(patch: PatchMsg): PatchMsg | null;
}

export declare function encodeAuthReqBinary(req: { token: string; capabilities?: Capabilities | null }): Uint8Array;
export declare function decodeAuthReqBinary(bytes: Uint8Array): { token: string; capabilities: Capabilities | null };
export declare function encodeAuthOkBinary(resp: Record<string, unknown>): Uint8Array;
export declare function decodeAuthOkBinary(bytes: Uint8Array): Record<string, unknown>;
export declare function encodeSubscribeBinary(req: {
  resource: ResourceKind;
  since_revision?: number | bigint | null;
  epoch?: string | null;
}): Uint8Array;
export declare function decodeSubscribeBinary(bytes: Uint8Array): {
  resource: ResourceKind;
  since_revision: number | bigint | null;
  epoch: string | null;
};
export declare function encodeSnapshotBinary(snap: SnapshotMsg): Uint8Array;
export declare function decodeSnapshotBinary(bytes: Uint8Array): SnapshotMsg;
export declare function encodePatchFullBinary(patch: PatchMsg): Uint8Array;
export declare function decodePatchStatelessBinary(bytes: Uint8Array): PatchMsg;
export declare function encodeResetBinary(r: ResetMsg): Uint8Array;
export declare function decodeResetBinary(bytes: Uint8Array): ResetMsg;
export declare function encodeUnsubscribeBinary(resource: ResourceKind): Uint8Array;
export declare function decodeUnsubscribeBinary(bytes: Uint8Array): ResourceKind;
export declare function encodeInvokeBinary(req: Record<string, unknown>, limits?: Partial<WspLimits>): Uint8Array;
export declare function decodeInvokeBinary(bytes: Uint8Array, limits?: Partial<WspLimits>): Record<string, unknown>;
export declare function encodeActionStatusQueryBinary(q: { operation_id: string }): Uint8Array;
export declare function encodeActionRecordBinary(rec: Record<string, unknown>, limits?: Partial<WspLimits>): Uint8Array;
export declare function decodeActionStatusBinary(
  bytes: Uint8Array,
  limits?: Partial<WspLimits>
): Record<string, unknown>;
export declare function encodeAiContextReqBinary(req: Record<string, unknown>): Uint8Array;
export declare function encodeAiContextRevBinary(rev: Record<string, unknown>): Uint8Array;
export declare function decodeAiContextBinary(bytes: Uint8Array): Record<string, unknown>;
export declare function encodeAiInvokeBinary(req: Record<string, unknown>): Uint8Array;
export declare function decodeAiInvokeBinary(bytes: Uint8Array): Record<string, unknown>;
export declare function encodeAiEventBinary(ev: Record<string, unknown>): Uint8Array;
export declare function decodeAiEventBinary(bytes: Uint8Array): Record<string, unknown>;
export declare function encodeAiCancelBinary(req: { invocation_id: string }): Uint8Array;
export declare function decodeAiCancelBinary(bytes: Uint8Array): { invocation_id: string };
export declare function encodeCursorAckBinary(ack: {
  resource: ResourceKind;
  epoch: string;
  revision: number | bigint;
}): Uint8Array;
export declare function decodeCursorAckBinary(bytes: Uint8Array): {
  resource: ResourceKind;
  epoch: string;
  revision: number | bigint;
};
export declare function encodeErrorBinary(err: { code: WspErrorCode; message: string }): Uint8Array;
export declare function decodeErrorBinary(bytes: Uint8Array): { code: WspErrorCode; message: string };
export declare function encodeHeartbeatBinary(hb: {
  seq: number | bigint;
  sent_ms: number | bigint;
  is_pong?: boolean;
  cursor_digest?: string | null;
}): Uint8Array;
export declare function decodeHeartbeatBinary(bytes: Uint8Array): {
  seq: number | bigint;
  sent_ms: number | bigint;
  is_pong: boolean;
  cursor_digest: string | null;
};
export declare function encodeFlowCreditBinary(fc: {
  stream_op_id: number | bigint;
  credit_bytes: number | bigint;
  priority: number;
}): Uint8Array;
export declare function decodeFlowCreditBinary(bytes: Uint8Array): {
  stream_op_id: number | bigint;
  credit_bytes: number | bigint;
  priority: number;
};
export declare function encodeSessionResumeBinary(req: {
  session_id: string;
  auth_epoch: number | bigint;
  resume_token: string;
  token?: string | null;
  cursors?: Array<{ resource: ResourceKind; epoch: string; since_revision: number | bigint }>;
}): Uint8Array;
export declare function decodeSessionResumeBinary(bytes: Uint8Array): {
  session_id: string;
  auth_epoch: number | bigint;
  resume_token: string;
  token: string | null;
  cursors: Array<{ resource: ResourceKind; epoch: string; since_revision: number | bigint }>;
};
export declare function encodeSnapshotChunkBinary(chunk: SnapshotChunkMsg): Uint8Array;
export declare function decodeSnapshotChunkBinary(bytes: Uint8Array): SnapshotChunkMsg;

export declare class DeflateStreamEncoder {
  constructor();
  reset(): void;
  compressFrame(
    msgType: MsgTypeV1Code | MsgTypeV1Name,
    rawBytes: Uint8Array
  ): { bytes: Uint8Array; compressed: boolean };
}

export declare class DeflateStreamDecoder {
  constructor();
  reset(): void;
  decompressFrame(compressed: Uint8Array, maxDecodedBytes?: number): Uint8Array;
}

export declare function deflateFrameCompress(
  msgType: MsgTypeV1Code | MsgTypeV1Name,
  rawBytes: Uint8Array
): { bytes: Uint8Array; compressed: boolean };
export declare function deflateFrameDecompress(compressed: Uint8Array, maxDecodedBytes?: number): Uint8Array;
export declare function webDeflateFrameCompress(
  msgType: MsgTypeV1Code | MsgTypeV1Name,
  rawBytes: Uint8Array
): Promise<{ bytes: Uint8Array; compressed: boolean }>;
export declare function webDeflateFrameDecompress(
  compressed: Uint8Array,
  maxDecodedBytes?: number
): Promise<Uint8Array>;
export declare function getNodeZlibInterop(): Record<string, unknown> | null;

export declare class CodecStreamState {
  flags: Capabilities;
  limits: WspLimits;
  sendSeq: bigint;
  expectedRecvSeq: bigint;
  deflateEnc: DeflateStreamEncoder;
  deflateDec: DeflateStreamDecoder;
  sendDeltas: DeltaBaselineCache;
  recvDeltas: DeltaBaselineCache;
  constructor(options?: Partial<Capabilities> & Record<string, unknown>, limits?: Partial<WspLimits>);
  resetStream(): void;
  encodeFrame(
    msgType: MsgTypeV1Code | MsgTypeV1Name,
    streamOpId: bigint | number,
    rawPayload: Uint8Array,
    extraFlags?: number,
    extensions?: ExtensionTlvInput[],
    macCtx?: FrameMacContext | null
  ): Uint8Array;
  decodeFramePayload(frame: DecodedFrameV1): Uint8Array;
  encodePayload(
    msgType: MsgTypeV1Code | MsgTypeV1Name,
    obj: unknown
  ): { bytes: Uint8Array; flags: number };
  encodeMessage(
    msgType: MsgTypeV1Code | MsgTypeV1Name,
    streamOpId: bigint | number,
    obj: unknown,
    extensions?: ExtensionTlvInput[],
    macCtx?: FrameMacContext | null
  ): Uint8Array;
  decodeMessage(frame: DecodedFrameV1): unknown;
}

export declare function parseCapabilityToken(
  token: string,
  options?: {
    pinnedAlg?: "HS256" | "EdDSA";
    expectedAud?: string;
    nowMs?: number;
    allowExpired?: boolean;
    requiredScope?: string;
  }
): ParsedCapabilityToken;

export declare function verifyCapabilityToken(
  token: string,
  options: {
    pinnedAlg?: "HS256" | "EdDSA";
    expectedAud?: string;
    nowMs?: number;
    allowExpired?: boolean;
    requiredScope?: string;
    hmacKey?: Uint8Array | string;
    ed25519PublicKey?: Uint8Array | CryptoKey;
  }
): Promise<ParsedCapabilityToken>;

export declare function bytesToHex(bytes: Uint8Array): string;
export declare function hexToBytes(hex: string): Uint8Array;

export type TransportName = "webtransport" | "wss-bin" | "wss-json" | "h3-sse";

export declare class WspBrowserClient {
  readonly limits: WspLimits;
  authOk: Record<string, unknown> | null;
  binding: TransportName | null;
  wireMetrics: { bytesSent: number; bytesReceived: number; framesSent: number; framesReceived: number };
  constructor(options?: {
    limits?: Partial<WspLimits>;
    WebSocketImpl?: typeof WebSocket;
    WebTransportImpl?: typeof WebTransport;
    fetchImpl?: typeof fetch;
  });
  static detectCapabilities(env?: Record<string, unknown>): BrowserCapabilities;
  probeWebTransport(
    url?: string,
    options?: { serverCertificateHashes?: Array<Uint8Array | string | { algorithm?: string; value: Uint8Array | string }> }
  ): Promise<WebTransportProbeResult>;
  getCursors(): Array<{ resource: ResourceKind; epoch: string; since_revision: number | bigint }>;
  connect(config: {
    url?: string;
    urls?: Partial<Record<"webtransport" | "wss" | "wssBin" | "wssJson" | "h3Sse" | "h3", string>>;
    token: string;
    transports?: TransportName[];
    allowFallback?: boolean;
    serverCertificateHashes?: Array<Uint8Array | string | { algorithm?: string; value: Uint8Array | string }>;
    capabilities?: Partial<Capabilities>;
  }): Promise<Record<string, unknown>>;
  connectWebTransport(
    url: string,
    token: string,
    options?: {
      serverCertificateHashes?: Array<Uint8Array | string | { algorithm?: string; value: Uint8Array | string }>;
      capabilities?: Partial<Capabilities>;
    }
  ): Promise<Record<string, unknown>>;
  connectWebSocket(
    url: string,
    token: string,
    options?: {
      binary?: boolean;
      protocols?: string[];
      capabilities?: Partial<Capabilities>;
    }
  ): Promise<Record<string, unknown>>;
  connectH3Sse(baseUrl: string, token: string): Promise<Record<string, unknown>>;
  subscribe(
    req: { resource: ResourceKind; since_revision?: number; epoch?: string },
    handlers: {
      onEvent?: (env: WsEnvelope) => void;
      onError?: (err: Error) => void;
      onClose?: () => void;
    },
    extensions?: ExtensionTlvInput[]
  ): { opId: number; unsubscribe: () => void };
  resumeSession(
    handlersMap?: Record<string, { onEvent?: (env: WsEnvelope) => void; onError?: (err: Error) => void; onClose?: () => void }> | {
      onEvent?: (env: WsEnvelope) => void;
      onError?: (err: Error) => void;
      onClose?: () => void;
    },
    options?: {
      cursors?: Array<{ resource: ResourceKind; epoch: string; since_revision: number | bigint }>;
      token?: string;
    }
  ): Promise<{ opId: number; cursors: Array<{ resource: ResourceKind; epoch: string; since_revision: number | bigint }> }>;
  sendHeartbeat(seq?: number | bigint, cursorDigest?: string | null): Promise<Record<string, unknown>>;
  sendCursorAck(resource: ResourceKind, epoch: string, revision: number | bigint): Promise<void>;
  invokeAction(
    req: { operation_id: string; action: string; payload: unknown; inject_fault?: string },
    extensions?: ExtensionTlvInput[]
  ): Promise<Record<string, unknown>>;
  queryActionStatus(operationId: string): Promise<Record<string, unknown>>;
  aiContextOp(req: Record<string, unknown>): Promise<Record<string, unknown>>;
  aiInvoke(req: Record<string, unknown>): Promise<Array<Record<string, unknown>>>;
  aiCancel(invocationId: string): Promise<Array<Record<string, unknown>>>;
  close(): void;
}

export declare const WspClient: typeof WspBrowserClient;

export declare function quantizePrivacyLength(
  rawLen: number,
  kMinShift?: number,
  sigBits?: number
): number;
export declare function padPrivacyFrame(
  payload: Uint8Array | string,
  kMinShift?: number,
  sigBits?: number
): Uint8Array;
export declare function unpadPrivacyFrame(frame: Uint8Array): Uint8Array;

export interface DecodedAiTokenFrame {
  streamId: number;
  tokenSeq: number;
  seq: number;
  tokenId: number;
  lane: 1;
  finish: AiFinishReasonCode;
  flags: AiFinishReasonCode;
  logprobQ16: number;
  text: string;
  deltaUtf8: Uint8Array;
  bytesConsumed: number;
}

export declare function encodeAiTokenFrame(
  streamId: number,
  tokenSeq: number,
  tokenId: number,
  finish?: AiFinishReasonCode,
  text?: string | Uint8Array,
  logprobQ16?: number
): Uint8Array;

export declare function decodeAiTokenFrame(
  bytes: Uint8Array,
  options?: { offset?: number; exactLength?: boolean }
): DecodedAiTokenFrame;

export interface DecodedCancelEpochFrame {
  magic: "WE";
  streamId: number;
  newGenEpoch: number;
  flags: number;
  preemptLane0: boolean;
}

export declare function encodeCancelEpochFrame(
  streamId: number,
  newGenEpoch: number,
  flags?: number
): Uint8Array;

export declare function decodeCancelEpochFrame(bytes: Uint8Array): DecodedCancelEpochFrame;
