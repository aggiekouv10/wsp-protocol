export declare const ALPN_WSP_LAB: "wsp-lab/0";
export declare const ALPN_H3: "h3";
export declare const ALPN_HTTP11: "http/1.1";
export declare const ALPN_WSP_LAB_WIRE_BYTES: Uint8Array;

export declare const ENVELOPE_MAGIC: Uint8Array;
export declare const WIRE_VERSION: 1;
export declare const FLAG_HAS_EXTENSIONS: 1;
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

export declare const MsgType: Readonly<Record<MsgTypeName, MsgTypeCode>>;
export declare const MSG_TYPE_NAMES: Readonly<Record<MsgTypeCode, MsgTypeName>>;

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

export interface DecodeFrameOptions {
  parseJson?: boolean;
  exactLength?: boolean;
}

export interface WsEnvelope {
  v: number;
  type: MsgTypeName;
  msgType: MsgTypeCode;
  op_id: number;
  extensions: Array<{ id: number; value: number[] }>;
  skippedOptionalExtensions: Array<{ id: number; byteLength: number }>;
  payload: unknown;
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

export declare function normalizeLimits(overrides?: Partial<WspLimits> & Record<string, unknown>): WspLimits;
export declare function resolveMsgType(msgType: MsgTypeCode | MsgTypeName): MsgTypeCode;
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
export declare function bytesToHex(bytes: Uint8Array): string;
export declare function hexToBytes(hex: string): Uint8Array;

export declare class WspBrowserClient {
  readonly limits: WspLimits;
  authOk: Record<string, unknown> | null;
  binding: "wss-json" | null;
  constructor(options?: {
    limits?: Partial<WspLimits>;
    WebSocketImpl?: typeof WebSocket;
    WebTransportImpl?: typeof WebTransport;
  });
  static detectCapabilities(env?: Record<string, unknown>): BrowserCapabilities;
  probeWebTransport(url?: string): Promise<WebTransportProbeResult>;
  connectWebSocket(url: string, token: string): Promise<Record<string, unknown>>;
  subscribe(
    req: { resource: "quotes" | "positions"; since_revision?: number; epoch?: string },
    handlers: {
      onEvent?: (env: WsEnvelope) => void;
      onError?: (err: Error) => void;
      onClose?: () => void;
    },
    extensions?: ExtensionTlvInput[]
  ): { opId: number; unsubscribe: () => void };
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
