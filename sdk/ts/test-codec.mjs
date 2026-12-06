#!/usr/bin/env node
/**
 * Independent conformance test suite for `sdk/ts/wsp-codec.mjs`.
 *
 * Runnable directly via:
 *   node sdk/ts/test-codec.mjs
 *
 * Verifies:
 * - All 12 Phase 0 (`wsp-lab/0`) tests (100% backward compatibility)
 * - Canonical LEB128 varints & ZigZag (overflow, overlong, >10B rejections)
 * - `wsp/1` (`0x02`) WireFrameV1 envelope layout across all 19 MsgTypes (`0x01..0x13`),
 *   reserved flag rejection, compressed Auth rejection, pre-allocation bounds,
 *   and 16-byte direction-bound HMAC-SHA256 frame authentication + HKDF-SHA256
 * - Compact binary + field-level delta codec for all 19 MsgTypes (>80% savings on records)
 * - Pure-JS RFC 1951 (`deflate-raw`) streaming `Z_SYNC_FLUSH`, window-safe rollback bypass,
 *   Stored (`00`) / Fixed (`01`) / Dynamic (`10`) Huffman inflate, continuous decompression bomb guard,
 *   `node:zlib` cross-interop, and `CodecStreamState` `epoch_seq` verification
 * - Capability token parsing & HS256/EdDSA verification
 * - Unified `WspBrowserClient` / `WspClient` mock `wss-bin`, `WebTransport`, `h3-sse`, and
 *   explicit no-silent-downgrade behavior (`allowFallback: false`)
 * - Cross-check against `vectors/wire_vectors.json` (Phase 0 + any v1 vectors)
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import {
  ALPN_WSP_LAB,
  ALPN_WSP_LAB_WIRE_BYTES,
  ALPN_WSP_V1,
  ALPN_WSP_V1_WIRE_BYTES,
  AiFinishReason,
  AiLane,
  CANCEL_EPOCH_FLAG_PREEMPT_LANE0,
  CANCEL_EPOCH_MAGIC,
  CANCEL_EPOCH_WIRE_LEN,
  CodecStreamState,
  CompressionMode,
  DEFAULT_LIMITS,
  DeflateStreamDecoder,
  DeflateStreamEncoder,
  DeltaBaselineCache,
  ENVELOPE_MAGIC,
  ErrorCode,
  FLAG_AUTHENTICATED_MAC,
  FLAG_BINARY_PAYLOAD,
  FLAG_COMPRESSED,
  FLAG_DELTA_RECORD,
  FLAG_HAS_EXTENSIONS,
  FRAME_MAC_TAG_LEN,
  MAX_AI_PAYLOAD_BYTES,
  MSG_TYPE_NAMES,
  MSG_TYPE_NAMES_V1,
  MacDirection,
  MsgType,
  MsgTypeV1,
  RESERVED_OPTIONAL_EXT_IDS,
  SnapshotReassembler,
  SuperCodecMode,
  WIRE_VERSION,
  WIRE_VERSION_V1,
  WSP_ABI_VERSION,
  WSP_CAP_BATCH_DELTA,
  WSP_CAP_CODEC,
  WSP_CAP_HYPER_FRONTIER,
  WSP_CAP_PQ_TOKENS,
  WSP_CAP_QUIC_CLIENT,
  WSP_CAP_WSP_TP,
  WspBrowserClient,
  WspClient,
  WspError,
  base64UrlEncode,
  bytesToHex,
  checkJsonDepth,
  decodeAiCancelBinary,
  decodeAiContextBinary,
  decodeAiEventBinary,
  decodeAiInvokeBinary,
  decodeAiTokenFrame,
  decodeActionStatusBinary,
  decodeAuthOkBinary,
  decodeAuthReqBinary,
  decodeBinaryJsonValue,
  decodeCancelEpochFrame,
  decodeCursorAckBinary,
  decodeErrorBinary,
  decodeFlowCreditBinary,
  decodeFrame,
  decodeFrameV1,
  decodeHeartbeatBinary,
  decodeInvokeBinary,
  decodePatchStatelessBinary,
  decodePositionDelta,
  decodeQuoteDelta,
  decodeResetBinary,
  decodeSessionResumeBinary,
  decodeSnapshotBinary,
  decodeSnapshotChunkBinary,
  decodeSubscribeBinary,
  decodeUleb128,
  decodeUnsubscribeBinary,
  decodeWsEnvelope,
  deflateFrameCompress,
  deflateFrameDecompress,
  deriveFrameMacKey,
  encodeActionRecordBinary,
  encodeActionStatusQueryBinary,
  encodeAiCancelBinary,
  encodeAiContextReqBinary,
  encodeAiContextRevBinary,
  encodeAiEventBinary,
  encodeAiInvokeBinary,
  encodeAiTokenFrame,
  encodeAuthOkBinary,
  encodeAuthReqBinary,
  encodeBinaryJsonValue,
  encodeCancelEpochFrame,
  encodeCursorAckBinary,
  encodeErrorBinary,
  encodeFlowCreditBinary,
  encodeFrame,
  encodeFrameV1,
  encodeHeartbeatBinary,
  encodeInvokeBinary,
  encodePatchFullBinary,
  encodePositionDelta,
  encodeQuoteDelta,
  encodeResetBinary,
  encodeSessionResumeBinary,
  encodeSnapshotBinary,
  encodeSnapshotChunkBinary,
  encodeSubscribeBinary,
  encodeUleb128,
  encodeUnsubscribeBinary,
  encodeWsEnvelope,
  getNodeZlibInterop,
  hexToBytes,
  hmacSha256Sync,
  padPrivacyFrame,
  parseCapabilityToken,
  payloadFingerprint,
  quantizePrivacyLength,
  unpadPrivacyFrame,
  verifyCapabilityToken,
  webDeflateFrameCompress,
  webDeflateFrameDecompress,
  zigzagDecode,
  zigzagEncode,
} from "./wsp-codec.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, "..", "..");

const results = [];

async function test(name, fn) {
  try {
    await fn();
    results.push({ name, status: "PASS" });
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    results.push({ name, status: "FAIL", error: err?.stack ?? String(err) });
    console.error(`  [FAIL] ${name}\n    ${err?.message ?? err}`);
  }
}

function expectWspError(fn, expectedCode) {
  let caught = null;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  assert.ok(caught instanceof WspError, `Expected WspError(${expectedCode}), got ${caught}`);
  assert.equal(
    caught.code,
    expectedCode,
    `Expected error code ${expectedCode}, got ${caught.code} (${caught.message})`
  );
}

async function expectWspErrorAsync(fn, expectedCode) {
  let caught = null;
  try {
    await fn();
  } catch (err) {
    caught = err;
  }
  assert.ok(caught instanceof WspError, `Expected WspError(${expectedCode}), got ${caught}`);
  assert.equal(
    caught.code,
    expectedCode,
    `Expected error code ${expectedCode}, got ${caught.code} (${caught.message})`
  );
}

console.log("=== WSP Phase 0 + wsp/1 Independent JS/TS Wire Codec Test Suite ===");

// ============================================================================
// Phase 0 Tests (12/12 Preserved Intact)
// ============================================================================

await test("ALPN wire bytes match RFC 7301 length-prefixed wsp-lab/0", () => {
  assert.equal(ALPN_WSP_LAB, "wsp-lab/0");
  assert.equal(ALPN_WSP_LAB_WIRE_BYTES[0], 9);
  assert.equal(new TextDecoder().decode(ALPN_WSP_LAB_WIRE_BYTES.slice(1)), "wsp-lab/0");
});

await test("All 15 MsgTypes (0x01..0x0F) round-trip with exact header byte layout", () => {
  const entries = Object.entries(MsgType);
  assert.equal(entries.length, 15);
  for (const [name, code] of entries) {
    const opId = 0x0102_0304_0506_0700n + BigInt(code);
    const payload = { msg: name, unicode: "WSP-🚀-日本語", code };
    const encoded = encodeFrame({ msgType: code, streamOpId: opId, payload });

    assert.equal(encoded[0], ENVELOPE_MAGIC[0]);
    assert.equal(encoded[1], ENVELOPE_MAGIC[1]);
    assert.equal(encoded[2], WIRE_VERSION);
    assert.equal(encoded[3], code);
    assert.equal(encoded[4], 0x00);

    const dv = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength);
    assert.equal(dv.getBigUint64(5, false), opId);
    assert.equal(dv.getUint16(13, false), 0);
    const expectedPayloadLen = new TextEncoder().encode(JSON.stringify(payload)).byteLength;
    assert.equal(dv.getUint32(15, false), expectedPayloadLen);
    assert.equal(encoded.byteLength, 19 + expectedPayloadLen);

    const decoded = decodeFrame(encoded, DEFAULT_LIMITS, { exactLength: true });
    assert.equal(decoded.version, WIRE_VERSION);
    assert.equal(decoded.msgType, code);
    assert.equal(decoded.msgTypeName, name);
    assert.equal(decoded.streamOpId, opId);
    assert.deepEqual(decoded.payload, payload);
    assert.equal(decoded.bytesConsumed, encoded.byteLength);
  }
});

await test("GREASE-style reserved optional extension IDs (0x0A0A..0x7A7A) accepted and skipped", () => {
  assert.equal(RESERVED_OPTIONAL_EXT_IDS.length, 8);
  for (const extId of RESERVED_OPTIONAL_EXT_IDS) {
    const extVal = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
    const wire = encodeFrame({
      msgType: MsgType.Subscribe,
      streamOpId: 42n,
      extensions: [{ id: extId, value: extVal }],
      payload: { resource: "quotes" },
    });
    assert.equal(wire[4], FLAG_HAS_EXTENSIONS);
    const decoded = decodeFrame(wire, DEFAULT_LIMITS, { exactLength: true });
    assert.equal(decoded.extensions.length, 1);
    assert.equal(decoded.extensions[0].id, extId);
    assert.equal(bytesToHex(decoded.extensions[0].value), "deadbeef");
    assert.equal(decoded.skippedOptionalExtensions.length, 1);
    assert.equal(decoded.skippedOptionalExtensions[0].id, extId);
  }

  const combined = encodeFrame({
    msgType: MsgType.Invoke,
    streamOpId: 99n,
    extensions: RESERVED_OPTIONAL_EXT_IDS.map((id, idx) => ({
      id,
      value: new Uint8Array([idx, idx + 1]),
    })),
    payload: { operation_id: "op-grease-1", action: "noop", payload: {} },
  });
  const decCombined = decodeFrame(combined, DEFAULT_LIMITS, { exactLength: true });
  assert.equal(decCombined.extensions.length, 8);
  assert.equal(decCombined.skippedOptionalExtensions.length, 8);
});

await test("Unknown required extensions (bit 15 set) rejected with UNSUPPORTED_REQUIRED_FEATURE", () => {
  for (const reqId of [0x8000, 0x8001, 0x8a0a, 0xffff]) {
    const wire = encodeFrame({
      msgType: MsgType.Auth,
      streamOpId: 1n,
      extensions: [{ id: reqId, value: new Uint8Array([1, 2, 3]) }],
      payload: { token: "tok-00" },
    });
    expectWspError(() => decodeFrame(wire), ErrorCode.UNSUPPORTED_REQUIRED_FEATURE);
  }
});

await test("Pre-allocation bounds enforcement rejects malicious 2 GiB length header immediately", () => {
  const malicious = new Uint8Array(19);
  malicious[0] = 0x57;
  malicious[1] = 0x53;
  malicious[2] = 0x01;
  malicious[3] = MsgType.Auth;
  malicious[4] = 0x00;
  const dv = new DataView(malicious.buffer);
  dv.setBigUint64(5, 1n, false);
  dv.setUint16(13, 0, false);
  dv.setUint32(15, 0x7fff_ffff, false);

  expectWspError(() => decodeFrame(malicious), ErrorCode.FRAME_TOO_LARGE);
});

await test("Over-limit maxFrameBytes, maxDecodedBytes, maxExtensionsPerFrame, maxExtensionValueBytes", () => {
  const bigStr = "a".repeat(DEFAULT_LIMITS.maxFrameBytes);
  expectWspError(
    () => encodeFrame({ msgType: MsgType.Patch, streamOpId: 7n, payload: { s: bigStr } }),
    ErrorCode.FRAME_TOO_LARGE
  );

  const smallFrame = encodeFrame({
    msgType: MsgType.Patch,
    streamOpId: 8n,
    payload: { data: "x".repeat(120) },
  });
  expectWspError(
    () => decodeFrame(smallFrame, { maxFrameBytes: 4096, maxDecodedBytes: 64 }),
    ErrorCode.PAYLOAD_TOO_LARGE
  );

  const tooManyExts = Array.from({ length: 17 }, (_, i) => ({
    id: 0x0100 + i,
    value: new Uint8Array([1]),
  }));
  expectWspError(
    () => encodeFrame({ msgType: MsgType.Auth, streamOpId: 1n, extensions: tooManyExts, payload: {} }),
    ErrorCode.EXTENSION_LIMIT_EXCEEDED
  );

  const rawTooMany = new Uint8Array(19);
  rawTooMany.set([0x57, 0x53, 0x01, MsgType.Auth, FLAG_HAS_EXTENSIONS], 0);
  new DataView(rawTooMany.buffer).setUint16(13, 17, false);
  expectWspError(() => decodeFrame(rawTooMany), ErrorCode.EXTENSION_LIMIT_EXCEEDED);

  expectWspError(
    () =>
      encodeFrame({
        msgType: MsgType.Auth,
        streamOpId: 1n,
        extensions: [{ id: 0x0a0a, value: new Uint8Array(1025) }],
        payload: {},
      }),
    ErrorCode.EXTENSION_LIMIT_EXCEEDED
  );

  const rawBigExt = new Uint8Array(23);
  rawBigExt.set([0x57, 0x53, 0x01, MsgType.Auth, FLAG_HAS_EXTENSIONS], 0);
  const dvExt = new DataView(rawBigExt.buffer);
  dvExt.setUint16(13, 1, false);
  dvExt.setUint16(15, 0x0a0a, false);
  dvExt.setUint16(17, 1025, false);
  expectWspError(() => decodeFrame(rawBigExt), ErrorCode.EXTENSION_LIMIT_EXCEEDED);
});

await test("JSON depth boundary: depth 16 accepted, depth 17 rejected with JSON_DEPTH_EXCEEDED", () => {
  function makeNested(depth) {
    let cur = 1;
    for (let i = 1; i < depth; i++) {
      cur = { a: cur };
    }
    return cur;
  }

  const depth16 = makeNested(16);
  checkJsonDepth(depth16, 16);
  const wire16 = encodeFrame({ msgType: MsgType.Invoke, streamOpId: 16n, payload: depth16 });
  const dec16 = decodeFrame(wire16);
  assert.deepEqual(dec16.payload, depth16);

  const depth17 = makeNested(17);
  expectWspError(() => checkJsonDepth(depth17, 16), ErrorCode.JSON_DEPTH_EXCEEDED);
  expectWspError(
    () => encodeFrame({ msgType: MsgType.Invoke, streamOpId: 17n, payload: depth17 }),
    ErrorCode.JSON_DEPTH_EXCEEDED
  );

  const rawJson17 = new TextEncoder().encode(JSON.stringify(depth17));
  const wire17 = encodeFrame({ msgType: MsgType.Invoke, streamOpId: 17n, payload: rawJson17 });
  expectWspError(() => decodeFrame(wire17), ErrorCode.JSON_DEPTH_EXCEEDED);
});

await test("Negative wire vectors: bad magic, version, msgType, flags mismatch, truncation, bad UTF-8/JSON", () => {
  const valid = encodeFrame({ msgType: MsgType.Auth, streamOpId: 1n, payload: { token: "t" } });

  const badMagic = valid.slice();
  badMagic[0] = 0x00;
  expectWspError(() => decodeFrame(badMagic), ErrorCode.INVALID_FRAME);

  const badVer = valid.slice();
  badVer[2] = 0x02;
  expectWspError(() => decodeFrame(badVer), ErrorCode.UNSUPPORTED_REQUIRED_FEATURE);

  const badType = valid.slice();
  badType[3] = 0x10;
  expectWspError(() => decodeFrame(badType), ErrorCode.INVALID_FRAME);

  const badFlags = encodeFrame({
    msgType: MsgType.Auth,
    streamOpId: 1n,
    extensions: [{ id: 0x0a0a, value: new Uint8Array([1]) }],
    payload: { token: "t" },
  });
  badFlags[4] = 0x00;
  expectWspError(() => decodeFrame(badFlags), ErrorCode.INVALID_FRAME);

  expectWspError(() => decodeFrame(valid.slice(0, 14)), ErrorCode.INVALID_FRAME);
  expectWspError(() => decodeFrame(valid.slice(0, valid.byteLength - 1)), ErrorCode.INVALID_FRAME);

  const badUtf8 = encodeFrame({
    msgType: MsgType.Error,
    streamOpId: 5n,
    payload: new Uint8Array([0xff, 0xfe, 0xfd]),
  });
  expectWspError(() => decodeFrame(badUtf8), ErrorCode.INVALID_FRAME);

  const badJson = encodeFrame({
    msgType: MsgType.Error,
    streamOpId: 5n,
    payload: new TextEncoder().encode("{not_json"),
  });
  expectWspError(() => decodeFrame(badJson), ErrorCode.INVALID_FRAME);
});

await test("WebSocket wss-json envelope parity & extension enforcement", () => {
  const txt = encodeWsEnvelope({
    type: "Subscribe",
    op_id: 3,
    extensions: [{ id: 0x2a2a, value: new Uint8Array([7, 8]) }],
    payload: { resource: "quotes", since_revision: 10 },
  });
  const dec = decodeWsEnvelope(txt);
  assert.equal(dec.v, WIRE_VERSION);
  assert.equal(dec.type, "Subscribe");
  assert.equal(dec.msgType, MsgType.Subscribe);
  assert.equal(dec.op_id, 3);
  assert.equal(dec.skippedOptionalExtensions.length, 1);

  const reqTxt = encodeWsEnvelope({
    type: "Subscribe",
    op_id: 4,
    extensions: [{ id: 0x8001, value: new Uint8Array([1]) }],
    payload: { resource: "quotes" },
  });
  expectWspError(() => decodeWsEnvelope(reqTxt), ErrorCode.UNSUPPORTED_REQUIRED_FEATURE);
});

await test("Canonical JSON SHA-256 payloadFingerprint is key-order invariant", async () => {
  const fp1 = await payloadFingerprint("place_simulated_order", {
    symbol: "POS00",
    delta_qty: 5,
    nested: { b: 2, a: 1 },
  });
  const fp2 = await payloadFingerprint("place_simulated_order", {
    nested: { a: 1, b: 2 },
    delta_qty: 5,
    symbol: "POS00",
  });
  assert.equal(fp1, fp2);
  assert.equal(fp1.length, 64);
});

await test("WspBrowserClient capability detection reports TLS parameters honestly without fabrication", async () => {
  const caps = WspBrowserClient.detectCapabilities({ WebSocket: undefined, WebTransport: undefined });
  assert.equal(caps.webSocketAvailable, false);
  assert.equal(caps.webTransportAvailable, false);
  assert.equal(caps.nativeQuicWspSupported, false);
  assert.equal(caps.tlsDiagnostics.tlsVersion, "unknown");
  assert.equal(caps.tlsDiagnostics.cipherSuite, "unknown");
  assert.equal(caps.tlsDiagnostics.keyExchangeGroup, "unknown");
  assert.equal(caps.tlsDiagnostics.hybridPqObserved, false);
  assert.equal(caps.tlsDiagnostics.evidenceSource, "browser_js_unavailable");

  const client = new WspBrowserClient({ WebSocketImpl: undefined, WebTransportImpl: undefined });
  const probe = await client.probeWebTransport("https://127.0.0.1:4433/wsp");
  assert.equal(probe.supported, false);
  assert.equal(probe.connected, false);
  assert.equal(probe.code, ErrorCode.UNSUPPORTED_REQUIRED_FEATURE);
});

// ============================================================================
// wsp/1 (0x02) Parity & Modern SDK Tests
// ============================================================================

await test("wsp/1 ALPN wire bytes, canonical LEB128 varints & ZigZag parity", () => {
  assert.equal(ALPN_WSP_V1, "wsp/1");
  assert.equal(ALPN_WSP_V1_WIRE_BYTES[0], 5);
  assert.equal(new TextDecoder().decode(ALPN_WSP_V1_WIRE_BYTES.slice(1)), "wsp/1");

  const cases = [
    0n,
    1n,
    127n,
    128n,
    16_383n,
    16_384n,
    0xffff_ffffn,
    (1n << 63n) - 1n,
    0xffff_ffff_ffff_ffffn,
  ];
  for (const v of cases) {
    const enc = encodeUleb128(v);
    assert.ok(enc.byteLength <= 10);
    const dec = decodeUleb128(enc);
    assert.equal(dec.value, v);
    assert.equal(dec.bytesRead, enc.byteLength);
  }

  // Overlong / non-minimal encodings MUST be rejected
  expectWspError(() => decodeUleb128(new Uint8Array([0x80, 0x00])), ErrorCode.INVALID_FRAME);
  expectWspError(() => decodeUleb128(new Uint8Array([0x81, 0x80, 0x00])), ErrorCode.INVALID_FRAME);
  // >10 bytes MUST be rejected
  expectWspError(() => decodeUleb128(new Uint8Array(11).fill(0x80)), ErrorCode.INVALID_FRAME);
  // Overflow on 10th byte (> 0x01) MUST be rejected
  const overflow10 = new Uint8Array(10).fill(0xff);
  overflow10[9] = 0x02;
  expectWspError(() => decodeUleb128(overflow10), ErrorCode.INVALID_FRAME);
  // Truncated / empty MUST be rejected
  expectWspError(() => decodeUleb128(new Uint8Array([0x80])), ErrorCode.INVALID_FRAME);
  expectWspError(() => decodeUleb128(new Uint8Array(0)), ErrorCode.INVALID_FRAME);

  // ZigZag 64-bit round-trip
  assert.equal(zigzagEncode(0n), 0n);
  assert.equal(zigzagEncode(-1n), 1n);
  assert.equal(zigzagEncode(1n), 2n);
  assert.equal(zigzagEncode(-2n), 3n);
  for (const n of [
    0n,
    -1n,
    1n,
    -2n,
    2n,
    -123_456_789n,
    123_456_789n,
    -0x8000_0000_0000_0000n,
    0x7fff_ffff_ffff_ffffn,
  ]) {
    assert.equal(zigzagDecode(zigzagEncode(n)), n);
  }
});

await test("WireFrameV1 (0x02) all 19 MsgTypes, 8B min overhead, bounds, reserved flags, compressed Auth, MAC", () => {
  assert.equal(Object.keys(MsgTypeV1).length, 19);

  // 8-byte header + 3-byte payload = 11 bytes (matching tests/core_v1_tests.rs!)
  const hbFrame = encodeFrameV1({
    msgType: MsgTypeV1.Heartbeat,
    streamOpId: 1n,
    epochSeq: 0n,
    payload: new Uint8Array([1, 2, 3]),
  });
  assert.equal(hbFrame.byteLength, 11);
  const decHb = decodeFrameV1(hbFrame);
  assert.equal(decHb.version, WIRE_VERSION_V1);
  assert.equal(decHb.msgType, MsgTypeV1.Heartbeat);
  assert.deepEqual(decHb.payloadBytes, new Uint8Array([1, 2, 3]));

  for (const [name, code] of Object.entries(MsgTypeV1)) {
    const wire = encodeFrameV1({
      msgType: code,
      streamOpId: 500n + BigInt(code),
      epochSeq: BigInt(code),
      extensions: [{ id: 0x0a0a, value: new Uint8Array([code]) }],
      payload: new Uint8Array([0xaa, code]),
    });
    const dec = decodeFrameV1(wire);
    assert.equal(dec.msgType, code);
    assert.equal(dec.msgTypeName, name);
    assert.equal(dec.streamOpId, 500n + BigInt(code));
    assert.equal(dec.epochSeq, BigInt(code));
    assert.equal(dec.extensions.length, 1);
    assert.deepEqual(dec.payloadBytes, new Uint8Array([0xaa, code]));
  }

  // Nonzero reserved flag bits (0x40, 0x80) rejected
  const badFlags = hbFrame.slice();
  badFlags[4] |= 0x40;
  expectWspError(() => decodeFrameV1(badFlags), ErrorCode.INVALID_FRAME);

  // Compressed Auth rejected on both encode & decode
  expectWspError(
    () =>
      encodeFrameV1({
        msgType: MsgTypeV1.Auth,
        flags: FLAG_COMPRESSED,
        streamOpId: 1n,
        epochSeq: 0n,
        payload: new Uint8Array([1, 2, 3]),
      }),
    ErrorCode.INVALID_FRAME
  );
  const authCompRaw = hbFrame.slice();
  authCompRaw[3] = MsgTypeV1.Auth;
  authCompRaw[4] = FLAG_COMPRESSED;
  expectWspError(() => decodeFrameV1(authCompRaw), ErrorCode.INVALID_FRAME);

  // Pre-allocation bounds: huge payloadLen rejected BEFORE allocation
  const bombHdr = new Uint8Array([
    0x57, 0x53, WIRE_VERSION_V1, MsgTypeV1.Invoke, 0x00,
    0x01, 0x00,
    ...encodeUleb128(DEFAULT_LIMITS.maxDecodedBytes + 1000),
  ]);
  expectWspError(() => decodeFrameV1(bombHdr), ErrorCode.PAYLOAD_TOO_LARGE);

  // Authenticated MAC + direction anti-reflection + tamper + MAC stripping
  const key = new Uint8Array(32).fill(0x42);
  const sessionId = "0123456789abcdef";
  const c2s = { key, sessionId, authEpoch: 7, direction: MacDirection.ClientToServer };
  const s2c = { key, sessionId, authEpoch: 7, direction: MacDirection.ServerToClient };

  const wireMac = encodeFrameV1(
    { msgType: MsgTypeV1.Heartbeat, streamOpId: 1n, epochSeq: 0n, payload: new Uint8Array([1, 2, 3]) },
    DEFAULT_LIMITS,
    c2s
  );
  assert.equal(wireMac.byteLength, 11 + FRAME_MAC_TAG_LEN);
  const ok = decodeFrameV1(wireMac, DEFAULT_LIMITS, { macCtx: c2s });
  assert.ok(ok.macTag instanceof Uint8Array);
  assert.notEqual(ok.flags & FLAG_AUTHENTICATED_MAC, 0);

  // Cross-direction reflection MUST fail
  expectWspError(() => decodeFrameV1(wireMac, DEFAULT_LIMITS, { macCtx: s2c }), ErrorCode.UNAUTHORIZED);
  // Tampered payload MUST fail
  const tampered = wireMac.slice();
  tampered[9] ^= 0xff;
  expectWspError(() => decodeFrameV1(tampered, DEFAULT_LIMITS, { macCtx: c2s }), ErrorCode.UNAUTHORIZED);
  // MAC-stripping downgrade MUST fail
  expectWspError(() => decodeFrameV1(hbFrame, DEFAULT_LIMITS, { macCtx: c2s }), ErrorCode.UNAUTHORIZED);
});

await test("Compact binary + delta schemas for all 19 MsgTypes, >80% savings, depth 16/17, SnapshotReassembler", () => {
  // 0x01 Auth & 0x02 AuthOk
  const authReq = {
    token: "tok-tenant-a-client-00",
    capabilities: {
      compact_binary_delta: true,
      compression_mode: CompressionMode.DEFLATE_STREAM,
      stream_isolation: true,
      auth_mac: true,
      fast_resume_pipelining: true,
    },
  };
  assert.deepEqual(decodeAuthReqBinary(encodeAuthReqBinary(authReq)), authReq);

  const authOk = {
    principal_id: "client-00",
    tenant_id: "tenant-a",
    auth_epoch: 3,
    tls: {
      binding: "webtransport",
      alpn: "h3",
      tls_version: "TLSv1_3",
      cipher_suite: "TLS_AES_256_GCM_SHA384",
      key_exchange_group: "X25519",
      early_data_enabled: false,
      hybrid_pq_observed: false,
      evidence_source: "test",
    },
    session_id: "deadbeef",
    resume_token: "res-tok",
    negotiated: authReq.capabilities,
    frame_mac_key_b64: "AAAA",
  };
  assert.deepEqual(decodeAuthOkBinary(encodeAuthOkBinary(authOk)), authOk);

  // 0x03 Subscribe
  const sub = { resource: "positions", since_revision: 42, epoch: "e1" };
  assert.deepEqual(decodeSubscribeBinary(encodeSubscribeBinary(sub)), sub);

  // 0x04 Snapshot + 0x05 Patch + Quote/Position Delta (>80% savings vs JSON)
  const q0 = {
    kind: "quote",
    symbol: "SYM005",
    bid_cents: 10_123,
    ask_cents: 10_127,
    last_cents: 10_125,
    volume: 1_050,
    ts_ms: 1_700_000_000_000,
    seq: 10,
    note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001",
  };
  const q1 = { ...q0, bid_cents: 10_124, ask_cents: 10_128, last_cents: 10_126, volume: 1_060, ts_ms: 1_700_000_000_020, seq: 11 };
  const qJsonLen = new TextEncoder().encode(JSON.stringify(q1)).byteLength;
  const qDelta = encodeQuoteDelta(q1, q0);
  assert.ok(qDelta.byteLength * 5 < qJsonLen, `Quote delta ${qDelta.byteLength}B vs JSON ${qJsonLen}B`);
  assert.deepEqual(decodeQuoteDelta(qDelta, q0), q1);

  const p0 = {
    kind: "position",
    account_id: "client-00",
    tenant_id: "tenant-a",
    symbol: "POS03",
    qty: 130,
    avg_price_cents: 10_150,
    unrealized_pnl_cents: 0,
    margin_used_cents: 28_000,
    updated_rev: 5,
  };
  const p1 = { ...p0, qty: 135, unrealized_pnl_cents: 250, updated_rev: 6 };
  const pJsonLen = new TextEncoder().encode(JSON.stringify(p1)).byteLength;
  const pDelta = encodePositionDelta(p1, p0);
  assert.ok(pDelta.byteLength * 5 < pJsonLen, `Position delta ${pDelta.byteLength}B vs JSON ${pJsonLen}B`);
  assert.deepEqual(decodePositionDelta(pDelta, p0), p1);

  const snap = { resource: "quotes", epoch: "e1", revision: 10, records: [q0] };
  assert.deepEqual(decodeSnapshotBinary(encodeSnapshotBinary(snap)), snap);

  // DeltaBaselineCache full-record fallback then delta
  const sendCache = new DeltaBaselineCache();
  const recvCache = new DeltaBaselineCache();
  const patch1 = { resource: "quotes", epoch: "e1", base_revision: 10, end_revision: 11, ops: [{ revision: 11, key: "SYM005", value: q1 }] };
  const p1Res = sendCache.encodePatch(patch1, true);
  assert.equal(p1Res.usedDelta, false);
  assert.deepEqual(recvCache.decodePatch(p1Res.bytes), patch1);

  const q2 = { ...q1, bid_cents: 10_125, seq: 12 };
  const patch2 = { resource: "quotes", epoch: "e1", base_revision: 11, end_revision: 12, ops: [{ revision: 12, key: "SYM005", value: q2 }] };
  const p2Res = sendCache.encodePatch(patch2, true);
  assert.equal(p2Res.usedDelta, true);
  assert.ok(p2Res.bytes.byteLength < p1Res.bytes.byteLength);
  assert.deepEqual(recvCache.decodePatch(p2Res.bytes), patch2);
  assert.deepEqual(decodePatchStatelessBinary(encodePatchFullBinary(patch1)), patch1);

  // 0x06 Reset & 0x07 Unsubscribe
  const rst = { resource: "quotes", reason: "epoch", current_epoch: "e2", current_revision: 99 };
  assert.deepEqual(decodeResetBinary(encodeResetBinary(rst)), rst);
  assert.equal(decodeUnsubscribeBinary(encodeUnsubscribeBinary("positions")), "positions");

  // 0x08 Invoke & Binary JSON depth 16 vs 17
  const inv = {
    operation_id: "op-1",
    action: "place_order",
    payload: { symbol: "POS00", delta_qty: -5, ratio: 1.25, ok: true, extra: null, tags: [1, "a"] },
    inject_fault: "drop_reply_after_commit",
  };
  assert.deepEqual(decodeInvokeBinary(encodeInvokeBinary(inv)), inv);

  let depth16 = 1;
  for (let i = 1; i < 16; i++) depth16 = { a: depth16 };
  assert.deepEqual(decodeBinaryJsonValue(encodeBinaryJsonValue(depth16, 16), 16), depth16);
  const depth17 = { a: depth16 };
  expectWspError(() => encodeBinaryJsonValue(depth17, 16), ErrorCode.JSON_DEPTH_EXCEEDED);
  const encDepth17WithHighMax = encodeBinaryJsonValue(depth17, 20);
  expectWspError(() => decodeBinaryJsonValue(encDepth17WithHighMax, 16), ErrorCode.JSON_DEPTH_EXCEEDED);

  // 0x09 ActionStatus
  assert.deepEqual(
    decodeActionStatusBinary(encodeActionStatusQueryBinary({ operation_id: "op-1" })),
    { kind: "query", operation_id: "op-1" }
  );
  const actRec = {
    operation_id: "op-1",
    tenant_id: "tenant-a",
    principal_id: "client-00",
    action: "place_order",
    payload_fingerprint: "abc",
    status: "committed",
    effect_count: 1,
    result: { new_qty: 105 },
    updated_at_ms: 123456,
  };
  assert.deepEqual(decodeActionStatusBinary(encodeActionRecordBinary(actRec)), { kind: "record", ...actRec });

  // 0x0A AiContextOp, 0x0B AiInvoke, 0x0C AiEvent, 0x0D AiCancel
  const aiReq = { op: "append", context_id: "c1", parent_revision_id: "rev-1", delta: "extra" };
  assert.deepEqual(decodeAiContextBinary(encodeAiContextReqBinary(aiReq)), aiReq);
  const aiRev = {
    context_id: "c1",
    revision_id: "rev-2",
    parent_revision_id: "rev-1",
    tenant_id: "tenant-a",
    principal_id: "client-00",
    sha256_digest: "deadbeef",
    bytes: 42,
    simulated: true,
  };
  assert.deepEqual(decodeAiContextBinary(encodeAiContextRevBinary(aiRev)), aiRev);
  const ainv = {
    invocation_id: "i1",
    context_id: "c1",
    revision_id: "rev-2",
    prompt: "hi",
    output_mode: "utf8_text",
    tokenizer_id: null,
    since_seq: 3,
  };
  assert.deepEqual(decodeAiInvokeBinary(encodeAiInvokeBinary(ainv)), ainv);
  const aev = {
    invocation_id: "i1",
    seq: 4,
    kind: "tool_call_partial",
    text: "東京 🚀",
    committed: false,
    simulated: true,
    provider: "fixture",
  };
  assert.deepEqual(decodeAiEventBinary(encodeAiEventBinary(aev)), aev);
  assert.deepEqual(decodeAiCancelBinary(encodeAiCancelBinary({ invocation_id: "i1" })), { invocation_id: "i1" });

  // 0x0E..0x13
  const ack = { resource: "quotes", epoch: "e1", revision: 77 };
  assert.deepEqual(decodeCursorAckBinary(encodeCursorAckBinary(ack)), ack);
  const errMsg = { code: ErrorCode.REVOKED, message: "bye" };
  assert.deepEqual(decodeErrorBinary(encodeErrorBinary(errMsg)), errMsg);
  const hb = { seq: 9, sent_ms: 9999, is_pong: true, cursor_digest: "abc" };
  assert.deepEqual(decodeHeartbeatBinary(encodeHeartbeatBinary(hb)), hb);
  const fc = { stream_op_id: 5, credit_bytes: 65536, priority: -10 };
  assert.deepEqual(decodeFlowCreditBinary(encodeFlowCreditBinary(fc)), fc);
  const sr = {
    session_id: "sid",
    auth_epoch: 2,
    resume_token: "rt",
    token: null,
    cursors: [{ resource: "quotes", epoch: "e1", since_revision: 12 }],
  };
  assert.deepEqual(decodeSessionResumeBinary(encodeSessionResumeBinary(sr)), sr);
  const sc = {
    resource: "positions",
    epoch: "e1",
    revision: 5,
    chunk_index: 0,
    total_chunks: 2,
    records: [p1],
  };
  assert.deepEqual(decodeSnapshotChunkBinary(encodeSnapshotChunkBinary(sc)), sc);

  // SnapshotReassembler out-of-order chunks & early Patch buffering
  const reasm = new SnapshotReassembler();
  assert.equal(reasm.pushChunk({ resource: "quotes", epoch: "e1", revision: 5, chunk_index: 1, total_chunks: 2, records: [q1] }), null);
  assert.equal(reasm.isAssembling(), true);
  assert.equal(reasm.pushPatch({ resource: "quotes", epoch: "e1", base_revision: 5, end_revision: 6, ops: [] }), null);
  const done = reasm.pushChunk({ resource: "quotes", epoch: "e1", revision: 5, chunk_index: 0, total_chunks: 2, records: [q0] });
  assert.ok(done);
  assert.deepEqual(done.snapshot.records, [q0, q1]);
  assert.equal(done.readyPatches.length, 1);
  assert.equal(reasm.isAssembling(), false);
});

await test("Pure-JS RFC 1951 deflate/inflate, window-safe bypass, bomb guard, node:zlib interop & CodecStreamState", async () => {
  const enc = new DeflateStreamEncoder();
  const dec = new DeflateStreamDecoder();
  const template = new TextEncoder().encode(
    '{"resource":"quotes","epoch":"e1","symbol":"SYM000","note":"WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001","bid":10000}'
  );

  let firstLen = 0;
  let laterLen = 0;
  for (let i = 0; i < 10; i++) {
    const msg = new TextEncoder().encode(
      `${new TextDecoder().decode(template)}_${i}`
    );
    const { bytes: comp, compressed } = enc.compressFrame(MsgTypeV1.Patch, msg);
    assert.equal(compressed, true);
    assert.deepEqual(comp.slice(-4), new Uint8Array([0x00, 0x00, 0xff, 0xff]));
    if (i === 0) firstLen = comp.byteLength;
    else laterLen = comp.byteLength;
    const decomp = dec.decompressFrame(comp, DEFAULT_LIMITS.maxDecodedBytes);
    assert.deepEqual(decomp, msg);

    // Auth MUST NEVER compress (CRIME/BREACH mitigation)
    const authRaw = new TextEncoder().encode('{"token":"tok-tenant-a-client-00"}');
    const authOut = enc.compressFrame(MsgTypeV1.Auth, authRaw);
    assert.equal(authOut.compressed, false);
    assert.deepEqual(authOut.bytes, authRaw);

    // Incompressible tiny frame bypass MUST NOT desync 32 KiB window!
    const tiny = new Uint8Array([0xa5, 0x5a, i]);
    const tinyOut = enc.compressFrame(MsgTypeV1.Heartbeat, tiny);
    assert.equal(tinyOut.compressed, false);
    assert.deepEqual(tinyOut.bytes, tiny);
  }
  assert.ok(laterLen < firstLen, `Expected sliding window gain: later=${laterLen} < first=${firstLen}`);

  // Stateless DeflateFrame + Web CompressionStream helper
  const big = new Uint8Array(template.byteLength * 8);
  for (let i = 0; i < 8; i++) big.set(template, i * template.byteLength);
  const fComp = deflateFrameCompress(MsgTypeV1.Snapshot, big);
  assert.equal(fComp.compressed, true);
  assert.ok(fComp.bytes.byteLength < big.byteLength / 2);
  assert.deepEqual(deflateFrameDecompress(fComp.bytes, 262_144), big);
  assert.equal(deflateFrameCompress(MsgTypeV1.Auth, big).compressed, false);

  const webComp = await webDeflateFrameCompress(MsgTypeV1.Snapshot, big);
  assert.equal(webComp.compressed, true);
  assert.deepEqual(await webDeflateFrameDecompress(webComp.bytes, 262_144), big);

  // Stored block (BTYPE=00)
  const stored = new Uint8Array([0x01, 0x05, 0x00, 0xfa, 0xff, 104, 101, 108, 108, 111]);
  assert.equal(new TextDecoder().decode(deflateFrameDecompress(stored, 1024)), "hello");

  // Dynamic Huffman (BTYPE=10) via node:zlib cross-interop!
  const dynInput = new TextEncoder().encode(
    Array.from({ length: 120 }, (_, i) => `row=${i % 7};sym=SYM00${i % 5};bid=${10000 + i};`).join("")
  );
  const zlibDynComp = new Uint8Array(zlib.deflateRawSync(dynInput, { level: 9 }));
  assert.deepEqual(deflateFrameDecompress(zlibDynComp, 262_144), dynInput);
  // And pure-JS deflate -> node:zlib inflate!
  const jsComp = deflateFrameCompress(MsgTypeV1.Snapshot, dynInput);
  assert.equal(jsComp.compressed, true);
  assert.deepEqual(new Uint8Array(zlib.inflateRawSync(jsComp.bytes)), dynInput);
  assert.ok(getNodeZlibInterop() !== null);

  // Decompression bomb guard: 300 KiB zeros compressed -> aborted at 262,144 with PAYLOAD_TOO_LARGE
  const bombComp = deflateFrameCompress(MsgTypeV1.Snapshot, new Uint8Array(300_000));
  assert.equal(bombComp.compressed, true);
  assert.ok(bombComp.bytes.byteLength < 2000);
  expectWspError(
    () => deflateFrameDecompress(bombComp.bytes, 262_144),
    ErrorCode.PAYLOAD_TOO_LARGE
  );

  // CodecStreamState epoch_seq verification
  const opts = {
    compact_binary_delta: true,
    compression_mode: CompressionMode.DEFLATE_STREAM,
    stream_isolation: true,
  };
  const sender = new CodecStreamState(opts, DEFAULT_LIMITS);
  const receiver = new CodecStreamState(opts, DEFAULT_LIMITS);
  const f0 = sender.encodeFrame(MsgTypeV1.Heartbeat, 1n, new TextEncoder().encode("ping"));
  const f1 = sender.encodeFrame(MsgTypeV1.Heartbeat, 1n, new TextEncoder().encode("pong"));
  expectWspError(() => receiver.decodeFramePayload(decodeFrameV1(f1)), ErrorCode.INVALID_FRAME);
  assert.equal(new TextDecoder().decode(receiver.decodeFramePayload(decodeFrameV1(f0))), "ping");
});

await test("Capability token parsing/verification (HS256 & EdDSA) and HKDF-SHA256 frame MAC derivation", async () => {
  const now = Date.now();
  const claims = {
    v: 1,
    alg: "HS256",
    sub: "client-00",
    tid: "tenant-a",
    aud: "wsp-lab",
    scopes: ["quotes:read", "actions:write"],
    auth_epoch: 1,
    iat_ms: now - 1000,
    exp_ms: now + 60_000,
    jti: "jti-1",
  };
  const secret = new Uint8Array(32).fill(0x55);
  const signingInput = `wsp1.${base64UrlEncode(JSON.stringify(claims))}`;
  const sig = hmacSha256Sync(secret, signingInput);
  const tok = `${signingInput}.${base64UrlEncode(sig)}`;

  const parsed = parseCapabilityToken(tok, { pinnedAlg: "HS256", expectedAud: "wsp-lab", requiredScope: "quotes:read" });
  assert.equal(parsed.claims.sub, "client-00");
  assert.equal(parsed.expired, false);

  const verified = await verifyCapabilityToken(tok, { pinnedAlg: "HS256", hmacKey: secret });
  assert.equal(verified.claims.jti, "jti-1");

  // Algorithm mismatch rejected before signature verify
  await expectWspErrorAsync(
    () => verifyCapabilityToken(tok, { pinnedAlg: "EdDSA", hmacKey: secret }),
    ErrorCode.UNAUTHORIZED
  );

  // Tampered signature rejected
  const badSigTok = `${signingInput}.${base64UrlEncode(new Uint8Array(32).fill(0x99))}`;
  await expectWspErrorAsync(
    () => verifyCapabilityToken(badSigTok, { pinnedAlg: "HS256", hmacKey: secret }),
    ErrorCode.UNAUTHORIZED
  );

  // EdDSA token verification via Web Crypto Ed25519
  if (globalThis.crypto?.subtle?.generateKey) {
    const kp = await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const edClaims = { ...claims, alg: "EdDSA", jti: "jti-ed-1" };
    const edInput = `wsp1.${base64UrlEncode(JSON.stringify(edClaims))}`;
    const edSig = new Uint8Array(
      await globalThis.crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, new TextEncoder().encode(edInput))
    );
    const edTok = `${edInput}.${base64UrlEncode(edSig)}`;
    const edPubRaw = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kp.publicKey));
    const edVerified = await verifyCapabilityToken(edTok, { pinnedAlg: "EdDSA", ed25519PublicKey: edPubRaw });
    assert.equal(edVerified.claims.sub, "client-00");
  }

  // HKDF-SHA256 deterministic key derivation
  const ikm = new Uint8Array(32).fill(0x11);
  const k1 = deriveFrameMacKey(ikm, "sid-1", 5);
  const k2 = deriveFrameMacKey(ikm, "sid-1", 5);
  const k3 = deriveFrameMacKey(ikm, "sid-1", 6);
  assert.equal(k1.byteLength, 32);
  assert.deepEqual(k1, k2);
  assert.notDeepEqual(k1, k3);
});

await test("Unified WspClient / WspBrowserClient mock wss-bin, WebTransport, & no-silent-downgrade", async () => {
  // 1. Explicit failure when allowFallback: false and WebTransport fails/unavailable
  const blockedClient = new WspClient({
    WebTransportImpl: class BlockedWebTransport {
      constructor() {
        this.ready = Promise.reject(new Error("UDP 4433 blocked"));
      }
      close() {}
    },
    WebSocketImpl: class UnusedWs {
      constructor() {
        throw new Error("MUST NOT silently fall back to WebSocket!");
      }
    },
  });
  await expectWspErrorAsync(
    () =>
      blockedClient.connect({
        url: "https://127.0.0.1:4433/wsp",
        token: "tok-tenant-a-client-00",
        transports: ["webtransport", "wss-bin"],
        allowFallback: false,
      }),
    ErrorCode.TRANSPORT_UDP_BLOCKED_UNSUPPORTED
  );

  // 2. Mock wss-bin (wsp.v1.bin) with binary + delta + deflate-stream + MAC + SnapshotChunk reassembly
  const macKey = new Uint8Array(32).fill(0x77);
  const sessionId = "00112233445566778899aabbccddeeff";
  const negCaps = {
    compact_binary_delta: true,
    compression_mode: CompressionMode.DEFLATE_STREAM,
    stream_isolation: true,
    auth_mac: true,
    fast_resume_pipelining: true,
  };

  class MockBinaryWebSocket {
    constructor(url, protocols) {
      this.url = url;
      this.protocols = protocols;
      this.readyState = 0;
      this.listeners = new Map();
      this.serverCodec = new CodecStreamState(negCaps, DEFAULT_LIMITS);
      this.serverSendMac = {
        key: macKey,
        sessionId,
        authEpoch: 1,
        direction: MacDirection.ServerToClient,
      };
      this.serverRecvMac = {
        key: macKey,
        sessionId,
        authEpoch: 1,
        direction: MacDirection.ClientToServer,
      };
      queueMicrotask(() => {
        this.readyState = 1;
        this._emit("open", {});
      });
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, new Set());
      this.listeners.get(ev).add(fn);
    }
    removeEventListener(ev, fn) {
      this.listeners.get(ev)?.delete(fn);
    }
    _emit(ev, data) {
      for (const fn of this.listeners.get(ev) ?? []) fn(data);
    }
    send(data) {
      const frame = decodeFrameV1(
        data,
        DEFAULT_LIMITS,
        this.serverCodec.expectedRecvSeq === 0n ? {} : { macCtx: this.serverRecvMac }
      );
      if (this.serverCodec.expectedRecvSeq === 0n) {
        // Auth frame arrives as JSON
        const preCodec = new CodecStreamState({ compact_binary_delta: false, compression_mode: CompressionMode.NONE });
        const authReq = preCodec.decodeMessage(frame);
        assert.equal(authReq.token, "tok-tenant-a-client-00");
        this.serverCodec.expectedRecvSeq = 1n;
        const authOkBytes = preCodec.encodeMessage(MsgTypeV1.AuthOk, frame.streamOpId, {
          principal_id: "client-00",
          tenant_id: "tenant-a",
          auth_epoch: 1,
          tls: {
            binding: "wss-bin",
            alpn: "http/1.1",
            tls_version: "TLSv1_3",
            cipher_suite: "TLS_AES_256_GCM_SHA384",
            key_exchange_group: "X25519",
            early_data_enabled: false,
            hybrid_pq_observed: false,
            evidence_source: "mock",
          },
          session_id: sessionId,
          resume_token: "rt-1",
          negotiated: negCaps,
          frame_mac_key_b64: Buffer.from(macKey).toString("base64"),
        });
        this.serverCodec.sendSeq = 1n;
        queueMicrotask(() => this._emit("message", { data: authOkBytes.buffer }));
        return;
      }

      const msg = this.serverCodec.decodeMessage(frame);
      if (frame.msgType === MsgTypeV1.Subscribe) {
        const q0 = {
          kind: "quote",
          symbol: "SYM000",
          bid_cents: 1000,
          ask_cents: 1002,
          last_cents: 1001,
          volume: 100,
          ts_ms: 1000,
          seq: 1,
          note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001",
        };
        const q1 = { ...q0, symbol: "SYM001", bid_cents: 2000 };
        const q0Updated = { ...q0, bid_cents: 1005, seq: 2 };
        // Send Chunk 0 -> Early Patch (buffered!) -> Chunk 1 -> triggers Snapshot + readyPatch!
        const c0 = this.serverCodec.encodeMessage(
          MsgTypeV1.SnapshotChunk,
          frame.streamOpId,
          { resource: "quotes", epoch: "e1", revision: 1, chunk_index: 0, total_chunks: 2, records: [q0] },
          [],
          this.serverSendMac
        );
        const earlyPatch = this.serverCodec.encodeMessage(
          MsgTypeV1.Patch,
          frame.streamOpId,
          { resource: "quotes", epoch: "e1", base_revision: 1, end_revision: 2, ops: [{ revision: 2, key: "SYM000", value: q0Updated }] },
          [],
          this.serverSendMac
        );
        const c1 = this.serverCodec.encodeMessage(
          MsgTypeV1.SnapshotChunk,
          frame.streamOpId,
          { resource: "quotes", epoch: "e1", revision: 1, chunk_index: 1, total_chunks: 2, records: [q1] },
          [],
          this.serverSendMac
        );
        queueMicrotask(() => {
          this._emit("message", { data: c0.buffer });
          this._emit("message", { data: earlyPatch.buffer });
          this._emit("message", { data: c1.buffer });
        });
      } else if (frame.msgType === MsgTypeV1.Invoke) {
        const recBytes = this.serverCodec.encodeMessage(
          MsgTypeV1.ActionStatus,
          frame.streamOpId,
          {
            operation_id: msg.operation_id,
            tenant_id: "tenant-a",
            principal_id: "client-00",
            action: msg.action,
            payload_fingerprint: "fp1",
            status: "committed",
            effect_count: 1,
            result: { ok: true },
            updated_at_ms: 1234,
          },
          [],
          this.serverSendMac
        );
        queueMicrotask(() => this._emit("message", { data: recBytes.buffer }));
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  const wsClient = new WspClient({ WebSocketImpl: MockBinaryWebSocket });
  const authOk = await wsClient.connect({
    url: "wss://localhost:8443/ws",
    token: "tok-tenant-a-client-00",
    transports: ["wss-bin"],
  });
  assert.equal(wsClient.binding, "wss-bin");
  assert.equal(authOk.session_id, sessionId);

  const receivedEvents = [];
  await new Promise((resolve, reject) => {
    wsClient.subscribe(
      { resource: "quotes" },
      {
        onEvent: (ev) => {
          receivedEvents.push(ev);
          if (receivedEvents.length === 2) resolve();
        },
        onError: reject,
      }
    );
  });
  assert.equal(receivedEvents[0].type, "Snapshot");
  assert.equal(receivedEvents[0].payload.records.length, 2);
  assert.equal(receivedEvents[1].type, "Patch");
  assert.equal(receivedEvents[1].payload.end_revision, 2);
  assert.deepEqual(wsClient.getCursors(), [{ resource: "quotes", epoch: "e1", since_revision: 2 }]);

  const actResp = await wsClient.invokeAction({
    operation_id: "op-v1-1",
    action: "place_order",
    payload: { qty: 10 },
  });
  assert.equal(actResp.status, "committed");
  assert.ok(wsClient.wireMetrics.bytesReceived > 0);
  wsClient.close();

  // 3. Mock WebTransport matching src/bindings/webtransport.rs:
  //    - Auth stream closes immediately after sending uncompressed AuthOk (FLAG_COMPRESSED = 0)
  //    - Each subsequent operation uses a fresh createBidirectionalStream() with fresh CodecStreamState (epoch_seq = 0)
  //    - Verifies c2sMac and signs with s2cMac
  let observedWtOpts = null;
  const wtMacKey = new Uint8Array(32).fill(0x91);
  const wtSessionId = "ffeeddccbbaa99887766554433221100";
  const wtCaps = {
    compact_binary_delta: true,
    compression_mode: CompressionMode.DEFLATE_STREAM,
    stream_isolation: true,
    auth_mac: true,
    fast_resume_pipelining: true,
  };

  class MockWebTransport {
    constructor(url, opts) {
      observedWtOpts = opts;
      this.ready = Promise.resolve();
      this.closed = new Promise(() => {});
      this._streamCount = 0;
      this._authed = false;
      this.incomingUnidirectionalStreams = new ReadableStream({
        start: (controller) => {
          this._uniOuterController = controller;
        },
      });
    }
    async createBidirectionalStream() {
      this._streamCount += 1;
      const streamIdx = this._streamCount;
      const self = this;
      const streamCodec = new CodecStreamState(wtCaps, DEFAULT_LIMITS);
      const preCodec = new CodecStreamState({ compact_binary_delta: false, compression_mode: CompressionMode.NONE });
      const c2sMac = { key: wtMacKey, sessionId: wtSessionId, authEpoch: 1, direction: MacDirection.ClientToServer };
      const s2cMac = { key: wtMacKey, sessionId: wtSessionId, authEpoch: 1, direction: MacDirection.ServerToClient };

      let readableController;
      const readable = new ReadableStream({
        start(c) {
          readableController = c;
        },
      });

      const writable = new WritableStream({
        write(chunk) {
          if (streamIdx === 1 && !self._authed) {
            const frame = decodeFrameV1(chunk, DEFAULT_LIMITS);
            assert.equal(frame.msgType, MsgTypeV1.Auth);
            assert.equal(frame.flags & FLAG_COMPRESSED, 0, "Auth must never be compressed");
            self._authed = true;
            // Send uncompressed AuthOk and close stream 1 immediately (matching webtransport.rs!)
            const authOkBytes = preCodec.encodeMessage(MsgTypeV1.AuthOk, frame.streamOpId, {
              principal_id: "client-00",
              tenant_id: "tenant-a",
              auth_epoch: 1,
              tls: {
                binding: "webtransport",
                alpn: "h3",
                tls_version: "TLSv1_3",
                cipher_suite: "TLS_AES_256_GCM_SHA384",
                key_exchange_group: "X25519",
                early_data_enabled: false,
                hybrid_pq_observed: false,
                evidence_source: "mock",
              },
              session_id: wtSessionId,
              resume_token: "wt-rt-1",
              negotiated: wtCaps,
              frame_mac_key_b64: Buffer.from(wtMacKey).toString("base64"),
            });
            const decodedAuthOk = decodeFrameV1(authOkBytes, DEFAULT_LIMITS);
            assert.equal(decodedAuthOk.flags & FLAG_COMPRESSED, 0, "AuthOk must be uncompressed");
            readableController.enqueue(authOkBytes);
            readableController.close();
            return;
          }

          // All post-auth bidi streams MUST have epoch_seq = 0 and valid c2sMac!
          const frame = decodeFrameV1(chunk, DEFAULT_LIMITS, { macCtx: c2sMac });
          assert.equal(frame.epochSeq, 0n, "each isolated WT bidi stream starts at epoch_seq = 0");
          const msg = streamCodec.decodeMessage(frame);

          if (frame.msgType === MsgTypeV1.Heartbeat) {
            const pongBytes = streamCodec.encodeMessage(
              MsgTypeV1.Heartbeat,
              frame.streamOpId,
              { seq: msg.seq, sent_ms: msg.sent_ms, is_pong: true, cursor_digest: msg.cursor_digest },
              [],
              s2cMac
            );
            readableController.enqueue(pongBytes);
            readableController.close();
          } else if (frame.msgType === MsgTypeV1.Invoke) {
            const recBytes = streamCodec.encodeMessage(
              MsgTypeV1.ActionStatus,
              frame.streamOpId,
              {
                operation_id: msg.operation_id,
                tenant_id: "tenant-a",
                principal_id: "client-00",
                action: msg.action,
                payload_fingerprint: "fp-wt",
                status: "committed",
                effect_count: 1,
                result: { ok: true },
                updated_at_ms: 4242,
              },
              [],
              s2cMac
            );
            readableController.enqueue(recBytes);
            readableController.close();
          } else if (frame.msgType === MsgTypeV1.Subscribe) {
            const q0 = {
              kind: "quote",
              symbol: "SYM000",
              bid_cents: 1000,
              ask_cents: 1002,
              last_cents: 1001,
              volume: 100,
              ts_ms: 1000,
              seq: 1,
              note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001",
            };
            // Chunk 0 -> stale Patch -> Reset (must clear SnapshotReassembler!) -> full Snapshot!
            const c0 = streamCodec.encodeMessage(
              MsgTypeV1.SnapshotChunk,
              frame.streamOpId,
              { resource: "quotes", epoch: "e1", revision: 1, chunk_index: 0, total_chunks: 2, records: [q0] },
              [],
              s2cMac
            );
            const stalePatch = streamCodec.encodeMessage(
              MsgTypeV1.Patch,
              frame.streamOpId,
              { resource: "quotes", epoch: "e1", base_revision: 1, end_revision: 2, ops: [{ revision: 2, key: "SYM000", value: { ...q0, bid_cents: 1005, seq: 2 } }] },
              [],
              s2cMac
            );
            const rst = streamCodec.encodeMessage(
              MsgTypeV1.Reset,
              frame.streamOpId,
              { resource: "quotes", reason: "epoch_rotated", current_epoch: "e2", current_revision: 5 },
              [],
              s2cMac
            );
            const snap2 = streamCodec.encodeMessage(
              MsgTypeV1.Snapshot,
              frame.streamOpId,
              { resource: "quotes", epoch: "e2", revision: 5, records: [q0] },
              [],
              s2cMac
            );
            readableController.enqueue(c0);
            readableController.enqueue(stalePatch);
            readableController.enqueue(rst);
            readableController.enqueue(snap2);
            readableController.close();
          } else if (frame.msgType === MsgTypeV1.SessionResume) {
            assert.equal(msg.session_id, wtSessionId);
            const patchBytes = streamCodec.encodeMessage(
              MsgTypeV1.Patch,
              frame.streamOpId,
              { resource: "quotes", epoch: "e2", base_revision: 5, end_revision: 6, ops: [] },
              [],
              s2cMac
            );
            readableController.enqueue(patchBytes);
            readableController.close();
          }
        },
      });

      return { writable, readable };
    }
    async createUnidirectionalStream() {
      return new WritableStream({ write() {}, close() {} });
    }
    close() {}
  }

  const wtClient = new WspClient({ WebTransportImpl: MockWebTransport });
  const wtHashB64 = Buffer.from(new Uint8Array(32).fill(0xab)).toString("base64");
  const wtAuth = await wtClient.connectWebTransport("https://127.0.0.1:4433/wsp", "tok-tenant-a-client-00", {
    serverCertificateHashes: [wtHashB64],
  });
  assert.equal(wtClient.binding, "webtransport");
  assert.equal(wtAuth.session_id, wtSessionId);
  assert.equal(observedWtOpts.serverCertificateHashes.length, 1);
  assert.equal(observedWtOpts.serverCertificateHashes[0].value.byteLength, 32);

  // Separate bidi stream RPCs after Auth stream closed
  const hbPong = await wtClient.sendHeartbeat(7, "digest-1");
  assert.equal(hbPong.is_pong, true);
  assert.equal(hbPong.seq, 7);
  const wtAct = await wtClient.invokeAction({ operation_id: "wt-op-1", action: "place_order", payload: { qty: 3 } });
  assert.equal(wtAct.status, "committed");

  // Subscribe with mid-chunk Reset verifying SnapshotReassembler reset clears stale buffered patches
  const wtSubEvents = [];
  await new Promise((resolve, reject) => {
    wtClient.subscribe(
      { resource: "quotes" },
      {
        onEvent: (ev) => {
          wtSubEvents.push(ev);
          if (wtSubEvents.length === 2) resolve();
        },
        onError: reject,
      }
    );
  });
  assert.equal(wtSubEvents[0].type, "Reset");
  assert.equal(wtSubEvents[1].type, "Snapshot");
  assert.equal(wtSubEvents[1].payload.epoch, "e2");
  assert.equal(wtSubEvents[1].payload.revision, 5);

  await new Promise((resolve, reject) => {
    wtClient.resumeSession(
      {
        quotes: {
          onEvent: (ev) => {
            assert.equal(ev.type, "Patch");
            assert.equal(ev.payload.end_revision, 6);
            resolve();
          },
          onError: reject,
        },
      },
      { cursors: [{ resource: "quotes", epoch: "e2", since_revision: 5 }] }
    ).catch(reject);
  });
  assert.deepEqual(wtClient.getCursors(), [{ resource: "quotes", epoch: "e2", since_revision: 6 }]);
  wtClient.close();
});

await test("Gate 2 fixes: early WS close, close() rejects pending RPCs, token iat_ms guard, wss-json bigint since_revision", async () => {
  // 1. connectWebSocket early close rejects immediately instead of hanging
  class EarlyCloseWs {
    constructor() {
      this.listeners = new Map();
      queueMicrotask(() => {
        for (const fn of this.listeners.get("close") ?? []) fn({ code: 1006 });
      });
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, new Set());
      this.listeners.get(ev).add(fn);
    }
    removeEventListener(ev, fn) {
      this.listeners.get(ev)?.delete(fn);
    }
    close() {}
  }
  const earlyClient = new WspClient({ WebSocketImpl: EarlyCloseWs });
  await expectWspErrorAsync(
    () => earlyClient.connectWebSocket("wss://localhost:8443/ws", "tok-tenant-a-client-00"),
    ErrorCode.INTERNAL_ERROR
  );

  // 2. close() rejects in-flight pending RPC promises cleanly & wss-json subscribe accepts bigint since_revision
  let sentSubscribePayload = null;
  class HangingRpcJsonWs {
    constructor() {
      this.readyState = 0;
      this.listeners = new Map();
      queueMicrotask(() => {
        this.readyState = 1;
        for (const fn of this.listeners.get("open") ?? []) fn({});
      });
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, new Set());
      this.listeners.get(ev).add(fn);
    }
    removeEventListener(ev, fn) {
      this.listeners.get(ev)?.delete(fn);
    }
    send(txt) {
      const env = JSON.parse(txt);
      if (env.type === "Auth") {
        const resp = encodeWsEnvelope({
          type: "AuthOk",
          op_id: env.op_id,
          payload: { principal_id: "client-00", tenant_id: "tenant-a", auth_epoch: 1, tls: {} },
        });
        queueMicrotask(() => {
          for (const fn of this.listeners.get("message") ?? []) fn({ data: resp });
        });
      } else if (env.type === "Subscribe") {
        sentSubscribePayload = env.payload;
      }
      // Intentionally do not answer Invoke so close() tests rejection
    }
    close() {
      this.readyState = 3;
    }
  }
  const jsonClient = new WspClient({ WebSocketImpl: HangingRpcJsonWs });
  await jsonClient.connectWebSocket("wss://localhost:8443/ws", "tok-tenant-a-client-00");
  jsonClient.subscribe({ resource: "quotes", since_revision: 42n, epoch: "e1" }, {});
  assert.equal(sentSubscribePayload.since_revision, 42);

  const inFlight = jsonClient.invokeAction({ operation_id: "hang-1", action: "noop", payload: {} });
  jsonClient.close();
  await expectWspErrorAsync(() => inFlight, ErrorCode.INTERNAL_ERROR);

  // 3. parseCapabilityToken rejects missing/non-numeric iat_ms
  const now = Date.now();
  const badIatClaims = {
    v: 1,
    alg: "HS256",
    sub: "client-00",
    tid: "tenant-a",
    aud: "wsp-lab",
    scopes: ["*"],
    auth_epoch: 1,
    exp_ms: now + 60_000,
    jti: "jti-bad-iat",
  };
  const badIatTok = `wsp1.${base64UrlEncode(JSON.stringify(badIatClaims))}.${base64UrlEncode(new Uint8Array(32))}`;
  expectWspError(() => parseCapabilityToken(badIatTok), ErrorCode.UNAUTHORIZED);
});

// ============================================================================
// Cross-Check vectors/wire_vectors.json (Phase 0 + Any v1 Vectors)
// ============================================================================

const vectorsPath = path.join(repoRoot, "vectors", "wire_vectors.json");
let vectorsSummary = "not_present_yet";

if (fs.existsSync(vectorsPath)) {
  await test("Cross-check vectors/wire_vectors.json against independent TS codec (v0.1 + v1)", () => {
    const raw = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
    const positiveList =
      raw.positive ??
      raw.positive_vectors ??
      raw.valid ??
      (Array.isArray(raw) ? raw.filter((v) => v.valid !== false && !v.expected_error) : []);
    const negativeList =
      raw.negative ??
      raw.negative_vectors ??
      raw.invalid ??
      (Array.isArray(raw) ? raw.filter((v) => v.valid === false || Boolean(v.expected_error)) : []);

    let posChecked = 0;
    let negChecked = 0;
    let v1Checked = 0;

    for (const vec of positiveList) {
      const hex = vec.encoded_hex ?? vec.hex ?? vec.wire_hex ?? vec.frame_hex;
      if (!hex) continue;
      const bytes = hexToBytes(hex);
      const isV1 = vec.version === 2 || bytes[2] === WIRE_VERSION_V1;
      if (isV1) {
        const macCtx = vec.mac_ctx
          ? {
              key: hexToBytes(vec.mac_ctx.key_hex),
              sessionId: vec.mac_ctx.session_id,
              authEpoch: vec.mac_ctx.auth_epoch,
              direction: vec.mac_ctx.direction,
            }
          : null;
        const decoded = decodeFrameV1(bytes, vec.limits ?? DEFAULT_LIMITS, { macCtx, exactLength: true });
        if (vec.msg_type !== undefined) {
          const expectedType = typeof vec.msg_type === "string" ? MsgTypeV1[vec.msg_type] : vec.msg_type;
          assert.equal(decoded.msgType, expectedType, `v1 vector ${vec.name} msg_type mismatch`);
        }
        const reencoded = encodeFrameV1(
          {
            version: decoded.version,
            msgType: decoded.msgType,
            flags: decoded.flags,
            streamOpId: decoded.streamOpId,
            epochSeq: decoded.epochSeq,
            extensions: decoded.extensions,
            payload: decoded.payloadBytes,
            macTag: decoded.macTag ?? undefined,
          },
          vec.limits ?? DEFAULT_LIMITS,
          macCtx
        );
        assert.equal(bytesToHex(reencoded), bytesToHex(bytes), `v1 vector ${vec.name} round-trip mismatch`);
        v1Checked += 1;
        continue;
      }

      const decoded = decodeFrame(bytes, vec.limits ?? DEFAULT_LIMITS, { exactLength: true });
      if (vec.msg_type !== undefined) {
        const expectedType = typeof vec.msg_type === "string" ? MsgType[vec.msg_type] : vec.msg_type;
        assert.equal(decoded.msgType, expectedType, `vector ${vec.name ?? vec.id} msg_type mismatch`);
      }
      if (vec.stream_op_id !== undefined) {
        assert.equal(decoded.streamOpId, BigInt(vec.stream_op_id), `vector ${vec.name ?? vec.id} stream_op_id mismatch`);
      }
      if (vec.payload_utf8 !== undefined) {
        assert.equal(
          new TextDecoder().decode(decoded.payloadBytes),
          vec.payload_utf8,
          `vector ${vec.name ?? vec.id} payload_utf8 mismatch`
        );
      }
      if (vec.payload !== undefined) {
        assert.deepEqual(decoded.payload, vec.payload, `vector ${vec.name ?? vec.id} payload mismatch`);
      }
      if (Array.isArray(vec.extensions)) {
        assert.equal(decoded.extensions.length, vec.extensions.length, `vector ${vec.name} ext count mismatch`);
        for (let i = 0; i < vec.extensions.length; i++) {
          assert.equal(decoded.extensions[i].id, vec.extensions[i].id);
          if (vec.extensions[i].value_hex !== undefined) {
            assert.equal(bytesToHex(decoded.extensions[i].value), vec.extensions[i].value_hex);
          }
        }
      }
      const reencoded = encodeFrame({
        version: decoded.version,
        msgType: decoded.msgType,
        streamOpId: decoded.streamOpId,
        extensions: decoded.extensions,
        payload: decoded.payloadBytes,
      });
      assert.equal(bytesToHex(reencoded), bytesToHex(bytes), `vector ${vec.name ?? vec.id} round-trip byte mismatch`);
      posChecked += 1;
    }

    for (const vec of negativeList) {
      const hex = vec.encoded_hex ?? vec.hex ?? vec.wire_hex ?? vec.frame_hex;
      if (!hex) continue;
      const bytes = hexToBytes(hex);
      const isV1 = vec.version === 2 || bytes[2] === WIRE_VERSION_V1;
      const expectedCode = vec.expected_error ?? vec.error_code ?? vec.expected_code;
      const decodeFn = () => (isV1 ? decodeFrameV1(bytes, vec.limits ?? DEFAULT_LIMITS) : decodeFrame(bytes, vec.limits ?? DEFAULT_LIMITS));
      if (expectedCode) {
        expectWspError(decodeFn, expectedCode);
      } else {
        assert.throws(decodeFn, WspError);
      }
      negChecked += 1;
    }

    // Cross-check raw.v1_vectors ({ protocol: "wsp/1", wire_version: 2, positive_vectors, negative_vectors })
    const v1Root = raw.v1_vectors;
    let v1PosChecked = 0;
    let v1NegChecked = 0;
    if (v1Root) {
      assert.equal(v1Root.protocol, ALPN_WSP_V1);
      assert.equal(v1Root.wire_version, WIRE_VERSION_V1);

      const toMacCtx = (mp) =>
        mp
          ? {
              key: hexToBytes(mp.key_hex),
              sessionId: mp.session_id,
              authEpoch: mp.auth_epoch,
              direction: mp.direction,
            }
          : null;

      for (const vec of v1Root.positive_vectors ?? []) {
        if (vec.snapshot_encoded_hex && vec.patch_encoded_hex) {
          // Paired stream-deflate + delta state check (100% byte-for-byte decode & re-encode parity)
          const streamDec = new CodecStreamState(
            {
              compact_binary_delta: true,
              compression_mode: vec.compression_mode ?? CompressionMode.DEFLATE_STREAM,
              stream_isolation: true,
            },
            DEFAULT_LIMITS
          );
          const streamEnc = new CodecStreamState(
            {
              compact_binary_delta: true,
              compression_mode: vec.compression_mode ?? CompressionMode.DEFLATE_STREAM,
              stream_isolation: true,
            },
            DEFAULT_LIMITS
          );

          const snapBytes = hexToBytes(vec.snapshot_encoded_hex);
          const snapFrame = decodeFrameV1(snapBytes, DEFAULT_LIMITS, { exactLength: true });
          const snapDecoded = streamDec.decodeMessage(snapFrame);
          assert.deepEqual(snapDecoded, vec.snapshot_json, `v1 vector ${vec.name} snapshot_json mismatch`);

          const snapReenc = streamEnc.encodeMessage(
            MsgTypeV1.Snapshot,
            BigInt(vec.stream_op_id),
            vec.snapshot_json
          );
          assert.equal(
            bytesToHex(snapReenc),
            bytesToHex(snapBytes),
            `v1 vector ${vec.name} snapshot byte-for-byte re-encode mismatch`
          );

          const patchBytes = hexToBytes(vec.patch_encoded_hex);
          const patchFrame = decodeFrameV1(patchBytes, DEFAULT_LIMITS, { exactLength: true });
          const patchDecoded = streamDec.decodeMessage(patchFrame);
          assert.deepEqual(patchDecoded, vec.patch_json, `v1 vector ${vec.name} patch_json mismatch`);

          const patchReenc = streamEnc.encodeMessage(
            MsgTypeV1.Patch,
            BigInt(vec.stream_op_id),
            vec.patch_json
          );
          assert.equal(
            bytesToHex(patchReenc),
            bytesToHex(patchBytes),
            `v1 vector ${vec.name} patch byte-for-byte re-encode mismatch`
          );
          v1PosChecked += 1;
          continue;
        }

        const bytes = hexToBytes(vec.encoded_hex);
        const macCtx = toMacCtx(vec.mac_params);
        const frame = decodeFrameV1(bytes, vec.limits ?? DEFAULT_LIMITS, {
          macCtx,
          exactLength: true,
        });

        assert.equal(frame.msgType, vec.msg_type, `v1 vector ${vec.name} msg_type mismatch`);
        assert.equal(frame.flags, vec.flags, `v1 vector ${vec.name} flags mismatch`);
        assert.equal(
          frame.streamOpId,
          BigInt(vec.stream_op_id),
          `v1 vector ${vec.name} stream_op_id mismatch`
        );
        assert.equal(
          frame.epochSeq,
          BigInt(vec.epoch_seq),
          `v1 vector ${vec.name} epoch_seq mismatch`
        );

        if (Array.isArray(vec.extensions)) {
          assert.equal(frame.extensions.length, vec.extensions.length, `v1 vector ${vec.name} ext count`);
          for (let i = 0; i < vec.extensions.length; i++) {
            assert.equal(frame.extensions[i].id, vec.extensions[i].id);
            if (vec.extensions[i].value_hex !== undefined) {
              assert.equal(bytesToHex(frame.extensions[i].value), vec.extensions[i].value_hex);
            }
          }
        }

        const compMode = vec.compression_mode ?? CompressionMode.NONE;
        const streamCodec = new CodecStreamState(
          { compact_binary_delta: true, compression_mode: compMode },
          vec.limits ?? DEFAULT_LIMITS
        );
        streamCodec.expectedRecvSeq = BigInt(vec.epoch_seq);
        streamCodec.sendSeq = BigInt(vec.epoch_seq);

        if (vec.baseline_quote) {
          streamCodec.recvDeltas.seedFromSnapshot("quotes", [
            { kind: "quote", ...vec.baseline_quote },
          ]);
          streamCodec.sendDeltas.seedFromSnapshot("quotes", [
            { kind: "quote", ...vec.baseline_quote },
          ]);
        }
        if (vec.baseline_position) {
          streamCodec.recvDeltas.seedFromSnapshot("positions", [
            { kind: "position", ...vec.baseline_position },
          ]);
          streamCodec.sendDeltas.seedFromSnapshot("positions", [
            { kind: "position", ...vec.baseline_position },
          ]);
        }

        const decodedPayload = streamCodec.decodeMessage(frame);
        if (vec.payload_json !== undefined) {
          assert.deepEqual(
            decodedPayload,
            vec.payload_json,
            `v1 vector ${vec.name} payload_json mismatch`
          );
          const reencoded = streamCodec.encodeMessage(
            vec.msg_type,
            BigInt(vec.stream_op_id),
            vec.payload_json,
            frame.extensions,
            macCtx
          );
          assert.equal(
            bytesToHex(reencoded),
            bytesToHex(bytes),
            `v1 vector ${vec.name} byte-for-byte re-encode mismatch`
          );
        }
        v1PosChecked += 1;
      }

      for (const vec of v1Root.negative_vectors ?? []) {
        const bytes = hexToBytes(vec.encoded_hex);
        const macCtx = toMacCtx(vec.mac_params);
        const limits = vec.limits ?? DEFAULT_LIMITS;
        expectWspError(() => {
          const frame = decodeFrameV1(bytes, limits, { macCtx, exactLength: true });
          if ((frame.flags & FLAG_COMPRESSED) !== 0) {
            deflateFrameDecompress(frame.payloadBytes, limits.maxDecodedBytes ?? DEFAULT_LIMITS.maxDecodedBytes);
          }
        }, vec.expected_error);
        v1NegChecked += 1;
      }
    }

    assert.ok(posChecked + negChecked > 0, "vectors/wire_vectors.json had zero recognized vectors");
    vectorsSummary = `verified (v0: positive=${posChecked}, negative=${negChecked}; v1: positive=${v1PosChecked}, negative=${v1NegChecked})`;
    console.log(`    Cross-checked vectors/wire_vectors.json: ${vectorsSummary}`);
  });
} else {
  console.log(`  [INFO] vectors/wire_vectors.json not present yet at ${vectorsPath}; skipping external vector cross-check.`);
}

// ============================================================================
// Hyper-Frontier ABI v1.3 Tests: AiTokenFrame, CancelEpochFrame, PrivacyShaper
// ============================================================================

await test("Hyper-Frontier v1.3 constants, AiTokenFrame Rust byte-parity & fail-closed validation", () => {
  assert.equal(WSP_ABI_VERSION, 0x00010003);
  const allCaps =
    WSP_CAP_CODEC |
    WSP_CAP_PQ_TOKENS |
    WSP_CAP_QUIC_CLIENT |
    WSP_CAP_BATCH_DELTA |
    WSP_CAP_WSP_TP |
    WSP_CAP_HYPER_FRONTIER;
  assert.equal(allCaps, 0x3f);
  assert.equal(SuperCodecMode.Lz77MultiRans, 3);
  assert.equal(AiLane.TokenStream, 1);

  // Exact Rust AiTokenFrame byte layout:
  // stream_id=1, seq=0, token_id=42, logprob_q16=0, finish=None(0), delta="hi"
  // => [0xA0, 0x01, 0x00, 0x2A, 0x02, 0x68, 0x69] (7 bytes vs ~160B OpenAI SSE JSON!)
  const wireHi = encodeAiTokenFrame(1, 0, 42, AiFinishReason.None, "hi");
  assert.equal(bytesToHex(wireHi), "a001002a026869");
  const decHi = decodeAiTokenFrame(wireHi);
  assert.equal(decHi.streamId, 1);
  assert.equal(decHi.tokenSeq, 0);
  assert.equal(decHi.tokenId, 42);
  assert.equal(decHi.lane, AiLane.TokenStream);
  assert.equal(decHi.finish, AiFinishReason.None);
  assert.equal(decHi.logprobQ16, 0);
  assert.equal(decHi.text, "hi");
  assert.equal(decHi.bytesConsumed, 7);

  // Non-zero logprob_q16 (-1234 = 0xFB2E) sets bit 3 (0x08) and emits 2B BE before delta len
  const wireLp = encodeAiTokenFrame(7, 128, 99999, AiFinishReason.Stop, "東京 🚀", -1234);
  assert.equal(wireLp[0], 0xa0 | 0x08 | AiFinishReason.Stop);
  const decLp = decodeAiTokenFrame(wireLp);
  assert.equal(decLp.streamId, 7);
  assert.equal(decLp.tokenSeq, 128);
  assert.equal(decLp.tokenId, 99999);
  assert.equal(decLp.finish, AiFinishReason.Stop);
  assert.equal(decLp.logprobQ16, -1234);
  assert.equal(decLp.text, "東京 🚀");

  // All 6 FinishReason values + max u32 edge cases + empty delta
  for (const finish of [
    AiFinishReason.None,
    AiFinishReason.Stop,
    AiFinishReason.Length,
    AiFinishReason.ToolCall,
    AiFinishReason.Cancelled,
    AiFinishReason.Error,
  ]) {
    const w = encodeAiTokenFrame(0xffff_ffff, 0xffff_fffe, 123456789, finish, "");
    const d = decodeAiTokenFrame(w);
    assert.equal(d.streamId, 0xffff_ffff);
    assert.equal(d.tokenSeq, 0xffff_fffe);
    assert.equal(d.tokenId, 123456789);
    assert.equal(d.finish, finish);
    assert.equal(d.text, "");
  }

  // Multi-frame stream scanning via { offset, exactLength: false }
  const f1 = encodeAiTokenFrame(1, 0, 10, AiFinishReason.None, "Hello");
  const f2 = encodeAiTokenFrame(1, 1, 11, AiFinishReason.Stop, " world!");
  const joined = new Uint8Array(f1.byteLength + f2.byteLength);
  joined.set(f1, 0);
  joined.set(f2, f1.byteLength);
  const r1 = decodeAiTokenFrame(joined, { offset: 0, exactLength: false });
  const r2 = decodeAiTokenFrame(joined, { offset: r1.bytesConsumed, exactLength: false });
  assert.equal(r1.text + r2.text, "Hello world!");
  assert.equal(r1.bytesConsumed + r2.bytesConsumed, joined.byteLength);

  // Fail-closed negative vectors
  expectWspError(() => decodeAiTokenFrame(new Uint8Array(0)), ErrorCode.INVALID_FRAME);
  const badMagic = wireHi.slice();
  badMagic[0] = 0xb0;
  expectWspError(() => decodeAiTokenFrame(badMagic), ErrorCode.INVALID_FRAME);
  const badFinish = wireHi.slice();
  badFinish[0] = 0xa6;
  expectWspError(() => decodeAiTokenFrame(badFinish), ErrorCode.INVALID_FRAME);
  expectWspError(() => decodeAiTokenFrame(wireHi.slice(0, -1)), ErrorCode.INVALID_FRAME);
  // Overlong (non-minimal) ULEB128 for streamId
  expectWspError(
    () => decodeAiTokenFrame(new Uint8Array([0xa0, 0x80, 0x00, 0x00, 0x01, 0x00])),
    ErrorCode.INVALID_FRAME
  );
  // Oversized deltaLen (> 65536) rejected BEFORE allocation
  const bomb = new Uint8Array([0xa0, 0x01, 0x00, 0x01, ...encodeUleb128(MAX_AI_PAYLOAD_BYTES + 1)]);
  expectWspError(() => decodeAiTokenFrame(bomb), ErrorCode.PAYLOAD_TOO_LARGE);
  // Invalid UTF-8 bytes
  const badUtf8 = new Uint8Array([0xa0, 0x01, 0x00, 0x01, 0x02, 0xff, 0xfe]);
  expectWspError(() => decodeAiTokenFrame(badUtf8), ErrorCode.INVALID_FRAME);
  // Trailing garbage rejected by default
  const trailing = new Uint8Array([...wireHi, 0x00]);
  expectWspError(() => decodeAiTokenFrame(trailing), ErrorCode.INVALID_FRAME);
});

await test("Hyper-Frontier v1.3 CancelEpochFrame exact 12-byte Lane-0 parity & PrivacyShaper", () => {
  assert.equal(CANCEL_EPOCH_WIRE_LEN, 12);
  assert.deepEqual(Array.from(CANCEL_EPOCH_MAGIC), [0x57, 0x45]);

  // Exact big-endian layout: "WE" + streamId(0x12345678) + newGenEpoch(0x9ABCDEF0) + flags(0x0001)
  const ce = encodeCancelEpochFrame(0x1234_5678, 0x9abc_def0, CANCEL_EPOCH_FLAG_PREEMPT_LANE0);
  assert.equal(ce.byteLength, 12);
  assert.equal(bytesToHex(ce), "5745123456789abcdef00001");

  const decCe = decodeCancelEpochFrame(ce);
  assert.equal(decCe.magic, "WE");
  assert.equal(decCe.streamId, 0x1234_5678);
  assert.equal(decCe.newGenEpoch, 0x9abc_def0);
  assert.equal(decCe.flags, CANCEL_EPOCH_FLAG_PREEMPT_LANE0);
  assert.equal(decCe.preemptLane0, true);

  // Fail-closed negative vectors
  expectWspError(() => decodeCancelEpochFrame(ce.slice(0, 11)), ErrorCode.INVALID_FRAME);
  expectWspError(() => decodeCancelEpochFrame(new Uint8Array([...ce, 0x00])), ErrorCode.INVALID_FRAME);
  const badCeMagic = ce.slice();
  badCeMagic[1] = 0x53; // "WS" instead of "WE"
  expectWspError(() => decodeCancelEpochFrame(badCeMagic), ErrorCode.INVALID_FRAME);

  // Padme-Geodesic PrivacyShaper monotonicity, round-trip & tamper rejection
  let prevBucket = 0;
  for (let len = 0; len <= 512; len++) {
    const b = quantizePrivacyLength(len, 4, 0);
    assert.ok(b >= len, `bucket ${b} < rawLen ${len}`);
    assert.ok(b >= prevBucket, `non-monotonic bucket at ${len}: ${b} < ${prevBucket}`);
    prevBucket = b;
  }
  const secret = new TextEncoder().encode("post-quantum llm token");
  const padded = padPrivacyFrame(secret, 4, 0);
  assert.equal(padded.byteLength, quantizePrivacyLength(secret.byteLength + 2, 4, 0));
  assert.deepEqual(unpadPrivacyFrame(padded), secret);

  const tamperedPad = padded.slice();
  tamperedPad[tamperedPad.byteLength - 1] = 0x01;
  expectWspError(() => unpadPrivacyFrame(tamperedPad), ErrorCode.INVALID_FRAME);
});

await test("Hyper-Frontier v1.3 throughput micro-benchmark (AiTokenFrame + CancelEpochFrame)", () => {
  const aiIters = 100_000;
  const ceIters = 200_000;

  const t0 = performance.now();
  let aiBytes = 0;
  for (let i = 0; i < aiIters; i++) {
    const w = encodeAiTokenFrame(1, i, 42_000 + (i & 0xff), AiFinishReason.None, " token");
    const d = decodeAiTokenFrame(w);
    aiBytes += d.bytesConsumed;
  }
  const aiMs = Math.max(performance.now() - t0, 0.001);
  const aiOpsPerSec = Math.round((aiIters / aiMs) * 1000);

  const t1 = performance.now();
  let ceSum = 0;
  for (let i = 0; i < ceIters; i++) {
    const c = encodeCancelEpochFrame(1, i, CANCEL_EPOCH_FLAG_PREEMPT_LANE0);
    const d = decodeCancelEpochFrame(c);
    ceSum += d.newGenEpoch & 1;
  }
  const ceMs = Math.max(performance.now() - t1, 0.001);
  const ceOpsPerSec = Math.round((ceIters / ceMs) * 1000);

  assert.ok(aiBytes > 0 && ceSum > 0);
  console.log(
    `    Micro-bench: AiTokenFrame=${aiOpsPerSec.toLocaleString("en-US")} roundtrips/s (${aiMs.toFixed(1)} ms for ${aiIters}), ` +
      `CancelEpochFrame=${ceOpsPerSec.toLocaleString("en-US")} roundtrips/s (${ceMs.toFixed(1)} ms for ${ceIters})`
  );
});

const passed = results.filter((r) => r.status === "PASS").length;
const failed = results.filter((r) => r.status === "FAIL").length;

console.log("\n=== Self-Check Summary ===");
console.log(
  JSON.stringify(
    {
      codec: "sdk/ts/wsp-codec.mjs",
      wire_alpn: ALPN_WSP_LAB,
      wire_alpn_v1: ALPN_WSP_V1,
      wire_version: WIRE_VERSION,
      wire_version_v1: WIRE_VERSION_V1,
      msg_types_verified: Object.keys(MSG_TYPE_NAMES).length,
      msg_types_v1_verified: Object.keys(MSG_TYPE_NAMES_V1).length,
      reserved_optional_ext_ids: RESERVED_OPTIONAL_EXT_IDS.map((x) => `0x${x.toString(16).toUpperCase().padStart(4, "0")}`),
      tests_passed: passed,
      tests_failed: failed,
      external_vectors: vectorsSummary,
      node_version: process.version,
    },
    null,
    2
  )
);

if (failed > 0) {
  process.exit(1);
}
