#!/usr/bin/env node
/**
 * Independent conformance test suite for `sdk/ts/wsp-codec.mjs`.
 *
 * Runnable directly via:
 *   node sdk/ts/test-codec.mjs
 *
 * Verifies:
 * - Exact `wsp-lab/0` binary envelope byte layout across all 15 message types
 * - Positive and negative wire vectors
 * - Pre-allocation bounds enforcement (over-limit frame, payload, ext count, ext value)
 * - JSON nesting depth boundary (depth 16 accepted, depth 17 rejected)
 * - GREASE-style rotated optional extension tolerance (`0x0A0A..0x7A7A`)
 * - Unknown required extension rejection (`UNSUPPORTED_REQUIRED_FEATURE`)
 * - WebSocket `wss-json` envelope parity & browser capability honesty
 * - Canonical JSON SHA-256 payload fingerprinting
 * - Cross-check against `vectors/wire_vectors.json` if present
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ALPN_WSP_LAB,
  ALPN_WSP_LAB_WIRE_BYTES,
  DEFAULT_LIMITS,
  ENVELOPE_MAGIC,
  ErrorCode,
  FLAG_HAS_EXTENSIONS,
  MSG_TYPE_NAMES,
  MsgType,
  RESERVED_OPTIONAL_EXT_IDS,
  WIRE_VERSION,
  WspBrowserClient,
  WspError,
  bytesToHex,
  checkJsonDepth,
  decodeFrame,
  decodeWsEnvelope,
  encodeFrame,
  encodeWsEnvelope,
  hexToBytes,
  payloadFingerprint,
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

console.log("=== WSP Phase 0 Independent JS/TS Wire Codec Test Suite ===");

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

    // Exact byte-level verification
    assert.equal(encoded[0], ENVELOPE_MAGIC[0]);
    assert.equal(encoded[1], ENVELOPE_MAGIC[1]);
    assert.equal(encoded[2], WIRE_VERSION);
    assert.equal(encoded[3], code);
    assert.equal(encoded[4], 0x00); // no extensions -> flags 0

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
  // Rotate individually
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

  // All 8 rotated optional extensions in one frame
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
  // Craft a 19-byte buffer whose PayloadLen claims 0x7FFFFFFF (2 GiB)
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
  // maxFrameBytes on encode & decode
  const bigStr = "a".repeat(DEFAULT_LIMITS.maxFrameBytes);
  expectWspError(
    () => encodeFrame({ msgType: MsgType.Patch, streamOpId: 7n, payload: { s: bigStr } }),
    ErrorCode.FRAME_TOO_LARGE
  );

  // Tight custom maxDecodedBytes < maxFrameBytes - 19
  const smallFrame = encodeFrame({
    msgType: MsgType.Patch,
    streamOpId: 8n,
    payload: { data: "x".repeat(120) },
  });
  expectWspError(
    () => decodeFrame(smallFrame, { maxFrameBytes: 4096, maxDecodedBytes: 64 }),
    ErrorCode.PAYLOAD_TOO_LARGE
  );

  // maxExtensionsPerFrame (17 > 16)
  const tooManyExts = Array.from({ length: 17 }, (_, i) => ({
    id: 0x0100 + i,
    value: new Uint8Array([1]),
  }));
  expectWspError(
    () => encodeFrame({ msgType: MsgType.Auth, streamOpId: 1n, extensions: tooManyExts, payload: {} }),
    ErrorCode.EXTENSION_LIMIT_EXCEEDED
  );

  // Decode side check when raw header claims extCount = 17
  const rawTooMany = new Uint8Array(19);
  rawTooMany.set([0x57, 0x53, 0x01, MsgType.Auth, FLAG_HAS_EXTENSIONS], 0);
  new DataView(rawTooMany.buffer).setUint16(13, 17, false);
  expectWspError(() => decodeFrame(rawTooMany), ErrorCode.EXTENSION_LIMIT_EXCEEDED);

  // maxExtensionValueBytes (1025 > 1024)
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

  // Decode side check when raw TLV header claims ext_len = 1025
  const rawBigExt = new Uint8Array(23);
  rawBigExt.set([0x57, 0x53, 0x01, MsgType.Auth, FLAG_HAS_EXTENSIONS], 0);
  const dvExt = new DataView(rawBigExt.buffer);
  dvExt.setUint16(13, 1, false);
  dvExt.setUint16(15, 0x0a0a, false);
  dvExt.setUint16(17, 1025, false);
  expectWspError(() => decodeFrame(rawBigExt), ErrorCode.EXTENSION_LIMIT_EXCEEDED);
});

await test("JSON depth boundary: depth 16 accepted, depth 17 rejected with JSON_DEPTH_EXCEEDED", () => {
  // Build nested object of exact depth N (leaf number at depth N)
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

  // Verify decodeFrame also rejects depth 17 when raw JSON bytes are passed
  const rawJson17 = new TextEncoder().encode(JSON.stringify(depth17));
  const wire17 = encodeFrame({ msgType: MsgType.Invoke, streamOpId: 17n, payload: rawJson17 });
  expectWspError(() => decodeFrame(wire17), ErrorCode.JSON_DEPTH_EXCEEDED);
});

await test("Negative wire vectors: bad magic, version, msgType, flags mismatch, truncation, bad UTF-8/JSON", () => {
  const valid = encodeFrame({ msgType: MsgType.Auth, streamOpId: 1n, payload: { token: "t" } });

  // Bad magic
  const badMagic = valid.slice();
  badMagic[0] = 0x00;
  expectWspError(() => decodeFrame(badMagic), ErrorCode.INVALID_FRAME);

  // Unsupported version
  const badVer = valid.slice();
  badVer[2] = 0x02;
  expectWspError(() => decodeFrame(badVer), ErrorCode.UNSUPPORTED_REQUIRED_FEATURE);

  // Unknown msgType
  const badType = valid.slice();
  badType[3] = 0x10;
  expectWspError(() => decodeFrame(badType), ErrorCode.INVALID_FRAME);

  // extCount > 0 without FLAG_HAS_EXTENSIONS
  const badFlags = encodeFrame({
    msgType: MsgType.Auth,
    streamOpId: 1n,
    extensions: [{ id: 0x0a0a, value: new Uint8Array([1]) }],
    payload: { token: "t" },
  });
  badFlags[4] = 0x00;
  expectWspError(() => decodeFrame(badFlags), ErrorCode.INVALID_FRAME);

  // Truncated header & truncated payload
  expectWspError(() => decodeFrame(valid.slice(0, 14)), ErrorCode.INVALID_FRAME);
  expectWspError(() => decodeFrame(valid.slice(0, valid.byteLength - 1)), ErrorCode.INVALID_FRAME);

  // Invalid UTF-8 bytes inside payload
  const badUtf8 = encodeFrame({
    msgType: MsgType.Error,
    streamOpId: 5n,
    payload: new Uint8Array([0xff, 0xfe, 0xfd]),
  });
  expectWspError(() => decodeFrame(badUtf8), ErrorCode.INVALID_FRAME);

  // Invalid JSON syntax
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

// Cross-check vectors/wire_vectors.json if present
const vectorsPath = path.join(repoRoot, "vectors", "wire_vectors.json");
let vectorsSummary = "not_present_yet";

if (fs.existsSync(vectorsPath)) {
  await test("Cross-check vectors/wire_vectors.json against independent TS codec", () => {
    const raw = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
    const positiveList =
      raw.positive ?? raw.positive_vectors ?? raw.valid ?? (Array.isArray(raw) ? raw.filter((v) => v.valid !== false && !v.expected_error) : []);
    const negativeList =
      raw.negative ?? raw.negative_vectors ?? raw.invalid ?? (Array.isArray(raw) ? raw.filter((v) => v.valid === false || Boolean(v.expected_error)) : []);

    let posChecked = 0;
    let negChecked = 0;

    for (const vec of positiveList) {
      const hex = vec.encoded_hex ?? vec.hex ?? vec.wire_hex ?? vec.frame_hex;
      if (!hex) continue;
      const bytes = hexToBytes(hex);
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
      // Verify deterministic byte-for-byte re-encode against Rust-generated vector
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
      const expectedCode = vec.expected_error ?? vec.error_code ?? vec.expected_code;
      if (expectedCode) {
        expectWspError(() => decodeFrame(bytes, vec.limits ?? DEFAULT_LIMITS), expectedCode);
      } else {
        assert.throws(() => decodeFrame(bytes, vec.limits ?? DEFAULT_LIMITS), WspError);
      }
      negChecked += 1;
    }

    assert.ok(posChecked + negChecked > 0, "vectors/wire_vectors.json had zero recognized vectors");
    vectorsSummary = `verified (positive=${posChecked}, negative=${negChecked})`;
    console.log(`    Cross-checked vectors/wire_vectors.json: ${vectorsSummary}`);
  });
} else {
  console.log(`  [INFO] vectors/wire_vectors.json not present yet at ${vectorsPath}; skipping external vector cross-check.`);
}

const passed = results.filter((r) => r.status === "PASS").length;
const failed = results.filter((r) => r.status === "FAIL").length;

console.log("\n=== Self-Check Summary ===");
console.log(
  JSON.stringify(
    {
      codec: "sdk/ts/wsp-codec.mjs",
      wire_alpn: ALPN_WSP_LAB,
      wire_version: WIRE_VERSION,
      msg_types_verified: Object.keys(MSG_TYPE_NAMES).length,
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
