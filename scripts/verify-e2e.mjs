#!/usr/bin/env node
/**
 * End-to-End Verification Script for WSP v1 (wsp/1) + Phase 0 (wsp-lab/0)
 * Zero external npm dependencies (Node.js v22+ built-ins only).
 *
 * Verifies:
 * 1. chromium-prototype/wsp-codec.mjs === sdk/ts/wsp-codec.mjs byte-for-byte
 * 2. MV3 manifest.json validity, zero unsafe CSP / external deps, JS syntax check
 * 3. Live `wsp.exe demo` spawning on dedicated ephemeral ports (all 4 bindings + dev bridge)
 * 4. /api/status, /api/state, /api/token (HS256 & EdDSA), /api/metrics, /api/benchmarks
 * 5. Live `wss-bin` (wsp/1 binary+delta+deflate+MAC) & `wss-json` (wsp-lab/0) sessions
 *    against live Rust server via WspBrowserClient (snapshot-to-patch, durable actions,
 *    conflict detection, heartbeat, AI replay, revocation & restoration, tenant isolation)
 */

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";

import {
  ErrorCode,
  MsgType,
  MsgTypeV1,
  WspBrowserClient,
  hexToBytes,
  parseCapabilityToken,
  verifyCapabilityToken,
} from "../chromium-prototype/wsp-codec.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, "..");

// ============================================================================
// 1. Static MV3 & Codec Parity Checks
// ============================================================================

function verifyStaticMv3AndCodec() {
  console.log("[1/5] Checking chromium-prototype/wsp-codec.mjs parity & MV3 CSP compliance...");
  const sdkBytes = fs.readFileSync(path.join(repoRoot, "sdk", "ts", "wsp-codec.mjs"));
  const protoDir = path.join(repoRoot, "chromium-prototype");
  const protoCodecBytes = fs.readFileSync(path.join(protoDir, "wsp-codec.mjs"));

  assert.equal(
    Buffer.compare(sdkBytes, protoCodecBytes),
    0,
    "chromium-prototype/wsp-codec.mjs must match sdk/ts/wsp-codec.mjs byte-for-byte"
  );

  const manifest = JSON.parse(fs.readFileSync(path.join(protoDir, "manifest.json"), "utf8"));
  assert.equal(manifest.manifest_version, 3, "manifest_version must be 3");
  assert.ok(manifest.devtools_page, "devtools_page required");
  assert.ok(manifest.action?.default_popup, "action.default_popup required");
  const cspStr = JSON.stringify(manifest.content_security_policy ?? "");
  assert.ok(!/unsafe-inline|unsafe-eval/i.test(cspStr), "unsafe CSP directives forbidden");

  for (const htmlName of ["devtools.html", "panel.html", "popup.html"]) {
    const html = fs.readFileSync(path.join(protoDir, htmlName), "utf8");
    assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), `${htmlName}: inline <script> forbidden in MV3`);
    assert.ok(!/\son[a-z]+\s*=/i.test(html), `${htmlName}: inline on*= event handlers forbidden in MV3`);
    assert.ok(!/(src|href)\s*=\s*["']https?:\/\//i.test(html), `${htmlName}: external CDN refs forbidden`);
  }

  for (const file of fs.readdirSync(protoDir)) {
    if (file.endsWith(".js") || file.endsWith(".mjs")) {
      execFileSync(process.execPath, ["--check", path.join(protoDir, file)], { stdio: "pipe" });
    }
  }
  console.log("  [PASS] Codec byte-for-byte parity, MV3 manifest, CSP, and JS syntax checks passed.");
}

// ============================================================================
// Minimal Strict-CA RFC 6455 WebSocket Client over node:tls
// ============================================================================

function createStrictCaWebSocketClass(caCertPem) {
  return class NodeTlsWebSocket extends EventEmitter {
    constructor(url, protocols) {
      super();
      this.url = url;
      this.readyState = 0; // CONNECTING
      this.binaryType = "arraybuffer";
      this._rxBuf = Buffer.alloc(0);
      this._fragOpcode = null;
      this._fragChunks = [];
      this._handshakeDone = false;

      const u = new URL(url);
      const port = Number(u.port || 443);
      const host = u.hostname;
      const pathAndQuery = `${u.pathname || "/"}${u.search || ""}`;
      const protoList = Array.isArray(protocols)
        ? protocols
        : typeof protocols === "string"
          ? [protocols]
          : [];

      const wsKey = crypto.randomBytes(16).toString("base64");
      const sock = tls.connect(
        {
          host,
          port,
          ca: caCertPem,
          servername: "localhost",
          ALPNProtocols: ["http/1.1"],
          minVersion: "TLSv1.3",
          maxVersion: "TLSv1.3",
        },
        () => {
          const lines = [
            `GET ${pathAndQuery} HTTP/1.1`,
            `Host: localhost:${port}`,
            "Upgrade: websocket",
            "Connection: Upgrade",
            `Sec-WebSocket-Key: ${wsKey}`,
            "Sec-WebSocket-Version: 13",
          ];
          if (protoList.length > 0) {
            lines.push(`Sec-WebSocket-Protocol: ${protoList.join(", ")}`);
          }
          lines.push("", "");
          sock.write(lines.join("\r\n"));
        }
      );
      this._sock = sock;
      this._wsKey = wsKey;

      sock.on("data", (chunk) => this._onData(chunk));
      sock.on("error", (err) => {
        const wasClosed = this.readyState === 3;
        this.readyState = 3;
        if (!wasClosed && this.listenerCount("error") > 0) {
          this.emit("error", { message: err.message });
        }
      });
      sock.on("close", () => {
        const wasOpen = this.readyState !== 3;
        this.readyState = 3;
        if (wasOpen) {
          this.emit("close", {});
        }
      });
    }

    addEventListener(type, listener) {
      this.on(type, listener);
    }

    removeEventListener(type, listener) {
      this.off(type, listener);
    }

    _onData(chunk) {
      this._rxBuf = Buffer.concat([this._rxBuf, chunk]);
      if (!this._handshakeDone) {
        const hdrEnd = this._rxBuf.indexOf("\r\n\r\n");
        if (hdrEnd === -1) return;
        const rawHdr = this._rxBuf.subarray(0, hdrEnd).toString("latin1");
        this._rxBuf = this._rxBuf.subarray(hdrEnd + 4);
        const lines = rawHdr.split("\r\n");
        if (!lines[0].includes("101")) {
          this.readyState = 3;
          this.emit("error", { message: `WebSocket upgrade failed: ${lines[0]}` });
          this._sock.destroy();
          return;
        }
        const expectedAccept = crypto
          .createHash("sha1")
          .update(`${this._wsKey}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
          .digest("base64");
        const headers = {};
        for (const l of lines.slice(1)) {
          const idx = l.indexOf(":");
          if (idx > 0) {
            headers[l.slice(0, idx).trim().toLowerCase()] = l.slice(idx + 1).trim();
          }
        }
        if (headers["sec-websocket-accept"] !== expectedAccept) {
          this.readyState = 3;
          this.emit("error", { message: "Invalid Sec-WebSocket-Accept" });
          this._sock.destroy();
          return;
        }
        this.protocol = headers["sec-websocket-protocol"] || "";
        this._handshakeDone = true;
        this.readyState = 1; // OPEN
        this.emit("open", {});
      }
      this._drainFrames();
    }

    _drainFrames() {
      while (this._rxBuf.length >= 2) {
        const b0 = this._rxBuf[0];
        const b1 = this._rxBuf[1];
        const fin = (b0 & 0x80) !== 0;
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let pos = 2;

        if (len === 126) {
          if (this._rxBuf.length < pos + 2) return;
          len = this._rxBuf.readUInt16BE(pos);
          pos += 2;
        } else if (len === 127) {
          if (this._rxBuf.length < pos + 8) return;
          len = Number(this._rxBuf.readBigUInt64BE(pos));
          pos += 8;
        }

        const maskLen = masked ? 4 : 0;
        if (this._rxBuf.length < pos + maskLen + len) return;

        let payload = this._rxBuf.subarray(pos + maskLen, pos + maskLen + len);
        if (masked) {
          const mask = this._rxBuf.subarray(pos, pos + 4);
          const unmasked = Buffer.allocUnsafe(len);
          for (let i = 0; i < len; i++) unmasked[i] = payload[i] ^ mask[i & 3];
          payload = unmasked;
        } else {
          payload = Buffer.from(payload);
        }
        this._rxBuf = this._rxBuf.subarray(pos + maskLen + len);

        if (opcode === 0x8) {
          this.close();
          return;
        }
        if (opcode === 0x9) {
          this._sendRawFrame(0x0a, payload); // Pong
          continue;
        }
        if (opcode === 0x0a) {
          continue;
        }

        if (opcode !== 0) {
          this._fragOpcode = opcode;
          this._fragChunks = [payload];
        } else {
          this._fragChunks.push(payload);
        }

        if (fin) {
          const full =
            this._fragChunks.length === 1 ? this._fragChunks[0] : Buffer.concat(this._fragChunks);
          const finalOpcode = this._fragOpcode;
          this._fragOpcode = null;
          this._fragChunks = [];
          if (finalOpcode === 0x1) {
            this.emit("message", { data: full.toString("utf8") });
          } else if (finalOpcode === 0x2) {
            const ab = full.buffer.slice(full.byteOffset, full.byteOffset + full.byteLength);
            this.emit("message", { data: ab });
          }
        }
      }
    }

    _sendRawFrame(opcode, payloadBuf) {
      if (this.readyState !== 1 && opcode !== 0x08) return;
      const len = payloadBuf.length;
      let hdr;
      if (len < 126) {
        hdr = Buffer.allocUnsafe(2);
        hdr[0] = 0x80 | opcode;
        hdr[1] = 0x80 | len;
      } else if (len < 65536) {
        hdr = Buffer.allocUnsafe(4);
        hdr[0] = 0x80 | opcode;
        hdr[1] = 0x80 | 126;
        hdr.writeUInt16BE(len, 2);
      } else {
        hdr = Buffer.allocUnsafe(10);
        hdr[0] = 0x80 | opcode;
        hdr[1] = 0x80 | 127;
        hdr.writeBigUInt64BE(BigInt(len), 2);
      }
      const mask = crypto.randomBytes(4);
      const maskedPayload = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) {
        maskedPayload[i] = payloadBuf[i] ^ mask[i & 3];
      }
      this._sock.write(Buffer.concat([hdr, mask, maskedPayload]));
    }

    send(data) {
      if (typeof data === "string") {
        this._sendRawFrame(0x1, Buffer.from(data, "utf8"));
      } else {
        const buf = Buffer.from(data.buffer ?? data, data.byteOffset ?? 0, data.byteLength ?? data.length);
        this._sendRawFrame(0x2, buf);
      }
    }

    close() {
      if (this.readyState === 3) return;
      const wasOpen = this.readyState === 1;
      if (wasOpen) {
        try {
          this._sendRawFrame(0x08, Buffer.alloc(0));
        } catch {
          // ignore
        }
      }
      this.readyState = 3;
      try {
        this._sock.end();
      } catch {
        // ignore
      }
      this.emit("close", {});
    }
  };
}

// ============================================================================
// Live Demo Process Harness & E2E Tests
// ============================================================================

async function waitForDemoBridge(child) {
  let stdoutAcc = "";
  let stderrAcc = "";
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for demo server startup.\nSTDOUT:\n${stdoutAcc}\nSTDERR:\n${stderrAcc}`));
    }, 15_000);

    child.stdout.on("data", (d) => {
      stdoutAcc += d.toString("utf8");
      const m = stdoutAcc.match(/http:\/\/(127\.0\.0\.1:\d+)/);
      if (m) {
        clearTimeout(timer);
        resolve(`http://${m[1]}`);
      }
    });
    child.stderr.on("data", (d) => {
      stderrAcc += d.toString("utf8");
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`wsp demo exited early with code ${code}\nSTDOUT:\n${stdoutAcc}\nSTDERR:\n${stderrAcc}`));
    });
  });
}

async function waitUntilHttpReady(url) {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(url);
      if (r.ok) return await r.json();
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`HTTP endpoint did not become ready: ${url}`);
}

async function waitForCondition(pred, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

async function runE2E() {
  verifyStaticMv3AndCodec();

  const exePath = path.join(
    repoRoot,
    "target",
    "release",
    process.platform === "win32" ? "wsp.exe" : "wsp"
  );
  assert.ok(fs.existsSync(exePath), `Release binary not found at ${exePath}`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "wsp-e2e-"));
  const dbPath = path.join(tmpDir, "e2e_demo.db");

  console.log("[2/5] Spawning live wsp.exe demo on dedicated ephemeral ports...");
  const child = spawn(
    exePath,
    [
      "demo",
      "--dashboard-addr",
      "127.0.0.1:0",
      "--quic-addr",
      "127.0.0.1:0",
      "--ws-addr",
      "127.0.0.1:0",
      "--h3-addr",
      "127.0.0.1:0",
      "--wt-addr",
      "127.0.0.1:0",
      "--db-path",
      dbPath,
    ],
    { cwd: repoRoot, stdio: ["ignore", "pipe", "pipe"] }
  );

  try {
    const bridgeBase = await waitForDemoBridge(child);
    console.log(`  [PASS] Live demo bridge listening at ${bridgeBase}`);

    console.log("[3/5] Verifying /api/status, /api/token, /api/metrics, /api/benchmarks...");
    const status = await waitUntilHttpReady(`${bridgeBase}/api/status?client_idx=0`);
    assert.ok(status.endpoints?.quic_wsp?.addr, "quic_wsp endpoint missing");
    assert.ok(status.endpoints?.wss?.addr, "wss endpoint missing");
    assert.ok(status.endpoints?.h3_sse?.addr, "h3_sse endpoint missing");
    assert.ok(status.endpoints?.webtransport?.addr, "webtransport endpoint missing");
    assert.ok(status.endpoints?.webtransport?.wt_cert_sha256_base64, "wt_cert_sha256_base64 missing");
    assert.ok(status.endpoints?.ca_cert_pem?.includes("BEGIN CERTIFICATE"), "ca_cert_pem missing");

    const wtHashBytes = Buffer.from(status.endpoints.webtransport.wt_cert_sha256_base64, "base64");
    assert.equal(wtHashBytes.length, 32, "WT cert SHA-256 must decode to 32 bytes");

    // Mint & verify HS256 and EdDSA wsp1.* tokens
    const tokHsResp = await fetch(`${bridgeBase}/api/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_idx: 0, alg: "HS256" }),
    });
    assert.equal(tokHsResp.status, 200);
    const tokHs = await tokHsResp.json();
    assert.ok(tokHs.token.startsWith("wsp1."), "HS256 token must start with wsp1.");
    const parsedHs = parseCapabilityToken(tokHs.token, { pinnedAlg: "HS256", expectedAud: "wsp-lab" });
    assert.equal(parsedHs.claims.sub, "client-00");
    assert.equal(parsedHs.claims.tid, "tenant-a");

    const tokEdResp = await fetch(`${bridgeBase}/api/token?client_idx=0&alg=EdDSA`);
    assert.equal(tokEdResp.status, 200);
    const tokEd = await tokEdResp.json();
    assert.ok(tokEd.token.startsWith("wsp1."), "EdDSA token must start with wsp1.");
    const verifiedEd = await verifyCapabilityToken(tokEd.token, {
      pinnedAlg: "EdDSA",
      expectedAud: "wsp-lab",
      ed25519PublicKey: hexToBytes(tokEd.ed25519_public_key_hex),
    });
    assert.equal(verifiedEd.claims.sub, "client-00");

    // /api/metrics compression savings check
    const metricsResp = await fetch(`${bridgeBase}/api/metrics`);
    assert.equal(metricsResp.status, 200);
    const metrics = await metricsResp.json();
    const v1All = metrics.profiles.find((p) => p.id === "wsp1-all-deflate-stream");
    assert.ok(v1All, "wsp1-all-deflate-stream profile missing in /api/metrics");
    assert.ok(
      v1All.savings_vs_v0_pct > 70,
      `Expected >70% savings vs v0 in /api/metrics, got ${v1All.savings_vs_v0_pct}`
    );

    // /api/benchmarks
    const benchResp = await fetch(`${bridgeBase}/api/benchmarks`);
    assert.equal(benchResp.status, 200);
    await benchResp.json();
    console.log(
      `  [PASS] Bridge APIs verified (all 4 endpoints live, EdDSA+HS256 wsp1.* tokens verified, wsp/1 sample savings=${v1All.savings_vs_v0_pct.toFixed(1)}%).`
    );

    // ========================================================================
    // 4. Live wss-bin (wsp/1 binary+delta+deflate+MAC) via WspBrowserClient
    // ========================================================================
    console.log("[4/5] Testing live wss-bin (wsp/1) session against Rust server...");
    const StrictWs = createStrictCaWebSocketClass(status.endpoints.ca_cert_pem);
    const wsUrl = status.endpoints.wss.url;

    const clientV1 = new WspBrowserClient({ WebSocketImpl: StrictWs });
    const authOkV1 = await clientV1.connectWebSocket(wsUrl, tokHs.token, {
      binary: true,
      capabilities: {
        compact_binary_delta: true,
        compression_mode: "deflate-stream",
        stream_isolation: true,
        auth_mac: true,
        fast_resume_pipelining: true,
      },
    });
    assert.equal(clientV1.binding, "wss-bin");
    assert.equal(authOkV1.principal_id, "client-00");
    assert.equal(authOkV1.negotiated.compact_binary_delta, true);
    assert.equal(authOkV1.negotiated.compression_mode, "deflate-stream");
    assert.equal(authOkV1.negotiated.auth_mac, true);
    assert.ok(authOkV1.session_id && authOkV1.frame_mac_key_b64);

    // Subscribe to quotes & positions, wait for snapshots + live ticker patch
    let quoteSnap = null;
    let posSnap = null;
    let quoteRev = 0;
    const quotePatches = [];
    const posErrors = [];

    clientV1.subscribe(
      { resource: "quotes" },
      {
        onEvent: (env) => {
          if (env.msgType === MsgTypeV1.Snapshot) {
            quoteSnap = env.payload;
            quoteRev = env.payload.revision;
          } else if (env.msgType === MsgTypeV1.Patch) {
            assert.equal(env.payload.base_revision, quoteRev, "quote patch base_revision continuity");
            quoteRev = env.payload.end_revision;
            quotePatches.push(env.payload);
          }
        },
        onError: (err) => {
          throw err;
        },
      }
    );

    clientV1.subscribe(
      { resource: "positions" },
      {
        onEvent: (env) => {
          if (env.msgType === MsgTypeV1.Snapshot) {
            posSnap = env.payload;
          } else if (env.msgType === MsgTypeV1.Error) {
            posErrors.push(env.payload);
          }
        },
      }
    );

    await waitForCondition(() => quoteSnap !== null && posSnap !== null, 5_000, "initial v1 snapshots");
    assert.equal(quoteSnap.records.length, 100);
    assert.equal(posSnap.records.length, 10);

    // Wait for at least 1 live quote ticker patch (ticker runs at 2 Hz)
    await waitForCondition(() => quotePatches.length >= 1, 5_000, "live quote patch over wss-bin");

    // Heartbeat
    const pong = await clientV1.sendHeartbeat(77, "e2e-cur");
    assert.equal(pong.is_pong, true);
    assert.equal(pong.seq, 77);

    // Durable action + idempotency + conflict
    const act1 = await clientV1.invokeAction({
      operation_id: "e2e-op-1",
      action: "place_simulated_order",
      payload: { symbol: "POS00", delta_qty: 4 },
    });
    assert.equal(act1.status, "committed");
    const actDup = await clientV1.invokeAction({
      operation_id: "e2e-op-1",
      action: "place_simulated_order",
      payload: { symbol: "POS00", delta_qty: 4 },
    });
    assert.equal(actDup.effect_count, act1.effect_count, "duplicate operation_id must reconcile");

    await assert.rejects(
      () =>
        clientV1.invokeAction({
          operation_id: "e2e-op-1",
          action: "place_simulated_order",
          payload: { symbol: "POS00", delta_qty: 99 },
        }),
      (err) => err.code === ErrorCode.OPERATION_CONFLICT
    );

    // AI context upload + append + invoke + replay
    const rev1 = await clientV1.aiContextOp({
      op: "upload",
      context_id: "ctx-e2e-a",
      content: "E2E tenant-a scoped context",
    });
    const rev2 = await clientV1.aiContextOp({
      op: "append",
      context_id: "ctx-e2e-a",
      parent_revision_id: rev1.revision_id,
      delta: "limit=42",
    });
    const aiEvs = await clientV1.aiInvoke({
      invocation_id: "inv-e2e-1",
      context_id: "ctx-e2e-a",
      revision_id: rev2.revision_id,
      prompt: "summarize",
      output_mode: "utf8_text",
    });
    assert.equal(aiEvs.length, 7);
    assert.ok(aiEvs.every((e) => e.simulated === true));

    const aiReplay = await clientV1.aiInvoke({
      invocation_id: "inv-e2e-1",
      context_id: "ctx-e2e-a",
      revision_id: rev2.revision_id,
      prompt: "summarize",
      output_mode: "utf8_text",
      since_seq: 3,
    });
    assert.equal(aiReplay.length, 4);
    assert.equal(aiReplay[0].seq, 4);

    // Pre-mint a second valid token before revoking so we can test server-side REVOKED enforcement
    // even after /api/token refuses to mint for revoked principals.
    const preRevokeTokResp = await fetch(`${bridgeBase}/api/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_idx: 0, alg: "HS256" }),
    });
    assert.equal(preRevokeTokResp.status, 200);
    const preRevokeTok = await preRevokeTokResp.json();

    // Out-of-range client_idx must be rejected with 400 Bad Request
    const badIdxResp = await fetch(`${bridgeBase}/api/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_idx: 20, alg: "HS256" }),
    });
    assert.equal(badIdxResp.status, 400);

    // Revocation check
    const revResp = await fetch(`${bridgeBase}/api/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_idx: 0 }),
    });
    assert.equal(revResp.status, 200);

    // Minting while revoked MUST fail with 403 REVOKED
    const revokedMintResp = await fetch(`${bridgeBase}/api/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_idx: 0, alg: "HS256" }),
    });
    assert.equal(revokedMintResp.status, 403);
    const revokedMintBody = await revokedMintResp.json();
    assert.equal(revokedMintBody.error, "REVOKED");

    await assert.rejects(
      () =>
        clientV1.invokeAction({
          operation_id: "e2e-op-after-revoke",
          action: "place_simulated_order",
          payload: { symbol: "POS00", delta_qty: 1 },
        }),
      (err) => err.code === ErrorCode.REVOKED
    );

    // Re-auth with a pre-minted token while revoked must fail with REVOKED
    const clientRevoked = new WspBrowserClient({ WebSocketImpl: StrictWs });
    await assert.rejects(
      () => clientRevoked.connectWebSocket(wsUrl, preRevokeTok.token, { binary: true }),
      (err) => err.code === ErrorCode.REVOKED
    );
    clientRevoked.close();

    // Restore principal
    await fetch(`${bridgeBase}/api/restore`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_idx: 0 }),
    });
    clientV1.close();
    console.log(
      `  [PASS] Live wss-bin (wsp/1) verified (patches=${quotePatches.length}, tx=${clientV1.wireMetrics.bytesSent}B, rx=${clientV1.wireMetrics.bytesReceived}B, revocation+AI replay passed).`
    );

    // ========================================================================
    // 5. Live wss-json (wsp-lab/0) Compatibility & Cross-Tenant Isolation
    // ========================================================================
    console.log("[5/5] Testing live wss-json (wsp-lab/0) & cross-tenant isolation...");
    const tokBResp = await fetch(`${bridgeBase}/api/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_idx: 10, alg: "HS256" }),
    });
    const tokB = await tokBResp.json();

    const clientV0 = new WspBrowserClient({ WebSocketImpl: StrictWs });
    const authOkV0 = await clientV0.connectWebSocket(wsUrl, tokB.token, { binary: false });
    assert.equal(clientV0.binding, "wss-json");
    assert.equal(authOkV0.principal_id, "client-10");
    assert.equal(authOkV0.tenant_id, "tenant-b");

    const actB = await clientV0.invokeAction({
      operation_id: "e2e-op-b-1",
      action: "place_simulated_order",
      payload: { symbol: "POS00", delta_qty: 2 },
    });
    assert.equal(actB.tenant_id, "tenant-b");

    // /api/state?client_idx=0 MUST never leak tenant-b actions!
    const stateAResp = await fetch(`${bridgeBase}/api/state?client_idx=0`);
    assert.equal(stateAResp.status, 200);
    const stateA = await stateAResp.json();
    assert.ok(
      stateA.actions.every((a) => a.tenant_id === "tenant-a"),
      "tenant-a /api/state leaked non-tenant-a actions"
    );

    let v0PosSnap = null;
    clientV0.subscribe(
      { resource: "positions" },
      {
        onEvent: (env) => {
          if (env.msgType === MsgType.Snapshot) v0PosSnap = env.payload;
        },
      }
    );
    await waitForCondition(() => v0PosSnap !== null, 5_000, "wss-json positions snapshot");
    assert.equal(v0PosSnap.records.length, 10);
    const pos0 = v0PosSnap.records[0].position ?? v0PosSnap.records[0];
    assert.equal(pos0.tenant_id, "tenant-b");

    // Cross-tenant AI context isolation check
    await assert.rejects(
      () =>
        clientV0.aiInvoke({
          invocation_id: "inv-steal-e2e",
          context_id: "ctx-e2e-a",
          revision_id: rev2.revision_id,
          prompt: "steal",
          output_mode: "utf8_text",
        }),
      (err) => err.code === ErrorCode.UNAUTHORIZED
    );

    clientV0.close();
    console.log("  [PASS] Live wss-json (wsp-lab/0) & cross-tenant isolation verified.");
    console.log("\n=== E2E VERIFICATION SUITE PASSED (ALL 5 STAGES) ===");
  } finally {
    try {
      child.kill();
    } catch {
      // ignore
    }
    await new Promise((r) => setTimeout(r, 250));
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors on Windows
    }
  }
}

runE2E().catch((err) => {
  console.error("\n[E2E FAILED]", err);
  process.exit(1);
});
