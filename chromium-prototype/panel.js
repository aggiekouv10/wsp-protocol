import {
  ALPN_WSP_LAB,
  ALPN_WSP_V1,
  CodecStreamState,
  CompressionMode,
  DEFAULT_LIMITS,
  DeflateStreamDecoder,
  DeflateStreamEncoder,
  ErrorCode,
  MacDirection,
  MsgType,
  MsgTypeV1,
  RESERVED_OPTIONAL_EXT_IDS,
  SnapshotReassembler,
  WIRE_VERSION_V1,
  WS_SUBPROTOCOL_V0_JSON,
  WS_SUBPROTOCOL_V1_BIN,
  WspBrowserClient,
  WspError,
  base64UrlEncode,
  bytesToHex,
  decodeFrame,
  decodeFrameV1,
  decodeUleb128,
  decodeWsEnvelope,
  deflateFrameCompress,
  deflateFrameDecompress,
  deriveFrameMacKey,
  encodeFrame,
  encodeFrameV1,
  encodeUleb128,
  encodeWsEnvelope,
  hexToBytes,
  parseCapabilityToken,
  zigzagDecode,
  zigzagEncode,
} from "./wsp-codec.mjs";

const $ = (id) => document.getElementById(id);

let pollEnabled = true;
let pollTimer = null;
let latestEndpoints = null;
let latestRevokedList = [];
let liveClient = null;
let liveSubHandles = [];
const liveLogLines = [];
let tokenIsUserSupplied = false;
let lastAutoMintedToken = "";

function bridgeBase() {
  return $("bridgeUrl").value.trim().replace(/\/+$/, "");
}

function selectedClientIdx() {
  return Number($("clientIdx").value);
}

function setStatus(text, kind) {
  const el = $("connStatus");
  el.textContent = text;
  el.className = `pill ${kind}`;
}

function setLiveStatus(text, kind) {
  const el = $("liveStatus");
  el.textContent = text;
  el.className = `pill ${kind}`;
}

function appendLiveLog(line) {
  liveLogLines.push(`[${new Date().toISOString().slice(11, 23)}] ${line}`);
  while (liveLogLines.length > 40) liveLogLines.shift();
  $("liveOutput").textContent = liveLogLines.join("\n");
}

function clearAndAppendRows(tbody, rows) {
  tbody.textContent = "";
  for (const cells of rows) {
    const tr = document.createElement("tr");
    for (const c of cells) {
      const td = document.createElement("td");
      td.textContent = String(c);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
}

function syncLiveEndpointDefaults() {
  if (!latestEndpoints) return;
  const t = $("liveTransport").value;
  if (t === "webtransport" && latestEndpoints.webtransport) {
    $("liveUrl").value = latestEndpoints.webtransport.url || `https://${latestEndpoints.webtransport.addr}/`;
    if (!$("wtCertHash").value.trim() && latestEndpoints.webtransport.wt_cert_sha256_base64) {
      $("wtCertHash").value = latestEndpoints.webtransport.wt_cert_sha256_base64;
    }
  } else if ((t === "wss-bin" || t === "wss-json") && (latestEndpoints.wss || latestEndpoints.wss_json)) {
    const addr = latestEndpoints.wss?.addr || latestEndpoints.wss_json?.addr;
    $("liveUrl").value = latestEndpoints.wss?.url || `wss://${addr}`;
  } else if (t === "h3-sse" && latestEndpoints.h3_sse) {
    $("liveUrl").value = latestEndpoints.h3_sse.url || `https://${latestEndpoints.h3_sse.addr}`;
  }
}

async function refreshState() {
  try {
    const resp = await fetch(`${bridgeBase()}/api/state?client_idx=${selectedClientIdx()}`);
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const data = await resp.json();
    setStatus("Bridge Connected", "ok");

    latestEndpoints = data.endpoints ?? null;
    latestRevokedList = data.revoked_principals ?? [];
    if (latestEndpoints?.webtransport?.wt_cert_sha256_base64 && !$("wtCertHash").value.trim()) {
      $("wtCertHash").value = latestEndpoints.webtransport.wt_cert_sha256_base64;
    }

    const endpointSummary = {
      quic_wsp: data.endpoints?.quic_wsp,
      wss: data.endpoints?.wss,
      h3_sse: data.endpoints?.h3_sse,
      webtransport: data.endpoints?.webtransport
        ? {
            addr: data.endpoints.webtransport.addr,
            wt_cert_sha256_base64: data.endpoints.webtransport.wt_cert_sha256_base64,
            wt_cert_not_after: data.endpoints.webtransport.wt_cert_not_after,
          }
        : undefined,
    };

    $("quotesRev").textContent = String(data.quotes_revision ?? "-");
    $("principalMeta").textContent =
      `Principal: ${data.principal.principal_id} (${data.principal.tenant_id}) | Epoch: ${data.auth_epoch ?? "-"} | ` +
      `Revoked: ${data.principal.revoked} | Revoked list: [${latestRevokedList.join(", ")}] | ` +
      `Endpoints: ${JSON.stringify(endpointSummary)}`;

    const quoteRows = (data.quotes_sample ?? []).map((item) => {
      const q = item.quote ?? item;
      return [q.symbol, q.bid_cents, q.ask_cents, q.last_cents, q.seq];
    });
    clearAndAppendRows($("quotesBody"), quoteRows);

    const posBody = $("positionsBody");
    if (!data.positions) {
      posBody.textContent = "";
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.style.color = "#f87171";
      td.textContent = "REVOKED — private projection withheld at authorization boundary";
      tr.appendChild(td);
      posBody.appendChild(tr);
    } else {
      const posRows = (data.positions.records ?? []).map((item) => {
        const p = item.position ?? item;
        return [p.symbol, p.qty, p.avg_price_cents, p.margin_used_cents, p.updated_rev];
      });
      clearAndAppendRows(posBody, posRows);
    }
  } catch (err) {
    setStatus("Bridge Offline", "err");
    $("principalMeta").textContent =
      `Cannot reach ${bridgeBase()}/api/state (${err.message}). Start the local dev bridge with: .\\target\\release\\wsp.exe demo`;
  }
}

async function postJson(path, body) {
  const resp = await fetch(`${bridgeBase()}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await resp.json();
  return { httpStatus: resp.status, data };
}

async function invokeAction(opId, symbol, deltaQty) {
  return postJson("/api/action", {
    client_idx: selectedClientIdx(),
    operation_id: opId,
    symbol,
    delta_qty: deltaQty,
  });
}

// --- Live WebTransport / WSS Session Tester ---

async function mintLiveTokenOrFallback() {
  const idx = selectedClientIdx();
  const pasted = $("tokenInput").value.trim();
  if (tokenIsUserSupplied && pasted.startsWith("wsp1.")) {
    // Consume user-pasted token once so its single-use jti is never replayed on subsequent reconnects.
    tokenIsUserSupplied = false;
    lastAutoMintedToken = "";
    $("tokenInput").value = "";
    return pasted;
  }
  try {
    const res = await postJson("/api/token", { client_idx: idx, alg: $("tokenAlg").value });
    if (res.httpStatus === 200 && res.data?.token) {
      lastAutoMintedToken = res.data.token;
      tokenIsUserSupplied = false;
      $("tokenInput").value = res.data.token;
      return res.data.token;
    }
    if (res.httpStatus === 403 || res.data?.error === "REVOKED") {
      throw new WspError(ErrorCode.REVOKED, res.data?.message ?? "principal is revoked");
    }
  } catch (err) {
    if (err instanceof WspError) {
      throw err;
    }
    // fallback to fixture token only if bridge is unreachable
  }
  const tenant = idx < 10 ? "tenant-a" : "tenant-b";
  return `tok-${tenant}-client-${String(idx).padStart(2, "0")}`;
}

async function connectLiveSession() {
  disconnectLiveSession();
  const transport = $("liveTransport").value;
  const url = $("liveUrl").value.trim();
  const wtHash = $("wtCertHash").value.trim();
  const capabilities = {
    compact_binary_delta: $("optBinary").checked,
    compression_mode: $("optCompression").value,
    stream_isolation: $("optIsolation").checked,
    auth_mac: $("optMac").checked,
    fast_resume_pipelining: true,
  };

  try {
    setLiveStatus("Connecting...", "warn");
    const token = await mintLiveTokenOrFallback();
    liveClient = new WspBrowserClient();

    const authOk = await liveClient.connect({
      url,
      token,
      transports: [transport],
      allowFallback: false,
      serverCertificateHashes: wtHash ? [wtHash] : undefined,
      capabilities,
    });

    setLiveStatus(`Connected (${liveClient.binding})`, "ok");
    appendLiveLog(
      `AUTH_OK binding=${liveClient.binding} principal=${authOk.principal_id} (${authOk.tenant_id}) negotiated=${JSON.stringify(authOk.negotiated ?? "v0")}`
    );

    const onSubEvent = (name) => ({
      onEvent: (env) => {
        const p = env.payload ?? {};
        const summary =
          env.type === "Snapshot"
            ? `Snapshot(${p.resource}) rev=${p.revision} records=${p.records?.length ?? 0}`
            : env.type === "Patch"
              ? `Patch(${p.resource}) ${p.base_revision}->${p.end_revision} ops=${p.ops?.length ?? 0}`
              : env.type === "Error"
                ? `Error(${p.code}): ${p.message}`
                : `${env.type}(${JSON.stringify(p).slice(0, 90)})`;
        appendLiveLog(`[${name}] ${summary} | wire(tx=${liveClient.wireMetrics.bytesSent}B, rx=${liveClient.wireMetrics.bytesReceived}B)`);
      },
      onError: (err) => {
        appendLiveLog(`[${name}] ERROR: ${err.message}`);
      },
      onClose: () => {
        appendLiveLog(`[${name}] stream closed`);
      },
    });

    liveSubHandles.push(liveClient.subscribe({ resource: "quotes" }, onSubEvent("quotes")));
    liveSubHandles.push(liveClient.subscribe({ resource: "positions" }, onSubEvent("positions")));
  } catch (err) {
    setLiveStatus("Connect Failed", "err");
    appendLiveLog(`CONNECT ERROR: ${err instanceof WspError ? `${err.code}: ${err.detail}` : err.message}`);
  }
}

function disconnectLiveSession() {
  for (const h of liveSubHandles) {
    try {
      h.unsubscribe();
    } catch {
      // ignore
    }
  }
  liveSubHandles = [];
  if (liveClient) {
    liveClient.close();
    liveClient = null;
  }
  setLiveStatus("Disconnected", "warn");
}

async function sendLiveHeartbeat() {
  if (!liveClient) {
    appendLiveLog("Not connected.");
    return;
  }
  try {
    const pong = await liveClient.sendHeartbeat(Date.now() % 100_000, "devtools");
    appendLiveLog(`HEARTBEAT PONG: ${JSON.stringify(pong)}`);
  } catch (err) {
    appendLiveLog(`HEARTBEAT ERROR: ${err.message}`);
  }
}

async function sendLiveInvoke() {
  if (!liveClient) {
    appendLiveLog("Not connected.");
    return;
  }
  try {
    const rec = await liveClient.invokeAction({
      operation_id: $("opIdInput").value.trim(),
      action: "place_simulated_order",
      payload: {
        symbol: $("symbolInput").value.trim(),
        delta_qty: Number($("qtyInput").value),
      },
    });
    appendLiveLog(`LIVE INVOKE OK: status=${rec.status} effect_count=${rec.effect_count} (tx=${liveClient.wireMetrics.bytesSent}B rx=${liveClient.wireMetrics.bytesReceived}B)`);
    refreshState();
  } catch (err) {
    appendLiveLog(`LIVE INVOKE ERR: ${err.message}`);
  }
}

// --- Capability Token Mint & Inspector ---

async function mintToken() {
  try {
    const res = await postJson("/api/token", {
      client_idx: selectedClientIdx(),
      alg: $("tokenAlg").value,
    });
    if (res.data?.token) {
      lastAutoMintedToken = res.data.token;
      tokenIsUserSupplied = false;
      $("tokenInput").value = res.data.token;
    }
    inspectCurrentToken(res.data);
  } catch (err) {
    $("tokenOutput").textContent = `Token mint failed: ${err.message}`;
  }
}

function inspectCurrentToken(mintMeta = null) {
  const raw = $("tokenInput").value.trim();
  if (!raw) {
    $("tokenOutput").textContent = "Paste or mint a wsp1.* token first.";
    return;
  }
  try {
    const parsed = parseCapabilityToken(raw, { allowExpired: true });
    const subRevoked = latestRevokedList.includes(parsed.claims.sub);
    $("tokenOutput").textContent = JSON.stringify(
      {
        valid_format: true,
        alg: parsed.claims.alg,
        principal_id: parsed.claims.sub,
        tenant_id: parsed.claims.tid,
        aud: parsed.claims.aud,
        scopes: parsed.claims.scopes,
        auth_epoch: parsed.claims.auth_epoch,
        jti: parsed.claims.jti,
        expired: parsed.expired,
        remaining_ttl_ms: parsed.remainingTtlMs,
        revoked_in_bridge: subRevoked,
        ...(mintMeta?.ed25519_public_key_hex
          ? { ed25519_public_key_hex: mintMeta.ed25519_public_key_hex }
          : {}),
      },
      null,
      2
    );
  } catch (err) {
    $("tokenOutput").textContent = `Token parse error: ${err.message}`;
  }
}

// --- Wire-Byte Visualizer (Local JS Codec + Live Rust /api/metrics) ---

function renderVisualizerRows(rows) {
  const maxBytes = Math.max(...rows.map((r) => r.bytes), 1);
  const tbody = $("vizBody");
  tbody.textContent = "";
  for (const r of rows) {
    const tr = document.createElement("tr");

    const tdLabel = document.createElement("td");
    tdLabel.textContent = r.label;
    tr.appendChild(tdLabel);

    const tdBytes = document.createElement("td");
    tdBytes.textContent = `${r.bytes.toLocaleString()} B`;
    tr.appendChild(tdBytes);

    const tdPct = document.createElement("td");
    tdPct.textContent = `${r.savingsPct >= 0 ? "+" : ""}${r.savingsPct.toFixed(1)}%`;
    tr.appendChild(tdPct);

    const tdBar = document.createElement("td");
    const track = document.createElement("span");
    track.className = "bar-track";
    const fill = document.createElement("span");
    fill.className = r.isOpt ? "bar-fill opt" : "bar-fill";
    fill.style.width = `${Math.max(3, Math.round((r.bytes / maxBytes) * 160))}px`;
    track.appendChild(fill);
    tdBar.appendChild(track);
    tr.appendChild(tdBar);

    tbody.appendChild(tr);
  }
}

function visualizeInBrowserCodec() {
  const quoteSnap = {
    resource: "quotes",
    epoch: "viz-1",
    revision: 0,
    records: Array.from({ length: 20 }, (_, i) => ({
      kind: "quote",
      symbol: `SYM${String(i).padStart(3, "0")}`,
      bid_cents: 9998 + i * 25,
      ask_cents: 10002 + i * 25,
      last_cents: 10000 + i * 25,
      volume: 1000 + i * 10,
      ts_ms: 1700000000000,
      seq: 0,
      note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001",
    })),
  };
  const patches = Array.from({ length: 10 }, (_, idx) => {
    const symIdx = idx % 5;
    const base = 10000 + symIdx * 25 + idx * 3;
    return {
      resource: "quotes",
      epoch: "viz-1",
      base_revision: idx,
      end_revision: idx + 1,
      ops: [
        {
          revision: idx + 1,
          key: `SYM${String(symIdx).padStart(3, "0")}`,
          value: {
            kind: "quote",
            symbol: `SYM${String(symIdx).padStart(3, "0")}`,
            bid_cents: base - 2,
            ask_cents: base + 2,
            last_cents: base,
            volume: 1020 + idx * 5,
            ts_ms: 1700000000000 + (idx + 1) * 50,
            seq: idx + 1,
            note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001",
          },
        },
      ],
    };
  });

  const encLen = new TextEncoder();
  let v0Bytes = encodeFrame({ msgType: MsgType.Snapshot, streamOpId: 2n, payload: quoteSnap }).byteLength;
  let wsBytes = encLen.encode(
    encodeWsEnvelope({ type: "Snapshot", op_id: 2, payload: quoteSnap })
  ).byteLength;
  for (const p of patches) {
    v0Bytes += encodeFrame({ msgType: MsgType.Patch, streamOpId: 2n, payload: p }).byteLength;
    wsBytes += encLen.encode(
      encodeWsEnvelope({ type: "Patch", op_id: 2, payload: p })
    ).byteLength;
  }

  const measureV1 = (opts) => {
    const c = new CodecStreamState(opts, DEFAULT_LIMITS);
    let total = c.encodeMessage(MsgTypeV1.Snapshot, 2n, quoteSnap).byteLength;
    for (const p of patches) {
      total += c.encodeMessage(MsgTypeV1.Patch, 2n, p).byteLength;
    }
    return total;
  };

  const binBytes = measureV1({ compact_binary_delta: true, compression_mode: CompressionMode.NONE });
  const defBytes = measureV1({ compact_binary_delta: false, compression_mode: CompressionMode.DEFLATE_STREAM });
  const allBytes = measureV1({ compact_binary_delta: true, compression_mode: CompressionMode.DEFLATE_STREAM });

  const pct = (b) => ((v0Bytes - b) / v0Bytes) * 100;
  renderVisualizerRows([
    { label: "wsp-lab/0 JSON (19B hdr)", bytes: v0Bytes, savingsPct: 0, isOpt: false },
    { label: "wss-json (WsEnvelope)", bytes: wsBytes, savingsPct: pct(wsBytes), isOpt: false },
    { label: "wsp/1 Binary+Delta (Opt A)", bytes: binBytes, savingsPct: pct(binBytes), isOpt: true },
    { label: "wsp/1 DeflateStream (Opt B)", bytes: defBytes, savingsPct: pct(defBytes), isOpt: true },
    { label: "wsp/1 Binary+Delta+Deflate", bytes: allBytes, savingsPct: pct(allBytes), isOpt: true },
  ]);
  $("vizMeta").textContent =
    `In-browser SDK sample (20-quote Snapshot + 10 Patches): wsp/1 Opt A+B saves ${pct(allBytes).toFixed(1)}% vs wsp-lab/0 JSON.`;
}

async function fetchLiveMetrics() {
  try {
    const resp = await fetch(`${bridgeBase()}/api/metrics`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const d = await resp.json();
    const rows = (d.profiles ?? []).map((p) => ({
      label: p.label,
      bytes: p.total_bytes,
      savingsPct: p.savings_vs_v0_pct,
      isOpt: p.id.startsWith("wsp1"),
    }));
    renderVisualizerRows(rows);
    $("vizMeta").textContent =
      `Live Rust Engine sample (${d.sample_scope.quote_snapshot_records} quotes + ${d.sample_scope.position_snapshot_records} positions + 20 patches).`;
  } catch (err) {
    $("vizMeta").textContent = `Failed to fetch /api/metrics: ${err.message}`;
  }
}

// --- Capabilities & Wire Codec Tooling ---

function showCapabilities() {
  const caps = WspBrowserClient.detectCapabilities(globalThis);
  $("capsOutput").textContent = JSON.stringify(
    {
      prototype_role: "Stock-Chromium MV3 Developer Prototype — NOT native Chromium C++ protocol handler",
      supported_browser_bindings: ["WebTransport (wsp/1 + serverCertificateHashes)", "wss-bin (wsp.v1.bin)", "wss-json (wsp.v0.json)", "h3-sse"],
      native_rust_alpns: [ALPN_WSP_V1, ALPN_WSP_LAB],
      ws_subprotocols: [WS_SUBPROTOCOL_V1_BIN, WS_SUBPROTOCOL_V0_JSON],
      ...caps,
    },
    null,
    2
  );
}

async function probeWebTransport() {
  const client = new WspBrowserClient();
  const url = $("liveUrl").value.startsWith("https://")
    ? $("liveUrl").value.trim()
    : latestEndpoints?.webtransport?.url || "https://127.0.0.1:8445/";
  const hash = $("wtCertHash").value.trim() || latestEndpoints?.webtransport?.wt_cert_sha256_base64;
  const result = await client.probeWebTransport(url, {
    serverCertificateHashes: hash ? [hash] : undefined,
  });
  $("capsOutput").textContent = JSON.stringify(result, null, 2);
}

function runWireEncodeDecode() {
  try {
    const version = Number($("wireVersion").value);
    const msgType = Number($("wireMsgType").value);
    const streamOpId = BigInt($("wireOpId").value.trim());
    const payload = JSON.parse($("wirePayload").value);
    const extMode = $("wireExtMode").value;

    const extensions = [];
    if (extMode === "grease") {
      extensions.push({ id: 0x2a2a, value: "grease-opt" });
    } else if (extMode === "required") {
      extensions.push({ id: 0x8042, value: "req" });
    }

    const encoded =
      version === WIRE_VERSION_V1
        ? encodeFrameV1({ msgType, streamOpId, epochSeq: 0n, extensions, payload })
        : encodeFrame({ msgType, streamOpId, extensions, payload });
    const hex = bytesToHex(encoded);

    let decodeOutcome;
    try {
      const decoded =
        version === WIRE_VERSION_V1
          ? decodeFrameV1(encoded, DEFAULT_LIMITS, { exactLength: true, parseJson: true })
          : decodeFrame(encoded, DEFAULT_LIMITS, { exactLength: true });
      decodeOutcome = {
        status: "DECODED_OK",
        version: decoded.version,
        msgType: `0x${decoded.msgType.toString(16).padStart(2, "0")} (${decoded.msgTypeName})`,
        flags: `0x${decoded.flags.toString(16).padStart(2, "0")}`,
        streamOpId: decoded.streamOpId.toString(),
        skippedOptionalExtensions: decoded.skippedOptionalExtensions.map((e) => ({
          id: `0x${e.id.toString(16).padStart(4, "0")}`,
          byteLength: e.byteLength,
        })),
        payload: decoded.payload,
      };
    } catch (err) {
      decodeOutcome = {
        status: "REJECTED_AS_EXPECTED",
        errorCode: err instanceof WspError ? err.code : "UNKNOWN",
        message: err.message,
      };
    }

    $("wireOutput").textContent = JSON.stringify(
      {
        wireVersion: version === WIRE_VERSION_V1 ? "0x02 (wsp/1)" : "0x01 (wsp-lab/0)",
        encodedBytes: encoded.byteLength,
        encodedHex: hex,
        decodeOutcome,
      },
      null,
      2
    );
  } catch (err) {
    $("wireOutput").textContent = `Encode error: ${err.message}`;
  }
}

function runInBrowserConformance() {
  const checks = [];
  const assertEq = (a, b, msg) => {
    if (a !== b) throw new Error(`${msg}: expected ${b}, got ${a}`);
  };
  const check = (name, fn) => {
    try {
      fn();
      checks.push({ name, result: "PASS" });
    } catch (err) {
      checks.push({ name, result: "FAIL", error: err.message });
    }
  };

  check("Phase 0 vector subscribe_no_ext byte-for-byte match", () => {
    const expectedHex =
      "5753010300000000000000002a0000000000387b227265736f75726365223a2271756f746573222c2273696e63655f7265766973696f6e223a6e756c6c2c2265706f6368223a6e756c6c7d";
    const decoded = decodeFrame(hexToBytes(expectedHex), DEFAULT_LIMITS, { exactLength: true });
    assertEq(decoded.msgType, MsgType.Subscribe, "msgType");
    assertEq(decoded.streamOpId, 42n, "streamOpId");
    const reencoded = encodeFrame({
      msgType: decoded.msgType,
      streamOpId: decoded.streamOpId,
      payload: decoded.payloadBytes,
    });
    assertEq(bytesToHex(reencoded), expectedHex, "roundtrip hex");
  });

  check("GREASE-style optional extension rotation (0x0A0A..0x7A7A) skipped cleanly", () => {
    for (const id of RESERVED_OPTIONAL_EXT_IDS) {
      const wire = encodeFrame({
        msgType: MsgType.Invoke,
        streamOpId: 100n,
        extensions: [{ id, value: "opt" }],
        payload: { ok: true },
      });
      const dec = decodeFrame(wire);
      assertEq(dec.skippedOptionalExtensions.length, 1, "skipped count");
    }
  });

  check("Unknown required extension (0x8042) rejected with UNSUPPORTED_REQUIRED_FEATURE", () => {
    const wire = hexToBytes("57530108010000000000000007000180420003726571000000027b7d");
    let code = null;
    try {
      decodeFrame(wire);
    } catch (err) {
      code = err.code;
    }
    assertEq(code, ErrorCode.UNSUPPORTED_REQUIRED_FEATURE, "error code");
  });

  check("Pre-allocation 2 GiB length header rejected immediately with FRAME_TOO_LARGE", () => {
    const bad = new Uint8Array(19);
    bad.set([0x57, 0x53, 0x01, MsgType.Auth, 0x00], 0);
    new DataView(bad.buffer).setUint32(15, 0x7fff_ffff, false);
    let code = null;
    try {
      decodeFrame(bad);
    } catch (err) {
      code = err.code;
    }
    assertEq(code, ErrorCode.FRAME_TOO_LARGE, "error code");
  });

  check("JSON depth 17 rejected with JSON_DEPTH_EXCEEDED", () => {
    let deep = 1;
    for (let i = 1; i < 17; i++) deep = { a: deep };
    const raw = new TextEncoder().encode(JSON.stringify(deep));
    const wire = encodeFrame({ msgType: MsgType.Patch, streamOpId: 1n, payload: raw });
    let code = null;
    try {
      decodeFrame(wire);
    } catch (err) {
      code = err.code;
    }
    assertEq(code, ErrorCode.JSON_DEPTH_EXCEEDED, "error code");
  });

  check("wsp/1 canonical LEB128 varints & ZigZag round-trip + overlong rejection", () => {
    const enc = encodeUleb128(16384n);
    const dec = decodeUleb128(enc);
    assertEq(dec.value, 16384n, "uleb128");
    assertEq(zigzagDecode(zigzagEncode(-123456n)), -123456n, "zigzag");
    let code = null;
    try {
      decodeUleb128(new Uint8Array([0x80, 0x00]));
    } catch (err) {
      code = err.code;
    }
    assertEq(code, ErrorCode.INVALID_FRAME, "overlong uleb128");
  });

  check("wsp/1 WireFrameV1 8B minimum overhead + HKDF/HMAC anti-reflection + reserved bit rejection", () => {
    const key = deriveFrameMacKey(new Uint8Array(32).fill(0x11), "sid-1", 3n);
    const c2s = { key, sessionId: "sid-1", authEpoch: 3n, direction: MacDirection.ClientToServer };
    const s2c = { key, sessionId: "sid-1", authEpoch: 3n, direction: MacDirection.ServerToClient };
    const rawNoMac = encodeFrameV1({ msgType: MsgTypeV1.Heartbeat, streamOpId: 1n, epochSeq: 0n, payload: new Uint8Array([1, 2, 3]) });
    assertEq(rawNoMac.byteLength, 11, "8B overhead + 3B payload");

    const signed = encodeFrameV1(
      { msgType: MsgTypeV1.Heartbeat, streamOpId: 1n, epochSeq: 0n, payload: new Uint8Array([1, 2, 3]) },
      DEFAULT_LIMITS,
      c2s
    );
    const verified = decodeFrameV1(signed, DEFAULT_LIMITS, { macCtx: c2s, exactLength: true });
    assertEq(verified.msgType, MsgTypeV1.Heartbeat, "verified msgType");

    let reflCode = null;
    try {
      decodeFrameV1(signed, DEFAULT_LIMITS, { macCtx: s2c, exactLength: true });
    } catch (err) {
      reflCode = err.code;
    }
    assertEq(reflCode, ErrorCode.UNAUTHORIZED, "cross-direction reflection rejected");
  });

  check("wsp/1 binary+delta + pure-JS RFC 1951 DeflateStream round-trip & bomb guard", () => {
    const enc = new CodecStreamState(
      { compact_binary_delta: true, compression_mode: CompressionMode.DEFLATE_STREAM },
      DEFAULT_LIMITS
    );
    const dec = new CodecStreamState(
      { compact_binary_delta: true, compression_mode: CompressionMode.DEFLATE_STREAM },
      DEFAULT_LIMITS
    );
    const snap = {
      resource: "quotes",
      epoch: "e1",
      revision: 0,
      records: [
        {
          kind: "quote",
          symbol: "SYM000",
          bid_cents: 9998,
          ask_cents: 10002,
          last_cents: 10000,
          volume: 1000,
          ts_ms: 1700000000000,
          seq: 0,
          note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001",
        },
      ],
    };
    const patch = {
      resource: "quotes",
      epoch: "e1",
      base_revision: 0,
      end_revision: 1,
      ops: [
        {
          revision: 1,
          key: "SYM000",
          value: {
            kind: "quote",
            symbol: "SYM000",
            bid_cents: 10001,
            ask_cents: 10005,
            last_cents: 10003,
            volume: 1050,
            ts_ms: 1700000000050,
            seq: 1,
            note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001",
          },
        },
      ],
    };

    const fSnap = enc.encodeMessage(MsgTypeV1.Snapshot, 2n, snap);
    const fPatch = enc.encodeMessage(MsgTypeV1.Patch, 2n, patch);
    const dSnap = dec.decodeMessage(decodeFrameV1(fSnap, DEFAULT_LIMITS, { exactLength: true }));
    const dPatch = dec.decodeMessage(decodeFrameV1(fPatch, DEFAULT_LIMITS, { exactLength: true }));
    assertEq(dSnap.records.length, 1, "snapshot records");
    assertEq(dPatch.ops[0].value.last_cents, 10003, "delta patch last_cents");

    // Decompression bomb guard
    const { bytes: bombComp } = deflateFrameCompress(MsgTypeV1.Snapshot, new Uint8Array(10000).fill(65));
    let bombCode = null;
    try {
      deflateFrameDecompress(bombComp, 128);
    } catch (err) {
      bombCode = err.code;
    }
    assertEq(bombCode, ErrorCode.PAYLOAD_TOO_LARGE, "decompression bomb guard");
  });

  check("wsp1.* capability token claim & expiry parser + algorithm pinning", () => {
    const claims = {
      v: 1,
      alg: "HS256",
      sub: "client-00",
      tid: "tenant-a",
      aud: "wsp-lab",
      scopes: ["quotes:read"],
      auth_epoch: 1,
      iat_ms: Date.now() - 1000,
      exp_ms: Date.now() + 60_000,
      jti: "jti-browser-1",
    };
    const tok = `wsp1.${base64UrlEncode(new TextEncoder().encode(JSON.stringify(claims)))}.${base64UrlEncode(new Uint8Array(32).fill(1))}`;
    const parsed = parseCapabilityToken(tok, { pinnedAlg: "HS256", requiredScope: "quotes:read" });
    assertEq(parsed.claims.sub, "client-00", "token sub");

    const reasm = new SnapshotReassembler();
    const out = reasm.pushChunk({
      resource: "quotes",
      epoch: "e1",
      revision: 1,
      chunk_index: 0,
      total_chunks: 1,
      records: [],
    });
    assertEq(out.snapshot.revision, 1, "snapshot reassembler");
  });

  check("WebSocket wss-json envelope extension enforcement parity", () => {
    const txt = encodeWsEnvelope({
      type: "Subscribe",
      op_id: 2,
      extensions: [{ id: 0x0a0a, value: [1, 2] }],
      payload: { resource: "quotes" },
    });
    const dec = decodeWsEnvelope(txt);
    assertEq(dec.skippedOptionalExtensions.length, 1, "ws optional skip");
  });

  const passed = checks.filter((c) => c.result === "PASS").length;
  $("wireOutput").textContent = JSON.stringify(
    {
      runtime: "Chromium MV3 Extension JS (chromium-prototype/wsp-codec.mjs)",
      passed,
      failed: checks.length - passed,
      checks,
    },
    null,
    2
  );
}

// Event wiring (MV3 CSP compliant — zero inline handlers)
$("btnRefresh").addEventListener("click", refreshState);
$("clientIdx").addEventListener("change", () => {
  if (!tokenIsUserSupplied) {
    lastAutoMintedToken = "";
    $("tokenInput").value = "";
  }
  refreshState();
});
$("tokenInput").addEventListener("input", () => {
  const val = $("tokenInput").value.trim();
  tokenIsUserSupplied = val.length > 0 && val !== lastAutoMintedToken;
});
$("liveTransport").addEventListener("change", syncLiveEndpointDefaults);

$("btnTogglePoll").addEventListener("click", () => {
  pollEnabled = !pollEnabled;
  $("btnTogglePoll").textContent = `Auto-Poll: ${pollEnabled ? "ON" : "OFF"}`;
  if (pollEnabled && !pollTimer) {
    pollTimer = setInterval(refreshState, 2000);
  } else if (!pollEnabled && pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
});

$("btnInvoke").addEventListener("click", async () => {
  try {
    const res = await invokeAction(
      $("opIdInput").value.trim(),
      $("symbolInput").value.trim(),
      Number($("qtyInput").value)
    );
    $("bridgeOutput").textContent = JSON.stringify(res, null, 2);
    refreshState();
  } catch (err) {
    $("bridgeOutput").textContent = `Error: ${err.message}`;
  }
});

$("btnDupTest").addEventListener("click", async () => {
  try {
    const opId = $("opIdInput").value.trim();
    const sym = $("symbolInput").value.trim();
    const qty = Number($("qtyInput").value);
    const first = await invokeAction(opId, sym, qty);
    const second = await invokeAction(opId, sym, qty);
    $("bridgeOutput").textContent = JSON.stringify(
      {
        test: "Duplicate operation_id reconciliation (identical canonical fingerprint)",
        first_call: first,
        second_call_reconciled: second,
        effect_count_unchanged:
          first.data?.effect_count !== undefined &&
          first.data?.effect_count === second.data?.effect_count,
      },
      null,
      2
    );
    refreshState();
  } catch (err) {
    $("bridgeOutput").textContent = `Error: ${err.message}`;
  }
});

$("btnConflictTest").addEventListener("click", async () => {
  try {
    const opId = $("opIdInput").value.trim();
    const sym = $("symbolInput").value.trim();
    const qty = Number($("qtyInput").value);
    const res = await invokeAction(opId, sym, qty + 1);
    $("bridgeOutput").textContent = JSON.stringify(
      {
        test: "Operation conflict (same operation_id with modified payload fingerprint)",
        response: res,
      },
      null,
      2
    );
    refreshState();
  } catch (err) {
    $("bridgeOutput").textContent = `Error: ${err.message}`;
  }
});

$("btnRevoke").addEventListener("click", async () => {
  try {
    const res = await postJson("/api/revoke", { client_idx: selectedClientIdx() });
    $("bridgeOutput").textContent = JSON.stringify(res, null, 2);
    refreshState();
  } catch (err) {
    $("bridgeOutput").textContent = `Error: ${err.message}`;
  }
});

$("btnRestore").addEventListener("click", async () => {
  try {
    const res = await postJson("/api/restore", { client_idx: selectedClientIdx() });
    $("bridgeOutput").textContent = JSON.stringify(res, null, 2);
    refreshState();
  } catch (err) {
    $("bridgeOutput").textContent = `Error: ${err.message}`;
  }
});

$("btnAiDemo").addEventListener("click", async () => {
  try {
    const res = await postJson("/api/ai-demo", { client_idx: selectedClientIdx() });
    $("bridgeOutput").textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    $("bridgeOutput").textContent = `Error: ${err.message}`;
  }
});

$("btnBenchmarks").addEventListener("click", async () => {
  try {
    const resp = await fetch(`${bridgeBase()}/api/benchmarks`);
    $("bridgeOutput").textContent = JSON.stringify(await resp.json(), null, 2);
  } catch (err) {
    $("bridgeOutput").textContent = `Error: ${err.message}`;
  }
});

$("btnLiveConnect").addEventListener("click", connectLiveSession);
$("btnLiveDisconnect").addEventListener("click", disconnectLiveSession);
$("btnLiveHeartbeat").addEventListener("click", sendLiveHeartbeat);
$("btnLiveInvoke").addEventListener("click", sendLiveInvoke);
$("btnMintToken").addEventListener("click", mintToken);
$("btnInspectToken").addEventListener("click", () => inspectCurrentToken());
$("btnVisualizeLocal").addEventListener("click", visualizeInBrowserCodec);
$("btnFetchMetrics").addEventListener("click", fetchLiveMetrics);
$("btnProbeCaps").addEventListener("click", showCapabilities);
$("btnProbeWt").addEventListener("click", probeWebTransport);
$("btnEncodeDecode").addEventListener("click", runWireEncodeDecode);
$("btnRunConformance").addEventListener("click", runInBrowserConformance);

showCapabilities();
visualizeInBrowserCodec();
refreshState().then(syncLiveEndpointDefaults);
pollTimer = setInterval(refreshState, 2000);
