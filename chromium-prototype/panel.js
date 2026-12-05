import {
  ALPN_WSP_LAB,
  DEFAULT_LIMITS,
  ErrorCode,
  MsgType,
  RESERVED_OPTIONAL_EXT_IDS,
  WspBrowserClient,
  WspError,
  bytesToHex,
  decodeFrame,
  decodeWsEnvelope,
  encodeFrame,
  encodeWsEnvelope,
  hexToBytes,
} from "./wsp-codec.mjs";

const $ = (id) => document.getElementById(id);

let pollEnabled = true;
let pollTimer = null;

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

async function refreshState() {
  try {
    const resp = await fetch(`${bridgeBase()}/api/state?client_idx=${selectedClientIdx()}`);
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const data = await resp.json();
    setStatus("Bridge Connected", "ok");

    $("quotesRev").textContent = String(data.quotes_revision ?? "-");
    $("principalMeta").textContent =
      `Principal: ${data.principal.principal_id} (${data.principal.tenant_id}) | ` +
      `Revoked: ${data.principal.revoked} | Revoked list: [${(data.revoked_principals ?? []).join(", ")}] | ` +
      `Endpoints: ${JSON.stringify(data.endpoints)}`;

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
      `Cannot reach ${bridgeBase()}/api/state (${err.message}). Start the local dev bridge with: cargo run -- demo`;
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

function showCapabilities() {
  const caps = WspBrowserClient.detectCapabilities(globalThis);
  $("capsOutput").textContent = JSON.stringify(
    {
      prototype_role: "Stock-Chromium MV3 Developer Prototype — NOT native Chromium C++ protocol handler",
      provisional_native_alpn: ALPN_WSP_LAB,
      ...caps,
    },
    null,
    2
  );
}

async function probeWebTransport() {
  const client = new WspBrowserClient();
  const result = await client.probeWebTransport("https://127.0.0.1:4433/wsp");
  $("capsOutput").textContent = JSON.stringify(result, null, 2);
}

function runWireEncodeDecode() {
  try {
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

    const encoded = encodeFrame({ msgType, streamOpId, extensions, payload });
    const hex = bytesToHex(encoded);

    let decodeOutcome;
    try {
      const decoded = decodeFrame(encoded, DEFAULT_LIMITS, { exactLength: true });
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

  check("Rust vector subscribe_no_ext byte-for-byte match", () => {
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
      runtime: "Chromium MV3 Extension JS (sdk/ts/wsp-codec.mjs)",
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
$("clientIdx").addEventListener("change", refreshState);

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

$("btnProbeCaps").addEventListener("click", showCapabilities);
$("btnProbeWt").addEventListener("click", probeWebTransport);
$("btnEncodeDecode").addEventListener("click", runWireEncodeDecode);
$("btnRunConformance").addEventListener("click", runInBrowserConformance);

showCapabilities();
refreshState();
pollTimer = setInterval(refreshState, 2000);
