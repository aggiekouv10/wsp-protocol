import {
  DEFAULT_LIMITS,
  ErrorCode,
  MsgType,
  WspBrowserClient,
  bytesToHex,
  decodeFrame,
  encodeFrame,
} from "./wsp-codec.mjs";

const BRIDGE = "http://127.0.0.1:8080";
const $ = (id) => document.getElementById(id);

function renderCaps() {
  const caps = WspBrowserClient.detectCapabilities(globalThis);
  $("popWt").textContent = `WebTransport: ${caps.webTransportAvailable ? "API present" : "absent"}`;
  $("popWt").className = `pill ${caps.webTransportAvailable ? "ok" : "warn"}`;
  $("popWs").textContent = `WebSocket: ${caps.webSocketAvailable ? "API present" : "absent"}`;
  $("popWs").className = `pill ${caps.webSocketAvailable ? "ok" : "err"}`;
}

async function checkBridge() {
  try {
    const r = await fetch(`${BRIDGE}/api/state?client_idx=0`);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const d = await r.json();
    $("popBridge").textContent = "Bridge Online";
    $("popBridge").className = "pill ok";
    $("popMeta").textContent =
      `Quotes rev ${d.quotes_revision} | ${d.principal.principal_id} (${d.principal.tenant_id}) | revoked=${d.principal.revoked}`;
  } catch (err) {
    $("popBridge").textContent = "Bridge Offline";
    $("popBridge").className = "pill err";
    $("popMeta").textContent = `Start local dev server with: cargo run -- demo (${err.message})`;
  }
}

async function postBridge(path, body) {
  try {
    const r = await fetch(`${BRIDGE}${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    $("popOut").textContent = JSON.stringify(await r.json(), null, 2);
    checkBridge();
  } catch (err) {
    $("popOut").textContent = `Bridge request failed: ${err.message}`;
  }
}

$("popInvoke").addEventListener("click", () =>
  postBridge("/api/action", {
    client_idx: 0,
    operation_id: "op-popup-1",
    symbol: "POS00",
    delta_qty: 5,
  })
);
$("popRevoke").addEventListener("click", () => postBridge("/api/revoke", { client_idx: 0 }));
$("popRestore").addEventListener("click", () => postBridge("/api/restore", { client_idx: 0 }));

$("popCodecCheck").addEventListener("click", () => {
  const frame = encodeFrame({
    msgType: MsgType.Subscribe,
    streamOpId: 42n,
    extensions: [{ id: 0x0a0a, value: "opt" }],
    payload: { resource: "quotes" },
  });
  const dec = decodeFrame(frame, DEFAULT_LIMITS, { exactLength: true });

  const reqFrame = encodeFrame({
    msgType: MsgType.Auth,
    streamOpId: 1n,
    extensions: [{ id: 0x8001, value: "req" }],
    payload: { token: "t" },
  });
  let reqRejected = "FAIL";
  try {
    decodeFrame(reqFrame);
  } catch (e) {
    reqRejected = e.code === ErrorCode.UNSUPPORTED_REQUIRED_FEATURE ? "PASS" : e.code;
  }

  $("popOut").textContent = JSON.stringify(
    {
      codec_check: "PASS",
      encoded_bytes: frame.byteLength,
      encoded_hex: bytesToHex(frame),
      skipped_optional_ext: dec.skippedOptionalExtensions.map((x) => `0x${x.id.toString(16)}`),
      unknown_required_rejected: reqRejected,
      tls_in_js: "unknown (never fabricated)",
    },
    null,
    2
  );
});

renderCaps();
checkBridge();
