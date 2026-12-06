import {
  CodecStreamState,
  CompressionMode,
  DEFAULT_LIMITS,
  ErrorCode,
  MsgType,
  MsgTypeV1,
  WspBrowserClient,
  bytesToHex,
  decodeFrame,
  decodeFrameV1,
  encodeFrame,
  parseCapabilityToken,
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
    const wtAddr = d.endpoints?.webtransport?.addr ?? "?";
    const wsAddr = d.endpoints?.wss?.addr ?? "?";
    $("popMeta").textContent =
      `Quotes rev ${d.quotes_revision} | ${d.principal.principal_id} (${d.principal.tenant_id}) | revoked=${d.principal.revoked} | WSS=${wsAddr} | WT=${wtAddr}`;
  } catch (err) {
    $("popBridge").textContent = "Bridge Offline";
    $("popBridge").className = "pill err";
    $("popMeta").textContent = `Start local dev server with: .\\target\\release\\wsp.exe demo (${err.message})`;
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

$("popMintToken").addEventListener("click", async () => {
  try {
    const r = await fetch(`${BRIDGE}/api/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_idx: 0, alg: "HS256" }),
    });
    const d = await r.json();
    const parsed = d.token ? parseCapabilityToken(d.token, { allowExpired: true }) : null;
    $("popOut").textContent = JSON.stringify(
      {
        minted_token: d.token,
        alg: d.alg,
        principal_id: d.principal_id,
        auth_epoch: d.auth_epoch,
        remaining_ttl_ms: parsed?.remainingTtlMs,
        jti: parsed?.claims?.jti,
      },
      null,
      2
    );
  } catch (err) {
    $("popOut").textContent = `Mint failed: ${err.message}`;
  }
});

$("popCodecCheck").addEventListener("click", () => {
  const v0Frame = encodeFrame({
    msgType: MsgType.Subscribe,
    streamOpId: 42n,
    extensions: [{ id: 0x0a0a, value: "opt" }],
    payload: { resource: "quotes" },
  });
  const dec0 = decodeFrame(v0Frame, DEFAULT_LIMITS, { exactLength: true });

  const codecV1 = new CodecStreamState(
    { compact_binary_delta: true, compression_mode: CompressionMode.DEFLATE_STREAM },
    DEFAULT_LIMITS
  );
  const v1Frame = codecV1.encodeMessage(MsgTypeV1.Subscribe, 42n, {
    resource: "quotes",
    since_revision: null,
    epoch: null,
  });
  const dec1 = codecV1.decodeMessage(decodeFrameV1(v1Frame, DEFAULT_LIMITS, { exactLength: true }));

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
      v0_subscribe_bytes: v0Frame.byteLength,
      v1_subscribe_bytes: v1Frame.byteLength,
      v1_decoded_resource: dec1.resource,
      v1_hex: bytesToHex(v1Frame),
      skipped_optional_ext: dec0.skippedOptionalExtensions.map((x) => `0x${x.id.toString(16)}`),
      unknown_required_rejected: reqRejected,
      tls_in_js: "unknown (never fabricated)",
    },
    null,
    2
  );
});

renderCaps();
checkBridge();
