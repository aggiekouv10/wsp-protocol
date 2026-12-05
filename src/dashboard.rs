use crate::auth::AuthManager;
use crate::contract::{AiContextOpReq, AiInvokeReq, InvokeReq};
use crate::engine::WspEngine;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{Html, IntoResponse},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone)]
pub struct DashboardState {
    pub engine: WspEngine,
    pub results_path: PathBuf,
    pub endpoints_info: serde_json::Value,
}

pub async fn start_dashboard_bridge(
    bind_addr: SocketAddr,
    state: DashboardState,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), String> {
    let app = Router::new()
        .route("/", get(index_html))
        .route("/api/state", get(get_state))
        .route("/api/action", post(post_action))
        .route("/api/revoke", post(post_revoke))
        .route("/api/restore", post(post_restore))
        .route("/api/ai-demo", post(post_ai_demo))
        .route("/api/benchmarks", get(get_benchmarks))
        .with_state(Arc::new(state));

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("dashboard bind: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("dashboard addr: {e}"))?;

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((addr, handle))
}

#[derive(Deserialize)]
struct StateQuery {
    client_idx: Option<usize>,
}

async fn get_state(
    State(st): State<Arc<DashboardState>>,
    Query(q): Query<StateQuery>,
) -> impl IntoResponse {
    let idx = q.client_idx.unwrap_or(0).min(19);
    let p = AuthManager::principal_for(idx);
    let quotes = st.engine.snapshot_quotes();
    let positions = if st.engine.auth.is_revoked(&p.principal_id) {
        None
    } else {
        Some(st.engine.snapshot_positions(&p))
    };
    let actions = st.engine.storage.list_actions().unwrap_or_default();
    Json(serde_json::json!({
        "bridge_notice": "EXPLICIT LOCAL DEVELOPMENT BRIDGE — EXCLUDED FROM BENCHMARKS — NOT NATIVE BROWSER WSP",
        "endpoints": st.endpoints_info,
        "principal": {
            "principal_id": p.principal_id,
            "tenant_id": p.tenant_id,
            "revoked": st.engine.auth.is_revoked(&p.principal_id),
        },
        "revoked_principals": st.engine.auth.revoked_list(),
        "quotes_revision": quotes.revision,
        "quotes_sample": quotes.records.into_iter().take(12).collect::<Vec<_>>(),
        "positions": positions,
        "actions": actions,
    }))
}

#[derive(Deserialize)]
struct DemoActionReq {
    client_idx: usize,
    operation_id: String,
    symbol: String,
    delta_qty: i64,
}

async fn post_action(
    State(st): State<Arc<DashboardState>>,
    Json(req): Json<DemoActionReq>,
) -> impl IntoResponse {
    let p = AuthManager::principal_for(req.client_idx.min(19));
    let inv = InvokeReq {
        operation_id: req.operation_id,
        action: "place_simulated_order".to_string(),
        payload: serde_json::json!({
            "symbol": req.symbol,
            "delta_qty": req.delta_qty,
        }),
        inject_fault: None,
    };
    match st.engine.invoke_action(&p, &inv) {
        Ok(rec) => (StatusCode::OK, Json(serde_json::to_value(rec).unwrap())),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": format!("{:?}", e.code), "message": e.message})),
        ),
    }
}

#[derive(Deserialize)]
struct PrincipalReq {
    client_idx: usize,
}

async fn post_revoke(
    State(st): State<Arc<DashboardState>>,
    Json(req): Json<PrincipalReq>,
) -> impl IntoResponse {
    let p = AuthManager::principal_for(req.client_idx.min(19));
    let epoch = st.engine.auth.revoke(&p.principal_id);
    Json(serde_json::json!({"revoked": p.principal_id, "auth_epoch": epoch}))
}

async fn post_restore(
    State(st): State<Arc<DashboardState>>,
    Json(req): Json<PrincipalReq>,
) -> impl IntoResponse {
    let p = AuthManager::principal_for(req.client_idx.min(19));
    let epoch = st.engine.auth.restore(&p.principal_id);
    Json(serde_json::json!({"restored": p.principal_id, "auth_epoch": epoch}))
}

async fn post_ai_demo(
    State(st): State<Arc<DashboardState>>,
    Json(req): Json<PrincipalReq>,
) -> impl IntoResponse {
    let p = AuthManager::principal_for(req.client_idx.min(19));
    let ctx_id = format!("ctx-demo-{}", p.principal_id);
    let rev1 = match st.engine.ai_context_op(
        &p,
        &AiContextOpReq::Upload {
            context_id: ctx_id.clone(),
            content: "WSP Phase 0 scoped portfolio risk context v1".to_string(),
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("{:?}", e.code), "message": e.message})),
            )
        }
    };
    let rev2 = match st.engine.ai_context_op(
        &p,
        &AiContextOpReq::Append {
            context_id: ctx_id.clone(),
            parent_revision_id: rev1.revision_id.clone(),
            delta: "Appended immutable constraint: max_margin=50000".to_string(),
        },
    ) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": format!("{:?}", e.code), "message": e.message})),
            )
        }
    };
    let inv_id = format!("inv-demo-{}-{}", p.principal_id, rev2.revision_id);
    let events = st.engine.ai_invoke(
        &p,
        &AiInvokeReq {
            invocation_id: inv_id.clone(),
            context_id: ctx_id,
            revision_id: rev2.revision_id.clone(),
            prompt: "Summarize simulated exposure".to_string(),
            output_mode: "utf8_text".to_string(),
            tokenizer_id: None,
            since_seq: None,
        },
    );
    let replay = st.engine.ai_invoke(
        &p,
        &AiInvokeReq {
            invocation_id: inv_id,
            context_id: rev2.context_id.clone(),
            revision_id: rev2.revision_id.clone(),
            prompt: "Summarize simulated exposure".to_string(),
            output_mode: "utf8_text".to_string(),
            tokenizer_id: None,
            since_seq: Some(3),
        },
    );
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "simulated": true,
            "revision_1": rev1,
            "revision_2": rev2,
            "initial_events": events.ok(),
            "replay_after_seq_3": replay.ok(),
        })),
    )
}

async fn get_benchmarks(State(st): State<Arc<DashboardState>>) -> impl IntoResponse {
    if let Ok(raw) = std::fs::read_to_string(&st.results_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
            return Json(val);
        }
    }
    Json(serde_json::json!({
        "status": "no_benchmark_results_yet",
        "path": st.results_path.display().to_string()
    }))
}

async fn index_html() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>WSP Phase 0 — Local Dev Dashboard Bridge</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; }
  .banner { background: #7c2d12; color: #ffedd5; padding: 10px 20px; font-weight: 600; font-size: 13px; border-bottom: 1px solid #ea580c; }
  .wrap { max-width: 1200px; margin: 20px auto; padding: 0 20px; display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px; }
  .full { grid-column: 1 / -1; }
  h2 { margin: 0 0 10px; font-size: 16px; color: #38bdf8; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 5px 6px; border-bottom: 1px solid #334155; }
  button, select, input { background: #0f172a; color: #f8fafc; border: 1px solid #475569; border-radius: 4px; padding: 6px 10px; margin-right: 6px; font-size: 12px; }
  button { background: #0284c7; border-color: #0284c7; cursor: pointer; }
  button.danger { background: #dc2626; border-color: #dc2626; }
  pre { background: #020617; padding: 10px; border-radius: 6px; overflow: auto; max-height: 260px; font-size: 11px; }
</style>
</head>
<body>
<div class="banner">
  LOCAL DEVELOPMENT BRIDGE (HTTP/JSON) — EXCLUDED FROM ALL BENCHMARK MEASUREMENTS — NOT NATIVE BROWSER WSP SUPPORT. Native bindings run directly on QUIC (wsp-lab/0), Secure WebSocket, and verified HTTP/3+SSE.
</div>
<div class="wrap">
  <div class="card full">
    <h2>Live Controls &amp; Tenant/Revocation Fixture</h2>
    <label>Client:
      <select id="clientIdx" onchange="refresh()">
        <option value="0">client-00 (tenant-a)</option>
        <option value="1">client-01 (tenant-a)</option>
        <option value="10">client-10 (tenant-b)</option>
      </select>
    </label>
    <button onclick="runAction()">Invoke Durable Action (op-demo-1)</button>
    <button class="danger" onclick="revokeClient()">Revoke Client</button>
    <button onclick="restoreClient()">Restore Client</button>
    <button onclick="runAiDemo()">Run Simulated AI Context + Replay</button>
    <div id="meta" style="margin-top:8px;font-size:12px;color:#94a3b8;"></div>
  </div>
  <div class="card">
    <h2>Shared Quotes (Live Sample, Rev <span id="qrev">-</span>)</h2>
    <table id="quotesTbl"><thead><tr><th>Symbol</th><th>Bid</th><th>Ask</th><th>Last</th><th>Seq</th></tr></thead><tbody></tbody></table>
  </div>
  <div class="card">
    <h2>Private Positions (Tenant-Scoped Projection)</h2>
    <table id="posTbl"><thead><tr><th>Symbol</th><th>Qty</th><th>Avg</th><th>Margin</th><th>Rev</th></tr></thead><tbody></tbody></table>
  </div>
  <div class="card">
    <h2>Durable Action Ledger (SQLite) &amp; AI Fixture Output</h2>
    <pre id="actionOut">Click an action or AI demo button...</pre>
  </div>
  <div class="card">
    <h2>Measured Phase 0 Benchmark Summary</h2>
    <pre id="benchOut">Loading benchmark results...</pre>
  </div>
</div>
<script>
async function refresh() {
  const idx = document.getElementById('clientIdx').value;
  const r = await fetch('/api/state?client_idx=' + idx);
  const d = await r.json();
  document.getElementById('qrev').textContent = d.quotes_revision;
  document.getElementById('meta').textContent =
    `Principal: ${d.principal.principal_id} (${d.principal.tenant_id}) | Revoked: ${d.principal.revoked} | Endpoints: ` +
    JSON.stringify(d.endpoints);
  const qtb = document.querySelector('#quotesTbl tbody');
  qtb.innerHTML = d.quotes_sample.map(x => {
    const q = x.quote || x;
    return `<tr><td>${q.symbol}</td><td>${q.bid_cents}</td><td>${q.ask_cents}</td><td>${q.last_cents}</td><td>${q.seq}</td></tr>`;
  }).join('');
  const ptb = document.querySelector('#posTbl tbody');
  if (!d.positions) {
    ptb.innerHTML = '<tr><td colspan="5" style="color:#f87171;">REVOKED — private projection withheld</td></tr>';
  } else {
    ptb.innerHTML = d.positions.records.map(x => {
      const p = x.position || x;
      return `<tr><td>${p.symbol}</td><td>${p.qty}</td><td>${p.avg_price_cents}</td><td>${p.margin_used_cents}</td><td>${p.updated_rev}</td></tr>`;
    }).join('');
  }
}
async function runAction() {
  const idx = Number(document.getElementById('clientIdx').value);
  const r = await fetch('/api/action', {
    method: 'POST', headers: {'content-type':'application/json'},
    body: JSON.stringify({client_idx: idx, operation_id: 'op-demo-1', symbol: 'POS00', delta_qty: 5})
  });
  document.getElementById('actionOut').textContent = JSON.stringify(await r.json(), null, 2);
  refresh();
}
async function revokeClient() {
  const idx = Number(document.getElementById('clientIdx').value);
  const r = await fetch('/api/revoke', { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({client_idx: idx}) });
  document.getElementById('actionOut').textContent = JSON.stringify(await r.json(), null, 2);
  refresh();
}
async function restoreClient() {
  const idx = Number(document.getElementById('clientIdx').value);
  const r = await fetch('/api/restore', { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({client_idx: idx}) });
  document.getElementById('actionOut').textContent = JSON.stringify(await r.json(), null, 2);
  refresh();
}
async function runAiDemo() {
  const idx = Number(document.getElementById('clientIdx').value);
  const r = await fetch('/api/ai-demo', { method: 'POST', headers: {'content-type':'application/json'}, body: JSON.stringify({client_idx: idx}) });
  document.getElementById('actionOut').textContent = JSON.stringify(await r.json(), null, 2);
}
async function loadBench() {
  const r = await fetch('/api/benchmarks');
  document.getElementById('benchOut').textContent = JSON.stringify(await r.json(), null, 2);
}
refresh(); loadBench(); setInterval(refresh, 1500);
</script>
</body>
</html>
"#;
