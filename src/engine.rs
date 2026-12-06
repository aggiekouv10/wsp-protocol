use crate::auth::{AuthManager, Principal};
use crate::codec::binary::encode_snapshot_chunk;
use crate::codec::CodecStreamState;
use crate::contract::{
    ActionRecord, AiContextOpReq, AiContextRevision, AiEvent, AiEventKind, AiInvokeReq, ErrorCode,
    InvokeReq, Limits, MsgType, OptimizationFlags, PatchMsg, PatchOp, PositionRecord, QuoteRecord,
    RecordValue, ResetMsg, ResourceKind, SessionResumeReq, SnapshotChunkMsg, SnapshotMsg,
    SubscribeReq, TrafficClass, WspError, SNAPSHOT_CHUNK_MAX_BYTES,
};
use crate::storage::{now_ms, Storage};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::Notify;

/// Outbound resource stream message delivered identically across all three bindings.
#[derive(Debug, Clone)]
pub enum StreamEvent {
    Snapshot(SnapshotMsg),
    Patch(PatchMsg),
    Reset(ResetMsg),
}

impl StreamEvent {
    pub fn estimated_bytes(&self) -> usize {
        match self {
            StreamEvent::Snapshot(s) => 128 + s.records.len() * 210,
            StreamEvent::Patch(p) => 96 + p.ops.len() * 210,
            StreamEvent::Reset(_) => 128,
        }
    }
}

struct QueueInner {
    items: VecDeque<StreamEvent>,
    queued_bytes: usize,
    max_bytes: usize,
    max_frame_bytes: usize,
    revoked: bool,
    overflowed: bool,
    closed: bool,
}

/// Bounded per-client subscription queue with instant revocation invalidation.
pub struct SubQueue {
    inner: Mutex<QueueInner>,
    notify: Notify,
    urgent_notify: Notify,
    is_private: bool,
    principal: Principal,
    auth: AuthManager,
    batch_deadline_ms: u64,
}

impl SubQueue {
    fn new(
        principal: Principal,
        is_private: bool,
        max_bytes: usize,
        max_frame_bytes: usize,
        batch_deadline_ms: u64,
        auth: AuthManager,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(QueueInner {
                items: VecDeque::new(),
                queued_bytes: 0,
                max_bytes,
                max_frame_bytes,
                revoked: false,
                overflowed: false,
                closed: false,
            }),
            notify: Notify::new(),
            urgent_notify: Notify::new(),
            is_private,
            principal,
            auth,
            batch_deadline_ms,
        })
    }

    pub fn push(&self, ev: StreamEvent) -> bool {
        let mut inner = self.inner.lock().expect("queue lock");
        if inner.revoked || inner.overflowed || inner.closed {
            return false;
        }
        let est = ev.estimated_bytes();
        if inner.queued_bytes + est > inner.max_bytes {
            inner.items.clear();
            inner.queued_bytes = 0;
            inner.overflowed = true;
            self.notify.notify_waiters();
            self.urgent_notify.notify_waiters();
            return false;
        }
        // Coalesce consecutive Patch events into a single batch while staying strictly below max_frame_bytes.
        let max_patch_frame = inner.max_frame_bytes.saturating_sub(4096);
        if let (Some(StreamEvent::Patch(last)), StreamEvent::Patch(next)) =
            (inner.items.back_mut(), &ev)
        {
            let coalesced_est = last.ops.len() * 260 + next.ops.len() * 260 + 256;
            if last.epoch == next.epoch
                && last.end_revision == next.base_revision
                && coalesced_est <= max_patch_frame
            {
                last.ops.extend(next.ops.clone());
                last.end_revision = next.end_revision;
                inner.queued_bytes += next.ops.len() * 210;
                self.notify.notify_one();
                return true;
            }
        }
        inner.queued_bytes += est;
        inner.items.push_back(ev);
        self.notify.notify_one();
        true
    }

    pub fn invalidate_revoked(&self) {
        let mut inner = self.inner.lock().expect("queue lock");
        inner.revoked = true;
        inner.items.clear();
        inner.queued_bytes = 0;
        self.notify.notify_waiters();
    }

    pub fn close(&self) {
        let mut inner = self.inner.lock().expect("queue lock");
        inner.closed = true;
        self.notify.notify_waiters();
    }

    /// Wait for the next admitted event (with shared 20ms patch batching deadline).
    /// Performs send-admission authorization check serialized against revocation right before returning!
    pub async fn next_admitted(&self) -> Result<Option<StreamEvent>, WspError> {
        loop {
            let maybe_ev = {
                let mut inner = self.inner.lock().expect("queue lock");
                if inner.revoked {
                    return Err(WspError::new(
                        ErrorCode::Revoked,
                        "subscription revoked; queued output invalidated",
                    ));
                }
                if inner.overflowed {
                    return Err(WspError::new(
                        ErrorCode::QueueOverflow,
                        "per-client outbound queue exceeded max_client_queue_bytes",
                    ));
                }
                if inner.closed && inner.items.is_empty() {
                    return Ok(None);
                }
                if let Some(front) = inner.items.front() {
                    let is_patch = matches!(front, StreamEvent::Patch(_));
                    if !is_patch || self.batch_deadline_ms == 0 {
                        let ev = inner.items.pop_front().unwrap();
                        inner.queued_bytes = inner.queued_bytes.saturating_sub(ev.estimated_bytes());
                        Some((Some(ev), false))
                    } else {
                        Some((None, true))
                    }
                } else {
                    None
                }
            };

            match maybe_ev {
                Some((_, true)) => {
                    // Wait the identical batching deadline across all bindings, waking immediately on revocation!
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(self.batch_deadline_ms)) => {}
                        _ = self.notify.notified() => {}
                    }
                    let ev_opt = {
                        let mut inner = self.inner.lock().expect("queue lock");
                        if inner.revoked {
                            return Err(WspError::new(
                                ErrorCode::Revoked,
                                "subscription revoked during batch window; queued output invalidated",
                            ));
                        }
                        if inner.overflowed {
                            return Err(WspError::new(
                                ErrorCode::QueueOverflow,
                                "per-client outbound queue exceeded max_client_queue_bytes",
                            ));
                        }
                        let ev = inner.items.pop_front();
                        if let Some(ref e) = ev {
                            inner.queued_bytes = inner.queued_bytes.saturating_sub(e.estimated_bytes());
                        }
                        ev
                    };
                    if let Some(ev) = ev_opt {
                        self.auth.with_serialized_auth(&self.principal, |_| Ok(()))?;
                        return Ok(Some(ev));
                    }
                }
                Some((Some(ev), false)) => {
                    self.auth.with_serialized_auth(&self.principal, |_| Ok(()))?;
                    return Ok(Some(ev));
                }
                _ => {
                    self.notify.notified().await;
                }
            }
        }
    }

    pub fn queued_bytes(&self) -> usize {
        self.inner.lock().expect("queue lock").queued_bytes
    }

    pub fn is_private(&self) -> bool {
        self.is_private
    }
}

pub struct SubscriptionHandle {
    pub id: u64,
    pub queue: Arc<SubQueue>,
    pub principal: Principal,
    pub resource: ResourceKind,
    engine: WspEngine,
    invalidator_id: Option<u64>,
}

impl Drop for SubscriptionHandle {
    fn drop(&mut self) {
        self.queue.close();
        if let Some(inv_id) = self.invalidator_id {
            self.engine
                .auth
                .unregister_invalidator(&self.principal.principal_id, inv_id);
        }
        self.engine
            .unsubscribe(&self.principal, &self.resource, self.id);
    }
}

struct ReplayEntry {
    revision: u64,
    ts_ms: u64,
    bytes: usize,
    op: PatchOp,
}

struct ResourceHub {
    kind: ResourceKind,
    epoch: String,
    revision: u64,
    records: BTreeMap<String, RecordValue>,
    replay: VecDeque<ReplayEntry>,
    replay_bytes: usize,
    subscribers: HashMap<u64, Arc<SubQueue>>,
    v1_subscribers: HashMap<u64, Arc<PriorityOutboundQueue>>,
}

impl ResourceHub {
    fn new(kind: ResourceKind, epoch: String) -> Self {
        Self {
            kind,
            epoch,
            revision: 0,
            records: BTreeMap::new(),
            replay: VecDeque::new(),
            replay_bytes: 0,
            subscribers: HashMap::new(),
            v1_subscribers: HashMap::new(),
        }
    }

    fn apply_update(&mut self, key: String, value: RecordValue, limits: &Limits) -> u64 {
        self.revision += 1;
        let rev = self.revision;
        let ts = now_ms();
        self.records.insert(key.clone(), value.clone());

        let op = PatchOp {
            revision: rev,
            key,
            value,
        };
        let entry_bytes = serde_json::to_vec(&op).map(|b| b.len()).unwrap_or(220);
        self.replay.push_back(ReplayEntry {
            revision: rev,
            ts_ms: ts,
            bytes: entry_bytes,
            op: op.clone(),
        });
        self.replay_bytes += entry_bytes;
        self.prune_replay(ts, limits);

        let patch = StreamEvent::Patch(PatchMsg {
            resource: self.kind.clone(),
            epoch: self.epoch.clone(),
            base_revision: rev - 1,
            end_revision: rev,
            ops: vec![op],
        });

        let mut dead = Vec::new();
        for (sub_id, q) in &self.subscribers {
            if !q.push(patch.clone()) {
                dead.push(*sub_id);
            }
        }
        for sub_id in dead {
            self.subscribers.remove(&sub_id);
        }

        let mut dead_v1 = Vec::new();
        for (sub_id, q) in &self.v1_subscribers {
            if !q.push(OutboundItem::Stream(patch.clone())) {
                dead_v1.push(*sub_id);
            }
        }
        for sub_id in dead_v1 {
            self.v1_subscribers.remove(&sub_id);
        }
        rev
    }

    fn prune_replay(&mut self, now: u64, limits: &Limits) {
        while self.replay.len() > limits.max_replay_events
            || self.replay_bytes > limits.max_replay_bytes
        {
            if let Some(old) = self.replay.pop_front() {
                self.replay_bytes = self.replay_bytes.saturating_sub(old.bytes);
            } else {
                break;
            }
        }
        while let Some(front) = self.replay.front() {
            if now.saturating_sub(front.ts_ms) > limits.max_replay_age_ms {
                let old = self.replay.pop_front().unwrap();
                self.replay_bytes = self.replay_bytes.saturating_sub(old.bytes);
            } else {
                break;
            }
        }
    }

    fn snapshot(&self) -> SnapshotMsg {
        SnapshotMsg {
            resource: self.kind.clone(),
            epoch: self.epoch.clone(),
            revision: self.revision,
            records: self.records.values().cloned().collect(),
        }
    }

    fn oldest_retained_base(&self) -> u64 {
        if let Some(first) = self.replay.front() {
            first.revision.saturating_sub(1)
        } else {
            self.revision
        }
    }

    fn force_expire_replay(&mut self) {
        self.replay.clear();
        self.replay_bytes = 0;
    }

    fn rotate_epoch(&mut self, new_epoch: String) {
        self.epoch = new_epoch;
        self.replay.clear();
        self.replay_bytes = 0;
    }
}

/// The ONE shared Phase 0 application engine serving QUIC WSP, Secure WebSocket, and HTTP/3+SSE.
#[derive(Clone)]
pub struct WspEngine {
    pub auth: AuthManager,
    pub storage: Storage,
    pub limits: Limits,
    quotes: Arc<Mutex<ResourceHub>>,
    positions: Arc<RwLock<HashMap<String, Arc<Mutex<ResourceHub>>>>>,
    next_sub_id: Arc<AtomicU64>,
    active_streams_per_client: Arc<Mutex<HashMap<String, usize>>>,
    replay_epoch_base: String,
}

impl WspEngine {
    pub fn new(storage: Storage, auth: AuthManager, limits: Limits, epoch: impl Into<String>) -> Self {
        let epoch_s = epoch.into();
        let engine = Self {
            auth,
            storage,
            limits,
            quotes: Arc::new(Mutex::new(ResourceHub::new(
                ResourceKind::Quotes,
                epoch_s.clone(),
            ))),
            positions: Arc::new(RwLock::new(HashMap::new())),
            next_sub_id: Arc::new(AtomicU64::new(1)),
            active_streams_per_client: Arc::new(Mutex::new(HashMap::new())),
            replay_epoch_base: epoch_s,
        };
        engine.seed_initial_state();
        engine
    }

    /// Hydrate from SQLite if persisted rows already exist (preserving state across restarts!),
    /// otherwise seed the frozen Phase 0 dataset (100 quotes + 10 positions/client).
    pub fn seed_initial_state(&self) {
        let ts = now_ms();
        let existing_quotes = self.storage.load_all_quotes().unwrap_or_default();
        {
            let mut hub = self.quotes.lock().expect("quotes lock");
            hub.records.clear();
            hub.revision = 0;
            hub.replay.clear();
            hub.replay_bytes = 0;
            if existing_quotes.len() >= 100 {
                for rec in existing_quotes {
                    hub.revision = hub.revision.max(rec.seq);
                    hub.records.insert(rec.symbol.clone(), RecordValue::Quote(rec));
                }
            } else {
                for i in 0..100 {
                    let sym = format!("SYM{i:03}");
                    let base = 10_000 + (i as i64) * 25;
                    let rec = QuoteRecord {
                        symbol: sym.clone(),
                        bid_cents: base - 2,
                        ask_cents: base + 2,
                        last_cents: base,
                        volume: 1_000 + (i as u64) * 10,
                        ts_ms: ts,
                        seq: 0,
                        note: "WSP_PHASE0_FIXED_QUOTE_RECORD_PAD_001".to_string(),
                    };
                    let _ = self.storage.upsert_quote(&rec);
                    hub.records.insert(sym, RecordValue::Quote(rec));
                }
            }
        }

        let existing_positions = self.storage.load_all_positions().unwrap_or_default();
        let mut by_principal: HashMap<String, Vec<PositionRecord>> = HashMap::new();
        for p in existing_positions {
            by_principal.entry(p.account_id.clone()).or_default().push(p);
        }

        let mut pos_map = self.positions.write().expect("pos map lock");
        pos_map.clear();
        for c in 0..20 {
            let p = AuthManager::principal_for(c);
            let mut hub = ResourceHub::new(ResourceKind::Positions, self.replay_epoch_base.clone());
            if let Some(persisted) = by_principal.remove(&p.principal_id) {
                for rec in persisted {
                    hub.revision = hub.revision.max(rec.updated_rev);
                    hub.records.insert(rec.symbol.clone(), RecordValue::Position(rec));
                }
            } else {
                for j in 0..10 {
                    let sym = format!("POS{j:02}");
                    let rec = PositionRecord {
                        account_id: p.principal_id.clone(),
                        tenant_id: p.tenant_id.clone(),
                        symbol: sym.clone(),
                        qty: 100 + (j as i64) * 10,
                        avg_price_cents: 10_000 + (j as i64) * 50,
                        unrealized_pnl_cents: 0,
                        margin_used_cents: 25_000 + (j as i64) * 1_000,
                        updated_rev: 0,
                    };
                    let _ = self.storage.upsert_position(&rec);
                    hub.records.insert(sym, RecordValue::Position(rec));
                }
            }
            pos_map.insert(p.principal_id, Arc::new(Mutex::new(hub)));
        }
    }

    pub fn acquire_stream_slot(&self, principal_id: &str) -> Result<StreamSlotGuard, WspError> {
        let mut map = self.active_streams_per_client.lock().expect("streams lock");
        let count = map.entry(principal_id.to_string()).or_insert(0);
        if *count >= self.limits.max_concurrent_streams {
            return Err(WspError::new(
                ErrorCode::StreamLimitExceeded,
                format!(
                    "client {principal_id} exceeded max_concurrent_streams {}",
                    self.limits.max_concurrent_streams
                ),
            ));
        }
        *count += 1;
        Ok(StreamSlotGuard {
            principal_id: principal_id.to_string(),
            map: self.active_streams_per_client.clone(),
        })
    }

    fn position_hub(&self, principal: &Principal) -> Arc<Mutex<ResourceHub>> {
        if let Some(h) = self
            .positions
            .read()
            .expect("pos read")
            .get(&principal.principal_id)
        {
            return h.clone();
        }
        let mut w = self.positions.write().expect("pos write");
        w.entry(principal.principal_id.clone())
            .or_insert_with(|| {
                Arc::new(Mutex::new(ResourceHub::new(
                    ResourceKind::Positions,
                    self.replay_epoch_base.clone(),
                )))
            })
            .clone()
    }

    /// Atomic snapshot-to-patch handoff and bounded cursor resume.
    pub fn subscribe_or_resume(
        &self,
        principal: &Principal,
        req: &SubscribeReq,
    ) -> Result<SubscriptionHandle, WspError> {
        // Re-check current authorization on every subscribe and resume.
        self.auth.check_authorized(principal)?;

        let is_private = req.resource == ResourceKind::Positions;
        let hub_arc = match req.resource {
            ResourceKind::Quotes => self.quotes.clone(),
            ResourceKind::Positions => self.position_hub(principal),
        };

        let sub_id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let queue = SubQueue::new(
            principal.clone(),
            is_private,
            self.limits.max_client_queue_bytes,
            self.limits.max_frame_bytes,
            self.limits.batch_deadline_ms,
            self.auth.clone(),
        );

        let inv_id = if is_private {
            let q_clone = queue.clone();
            Some(
                self.auth
                    .register_invalidator(&principal.principal_id, Arc::new(move || {
                        q_clone.invalidate_revoked();
                    })),
            )
        } else {
            None
        };

        // Hold resource lock across snapshot/replay extraction AND live subscriber registration
        // so concurrent updates cannot be missed or duplicated across the snapshot-to-patch boundary.
        {
            let mut hub = hub_arc.lock().expect("hub lock");
            // Double-check authorization while registering
            self.auth.check_authorized(principal)?;
            // Prune expired replay entries before evaluating cursor validity!
            hub.prune_replay(now_ms(), &self.limits);

            let mut pushed_ok = true;
            match req.since_revision {
                None => {
                    let snap = hub.snapshot();
                    pushed_ok = queue.push(StreamEvent::Snapshot(snap));
                }
                Some(since) => {
                    let epoch_ok = req
                        .epoch
                        .as_deref()
                        .map(|e| e == hub.epoch)
                        .unwrap_or(true);
                    let oldest_base = hub.oldest_retained_base();

                    if !epoch_ok || since > hub.revision || since < oldest_base {
                        let reason = if !epoch_ok {
                            "replay_epoch_mismatch"
                        } else if since > hub.revision {
                            "cursor_ahead_of_server"
                        } else {
                            "replay_window_expired"
                        };
                        pushed_ok = queue.push(StreamEvent::Reset(ResetMsg {
                            resource: req.resource.clone(),
                            reason: reason.to_string(),
                            current_epoch: hub.epoch.clone(),
                            current_revision: hub.revision,
                        })) && queue.push(StreamEvent::Snapshot(hub.snapshot()));
                    } else if since < hub.revision {
                        let ops: Vec<PatchOp> = hub
                            .replay
                            .iter()
                            .filter(|e| e.revision > since)
                            .map(|e| e.op.clone())
                            .collect();
                        if !ops.is_empty() {
                            pushed_ok = queue.push(StreamEvent::Patch(PatchMsg {
                                resource: req.resource.clone(),
                                epoch: hub.epoch.clone(),
                                base_revision: since,
                                end_revision: hub.revision,
                                ops,
                            }));
                        }
                    }
                }
            }
            if pushed_ok {
                hub.subscribers.insert(sub_id, queue.clone());
            }
        }

        Ok(SubscriptionHandle {
            id: sub_id,
            queue,
            principal: principal.clone(),
            resource: req.resource.clone(),
            engine: self.clone(),
            invalidator_id: inv_id,
        })
    }

    fn unsubscribe(&self, principal: &Principal, resource: &ResourceKind, sub_id: u64) {
        let hub_arc = match resource {
            ResourceKind::Quotes => Some(self.quotes.clone()),
            ResourceKind::Positions => self
                .positions
                .read()
                .expect("pos read")
                .get(&principal.principal_id)
                .cloned(),
        };
        if let Some(hub_arc) = hub_arc {
            let mut hub = hub_arc.lock().expect("hub lock");
            hub.subscribers.remove(&sub_id);
            hub.v1_subscribers.remove(&sub_id);
        }
    }

    pub fn publish_quote_update(&self, mut quote: QuoteRecord) -> Result<u64, WspError> {
        let mut hub = self.quotes.lock().expect("quotes lock");
        quote.seq = hub.revision + 1;
        let _ = self.storage.upsert_quote(&quote);
        let rev = hub.apply_update(quote.symbol.clone(), RecordValue::Quote(quote), &self.limits);
        Ok(rev)
    }

    pub fn publish_position_update(
        &self,
        principal: &Principal,
        mut pos: PositionRecord,
    ) -> Result<u64, WspError> {
        let hub_arc = self.position_hub(principal);
        let mut hub = hub_arc.lock().expect("pos hub lock");
        pos.account_id = principal.principal_id.clone();
        pos.tenant_id = principal.tenant_id.clone();
        pos.updated_rev = hub.revision + 1;
        let _ = self.storage.upsert_position(&pos);
        let rev = hub.apply_update(pos.symbol.clone(), RecordValue::Position(pos), &self.limits);
        Ok(rev)
    }

    pub fn current_quote_revision(&self) -> (String, u64) {
        let hub = self.quotes.lock().expect("quotes lock");
        (hub.epoch.clone(), hub.revision)
    }

    pub fn current_position_revision(&self, principal: &Principal) -> (String, u64) {
        let hub_arc = self.position_hub(principal);
        let hub = hub_arc.lock().expect("pos lock");
        (hub.epoch.clone(), hub.revision)
    }

    pub fn snapshot_quotes(&self) -> SnapshotMsg {
        self.quotes.lock().expect("quotes lock").snapshot()
    }

    pub fn snapshot_positions(&self, principal: &Principal) -> SnapshotMsg {
        let hub_arc = self.position_hub(principal);
        let snap = hub_arc.lock().expect("pos lock").snapshot();
        snap
    }

    pub fn force_expire_quote_replay(&self) {
        self.quotes.lock().expect("quotes lock").force_expire_replay();
    }

    pub fn rotate_quote_epoch(&self, new_epoch: String) {
        self.quotes
            .lock()
            .expect("quotes lock")
            .rotate_epoch(new_epoch);
    }

    // --- Durable Actions ---

    pub fn invoke_action(
        &self,
        principal: &Principal,
        req: &InvokeReq,
    ) -> Result<ActionRecord, WspError> {
        let rec = self
            .storage
            .execute_durable_action(principal, req, &self.auth, &self.limits)?;
        // Synchronize in-memory position projection with committed SQLite effect!
        if rec.status == crate::contract::ActionStatus::Committed {
            if let Some(ref res) = rec.result {
                if let (Some(sym), Some(new_qty)) = (
                    res.get("symbol").and_then(|v| v.as_str()),
                    res.get("new_qty").and_then(|v| v.as_i64()),
                ) {
                    let hub_arc = self.position_hub(principal);
                    let mut hub = hub_arc.lock().expect("pos hub lock");
                    let mut updated = match hub.records.get(sym) {
                        Some(RecordValue::Position(existing)) => existing.clone(),
                        _ => PositionRecord {
                            account_id: principal.principal_id.clone(),
                            tenant_id: principal.tenant_id.clone(),
                            symbol: sym.to_string(),
                            qty: new_qty,
                            avg_price_cents: 10_000,
                            unrealized_pnl_cents: 0,
                            margin_used_cents: 5_000,
                            updated_rev: 0,
                        },
                    };
                    if updated.qty != new_qty {
                        updated.qty = new_qty;
                        updated.updated_rev = hub.revision + 1;
                        hub.apply_update(sym.to_string(), RecordValue::Position(updated), &self.limits);
                    }
                }
            }
        }
        Ok(rec)
    }

    pub fn query_action_status(
        &self,
        principal: &Principal,
        operation_id: &str,
    ) -> Result<ActionRecord, WspError> {
        self.storage
            .query_action_status(principal, operation_id, &self.auth)
    }

    // --- Deterministic Native AI Fixture (Simulated) ---

    pub fn ai_context_op(
        &self,
        principal: &Principal,
        req: &AiContextOpReq,
    ) -> Result<AiContextRevision, WspError> {
        self.auth.check_authorized(principal)?;
        match req {
            AiContextOpReq::Upload {
                context_id,
                content,
            } => self
                .storage
                .upload_ai_context(principal, context_id, content, &self.limits),
            AiContextOpReq::Append {
                context_id,
                parent_revision_id,
                delta,
            } => self.storage.append_ai_context(
                principal,
                context_id,
                parent_revision_id,
                delta,
                &self.limits,
            ),
        }
    }

    pub fn ai_invoke(
        &self,
        principal: &Principal,
        req: &AiInvokeReq,
    ) -> Result<Vec<AiEvent>, WspError> {
        self.auth.check_authorized(principal)?;

        // Phase 0 negotiates UTF-8 text output only; reject incompatible/unsupported tokenizer IDs.
        if req.output_mode == "token_ids" {
            return Err(WspError::new(
                ErrorCode::TokenizerMismatch,
                format!(
                    "token_ids mode rejected in Phase 0: incompatible or unsupported tokenizer_id={:?}",
                    req.tokenizer_id
                ),
            ));
        }
        if req.output_mode != "utf8_text" {
            return Err(WspError::new(
                ErrorCode::UnsupportedRequiredFeature,
                format!("unsupported ai output_mode '{}'", req.output_mode),
            ));
        }

        // Check if invocation already exists for this principal/tenant (replay path without re-invoking!)
        if let Some((stored_ctx, stored_rev, _cancelled, expired, created_ms)) =
            self.storage.get_ai_invocation(principal, &req.invocation_id)?
        {
            if stored_ctx != req.context_id || stored_rev != req.revision_id {
                return Err(WspError::new(
                    ErrorCode::OperationConflict,
                    format!(
                        "invocation {} context/revision mismatch ({}@{} != {}@{})",
                        req.invocation_id, req.context_id, req.revision_id, stored_ctx, stored_rev
                    ),
                ));
            }
            if expired
                || now_ms().saturating_sub(created_ms) > self.limits.ai_event_retention_ms
            {
                return Err(WspError::new(
                    ErrorCode::RetentionExpired,
                    format!("retention expired for invocation {}", req.invocation_id),
                ));
            }
            let since = req.since_seq.unwrap_or(0);
            return self
                .storage
                .list_ai_events_since(principal, &req.invocation_id, since);
        }

        // If client explicitly asked to replay an unknown invocation, never start a new one silently!
        if req.since_seq.is_some() {
            return Err(WspError::new(
                ErrorCode::NotFound,
                format!(
                    "invocation {} not found in caller scope; replay never starts a new invocation",
                    req.invocation_id
                ),
            ));
        }

        // Verify caller owns the referenced immutable context revision (digest verifies bytes only).
        let (ctx_content, ctx_digest) =
            self.storage
                .get_ai_context(principal, &req.context_id, &req.revision_id)?;

        // Deterministic seeded event sequence (simulated, no LLM/API call).
        let provider = "deterministic-phase0-fixture".to_string();
        let events = vec![
            AiEvent {
                invocation_id: req.invocation_id.clone(),
                seq: 1,
                kind: AiEventKind::TextDelta,
                text: format!(
                    "[SIMULATED] Bound to {}@{} (sha256:{}..., {}B): ",
                    req.context_id,
                    req.revision_id,
                    &ctx_digest[..12],
                    ctx_content.len()
                ),
                committed: true,
                simulated: true,
                provider: provider.clone(),
            },
            AiEvent {
                invocation_id: req.invocation_id.clone(),
                seq: 2,
                kind: AiEventKind::TextDelta,
                text: format!("UTF-8 check: Δ €12.50 · 東京 · 🚀 | prompt='{}'", req.prompt),
                committed: true,
                simulated: true,
                provider: provider.clone(),
            },
            AiEvent {
                invocation_id: req.invocation_id.clone(),
                seq: 3,
                kind: AiEventKind::ToolCallPartial,
                text: "{\"tool\":\"quote_lookup\",\"args\":{\"symbol\":".to_string(),
                committed: false, // Incomplete structured tool JSON MUST remain uncommitted
                simulated: true,
                provider: provider.clone(),
            },
            AiEvent {
                invocation_id: req.invocation_id.clone(),
                seq: 4,
                kind: AiEventKind::ToolCallPartial,
                text: "\"SYM000\"}}".to_string(),
                committed: false,
                simulated: true,
                provider: provider.clone(),
            },
            AiEvent {
                invocation_id: req.invocation_id.clone(),
                seq: 5,
                kind: AiEventKind::ToolCallCommitted,
                text: "{\"tool\":\"quote_lookup\",\"args\":{\"symbol\":\"SYM000\"}}".to_string(),
                committed: true,
                simulated: true,
                provider: provider.clone(),
            },
            AiEvent {
                invocation_id: req.invocation_id.clone(),
                seq: 6,
                kind: AiEventKind::TextDelta,
                text: " Deterministic synthesis complete.".to_string(),
                committed: true,
                simulated: true,
                provider: provider.clone(),
            },
            AiEvent {
                invocation_id: req.invocation_id.clone(),
                seq: 7,
                kind: AiEventKind::Done,
                text: "done".to_string(),
                committed: true,
                simulated: true,
                provider,
            },
        ];

        if events.len() > self.limits.max_ai_retained_events {
            return Err(WspError::new(
                ErrorCode::RetentionExpired,
                format!(
                    "generated AI events {} exceed max_ai_retained_events {}",
                    events.len(),
                    self.limits.max_ai_retained_events
                ),
            ));
        }
        self.storage.create_ai_invocation_with_events(
            principal,
            &req.invocation_id,
            &req.context_id,
            &req.revision_id,
            &req.prompt,
            &events,
        )?;
        Ok(events)
    }

    pub fn ai_cancel(
        &self,
        principal: &Principal,
        invocation_id: &str,
    ) -> Result<Vec<AiEvent>, WspError> {
        self.auth.check_authorized(principal)?;
        self.storage.cancel_ai_invocation(principal, invocation_id)
    }

    pub fn expire_ai_retention(
        &self,
        principal: &Principal,
        invocation_id: &str,
    ) -> Result<(), WspError> {
        self.storage.expire_ai_retention(principal, invocation_id)
    }
}

pub struct StreamSlotGuard {
    principal_id: String,
    map: Arc<Mutex<HashMap<String, usize>>>,
}

impl Drop for StreamSlotGuard {
    fn drop(&mut self) {
        let mut map = self.map.lock().expect("streams lock");
        if let Some(c) = map.get_mut(&self.principal_id) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.principal_id);
            }
        }
    }
}

// ============================================================================
// wsp/1 Additive Engine Helpers: Chunking, 3-Lane Priority Queue, Resume
// ============================================================================

/// Split a `SnapshotMsg` into bounded `SnapshotChunkMsg` slices (`<= max_chunk_bytes`,
/// defaulting to `SNAPSHOT_CHUNK_MAX_BYTES = 4096`) measured against compact binary chunk encoding.
pub fn chunk_snapshot(snap: &SnapshotMsg, max_chunk_bytes: usize) -> Vec<SnapshotChunkMsg> {
    let limit = max_chunk_bytes.max(128);
    if snap.records.is_empty() {
        return vec![SnapshotChunkMsg {
            resource: snap.resource.clone(),
            epoch: snap.epoch.clone(),
            revision: snap.revision,
            chunk_index: 0,
            total_chunks: 1,
            records: Vec::new(),
        }];
    }

    let mut batches: Vec<Vec<RecordValue>> = Vec::new();
    let mut current: Vec<RecordValue> = Vec::new();

    for rec in &snap.records {
        current.push(rec.clone());
        let probe = SnapshotChunkMsg {
            resource: snap.resource.clone(),
            epoch: snap.epoch.clone(),
            revision: snap.revision,
            chunk_index: 0,
            total_chunks: 1,
            records: current.clone(),
        };
        let encoded_len = encode_snapshot_chunk(&probe).len();
        if encoded_len > limit && current.len() > 1 {
            let last = current.pop().unwrap();
            batches.push(current);
            current = vec![last];
        }
    }
    if !current.is_empty() {
        batches.push(current);
    }

    let total_chunks = batches.len() as u32;
    batches
        .into_iter()
        .enumerate()
        .map(|(idx, records)| SnapshotChunkMsg {
            resource: snap.resource.clone(),
            epoch: snap.epoch.clone(),
            revision: snap.revision,
            chunk_index: idx as u32,
            total_chunks,
            records,
        })
        .collect()
}

/// Client/receiver-side causal reassembler for Opt C `SnapshotChunkMsg` sequences.
/// Ensures `Snapshot` records are applied and `revision` advances only once all
/// chunks `0..total_chunks-1` arrive, buffering any early `PatchMsg`s in the meantime.
#[derive(Debug, Default, Clone)]
pub struct SnapshotReassembler {
    pending: Option<PendingSnapshot>,
    buffered_patches: Vec<PatchMsg>,
    awaiting_snapshot: bool,
}

#[derive(Debug, Clone)]
struct PendingSnapshot {
    resource: ResourceKind,
    epoch: String,
    revision: u64,
    total_chunks: u32,
    chunks: BTreeMap<u32, Vec<RecordValue>>,
}

impl SnapshotReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_assembling(&self) -> bool {
        self.pending.is_some() || self.awaiting_snapshot
    }

    /// Mark that a `Reset` was received and a full `Snapshot` / `SnapshotChunk` sequence is expected.
    /// Subsequent `Patch`es will be buffered even before chunk 0 arrives.
    pub fn mark_awaiting_snapshot(&mut self) {
        self.awaiting_snapshot = true;
        self.pending = None;
    }

    /// Complete a non-chunked `SnapshotMsg`, clearing `awaiting_snapshot` and releasing matching
    /// buffered patches in causal revision order.
    pub fn complete_snapshot(&mut self, snap: &SnapshotMsg) -> Vec<PatchMsg> {
        self.awaiting_snapshot = false;
        self.pending = None;
        let mut ready = std::mem::take(&mut self.buffered_patches);
        ready.retain(|p| {
            p.resource == snap.resource && p.epoch == snap.epoch && p.end_revision > snap.revision
        });
        ready.sort_by_key(|p| p.base_revision);
        ready
    }

    pub fn push_chunk(
        &mut self,
        chunk: SnapshotChunkMsg,
    ) -> Result<Option<(SnapshotMsg, Vec<PatchMsg>)>, WspError> {
        if chunk.total_chunks == 0 || chunk.chunk_index >= chunk.total_chunks {
            return Err(WspError::new(
                ErrorCode::InvalidFrame,
                format!(
                    "invalid snapshot chunk {}/{}",
                    chunk.chunk_index, chunk.total_chunks
                ),
            ));
        }

        let need_new = match &self.pending {
            Some(p) => {
                p.resource != chunk.resource
                    || p.epoch != chunk.epoch
                    || p.revision != chunk.revision
                    || p.total_chunks != chunk.total_chunks
            }
            None => true,
        };
        if need_new {
            self.pending = Some(PendingSnapshot {
                resource: chunk.resource.clone(),
                epoch: chunk.epoch.clone(),
                revision: chunk.revision,
                total_chunks: chunk.total_chunks,
                chunks: BTreeMap::new(),
            });
        }

        let p = self.pending.as_mut().unwrap();
        p.chunks.insert(chunk.chunk_index, chunk.records);

        if p.chunks.len() == p.total_chunks as usize {
            let done = self.pending.take().unwrap();
            self.awaiting_snapshot = false;
            let mut records = Vec::new();
            for i in 0..done.total_chunks {
                let part = done.chunks.get(&i).ok_or_else(|| {
                    WspError::new(ErrorCode::InvalidFrame, "missing snapshot chunk index")
                })?;
                records.extend(part.iter().cloned());
            }
            let snap = SnapshotMsg {
                resource: done.resource,
                epoch: done.epoch,
                revision: done.revision,
                records,
            };
            let mut ready = std::mem::take(&mut self.buffered_patches);
            ready.retain(|p| {
                p.resource == snap.resource
                    && p.epoch == snap.epoch
                    && p.end_revision > snap.revision
            });
            ready.sort_by_key(|p| p.base_revision);
            Ok(Some((snap, ready)))
        } else {
            Ok(None)
        }
    }

    pub fn push_patch(&mut self, patch: PatchMsg) -> Option<PatchMsg> {
        if self.pending.is_some() || self.awaiting_snapshot {
            self.buffered_patches.push(patch);
            None
        } else {
            Some(patch)
        }
    }
}

#[derive(Debug, Clone)]
pub enum OutboundItem {
    Stream(StreamEvent),
    SnapshotChunk(SnapshotChunkMsg),
    RawControl {
        msg_type: MsgType,
        stream_op_id: u64,
        payload: Vec<u8>,
    },
    RawInteractive {
        msg_type: MsgType,
        stream_op_id: u64,
        payload: Vec<u8>,
    },
    RawBulk {
        msg_type: MsgType,
        stream_op_id: u64,
        payload: Vec<u8>,
    },
}

impl OutboundItem {
    pub fn traffic_class(&self) -> TrafficClass {
        match self {
            OutboundItem::Stream(StreamEvent::Reset(_)) | OutboundItem::RawControl { .. } => {
                TrafficClass::Control
            }
            OutboundItem::Stream(StreamEvent::Patch(_)) | OutboundItem::RawInteractive { .. } => {
                TrafficClass::Interactive
            }
            OutboundItem::Stream(StreamEvent::Snapshot(_))
            | OutboundItem::SnapshotChunk(_)
            | OutboundItem::RawBulk { .. } => TrafficClass::Bulk,
        }
    }

    pub fn estimated_bytes(&self) -> usize {
        match self {
            OutboundItem::Stream(ev) => ev.estimated_bytes(),
            OutboundItem::SnapshotChunk(c) => 96 + c.records.len() * 210,
            OutboundItem::RawControl { payload, .. }
            | OutboundItem::RawInteractive { payload, .. }
            | OutboundItem::RawBulk { payload, .. } => 32 + payload.len(),
        }
    }
}

struct PriorityQueueInner {
    control: VecDeque<OutboundItem>,
    interactive: VecDeque<OutboundItem>,
    bulk: VecDeque<OutboundItem>,
    snapshot_pending: bool,
    queued_bytes: usize,
    max_bytes: usize,
    max_frame_bytes: usize,
    revoked: bool,
    overflowed: bool,
    closed: bool,
}

impl PriorityQueueInner {
    fn has_bulk_snapshots(&self) -> bool {
        self.bulk.iter().any(|x| {
            matches!(
                x,
                OutboundItem::Stream(StreamEvent::Snapshot(_)) | OutboundItem::SnapshotChunk(_)
            )
        })
    }

    fn on_pop_bulk(&mut self, item: &OutboundItem) {
        match item {
            OutboundItem::Stream(StreamEvent::Snapshot(_)) => {
                self.snapshot_pending = self.has_bulk_snapshots();
            }
            OutboundItem::SnapshotChunk(c) => {
                if c.chunk_index + 1 >= c.total_chunks {
                    self.snapshot_pending = self.has_bulk_snapshots();
                } else {
                    self.snapshot_pending = true;
                }
            }
            _ => {}
        }
    }
}

/// 3-lane bounded outbound priority queue (`Control` > `Interactive` > `Bulk`)
/// with synchronous revocation purge across all lanes and causal snapshot-before-patch ordering.
pub struct PriorityOutboundQueue {
    inner: Mutex<PriorityQueueInner>,
    notify: Notify,
    urgent_notify: Notify,
    is_private: bool,
    principal: Principal,
    auth: AuthManager,
    batch_deadline_ms: u64,
}

impl PriorityOutboundQueue {
    pub fn new(
        principal: Principal,
        is_private: bool,
        max_bytes: usize,
        max_frame_bytes: usize,
        batch_deadline_ms: u64,
        auth: AuthManager,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(PriorityQueueInner {
                control: VecDeque::new(),
                interactive: VecDeque::new(),
                bulk: VecDeque::new(),
                snapshot_pending: false,
                queued_bytes: 0,
                max_bytes,
                max_frame_bytes,
                revoked: false,
                overflowed: false,
                closed: false,
            }),
            notify: Notify::new(),
            urgent_notify: Notify::new(),
            is_private,
            principal,
            auth,
            batch_deadline_ms,
        })
    }

    pub fn push(&self, item: OutboundItem) -> bool {
        let mut inner = self.inner.lock().expect("prio queue lock");
        if inner.revoked || inner.overflowed || inner.closed {
            return false;
        }
        let est = item.estimated_bytes();
        if inner.queued_bytes + est > inner.max_bytes {
            inner.control.clear();
            inner.interactive.clear();
            inner.bulk.clear();
            inner.snapshot_pending = false;
            inner.queued_bytes = 0;
            inner.overflowed = true;
            self.notify.notify_waiters();
            self.urgent_notify.notify_waiters();
            return false;
        }

        if matches!(
            item,
            OutboundItem::Stream(StreamEvent::Snapshot(_)) | OutboundItem::SnapshotChunk(_)
        ) {
            inner.snapshot_pending = true;
        }

        let class = item.traffic_class();
        if class == TrafficClass::Interactive {
            let max_patch_frame = inner.max_frame_bytes.saturating_sub(4096);
            if let (
                Some(OutboundItem::Stream(StreamEvent::Patch(last))),
                OutboundItem::Stream(StreamEvent::Patch(next)),
            ) = (inner.interactive.back_mut(), &item)
            {
                let coalesced_est = last.ops.len() * 260 + next.ops.len() * 260 + 256;
                if last.epoch == next.epoch
                    && last.end_revision == next.base_revision
                    && coalesced_est <= max_patch_frame
                {
                    last.ops.extend(next.ops.clone());
                    last.end_revision = next.end_revision;
                    inner.queued_bytes += next.ops.len() * 210;
                    // Do NOT wake urgent_notify: allow the 20ms batch window to coalesce contiguous patches!
                    return true;
                }
            }
        }

        let is_urgent = class == TrafficClass::Control
            || (class == TrafficClass::Interactive
                && !matches!(item, OutboundItem::Stream(StreamEvent::Patch(_))));
        inner.queued_bytes += est;
        match class {
            TrafficClass::Control => inner.control.push_back(item),
            TrafficClass::Interactive => inner.interactive.push_back(item),
            TrafficClass::Bulk => inner.bulk.push_back(item),
        }
        self.notify.notify_one();
        if is_urgent {
            self.urgent_notify.notify_waiters();
        }
        true
    }

    pub fn invalidate_revoked(&self) {
        let mut inner = self.inner.lock().expect("prio queue lock");
        inner.revoked = true;
        inner.control.clear();
        inner.interactive.clear();
        inner.bulk.clear();
        inner.snapshot_pending = false;
        inner.queued_bytes = 0;
        self.notify.notify_waiters();
        self.urgent_notify.notify_waiters();
    }

    pub fn close(&self) {
        let mut inner = self.inner.lock().expect("prio queue lock");
        inner.closed = true;
        self.notify.notify_waiters();
        self.urgent_notify.notify_waiters();
    }

    pub fn lane_counts(&self) -> (usize, usize, usize) {
        let inner = self.inner.lock().expect("prio queue lock");
        (
            inner.control.len(),
            inner.interactive.len(),
            inner.bulk.len(),
        )
    }

    pub fn queued_bytes(&self) -> usize {
        self.inner.lock().expect("prio queue lock").queued_bytes
    }

    pub fn is_private(&self) -> bool {
        self.is_private
    }

    /// Pop next highest-priority item (`Control` > `Interactive` > `Bulk`),
    /// enforcing send-admission authorization serialized against `AuthManager::revoke()`
    /// and never emitting a subscription `Patch` ahead of pending `Snapshot`/`SnapshotChunk`s.
    pub async fn next_admitted(&self) -> Result<Option<OutboundItem>, WspError> {
        loop {
            enum Action {
                Emit(OutboundItem),
                BatchWait,
                Closed,
                Empty,
            }

            let action = {
                let mut inner = self.inner.lock().expect("prio queue lock");
                if inner.revoked {
                    return Err(WspError::new(
                        ErrorCode::Revoked,
                        "subscription revoked; all priority lanes purged",
                    ));
                }
                if inner.overflowed {
                    return Err(WspError::new(
                        ErrorCode::QueueOverflow,
                        "per-client priority queue exceeded max_client_queue_bytes",
                    ));
                }
                if inner.closed && inner.bulk.is_empty() {
                    inner.snapshot_pending = false;
                }
                if let Some(ev) = inner.control.pop_front() {
                    inner.queued_bytes = inner.queued_bytes.saturating_sub(ev.estimated_bytes());
                    Action::Emit(ev)
                } else if !inner.snapshot_pending {
                    if let Some(front) = inner.interactive.front() {
                        let is_patch = matches!(front, OutboundItem::Stream(StreamEvent::Patch(_)));
                        if !is_patch || self.batch_deadline_ms == 0 {
                            let ev = inner.interactive.pop_front().unwrap();
                            inner.queued_bytes =
                                inner.queued_bytes.saturating_sub(ev.estimated_bytes());
                            Action::Emit(ev)
                        } else {
                            Action::BatchWait
                        }
                    } else if let Some(ev) = inner.bulk.pop_front() {
                        inner.on_pop_bulk(&ev);
                        inner.queued_bytes = inner.queued_bytes.saturating_sub(ev.estimated_bytes());
                        Action::Emit(ev)
                    } else if inner.closed {
                        Action::Closed
                    } else {
                        Action::Empty
                    }
                } else if let Some(pos) = inner
                    .interactive
                    .iter()
                    .position(|x| !matches!(x, OutboundItem::Stream(StreamEvent::Patch(_))))
                {
                    // Non-Patch Interactive RPCs still preempt Bulk even while Snapshot chunks drain!
                    let ev = inner.interactive.remove(pos).unwrap();
                    inner.queued_bytes = inner.queued_bytes.saturating_sub(ev.estimated_bytes());
                    Action::Emit(ev)
                } else if let Some(ev) = inner.bulk.pop_front() {
                    inner.on_pop_bulk(&ev);
                    inner.queued_bytes = inner.queued_bytes.saturating_sub(ev.estimated_bytes());
                    Action::Emit(ev)
                } else if inner.closed {
                    Action::Closed
                } else {
                    Action::Empty
                }
            };

            match action {
                Action::Emit(ev) => {
                    self.auth.with_serialized_auth(&self.principal, |_| Ok(()))?;
                    return Ok(Some(ev));
                }
                Action::BatchWait => {
                    // Wait up to batch_deadline_ms so contiguous patches coalesce into a single frame,
                    // waking immediately only on urgent Control/RPC/Revoke/Overflow/Close events.
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_millis(self.batch_deadline_ms)) => {}
                        _ = self.urgent_notify.notified() => {}
                    }
                    let ev_opt = {
                        let mut inner = self.inner.lock().expect("prio queue lock");
                        if inner.revoked {
                            return Err(WspError::new(
                                ErrorCode::Revoked,
                                "subscription revoked during batch window; priority lanes purged",
                            ));
                        }
                        if inner.overflowed {
                            return Err(WspError::new(
                                ErrorCode::QueueOverflow,
                                "per-client priority queue exceeded max_client_queue_bytes",
                            ));
                        }
                        // Control frame arriving during sleep preempts immediately!
                        let ev = inner.control.pop_front().or_else(|| {
                            if !inner.snapshot_pending {
                                inner.interactive.pop_front()
                            } else {
                                inner
                                    .interactive
                                    .iter()
                                    .position(|x| {
                                        !matches!(x, OutboundItem::Stream(StreamEvent::Patch(_)))
                                    })
                                    .and_then(|pos| inner.interactive.remove(pos))
                            }
                        });
                        if let Some(ref e) = ev {
                            inner.queued_bytes =
                                inner.queued_bytes.saturating_sub(e.estimated_bytes());
                        }
                        ev
                    };
                    if let Some(ev) = ev_opt {
                        self.auth.with_serialized_auth(&self.principal, |_| Ok(()))?;
                        return Ok(Some(ev));
                    }
                }
                Action::Closed => return Ok(None),
                Action::Empty => {
                    self.notify.notified().await;
                }
            }
        }
    }
}

pub struct SubscriptionHandleV1 {
    pub id: u64,
    pub queue: Arc<PriorityOutboundQueue>,
    pub principal: Principal,
    pub resource: ResourceKind,
    pub opts: OptimizationFlags,
    engine: WspEngine,
    invalidator_id: Option<u64>,
}

impl Drop for SubscriptionHandleV1 {
    fn drop(&mut self) {
        self.queue.close();
        if let Some(inv_id) = self.invalidator_id {
            self.engine
                .auth
                .unregister_invalidator(&self.principal.principal_id, inv_id);
        }
        self.engine
            .unsubscribe(&self.principal, &self.resource, self.id);
    }
}

impl WspEngine {
    pub fn check_scope(scopes: &[String], required: &str) -> Result<(), WspError> {
        AuthManager::check_scope(scopes, required)
    }

    pub fn codec_for_session(&self, opts: OptimizationFlags) -> CodecStreamState {
        CodecStreamState::new(opts, self.limits.clone())
    }

    /// Additive `wsp/1` subscription with `OptimizationFlags` (chunked snapshots under
    /// `stream_isolation`, 3-lane `PriorityOutboundQueue`, and synchronous revocation invalidation).
    pub fn subscribe_with_options(
        &self,
        principal: &Principal,
        req: &SubscribeReq,
        opts: OptimizationFlags,
    ) -> Result<SubscriptionHandleV1, WspError> {
        self.auth.check_authorized(principal)?;

        let is_private = req.resource == ResourceKind::Positions;
        let hub_arc = match req.resource {
            ResourceKind::Quotes => self.quotes.clone(),
            ResourceKind::Positions => self.position_hub(principal),
        };

        let sub_id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let queue = PriorityOutboundQueue::new(
            principal.clone(),
            is_private,
            self.limits.max_client_queue_bytes,
            self.limits.max_frame_bytes,
            self.limits.batch_deadline_ms,
            self.auth.clone(),
        );

        let q_clone = queue.clone();
        let inv_id = Some(self.auth.register_invalidator(
            &principal.principal_id,
            Arc::new(move || {
                q_clone.invalidate_revoked();
            }),
        ));

        {
            let mut hub = hub_arc.lock().expect("hub lock");
            self.auth.check_authorized(principal)?;
            hub.prune_replay(now_ms(), &self.limits);

            let mut pushed_ok = true;
            match req.since_revision {
                None => {
                    let snap = hub.snapshot();
                    if opts.stream_isolation {
                        for chunk in chunk_snapshot(&snap, SNAPSHOT_CHUNK_MAX_BYTES) {
                            if !queue.push(OutboundItem::SnapshotChunk(chunk)) {
                                pushed_ok = false;
                                break;
                            }
                        }
                    } else {
                        pushed_ok = queue.push(OutboundItem::Stream(StreamEvent::Snapshot(snap)));
                    }
                }
                Some(since) => {
                    let epoch_ok = req
                        .epoch
                        .as_deref()
                        .map(|e| e == hub.epoch)
                        .unwrap_or(true);
                    let oldest_base = hub.oldest_retained_base();

                    if !epoch_ok || since > hub.revision || since < oldest_base {
                        let reason = if !epoch_ok {
                            "replay_epoch_mismatch"
                        } else if since > hub.revision {
                            "cursor_ahead_of_server"
                        } else {
                            "replay_window_expired"
                        };
                        pushed_ok = queue.push(OutboundItem::Stream(StreamEvent::Reset(ResetMsg {
                            resource: req.resource.clone(),
                            reason: reason.to_string(),
                            current_epoch: hub.epoch.clone(),
                            current_revision: hub.revision,
                        })));
                        if pushed_ok {
                            let snap = hub.snapshot();
                            if opts.stream_isolation {
                                for chunk in chunk_snapshot(&snap, SNAPSHOT_CHUNK_MAX_BYTES) {
                                    if !queue.push(OutboundItem::SnapshotChunk(chunk)) {
                                        pushed_ok = false;
                                        break;
                                    }
                                }
                            } else {
                                pushed_ok =
                                    queue.push(OutboundItem::Stream(StreamEvent::Snapshot(snap)));
                            }
                        }
                    } else if since < hub.revision {
                        let ops: Vec<PatchOp> = hub
                            .replay
                            .iter()
                            .filter(|e| e.revision > since)
                            .map(|e| e.op.clone())
                            .collect();
                        if !ops.is_empty() {
                            pushed_ok =
                                queue.push(OutboundItem::Stream(StreamEvent::Patch(PatchMsg {
                                    resource: req.resource.clone(),
                                    epoch: hub.epoch.clone(),
                                    base_revision: since,
                                    end_revision: hub.revision,
                                    ops,
                                })));
                        }
                    }
                }
            }
            if pushed_ok {
                hub.v1_subscribers.insert(sub_id, queue.clone());
            }
        }

        Ok(SubscriptionHandleV1 {
            id: sub_id,
            queue,
            principal: principal.clone(),
            resource: req.resource.clone(),
            opts,
            engine: self.clone(),
            invalidator_id: inv_id,
        })
    }

    /// Authenticate a `SessionResumeReq` (via session resume token or fresh capability token)
    /// and re-establish all requested resource cursors atomically.
    #[allow(clippy::type_complexity)]
    pub fn session_resume(
        &self,
        req: &SessionResumeReq,
        opts: OptimizationFlags,
    ) -> Result<(Principal, u64, Option<[u8; 32]>, Vec<SubscriptionHandleV1>), WspError> {
        let (principal, epoch, mac_key) = if let Some(ref tok) = req.token {
            let (p, ep) = self.auth.authenticate(tok)?;
            (p, ep, None)
        } else {
            let (p, ep, key) = self.auth.verify_session_resume(
                &req.session_id,
                &req.resume_token,
                req.auth_epoch,
            )?;
            (p, ep, Some(key))
        };

        let mut subs = Vec::with_capacity(req.cursors.len());
        for c in &req.cursors {
            let sub_req = SubscribeReq {
                resource: c.resource.clone(),
                since_revision: Some(c.since_revision),
                epoch: Some(c.epoch.clone()),
            };
            subs.push(self.subscribe_with_options(&principal, &sub_req, opts)?);
        }

        Ok((principal, epoch, mac_key, subs))
    }
}
