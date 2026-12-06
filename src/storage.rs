use crate::auth::{AuthManager, Principal};
use crate::contract::{
    payload_fingerprint, sha256_hex, ActionFaultMode, ActionRecord, ActionStatus,
    AiContextRevision, AiEvent, AiEventKind, ErrorCode, InvokeReq, Limits, PositionRecord,
    QuoteRecord, WspError,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Clone)]
pub struct Storage {
    conn: Arc<Mutex<Connection>>,
}

impl Storage {
    pub fn open_file(path: &Path) -> Result<Self, WspError> {
        let conn = Connection::open(path)
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("sqlite open: {e}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, WspError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("sqlite mem: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, WspError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS quotes (
                symbol TEXT PRIMARY KEY,
                bid_cents INTEGER NOT NULL,
                ask_cents INTEGER NOT NULL,
                last_cents INTEGER NOT NULL,
                volume INTEGER NOT NULL,
                ts_ms INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                note TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS positions (
                tenant_id TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                symbol TEXT NOT NULL,
                qty INTEGER NOT NULL,
                avg_price_cents INTEGER NOT NULL,
                unrealized_pnl_cents INTEGER NOT NULL,
                margin_used_cents INTEGER NOT NULL,
                updated_rev INTEGER NOT NULL,
                PRIMARY KEY (tenant_id, principal_id, symbol)
            );

            CREATE TABLE IF NOT EXISTS actions (
                tenant_id TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                action TEXT NOT NULL,
                payload_fingerprint TEXT NOT NULL,
                status TEXT NOT NULL,
                effect_count INTEGER NOT NULL,
                result_json TEXT,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                PRIMARY KEY (tenant_id, principal_id, operation_id)
            );

            CREATE TABLE IF NOT EXISTS ai_contexts (
                tenant_id TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                context_id TEXT NOT NULL,
                revision_id TEXT NOT NULL,
                parent_revision_id TEXT,
                content TEXT NOT NULL,
                sha256_digest TEXT NOT NULL,
                bytes INTEGER NOT NULL,
                created_at_ms INTEGER NOT NULL,
                PRIMARY KEY (tenant_id, principal_id, context_id, revision_id)
            );

            CREATE TABLE IF NOT EXISTS ai_invocations (
                tenant_id TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                invocation_id TEXT NOT NULL,
                context_id TEXT NOT NULL,
                revision_id TEXT NOT NULL,
                prompt TEXT NOT NULL,
                cancelled INTEGER NOT NULL DEFAULT 0,
                retention_expired INTEGER NOT NULL DEFAULT 0,
                created_at_ms INTEGER NOT NULL,
                PRIMARY KEY (tenant_id, principal_id, invocation_id)
            );

            CREATE TABLE IF NOT EXISTS ai_events (
                tenant_id TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                invocation_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                kind TEXT NOT NULL,
                text TEXT NOT NULL,
                committed INTEGER NOT NULL,
                PRIMARY KEY (tenant_id, principal_id, invocation_id, seq)
            );
            ",
        )
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("sqlite schema: {e}")))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn upsert_quote(&self, q: &QuoteRecord) -> Result<(), WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        conn.execute(
            "INSERT INTO quotes (symbol, bid_cents, ask_cents, last_cents, volume, ts_ms, seq, note)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(symbol) DO UPDATE SET
               bid_cents=excluded.bid_cents, ask_cents=excluded.ask_cents,
               last_cents=excluded.last_cents, volume=excluded.volume,
               ts_ms=excluded.ts_ms, seq=excluded.seq, note=excluded.note",
            params![
                q.symbol,
                q.bid_cents,
                q.ask_cents,
                q.last_cents,
                q.volume as i64,
                q.ts_ms as i64,
                q.seq as i64,
                q.note
            ],
        )
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("upsert_quote: {e}")))?;
        Ok(())
    }

    pub fn upsert_position(&self, p: &PositionRecord) -> Result<(), WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        conn.execute(
            "INSERT INTO positions (tenant_id, principal_id, symbol, qty, avg_price_cents, unrealized_pnl_cents, margin_used_cents, updated_rev)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(tenant_id, principal_id, symbol) DO UPDATE SET
               qty=excluded.qty, avg_price_cents=excluded.avg_price_cents,
               unrealized_pnl_cents=excluded.unrealized_pnl_cents,
               margin_used_cents=excluded.margin_used_cents,
               updated_rev=excluded.updated_rev",
            params![
                p.tenant_id,
                p.account_id,
                p.symbol,
                p.qty,
                p.avg_price_cents,
                p.unrealized_pnl_cents,
                p.margin_used_cents,
                p.updated_rev as i64
            ],
        )
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("upsert_position: {e}")))?;
        Ok(())
    }

    pub fn load_all_positions(&self) -> Result<Vec<PositionRecord>, WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        let mut stmt = conn
            .prepare(
                "SELECT tenant_id, principal_id, symbol, qty, avg_price_cents, unrealized_pnl_cents, margin_used_cents, updated_rev FROM positions",
            )
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("load pos: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(PositionRecord {
                    tenant_id: r.get(0)?,
                    account_id: r.get(1)?,
                    symbol: r.get(2)?,
                    qty: r.get(3)?,
                    avg_price_cents: r.get(4)?,
                    unrealized_pnl_cents: r.get(5)?,
                    margin_used_cents: r.get(6)?,
                    updated_rev: r.get::<_, i64>(7)? as u64,
                })
            })
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("map pos: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| WspError::new(ErrorCode::InternalError, format!("row: {e}")))?);
        }
        Ok(out)
    }

    pub fn load_all_quotes(&self) -> Result<Vec<QuoteRecord>, WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        let mut stmt = conn
            .prepare("SELECT symbol, bid_cents, ask_cents, last_cents, volume, ts_ms, seq, note FROM quotes")
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("load quotes: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(QuoteRecord {
                    symbol: r.get(0)?,
                    bid_cents: r.get(1)?,
                    ask_cents: r.get(2)?,
                    last_cents: r.get(3)?,
                    volume: r.get::<_, i64>(4)? as u64,
                    ts_ms: r.get::<_, i64>(5)? as u64,
                    seq: r.get::<_, i64>(6)? as u64,
                    note: r.get(7)?,
                })
            })
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("map quotes: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| WspError::new(ErrorCode::InternalError, format!("row: {e}")))?);
        }
        Ok(out)
    }

    pub fn get_position_qty(
        &self,
        tenant_id: &str,
        principal_id: &str,
        symbol: &str,
    ) -> Result<i64, WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        let qty: Option<i64> = conn
            .query_row(
                "SELECT qty FROM positions WHERE tenant_id = ?1 AND principal_id = ?2 AND symbol = ?3",
                params![tenant_id, principal_id, symbol],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("get_pos: {e}")))?;
        Ok(qty.unwrap_or(0))
    }

    /// Execute a simulated durable action inside a single SQLite IMMEDIATE transaction,
    /// with commit-time authorization serialized against revocation.
    pub fn execute_durable_action(
        &self,
        principal: &Principal,
        req: &InvokeReq,
        auth: &AuthManager,
        limits: &Limits,
    ) -> Result<ActionRecord, WspError> {
        let fp = payload_fingerprint(&req.action, &req.payload);
        let fault = req.inject_fault.unwrap_or(ActionFaultMode::None);

        let mut conn = self.conn.lock().expect("sqlite lock");
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("tx begin: {e}")))?;

        // Serialize authorization check AND tx.commit() strictly against revocation!
        let tx_result: Result<(ActionRecord, bool), WspError> =
            auth.with_serialized_auth(principal, |_epoch| {
                // 1. Check existing deduplication record for (tenant, principal, operation_id)
                let existing: Option<(String, String, String, i64, Option<String>, i64)> = tx
                    .query_row(
                        "SELECT action, payload_fingerprint, status, effect_count, result_json, updated_at_ms
                         FROM actions WHERE tenant_id = ?1 AND principal_id = ?2 AND operation_id = ?3",
                        params![principal.tenant_id, principal.principal_id, req.operation_id],
                        |row| {
                            Ok((
                                row.get(0)?,
                                row.get(1)?,
                                row.get(2)?,
                                row.get(3)?,
                                row.get(4)?,
                                row.get(5)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|e| {
                        WspError::new(ErrorCode::InternalError, format!("lookup action: {e}"))
                    })?;

                if let Some((action, stored_fp, status_s, effect_count, result_json, updated_ms)) =
                    existing
                {
                    if stored_fp != fp {
                        let _ = tx.rollback();
                        return Err(WspError::new(
                            ErrorCode::OperationConflict,
                            format!(
                                "operation_id {} reused with conflicting payload fingerprint",
                                req.operation_id
                            ),
                        ));
                    }
                    let _ = tx.commit();
                    let rec = ActionRecord {
                        operation_id: req.operation_id.clone(),
                        tenant_id: principal.tenant_id.clone(),
                        principal_id: principal.principal_id.clone(),
                        action,
                        payload_fingerprint: stored_fp,
                        status: parse_status(&status_s),
                        effect_count: effect_count as u64,
                        result: result_json.and_then(|s| serde_json::from_str(&s).ok()),
                        updated_at_ms: updated_ms as u64,
                    };
                    return Ok((rec, false));
                }

                // 2. Enforce durable ledger retention limit without evicting existing dedup records.
                let total_records: i64 = tx
                    .query_row("SELECT COUNT(*) FROM actions", [], |r| r.get(0))
                    .map_err(|e| {
                        WspError::new(ErrorCode::InternalError, format!("count actions: {e}"))
                    })?;
                if (total_records as usize) >= limits.max_operation_records {
                    let _ = tx.rollback();
                    return Err(WspError::new(
                        ErrorCode::LedgerFull,
                        format!(
                            "operation ledger full ({total_records} >= {})",
                            limits.max_operation_records
                        ),
                    ));
                }

                if fault == ActionFaultMode::FailBeforePersist {
                    let _ = tx.rollback();
                    return Err(WspError::new(
                        ErrorCode::InternalError,
                        "injected failure before persistence",
                    ));
                }

                let ts = now_ms();
                let (status, effect_count, result_val) =
                    if fault == ActionFaultMode::AmbiguousUnknownOutcome {
                        (
                            ActionStatus::Unknown,
                            0u64,
                            Some(serde_json::json!({
                                "outcome": "unknown",
                                "note": "simulated downstream ambiguity; do not blindly retry with a new operation_id"
                            })),
                        )
                    } else {
                        // Apply simulated business effect atomically in the same SQLite transaction
                        let sym = req
                            .payload
                            .get("symbol")
                            .and_then(|v| v.as_str())
                            .unwrap_or("POS00");
                        let delta_qty = req
                            .payload
                            .get("delta_qty")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(1);

                        let current_qty: i64 = tx
                            .query_row(
                                "SELECT qty FROM positions WHERE tenant_id = ?1 AND principal_id = ?2 AND symbol = ?3",
                                params![principal.tenant_id, principal.principal_id, sym],
                                |r| r.get(0),
                            )
                            .optional()
                            .map_err(|e| {
                                WspError::new(ErrorCode::InternalError, format!("read pos: {e}"))
                            })?
                            .unwrap_or(0);
                        let new_qty = current_qty + delta_qty;

                        tx.execute(
                            "INSERT INTO positions (tenant_id, principal_id, symbol, qty, avg_price_cents, unrealized_pnl_cents, margin_used_cents, updated_rev)
                             VALUES (?1, ?2, ?3, ?4, 10000, 0, 5000, 1)
                             ON CONFLICT(tenant_id, principal_id, symbol) DO UPDATE SET
                               qty = ?4, updated_rev = updated_rev + 1",
                            params![principal.tenant_id, principal.principal_id, sym, new_qty],
                        )
                        .map_err(|e| {
                            WspError::new(ErrorCode::InternalError, format!("effect update: {e}"))
                        })?;

                        (
                            ActionStatus::Committed,
                            1u64,
                            Some(serde_json::json!({
                                "symbol": sym,
                                "delta_qty": delta_qty,
                                "new_qty": new_qty,
                                "simulated": true
                            })),
                        )
                    };

                let result_str = result_val
                    .as_ref()
                    .map(|v| serde_json::to_string(v).unwrap_or_default());

                tx.execute(
                    "INSERT INTO actions (tenant_id, principal_id, operation_id, action, payload_fingerprint, status, effect_count, result_json, created_at_ms, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        principal.tenant_id,
                        principal.principal_id,
                        req.operation_id,
                        req.action,
                        fp,
                        status_to_str(status),
                        effect_count as i64,
                        result_str,
                        ts as i64,
                        ts as i64
                    ],
                )
                .map_err(|e| WspError::new(ErrorCode::InternalError, format!("insert action: {e}")))?;

                // Commit INSIDE with_serialized_auth so revocation cannot race with commit!
                tx.commit().map_err(|e| {
                    WspError::new(ErrorCode::InternalError, format!("tx commit: {e}"))
                })?;

                let rec = ActionRecord {
                    operation_id: req.operation_id.clone(),
                    tenant_id: principal.tenant_id.clone(),
                    principal_id: principal.principal_id.clone(),
                    action: req.action.clone(),
                    payload_fingerprint: fp.clone(),
                    status,
                    effect_count,
                    result: result_val,
                    updated_at_ms: ts,
                };
                Ok((rec, fault == ActionFaultMode::DropReplyAfterCommit))
            });

        let (rec, drop_reply) = tx_result?;
        if drop_reply {
            return Err(WspError::new(
                ErrorCode::InternalError,
                "SIMULATED_LOST_REPLY_AFTER_COMMIT",
            ));
        }
        Ok(rec)
    }

    /// Reauthorize status/result access; possession of operation_id confers NO permission.
    pub fn query_action_status(
        &self,
        principal: &Principal,
        operation_id: &str,
        auth: &AuthManager,
    ) -> Result<ActionRecord, WspError> {
        auth.check_authorized(principal)?;
        let conn = self.conn.lock().expect("sqlite lock");
        let row: Option<(String, String, String, i64, Option<String>, i64)> = conn
            .query_row(
                "SELECT action, payload_fingerprint, status, effect_count, result_json, updated_at_ms
                 FROM actions WHERE tenant_id = ?1 AND principal_id = ?2 AND operation_id = ?3",
                params![principal.tenant_id, principal.principal_id, operation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("query action: {e}")))?;

        match row {
            Some((action, fp, status_s, effect_count, result_json, updated_ms)) => Ok(ActionRecord {
                operation_id: operation_id.to_string(),
                tenant_id: principal.tenant_id.clone(),
                principal_id: principal.principal_id.clone(),
                action,
                payload_fingerprint: fp,
                status: parse_status(&status_s),
                effect_count: effect_count as u64,
                result: result_json.and_then(|s| serde_json::from_str(&s).ok()),
                updated_at_ms: updated_ms as u64,
            }),
            None => Err(WspError::new(
                ErrorCode::NotFound,
                format!("operation {operation_id} not found for caller scope"),
            )),
        }
    }

    pub fn list_actions(&self) -> Result<Vec<ActionRecord>, WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        let mut stmt = conn
            .prepare(
                "SELECT operation_id, tenant_id, principal_id, action, payload_fingerprint, status, effect_count, result_json, updated_at_ms
                 FROM actions ORDER BY updated_at_ms DESC LIMIT 50",
            )
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("list actions: {e}")))?;
        let rows = stmt
            .query_map([], |r| {
                let status_s: String = r.get(5)?;
                let res_s: Option<String> = r.get(7)?;
                Ok(ActionRecord {
                    operation_id: r.get(0)?,
                    tenant_id: r.get(1)?,
                    principal_id: r.get(2)?,
                    action: r.get(3)?,
                    payload_fingerprint: r.get(4)?,
                    status: parse_status(&status_s),
                    effect_count: r.get::<_, i64>(6)? as u64,
                    result: res_s.and_then(|s| serde_json::from_str(&s).ok()),
                    updated_at_ms: r.get::<_, i64>(8)? as u64,
                })
            })
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("map actions: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(
                r.map_err(|e| WspError::new(ErrorCode::InternalError, format!("row: {e}")))?,
            );
        }
        Ok(out)
    }

    // ========================================================================
    // AI Context & Invocation Persistence
    // ========================================================================

    pub fn upload_ai_context(
        &self,
        principal: &Principal,
        context_id: &str,
        content: &str,
        limits: &Limits,
    ) -> Result<AiContextRevision, WspError> {
        let bytes = content.len();
        if bytes > limits.max_context_bytes {
            return Err(WspError::new(
                ErrorCode::ContextLimitExceeded,
                format!("context bytes {bytes} exceed limit {}", limits.max_context_bytes),
            ));
        }
        let conn = self.conn.lock().expect("sqlite lock");
        let tenant_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM ai_contexts WHERE tenant_id = ?1",
                params![principal.tenant_id],
                |r| r.get(0),
            )
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("count ctx: {e}")))?;
        if (tenant_count as usize) >= limits.max_context_revisions_per_tenant {
            return Err(WspError::new(
                ErrorCode::ContextLimitExceeded,
                "tenant context revision limit exceeded",
            ));
        }
        let digest = sha256_hex(content.as_bytes());
        let revision_id = format!("rev-1-{}", &digest[..12]);
        let ts = now_ms();
        conn.execute(
            "INSERT OR REPLACE INTO ai_contexts (tenant_id, principal_id, context_id, revision_id, parent_revision_id, content, sha256_digest, bytes, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, ?8)",
            params![
                principal.tenant_id,
                principal.principal_id,
                context_id,
                revision_id,
                content,
                digest,
                bytes as i64,
                ts as i64
            ],
        )
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("insert ctx: {e}")))?;

        Ok(AiContextRevision {
            context_id: context_id.to_string(),
            revision_id,
            parent_revision_id: None,
            tenant_id: principal.tenant_id.clone(),
            principal_id: principal.principal_id.clone(),
            sha256_digest: digest,
            bytes,
            simulated: true,
        })
    }

    pub fn append_ai_context(
        &self,
        principal: &Principal,
        context_id: &str,
        parent_revision_id: &str,
        delta: &str,
        limits: &Limits,
    ) -> Result<AiContextRevision, WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        let parent_content: Option<String> = conn
            .query_row(
                "SELECT content FROM ai_contexts WHERE tenant_id = ?1 AND principal_id = ?2 AND context_id = ?3 AND revision_id = ?4",
                params![
                    principal.tenant_id,
                    principal.principal_id,
                    context_id,
                    parent_revision_id
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("get parent ctx: {e}")))?;

        let parent_content = parent_content.ok_or_else(|| {
            WspError::new(
                ErrorCode::Unauthorized,
                "context revision not found in caller tenant/principal scope",
            )
        })?;

        let combined = format!("{parent_content}\n{delta}");
        let bytes = combined.len();
        if bytes > limits.max_context_bytes {
            return Err(WspError::new(
                ErrorCode::ContextLimitExceeded,
                format!("appended context bytes {bytes} exceed limit {}", limits.max_context_bytes),
            ));
        }

        let rev_num: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM ai_contexts WHERE tenant_id = ?1 AND principal_id = ?2 AND context_id = ?3",
                params![principal.tenant_id, principal.principal_id, context_id],
                |r| r.get(0),
            )
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("count revs: {e}")))?;
        let tenant_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM ai_contexts WHERE tenant_id = ?1",
                params![principal.tenant_id],
                |r| r.get(0),
            )
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("count tenant: {e}")))?;
        if (tenant_count as usize) >= limits.max_context_revisions_per_tenant {
            return Err(WspError::new(
                ErrorCode::ContextLimitExceeded,
                "tenant context revision limit exceeded",
            ));
        }

        let digest = sha256_hex(combined.as_bytes());
        let revision_id = format!("rev-{}-{}", rev_num + 1, &digest[..12]);
        let ts = now_ms();
        conn.execute(
            "INSERT INTO ai_contexts (tenant_id, principal_id, context_id, revision_id, parent_revision_id, content, sha256_digest, bytes, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                principal.tenant_id,
                principal.principal_id,
                context_id,
                revision_id,
                parent_revision_id,
                combined,
                digest,
                bytes as i64,
                ts as i64
            ],
        )
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("insert rev: {e}")))?;

        Ok(AiContextRevision {
            context_id: context_id.to_string(),
            revision_id,
            parent_revision_id: Some(parent_revision_id.to_string()),
            tenant_id: principal.tenant_id.clone(),
            principal_id: principal.principal_id.clone(),
            sha256_digest: digest,
            bytes,
            simulated: true,
        })
    }

    pub fn get_ai_context(
        &self,
        principal: &Principal,
        context_id: &str,
        revision_id: &str,
    ) -> Result<(String, String), WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT content, sha256_digest FROM ai_contexts WHERE tenant_id = ?1 AND principal_id = ?2 AND context_id = ?3 AND revision_id = ?4",
                params![principal.tenant_id, principal.principal_id, context_id, revision_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("get ctx: {e}")))?;
        let (content, digest) = row.ok_or_else(|| {
            WspError::new(
                ErrorCode::Unauthorized,
                "unknown or unauthorized context revision",
            )
        })?;
        // Verify content integrity digest
        if sha256_hex(content.as_bytes()) != digest {
            return Err(WspError::new(
                ErrorCode::InternalError,
                "context digest verification failed",
            ));
        }
        Ok((content, digest))
    }

    #[allow(clippy::type_complexity)]
    pub fn get_ai_invocation(
        &self,
        principal: &Principal,
        invocation_id: &str,
    ) -> Result<Option<(String, String, bool, bool, u64)>, WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        let row: Option<(String, String, i64, i64, i64)> = conn
            .query_row(
                "SELECT context_id, revision_id, cancelled, retention_expired, created_at_ms FROM ai_invocations
                 WHERE tenant_id = ?1 AND principal_id = ?2 AND invocation_id = ?3",
                params![principal.tenant_id, principal.principal_id, invocation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("get ai inv: {e}")))?;
        Ok(row.map(|(cid, rid, c, e, t)| (cid, rid, c != 0, e != 0, t as u64)))
    }

    pub fn create_ai_invocation_with_events(
        &self,
        principal: &Principal,
        invocation_id: &str,
        context_id: &str,
        revision_id: &str,
        prompt: &str,
        events: &[AiEvent],
    ) -> Result<(), WspError> {
        let mut conn = self.conn.lock().expect("sqlite lock");
        let tx = conn
            .transaction()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ai tx: {e}")))?;
        let ts = now_ms();
        tx.execute(
            "INSERT INTO ai_invocations (tenant_id, principal_id, invocation_id, context_id, revision_id, prompt, cancelled, retention_expired, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7)",
            params![
                principal.tenant_id,
                principal.principal_id,
                invocation_id,
                context_id,
                revision_id,
                prompt,
                ts as i64
            ],
        )
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ins ai inv: {e}")))?;
        for ev in events {
            tx.execute(
                "INSERT INTO ai_events (tenant_id, principal_id, invocation_id, seq, kind, text, committed)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    principal.tenant_id,
                    principal.principal_id,
                    invocation_id,
                    ev.seq as i64,
                    ai_kind_to_str(&ev.kind),
                    ev.text,
                    if ev.committed { 1 } else { 0 }
                ],
            )
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ins ai ev: {e}")))?;
        }
        tx.commit()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ai commit: {e}")))?;
        Ok(())
    }

    pub fn list_ai_events_since(
        &self,
        principal: &Principal,
        invocation_id: &str,
        since_seq: u64,
    ) -> Result<Vec<AiEvent>, WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        let mut stmt = conn
            .prepare(
                "SELECT seq, kind, text, committed FROM ai_events
                 WHERE tenant_id = ?1 AND principal_id = ?2 AND invocation_id = ?3 AND seq > ?4
                 ORDER BY seq ASC",
            )
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("prep ai ev: {e}")))?;
        let rows = stmt
            .query_map(
                params![
                    principal.tenant_id,
                    principal.principal_id,
                    invocation_id,
                    since_seq as i64
                ],
                |r| {
                    let seq: i64 = r.get(0)?;
                    let kind_s: String = r.get(1)?;
                    let text: String = r.get(2)?;
                    let committed: i64 = r.get(3)?;
                    Ok(AiEvent {
                        invocation_id: invocation_id.to_string(),
                        seq: seq as u64,
                        kind: str_to_ai_kind(&kind_s),
                        text,
                        committed: committed != 0,
                        simulated: true,
                        provider: "deterministic-phase0-fixture".to_string(),
                    })
                },
            )
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("query ai ev: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(
                r.map_err(|e| WspError::new(ErrorCode::InternalError, format!("ai ev row: {e}")))?,
            );
        }
        Ok(out)
    }

    pub fn cancel_ai_invocation(
        &self,
        principal: &Principal,
        invocation_id: &str,
    ) -> Result<Vec<AiEvent>, WspError> {
        let mut conn = self.conn.lock().expect("sqlite lock");
        let tx = conn
            .transaction()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("cancel tx: {e}")))?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT cancelled FROM ai_invocations WHERE tenant_id = ?1 AND principal_id = ?2 AND invocation_id = ?3",
                params![principal.tenant_id, principal.principal_id, invocation_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("chk cancel: {e}")))?;
        let existing_cancelled = exists.ok_or_else(|| {
            WspError::new(
                ErrorCode::Unauthorized,
                "invocation not found in caller scope",
            )
        })?;
        // Idempotent cancellation: if already cancelled, return existing CancelAccepted/Cancelled events.
        if existing_cancelled != 0 {
            let _ = tx.commit();
            drop(conn);
            let all = self.list_ai_events_since(principal, invocation_id, 0)?;
            let cancel_evs: Vec<AiEvent> = all
                .into_iter()
                .filter(|e| matches!(e.kind, AiEventKind::CancelAccepted | AiEventKind::Cancelled))
                .collect();
            return Ok(cancel_evs);
        }
        tx.execute(
            "UPDATE ai_invocations SET cancelled = 1 WHERE tenant_id = ?1 AND principal_id = ?2 AND invocation_id = ?3",
            params![principal.tenant_id, principal.principal_id, invocation_id],
        )
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("upd cancel: {e}")))?;

        let max_seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM ai_events WHERE tenant_id = ?1 AND principal_id = ?2 AND invocation_id = ?3",
                params![principal.tenant_id, principal.principal_id, invocation_id],
                |r| r.get(0),
            )
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("max seq: {e}")))?;

        let ev_accept = AiEvent {
            invocation_id: invocation_id.to_string(),
            seq: (max_seq + 1) as u64,
            kind: AiEventKind::CancelAccepted,
            text: "cancellation request accepted".to_string(),
            committed: false,
            simulated: true,
            provider: "deterministic-phase0-fixture".to_string(),
        };
        let ev_confirmed = AiEvent {
            invocation_id: invocation_id.to_string(),
            seq: (max_seq + 2) as u64,
            kind: AiEventKind::Cancelled,
            text: "invocation stopped (confirmed)".to_string(),
            committed: true,
            simulated: true,
            provider: "deterministic-phase0-fixture".to_string(),
        };

        for ev in [&ev_accept, &ev_confirmed] {
            tx.execute(
                "INSERT INTO ai_events (tenant_id, principal_id, invocation_id, seq, kind, text, committed)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    principal.tenant_id,
                    principal.principal_id,
                    invocation_id,
                    ev.seq as i64,
                    ai_kind_to_str(&ev.kind),
                    ev.text,
                    if ev.committed { 1 } else { 0 }
                ],
            )
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("ins cancel ev: {e}")))?;
        }
        tx.commit()
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("cancel commit: {e}")))?;
        Ok(vec![ev_accept, ev_confirmed])
    }

    pub fn expire_ai_retention(
        &self,
        principal: &Principal,
        invocation_id: &str,
    ) -> Result<(), WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        conn.execute(
            "UPDATE ai_invocations SET retention_expired = 1 WHERE tenant_id = ?1 AND principal_id = ?2 AND invocation_id = ?3",
            params![principal.tenant_id, principal.principal_id, invocation_id],
        )
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("expire ai: {e}")))?;
        conn.execute(
            "DELETE FROM ai_events WHERE tenant_id = ?1 AND principal_id = ?2 AND invocation_id = ?3",
            params![principal.tenant_id, principal.principal_id, invocation_id],
        )
        .map_err(|e| WspError::new(ErrorCode::InternalError, format!("del ai ev: {e}")))?;
        Ok(())
    }

    pub fn count_ai_invocations(&self) -> Result<u64, WspError> {
        let conn = self.conn.lock().expect("sqlite lock");
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM ai_invocations", [], |r| r.get(0))
            .map_err(|e| WspError::new(ErrorCode::InternalError, format!("count ai: {e}")))?;
        Ok(n as u64)
    }
}

fn status_to_str(s: ActionStatus) -> &'static str {
    match s {
        ActionStatus::Pending => "pending",
        ActionStatus::Executing => "executing",
        ActionStatus::Committed => "committed",
        ActionStatus::Failed => "failed",
        ActionStatus::Cancelled => "cancelled",
        ActionStatus::Unknown => "unknown",
        ActionStatus::Rejected => "rejected",
    }
}

fn parse_status(s: &str) -> ActionStatus {
    match s {
        "pending" => ActionStatus::Pending,
        "executing" => ActionStatus::Executing,
        "committed" => ActionStatus::Committed,
        "failed" => ActionStatus::Failed,
        "cancelled" => ActionStatus::Cancelled,
        "unknown" => ActionStatus::Unknown,
        "rejected" => ActionStatus::Rejected,
        _ => ActionStatus::Unknown,
    }
}

fn ai_kind_to_str(k: &AiEventKind) -> &'static str {
    match k {
        AiEventKind::TextDelta => "text_delta",
        AiEventKind::ToolCallPartial => "tool_call_partial",
        AiEventKind::ToolCallCommitted => "tool_call_committed",
        AiEventKind::CancelAccepted => "cancel_accepted",
        AiEventKind::Cancelled => "cancelled",
        AiEventKind::Done => "done",
    }
}

fn str_to_ai_kind(s: &str) -> AiEventKind {
    match s {
        "text_delta" => AiEventKind::TextDelta,
        "tool_call_partial" => AiEventKind::ToolCallPartial,
        "tool_call_committed" => AiEventKind::ToolCallCommitted,
        "cancel_accepted" => AiEventKind::CancelAccepted,
        "cancelled" => AiEventKind::Cancelled,
        _ => AiEventKind::Done,
    }
}
