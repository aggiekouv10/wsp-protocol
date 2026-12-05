use crate::contract::{ErrorCode, WspError};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Principal {
    pub principal_id: String,
    pub tenant_id: String,
}

type Invalidator = Arc<dyn Fn() + Send + Sync>;

struct AuthState {
    tokens: HashMap<String, Principal>,
    revoked: HashSet<String>,
    auth_epoch: u64,
    /// Per-principal send-queue invalidators invoked synchronously inside revoke().
    invalidators: HashMap<String, Vec<(u64, Invalidator)>>,
    next_inv_id: u64,
}

/// Deterministic two-tenant authorization fixture with serialized in-process revocation.
/// Authorization checks, send admission, action commits, and revocations share this lock
/// so once revocation commits, zero newly unauthorized private frames are admitted and
/// queued private output is invalidated immediately.
#[derive(Clone)]
pub struct AuthManager {
    inner: Arc<Mutex<AuthState>>,
}

impl AuthManager {
    pub fn new_phase0_fixture() -> Self {
        let mut tokens = HashMap::new();
        for i in 0..20 {
            let tenant_id = if i < 10 { "tenant-a" } else { "tenant-b" }.to_string();
            let principal_id = format!("client-{i:02}");
            let token = format!("tok-{tenant_id}-{principal_id}");
            tokens.insert(
                token,
                Principal {
                    principal_id,
                    tenant_id,
                },
            );
        }
        Self {
            inner: Arc::new(Mutex::new(AuthState {
                tokens,
                revoked: HashSet::new(),
                auth_epoch: 1,
                invalidators: HashMap::new(),
                next_inv_id: 1,
            })),
        }
    }

    pub fn token_for(client_idx: usize) -> String {
        let tenant = if client_idx < 10 {
            "tenant-a"
        } else {
            "tenant-b"
        };
        format!("tok-{tenant}-client-{client_idx:02}")
    }

    pub fn principal_for(client_idx: usize) -> Principal {
        let tenant_id = if client_idx < 10 {
            "tenant-a"
        } else {
            "tenant-b"
        }
        .to_string();
        Principal {
            principal_id: format!("client-{client_idx:02}"),
            tenant_id,
        }
    }

    pub fn authenticate(&self, token: &str) -> Result<(Principal, u64), WspError> {
        let state = self.inner.lock().expect("auth lock");
        let principal = state
            .tokens
            .get(token)
            .cloned()
            .ok_or_else(|| WspError::new(ErrorCode::Unauthorized, "invalid bearer token"))?;
        if state.revoked.contains(&principal.principal_id) {
            return Err(WspError::new(
                ErrorCode::Revoked,
                format!("principal {} is revoked", principal.principal_id),
            ));
        }
        Ok((principal, state.auth_epoch))
    }

    pub fn check_authorized(&self, principal: &Principal) -> Result<u64, WspError> {
        let state = self.inner.lock().expect("auth lock");
        if state.revoked.contains(&principal.principal_id) {
            return Err(WspError::new(
                ErrorCode::Revoked,
                format!("principal {} is revoked", principal.principal_id),
            ));
        }
        Ok(state.auth_epoch)
    }

    /// Execute a critical section (send admission or action commit) strictly serialized
    /// against revocation. Returns `Err(Revoked)` if revoked prior to admission/commit.
    pub fn with_serialized_auth<F, R>(&self, principal: &Principal, f: F) -> Result<R, WspError>
    where
        F: FnOnce(u64) -> Result<R, WspError>,
    {
        let state = self.inner.lock().expect("auth lock");
        if state.revoked.contains(&principal.principal_id) {
            return Err(WspError::new(
                ErrorCode::Revoked,
                format!("principal {} is revoked", principal.principal_id),
            ));
        }
        f(state.auth_epoch)
    }

    /// Register a queue invalidator for a principal's private subscription.
    pub fn register_invalidator(&self, principal_id: &str, cb: Invalidator) -> u64 {
        let mut state = self.inner.lock().expect("auth lock");
        let id = state.next_inv_id;
        state.next_inv_id += 1;
        if state.revoked.contains(principal_id) {
            cb();
        } else {
            state
                .invalidators
                .entry(principal_id.to_string())
                .or_default()
                .push((id, cb));
        }
        id
    }

    pub fn unregister_invalidator(&self, principal_id: &str, inv_id: u64) {
        let mut state = self.inner.lock().expect("auth lock");
        if let Some(list) = state.invalidators.get_mut(principal_id) {
            list.retain(|(id, _)| *id != inv_id);
        }
    }

    /// Atomically commit revocation for a principal:
    /// 1. Increments auth_epoch and marks principal revoked.
    /// 2. Synchronously invokes all registered queue invalidators while holding the lock,
    ///    purging any queued private frames not yet admitted to the transport.
    pub fn revoke(&self, principal_id: &str) -> u64 {
        let mut state = self.inner.lock().expect("auth lock");
        state.revoked.insert(principal_id.to_string());
        state.auth_epoch += 1;
        if let Some(cbs) = state.invalidators.remove(principal_id) {
            for (_, cb) in cbs {
                cb();
            }
        }
        state.auth_epoch
    }

    /// Re-enable a principal (for interactive demo resets; never restores old subscriptions).
    pub fn restore(&self, principal_id: &str) -> u64 {
        let mut state = self.inner.lock().expect("auth lock");
        state.revoked.remove(principal_id);
        state.auth_epoch += 1;
        state.auth_epoch
    }

    pub fn is_revoked(&self, principal_id: &str) -> bool {
        let state = self.inner.lock().expect("auth lock");
        state.revoked.contains(principal_id)
    }

    pub fn revoked_list(&self) -> Vec<String> {
        let state = self.inner.lock().expect("auth lock");
        let mut v: Vec<String> = state.revoked.iter().cloned().collect();
        v.sort();
        v
    }
}
