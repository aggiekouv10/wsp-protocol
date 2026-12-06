//! Ground-up, `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency
//! zero-trust security primitives for the WSP protocol.
//!
//! # Primitives
//! - [`ct_eq`] & [`ct_eq_fixed`]: Constant-time byte comparison with
//!   [`core::hint::black_box`] barrier to prevent timing side-channels.
//! - [`ZeroizingKey`], [`ZeroizingBytes`], & [`ZeroizingGuard`]: Secret material
//!   wrappers that overwrite memory with zeros on [`Drop`] (using an anti-DSE
//!   `black_box` barrier) and redact their [`core::fmt::Debug`] output as
//!   `"[REDACTED]"`.
//! - [`ReplayGuard`]: Strictly memory-bounded, expiry-evicting anti-replay JTI
//!   cache with a hard `max_entries` cap (O(1)-amortized lookup under `std`).
//! - [`ScopeGuard`]: Fail-closed capability scope verifier supporting exact and
//!   explicit segment-aligned prefix wildcards (`"*"`, `"quotes:*"`) while
//!   rejecting empty, malformed, and whitespace/control-character smuggled scopes.
//! - [`AuthPolicyGuard`]: Fail-closed algorithm pinning, lifetime/skew checking,
//!   and monotonic revocation-epoch enforcement.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BinaryHeap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt;
use core::hint::black_box;

#[cfg(not(feature = "std"))]
use alloc::collections::BTreeMap as Map;
#[cfg(feature = "std")]
use std::collections::HashMap as Map;

// ============================================================================
// 1. Constant-Time Equality
// ============================================================================

/// Compares two byte slices in constant time with respect to their contents
/// (when lengths are equal) using bitwise XOR/OR accumulation and
/// [`core::hint::black_box`] barriers to inhibit short-circuiting optimizations.
///
/// Returns `false` immediately if `a.len() != b.len()`.
#[inline(never)]
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= black_box(x ^ y);
    }
    black_box(diff) == 0
}

/// Constant-time equality for fixed-size byte arrays (e.g., 32-byte MAC tags
/// or SHA-256 digests).
#[inline(never)]
#[must_use]
pub fn ct_eq_fixed<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < N {
        diff |= black_box(a[i] ^ b[i]);
        i += 1;
    }
    black_box(diff) == 0
}

// ============================================================================
// 2. Zeroizing Secret Wrappers
// ============================================================================

/// Overwrites every byte in `buf` with `0u8` using [`core::hint::black_box`]
/// barriers to prevent dead-store elimination (DSE) in 100% safe Rust.
#[inline(never)]
pub fn zeroize_slice(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = black_box(0u8);
    }
    black_box(buf);
}

/// Scope guard that automatically zeroizes a borrowed mutable byte slice on
/// [`Drop`].
pub struct ZeroizingGuard<'a> {
    buf: &'a mut [u8],
}

impl<'a> ZeroizingGuard<'a> {
    /// Wraps `buf` so that its bytes are overwritten with zeros when this guard
    /// is dropped.
    #[inline]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf }
    }

    /// Returns a shared slice view of the guarded secret bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.buf
    }

    /// Returns a mutable slice view of the guarded secret bytes.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        self.buf
    }
}

impl fmt::Debug for ZeroizingGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for ZeroizingGuard<'_> {
    fn drop(&mut self) {
        zeroize_slice(self.buf);
    }
}

/// Fixed-size secret key material wrapper that automatically overwrites its
/// bytes with zeros on [`Drop`] and redacts its [`fmt::Debug`] representation
/// as `"[REDACTED]"`.
///
/// Intentionally does NOT implement `Copy` to prevent silent un-zeroized stack
/// duplicates. Equality comparisons use [`ct_eq_fixed`].
#[derive(Clone)]
pub struct ZeroizingKey<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> ZeroizingKey<N> {
    /// Wraps a fixed-size secret key array.
    #[inline]
    pub const fn new(bytes: [u8; N]) -> Self {
        Self { bytes }
    }

    /// Creates an all-zero key buffer (e.g., to be populated in place).
    #[inline]
    pub const fn zeroed() -> Self {
        Self { bytes: [0u8; N] }
    }

    /// Constructs a `ZeroizingKey<N>` from a byte slice if `slice.len() == N`.
    pub fn try_from_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() != N {
            return None;
        }
        let mut bytes = [0u8; N];
        bytes.copy_from_slice(slice);
        Some(Self { bytes })
    }

    /// Returns a reference to the underlying key bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.bytes
    }

    /// Returns a mutable reference to the underlying key bytes.
    #[inline]
    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        &mut self.bytes
    }

    /// Returns the key as a byte slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the key length in bytes (`N`).
    #[inline]
    pub const fn len(&self) -> usize {
        N
    }

    /// Returns `true` if `N == 0`.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        N == 0
    }

    /// Explicitly overwrites the key buffer with zeros immediately.
    #[inline]
    pub fn zeroize(&mut self) {
        zeroize_slice(&mut self.bytes);
    }
}

impl<const N: usize> AsRef<[u8]> for ZeroizingKey<N> {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl<const N: usize> From<[u8; N]> for ZeroizingKey<N> {
    #[inline]
    fn from(bytes: [u8; N]) -> Self {
        Self::new(bytes)
    }
}

impl<const N: usize> PartialEq for ZeroizingKey<N> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq_fixed(&self.bytes, &other.bytes)
    }
}

impl<const N: usize> Eq for ZeroizingKey<N> {}

impl<const N: usize> fmt::Debug for ZeroizingKey<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<const N: usize> Drop for ZeroizingKey<N> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Variable-length secret byte buffer (tokens, derived secrets, serialized
/// private keys) that overwrites both active bytes and spare capacity with
/// zeros on [`Drop`] and redacts its [`fmt::Debug`] output as `"[REDACTED]"`.
///
/// Equality comparisons use [`ct_eq`].
#[derive(Clone)]
pub struct ZeroizingBytes {
    bytes: Vec<u8>,
}

impl ZeroizingBytes {
    /// Takes ownership of a `Vec<u8>` containing secret material.
    #[inline]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Copies a byte slice into a zeroizing heap buffer.
    #[inline]
    pub fn from_slice(slice: &[u8]) -> Self {
        Self {
            bytes: slice.to_vec(),
        }
    }

    /// Returns a slice of the secret bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns a mutable slice of the secret bytes.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Returns the number of secret bytes stored.
    #[inline]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if no secret bytes are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Returns the allocated capacity of the backing buffer.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Truncates the logical length while immediately zeroizing the discarded
    /// tail bytes so secret residue never lingers in spare capacity.
    pub fn truncate_and_zeroize(&mut self, new_len: usize) {
        if new_len < self.bytes.len() {
            zeroize_slice(&mut self.bytes[new_len..]);
            self.bytes.truncate(new_len);
        }
    }

    /// Overwrites all active bytes AND spare capacity up to `capacity()` with
    /// zeros using an anti-DSE `black_box` barrier, then clears the length.
    #[inline]
    pub fn zeroize(&mut self) {
        let cap = self.bytes.capacity();
        if cap > 0 {
            self.bytes.resize(cap, 0u8);
            zeroize_slice(&mut self.bytes);
            self.bytes.clear();
        }
    }
}

impl AsRef<[u8]> for ZeroizingBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<Vec<u8>> for ZeroizingBytes {
    #[inline]
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(bytes)
    }
}

impl From<&[u8]> for ZeroizingBytes {
    #[inline]
    fn from(slice: &[u8]) -> Self {
        Self::from_slice(slice)
    }
}

impl PartialEq for ZeroizingBytes {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for ZeroizingBytes {}

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

// ============================================================================
// 3. ReplayGuard — Bounded Anti-Replay JTI Cache
// ============================================================================

/// Default maximum byte length permitted for a JTI string (256 bytes).
pub const DEFAULT_MAX_JTI_LEN: usize = 256;

/// Errors returned by [`ReplayGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    /// JTI was empty or contained disallowed control/whitespace characters.
    InvalidJti,
    /// JTI exceeded the configured maximum byte length.
    JtiTooLong { len: usize, max_len: usize },
    /// Token expiration timestamp is at or before the current clock time.
    AlreadyExpired { expires_at_ms: u64, now_ms: u64 },
    /// JTI has already been consumed and has not yet expired.
    ReplayDetected,
    /// Active non-expired JTI cache reached its hard `max_entries` cap;
    /// failing closed prevents both memory exhaustion DoS and forced eviction
    /// of unexpired JTIs.
    CapacityExceeded { max_entries: usize },
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReplayError::InvalidJti => f.write_str("invalid or empty JTI"),
            ReplayError::JtiTooLong { len, max_len } => {
                write!(f, "JTI length {len} exceeds maximum {max_len}")
            }
            ReplayError::AlreadyExpired {
                expires_at_ms,
                now_ms,
            } => write!(
                f,
                "token already expired (expires_at_ms={expires_at_ms} <= now_ms={now_ms})"
            ),
            ReplayError::ReplayDetected => f.write_str("token JTI replay detected"),
            ReplayError::CapacityExceeded { max_entries } => {
                write!(
                    f,
                    "replay guard capacity exceeded (max_entries={max_entries})"
                )
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ReplayError {}

/// Strictly memory-bounded anti-replay JTI (JWT/capability token ID) cache.
///
/// - Evicts expired `(jti, expires_at_ms)` entries before every duplicate and
///   capacity check using a min-heap ordered by `expires_at_ms`.
/// - Enforces a hard `max_entries` cap AND per-JTI byte limit (`max_jti_len`).
/// - **Fail-closed under flooding**: never evicts unexpired JTIs to make room
///   for new arrivals, preventing an attacker from flushing victim JTIs out of
///   the cache to enable replay attacks.
#[derive(Debug, Clone)]
pub struct ReplayGuard {
    entries: Map<String, u64>,
    expiry_heap: BinaryHeap<Reverse<(u64, String)>>,
    max_entries: usize,
    max_jti_len: usize,
    total_evicted: u64,
    total_rejected_replays: u64,
}

impl ReplayGuard {
    /// Creates a new [`ReplayGuard`] with a hard `max_entries` cap and default
    /// `max_jti_len` of [`DEFAULT_MAX_JTI_LEN`] bytes.
    pub fn new(max_entries: usize) -> Self {
        Self::with_max_jti_len(max_entries, DEFAULT_MAX_JTI_LEN)
    }

    /// Creates a new [`ReplayGuard`] with explicit `max_entries` and
    /// `max_jti_len` bounds.
    pub fn with_max_jti_len(max_entries: usize, max_jti_len: usize) -> Self {
        Self {
            entries: Map::new(),
            expiry_heap: BinaryHeap::new(),
            max_entries,
            max_jti_len,
            total_evicted: 0,
            total_rejected_replays: 0,
        }
    }

    /// Evicts all cached JTIs with `expires_at_ms <= now_ms`.
    /// Returns the number of expired entries removed.
    pub fn evict_expired(&mut self, now_ms: u64) -> usize {
        let mut evicted = 0usize;
        while let Some(Reverse((exp, _))) = self.expiry_heap.peek() {
            if *exp > now_ms {
                break;
            }
            if let Some(Reverse((exp_popped, jti))) = self.expiry_heap.pop() {
                if self.entries.get(&jti) == Some(&exp_popped) {
                    self.entries.remove(&jti);
                    evicted += 1;
                }
            }
        }
        self.total_evicted = self.total_evicted.saturating_add(evicted as u64);
        evicted
    }

    /// Validates `jti` and records `(jti, expires_at_ms)` if not previously
    /// seen.
    ///
    /// Order of checks (all fail-closed):
    /// 1. Rejects empty, whitespace/control-smuggled, or oversized JTIs.
    /// 2. Evicts all expired entries (`expires_at_ms <= now_ms`).
    /// 3. Rejects already-expired tokens (`expires_at_ms <= now_ms`).
    /// 4. Rejects duplicate active JTIs with [`ReplayError::ReplayDetected`].
    /// 5. Enforces `self.len() < self.max_entries` (fails closed with
    ///    [`ReplayError::CapacityExceeded`]).
    pub fn check_and_insert(
        &mut self,
        jti: &str,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<(), ReplayError> {
        if jti.is_empty()
            || jti
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
        {
            return Err(ReplayError::InvalidJti);
        }
        if jti.len() > self.max_jti_len {
            return Err(ReplayError::JtiTooLong {
                len: jti.len(),
                max_len: self.max_jti_len,
            });
        }

        self.evict_expired(now_ms);

        if expires_at_ms <= now_ms {
            return Err(ReplayError::AlreadyExpired {
                expires_at_ms,
                now_ms,
            });
        }

        if self.entries.contains_key(jti) {
            self.total_rejected_replays = self.total_rejected_replays.saturating_add(1);
            return Err(ReplayError::ReplayDetected);
        }

        if self.entries.len() >= self.max_entries {
            return Err(ReplayError::CapacityExceeded {
                max_entries: self.max_entries,
            });
        }

        let owned = jti.to_owned();
        self.entries.insert(owned.clone(), expires_at_ms);
        self.expiry_heap.push(Reverse((expires_at_ms, owned)));
        Ok(())
    }

    /// Returns `true` if `jti` is currently recorded and unexpired at `now_ms`.
    #[must_use]
    pub fn contains_active(&self, jti: &str, now_ms: u64) -> bool {
        self.entries
            .get(jti)
            .map(|&exp| exp > now_ms)
            .unwrap_or(false)
    }

    /// Returns the number of currently tracked entries in the cache.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no JTIs are currently tracked.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the configured hard maximum number of entries.
    #[inline]
    #[must_use]
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Returns the cumulative count of expired entries evicted.
    #[inline]
    #[must_use]
    pub fn total_evicted(&self) -> u64 {
        self.total_evicted
    }

    /// Returns the cumulative count of replay attempts rejected.
    #[inline]
    #[must_use]
    pub fn total_rejected_replays(&self) -> u64 {
        self.total_rejected_replays
    }

    /// Clears all entries from the cache.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.expiry_heap.clear();
    }
}

// ============================================================================
// 4. ScopeGuard — Fail-Closed Capability Scope Verifier
// ============================================================================

/// Maximum byte length allowed for a single capability scope string.
pub const MAX_SCOPE_LEN: usize = 128;

/// Errors returned by [`ScopeGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    /// Scope was empty, oversized, contained whitespace/control characters,
    /// empty colon segments, path traversal (`..`), or illegal wildcard syntax.
    MalformedScope(String),
    /// A required scope contained a wildcard (`*`); endpoints must require
    /// concrete capabilities.
    WildcardRequiredScope(String),
    /// None of the granted scopes authorize the required capability.
    InsufficientScope { required: String },
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScopeError::MalformedScope(s) => write!(f, "malformed capability scope: {s:?}"),
            ScopeError::WildcardRequiredScope(s) => {
                write!(f, "required scope must be concrete, not wildcard: {s:?}")
            }
            ScopeError::InsufficientScope { required } => {
                write!(f, "insufficient capability scope for {required:?}")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ScopeError {}

/// Validates a single non-wildcard scope segment.
/// Allowed characters: ASCII `[a-zA-Z0-9._-]`, non-empty, cannot be `"."` or
/// contain `".."`.
fn is_valid_segment(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg.contains("..") {
        return false;
    }
    seg.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// Validates a scope string with fail-closed grammar rules.
///
/// - Rejects empty strings, lengths > [`MAX_SCOPE_LEN`], any whitespace
///   (ASCII or Unicode), NUL/control characters, empty segments (`":"`,
///   `":read"`, `"quotes:"`, `"quotes::read"`), and partial wildcards
///   (`"quotes:re*d"`, `"*:read"`, `"quotes:*:read"`).
/// - When `allow_wildcard == true`, permits either exact `"*"` or a final
///   `":*"` segment (e.g. `"quotes:*"`, `"quotes:us:*"`).
/// - When `allow_wildcard == false`, forbids `'*'` entirely.
fn validate_scope(scope: &str, allow_wildcard: bool) -> Result<(), ScopeError> {
    if scope.is_empty() || scope.len() > MAX_SCOPE_LEN {
        return Err(ScopeError::MalformedScope(scope.to_owned()));
    }
    if scope
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
    {
        return Err(ScopeError::MalformedScope(scope.to_owned()));
    }

    if scope == "*" {
        return if allow_wildcard {
            Ok(())
        } else {
            Err(ScopeError::WildcardRequiredScope(scope.to_owned()))
        };
    }

    let segments: Vec<&str> = scope.split(':').collect();
    let last_idx = segments.len() - 1;
    for (idx, seg) in segments.iter().enumerate() {
        if *seg == "*" {
            if !allow_wildcard {
                return Err(ScopeError::WildcardRequiredScope(scope.to_owned()));
            }
            // Wildcard segment is ONLY valid as the terminal segment.
            if idx != last_idx {
                return Err(ScopeError::MalformedScope(scope.to_owned()));
            }
        } else if seg.contains('*') || !is_valid_segment(seg) {
            return Err(ScopeError::MalformedScope(scope.to_owned()));
        }
    }

    Ok(())
}

/// Fail-closed capability scope verifier supporting exact scopes
/// (`"quotes:read"`) and explicit segment-aligned prefix wildcards (`"*"`,
/// `"quotes:*"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeGuard {
    granted: Vec<String>,
}

impl ScopeGuard {
    /// Constructs a [`ScopeGuard`] from an iterator of granted scope strings.
    ///
    /// Fails closed with [`ScopeError::MalformedScope`] if ANY granted scope
    /// is empty, malformed, or contains whitespace/control smuggling.
    pub fn try_new<I, S>(granted_scopes: I) -> Result<Self, ScopeError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut granted = Vec::new();
        for scope in granted_scopes {
            let s = scope.as_ref();
            validate_scope(s, true)?;
            granted.push(s.to_owned());
        }
        Ok(Self { granted })
    }

    /// Returns `true` if `scope` is syntactically valid as a granted scope
    /// (wildcards permitted as `"*"` or terminal `":*"`).
    #[must_use]
    pub fn is_valid_granted_scope(scope: &str) -> bool {
        validate_scope(scope, true).is_ok()
    }

    /// Returns `true` if `scope` is syntactically valid as a concrete required
    /// scope (wildcards forbidden).
    #[must_use]
    pub fn is_valid_required_scope(scope: &str) -> bool {
        validate_scope(scope, false).is_ok()
    }

    /// Stateless check of whether a single `granted` scope authorizes a
    /// concrete `required` scope. Validates both inputs fail-closed.
    pub fn matches_single(granted: &str, required: &str) -> Result<bool, ScopeError> {
        validate_scope(granted, true)?;
        validate_scope(required, false)?;
        Ok(Self::matches_validated(granted, required))
    }

    /// Internal matcher assuming both `granted` and `required` have already
    /// passed [`validate_scope`].
    fn matches_validated(granted: &str, required: &str) -> bool {
        if granted == "*" {
            return true;
        }
        if granted == required {
            return true;
        }
        if let Some(prefix_with_colon) = granted.strip_suffix('*') {
            // Because `validate_scope` guarantees `*` is only standalone or
            // preceded by `:`, `prefix_with_colon` always ends with `':'`.
            // Checking `starts_with(prefix_with_colon)` ensures segment-aligned
            // prefix matching: `"quotes:*"` matches `"quotes:read"` and
            // `"quotes:us:read"`, but NOT `"quotes"` or `"quotes_admin:read"`.
            return required.starts_with(prefix_with_colon)
                && required.len() > prefix_with_colon.len();
        }
        false
    }

    /// Verifies that the guard holds authorization for the concrete `required`
    /// scope. Fails closed on malformed/wildcard required scopes or missing
    /// capability.
    pub fn require(&self, required: &str) -> Result<(), ScopeError> {
        validate_scope(required, false)?;
        if self
            .granted
            .iter()
            .any(|g| Self::matches_validated(g, required))
        {
            Ok(())
        } else {
            Err(ScopeError::InsufficientScope {
                required: required.to_owned(),
            })
        }
    }

    /// Verifies that ALL concrete scopes in `required_scopes` are authorized.
    pub fn require_all<I, S>(&self, required_scopes: I) -> Result<(), ScopeError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for scope in required_scopes {
            self.require(scope.as_ref())?;
        }
        Ok(())
    }

    /// Returns the validated granted scopes.
    #[inline]
    pub fn granted_scopes(&self) -> &[String] {
        &self.granted
    }
}

// ============================================================================
// 5. AuthPolicyGuard — Fail-Closed Algorithm Pinning & Revocation Epoch Guard
// ============================================================================

/// Standard WSP HMAC-SHA256 algorithm identifier.
pub const ALG_HS256: &str = "HS256";
/// Standard WSP Ed25519 signature algorithm identifier.
pub const ALG_EDDSA: &str = "EdDSA";
/// NIST FIPS 204 ML-DSA-65 post-quantum algorithm identifier.
pub const ALG_ML_DSA_65: &str = "ML-DSA-65";
/// Hybrid Ed25519 + ML-DSA-65 defense-in-depth algorithm identifier.
pub const ALG_HYBRID_ED_ML_DSA_65: &str = "Hybrid-Ed25519-ML-DSA-65";

/// Errors returned by [`AuthPolicyGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthPolicyError {
    /// Policy was constructed with an empty algorithm allowlist.
    EmptyAllowlist,
    /// Algorithm `"none"` (any casing), empty string, or whitespace/control
    /// smuggled algorithm identifier is unconditionally forbidden.
    NoneAlgorithmForbidden,
    /// Presented algorithm is not in the pinned allowlist (downgrade rejected).
    AlgorithmNotPinned { presented: String },
    /// Token epoch is strictly older than the current revocation epoch.
    RevokedEpoch {
        token_epoch: u64,
        current_epoch: u64,
    },
    /// Attempted to roll the guard's revocation epoch backwards.
    EpochRollback {
        requested_epoch: u64,
        current_epoch: u64,
    },
    /// Token has an inverted or zero lifetime (`expires_at_ms <= issued_at_ms`).
    InvalidLifetime {
        issued_at_ms: u64,
        expires_at_ms: u64,
    },
    /// Token lifetime exceeds the policy's configured `max_ttl_ms`.
    TtlExceeded { ttl_ms: u64, max_ttl_ms: u64 },
    /// Token `issued_at_ms` is further in the future than `max_clock_skew_ms`.
    FutureSkewed {
        issued_at_ms: u64,
        now_ms: u64,
        max_clock_skew_ms: u64,
    },
    /// Token `not_before_ms` is further in the future than `max_clock_skew_ms`.
    NotYetValid {
        not_before_ms: u64,
        now_ms: u64,
        max_clock_skew_ms: u64,
    },
    /// Token is expired (`now_ms >= expires_at_ms`).
    Expired { expires_at_ms: u64, now_ms: u64 },
}

impl fmt::Display for AuthPolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthPolicyError::EmptyAllowlist => {
                f.write_str("auth policy must pin at least one algorithm")
            }
            AuthPolicyError::NoneAlgorithmForbidden => {
                f.write_str("algorithm \"none\" or malformed algorithm is forbidden")
            }
            AuthPolicyError::AlgorithmNotPinned { presented } => {
                write!(f, "algorithm {presented:?} is not in pinned allowlist")
            }
            AuthPolicyError::RevokedEpoch {
                token_epoch,
                current_epoch,
            } => write!(
                f,
                "token epoch {token_epoch} is revoked (current_auth_epoch={current_epoch})"
            ),
            AuthPolicyError::EpochRollback {
                requested_epoch,
                current_epoch,
            } => write!(
                f,
                "cannot roll back auth epoch from {current_epoch} to {requested_epoch}"
            ),
            AuthPolicyError::InvalidLifetime {
                issued_at_ms,
                expires_at_ms,
            } => write!(
                f,
                "invalid token lifetime (issued_at_ms={issued_at_ms}, expires_at_ms={expires_at_ms})"
            ),
            AuthPolicyError::TtlExceeded { ttl_ms, max_ttl_ms } => {
                write!(f, "token TTL {ttl_ms}ms exceeds policy max {max_ttl_ms}ms")
            }
            AuthPolicyError::FutureSkewed {
                issued_at_ms,
                now_ms,
                max_clock_skew_ms,
            } => write!(
                f,
                "token issued_at_ms={issued_at_ms} exceeds future skew limit (now={now_ms}, skew={max_clock_skew_ms})"
            ),
            AuthPolicyError::NotYetValid {
                not_before_ms,
                now_ms,
                max_clock_skew_ms,
            } => write!(
                f,
                "token not_before_ms={not_before_ms} not yet valid (now={now_ms}, skew={max_clock_skew_ms})"
            ),
            AuthPolicyError::Expired {
                expires_at_ms,
                now_ms,
            } => write!(
                f,
                "token expired (expires_at_ms={expires_at_ms} <= now_ms={now_ms})"
            ),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for AuthPolicyError {}

/// Token metadata validated by [`AuthPolicyGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenMetadata<'a> {
    /// Declared cryptographic signature/MAC algorithm (e.g., `"EdDSA"`).
    pub algorithm: &'a str,
    /// Token issuance timestamp in Unix milliseconds (`iat`).
    pub issued_at_ms: u64,
    /// Token expiration timestamp in Unix milliseconds (`exp`).
    pub expires_at_ms: u64,
    /// Optional earliest validity timestamp in Unix milliseconds (`nbf`).
    pub not_before_ms: Option<u64>,
    /// Revocation epoch embedded in the token.
    pub token_epoch: u64,
}

fn validate_alg_name(alg: &str) -> Result<(), AuthPolicyError> {
    if alg.is_empty()
        || alg
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
    {
        return Err(AuthPolicyError::NoneAlgorithmForbidden);
    }
    if alg.eq_ignore_ascii_case("none") {
        return Err(AuthPolicyError::NoneAlgorithmForbidden);
    }
    Ok(())
}

/// Fail-closed algorithm pinning, lifetime/skew, and revocation epoch guard.
///
/// Guarantees:
/// - Rejects `"none"` (case-insensitively) and whitespace/control-smuggled
///   algorithm headers at BOTH construction time and validation time.
/// - Rejects any algorithm not explicitly pinned in `pinned_algorithms`
///   (eliminates algorithm-downgrade / key-confusion attacks).
/// - Strictly rejects expired tokens (`now_ms >= expires_at_ms`), inverted
///   lifetimes, and future-skewed `iat`/`nbf` timestamps.
/// - Rejects any token with `token_epoch < current_auth_epoch` and prevents
///   monotonic epoch rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPolicyGuard {
    pinned_algorithms: Vec<String>,
    current_auth_epoch: u64,
    max_clock_skew_ms: u64,
    max_ttl_ms: Option<u64>,
}

impl AuthPolicyGuard {
    /// Creates a new [`AuthPolicyGuard`] with an explicit pinned algorithm
    /// allowlist, initial `current_auth_epoch`, and `max_clock_skew_ms`.
    ///
    /// Fails closed if the allowlist is empty or contains `"none"` / malformed
    /// algorithm identifiers.
    pub fn new<I, S>(
        pinned_algorithms: I,
        current_auth_epoch: u64,
        max_clock_skew_ms: u64,
    ) -> Result<Self, AuthPolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut pinned = Vec::new();
        for alg in pinned_algorithms {
            let s = alg.as_ref();
            validate_alg_name(s)?;
            if !pinned.iter().any(|existing: &String| existing == s) {
                pinned.push(s.to_owned());
            }
        }
        if pinned.is_empty() {
            return Err(AuthPolicyError::EmptyAllowlist);
        }
        Ok(Self {
            pinned_algorithms: pinned,
            current_auth_epoch,
            max_clock_skew_ms,
            max_ttl_ms: None,
        })
    }

    /// Configures an optional upper bound on accepted token TTL
    /// (`expires_at_ms - issued_at_ms <= max_ttl_ms`).
    #[must_use]
    pub fn with_max_ttl_ms(mut self, max_ttl_ms: u64) -> Self {
        self.max_ttl_ms = Some(max_ttl_ms);
        self
    }

    /// Returns the currently pinned algorithm allowlist.
    #[inline]
    pub fn pinned_algorithms(&self) -> &[String] {
        &self.pinned_algorithms
    }

    /// Returns the current minimum accepted revocation epoch.
    #[inline]
    #[must_use]
    pub fn current_auth_epoch(&self) -> u64 {
        self.current_auth_epoch
    }

    /// Monotonically advances `current_auth_epoch`, immediately revoking all
    /// tokens from earlier epochs. Rejects attempts to move backwards.
    pub fn advance_epoch(&mut self, new_epoch: u64) -> Result<(), AuthPolicyError> {
        if new_epoch < self.current_auth_epoch {
            return Err(AuthPolicyError::EpochRollback {
                requested_epoch: new_epoch,
                current_epoch: self.current_auth_epoch,
            });
        }
        self.current_auth_epoch = new_epoch;
        Ok(())
    }

    /// Validates token metadata against all pinned security invariants.
    pub fn validate(&self, meta: &TokenMetadata<'_>, now_ms: u64) -> Result<(), AuthPolicyError> {
        // 1. Unconditionally reject `"none"`, empty, or whitespace-smuggled alg.
        validate_alg_name(meta.algorithm)?;

        // 2. Algorithm pinning check (exact constant-time byte match).
        let is_pinned = self
            .pinned_algorithms
            .iter()
            .any(|allowed| ct_eq(allowed.as_bytes(), meta.algorithm.as_bytes()));
        if !is_pinned {
            return Err(AuthPolicyError::AlgorithmNotPinned {
                presented: meta.algorithm.to_owned(),
            });
        }

        // 3. Revocation epoch check.
        if meta.token_epoch < self.current_auth_epoch {
            return Err(AuthPolicyError::RevokedEpoch {
                token_epoch: meta.token_epoch,
                current_epoch: self.current_auth_epoch,
            });
        }

        // 4. Lifetime sanity & optional max TTL check.
        if meta.expires_at_ms <= meta.issued_at_ms {
            return Err(AuthPolicyError::InvalidLifetime {
                issued_at_ms: meta.issued_at_ms,
                expires_at_ms: meta.expires_at_ms,
            });
        }
        if let Some(max_ttl_ms) = self.max_ttl_ms {
            let ttl_ms = meta.expires_at_ms - meta.issued_at_ms;
            if ttl_ms > max_ttl_ms {
                return Err(AuthPolicyError::TtlExceeded { ttl_ms, max_ttl_ms });
            }
        }

        // 5. Future-skew checks (`iat` and optional `nbf`).
        let max_future = now_ms.saturating_add(self.max_clock_skew_ms);
        if meta.issued_at_ms > max_future {
            return Err(AuthPolicyError::FutureSkewed {
                issued_at_ms: meta.issued_at_ms,
                now_ms,
                max_clock_skew_ms: self.max_clock_skew_ms,
            });
        }
        if let Some(nbf) = meta.not_before_ms {
            if nbf > max_future {
                return Err(AuthPolicyError::NotYetValid {
                    not_before_ms: nbf,
                    now_ms,
                    max_clock_skew_ms: self.max_clock_skew_ms,
                });
            }
        }

        // 6. Strict expiry check (zero grace period past `expires_at_ms`).
        if now_ms >= meta.expires_at_ms {
            return Err(AuthPolicyError::Expired {
                expires_at_ms: meta.expires_at_ms,
                now_ms,
            });
        }

        Ok(())
    }
}

// ============================================================================
// 6. KmsEpochPolicy — Bounded Multi-Key Rolling Epoch & Grace Window Policy
// ============================================================================

/// Maximum number of retired key IDs retained in `KmsEpochPolicy` history to
/// preserve duplicate-`kid` rejection within strictly bounded `#![no_std]` RAM.
const MAX_RETIRED_KMS_KIDS: usize = 16_384;

/// Lifecycle status of a key tracked by [`KmsEpochPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmsKeyStatus {
    /// Currently active sealing & opening key.
    Active,
    /// Prior key retired from sealing, still accepted for opening within its grace window.
    AcceptedForOpen,
    /// Grace window elapsed (`now_ms >= expires_at_ms`).
    Expired,
    /// Explicitly revoked via `revoke_before_epoch` or `epoch < min_accepted_epoch`.
    Revoked,
}

/// Metadata record for a single KMS key version tracked by [`KmsEpochPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmsKeyRecord {
    pub kid: u32,
    pub epoch: u64,
    pub activated_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub revoked: bool,
}

impl KmsKeyRecord {
    /// Evaluates this record's effective [`KmsKeyStatus`] at `now_ms`.
    #[must_use]
    pub fn status(
        &self,
        active_kid: Option<u32>,
        min_accepted_epoch: u64,
        now_ms: u64,
    ) -> KmsKeyStatus {
        if self.revoked || self.epoch < min_accepted_epoch {
            return KmsKeyStatus::Revoked;
        }
        if active_kid == Some(self.kid) {
            return KmsKeyStatus::Active;
        }
        if let Some(exp) = self.expires_at_ms {
            if now_ms >= exp {
                return KmsKeyStatus::Expired;
            }
        }
        KmsKeyStatus::AcceptedForOpen
    }
}

/// Errors returned by [`KmsEpochPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KmsError {
    /// Attempted to register or rotate to a key whose epoch is not strictly greater
    /// than the current epoch (or falls below `min_accepted_epoch`).
    EpochRollback {
        requested_epoch: u64,
        current_epoch: u64,
    },
    /// Attempted to register or rotate with a `kid` already active or previously retired.
    DuplicateKeyId { kid: u32 },
    /// Active key ring reached `max_active_keys` while all non-active grace keys
    /// remain unexpired; failing closed prevents silent grace-key eviction.
    CapacityExceeded { max_active_keys: usize },
    /// Key ID is unknown to the policy.
    UnknownKeyId { kid: u32 },
    /// Key was explicitly revoked.
    KeyRevoked {
        kid: u32,
        epoch: u64,
        min_epoch: u64,
    },
    /// Key grace window has expired.
    KeyExpired {
        kid: u32,
        expires_at_ms: u64,
        now_ms: u64,
    },
    /// No active non-revoked sealing key is currently available.
    NoActiveKey,
}

impl fmt::Display for KmsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KmsError::EpochRollback {
                requested_epoch,
                current_epoch,
            } => write!(
                f,
                "KMS epoch rollback rejected (requested={requested_epoch}, current={current_epoch})"
            ),
            KmsError::DuplicateKeyId { kid } => {
                write!(f, "duplicate or retired KMS key id: {kid}")
            }
            KmsError::CapacityExceeded { max_active_keys } => {
                write!(
                    f,
                    "KMS key ring capacity exceeded (max_active_keys={max_active_keys})"
                )
            }
            KmsError::UnknownKeyId { kid } => write!(f, "unknown KMS key id: {kid}"),
            KmsError::KeyRevoked {
                kid,
                epoch,
                min_epoch,
            } => write!(
                f,
                "KMS key id {kid} (epoch={epoch}) revoked (min_accepted_epoch={min_epoch})"
            ),
            KmsError::KeyExpired {
                kid,
                expires_at_ms,
                now_ms,
            } => write!(
                f,
                "KMS key id {kid} grace window expired (expires_at_ms={expires_at_ms} <= now_ms={now_ms})"
            ),
            KmsError::NoActiveKey => f.write_str("no active KMS sealing key available"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for KmsError {}

/// Single-source-of-truth bounded KMS key-epoch & grace-window policy (`#![no_std]`).
///
/// Guarantees:
/// - Tracks `(kid, epoch, activated_ms, expires_at_ms, revoked)` in memory strictly
///   bounded by `max_active_keys` (with `max_active_keys >= 1`).
/// - Enforces strictly monotonic epochs (`new_epoch > current_epoch`) and rejects
///   duplicate or previously retired `kid`s to prevent AEAD key/nonce confusion.
/// - Allows bounded overlap grace windows where prior keys remain `AcceptedForOpen`
///   until `now_ms >= expires_at_ms` or `epoch < min_accepted_epoch`.
/// - Fails closed on capacity exhaustion when all grace keys are unexpired, and
///   immediately marks prior keys `Revoked` on `revoke_before_epoch(min_epoch)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmsEpochPolicy {
    max_active_keys: usize,
    default_grace_ms: u64,
    initial_epoch: Option<u64>,
    active_kid: Option<u32>,
    current_epoch: u64,
    min_accepted_epoch: u64,
    records: Vec<KmsKeyRecord>,
    /// Bounded history of retired/revoked `kid -> (epoch, revoked)` for duplicate-kid
    /// and status checks.
    retired_kids: BTreeMap<u32, (u64, bool)>,
    retired_order: VecDeque<u32>,
}

impl KmsEpochPolicy {
    /// Creates a new [`KmsEpochPolicy`] bounded to `max_active_keys.max(1)` keys
    /// and a `default_grace_ms` overlap window.
    #[must_use]
    pub fn new(max_active_keys: usize, default_grace_ms: u64) -> Self {
        Self {
            max_active_keys: max_active_keys.max(1),
            default_grace_ms,
            initial_epoch: None,
            active_kid: None,
            current_epoch: 0,
            min_accepted_epoch: 0,
            records: Vec::new(),
            retired_kids: BTreeMap::new(),
            retired_order: VecDeque::new(),
        }
    }

    /// Returns the configured maximum number of simultaneously tracked keys (`>= 1`).
    #[inline]
    #[must_use]
    pub const fn max_active_keys(&self) -> usize {
        self.max_active_keys
    }

    /// Returns the default overlap grace window in milliseconds.
    #[inline]
    #[must_use]
    pub const fn default_grace_ms(&self) -> u64 {
        self.default_grace_ms
    }

    /// Returns the currently active sealing `kid`, if any.
    #[inline]
    #[must_use]
    pub const fn active_kid(&self) -> Option<u32> {
        self.active_kid
    }

    /// Returns the highest activated key epoch (`0` if no key has been activated yet).
    #[inline]
    #[must_use]
    pub const fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// Returns the minimum accepted key epoch (monotonically advanced by revocation).
    #[inline]
    #[must_use]
    pub const fn min_accepted_epoch(&self) -> u64 {
        self.min_accepted_epoch
    }

    /// Returns the first epoch activated on this policy, if any.
    #[inline]
    #[must_use]
    pub const fn initial_epoch(&self) -> Option<u64> {
        self.initial_epoch
    }

    /// Returns `true` once `min_accepted_epoch` has advanced past `initial_epoch`,
    /// signaling that legacy un-versioned tokens (`WIT1`) MUST be disabled to
    /// prevent revoked-key downgrade attacks.
    #[inline]
    #[must_use]
    pub fn should_disable_legacy_wit1(&self) -> bool {
        self.initial_epoch
            .is_some_and(|init| self.min_accepted_epoch > init)
    }

    /// Returns a slice of currently retained [`KmsKeyRecord`] entries.
    #[inline]
    #[must_use]
    pub fn records(&self) -> &[KmsKeyRecord] {
        &self.records
    }

    /// Records a retired `kid` in bounded memory.
    fn record_retired(&mut self, kid: u32, epoch: u64, revoked: bool) {
        if let Some(entry) = self.retired_kids.get_mut(&kid) {
            entry.1 |= revoked;
            return;
        }
        self.retired_kids.insert(kid, (epoch, revoked));
        self.retired_order.push_back(kid);
        while self.retired_order.len() > MAX_RETIRED_KMS_KIDS {
            if let Some(oldest) = self.retired_order.pop_front() {
                self.retired_kids.remove(&oldest);
            } else {
                break;
            }
        }
    }

    /// Activates the initial key `(kid, epoch)` on an empty policy.
    pub fn activate_initial(
        &mut self,
        kid: u32,
        epoch: u64,
        now_ms: u64,
    ) -> Result<(), KmsError> {
        self.rotate(kid, epoch, Some(self.default_grace_ms), now_ms)
            .map(|_| ())
    }

    /// Rotates to `(new_kid, new_epoch)` at `now_ms`, placing the prior active key
    /// into a grace window of `grace_window_ms.unwrap_or(self.default_grace_ms)`.
    ///
    /// Returns the list of `kid`s evicted during rotation (expired/revoked or
    /// zero-grace prior active key) so the caller can immediately zeroize their
    /// secret material.
    pub fn rotate(
        &mut self,
        new_kid: u32,
        new_epoch: u64,
        grace_window_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<Vec<u32>, KmsError> {
        // 1. Fail-closed `kid` uniqueness check across active, grace, and retired keys.
        if self.records.iter().any(|r| r.kid == new_kid)
            || self.retired_kids.contains_key(&new_kid)
        {
            return Err(KmsError::DuplicateKeyId { kid: new_kid });
        }

        // 2. Monotonic epoch enforcement (and >= min_accepted_epoch).
        if (self.initial_epoch.is_some() && new_epoch <= self.current_epoch)
            || new_epoch < self.min_accepted_epoch
        {
            return Err(KmsError::EpochRollback {
                requested_epoch: new_epoch,
                current_epoch: self.current_epoch.max(self.min_accepted_epoch),
            });
        }

        // 3. Evict any expired or previously revoked keys before capacity checks.
        let mut evicted = self.evict_expired(now_ms);
        let grace_ms = grace_window_ms.unwrap_or(self.default_grace_ms);

        // 4. Fail-closed capacity check: never silently drop unexpired grace keys.
        //    Special case: if `grace_ms == 0` and an active key exists, demoting it
        //    immediately expires and frees its slot.
        let will_free_active = grace_ms == 0 && self.active_kid.is_some();
        if !will_free_active && self.records.len() >= self.max_active_keys {
            return Err(KmsError::CapacityExceeded {
                max_active_keys: self.max_active_keys,
            });
        }

        // 5. Demote current active key into its bounded grace window (or evict if grace == 0).
        if let Some(old_kid) = self.active_kid.take() {
            if let Some(pos) = self.records.iter().position(|r| r.kid == old_kid) {
                if grace_ms == 0 {
                    let old_rec = self.records.remove(pos);
                    self.record_retired(old_rec.kid, old_rec.epoch, old_rec.revoked);
                    evicted.push(old_rec.kid);
                } else {
                    self.records[pos].expires_at_ms = Some(now_ms.saturating_add(grace_ms));
                }
            }
        }

        // 6. Promote `new_kid` as active sealing key.
        self.records.push(KmsKeyRecord {
            kid: new_kid,
            epoch: new_epoch,
            activated_ms: now_ms,
            expires_at_ms: None,
            revoked: false,
        });
        self.active_kid = Some(new_kid);
        self.current_epoch = new_epoch;
        if self.initial_epoch.is_none() {
            self.initial_epoch = Some(new_epoch);
        }

        Ok(evicted)
    }

    /// Convenience helper that rotates to the next strictly monotonic epoch
    /// (`max(current_epoch + 1, min_accepted_epoch)`), returning `(new_epoch, evicted_kids)`.
    pub fn rotate_next(
        &mut self,
        new_kid: u32,
        grace_window_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<(u64, Vec<u32>), KmsError> {
        let next_epoch = if self.initial_epoch.is_none() {
            1u64.max(self.min_accepted_epoch)
        } else {
            self.current_epoch
                .saturating_add(1)
                .max(self.min_accepted_epoch)
        };
        let evicted = self.rotate(new_kid, next_epoch, grace_window_ms, now_ms)?;
        Ok((next_epoch, evicted))
    }

    /// Evicts all expired grace keys (`now_ms >= expires_at_ms`) and any revoked
    /// records from active storage, returning their `kid`s for immediate key
    /// zeroization.
    pub fn evict_expired(&mut self, now_ms: u64) -> Vec<u32> {
        let mut evicted = Vec::new();
        let active_kid = self.active_kid;
        let min_epoch = self.min_accepted_epoch;
        let mut idx = 0usize;
        while idx < self.records.len() {
            let rec = self.records[idx];
            let is_revoked = rec.revoked || rec.epoch < min_epoch;
            let is_expired = active_kid != Some(rec.kid)
                && rec.expires_at_ms.is_some_and(|exp| now_ms >= exp);
            if is_revoked || is_expired {
                let removed = self.records.remove(idx);
                if self.active_kid == Some(removed.kid) {
                    self.active_kid = None;
                }
                self.record_retired(removed.kid, removed.epoch, is_revoked);
                evicted.push(removed.kid);
            } else {
                idx += 1;
            }
        }
        evicted
    }

    /// Monotonically advances `min_accepted_epoch`, immediately marking all keys
    /// with `epoch < min_epoch` as `Revoked` and returning newly revoked `kid`s so
    /// callers can immediately drop and zeroize their key bytes.
    pub fn revoke_before_epoch(&mut self, min_epoch: u64) -> Vec<u32> {
        self.min_accepted_epoch = self.min_accepted_epoch.max(min_epoch);
        let mut newly_revoked = Vec::new();
        for rec in &mut self.records {
            if rec.epoch < self.min_accepted_epoch {
                if !rec.revoked {
                    rec.revoked = true;
                    newly_revoked.push(rec.kid);
                }
                if self.active_kid == Some(rec.kid) {
                    self.active_kid = None;
                }
            }
        }
        for (&kid, (epoch, revoked)) in &mut self.retired_kids {
            if *epoch < self.min_accepted_epoch && !*revoked {
                *revoked = true;
                let _ = kid;
            }
        }
        newly_revoked
    }

    /// Queries the [`KmsKeyStatus`] of `kid` at `now_ms` (`None` if never seen).
    #[must_use]
    pub fn key_status(&self, kid: u32, now_ms: u64) -> Option<KmsKeyStatus> {
        if let Some(rec) = self.records.iter().find(|r| r.kid == kid) {
            return Some(rec.status(self.active_kid, self.min_accepted_epoch, now_ms));
        }
        self.retired_kids
            .get(&kid)
            .map(|&(epoch, revoked)| {
                if revoked || epoch < self.min_accepted_epoch {
                    KmsKeyStatus::Revoked
                } else {
                    KmsKeyStatus::Expired
                }
            })
    }

    /// Validates that `kid` is authorized to open/decrypt tickets at `now_ms`.
    pub fn validate_open(&self, kid: u32, now_ms: u64) -> Result<&KmsKeyRecord, KmsError> {
        if let Some(rec) = self.records.iter().find(|r| r.kid == kid) {
            return match rec.status(self.active_kid, self.min_accepted_epoch, now_ms) {
                KmsKeyStatus::Active | KmsKeyStatus::AcceptedForOpen => Ok(rec),
                KmsKeyStatus::Revoked => Err(KmsError::KeyRevoked {
                    kid,
                    epoch: rec.epoch,
                    min_epoch: self.min_accepted_epoch,
                }),
                KmsKeyStatus::Expired => Err(KmsError::KeyExpired {
                    kid,
                    expires_at_ms: rec.expires_at_ms.unwrap_or(now_ms),
                    now_ms,
                }),
            };
        }
        if let Some(&(epoch, revoked)) = self.retired_kids.get(&kid) {
            if revoked || epoch < self.min_accepted_epoch {
                return Err(KmsError::KeyRevoked {
                    kid,
                    epoch,
                    min_epoch: self.min_accepted_epoch,
                });
            }
            return Err(KmsError::KeyExpired {
                kid,
                expires_at_ms: now_ms,
                now_ms,
            });
        }
        Err(KmsError::UnknownKeyId { kid })
    }

    /// Validates and returns the active sealing key record, or [`KmsError::NoActiveKey`].
    pub fn validate_seal(&self) -> Result<&KmsKeyRecord, KmsError> {
        let Some(active) = self.active_kid else {
            return Err(KmsError::NoActiveKey);
        };
        let Some(rec) = self.records.iter().find(|r| r.kid == active) else {
            return Err(KmsError::NoActiveKey);
        };
        if rec.revoked || rec.epoch < self.min_accepted_epoch {
            return Err(KmsError::NoActiveKey);
        }
        Ok(rec)
    }

    /// Number of currently usable (non-revoked, non-expired) keys at `now_ms`.
    #[must_use]
    pub fn usable_key_count(&self, now_ms: u64) -> usize {
        self.records
            .iter()
            .filter(|r| {
                matches!(
                    r.status(self.active_kid, self.min_accepted_epoch, now_ms),
                    KmsKeyStatus::Active | KmsKeyStatus::AcceptedForOpen
                )
            })
            .count()
    }
}

// ============================================================================
// Comprehensive Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    // ---- ct_eq tests ----

    #[test]
    fn ct_eq_edge_cases() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"hello-wsp", b"hello-wsp"));
        assert!(!ct_eq(b"", b"a"));
        assert!(!ct_eq(b"a", b""));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(!ct_eq(b"abcd", b"abc"));

        // Single-bit difference at first, middle, and final byte positions.
        let base = [0xAAu8; 32];
        for pos in [0, 15, 31] {
            for bit in 0..8 {
                let mut mutated = base;
                mutated[pos] ^= 1u8 << bit;
                assert!(!ct_eq(&base, &mutated));
                assert!(!ct_eq_fixed(&base, &mutated));
            }
        }
        assert!(ct_eq(&base, &base));
        assert!(ct_eq_fixed(&base, &base));
    }

    // ---- ZeroizingKey & ZeroizingBytes tests ----

    #[test]
    fn redacted_debug_never_leaks_secret_material() {
        let secret_key = ZeroizingKey::new(*b"SUPER_SECRET_KEY_MATERIAL_32BYTE");
        let secret_bytes = ZeroizingBytes::from_slice(b"Bearer_super_secret_token_9999");

        let key_dbg = format!("{secret_key:?}");
        let bytes_dbg = format!("{secret_bytes:?}");
        assert_eq!(key_dbg, "[REDACTED]");
        assert_eq!(bytes_dbg, "[REDACTED]");
        assert!(!key_dbg.contains("SUPER"));
        assert!(!bytes_dbg.contains("Bearer"));

        // Verify redaction persists when embedded inside another Debug struct.
        #[derive(Debug)]
        #[allow(dead_code)]
        struct SessionSecrets {
            mac_key: ZeroizingKey<32>,
            token: ZeroizingBytes,
        }
        let s = SessionSecrets {
            mac_key: secret_key,
            token: secret_bytes,
        };
        let nested = format!("{s:?}");
        assert!(nested.contains("[REDACTED]"));
        assert!(!nested.contains("SUPER"));
        assert!(!nested.contains("token_9999"));
        assert!(!nested.contains("83, 85")); // ASCII bytes for "SU"
    }

    #[test]
    fn drop_and_explicit_zeroization_wipe_memory() {
        assert!(core::mem::needs_drop::<ZeroizingKey<32>>());
        assert!(core::mem::needs_drop::<ZeroizingBytes>());
        assert!(core::mem::needs_drop::<ZeroizingGuard<'_>>());

        // 1. Verify Drop on ZeroizingGuard (same zeroize_slice routine used by
        //    ZeroizingKey::drop and ZeroizingBytes::drop) wipes a stack array
        //    and a heap Vec completely upon scope exit.
        let mut stack_secret = [0x5Au8; 32];
        {
            let guard = ZeroizingGuard::new(&mut stack_secret);
            assert_eq!(format!("{guard:?}"), "[REDACTED]");
            assert_eq!(guard.as_slice(), &[0x5Au8; 32]);
        }
        assert_eq!(stack_secret, [0u8; 32]);

        let mut heap_secret = vec![0xDEu8; 64];
        {
            let _guard = ZeroizingGuard::new(&mut heap_secret);
        }
        assert!(heap_secret.iter().all(|&b| b == 0));

        // 2. Verify ZeroizingKey explicit zeroize + constant-time PartialEq.
        let mut k1 = ZeroizingKey::new([0x42u8; 32]);
        let k2 = ZeroizingKey::try_from_slice(&[0x42u8; 32]).unwrap();
        assert_eq!(k1, k2);
        assert!(ZeroizingKey::<32>::try_from_slice(&[0u8; 31]).is_none());
        k1.zeroize();
        assert_eq!(k1.as_bytes(), &[0u8; 32]);
        assert_ne!(k1, k2);

        // 3. Verify ZeroizingBytes wipes active data AND truncated tail bytes.
        let mut zb = ZeroizingBytes::from_slice(b"secret-prefix-secret-suffix");
        let orig_cap = zb.capacity();
        zb.truncate_and_zeroize(13);
        assert_eq!(zb.as_slice(), b"secret-prefix");
        zb.zeroize();
        assert!(zb.is_empty());
        assert_eq!(zb.capacity(), orig_cap);
    }

    // ---- ReplayGuard tests ----

    #[test]
    fn replay_guard_rejects_replay_and_evicts_expired() {
        let mut guard = ReplayGuard::new(4);

        // First use accepted.
        assert_eq!(guard.check_and_insert("jti-1", 2_000, 1_000), Ok(()));
        assert!(guard.contains_active("jti-1", 1_500));
        assert_eq!(guard.len(), 1);

        // Immediate replay rejected.
        assert_eq!(
            guard.check_and_insert("jti-1", 2_000, 1_500),
            Err(ReplayError::ReplayDetected)
        );
        assert_eq!(guard.total_rejected_replays(), 1);

        // Out-of-order expiries: jti-2 expires at 1_800 (earlier than jti-1).
        assert_eq!(guard.check_and_insert("jti-2", 1_800, 1_500), Ok(()));
        assert_eq!(guard.len(), 2);

        // At t=1_800, jti-2 is evicted while jti-1 stays active.
        assert_eq!(guard.evict_expired(1_800), 1);
        assert_eq!(guard.len(), 1);
        assert!(!guard.contains_active("jti-2", 1_800));
        assert!(guard.contains_active("jti-1", 1_800));

        // Already-expired token rejected cleanly.
        assert_eq!(
            guard.check_and_insert("jti-old", 1_800, 1_800),
            Err(ReplayError::AlreadyExpired {
                expires_at_ms: 1_800,
                now_ms: 1_800
            })
        );

        // Invalid / smuggled JTIs rejected.
        assert_eq!(
            guard.check_and_insert("", 5_000, 1_800),
            Err(ReplayError::InvalidJti)
        );
        assert_eq!(
            guard.check_and_insert("jti with space", 5_000, 1_800),
            Err(ReplayError::InvalidJti)
        );
        assert_eq!(
            guard.check_and_insert("jti\0nul", 5_000, 1_800),
            Err(ReplayError::InvalidJti)
        );
        let oversized = "x".repeat(DEFAULT_MAX_JTI_LEN + 1);
        assert_eq!(
            guard.check_and_insert(&oversized, 5_000, 1_800),
            Err(ReplayError::JtiTooLong {
                len: DEFAULT_MAX_JTI_LEN + 1,
                max_len: DEFAULT_MAX_JTI_LEN
            })
        );

        // Once t=2_001 passes jti-1's expiry, jti-1 is automatically evicted.
        assert_eq!(guard.check_and_insert("jti-3", 4_000, 2_001), Ok(()));
        assert_eq!(guard.len(), 1);
        assert_eq!(guard.total_evicted(), 2);
    }

    #[test]
    fn replay_guard_hard_cap_defends_against_jti_flood_dos() {
        const CAP: usize = 64;
        let mut guard = ReplayGuard::new(CAP);

        // Victim inserts a valid JTI expiring at t=10_000.
        assert_eq!(guard.check_and_insert("victim-jti", 10_000, 1_000), Ok(()));

        // Attacker floods 5,000 unique unexpired JTIs.
        let mut accepted = 0usize;
        let mut rejected_cap = 0usize;
        for i in 0..5_000 {
            let jti = format!("flood-{i}");
            match guard.check_and_insert(&jti, 10_000, 1_000) {
                Ok(()) => accepted += 1,
                Err(ReplayError::CapacityExceeded { max_entries }) => {
                    assert_eq!(max_entries, CAP);
                    rejected_cap += 1;
                }
                Err(other) => panic!("unexpected error: {other:?}"),
            }
            // Memory strictly bounded at every step.
            assert!(guard.len() <= CAP);
        }

        assert_eq!(accepted, CAP - 1);
        assert_eq!(rejected_cap, 5_000 - (CAP - 1));
        assert_eq!(guard.len(), CAP);

        // Victim's JTI was NOT evicted by the flood — replay is STILL blocked!
        assert_eq!(
            guard.check_and_insert("victim-jti", 10_000, 5_000),
            Err(ReplayError::ReplayDetected)
        );

        // After expiry (t=10_000), cache drains and recovers cleanly.
        assert_eq!(guard.check_and_insert("post-expiry", 20_000, 10_000), Ok(()));
        assert_eq!(guard.len(), 1);
        assert_eq!(guard.total_evicted(), CAP as u64);
    }

    // ---- ScopeGuard tests ----

    #[test]
    fn scope_guard_exact_and_wildcard_matching() {
        let exact = ScopeGuard::try_new(["quotes:read", "orders:write"]).unwrap();
        assert_eq!(exact.require("quotes:read"), Ok(()));
        assert_eq!(exact.require("orders:write"), Ok(()));
        assert_eq!(
            exact.require("quotes:write"),
            Err(ScopeError::InsufficientScope {
                required: "quotes:write".into()
            })
        );
        assert_eq!(
            exact.require("Quotes:read"),
            Err(ScopeError::InsufficientScope {
                required: "Quotes:read".into()
            })
        );
        assert_eq!(
            exact.require("quotes:read:all"),
            Err(ScopeError::InsufficientScope {
                required: "quotes:read:all".into()
            })
        );

        // Segment-aligned prefix wildcard.
        let prefix = ScopeGuard::try_new(["quotes:*"]).unwrap();
        assert_eq!(prefix.require("quotes:read"), Ok(()));
        assert_eq!(prefix.require("quotes:us:level2:read"), Ok(()));
        // Must NOT match bare "quotes" or sibling prefix "quotes_admin:read".
        assert!(matches!(
            prefix.require("quotes"),
            Err(ScopeError::InsufficientScope { .. })
        ));
        assert!(matches!(
            prefix.require("quotes_admin:read"),
            Err(ScopeError::InsufficientScope { .. })
        ));
        assert!(matches!(
            prefix.require("orders:read"),
            Err(ScopeError::InsufficientScope { .. })
        ));

        // Global wildcard.
        let global = ScopeGuard::try_new(["*"]).unwrap();
        assert_eq!(global.require("quotes:read"), Ok(()));
        assert_eq!(global.require("admin:revoke"), Ok(()));
        assert_eq!(
            global.require_all(["quotes:read", "ai:invoke"]),
            Ok(())
        );
        // Even global wildcard MUST reject malformed or wildcard required scopes.
        assert!(matches!(
            global.require(""),
            Err(ScopeError::MalformedScope(_))
        ));
        assert!(matches!(
            global.require("*"),
            Err(ScopeError::WildcardRequiredScope(_))
        ));
        assert!(matches!(
            global.require("quotes:*"),
            Err(ScopeError::WildcardRequiredScope(_))
        ));
    }

    #[test]
    fn scope_guard_rejects_smuggling_and_malformed_scopes() {
        let smuggled_inputs = [
            "",
            " ",
            "quotes:read ",
            " quotes:read",
            "quotes: read",
            "quotes:read\t",
            "quotes:read\nadmin:*",
            "quotes:read\r\n",
            "quotes:read\0",
            "quotes:read\u{00A0}",
            "quotes:read admin:write",
            ":",
            ":read",
            "quotes:",
            "quotes::read",
            "quotes:re*d",
            "*quotes",
            "*:read",
            "quotes:*:read",
            "quotes:..:read",
            "quotes:.:read",
            "quotes/read",
        ];

        for bad in smuggled_inputs {
            assert!(
                ScopeGuard::try_new([bad]).is_err(),
                "expected granted scope {bad:?} to be rejected"
            );
            assert!(
                !ScopeGuard::is_valid_granted_scope(bad),
                "expected is_valid_granted_scope({bad:?}) == false"
            );
            assert!(
                ScopeGuard::matches_single("*", bad).is_err(),
                "expected required scope {bad:?} to be rejected"
            );
        }
    }

    // ---- AuthPolicyGuard tests ----

    #[test]
    fn auth_policy_rejects_none_and_algorithm_downgrade() {
        // Policy construction itself forbids "none" (any case) and empty lists.
        assert_eq!(
            AuthPolicyGuard::new::<[&str; 0], &str>([], 1, 5_000),
            Err(AuthPolicyError::EmptyAllowlist)
        );
        for bad_alg in ["none", "None", "NONE", "", " EdDSA", "EdDSA ", "Ed\0DSA"] {
            assert_eq!(
                AuthPolicyGuard::new([bad_alg], 1, 5_000),
                Err(AuthPolicyError::NoneAlgorithmForbidden),
                "expected construction with {bad_alg:?} to fail"
            );
        }

        // Pin strictly to post-quantum / EdDSA — reject HS256 downgrade & "none".
        let guard = AuthPolicyGuard::new([ALG_EDDSA, ALG_HYBRID_ED_ML_DSA_65], 3, 5_000)
            .unwrap()
            .with_max_ttl_ms(60_000);

        let now = 100_000;
        let valid = TokenMetadata {
            algorithm: ALG_HYBRID_ED_ML_DSA_65,
            issued_at_ms: 99_000,
            expires_at_ms: 130_000,
            not_before_ms: Some(99_000),
            token_epoch: 3,
        };
        assert_eq!(guard.validate(&valid, now), Ok(()));

        // "none" rejected (any case).
        for none_alg in ["none", "None", "NONE", ""] {
            let mut m = valid.clone();
            m.algorithm = none_alg;
            assert_eq!(
                guard.validate(&m, now),
                Err(AuthPolicyError::NoneAlgorithmForbidden)
            );
        }

        // Unpinned algorithm downgrade (HS256, RS256, ML-DSA-65 not pinned).
        for downgrade in [ALG_HS256, "RS256", ALG_ML_DSA_65] {
            let mut m = valid.clone();
            m.algorithm = downgrade;
            assert_eq!(
                guard.validate(&m, now),
                Err(AuthPolicyError::AlgorithmNotPinned {
                    presented: downgrade.into()
                })
            );
        }
    }

    #[test]
    fn auth_policy_enforces_epoch_expiry_and_future_skew() {
        let mut guard = AuthPolicyGuard::new([ALG_EDDSA], 5, 2_000)
            .unwrap()
            .with_max_ttl_ms(30_000);
        let now = 50_000;

        let base = TokenMetadata {
            algorithm: ALG_EDDSA,
            issued_at_ms: 49_000,
            expires_at_ms: 60_000,
            not_before_ms: None,
            token_epoch: 5,
        };
        assert_eq!(guard.validate(&base, now), Ok(()));

        // Revoked epoch rejected.
        let mut old_epoch = base.clone();
        old_epoch.token_epoch = 4;
        assert_eq!(
            guard.validate(&old_epoch, now),
            Err(AuthPolicyError::RevokedEpoch {
                token_epoch: 4,
                current_epoch: 5
            })
        );

        // Advance epoch -> epoch 5 token immediately revoked; rollback rejected.
        assert_eq!(guard.advance_epoch(6), Ok(()));
        assert_eq!(
            guard.advance_epoch(5),
            Err(AuthPolicyError::EpochRollback {
                requested_epoch: 5,
                current_epoch: 6
            })
        );
        assert_eq!(
            guard.validate(&base, now),
            Err(AuthPolicyError::RevokedEpoch {
                token_epoch: 5,
                current_epoch: 6
            })
        );

        // Updated epoch token tested for expiry, skew, nbf, TTL, inverted lifetime.
        let mut current = base.clone();
        current.token_epoch = 6;

        // Exact boundary expiry (now == expires_at_ms) -> Expired.
        assert_eq!(
            guard.validate(&current, 60_000),
            Err(AuthPolicyError::Expired {
                expires_at_ms: 60_000,
                now_ms: 60_000
            })
        );

        // Future-skewed iat beyond 2_000ms skew.
        let mut future_iat = current.clone();
        future_iat.issued_at_ms = 52_001;
        future_iat.expires_at_ms = 70_000;
        assert_eq!(
            guard.validate(&future_iat, now),
            Err(AuthPolicyError::FutureSkewed {
                issued_at_ms: 52_001,
                now_ms: now,
                max_clock_skew_ms: 2_000
            })
        );

        // Within skew (52_000 == now + 2_000) -> accepted.
        future_iat.issued_at_ms = 52_000;
        assert_eq!(guard.validate(&future_iat, now), Ok(()));

        // Future not_before_ms rejected.
        let mut future_nbf = current.clone();
        future_nbf.not_before_ms = Some(52_001);
        assert_eq!(
            guard.validate(&future_nbf, now),
            Err(AuthPolicyError::NotYetValid {
                not_before_ms: 52_001,
                now_ms: now,
                max_clock_skew_ms: 2_000
            })
        );

        // Inverted lifetime rejected.
        let mut inverted = current.clone();
        inverted.expires_at_ms = inverted.issued_at_ms;
        assert_eq!(
            guard.validate(&inverted, now),
            Err(AuthPolicyError::InvalidLifetime {
                issued_at_ms: 49_000,
                expires_at_ms: 49_000
            })
        );

        // TTL exceeding max_ttl_ms (30_000) rejected.
        let mut long_ttl = current.clone();
        long_ttl.expires_at_ms = long_ttl.issued_at_ms + 30_001;
        assert_eq!(
            guard.validate(&long_ttl, now),
            Err(AuthPolicyError::TtlExceeded {
                ttl_ms: 30_001,
                max_ttl_ms: 30_000
            })
        );
    }

    // ---- KmsEpochPolicy tests ----

    #[test]
    fn kms_epoch_policy_enforces_monotonic_epochs_unique_kids_grace_and_revocation() {
        let mut policy = KmsEpochPolicy::new(3, 1_000);
        assert_eq!(policy.max_active_keys(), 3);
        assert_eq!(policy.validate_seal(), Err(KmsError::NoActiveKey));

        // Activate initial key (kid=10, epoch=1).
        policy.activate_initial(10, 1, 10_000).unwrap();
        assert_eq!(policy.active_kid(), Some(10));
        assert_eq!(policy.current_epoch(), 1);
        assert!(!policy.should_disable_legacy_wit1());
        assert_eq!(policy.key_status(10, 10_000), Some(KmsKeyStatus::Active));
        assert!(policy.validate_open(10, 10_000).is_ok());

        // Duplicate kid or epoch rollback MUST fail closed.
        assert_eq!(
            policy.rotate(10, 2, Some(500), 10_100),
            Err(KmsError::DuplicateKeyId { kid: 10 })
        );
        assert_eq!(
            policy.rotate(11, 1, Some(500), 10_100),
            Err(KmsError::EpochRollback {
                requested_epoch: 1,
                current_epoch: 1,
            })
        );

        // Rotate to kid=20 (epoch=2) and kid=30 (epoch=3) with overlapping grace windows.
        assert!(policy.rotate(20, 2, Some(1_000), 10_100).unwrap().is_empty());
        assert!(policy.rotate(30, 3, Some(1_000), 10_200).unwrap().is_empty());
        assert_eq!(policy.active_kid(), Some(30));
        assert_eq!(policy.usable_key_count(10_200), 3);
        assert_eq!(
            policy.key_status(10, 10_200),
            Some(KmsKeyStatus::AcceptedForOpen)
        );
        assert_eq!(
            policy.key_status(20, 10_200),
            Some(KmsKeyStatus::AcceptedForOpen)
        );
        assert_eq!(policy.key_status(30, 10_200), Some(KmsKeyStatus::Active));

        // At capacity (3/3) with all grace keys unexpired: rotating MUST fail closed!
        assert_eq!(
            policy.rotate(40, 4, Some(1_000), 10_500),
            Err(KmsError::CapacityExceeded { max_active_keys: 3 })
        );

        // At t=11_100, kid=10's grace window (10_100 + 1_000 = 11_100) has expired!
        assert_eq!(policy.key_status(10, 11_100), Some(KmsKeyStatus::Expired));
        assert!(matches!(
            policy.validate_open(10, 11_100),
            Err(KmsError::KeyExpired { kid: 10, .. })
        ));
        // Rotating now automatically evicts expired kid=10 and succeeds!
        let evicted = policy.rotate(40, 4, Some(1_000), 11_100).unwrap();
        assert_eq!(evicted, vec![10]);
        assert_eq!(policy.active_kid(), Some(40));
        // Retired kid=10 can NEVER be reused.
        assert_eq!(
            policy.rotate(10, 5, Some(1_000), 11_150),
            Err(KmsError::DuplicateKeyId { kid: 10 })
        );

        // Immediate revocation before epoch 4 revokes both kid=20 (epoch 2) and kid=30 (epoch 3),
        // and sets should_disable_legacy_wit1() == true.
        let revoked = policy.revoke_before_epoch(4);
        assert_eq!(revoked, vec![20, 30]);
        assert!(policy.should_disable_legacy_wit1());
        assert_eq!(policy.key_status(20, 11_150), Some(KmsKeyStatus::Revoked));
        assert_eq!(policy.key_status(30, 11_150), Some(KmsKeyStatus::Revoked));
        assert!(matches!(
            policy.validate_open(30, 11_150),
            Err(KmsError::KeyRevoked {
                kid: 30,
                epoch: 3,
                min_epoch: 4,
            })
        ));
        assert!(policy.validate_open(40, 11_150).is_ok());

        // Unknown kid fails closed.
        assert_eq!(
            policy.validate_open(999, 11_150),
            Err(KmsError::UnknownKeyId { kid: 999 })
        );
    }

    #[test]
    fn kms_epoch_policy_zero_grace_and_min_cap_behavior() {
        // max_active_keys = 0 clamps to 1.
        let mut policy = KmsEpochPolicy::new(0, 500);
        assert_eq!(policy.max_active_keys(), 1);
        policy.activate_initial(1, 1, 100).unwrap();

        // With non-zero grace on a cap-1 ring, rotating fails closed rather than dropping active grace.
        assert_eq!(
            policy.rotate(2, 2, Some(500), 200),
            Err(KmsError::CapacityExceeded { max_active_keys: 1 })
        );

        // With explicit 0ms grace, prior active key retires immediately and rotation succeeds.
        let evicted = policy.rotate(2, 2, Some(0), 200).unwrap();
        assert_eq!(evicted, vec![1]);
        assert_eq!(policy.active_kid(), Some(2));
        assert_eq!(policy.key_status(1, 200), Some(KmsKeyStatus::Expired));
    }
}
