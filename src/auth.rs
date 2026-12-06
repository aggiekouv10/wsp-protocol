use crate::contract::{ErrorCode, WspError};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_ms_auth() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Pure-Rust RFC 4648 §5 URL-safe Base64 encoding (no padding).
pub fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16)
            | ((input[i + 1] as u32) << 8)
            | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

/// Pure-Rust RFC 4648 §5 URL-safe Base64 decoding (no padding).
pub fn b64url_decode(input: &str) -> Result<Vec<u8>, WspError> {
    fn val(b: u8) -> Result<u32, WspError> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
            b'-' => Ok(62),
            b'_' => Ok(63),
            _ => Err(WspError::new(
                ErrorCode::Unauthorized,
                "invalid base64url character",
            )),
        }
    }
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(WspError::new(
            ErrorCode::Unauthorized,
            "invalid base64url length",
        ));
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let n = (val(bytes[i])? << 18)
            | (val(bytes[i + 1])? << 12)
            | (val(bytes[i + 2])? << 6)
            | val(bytes[i + 3])?;
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let b0 = val(bytes[i])?;
        let b1 = val(bytes[i + 1])?;
        if (b1 & 0x0F) != 0 {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                "non-canonical base64url trailing bits",
            ));
        }
        let n = (b0 << 18) | (b1 << 12);
        out.push(((n >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let b0 = val(bytes[i])?;
        let b1 = val(bytes[i + 1])?;
        let b2 = val(bytes[i + 2])?;
        if (b2 & 0x03) != 0 {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                "non-canonical base64url trailing bits",
            ));
        }
        let n = (b0 << 18) | (b1 << 12) | (b2 << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenAlg {
    Hs256,
    EdDsa,
    /// NIST FIPS 204 ML-DSA-65 (Post-Quantum Module-Lattice Digital Signature, Level 3).
    MlDsa65,
    /// Defense-in-depth Hybrid Classical + Post-Quantum signature: 64B Ed25519 || 3309B ML-DSA-65.
    HybridEdMlDsa65,
}

impl TokenAlg {
    pub fn as_str(self) -> &'static str {
        match self {
            TokenAlg::Hs256 => "HS256",
            TokenAlg::EdDsa => "EdDSA",
            TokenAlg::MlDsa65 => "ML-DSA-65",
            TokenAlg::HybridEdMlDsa65 => "Hybrid-Ed25519-ML-DSA-65",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityTokenClaims {
    pub v: u8,
    pub alg: String,
    pub sub: String,
    pub tid: String,
    pub aud: String,
    pub scopes: Vec<String>,
    pub auth_epoch: u64,
    pub iat_ms: u64,
    pub exp_ms: u64,
    pub jti: String,
}

/// Derive a 32-byte `frame_mac_key` using HKDF-SHA256 (`info = b"wsp1-frame-mac"`,
/// `salt = session_id || auth_epoch_be`).
pub fn derive_frame_mac_key(ikm: &[u8], session_id: &[u8], auth_epoch: u64) -> [u8; 32] {
    let mut salt_bytes = Vec::with_capacity(session_id.len() + 8);
    salt_bytes.extend_from_slice(session_id);
    salt_bytes.extend_from_slice(&auth_epoch.to_be_bytes());
    let salt = Salt::new(HKDF_SHA256, &salt_bytes);
    let prk = salt.extract(ikm);
    let okm = prk
        .expand(&[b"wsp1-frame-mac"], HKDF_SHA256)
        .expect("hkdf expand 32 bytes");
    let mut out = [0u8; 32];
    okm.fill(&mut out).expect("hkdf fill");
    out
}

/// Check whether a capability token's granted `scopes` satisfy `required`.
/// Supports `"*"` wildcard, exact match, and `"prefix:*"` (e.g., `"actions:*"`, `"quotes:*"`).
pub fn has_scope(scopes: &[String], required: &str) -> bool {
    scopes.iter().any(|s| {
        s == "*"
            || s == required
            || (s.ends_with(":*") && required.starts_with(&s[..s.len() - 1]))
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Principal {
    pub principal_id: String,
    pub tenant_id: String,
}

type Invalidator = Arc<dyn Fn() + Send + Sync>;

struct ResumeSessionRecord {
    principal: Principal,
    auth_epoch: u64,
    resume_token: String,
    frame_mac_key: [u8; 32],
    expires_ms: u64,
}

struct AuthKeys {
    hmac_key: hmac::Key,
    ed25519_pkcs8: Vec<u8>,
    ed25519_pub: [u8; 32],
    mldsa65_pk: [u8; ml_dsa_65::PK_LEN],
    mldsa65_sk: [u8; ml_dsa_65::SK_LEN],
    auth_master_secret: [u8; 32],
    expected_aud: String,
    max_jti_entries: usize,
    max_resume_sessions: usize,
}

struct AuthState {
    tokens: HashMap<String, Principal>,
    revoked: HashSet<String>,
    auth_epoch: u64,
    min_principal_epoch: HashMap<String, u64>,
    /// Anti-replay cache: `jti -> (iat_ms, exp_ms)`
    used_jtis: HashMap<String, (u64, u64)>,
    min_iat_ms: u64,
    /// Active resumable sessions mapped by hex `session_id`
    sessions: HashMap<String, ResumeSessionRecord>,
    /// Per-principal send-queue invalidators invoked synchronously inside revoke().
    invalidators: HashMap<String, Vec<(u64, Invalidator)>>,
    next_inv_id: u64,
    next_jti_seq: u64,
}

/// Deterministic two-tenant authorization fixture with serialized in-process revocation
/// plus `ring`-backed cryptographic capability tokens (`HS256` + `EdDSA`), `jti` anti-replay,
/// HKDF frame MAC derivation, and resumable session tokens.
#[derive(Clone)]
pub struct AuthManager {
    inner: Arc<Mutex<AuthState>>,
    keys: Arc<AuthKeys>,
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

        let rng = SystemRandom::new();
        let mut hmac_secret = [0u8; 32];
        rng.fill(&mut hmac_secret).expect("rng hmac secret");
        let mut auth_master_secret = [0u8; 32];
        rng.fill(&mut auth_master_secret)
            .expect("rng master secret");

        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519 keygen");
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("ed25519 parse");
        let mut ed25519_pub = [0u8; 32];
        ed25519_pub.copy_from_slice(kp.public_key().as_ref());

        // NIST FIPS 204 ML-DSA-65 post-quantum signing keypair
        let (mldsa_pk_obj, mldsa_sk_obj) =
            ml_dsa_65::try_keygen().expect("fips204 ml-dsa-65 keygen");
        let mldsa65_pk = mldsa_pk_obj.into_bytes();
        let mldsa65_sk = mldsa_sk_obj.into_bytes();

        Self {
            inner: Arc::new(Mutex::new(AuthState {
                tokens,
                revoked: HashSet::new(),
                auth_epoch: 1,
                min_principal_epoch: HashMap::new(),
                used_jtis: HashMap::new(),
                min_iat_ms: 0,
                sessions: HashMap::new(),
                invalidators: HashMap::new(),
                next_inv_id: 1,
                next_jti_seq: 1,
            })),
            keys: Arc::new(AuthKeys {
                hmac_key: hmac::Key::new(hmac::HMAC_SHA256, &hmac_secret),
                ed25519_pkcs8: pkcs8.as_ref().to_vec(),
                ed25519_pub,
                mldsa65_pk,
                mldsa65_sk,
                auth_master_secret,
                expected_aud: "wsp-lab".to_string(),
                max_jti_entries: 16_384,
                max_resume_sessions: 4_096,
            }),
        }
    }

    /// Create a copy with a custom `max_jti_entries` bound (useful for watermark eviction tests).
    pub fn with_max_jti_entries(&self, max_jti_entries: usize) -> Self {
        let k = AuthKeys {
            hmac_key: self.keys.hmac_key.clone(),
            ed25519_pkcs8: self.keys.ed25519_pkcs8.clone(),
            ed25519_pub: self.keys.ed25519_pub,
            mldsa65_pk: self.keys.mldsa65_pk,
            mldsa65_sk: self.keys.mldsa65_sk,
            auth_master_secret: self.keys.auth_master_secret,
            expected_aud: self.keys.expected_aud.clone(),
            max_jti_entries: max_jti_entries.max(1),
            max_resume_sessions: self.keys.max_resume_sessions,
        };
        Self {
            inner: self.inner.clone(),
            keys: Arc::new(k),
        }
    }

    /// Create a copy with a custom `max_resume_sessions` bound (useful for session eviction tests).
    pub fn with_max_resume_sessions(&self, max_resume_sessions: usize) -> Self {
        let k = AuthKeys {
            hmac_key: self.keys.hmac_key.clone(),
            ed25519_pkcs8: self.keys.ed25519_pkcs8.clone(),
            ed25519_pub: self.keys.ed25519_pub,
            mldsa65_pk: self.keys.mldsa65_pk,
            mldsa65_sk: self.keys.mldsa65_sk,
            auth_master_secret: self.keys.auth_master_secret,
            expected_aud: self.keys.expected_aud.clone(),
            max_jti_entries: self.keys.max_jti_entries,
            max_resume_sessions: max_resume_sessions.max(1),
        };
        Self {
            inner: self.inner.clone(),
            keys: Arc::new(k),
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

    pub fn current_auth_epoch(&self) -> u64 {
        self.inner.lock().expect("auth lock").auth_epoch
    }

    pub fn ed25519_public_key_bytes(&self) -> [u8; 32] {
        self.keys.ed25519_pub
    }

    pub fn mldsa65_public_key_bytes(&self) -> [u8; ml_dsa_65::PK_LEN] {
        self.keys.mldsa65_pk
    }

    pub fn mint_capability_token(
        &self,
        principal: &Principal,
        alg: TokenAlg,
        scopes: Vec<String>,
        ttl_ms: u64,
    ) -> Result<String, WspError> {
        let (auth_epoch, jti_seq) = {
            let mut state = self.inner.lock().expect("auth lock");
            let seq = state.next_jti_seq;
            state.next_jti_seq += 1;
            (state.auth_epoch, seq)
        };
        let now = now_ms_auth();
        let claims = CapabilityTokenClaims {
            v: 1,
            alg: alg.as_str().to_string(),
            sub: principal.principal_id.clone(),
            tid: principal.tenant_id.clone(),
            aud: self.keys.expected_aud.clone(),
            scopes,
            auth_epoch,
            iat_ms: now,
            exp_ms: now.saturating_add(ttl_ms),
            jti: format!("jti-{auth_epoch}-{jti_seq}"),
        };
        self.mint_token_with_claims(&claims)
    }

    pub fn mint_hs256_token(
        &self,
        principal: &Principal,
        scopes: Vec<String>,
        ttl_ms: u64,
    ) -> Result<String, WspError> {
        self.mint_capability_token(principal, TokenAlg::Hs256, scopes, ttl_ms)
    }

    pub fn mint_eddsa_token(
        &self,
        principal: &Principal,
        scopes: Vec<String>,
        ttl_ms: u64,
    ) -> Result<String, WspError> {
        self.mint_capability_token(principal, TokenAlg::EdDsa, scopes, ttl_ms)
    }

    pub fn mint_mldsa65_token(
        &self,
        principal: &Principal,
        scopes: Vec<String>,
        ttl_ms: u64,
    ) -> Result<String, WspError> {
        self.mint_capability_token(principal, TokenAlg::MlDsa65, scopes, ttl_ms)
    }

    pub fn mint_hybrid_pq_token(
        &self,
        principal: &Principal,
        scopes: Vec<String>,
        ttl_ms: u64,
    ) -> Result<String, WspError> {
        self.mint_capability_token(principal, TokenAlg::HybridEdMlDsa65, scopes, ttl_ms)
    }

    pub fn mint_token_with_claims(
        &self,
        claims: &CapabilityTokenClaims,
    ) -> Result<String, WspError> {
        let claims_json = serde_json::to_vec(claims).map_err(|e| {
            WspError::new(ErrorCode::InternalError, format!("claims json: {e}"))
        })?;
        let claims_b64 = b64url_encode(&claims_json);
        let signing_input = format!("wsp1.{claims_b64}");

        let sig_bytes: Vec<u8> = match claims.alg.as_str() {
            "HS256" => hmac::sign(&self.keys.hmac_key, signing_input.as_bytes())
                .as_ref()
                .to_vec(),
            "EdDSA" => {
                let kp = Ed25519KeyPair::from_pkcs8(&self.keys.ed25519_pkcs8).map_err(|e| {
                    WspError::new(ErrorCode::InternalError, format!("ed25519 load: {e}"))
                })?;
                kp.sign(signing_input.as_bytes()).as_ref().to_vec()
            }
            "ML-DSA-65" => {
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(self.keys.mldsa65_sk).map_err(
                    |e| WspError::new(ErrorCode::InternalError, format!("mldsa65 sk: {e}")),
                )?;
                let sig = sk
                    .try_sign(signing_input.as_bytes(), b"wsp1-cap-token")
                    .map_err(|e| {
                        WspError::new(ErrorCode::InternalError, format!("mldsa65 sign: {e}"))
                    })?;
                sig.to_vec()
            }
            "Hybrid-Ed25519-ML-DSA-65" => {
                let kp = Ed25519KeyPair::from_pkcs8(&self.keys.ed25519_pkcs8).map_err(|e| {
                    WspError::new(ErrorCode::InternalError, format!("ed25519 load: {e}"))
                })?;
                let ed_sig = kp.sign(signing_input.as_bytes());
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(self.keys.mldsa65_sk).map_err(
                    |e| WspError::new(ErrorCode::InternalError, format!("mldsa65 sk: {e}")),
                )?;
                let pq_sig = sk
                    .try_sign(signing_input.as_bytes(), b"wsp1-cap-token-hybrid")
                    .map_err(|e| {
                        WspError::new(ErrorCode::InternalError, format!("mldsa65 sign: {e}"))
                    })?;
                let mut combined = Vec::with_capacity(64 + ml_dsa_65::SIG_LEN);
                combined.extend_from_slice(ed_sig.as_ref());
                combined.extend_from_slice(&pq_sig);
                combined
            }
            other => {
                return Err(WspError::new(
                    ErrorCode::Unauthorized,
                    format!("unsupported token alg '{other}'"),
                ))
            }
        };
        Ok(format!("{signing_input}.{}", b64url_encode(&sig_bytes)))
    }

    pub fn verify_capability_token(
        &self,
        token: &str,
        required_scope: Option<&str>,
    ) -> Result<(Principal, u64, CapabilityTokenClaims), WspError> {
        self.verify_capability_token_pinned(token, None, required_scope)
    }

    /// Verify a `wsp1.<b64url_claims>.<b64url_sig>` capability token with strict algorithm pinning,
    /// audience/expiry/epoch/revocation checks, and `jti` anti-replay insertion **only after**
    /// all checks succeed.
    pub fn verify_capability_token_pinned(
        &self,
        token: &str,
        pinned_alg: Option<TokenAlg>,
        required_scope: Option<&str>,
    ) -> Result<(Principal, u64, CapabilityTokenClaims), WspError> {
        self.verify_capability_token_inner(token, pinned_alg, None, required_scope)
    }

    fn verify_capability_token_inner(
        &self,
        token: &str,
        pinned_alg: Option<TokenAlg>,
        expected_aud: Option<&str>,
        required_scope: Option<&str>,
    ) -> Result<(Principal, u64, CapabilityTokenClaims), WspError> {
        let mut parts = token.split('.');
        let prefix = parts.next().unwrap_or("");
        let claims_b64 = parts
            .next()
            .ok_or_else(|| WspError::new(ErrorCode::Unauthorized, "malformed wsp1 token"))?;
        let sig_b64 = parts
            .next()
            .ok_or_else(|| WspError::new(ErrorCode::Unauthorized, "missing token signature"))?;
        if prefix != "wsp1" || parts.next().is_some() {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                "invalid wsp1 token format",
            ));
        }

        let claims_bytes = b64url_decode(claims_b64)?;
        let claims: CapabilityTokenClaims = serde_json::from_slice(&claims_bytes).map_err(|e| {
            WspError::new(ErrorCode::Unauthorized, format!("invalid token claims: {e}"))
        })?;
        if claims.v != 1 {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                format!("unsupported token version {}", claims.v),
            ));
        }

        // 1. Strict algorithm pinning BEFORE signature verification
        let alg = match claims.alg.as_str() {
            "HS256" => TokenAlg::Hs256,
            "EdDSA" => TokenAlg::EdDsa,
            "ML-DSA-65" => TokenAlg::MlDsa65,
            "Hybrid-Ed25519-ML-DSA-65" => TokenAlg::HybridEdMlDsa65,
            other => {
                return Err(WspError::new(
                    ErrorCode::Unauthorized,
                    format!("unpinned/rejected token alg '{other}'"),
                ))
            }
        };
        if let Some(expected_alg) = pinned_alg {
            if alg != expected_alg {
                return Err(WspError::new(
                    ErrorCode::Unauthorized,
                    format!(
                        "token alg '{}' does not match pinned '{}'",
                        claims.alg,
                        expected_alg.as_str()
                    ),
                ));
            }
        }

        // 2. Cryptographic signature verification
        let sig_bytes = b64url_decode(sig_b64)?;
        let signing_input = format!("wsp1.{claims_b64}");
        match alg {
            TokenAlg::Hs256 => {
                hmac::verify(&self.keys.hmac_key, signing_input.as_bytes(), &sig_bytes).map_err(
                    |_| WspError::new(ErrorCode::Unauthorized, "HS256 token signature invalid"),
                )?;
            }
            TokenAlg::EdDsa => {
                let pk = UnparsedPublicKey::new(&ED25519, &self.keys.ed25519_pub);
                pk.verify(signing_input.as_bytes(), &sig_bytes)
                    .map_err(|_| {
                        WspError::new(ErrorCode::Unauthorized, "EdDSA token signature invalid")
                    })?;
            }
            TokenAlg::MlDsa65 => {
                let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_bytes.as_slice().try_into().map_err(
                    |_| WspError::new(ErrorCode::Unauthorized, "ML-DSA-65 signature length invalid"),
                )?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(self.keys.mldsa65_pk).map_err(
                    |_| WspError::new(ErrorCode::InternalError, "ML-DSA-65 public key invalid"),
                )?;
                if !pk.verify(signing_input.as_bytes(), &sig_arr, b"wsp1-cap-token") {
                    return Err(WspError::new(
                        ErrorCode::Unauthorized,
                        "ML-DSA-65 post-quantum signature invalid",
                    ));
                }
            }
            TokenAlg::HybridEdMlDsa65 => {
                if sig_bytes.len() != 64 + ml_dsa_65::SIG_LEN {
                    return Err(WspError::new(
                        ErrorCode::Unauthorized,
                        "Hybrid Ed25519+ML-DSA-65 signature length invalid",
                    ));
                }
                let (ed_part, pq_part) = sig_bytes.split_at(64);
                let ed_pk = UnparsedPublicKey::new(&ED25519, &self.keys.ed25519_pub);
                ed_pk
                    .verify(signing_input.as_bytes(), ed_part)
                    .map_err(|_| {
                        WspError::new(
                            ErrorCode::Unauthorized,
                            "Hybrid token Ed25519 half invalid",
                        )
                    })?;
                let pq_arr: [u8; ml_dsa_65::SIG_LEN] = pq_part.try_into().unwrap();
                let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(self.keys.mldsa65_pk).map_err(
                    |_| WspError::new(ErrorCode::InternalError, "ML-DSA-65 public key invalid"),
                )?;
                if !pq_pk.verify(signing_input.as_bytes(), &pq_arr, b"wsp1-cap-token-hybrid") {
                    return Err(WspError::new(
                        ErrorCode::Unauthorized,
                        "Hybrid token ML-DSA-65 PQ half invalid",
                    ));
                }
            }
        }

        // 3. Validate claims (aud, exp, iat, jti, scope)
        let target_aud = expected_aud.unwrap_or(&self.keys.expected_aud);
        if claims.aud != target_aud {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                "token audience mismatch",
            ));
        }
        let now = now_ms_auth();
        if claims.exp_ms <= now || claims.iat_ms > claims.exp_ms {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                "capability token expired",
            ));
        }
        if claims.jti.is_empty() || claims.sub.is_empty() || claims.tid.is_empty() {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                "token missing required sub/tid/jti claims",
            ));
        }
        if let Some(req_scope) = required_scope {
            if !has_scope(&claims.scopes, req_scope) {
                return Err(WspError::new(
                    ErrorCode::Unauthorized,
                    format!("missing required scope '{req_scope}'"),
                ));
            }
        }

        // 4. Lock auth state: check revocation, epoch, watermark, and insert jti ONLY if all checks pass
        let mut state = self.inner.lock().expect("auth lock");
        if state.revoked.contains(&claims.sub) {
            return Err(WspError::new(
                ErrorCode::Revoked,
                format!("principal {} is revoked", claims.sub),
            ));
        }
        let min_epoch = state
            .min_principal_epoch
            .get(&claims.sub)
            .copied()
            .unwrap_or(1);
        if claims.auth_epoch < min_epoch {
            return Err(WspError::new(
                ErrorCode::Revoked,
                "token auth_epoch superseded by revocation",
            ));
        }
        if claims.iat_ms < state.min_iat_ms {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                "token iat_ms precedes anti-replay watermark",
            ));
        }
        if state.used_jtis.contains_key(&claims.jti) {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                format!("replayed token jti '{}'", claims.jti),
            ));
        }

        // Evict expired jtis first; if still full, evict oldest iat_ms and advance min_iat_ms watermark
        if state.used_jtis.len() >= self.keys.max_jti_entries {
            state.used_jtis.retain(|_, &mut (_iat, exp)| exp > now);
            while state.used_jtis.len() >= self.keys.max_jti_entries {
                if let Some((oldest_jti, oldest_iat)) = state
                    .used_jtis
                    .iter()
                    .min_by_key(|(_, &(iat, _))| iat)
                    .map(|(k, &(iat, _))| (k.clone(), iat))
                {
                    state.used_jtis.remove(&oldest_jti);
                    state.min_iat_ms = state.min_iat_ms.max(oldest_iat.saturating_add(1));
                } else {
                    break;
                }
            }
        }
        state
            .used_jtis
            .insert(claims.jti.clone(), (claims.iat_ms, claims.exp_ms));

        let principal = Principal {
            principal_id: claims.sub.clone(),
            tenant_id: claims.tid.clone(),
        };
        let epoch = state.auth_epoch;
        Ok((principal, epoch, claims))
    }

    pub fn authenticate(&self, token: &str) -> Result<(Principal, u64), WspError> {
        let (principal, epoch, _scopes) = self.authenticate_with_scopes(token, None)?;
        Ok((principal, epoch))
    }

    /// Authenticate a Phase 0 fixture token (`tok-*` -> `["*"]`) or a `wsp1.*` cryptographic
    /// capability token, returning `(Principal, auth_epoch, scopes)`.
    pub fn authenticate_with_scopes(
        &self,
        token: &str,
        expected_aud: Option<&str>,
    ) -> Result<(Principal, u64, Vec<String>), WspError> {
        if token.starts_with("wsp1.") {
            let (principal, epoch, claims) =
                self.verify_capability_token_inner(token, None, expected_aud, None)?;
            return Ok((principal, epoch, claims.scopes));
        }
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
        Ok((principal, state.auth_epoch, vec!["*".to_string()]))
    }

    pub fn check_scope(scopes: &[String], required: &str) -> Result<(), WspError> {
        if has_scope(scopes, required) {
            Ok(())
        } else {
            Err(WspError::new(
                ErrorCode::Unauthorized,
                format!("missing required scope '{required}'"),
            ))
        }
    }

    pub fn is_principal_revoked(&self, principal_id: &str) -> bool {
        self.is_revoked(principal_id)
    }

    /// Issue a fresh 128-bit `session_id`, `resume_token`, and HKDF-SHA256 `frame_mac_key`.
    /// Prunes expired sessions and bounds capacity to `max_resume_sessions` (evicting earliest-expiring).
    pub fn issue_session(
        &self,
        principal: &Principal,
        auth_epoch: u64,
        tls_ikm: Option<&[u8]>,
        ttl_ms: u64,
    ) -> Result<(String, String, [u8; 32]), WspError> {
        let rng = SystemRandom::new();
        let mut sid_bytes = [0u8; 16];
        rng.fill(&mut sid_bytes)
            .map_err(|_| WspError::new(ErrorCode::InternalError, "rng session_id"))?;
        let mut rtok_bytes = [0u8; 32];
        rng.fill(&mut rtok_bytes)
            .map_err(|_| WspError::new(ErrorCode::InternalError, "rng resume_token"))?;

        let session_id = hex::encode(sid_bytes);
        let resume_token = b64url_encode(&rtok_bytes);
        let ikm = tls_ikm.unwrap_or(&self.keys.auth_master_secret);
        let frame_mac_key = derive_frame_mac_key(ikm, &sid_bytes, auth_epoch);

        let now = now_ms_auth();
        let mut state = self.inner.lock().expect("auth lock");
        if state.revoked.contains(&principal.principal_id) {
            return Err(WspError::new(
                ErrorCode::Revoked,
                format!("principal {} is revoked", principal.principal_id),
            ));
        }
        state.sessions.retain(|_, s| s.expires_ms > now);
        while state.sessions.len() >= self.keys.max_resume_sessions {
            if let Some(earliest_sid) = state
                .sessions
                .iter()
                .min_by_key(|(_, s)| s.expires_ms)
                .map(|(k, _)| k.clone())
            {
                state.sessions.remove(&earliest_sid);
            } else {
                break;
            }
        }
        state.sessions.insert(
            session_id.clone(),
            ResumeSessionRecord {
                principal: principal.clone(),
                auth_epoch,
                resume_token: resume_token.clone(),
                frame_mac_key,
                expires_ms: now.saturating_add(ttl_ms),
            },
        );
        Ok((session_id, resume_token, frame_mac_key))
    }

    /// Verify a `SessionResume` token bound to `(session_id, auth_epoch)`.
    #[allow(deprecated)]
    pub fn verify_session_resume(
        &self,
        session_id: &str,
        resume_token: &str,
        claimed_epoch: u64,
    ) -> Result<(Principal, u64, [u8; 32]), WspError> {
        let now = now_ms_auth();
        let mut state = self.inner.lock().expect("auth lock");
        let rec_expired = state
            .sessions
            .get(session_id)
            .map(|r| now >= r.expires_ms)
            .unwrap_or(false);
        if rec_expired {
            state.sessions.remove(session_id);
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                "session resume token expired",
            ));
        }
        let rec = state.sessions.get(session_id).ok_or_else(|| {
            WspError::new(ErrorCode::Unauthorized, "unknown or expired session_id")
        })?;
        if state.revoked.contains(&rec.principal.principal_id) {
            return Err(WspError::new(
                ErrorCode::Revoked,
                format!("principal {} is revoked", rec.principal.principal_id),
            ));
        }
        if rec.auth_epoch != claimed_epoch {
            return Err(WspError::new(
                ErrorCode::Unauthorized,
                "session resume auth_epoch mismatch",
            ));
        }
        let min_epoch = state
            .min_principal_epoch
            .get(&rec.principal.principal_id)
            .copied()
            .unwrap_or(1);
        if rec.auth_epoch < min_epoch {
            return Err(WspError::new(
                ErrorCode::Revoked,
                "session resume invalidated by revocation",
            ));
        }
        ring::constant_time::verify_slices_are_equal(
            rec.resume_token.as_bytes(),
            resume_token.as_bytes(),
        )
        .map_err(|_| WspError::new(ErrorCode::Unauthorized, "invalid resume_token"))?;

        Ok((rec.principal.clone(), state.auth_epoch, rec.frame_mac_key))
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
    /// 1. Increments auth_epoch, marks principal revoked, and purges active resume sessions.
    /// 2. Synchronously invokes all registered queue invalidators while holding the lock,
    ///    purging any queued private frames not yet admitted to the transport.
    pub fn revoke(&self, principal_id: &str) -> u64 {
        let mut state = self.inner.lock().expect("auth lock");
        state.revoked.insert(principal_id.to_string());
        state.auth_epoch += 1;
        let new_epoch = state.auth_epoch;
        state
            .min_principal_epoch
            .insert(principal_id.to_string(), new_epoch);
        state
            .sessions
            .retain(|_, s| s.principal.principal_id != principal_id);
        if let Some(cbs) = state.invalidators.remove(principal_id) {
            for (_, cb) in cbs {
                cb();
            }
        }
        new_epoch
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_b64url_rejects_non_canonical_trailing_pad_bits() {
        // Roundtrip sanity across rem == 0, 1, 2
        for len in 0..=16usize {
            let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37)).collect();
            let enc = b64url_encode(&data);
            assert_eq!(b64url_decode(&enc).unwrap(), data);
        }

        // rem == 2: 1 encoded byte -> 4 unused low bits in second char (must be 0)
        assert_eq!(b64url_decode("AA").unwrap(), vec![0x00]);
        assert_eq!(b64url_decode("AQ").unwrap(), vec![0x01]);
        for bad_second in ['B', 'C', 'D', 'E', 'F', 'P', '_'] {
            let s = format!("A{bad_second}");
            let err = b64url_decode(&s).unwrap_err();
            assert_eq!(err.code, ErrorCode::Unauthorized);
            assert!(
                err.message.contains("non-canonical"),
                "expected non-canonical error for {s}, got {err}"
            );
        }

        // rem == 3: 2 encoded bytes -> 2 unused low bits in third char (must be 0)
        assert_eq!(b64url_decode("AAA").unwrap(), vec![0x00, 0x00]);
        assert_eq!(b64url_decode("AAE").unwrap(), vec![0x00, 0x01]);
        for bad_third in ['B', 'C', 'D', 'F', 'G', 'H', '_'] {
            let s = format!("AA{bad_third}");
            let err = b64url_decode(&s).unwrap_err();
            assert_eq!(err.code, ErrorCode::Unauthorized);
            assert!(
                err.message.contains("non-canonical"),
                "expected non-canonical error for {s}, got {err}"
            );
        }

        // Real HS256 CapabilityToken: mutating either unused pad bit of the 43rd signature char
        // must fail deterministically (never silently decode to the identical 32-byte tag).
        const B64URL: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let auth = AuthManager::new_phase0_fixture();
        let p0 = AuthManager::principal_for(0);
        let tok = auth
            .mint_capability_token(&p0, TokenAlg::Hs256, vec!["*".to_string()], 60_000)
            .unwrap();
        let last_idx = tok.len() - 1;
        let orig_byte = tok.as_bytes()[last_idx];
        let orig_val = B64URL.iter().position(|&c| c == orig_byte).unwrap();
        assert_eq!(orig_val & 0x03, 0, "canonical encoder must zero trailing pad bits");

        for mask in [1usize, 2, 3] {
            let mut mutated = tok.clone().into_bytes();
            mutated[last_idx] = B64URL[orig_val ^ mask];
            let mutated_str = String::from_utf8(mutated).unwrap();
            let err = auth.verify_capability_token(&mutated_str, None).unwrap_err();
            assert_eq!(err.code, ErrorCode::Unauthorized);
        }
        assert!(auth.verify_capability_token(&tok, None).is_ok());
    }
}
