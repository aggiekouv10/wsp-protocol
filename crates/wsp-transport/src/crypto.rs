//! Compact 1-RTT Hybrid Post-Quantum Handshake (`X25519 + ML-KEM-768` via
//! NIST FIPS 203 `aws-lc-rs`) and True 0-RTT Encrypted Session Resumption with
//! bounded anti-replay protection.

use crate::packet::{AeadKey, CipherSuite, Direction, PROTOCOL_VERSION, PacketError};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::hkdf::{self, HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use wsp_sec::{ReplayError, ReplayGuard, ZeroizingKey, ct_eq_fixed};

/// Magic prefix for 1-RTT `ClientHello` (`"WSTP"`).
pub const MAGIC_CLIENT_HELLO: [u8; 4] = *b"WSTP";
/// Magic prefix for 1-RTT `ServerHello` (`"WSPS"`).
pub const MAGIC_SERVER_HELLO: [u8; 4] = *b"WSPS";
/// Magic prefix for 0-RTT `ClientHello0Rtt` (`"WSP0"`).
pub const MAGIC_CLIENT_HELLO_0RTT: [u8; 4] = *b"WSP0";
/// Magic prefix for 0-RTT `ServerHello0Rtt` (`"WS0S"`).
pub const MAGIC_SERVER_HELLO_0RTT: [u8; 4] = *b"WS0S";

/// X25519 raw public key length in bytes.
pub const X25519_PUB_LEN: usize = 32;
/// NIST FIPS 203 ML-KEM-768 encapsulation key (public key) length in bytes.
pub const MLKEM768_EK_LEN: usize = 1184;
/// NIST FIPS 203 ML-KEM-768 ciphertext length in bytes.
pub const MLKEM768_CT_LEN: usize = 1088;
/// Handshake nonce length in bytes.
pub const HANDSHAKE_NONCE_LEN: usize = 16;
/// Handshake transcript confirmation tag length in bytes.
pub const CONFIRM_TAG_LEN: usize = 16;
/// Fixed sealed resumption ticket length in bytes (`12B nonce + 52B pt + 16B tag`).
pub const RESUMPTION_TICKET_WIRE_LEN: usize = 80;
/// Default 0-RTT ticket lifetime (10 minutes in milliseconds).
pub const DEFAULT_TICKET_TTL_MS: u64 = 600_000;
/// Maximum number of retired previous 0-RTT ticket keys retained for rolling
/// grace-window decryption in [`ServerCryptoState`].
pub const MAX_PREVIOUS_TICKET_KEYS: usize = 4;
/// Exact wire length of a 1-RTT PQ `ClientHello` datagram (1,241 bytes — single MTU!).
pub const CLIENT_HELLO_WIRE_LEN: usize = 4 + 1 + 4 + HANDSHAKE_NONCE_LEN + X25519_PUB_LEN + MLKEM768_EK_LEN;
/// Exact wire length of a 1-RTT PQ `ServerHello` datagram (1,243 bytes — single MTU!).
pub const SERVER_HELLO_WIRE_LEN: usize =
    4 + 1 + 4 + HANDSHAKE_NONCE_LEN + X25519_PUB_LEN + MLKEM768_CT_LEN + 2 + RESUMPTION_TICKET_WIRE_LEN + CONFIRM_TAG_LEN;

/// Human-readable identifier for the genuine hybrid post-quantum KEM.
pub const PQ_KEM_NAME: &str = "X25519+ML-KEM-768 (FIPS 203 aws-lc-rs)";

/// NIST FIPS 204 ML-DSA-65 public key length in bytes (1,952 bytes).
pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;
/// NIST FIPS 204 ML-DSA-65 signature length in bytes (3,309 bytes).
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;
/// Domain separation label for ML-DSA-65 server transcript authentication.
const MLDSA65_SERVER_AUTH_DOMAIN: &[u8] = b"wsp-tp-v1-mldsa65-server-auth";

#[inline]
fn mldsa65_server_auth_input(transcript_hash: &[u8; 32]) -> [u8; MLDSA65_SERVER_AUTH_DOMAIN.len() + 32] {
    let mut msg = [0u8; MLDSA65_SERVER_AUTH_DOMAIN.len() + 32];
    msg[..MLDSA65_SERVER_AUTH_DOMAIN.len()].copy_from_slice(MLDSA65_SERVER_AUTH_DOMAIN);
    msg[MLDSA65_SERVER_AUTH_DOMAIN.len()..].copy_from_slice(transcript_hash);
    msg
}

/// Fail-closed cryptographic handshake and resumption errors.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("CSPRNG failure")]
    RngFailed,

    #[error("X25519 key agreement failed")]
    X25519Failed,

    #[error("ML-KEM-768 operation failed")]
    MlKemFailed,

    #[error("HKDF key derivation failed")]
    HkdfFailed,

    #[error("malformed handshake message: {0}")]
    MalformedMessage(&'static str),

    #[error("unsupported handshake version: {0}")]
    UnsupportedVersion(u8),

    #[error("cipher suite mismatch")]
    CipherMismatch,

    #[error("handshake confirmation tag verification failed")]
    ConfirmationFailed,

    #[error("resumption ticket decryption or validation failed")]
    InvalidTicket,

    #[error("resumption ticket has expired")]
    TicketExpired,

    #[error("0-RTT replay detected or rejected: {0}")]
    ReplayRejected(#[from] ReplayError),

    #[error("0-RTT early-data authentication failed")]
    EarlyDataAuthFailed,

    #[error("post-quantum ML-DSA-65 server identity authentication failed")]
    ServerIdentityFailed,

    #[error("packet key construction error: {0}")]
    Packet(#[from] PacketError),
}

/// Honest diagnostics emitted for every completed 1-RTT or 0-RTT PQ handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqHandshakeDiagnostics {
    pub pq_kem: String,
    pub cipher: String,
    pub is_0rtt: bool,
    pub handshake_wire_bytes: usize,
    pub handshake_us: u64,
    pub pq_server_authenticated: bool,
}

/// Long-lived Post-Quantum server signing identity backed by **NIST FIPS 204 ML-DSA-65**.
///
/// Signs the SHA-256 handshake transcript hash with domain separation
/// (`b"wsp-tp-v1-mldsa65-server-auth" || transcript_hash`) to defeat active
/// quantum man-in-the-middle attacks.
pub struct PqServerIdentity {
    sk: ml_dsa_65::PrivateKey,
    pk_bytes: Vec<u8>,
}

impl std::fmt::Debug for PqServerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqServerIdentity")
            .field("sk", &"[REDACTED]")
            .field("pk_len", &self.pk_bytes.len())
            .finish()
    }
}

impl PqServerIdentity {
    /// Generates a fresh NIST FIPS 204 ML-DSA-65 server identity keypair.
    pub fn generate() -> Result<Self, CryptoError> {
        let (pk, sk) = ml_dsa_65::try_keygen().map_err(|_| CryptoError::RngFailed)?;
        let pk_bytes = pk.into_bytes().to_vec();
        Ok(Self { sk, pk_bytes })
    }

    /// Returns the serialized 1,952-byte FIPS 204 ML-DSA-65 public key.
    #[inline]
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.pk_bytes
    }

    /// Signs `b"wsp-tp-v1-mldsa65-server-auth" || transcript_hash`, returning the
    /// 3,309-byte FIPS 204 ML-DSA-65 signature.
    pub fn sign_transcript(&self, transcript_hash: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        let msg = mldsa65_server_auth_input(transcript_hash);
        let sig = self
            .sk
            .try_sign(&msg, MLDSA65_SERVER_AUTH_DOMAIN)
            .map_err(|_| CryptoError::ServerIdentityFailed)?;
        Ok(sig.to_vec())
    }

    /// Strictly fail-closed verification of a server's FIPS 204 ML-DSA-65 transcript signature.
    pub fn verify_server_transcript(
        pk_bytes: &[u8],
        transcript_hash: &[u8; 32],
        sig_bytes: &[u8],
    ) -> Result<(), CryptoError> {
        let pk_arr: [u8; MLDSA65_PK_LEN] = pk_bytes
            .try_into()
            .map_err(|_| CryptoError::ServerIdentityFailed)?;
        let sig_arr: [u8; MLDSA65_SIG_LEN] = sig_bytes
            .try_into()
            .map_err(|_| CryptoError::ServerIdentityFailed)?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| CryptoError::ServerIdentityFailed)?;
        let msg = mldsa65_server_auth_input(transcript_hash);
        if pk.verify(&msg, &sig_arr, MLDSA65_SERVER_AUTH_DOMAIN) {
            Ok(())
        } else {
            Err(CryptoError::ServerIdentityFailed)
        }
    }
}

/// Strictly fail-closed verification of a server's FIPS 204 ML-DSA-65 signature over
/// the 32-byte handshake transcript hash.
pub fn verify_server_transcript(
    pk_bytes: &[u8],
    transcript_hash: &[u8; 32],
    sig_bytes: &[u8],
) -> Result<(), CryptoError> {
    PqServerIdentity::verify_server_transcript(pk_bytes, transcript_hash, sig_bytes)
}

/// Opaque client-held 0-RTT resumption ticket and its post-quantum PSK.
#[derive(Clone)]
pub struct ResumptionTicket {
    pub ticket_bytes: Vec<u8>,
    pub resumption_psk: ZeroizingKey<32>,
    pub cipher: CipherSuite,
    pub server_conn_id: u32,
}

impl std::fmt::Debug for ResumptionTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResumptionTicket")
            .field("ticket_len", &self.ticket_bytes.len())
            .field("resumption_psk", &"[REDACTED]")
            .field("cipher", &self.cipher)
            .finish()
    }
}

/// Derived directional session key material for an established connection.
pub struct SessionKeys {
    pub cipher: CipherSuite,
    pub conn_id: u32,
    pub c2s_key: AeadKey,
    pub s2c_key: AeadKey,
    pub c2s_raw: ZeroizingKey<32>,
    pub s2c_raw: ZeroizingKey<32>,
    pub resumption_psk: ZeroizingKey<32>,
    pub confirm_tag: [u8; CONFIRM_TAG_LEN],
    pub transcript_hash: [u8; 32],
}

impl SessionKeys {
    /// Returns the transmit key for the given wire direction.
    #[inline]
    pub fn key_for(&self, dir: Direction) -> &AeadKey {
        match dir {
            Direction::ClientToServer => &self.c2s_key,
            Direction::ServerToClient => &self.s2c_key,
        }
    }

    /// Derives strictly forward-secret next-epoch directional traffic keys via
    /// HKDF-SHA256 (`info = b"wsp-tp-v1-key-update"`).
    ///
    /// Both `c2s_raw` and `s2c_raw` are held in [`ZeroizingKey<32>`] so dropping
    /// the previous epoch's [`SessionKeys`] zeroizes prior traffic secrets.
    pub fn ratchet_next_epoch(&self) -> Result<SessionKeys, CryptoError> {
        let salt = self.conn_id.to_be_bytes();
        let next_c2s_raw = hkdf_derive_32(
            &salt,
            self.c2s_raw.as_bytes(),
            b"wsp-tp-v1-key-update",
        )?;
        let next_s2c_raw = hkdf_derive_32(
            &salt,
            self.s2c_raw.as_bytes(),
            b"wsp-tp-v1-key-update",
        )?;
        let next_c2s_key = AeadKey::new(self.cipher, next_c2s_raw.as_bytes())?;
        let next_s2c_key = AeadKey::new(self.cipher, next_s2c_raw.as_bytes())?;
        Ok(SessionKeys {
            cipher: self.cipher,
            conn_id: self.conn_id,
            c2s_key: next_c2s_key,
            s2c_key: next_s2c_key,
            c2s_raw: next_c2s_raw,
            s2c_raw: next_s2c_raw,
            resumption_psk: self.resumption_psk.clone(),
            confirm_tag: self.confirm_tag,
            transcript_hash: self.transcript_hash,
        })
    }
}

/// Server-side rotating ticket AEAD key store + bounded 0-RTT anti-replay guard
/// + NIST FIPS 204 ML-DSA-65 server identity.
pub struct ServerCryptoState {
    current_ticket_key: ZeroizingKey<32>,
    previous_ticket_keys: VecDeque<ZeroizingKey<32>>,
    ticket_ttl_ms: u64,
    replay_guard: ReplayGuard,
    pq_identity: PqServerIdentity,
    rng: SystemRandom,
}

impl ServerCryptoState {
    /// Initializes fresh random ticket encryption keys, bounded replay guard,
    /// and a NIST FIPS 204 ML-DSA-65 server identity keypair.
    pub fn new(max_replay_entries: usize) -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let mut raw = [0u8; 32];
        rng.fill(&mut raw).map_err(|_| CryptoError::RngFailed)?;
        let pq_identity = PqServerIdentity::generate()?;
        Ok(Self {
            current_ticket_key: ZeroizingKey::new(raw),
            previous_ticket_keys: VecDeque::with_capacity(MAX_PREVIOUS_TICKET_KEYS),
            ticket_ttl_ms: DEFAULT_TICKET_TTL_MS,
            replay_guard: ReplayGuard::new(max_replay_entries.max(1024)),
            pq_identity,
            rng,
        })
    }

    /// Returns the server's serialized 1,952-byte FIPS 204 ML-DSA-65 public key.
    #[inline]
    pub fn pq_identity_public_key(&self) -> &[u8] {
        self.pq_identity.public_key_bytes()
    }

    /// Signs a session's 32-byte handshake transcript hash with the server's
    /// FIPS 204 ML-DSA-65 identity key.
    pub fn sign_session_transcript(&self, transcript_hash: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
        self.pq_identity.sign_transcript(transcript_hash)
    }

    /// Rotates the server ticket key while retaining up to [`MAX_PREVIOUS_TICKET_KEYS`] (4)
    /// prior keys for seamless multi-step rolling resumption. Any evicted key beyond
    /// capacity is immediately dropped and zeroized.
    pub fn rotate_ticket_key(&mut self) -> Result<(), CryptoError> {
        let mut raw = [0u8; 32];
        self.rng.fill(&mut raw).map_err(|_| CryptoError::RngFailed)?;
        let prev = std::mem::replace(&mut self.current_ticket_key, ZeroizingKey::new(raw));
        self.previous_ticket_keys.push_front(prev);
        while self.previous_ticket_keys.len() > MAX_PREVIOUS_TICKET_KEYS {
            let _ = self.previous_ticket_keys.pop_back();
        }
        Ok(())
    }

    /// Immediately drops and zeroizes all retained previous grace-window ticket keys
    /// (e.g., on emergency key compromise revocation).
    pub fn revoke_previous_ticket_keys(&mut self) {
        self.previous_ticket_keys.clear();
    }

    /// Number of prior ticket keys currently retained in the bounded grace ring.
    #[inline]
    pub fn previous_ticket_key_count(&self) -> usize {
        self.previous_ticket_keys.len()
    }

    /// Total 0-RTT replay attempts rejected by the server's [`ReplayGuard`].
    #[inline]
    pub fn total_rejected_replays(&self) -> u64 {
        self.replay_guard.total_rejected_replays()
    }

    /// Seals a 52-byte resumption ticket payload into an 80-byte AEAD ticket.
    fn seal_ticket(
        &self,
        cipher: CipherSuite,
        resumption_psk: &ZeroizingKey<32>,
        now_ms: u64,
    ) -> Result<[u8; RESUMPTION_TICKET_WIRE_LEN], CryptoError> {
        let expires_at_ms = now_ms.saturating_add(self.ticket_ttl_ms);
        let mut nonce_bytes = [0u8; 12];
        self.rng
            .fill(&mut nonce_bytes)
            .map_err(|_| CryptoError::RngFailed)?;

        let mut pt = [0u8; 52];
        pt[0..8].copy_from_slice(&now_ms.to_be_bytes());
        pt[8..16].copy_from_slice(&expires_at_ms.to_be_bytes());
        pt[16] = cipher as u8;
        pt[20..52].copy_from_slice(resumption_psk.as_bytes());

        let unbound = UnboundKey::new(&aead::AES_256_GCM, self.current_ticket_key.as_bytes())
            .map_err(|_| CryptoError::InvalidTicket)?;
        let key = LessSafeKey::new(unbound);
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(b"wsp-tp-ticket-v1"),
                &mut pt,
            )
            .map_err(|_| CryptoError::InvalidTicket)?;

        let mut wire = [0u8; RESUMPTION_TICKET_WIRE_LEN];
        wire[0..12].copy_from_slice(&nonce_bytes);
        wire[12..64].copy_from_slice(&pt);
        wire[64..80].copy_from_slice(tag.as_ref());
        Ok(wire)
    }

    /// Opens an 80-byte sealed ticket using current or previous rotating ticket key.
    fn open_ticket(
        &self,
        ticket_wire: &[u8],
        now_ms: u64,
    ) -> Result<(CipherSuite, ZeroizingKey<32>, u64), CryptoError> {
        if ticket_wire.len() != RESUMPTION_TICKET_WIRE_LEN {
            return Err(CryptoError::InvalidTicket);
        }

        let try_key = |raw_key: &[u8; 32]| -> Option<[u8; 52]> {
            let unbound = UnboundKey::new(&aead::AES_256_GCM, raw_key).ok()?;
            let key = LessSafeKey::new(unbound);
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes.copy_from_slice(&ticket_wire[0..12]);
            let mut buf = [0u8; 68];
            buf.copy_from_slice(&ticket_wire[12..80]);
            let pt = key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce_bytes),
                    Aad::from(b"wsp-tp-ticket-v1"),
                    &mut buf,
                )
                .ok()?;
            if pt.len() != 52 {
                wsp_sec::zeroize_slice(&mut buf);
                return None;
            }
            let mut out = [0u8; 52];
            out.copy_from_slice(pt);
            wsp_sec::zeroize_slice(&mut buf);
            Some(out)
        };

        let mut pt = try_key(self.current_ticket_key.as_bytes())
            .or_else(|| {
                self.previous_ticket_keys
                    .iter()
                    .find_map(|k| try_key(k.as_bytes()))
            })
            .ok_or(CryptoError::InvalidTicket)?;

        let _issued_at_ms = u64::from_be_bytes(pt[0..8].try_into().unwrap());
        let expires_at_ms = u64::from_be_bytes(pt[8..16].try_into().unwrap());
        if expires_at_ms <= now_ms {
            wsp_sec::zeroize_slice(&mut pt);
            return Err(CryptoError::TicketExpired);
        }
        let cipher_res = CipherSuite::try_from(pt[16]).map_err(|_| CryptoError::InvalidTicket);
        let psk_opt = ZeroizingKey::<32>::try_from_slice(&pt[20..52]);
        wsp_sec::zeroize_slice(&mut pt);
        let cipher = cipher_res?;
        let psk = psk_opt.ok_or(CryptoError::InvalidTicket)?;
        Ok((cipher, psk, expires_at_ms))
    }

    /// Processes a 1-RTT PQ `ClientHello` and returns `(ServerHello bytes, SessionKeys)`.
    pub fn handle_client_hello_1rtt(
        &mut self,
        client_hello_wire: &[u8],
    ) -> Result<(Vec<u8>, SessionKeys), CryptoError> {
        let ch = parse_client_hello(client_hello_wire)?;
        let now_ms = unix_now_ms();

        // 1. Server ephemeral X25519 key agreement
        let srv_x25519 =
            EphemeralPrivateKey::generate(&X25519, &self.rng).map_err(|_| CryptoError::X25519Failed)?;
        let srv_x25519_pub = srv_x25519
            .compute_public_key()
            .map_err(|_| CryptoError::X25519Failed)?;
        let x25519_ss = agree_ephemeral_bytes(srv_x25519, &ch.x25519_pub)?;

        // 2. Genuine FIPS 203 ML-KEM-768 encapsulation against client's 1184B EK
        let ek = EncapsulationKey::new(&ML_KEM_768, &ch.mlkem768_ek)
            .map_err(|_| CryptoError::MlKemFailed)?;
        let (ct, mlkem_ss) = ek.encapsulate().map_err(|_| CryptoError::MlKemFailed)?;
        let ct_bytes = ct.as_ref();
        if ct_bytes.len() != MLKEM768_CT_LEN || mlkem_ss.as_ref().len() != 32 {
            return Err(CryptoError::MlKemFailed);
        }

        // 3. Generate server conn_id & nonce
        let mut srv_nonce = [0u8; HANDSHAKE_NONCE_LEN];
        let mut cid_bytes = [0u8; 4];
        self.rng
            .fill(&mut srv_nonce)
            .map_err(|_| CryptoError::RngFailed)?;
        self.rng
            .fill(&mut cid_bytes)
            .map_err(|_| CryptoError::RngFailed)?;
        let server_conn_id = u32::from_be_bytes(cid_bytes).max(1);

        // 4. Hybrid IKM = X25519_SS || MLKEM768_SS (64 bytes)
        let mut ikm = [0u8; 64];
        ikm[0..32].copy_from_slice(x25519_ss.as_bytes());
        ikm[32..64].copy_from_slice(mlkem_ss.as_ref());

        // Pre-derive resumption PSK from hybrid IKM + nonces so the ticket itself is bound in ServerHello!
        let pre_salt = hash_two(&ch.client_nonce, &srv_nonce);
        let resumption_psk = hkdf_derive_32(&pre_salt, &ikm, b"wsp-tp-v1-resumption-psk")?;
        let ticket_wire = self.seal_ticket(ch.cipher, &resumption_psk, now_ms)?;

        // 5. Build ServerHello without confirm_tag
        let mut sh_wire = Vec::with_capacity(SERVER_HELLO_WIRE_LEN);
        sh_wire.extend_from_slice(&MAGIC_SERVER_HELLO);
        sh_wire.push(encode_ver_cipher(PROTOCOL_VERSION, ch.cipher));
        sh_wire.extend_from_slice(&server_conn_id.to_be_bytes());
        sh_wire.extend_from_slice(&srv_nonce);
        sh_wire.extend_from_slice(srv_x25519_pub.as_ref());
        sh_wire.extend_from_slice(ct_bytes);
        sh_wire.extend_from_slice(&(RESUMPTION_TICKET_WIRE_LEN as u16).to_be_bytes());
        sh_wire.extend_from_slice(&ticket_wire);

        // 6. Transcript hash = SHA256(ClientHello || ServerHello_without_tag)
        let transcript = transcript_hash(client_hello_wire, &sh_wire);
        let session = derive_session_keys(
            ch.cipher,
            server_conn_id,
            &ikm,
            &transcript,
            resumption_psk,
        )?;
        sh_wire.extend_from_slice(&session.confirm_tag);
        debug_assert_eq!(sh_wire.len(), SERVER_HELLO_WIRE_LEN);

        wsp_sec::zeroize_slice(&mut ikm);
        Ok((sh_wire, session))
    }

    /// Processes a 0-RTT `ClientHello0Rtt` with strict anti-replay enforcement.
    ///
    /// Returns `(SessionKeys, optional_decrypted_early_payload, pending_0rtt_server_reply_builder)`.
    /// The caller may process the early payload immediately and call
    /// [`Server0RttResponseBuilder::finish`] with an optional early reply to
    /// produce the compact `ServerHello0Rtt` datagram!
    pub fn handle_client_hello_0rtt(
        &mut self,
        client_hello_0rtt_wire: &[u8],
    ) -> Result<(SessionKeys, Option<Vec<u8>>, Server0RttResponseBuilder), CryptoError> {
        let parsed = parse_client_hello_0rtt(client_hello_0rtt_wire)?;
        let now_ms = unix_now_ms();

        // 1. Open and validate the server-issued ticket
        let (ticket_cipher, psk, expires_at_ms) = self.open_ticket(parsed.ticket, now_ms)?;
        if ticket_cipher != parsed.cipher {
            return Err(CryptoError::CipherMismatch);
        }

        // 2. Fail-closed anti-replay check on client_nonce via wsp_sec::ReplayGuard
        let nonce_jti = hex_encode_16(&parsed.client_nonce);
        self.replay_guard
            .check_and_insert(&nonce_jti, expires_at_ms, now_ms)?;

        // 3. Decrypt optional 0-RTT early payload immediately (0.5-RTT delivery!)
        let early_payload = if parsed.early_data_ct.is_empty() {
            None
        } else {
            let early_key_raw = hkdf_derive_32(
                &parsed.client_nonce,
                psk.as_bytes(),
                b"wsp-tp-v1-0rtt-early-data",
            )?;
            let unbound =
                UnboundKey::new(parsed.cipher.ring_algorithm(), early_key_raw.as_bytes())
                    .map_err(|_| CryptoError::EarlyDataAuthFailed)?;
            let aead = LessSafeKey::new(unbound);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&parsed.client_nonce[..12]);
            let mut ct_buf = parsed.early_data_ct.to_vec();
            let pt = aead
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(parsed.aad_prefix),
                    &mut ct_buf,
                )
                .map_err(|_| CryptoError::EarlyDataAuthFailed)?;
            Some(pt.to_vec())
        };

        // 4. Fresh ephemeral X25519 + PQ-derived PSK -> forward-secret session keys
        let srv_x25519 =
            EphemeralPrivateKey::generate(&X25519, &self.rng).map_err(|_| CryptoError::X25519Failed)?;
        let srv_x25519_pub_obj = srv_x25519
            .compute_public_key()
            .map_err(|_| CryptoError::X25519Failed)?;
        let mut srv_x25519_pub = [0u8; X25519_PUB_LEN];
        srv_x25519_pub.copy_from_slice(srv_x25519_pub_obj.as_ref());
        let x25519_ss = agree_ephemeral_bytes(srv_x25519, &parsed.x25519_pub)?;

        let mut srv_nonce = [0u8; HANDSHAKE_NONCE_LEN];
        let mut cid_bytes = [0u8; 4];
        self.rng
            .fill(&mut srv_nonce)
            .map_err(|_| CryptoError::RngFailed)?;
        self.rng
            .fill(&mut cid_bytes)
            .map_err(|_| CryptoError::RngFailed)?;
        let server_conn_id = u32::from_be_bytes(cid_bytes).max(1);

        let mut ikm = [0u8; 64];
        ikm[0..32].copy_from_slice(x25519_ss.as_bytes());
        ikm[32..64].copy_from_slice(psk.as_bytes());

        // Rotate a fresh resumption PSK & ticket
        let pre_salt = hash_two(&parsed.client_nonce, &srv_nonce);
        let new_psk = hkdf_derive_32(&pre_salt, &ikm, b"wsp-tp-v1-resumption-psk")?;
        let new_ticket_wire = self.seal_ticket(parsed.cipher, &new_psk, now_ms)?;

        // Derive the early-reply encryption key & session keys using a deterministic
        // ServerHello0Rtt prefix (before early_reply_ct & confirm_tag) so session keys
        // are available immediately.
        let mut sh_prefix = Vec::with_capacity(4 + 1 + 4 + 16 + 32 + 2 + RESUMPTION_TICKET_WIRE_LEN);
        sh_prefix.extend_from_slice(&MAGIC_SERVER_HELLO_0RTT);
        sh_prefix.push(encode_ver_cipher(PROTOCOL_VERSION, parsed.cipher));
        sh_prefix.extend_from_slice(&server_conn_id.to_be_bytes());
        sh_prefix.extend_from_slice(&srv_nonce);
        sh_prefix.extend_from_slice(&srv_x25519_pub);
        sh_prefix.extend_from_slice(&(RESUMPTION_TICKET_WIRE_LEN as u16).to_be_bytes());
        sh_prefix.extend_from_slice(&new_ticket_wire);

        let transcript = transcript_hash(client_hello_0rtt_wire, &sh_prefix);
        let session = derive_session_keys(
            parsed.cipher,
            server_conn_id,
            &ikm,
            &transcript,
            new_psk,
        )?;
        wsp_sec::zeroize_slice(&mut ikm);

        let builder = Server0RttResponseBuilder {
            cipher: parsed.cipher,
            sh_prefix,
            s2c_raw: session.s2c_raw.clone(),
            srv_nonce,
            confirm_tag: session.confirm_tag,
        };

        Ok((session, early_payload, builder))
    }
}

/// Finalizer for `ServerHello0Rtt`, optionally sealing an immediate early reply.
pub struct Server0RttResponseBuilder {
    cipher: CipherSuite,
    sh_prefix: Vec<u8>,
    s2c_raw: ZeroizingKey<32>,
    srv_nonce: [u8; HANDSHAKE_NONCE_LEN],
    confirm_tag: [u8; CONFIRM_TAG_LEN],
}

impl Server0RttResponseBuilder {
    /// Serializes `ServerHello0Rtt`, encrypting `early_reply` if provided.
    pub fn finish(self, early_reply: Option<&[u8]>) -> Result<Vec<u8>, CryptoError> {
        let mut out = self.sh_prefix;
        if let Some(reply_pt) = early_reply {
            if reply_pt.len() > (u16::MAX as usize) - 16 {
                return Err(CryptoError::MalformedMessage("early reply too large"));
            }
            let unbound = UnboundKey::new(self.cipher.ring_algorithm(), self.s2c_raw.as_bytes())
                .map_err(|_| CryptoError::EarlyDataAuthFailed)?;
            let aead = LessSafeKey::new(unbound);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&self.srv_nonce[..12]);
            let mut ct = reply_pt.to_vec();
            let tag = aead
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&self.confirm_tag),
                    &mut ct,
                )
                .map_err(|_| CryptoError::EarlyDataAuthFailed)?;
            ct.extend_from_slice(tag.as_ref());
            out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
            out.extend_from_slice(&ct);
        } else {
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        out.extend_from_slice(&self.confirm_tag);
        Ok(out)
    }
}

/// Client-side in-flight state for a 1-RTT hybrid PQ (`X25519 + ML-KEM-768`) handshake.
pub struct ClientHandshake1Rtt {
    cipher: CipherSuite,
    client_nonce: [u8; HANDSHAKE_NONCE_LEN],
    client_hello_wire: Vec<u8>,
    x25519_priv: EphemeralPrivateKey,
    mlkem_dk: DecapsulationKey,
}

impl ClientHandshake1Rtt {
    /// Generates fresh ephemeral `X25519` + FIPS 203 `ML-KEM-768` keypairs and
    /// serializes the compact 1,241-byte `ClientHello` datagram.
    pub fn initiate(cipher: CipherSuite) -> Result<(Self, Vec<u8>), CryptoError> {
        let rng = SystemRandom::new();
        let mut client_nonce = [0u8; HANDSHAKE_NONCE_LEN];
        let mut cid_bytes = [0u8; 4];
        rng.fill(&mut client_nonce)
            .map_err(|_| CryptoError::RngFailed)?;
        rng.fill(&mut cid_bytes)
            .map_err(|_| CryptoError::RngFailed)?;
        let client_conn_id = u32::from_be_bytes(cid_bytes).max(1);

        // 1. X25519 ephemeral keypair
        let x25519_priv =
            EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| CryptoError::X25519Failed)?;
        let x25519_pub = x25519_priv
            .compute_public_key()
            .map_err(|_| CryptoError::X25519Failed)?;

        // 2. Genuine FIPS 203 ML-KEM-768 keypair via aws-lc-rs
        let mlkem_dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| CryptoError::MlKemFailed)?;
        let mlkem_ek = mlkem_dk
            .encapsulation_key()
            .map_err(|_| CryptoError::MlKemFailed)?;
        let mlkem_ek_bytes = mlkem_ek
            .key_bytes()
            .map_err(|_| CryptoError::MlKemFailed)?;
        if mlkem_ek_bytes.as_ref().len() != MLKEM768_EK_LEN {
            return Err(CryptoError::MlKemFailed);
        }

        // 3. Serialize single-MTU ClientHello (1,241 bytes)
        let mut wire = Vec::with_capacity(CLIENT_HELLO_WIRE_LEN);
        wire.extend_from_slice(&MAGIC_CLIENT_HELLO);
        wire.push(encode_ver_cipher(PROTOCOL_VERSION, cipher));
        wire.extend_from_slice(&client_conn_id.to_be_bytes());
        wire.extend_from_slice(&client_nonce);
        wire.extend_from_slice(x25519_pub.as_ref());
        wire.extend_from_slice(mlkem_ek_bytes.as_ref());
        debug_assert_eq!(wire.len(), CLIENT_HELLO_WIRE_LEN);

        let state = Self {
            cipher,
            client_nonce,
            client_hello_wire: wire.clone(),
            x25519_priv,
            mlkem_dk,
        };
        Ok((state, wire))
    }

    /// Completes the 1-RTT PQ handshake from the server's `ServerHello` datagram,
    /// verifies the transcript confirmation tag in constant time (`wsp_sec::ct_eq_fixed`),
    /// and returns `(SessionKeys, ResumptionTicket, total_wire_bytes)`.
    pub fn finish(
        self,
        server_hello_wire: &[u8],
    ) -> Result<(SessionKeys, ResumptionTicket, usize), CryptoError> {
        let sh = parse_server_hello(server_hello_wire)?;
        if sh.cipher != self.cipher {
            return Err(CryptoError::CipherMismatch);
        }

        // 1. Complete X25519 agreement
        let x25519_ss = agree_ephemeral_bytes(self.x25519_priv, &sh.x25519_pub)?;

        // 2. Complete ML-KEM-768 decapsulation
        let mlkem_ss = self
            .mlkem_dk
            .decapsulate(Ciphertext::from(sh.mlkem768_ct.as_slice()))
            .map_err(|_| CryptoError::MlKemFailed)?;
        if mlkem_ss.as_ref().len() != 32 {
            return Err(CryptoError::MlKemFailed);
        }

        // 3. Combine hybrid IKM = X25519_SS || MLKEM768_SS
        let mut ikm = [0u8; 64];
        ikm[0..32].copy_from_slice(x25519_ss.as_bytes());
        ikm[32..64].copy_from_slice(mlkem_ss.as_ref());

        let pre_salt = hash_two(&self.client_nonce, &sh.server_nonce);
        let resumption_psk = hkdf_derive_32(&pre_salt, &ikm, b"wsp-tp-v1-resumption-psk")?;

        let sh_without_tag = &server_hello_wire[..server_hello_wire.len() - CONFIRM_TAG_LEN];
        let transcript = transcript_hash(&self.client_hello_wire, sh_without_tag);
        let session = derive_session_keys(
            self.cipher,
            sh.server_conn_id,
            &ikm,
            &transcript,
            resumption_psk.clone(),
        )?;
        wsp_sec::zeroize_slice(&mut ikm);

        // Constant-time verification of server confirmation tag!
        if !ct_eq_fixed(&session.confirm_tag, &sh.confirm_tag) {
            return Err(CryptoError::ConfirmationFailed);
        }

        let total_wire_bytes = self.client_hello_wire.len() + server_hello_wire.len();
        let ticket = ResumptionTicket {
            ticket_bytes: sh.ticket.to_vec(),
            resumption_psk,
            cipher: self.cipher,
            server_conn_id: sh.server_conn_id,
        };

        Ok((session, ticket, total_wire_bytes))
    }
}

/// Client-side in-flight state for true 0-RTT encrypted resumption.
pub struct ClientHandshake0Rtt {
    cipher: CipherSuite,
    client_nonce: [u8; HANDSHAKE_NONCE_LEN],
    client_hello_wire: Vec<u8>,
    x25519_priv: EphemeralPrivateKey,
    psk: ZeroizingKey<32>,
}

impl ClientHandshake0Rtt {
    /// Initiates a 0-RTT resumption datagram carrying the sealed ticket and
    /// optional encrypted early payload (delivered to the server in 0.5 RTT).
    pub fn initiate(
        ticket: &ResumptionTicket,
        early_payload: &[u8],
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let rng = SystemRandom::new();
        let mut client_nonce = [0u8; HANDSHAKE_NONCE_LEN];
        let mut cid_bytes = [0u8; 4];
        rng.fill(&mut client_nonce)
            .map_err(|_| CryptoError::RngFailed)?;
        rng.fill(&mut cid_bytes)
            .map_err(|_| CryptoError::RngFailed)?;
        let client_conn_id = u32::from_be_bytes(cid_bytes).max(1);

        let x25519_priv =
            EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| CryptoError::X25519Failed)?;
        let x25519_pub = x25519_priv
            .compute_public_key()
            .map_err(|_| CryptoError::X25519Failed)?;

        if ticket.ticket_bytes.len() > u16::MAX as usize {
            return Err(CryptoError::InvalidTicket);
        }
        if !early_payload.is_empty() && early_payload.len() > (u16::MAX as usize) - 16 {
            return Err(CryptoError::MalformedMessage("early payload too large"));
        }

        let mut wire = Vec::with_capacity(
            4 + 1 + 4 + HANDSHAKE_NONCE_LEN + X25519_PUB_LEN + 2 + ticket.ticket_bytes.len() + 2 + early_payload.len() + 16,
        );
        wire.extend_from_slice(&MAGIC_CLIENT_HELLO_0RTT);
        wire.push(encode_ver_cipher(PROTOCOL_VERSION, ticket.cipher));
        wire.extend_from_slice(&client_conn_id.to_be_bytes());
        wire.extend_from_slice(&client_nonce);
        wire.extend_from_slice(x25519_pub.as_ref());
        wire.extend_from_slice(&(ticket.ticket_bytes.len() as u16).to_be_bytes());
        wire.extend_from_slice(&ticket.ticket_bytes);

        if early_payload.is_empty() {
            wire.extend_from_slice(&0u16.to_be_bytes());
        } else {
            let ct_len = early_payload.len() + 16;
            wire.extend_from_slice(&(ct_len as u16).to_be_bytes());
            let aad_len = wire.len();

            let early_key_raw = hkdf_derive_32(
                &client_nonce,
                ticket.resumption_psk.as_bytes(),
                b"wsp-tp-v1-0rtt-early-data",
            )?;
            let unbound =
                UnboundKey::new(ticket.cipher.ring_algorithm(), early_key_raw.as_bytes())
                    .map_err(|_| CryptoError::EarlyDataAuthFailed)?;
            let aead = LessSafeKey::new(unbound);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&client_nonce[..12]);
            let mut ct = early_payload.to_vec();
            let tag = aead
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&wire[..aad_len]),
                    &mut ct,
                )
                .map_err(|_| CryptoError::EarlyDataAuthFailed)?;
            wire.extend_from_slice(&ct);
            wire.extend_from_slice(tag.as_ref());
        }

        let state = Self {
            cipher: ticket.cipher,
            client_nonce,
            client_hello_wire: wire.clone(),
            x25519_priv,
            psk: ticket.resumption_psk.clone(),
        };
        Ok((state, wire))
    }

    /// Completes the 0-RTT resumption from `ServerHello0Rtt`, verifying the
    /// transcript confirmation tag and decrypting any immediate early reply.
    #[allow(clippy::type_complexity)]
    pub fn finish(
        self,
        server_hello_0rtt_wire: &[u8],
    ) -> Result<(SessionKeys, ResumptionTicket, Option<Vec<u8>>, usize), CryptoError> {
        let sh = parse_server_hello_0rtt(server_hello_0rtt_wire)?;
        if sh.cipher != self.cipher {
            return Err(CryptoError::CipherMismatch);
        }

        let x25519_ss = agree_ephemeral_bytes(self.x25519_priv, &sh.x25519_pub)?;
        let mut ikm = [0u8; 64];
        ikm[0..32].copy_from_slice(x25519_ss.as_bytes());
        ikm[32..64].copy_from_slice(self.psk.as_bytes());

        let pre_salt = hash_two(&self.client_nonce, &sh.server_nonce);
        let new_psk = hkdf_derive_32(&pre_salt, &ikm, b"wsp-tp-v1-resumption-psk")?;

        let transcript = transcript_hash(&self.client_hello_wire, sh.prefix_for_transcript);
        let session = derive_session_keys(
            self.cipher,
            sh.server_conn_id,
            &ikm,
            &transcript,
            new_psk.clone(),
        )?;
        wsp_sec::zeroize_slice(&mut ikm);

        if !ct_eq_fixed(&session.confirm_tag, &sh.confirm_tag) {
            return Err(CryptoError::ConfirmationFailed);
        }

        let early_reply = if sh.early_reply_ct.is_empty() {
            None
        } else {
            let unbound = UnboundKey::new(self.cipher.ring_algorithm(), session.s2c_raw.as_bytes())
                .map_err(|_| CryptoError::EarlyDataAuthFailed)?;
            let aead = LessSafeKey::new(unbound);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&sh.server_nonce[..12]);
            let mut ct_buf = sh.early_reply_ct.to_vec();
            let pt = aead
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&session.confirm_tag),
                    &mut ct_buf,
                )
                .map_err(|_| CryptoError::EarlyDataAuthFailed)?;
            Some(pt.to_vec())
        };

        let total_wire_bytes = self.client_hello_wire.len() + server_hello_0rtt_wire.len();
        let ticket = ResumptionTicket {
            ticket_bytes: sh.new_ticket.to_vec(),
            resumption_psk: new_psk,
            cipher: self.cipher,
            server_conn_id: sh.server_conn_id,
        };
        Ok((session, ticket, early_reply, total_wire_bytes))
    }
}

/// Identifies handshake datagram type by its 4-byte magic prefix.
#[inline]
pub fn is_client_hello_1rtt(buf: &[u8]) -> bool {
    buf.len() >= 4 && buf[..4] == MAGIC_CLIENT_HELLO
}

/// Identifies 0-RTT resumption datagram by its 4-byte magic prefix.
#[inline]
pub fn is_client_hello_0rtt(buf: &[u8]) -> bool {
    buf.len() >= 4 && buf[..4] == MAGIC_CLIENT_HELLO_0RTT
}

// ============================================================================
// Internal Wire Parsing & HKDF Key Schedule Helpers
// ============================================================================

struct ParsedClientHello {
    cipher: CipherSuite,
    _client_conn_id: u32,
    client_nonce: [u8; HANDSHAKE_NONCE_LEN],
    x25519_pub: [u8; X25519_PUB_LEN],
    mlkem768_ek: [u8; MLKEM768_EK_LEN],
}

struct ParsedServerHello<'a> {
    cipher: CipherSuite,
    server_conn_id: u32,
    server_nonce: [u8; HANDSHAKE_NONCE_LEN],
    x25519_pub: [u8; X25519_PUB_LEN],
    mlkem768_ct: [u8; MLKEM768_CT_LEN],
    ticket: &'a [u8],
    confirm_tag: [u8; CONFIRM_TAG_LEN],
}

struct ParsedClientHello0Rtt<'a> {
    cipher: CipherSuite,
    _client_conn_id: u32,
    client_nonce: [u8; HANDSHAKE_NONCE_LEN],
    x25519_pub: [u8; X25519_PUB_LEN],
    ticket: &'a [u8],
    aad_prefix: &'a [u8],
    early_data_ct: &'a [u8],
}

struct ParsedServerHello0Rtt<'a> {
    cipher: CipherSuite,
    server_conn_id: u32,
    server_nonce: [u8; HANDSHAKE_NONCE_LEN],
    x25519_pub: [u8; X25519_PUB_LEN],
    new_ticket: &'a [u8],
    prefix_for_transcript: &'a [u8],
    early_reply_ct: &'a [u8],
    confirm_tag: [u8; CONFIRM_TAG_LEN],
}

#[inline]
const fn encode_ver_cipher(version: u8, cipher: CipherSuite) -> u8 {
    ((cipher as u8) << 4) | (version & 0x0F)
}

#[inline]
fn decode_ver_cipher(byte: u8) -> Result<(u8, CipherSuite), CryptoError> {
    let version = byte & 0x0F;
    if version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion(version));
    }
    let cipher = CipherSuite::try_from(byte >> 4).map_err(|_| CryptoError::CipherMismatch)?;
    Ok((version, cipher))
}

fn parse_client_hello(buf: &[u8]) -> Result<ParsedClientHello, CryptoError> {
    if buf.len() != CLIENT_HELLO_WIRE_LEN {
        return Err(CryptoError::MalformedMessage("invalid ClientHello length"));
    }
    if buf[0..4] != MAGIC_CLIENT_HELLO {
        return Err(CryptoError::MalformedMessage("bad ClientHello magic"));
    }
    let (_, cipher) = decode_ver_cipher(buf[4])?;
    let client_conn_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
    let mut client_nonce = [0u8; HANDSHAKE_NONCE_LEN];
    client_nonce.copy_from_slice(&buf[9..25]);
    let mut x25519_pub = [0u8; X25519_PUB_LEN];
    x25519_pub.copy_from_slice(&buf[25..57]);
    let mut mlkem768_ek = [0u8; MLKEM768_EK_LEN];
    mlkem768_ek.copy_from_slice(&buf[57..57 + MLKEM768_EK_LEN]);
    Ok(ParsedClientHello {
        cipher,
        _client_conn_id: client_conn_id,
        client_nonce,
        x25519_pub,
        mlkem768_ek,
    })
}

fn parse_server_hello(buf: &[u8]) -> Result<ParsedServerHello<'_>, CryptoError> {
    if buf.len() != SERVER_HELLO_WIRE_LEN {
        return Err(CryptoError::MalformedMessage("invalid ServerHello length"));
    }
    if buf[0..4] != MAGIC_SERVER_HELLO {
        return Err(CryptoError::MalformedMessage("bad ServerHello magic"));
    }
    let (_, cipher) = decode_ver_cipher(buf[4])?;
    let server_conn_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
    let mut server_nonce = [0u8; HANDSHAKE_NONCE_LEN];
    server_nonce.copy_from_slice(&buf[9..25]);
    let mut x25519_pub = [0u8; X25519_PUB_LEN];
    x25519_pub.copy_from_slice(&buf[25..57]);
    let mut mlkem768_ct = [0u8; MLKEM768_CT_LEN];
    mlkem768_ct.copy_from_slice(&buf[57..57 + MLKEM768_CT_LEN]);
    let off = 57 + MLKEM768_CT_LEN;
    let ticket_len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
    if ticket_len != RESUMPTION_TICKET_WIRE_LEN {
        return Err(CryptoError::MalformedMessage("unexpected ticket length"));
    }
    let ticket_start = off + 2;
    let ticket_end = ticket_start + ticket_len;
    let ticket = &buf[ticket_start..ticket_end];
    let mut confirm_tag = [0u8; CONFIRM_TAG_LEN];
    confirm_tag.copy_from_slice(&buf[ticket_end..ticket_end + CONFIRM_TAG_LEN]);
    Ok(ParsedServerHello {
        cipher,
        server_conn_id,
        server_nonce,
        x25519_pub,
        mlkem768_ct,
        ticket,
        confirm_tag,
    })
}

fn parse_client_hello_0rtt(buf: &[u8]) -> Result<ParsedClientHello0Rtt<'_>, CryptoError> {
    let min_len = 4 + 1 + 4 + HANDSHAKE_NONCE_LEN + X25519_PUB_LEN + 2 + 2;
    if buf.len() < min_len {
        return Err(CryptoError::MalformedMessage("truncated ClientHello0Rtt"));
    }
    if buf[0..4] != MAGIC_CLIENT_HELLO_0RTT {
        return Err(CryptoError::MalformedMessage("bad ClientHello0Rtt magic"));
    }
    let (_, cipher) = decode_ver_cipher(buf[4])?;
    let client_conn_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
    let mut client_nonce = [0u8; HANDSHAKE_NONCE_LEN];
    client_nonce.copy_from_slice(&buf[9..25]);
    let mut x25519_pub = [0u8; X25519_PUB_LEN];
    x25519_pub.copy_from_slice(&buf[25..57]);
    let ticket_len = u16::from_be_bytes([buf[57], buf[58]]) as usize;
    let ticket_start = 59;
    let ticket_end = ticket_start + ticket_len;
    if buf.len() < ticket_end + 2 {
        return Err(CryptoError::MalformedMessage("truncated 0-RTT ticket"));
    }
    let ticket = &buf[ticket_start..ticket_end];
    let early_len = u16::from_be_bytes([buf[ticket_end], buf[ticket_end + 1]]) as usize;
    let early_start = ticket_end + 2;
    if buf.len() != early_start + early_len {
        return Err(CryptoError::MalformedMessage("0-RTT early data length mismatch"));
    }
    Ok(ParsedClientHello0Rtt {
        cipher,
        _client_conn_id: client_conn_id,
        client_nonce,
        x25519_pub,
        ticket,
        aad_prefix: &buf[..early_start],
        early_data_ct: &buf[early_start..],
    })
}

fn parse_server_hello_0rtt(buf: &[u8]) -> Result<ParsedServerHello0Rtt<'_>, CryptoError> {
    let min_len = 4 + 1 + 4 + HANDSHAKE_NONCE_LEN + X25519_PUB_LEN + 2 + 2 + CONFIRM_TAG_LEN;
    if buf.len() < min_len {
        return Err(CryptoError::MalformedMessage("truncated ServerHello0Rtt"));
    }
    if buf[0..4] != MAGIC_SERVER_HELLO_0RTT {
        return Err(CryptoError::MalformedMessage("bad ServerHello0Rtt magic"));
    }
    let (_, cipher) = decode_ver_cipher(buf[4])?;
    let server_conn_id = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
    let mut server_nonce = [0u8; HANDSHAKE_NONCE_LEN];
    server_nonce.copy_from_slice(&buf[9..25]);
    let mut x25519_pub = [0u8; X25519_PUB_LEN];
    x25519_pub.copy_from_slice(&buf[25..57]);
    let ticket_len = u16::from_be_bytes([buf[57], buf[58]]) as usize;
    let ticket_start = 59;
    let ticket_end = ticket_start + ticket_len;
    if buf.len() < ticket_end + 2 + CONFIRM_TAG_LEN {
        return Err(CryptoError::MalformedMessage("truncated 0-RTT server ticket"));
    }
    let new_ticket = &buf[ticket_start..ticket_end];
    let prefix_for_transcript = &buf[..ticket_end];
    let early_len = u16::from_be_bytes([buf[ticket_end], buf[ticket_end + 1]]) as usize;
    let early_start = ticket_end + 2;
    let early_end = early_start + early_len;
    if buf.len() != early_end + CONFIRM_TAG_LEN {
        return Err(CryptoError::MalformedMessage("0-RTT early reply length mismatch"));
    }
    let early_reply_ct = &buf[early_start..early_end];
    let mut confirm_tag = [0u8; CONFIRM_TAG_LEN];
    confirm_tag.copy_from_slice(&buf[early_end..early_end + CONFIRM_TAG_LEN]);
    Ok(ParsedServerHello0Rtt {
        cipher,
        server_conn_id,
        server_nonce,
        x25519_pub,
        new_ticket,
        prefix_for_transcript,
        early_reply_ct,
        confirm_tag,
    })
}

fn agree_ephemeral_bytes(
    priv_key: EphemeralPrivateKey,
    peer_pub: &[u8; X25519_PUB_LEN],
) -> Result<ZeroizingKey<32>, CryptoError> {
    let peer = UnparsedPublicKey::new(&X25519, peer_pub);
    agreement::agree_ephemeral(priv_key, &peer, |ss| {
        ZeroizingKey::<32>::try_from_slice(ss).ok_or(CryptoError::X25519Failed)
    })
    .map_err(|_| CryptoError::X25519Failed)?
}

struct HkdfOutputLen(usize);

impl KeyType for HkdfOutputLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_derive_32(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<ZeroizingKey<32>, CryptoError> {
    let prk = Salt::new(HKDF_SHA256, salt).extract(ikm);
    let info_slice = [info];
    let okm = prk
        .expand(&info_slice, HkdfOutputLen(32))
        .map_err(|_| CryptoError::HkdfFailed)?;
    let mut out = [0u8; 32];
    okm.fill(&mut out).map_err(|_| CryptoError::HkdfFailed)?;
    Ok(ZeroizingKey::new(out))
}

fn hkdf_derive_16(
    prk: &hkdf::Prk,
    info: &[u8],
) -> Result<[u8; CONFIRM_TAG_LEN], CryptoError> {
    let info_slice = [info];
    let okm = prk
        .expand(&info_slice, HkdfOutputLen(CONFIRM_TAG_LEN))
        .map_err(|_| CryptoError::HkdfFailed)?;
    let mut out = [0u8; CONFIRM_TAG_LEN];
    okm.fill(&mut out).map_err(|_| CryptoError::HkdfFailed)?;
    Ok(out)
}

fn derive_session_keys(
    cipher: CipherSuite,
    conn_id: u32,
    ikm: &[u8],
    transcript_hash: &[u8; 32],
    resumption_psk: ZeroizingKey<32>,
) -> Result<SessionKeys, CryptoError> {
    let prk = Salt::new(HKDF_SHA256, transcript_hash).extract(ikm);

    let mut c2s_bytes = [0u8; 32];
    prk.expand(&[b"wsp-tp-v1-c2s-key"], HkdfOutputLen(32))
        .map_err(|_| CryptoError::HkdfFailed)?
        .fill(&mut c2s_bytes)
        .map_err(|_| CryptoError::HkdfFailed)?;

    let mut s2c_bytes = [0u8; 32];
    prk.expand(&[b"wsp-tp-v1-s2c-key"], HkdfOutputLen(32))
        .map_err(|_| CryptoError::HkdfFailed)?
        .fill(&mut s2c_bytes)
        .map_err(|_| CryptoError::HkdfFailed)?;

    let confirm_tag = hkdf_derive_16(&prk, b"wsp-tp-v1-confirm")?;

    let c2s_raw = ZeroizingKey::new(c2s_bytes);
    let s2c_raw = ZeroizingKey::new(s2c_bytes);
    let c2s_key = AeadKey::new(cipher, c2s_raw.as_bytes())?;
    let s2c_key = AeadKey::new(cipher, s2c_raw.as_bytes())?;

    Ok(SessionKeys {
        cipher,
        conn_id,
        c2s_key,
        s2c_key,
        c2s_raw,
        s2c_raw,
        resumption_psk,
        confirm_tag,
        transcript_hash: *transcript_hash,
    })
}

fn transcript_hash(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hash_two(a: &[u8], b: &[u8]) -> [u8; 32] {
    transcript_hash(a, b)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_700_000_000_000)
}

fn hex_encode_16(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_1rtt_handshake_and_0rtt_resumption_with_anti_replay() {
        let mut server = ServerCryptoState::new(4096).unwrap();

        // 1-RTT Hybrid X25519 + ML-KEM-768 handshake
        let (cli_state, ch_wire) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
        assert_eq!(ch_wire.len(), CLIENT_HELLO_WIRE_LEN);
        assert!(ch_wire.len() < 1280, "ClientHello must fit in 1280B IPv6 MTU");

        let (sh_wire, srv_keys) = server.handle_client_hello_1rtt(&ch_wire).unwrap();
        assert_eq!(sh_wire.len(), SERVER_HELLO_WIRE_LEN);
        assert!(sh_wire.len() < 1280, "ServerHello must fit in 1280B IPv6 MTU");

        let (cli_keys, ticket, total_bytes) = cli_state.finish(&sh_wire).unwrap();
        assert_eq!(total_bytes, CLIENT_HELLO_WIRE_LEN + SERVER_HELLO_WIRE_LEN);
        assert_eq!(cli_keys.conn_id, srv_keys.conn_id);
        assert_eq!(cli_keys.c2s_raw, srv_keys.c2s_raw);
        assert_eq!(cli_keys.s2c_raw, srv_keys.s2c_raw);

        // Tampered ServerHello must fail closed on confirmation tag
        let (cli_state2, ch2) = ClientHandshake1Rtt::initiate(CipherSuite::ChaCha20Poly1305).unwrap();
        let (mut sh2, _) = server.handle_client_hello_1rtt(&ch2).unwrap();
        let last = sh2.len() - 1;
        sh2[last] ^= 0xFF;
        assert!(matches!(
            cli_state2.finish(&sh2),
            Err(CryptoError::ConfirmationFailed)
        ));

        // Rotate server ticket key -> existing ticket must still resume seamlessly!
        server.rotate_ticket_key().unwrap();

        // 0-RTT resumption with encrypted early payload + immediate early reply
        let early_msg = b"0-RTT PQ early RPC request";
        let (cli_0rtt, ch0_wire) = ClientHandshake0Rtt::initiate(&ticket, early_msg).unwrap();
        let (srv_0rtt_keys, rx_early, builder) = server.handle_client_hello_0rtt(&ch0_wire).unwrap();
        assert_eq!(rx_early.as_deref(), Some(early_msg.as_slice()));

        let sh0_wire = builder.finish(Some(b"0-RTT early reply OK")).unwrap();
        let (cli_0rtt_keys, _new_ticket, rx_reply, _wire_bytes) =
            cli_0rtt.finish(&sh0_wire).unwrap();
        assert_eq!(cli_0rtt_keys.c2s_raw, srv_0rtt_keys.c2s_raw);
        assert_eq!(cli_0rtt_keys.s2c_raw, srv_0rtt_keys.s2c_raw);
        assert_eq!(rx_reply.as_deref(), Some(b"0-RTT early reply OK".as_slice()));

        // Replaying the exact same ClientHello0Rtt MUST be rejected by ReplayGuard!
        assert!(matches!(
            server.handle_client_hello_0rtt(&ch0_wire),
            Err(CryptoError::ReplayRejected(ReplayError::ReplayDetected))
        ));
        assert_eq!(server.total_rejected_replays(), 1);
    }

    #[test]
    fn session_keys_ratchet_next_epoch_is_forward_secret_and_synchronized() {
        let mut server = ServerCryptoState::new(1024).unwrap();
        let (cli_hs, ch_wire) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
        let (sh_wire, srv_e0) = server.handle_client_hello_1rtt(&ch_wire).unwrap();
        let (cli_e0, _ticket, _bytes) = cli_hs.finish(&sh_wire).unwrap();

        let cli_e1 = cli_e0.ratchet_next_epoch().unwrap();
        let srv_e1 = srv_e0.ratchet_next_epoch().unwrap();
        assert_eq!(cli_e1.c2s_raw, srv_e1.c2s_raw);
        assert_eq!(cli_e1.s2c_raw, srv_e1.s2c_raw);
        assert_ne!(cli_e1.c2s_raw, cli_e0.c2s_raw);
        assert_ne!(cli_e1.s2c_raw, cli_e0.s2c_raw);
        assert_ne!(cli_e1.c2s_raw, cli_e1.s2c_raw);

        let cli_e2 = cli_e1.ratchet_next_epoch().unwrap();
        let srv_e2 = srv_e1.ratchet_next_epoch().unwrap();
        assert_eq!(cli_e2.c2s_raw, srv_e2.c2s_raw);
        assert_eq!(cli_e2.s2c_raw, srv_e2.s2c_raw);
        assert_ne!(cli_e2.c2s_raw, cli_e1.c2s_raw);
        assert_ne!(cli_e2.c2s_raw, cli_e0.c2s_raw);

        // Old-epoch packet MUST fail immediately under ratcheted epoch-1 keys,
        // and C2S packets MUST NEVER open under S2C keys/direction.
        let hdr = crate::packet::PacketHeader::new(
            crate::packet::PacketKind::Data,
            0,
            cli_e0.conn_id,
            7,
            1,
            1,
            0,
        );
        let mut wire = Vec::new();
        crate::packet::seal_into(
            cli_e0.key_for(Direction::ClientToServer),
            0,
            Direction::ClientToServer,
            &hdr,
            b"epoch-0-msg",
            &mut wire,
        )
        .unwrap();

        let mut wrong_dir = wire.clone();
        assert!(crate::packet::open_in_place(
            srv_e0.key_for(Direction::ServerToClient),
            0,
            Direction::ServerToClient,
            &mut wrong_dir,
        )
        .is_err());

        let mut old_epoch_on_new_keys = wire.clone();
        assert!(crate::packet::open_in_place(
            srv_e1.key_for(Direction::ClientToServer),
            1,
            Direction::ClientToServer,
            &mut old_epoch_on_new_keys,
        )
        .is_err());
    }

    #[test]
    fn handshake_parsers_never_panic_on_malformed_slices() {
        let mut server = ServerCryptoState::new(1024).unwrap();
        let mut state: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let mut next_byte = || -> u8 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (state >> 56) as u8
        };

        // Sweep boundary lengths + random lengths including exact 1241B / 1243B / 65535B.
        let test_lens = [
            0usize, 1, 3, 4, 5, 57, 59, 60, 61, 77, 139, 141, 256, 1240, CLIENT_HELLO_WIRE_LEN,
            1242, SERVER_HELLO_WIRE_LEN, 1244, 4096, 65_535,
        ];
        for &len in &test_lens {
            for magic in [
                MAGIC_CLIENT_HELLO,
                MAGIC_SERVER_HELLO,
                MAGIC_CLIENT_HELLO_0RTT,
                MAGIC_SERVER_HELLO_0RTT,
            ] {
                let mut buf = vec![0u8; len];
                for b in &mut buf {
                    *b = next_byte();
                }
                if len >= 4 {
                    buf[..4].copy_from_slice(&magic);
                }
                if len >= 5 {
                    buf[4] = encode_ver_cipher(PROTOCOL_VERSION, CipherSuite::Aes256Gcm);
                }
                let _ = server.handle_client_hello_1rtt(&buf);
                let _ = server.handle_client_hello_0rtt(&buf);
                let _ = parse_server_hello(&buf);
                let _ = parse_server_hello_0rtt(&buf);
            }
        }
    }

    #[test]
    fn mldsa65_transcript_auth_and_mitm_rejection() {
        let mut server = ServerCryptoState::new(1024).unwrap();
        let server_pk = server.pq_identity_public_key().to_vec();
        assert_eq!(server_pk.len(), MLDSA65_PK_LEN);
        assert_eq!(server_pk.len(), 1952);

        // Complete a genuine 1-RTT X25519 + ML-KEM-768 handshake and verify transcript hashes match.
        let (cli_hs, ch_wire) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
        let (sh_wire, srv_keys) = server.handle_client_hello_1rtt(&ch_wire).unwrap();
        let (cli_keys, _ticket, _wire) = cli_hs.finish(&sh_wire).unwrap();
        assert_eq!(cli_keys.transcript_hash, srv_keys.transcript_hash);

        // Server signs transcript with FIPS 204 ML-DSA-65 -> 3,309-byte signature verifies cleanly.
        let sig = server
            .sign_session_transcript(&srv_keys.transcript_hash)
            .unwrap();
        assert_eq!(sig.len(), MLDSA65_SIG_LEN);
        assert_eq!(sig.len(), 3309);
        assert!(verify_server_transcript(&server_pk, &cli_keys.transcript_hash, &sig).is_ok());
        assert!(
            PqServerIdentity::verify_server_transcript(&server_pk, &cli_keys.transcript_hash, &sig)
                .is_ok()
        );

        // 1-bit tamper on transcript hash MUST fail closed.
        let mut bad_transcript = cli_keys.transcript_hash;
        bad_transcript[0] ^= 0x01;
        assert!(matches!(
            verify_server_transcript(&server_pk, &bad_transcript, &sig),
            Err(CryptoError::ServerIdentityFailed)
        ));

        // 1-bit tamper on signature MUST fail closed.
        let mut bad_sig = sig.clone();
        bad_sig[17] ^= 0x80;
        assert!(matches!(
            verify_server_transcript(&server_pk, &cli_keys.transcript_hash, &bad_sig),
            Err(CryptoError::ServerIdentityFailed)
        ));

        // 1-bit tamper on public key MUST fail closed.
        let mut bad_pk = server_pk.clone();
        bad_pk[42] ^= 0x01;
        assert!(matches!(
            verify_server_transcript(&bad_pk, &cli_keys.transcript_hash, &sig),
            Err(CryptoError::ServerIdentityFailed)
        ));

        // Rogue MITM server identity MUST fail closed.
        let rogue = PqServerIdentity::generate().unwrap();
        assert!(matches!(
            verify_server_transcript(rogue.public_key_bytes(), &cli_keys.transcript_hash, &sig),
            Err(CryptoError::ServerIdentityFailed)
        ));

        // Wrong lengths MUST fail closed without panicking.
        assert!(matches!(
            verify_server_transcript(&server_pk[..100], &cli_keys.transcript_hash, &sig),
            Err(CryptoError::ServerIdentityFailed)
        ));
        assert!(matches!(
            verify_server_transcript(&server_pk, &cli_keys.transcript_hash, &sig[..100]),
            Err(CryptoError::ServerIdentityFailed)
        ));
    }

    #[test]
    fn server_crypto_state_multi_key_grace_ring_and_revocation() {
        let mut server = ServerCryptoState::new(1024).unwrap();
        assert_eq!(server.previous_ticket_key_count(), 0);

        // Issue 6 tickets across 6 consecutive key generations (t0..t5).
        // With MAX_PREVIOUS_TICKET_KEYS = 4, rotating 5 times leaves current=gen5
        // and previous=[gen4, gen3, gen2, gen1], evicting gen0!
        let mut tickets = Vec::new();
        for gen in 0..6 {
            let (cli_hs, ch_wire) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
            let (sh_wire, _) = server.handle_client_hello_1rtt(&ch_wire).unwrap();
            let (_keys, ticket, _) = cli_hs.finish(&sh_wire).unwrap();
            tickets.push(ticket);
            if gen < 5 {
                server.rotate_ticket_key().unwrap();
            }
        }
        // Cap = 4 previous keys + 1 current key => gen 1, 2, 3, 4, 5 are valid; gen 0 was evicted!
        assert_eq!(server.previous_ticket_key_count(), MAX_PREVIOUS_TICKET_KEYS);

        // Gen 0 ticket MUST fail closed because it rolled off the cap-4 ring.
        let (_, ch0_evicted) = ClientHandshake0Rtt::initiate(&tickets[0], b"evicted").unwrap();
        assert!(matches!(
            server.handle_client_hello_0rtt(&ch0_evicted),
            Err(CryptoError::InvalidTicket)
        ));

        // Gen 1 and Gen 5 (current) MUST resume seamlessly.
        let (_, ch0_g1) = ClientHandshake0Rtt::initiate(&tickets[1], b"grace-ok").unwrap();
        assert!(server.handle_client_hello_0rtt(&ch0_g1).is_ok());

        let (_, ch0_g5) = ClientHandshake0Rtt::initiate(&tickets[5], b"cur-ok").unwrap();
        assert!(server.handle_client_hello_0rtt(&ch0_g5).is_ok());

        // Revoke all previous grace keys -> Gen 2 & Gen 3 MUST immediately fail closed!
        server.revoke_previous_ticket_keys();
        assert_eq!(server.previous_ticket_key_count(), 0);

        let (_, ch0_g2) = ClientHandshake0Rtt::initiate(&tickets[2], b"revoked").unwrap();
        assert!(matches!(
            server.handle_client_hello_0rtt(&ch0_g2),
            Err(CryptoError::InvalidTicket)
        ));

        // Newly issued tickets under current key continue to work.
        let (cli_hs, ch_new) = ClientHandshake1Rtt::initiate(CipherSuite::Aes256Gcm).unwrap();
        let (sh_new, _) = server.handle_client_hello_1rtt(&ch_new).unwrap();
        let (_k, fresh_ticket, _) = cli_hs.finish(&sh_new).unwrap();
        let (_, ch0_fresh) = ClientHandshake0Rtt::initiate(&fresh_ticket, b"fresh-ok").unwrap();
        assert!(server.handle_client_hello_0rtt(&ch0_fresh).is_ok());
    }
}
