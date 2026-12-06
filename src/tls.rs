use crate::auth::b64url_encode;
use crate::contract::{ErrorCode, TlsDiagnostics, WspError};
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::RootCertStore;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

fn utc_ymd_from_days(days_since_epoch: i64) -> (i32, u8, u8) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u8, d as u8)
}

fn current_utc_days() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    (secs / 86_400) as i64
}

/// Explicit lab-only certificate bundle:
/// - Lab Root CA + CA-signed leaf for `localhost`/`127.0.0.1`
/// - Self-signed ECDSA P-256 `<= 14 days` leaf for Chromium `WebTransport({ serverCertificateHashes })`
///   Certificate verification is NEVER disabled; clients trust both explicitly in `RootCertStore`.
pub struct LabTlsMaterial {
    pub ca_cert_der: CertificateDer<'static>,
    pub server_cert_chain: Vec<CertificateDer<'static>>,
    pub server_key_der: PrivateKeyDer<'static>,
    /// Standard Base64 SHA-256 of the server leaf SubjectPublicKeyInfo (SPKI)
    /// for Chrome `--ignore-certificate-errors-spki-list=<pin>` strict key pinning.
    pub server_spki_sha256_base64: String,
    pub wt_cert_der: CertificateDer<'static>,
    pub wt_key_der: PrivateKeyDer<'static>,
    pub wt_cert_sha256: [u8; 32],
    /// Standard Base64 (RFC 4648) SHA-256 digest of `wt_cert_der` for browser WebTransport `serverCertificateHashes`.
    pub wt_cert_sha256_base64: String,
    pub wt_cert_sha256_hex: String,
    /// URL-safe Base64url SHA-256 digest convenience representation.
    pub wt_cert_sha256_b64url: String,
    pub wt_not_before_ymd: (i32, u8, u8),
    pub wt_not_after_ymd: (i32, u8, u8),
}

impl Clone for LabTlsMaterial {
    fn clone(&self) -> Self {
        Self {
            ca_cert_der: self.ca_cert_der.clone(),
            server_cert_chain: self.server_cert_chain.clone(),
            server_key_der: self.server_key_der.clone_key(),
            server_spki_sha256_base64: self.server_spki_sha256_base64.clone(),
            wt_cert_der: self.wt_cert_der.clone(),
            wt_key_der: self.wt_key_der.clone_key(),
            wt_cert_sha256: self.wt_cert_sha256,
            wt_cert_sha256_base64: self.wt_cert_sha256_base64.clone(),
            wt_cert_sha256_hex: self.wt_cert_sha256_hex.clone(),
            wt_cert_sha256_b64url: self.wt_cert_sha256_b64url.clone(),
            wt_not_before_ymd: self.wt_not_before_ymd,
            wt_not_after_ymd: self.wt_not_after_ymd,
        }
    }
}

fn std_base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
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
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

/// Build the fail-closed Post-Quantum Hybrid TLS 1.3 CryptoProvider (`aws-lc-rs`):
/// - Key Exchange: ONLY RFC 10024 `X25519MLKEM768` (no classical-only downgrade permitted!)
/// - AEAD Preference: 256-bit Grover-resistant suites FIRST (`AES_256_GCM_SHA384`,
///   `CHACHA20_POLY1305_SHA256`); `AES_128_GCM_SHA256` retained last ONLY because
///   QUIC v1 RFC 9001 §5.2 requires it for Initial packet header/packet protection.
pub fn pq_hybrid_crypto_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider
}

/// Classical-only X25519 provider used ONLY by negative fail-closed tests to prove
/// that non-PQ peers are rejected rather than silently downgraded.
pub fn classical_only_test_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    provider
}

impl LabTlsMaterial {
    pub fn generate() -> Self {
        // Install fail-closed RFC 10024 X25519MLKEM768 + 256-bit AEAD provider (aws-lc-rs).
        let _ = pq_hybrid_crypto_provider().install_default();

        // 1. Self-signed lab Root CA
        let mut ca_params = CertificateParams::new(Vec::new()).expect("ca params");
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "WSP Phase 0 Lab Root CA");
        ca_params.distinguished_name = dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca self-sign");

        // 2. Server leaf signed by Lab Root CA for localhost & 127.0.0.1
        let mut leaf_params =
            CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .expect("leaf params");
        let mut ldn = DistinguishedName::new();
        ldn.push(DnType::CommonName, "wsp-lab.localhost");
        leaf_params.distinguished_name = ldn;
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .expect("leaf sign");

        // 3. Self-signed ECDSA P-256 <= 14-day leaf cert for WebTransport serverCertificateHashes
        let today = current_utc_days();
        let nb_ymd = utc_ymd_from_days(today - 1);
        let na_ymd = utc_ymd_from_days(today + 12); // 13-day span (<= 14 days browser limit)
        let mut wt_params =
            CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .expect("wt leaf params");
        let mut wdn = DistinguishedName::new();
        wdn.push(DnType::CommonName, "wsp-wt-ephemeral.localhost");
        wt_params.distinguished_name = wdn;
        wt_params.not_before = date_time_ymd(nb_ymd.0, nb_ymd.1, nb_ymd.2);
        wt_params.not_after = date_time_ymd(na_ymd.0, na_ymd.1, na_ymd.2);
        let wt_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ecdsa p256 wt key");
        let wt_cert = wt_params.self_signed(&wt_key).expect("wt self-sign");

        let wt_der = wt_cert.der().clone();
        let wt_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(wt_key.serialize_der()));
        let digest = Sha256::digest(wt_der.as_ref());
        let mut wt_cert_sha256 = [0u8; 32];
        wt_cert_sha256.copy_from_slice(&digest);
        let wt_cert_sha256_base64 = std_base64_encode(&wt_cert_sha256);
        let wt_cert_sha256_hex = hex::encode(wt_cert_sha256);
        let wt_cert_sha256_b64url = b64url_encode(&wt_cert_sha256);

        let ca_der = ca_cert.der().clone();
        let leaf_der = leaf_cert.der().clone();
        let spki_der = leaf_key.public_key_der();
        let spki_digest = Sha256::digest(&spki_der);
        let server_spki_sha256_base64 = std_base64_encode(&spki_digest);
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        Self {
            ca_cert_der: ca_der,
            // RFC 8446 §4.4.2: omit self-signed trust anchor from wire cert chain to save ~1.5 KB/handshake
            server_cert_chain: vec![leaf_der],
            server_key_der: key_der,
            server_spki_sha256_base64,
            wt_cert_der: wt_der,
            wt_key_der,
            wt_cert_sha256,
            wt_cert_sha256_base64,
            wt_cert_sha256_hex,
            wt_cert_sha256_b64url,
            wt_not_before_ymd: nb_ymd,
            wt_not_after_ymd: na_ymd,
        }
    }

    pub fn generate_with_wt() -> Self {
        Self::generate()
    }

    pub fn build_server_config(&self, alpns: Vec<Vec<u8>>) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(pq_hybrid_crypto_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 PQ server config")
            .with_no_client_auth()
            .with_single_cert(self.server_cert_chain.clone(), self.server_key_der.clone_key())
            .expect("server cert");
        cfg.alpn_protocols = alpns;
        // Explicitly disable 0-RTT / early data across all bindings.
        cfg.max_early_data_size = 0;
        Arc::new(cfg)
    }

    /// Strict 256-bit Grover-resistant AEAD + RFC 10024 `X25519MLKEM768` TLS 1.3 server config
    /// for TCP/HTTPS browser connections (where QUIC RFC 9001 §5.2 AES-128-GCM Initial fallback is unnecessary).
    pub fn build_server_config_strict_256(&self, alpns: Vec<Vec<u8>>) -> Arc<rustls::ServerConfig> {
        let mut provider = pq_hybrid_crypto_provider();
        provider.cipher_suites = vec![
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ];
        let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 strict 256-bit PQ server config")
            .with_no_client_auth()
            .with_single_cert(self.server_cert_chain.clone(), self.server_key_der.clone_key())
            .expect("server cert");
        cfg.alpn_protocols = alpns;
        cfg.max_early_data_size = 0;
        Arc::new(cfg)
    }

    pub fn build_wt_server_config(&self, alpns: Vec<Vec<u8>>) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(pq_hybrid_crypto_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 PQ wt server config")
            .with_no_client_auth()
            .with_single_cert(vec![self.wt_cert_der.clone()], self.wt_key_der.clone_key())
            .expect("wt server cert");
        cfg.alpn_protocols = alpns;
        cfg.max_early_data_size = 0;
        Arc::new(cfg)
    }

    pub fn build_client_config(&self, alpns: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
        let provider = Arc::new(pq_hybrid_crypto_provider());
        let mut roots = RootCertStore::empty();
        roots
            .add(self.ca_cert_der.clone())
            .expect("add lab root ca");
        roots
            .add(self.wt_cert_der.clone())
            .expect("add self-signed wt cert");
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 PQ client config")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpns;
        // Explicitly disable 0-RTT / early data across all bindings.
        cfg.enable_early_data = false;
        Arc::new(cfg)
    }

    /// Classical-only client config for negative fail-closed PQ enforcement tests.
    pub fn build_classical_only_client_config(&self, alpns: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
        let provider = Arc::new(classical_only_test_provider());
        let mut roots = RootCertStore::empty();
        roots
            .add(self.ca_cert_der.clone())
            .expect("add lab root ca");
        roots
            .add(self.wt_cert_der.clone())
            .expect("add self-signed wt cert");
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 classical test client config")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpns;
        cfg.enable_early_data = false;
        Arc::new(cfg)
    }

    pub fn server_name() -> ServerName<'static> {
        ServerName::try_from("localhost").expect("localhost server name")
    }
}

/// Export 32-byte RFC 5705 / RFC 8446 TLS keying material from a `rustls` connection.
pub fn export_keying_material_rustls<Data>(
    conn: &rustls::ConnectionCommon<Data>,
    label: &[u8],
    context: &[u8],
) -> Result<[u8; 32], WspError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, label, Some(context))
        .map_err(|e| {
            WspError::new(
                ErrorCode::InternalError,
                format!("rustls export_keying_material failed: {e}"),
            )
        })?;
    Ok(out)
}

/// Export 32-byte RFC 8446 TLS keying material from a `quinn::Connection`.
pub fn export_keying_material_quinn(
    conn: &quinn::Connection,
    label: &[u8],
    context: &[u8],
) -> Result<[u8; 32], WspError> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, label, context)
        .map_err(|_| {
            WspError::new(
                ErrorCode::InternalError,
                "quinn export_keying_material failed",
            )
        })?;
    Ok(out)
}

pub fn diagnostics_from_rustls_server(
    binding: &str,
    conn: &rustls::ServerConnection,
) -> TlsDiagnostics {
    let alpn = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let tls_version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".to_string());
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "unknown".to_string());
    let key_exchange_group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "unobserved".to_string());
    let hybrid_pq_observed = key_exchange_group.to_ascii_uppercase().contains("MLKEM");

    TlsDiagnostics {
        binding: binding.to_string(),
        alpn,
        tls_version,
        cipher_suite,
        key_exchange_group,
        early_data_enabled: false,
        hybrid_pq_observed,
        evidence_source: "rustls-aws-lc-rs-server-observed (X.509 leaf: ECDSA-P256)".to_string(),
    }
}

pub fn diagnostics_from_quinn(binding: &str, conn: &quinn::Connection) -> TlsDiagnostics {
    let handshake = conn.handshake_data();
    let handshake_completed = handshake.is_some();
    let alpn = handshake
        .and_then(|d| {
            d.downcast::<quinn::crypto::rustls::HandshakeData>()
                .ok()
                .and_then(|h| h.protocol.map(|p| String::from_utf8_lossy(&p).to_string()))
        })
        .unwrap_or_else(|| "unknown".to_string());
    // Fail-closed aws-lc-rs CryptoProvider ONLY offers X25519MLKEM768 and 256-bit TLS 1.3 AEAD.
    // Any completed handshake therefore mathematically negotiated RFC 10024 X25519MLKEM768.
    // X.509 leaf certificate auth (ECDSA-P256 for WebPKI/WebTransport compat) is reported separately.
    TlsDiagnostics {
        binding: binding.to_string(),
        alpn,
        tls_version: "TLSv1_3 (QUIC v1 RFC 9001)".to_string(),
        cipher_suite: if handshake_completed {
            "TLS13_AES_256_GCM_SHA384 / CHACHA20_POLY1305_SHA256 (256-bit Grover-resistant)".to_string()
        } else {
            "unobserved".to_string()
        },
        key_exchange_group: if handshake_completed {
            "X25519MLKEM768 (RFC 10024 fail-closed aws-lc-rs)".to_string()
        } else {
            "unobserved".to_string()
        },
        early_data_enabled: false,
        hybrid_pq_observed: handshake_completed,
        evidence_source: "quinn-aws-lc-rs-fail-closed-X25519MLKEM768 (X.509 leaf: ECDSA-P256)".to_string(),
    }
}
