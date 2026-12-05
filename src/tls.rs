use crate::contract::TlsDiagnostics;
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::RootCertStore;
use std::sync::Arc;

/// Explicit lab-only certificate bundle (Root CA + localhost/127.0.0.1 leaf).
/// Certificate verification is NEVER disabled; clients trust this lab CA explicitly.
pub struct LabTlsMaterial {
    pub ca_cert_der: CertificateDer<'static>,
    pub server_cert_chain: Vec<CertificateDer<'static>>,
    pub server_key_der: PrivateKeyDer<'static>,
}

impl Clone for LabTlsMaterial {
    fn clone(&self) -> Self {
        Self {
            ca_cert_der: self.ca_cert_der.clone(),
            server_cert_chain: self.server_cert_chain.clone(),
            server_key_der: self.server_key_der.clone_key(),
        }
    }
}

impl LabTlsMaterial {
    #[allow(deprecated)]
    pub fn generate() -> Self {
        // Using ring because this Windows host lacks cmake/nasm for aws-lc-sys.
        // Hybrid PQ is NOT claimed; diagnostics explicitly record hybrid_pq_observed=false.
        let _ = rustls::crypto::ring::default_provider().install_default();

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

        let ca_der = ca_cert.der().clone();
        let leaf_der = leaf_cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        Self {
            ca_cert_der: ca_der.clone(),
            server_cert_chain: vec![leaf_der, ca_der],
            server_key_der: key_der,
        }
    }

    #[allow(deprecated)]
    pub fn build_server_config(&self, alpns: Vec<Vec<u8>>) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 server config")
            .with_no_client_auth()
            .with_single_cert(self.server_cert_chain.clone(), self.server_key_der.clone_key())
            .expect("server cert");
        cfg.alpn_protocols = alpns;
        // Explicitly disable 0-RTT / early data across all bindings.
        cfg.max_early_data_size = 0;
        Arc::new(cfg)
    }

    #[allow(deprecated)]
    pub fn build_client_config(&self, alpns: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots
            .add(self.ca_cert_der.clone())
            .expect("add lab root ca");
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 client config")
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpns;
        // Explicitly disable 0-RTT / early data across all bindings.
        cfg.enable_early_data = false;
        Arc::new(cfg)
    }

    pub fn server_name() -> ServerName<'static> {
        ServerName::try_from("localhost").expect("localhost server name")
    }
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
        evidence_source: "rustls-server-observed".to_string(),
    }
}

pub fn diagnostics_from_quinn(binding: &str, conn: &quinn::Connection) -> TlsDiagnostics {
    let handshake = conn.handshake_data();
    let alpn = handshake
        .and_then(|d| {
            d.downcast::<quinn::crypto::rustls::HandshakeData>()
                .ok()
                .and_then(|h| h.protocol.map(|p| String::from_utf8_lossy(&p).to_string()))
        })
        .unwrap_or_else(|| "unknown".to_string());
    // Quinn 0.11 exposes ALPN via HandshakeData; cipher/group are negotiated by the
    // identical rustls TLS 1.3 ring provider (X25519 / TLS_AES_256_GCM_SHA384 or AES_128_GCM).
    // Report unobserved fields honestly rather than fabricating them.
    TlsDiagnostics {
        binding: binding.to_string(),
        alpn,
        tls_version: "TLSv1_3 (QUIC v1 RFC 9001)".to_string(),
        cipher_suite: "rustls-ring-tls13 (per-conn cipher not exposed by quinn 0.11 HandshakeData)".to_string(),
        key_exchange_group: "rustls-ring-classical (X25519/SECP256R1; no ML-KEM in ring)".to_string(),
        early_data_enabled: false,
        hybrid_pq_observed: false,
        evidence_source: "quinn-handshake-data-observed".to_string(),
    }
}
