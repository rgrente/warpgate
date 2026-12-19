use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, ServerConfig};
use warpgate_common::Tls;
use warpgate_tls::{TlsCryptoLevel, configure_tls_connector, set_client_certificate};

use crate::error::EgressProxyError;

const EPHEMERAL_CA_CN: &str = "Warpgate RBI Ephemeral Session CA";
const CERT_BACKDATE: Duration = Duration::from_secs(5 * 60);
const CERT_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// Ephemeral per-session CA used ONLY for selective TLS termination on `target_origin`
/// when `tls.verify == false` or host-side `egress_auth` is active.
pub struct SessionTlsCa {
    ca_cert_pem: String,
    ca_cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    server_configs: Mutex<HashMap<(String, u8, bool), Arc<ServerConfig>>>,
}

impl SessionTlsCa {
    /// Generates a fresh in-memory ECDSA P-256 ephemeral CA for a single RBI session.
    pub fn generate() -> Result<Self, EgressProxyError> {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| EgressProxyError::Ca(e.to_string()))?;

        let mut params =
            CertificateParams::new(Vec::new()).map_err(|e| EgressProxyError::Ca(e.to_string()))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, EPHEMERAL_CA_CN);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

        let now = SystemTime::now();
        params.not_before = now.checked_sub(CERT_BACKDATE).unwrap_or(now).into();
        params.not_after = now.checked_add(CERT_LIFETIME).unwrap_or(now).into();

        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| EgressProxyError::Ca(e.to_string()))?;
        let ca_cert_pem = ca_cert.pem();
        let ca_cert_der = ca_cert.der().clone().into_owned();
        let issuer = Issuer::new(params, ca_key);

        Ok(Self {
            ca_cert_pem,
            ca_cert_der,
            issuer,
            server_configs: Mutex::new(HashMap::new()),
        })
    }

    /// PEM-encoded ephemeral CA certificate to be injected into the guest browser trust store.
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// DER-encoded ephemeral CA certificate.
    pub fn ca_cert_der(&self) -> CertificateDer<'static> {
        self.ca_cert_der.clone()
    }

    /// Issues (or returns a cached) leaf certificate + [`ServerConfig`] for `host`
    /// signed by this session's ephemeral CA.
    ///
    /// When `force_http1` is `true`, ALPN is locked to `http/1.1` so downstream browsers cannot
    /// negotiate HTTP/2 and bypass HTTP/1.1 egress credential injection.
    pub fn server_config_for_host(
        &self,
        host: &str,
        crypto_level: TlsCryptoLevel,
        force_http1: bool,
    ) -> Result<Arc<ServerConfig>, EgressProxyError> {
        let normalized_host = host.to_ascii_lowercase();
        let level_key = match crypto_level {
            TlsCryptoLevel::Normal => 0,
            TlsCryptoLevel::PostQuantumOnly => 1,
        };
        let cache_key = (normalized_host.clone(), level_key, force_http1);

        if let Ok(cache) = self.server_configs.lock()
            && let Some(existing) = cache.get(&cache_key)
        {
            return Ok(Arc::clone(existing));
        }

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| EgressProxyError::Ca(e.to_string()))?;

        let mut params = CertificateParams::new(vec![normalized_host.clone()])
            .map_err(|e| EgressProxyError::Ca(e.to_string()))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, normalized_host);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let now = SystemTime::now();
        params.not_before = now.checked_sub(CERT_BACKDATE).unwrap_or(now).into();
        params.not_after = now.checked_add(CERT_LIFETIME).unwrap_or(now).into();

        let leaf_cert = params
            .signed_by(&leaf_key, &self.issuer)
            .map_err(|e| EgressProxyError::Ca(e.to_string()))?;

        let cert_chain = vec![leaf_cert.der().clone().into_owned(), self.ca_cert_der()];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut server_config =
            ServerConfig::builder_with_provider(crypto_level.crypto_provider())
                .with_protocol_versions(crypto_level.protocol_versions())?
                .with_no_client_auth()
                .with_single_cert(cert_chain, key_der)?;
        if force_http1 {
            server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        }

        let server_config = Arc::new(server_config);
        if let Ok(mut cache) = self.server_configs.lock() {
            cache.insert(cache_key, Arc::clone(&server_config));
        }

        Ok(server_config)
    }
}

/// Builds an upstream TLS [`ClientConfig`] for selective TLS termination on `target_origin`.
///
/// Preserves full server certificate verification (`tls.verification()`, including custom
/// `tls.ca`) unless `tls.verify == false`, optionally attaches an mTLS client certificate,
/// and locks ALPN to `http/1.1` when `force_http1 == true`.
pub fn build_upstream_client_config(
    tls: &Tls,
    client_cert: Option<(&[u8], &[u8])>,
    force_http1: bool,
) -> Result<Arc<ClientConfig>, EgressProxyError> {
    let mut config = configure_tls_connector(tls.verification(), tls.crypto_level)?;
    if let Some((cert_pem, key_pem)) = client_cert {
        set_client_certificate(&mut config, cert_pem, key_pem)?;
    }
    if force_http1 {
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    Ok(Arc::new(config))
}
