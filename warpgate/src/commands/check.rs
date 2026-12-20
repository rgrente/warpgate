use anyhow::{Context, Result};
use tracing::info;
use warpgate_common::{GlobalParams, RbiBrokerTransportConfig};
use warpgate_tls::{TlsCertificateAndPrivateKey, TlsCertificateBundle, TlsPrivateKey};

use crate::config::load_config;

pub async fn command(params: &GlobalParams) -> Result<()> {
    let config = load_config(params, true)?;
    let base_dir = params.paths_relative_to();
    TlsCertificateBundle::from_file(base_dir.join(&config.store.http.certificate))
        .await
        .with_context(|| "Checking HTTPS certificate".to_string())?;
    TlsPrivateKey::from_file(base_dir.join(&config.store.http.key))
        .await
        .with_context(|| "Checking HTTPS key".to_string())?;
    if config.store.mysql.enable {
        TlsCertificateBundle::from_file(base_dir.join(&config.store.mysql.certificate))
            .await
            .with_context(|| "Checking MySQL certificate".to_string())?;
        TlsPrivateKey::from_file(base_dir.join(&config.store.mysql.key))
            .await
            .with_context(|| "Checking MySQL key".to_string())?;
    }
    if config.store.postgres.enable {
        TlsCertificateBundle::from_file(base_dir.join(&config.store.postgres.certificate))
            .await
            .with_context(|| "Checking PostgreSQL certificate".to_string())?;
        TlsPrivateKey::from_file(base_dir.join(&config.store.postgres.key))
            .await
            .with_context(|| "Checking PostgreSQL key".to_string())?;
    }
    if let Some(rbi) = config.store.rbi.as_ref() {
        for transport in &rbi.broker_transports {
            if let RbiBrokerTransportConfig::RemoteQuicMtls {
                name,
                ca_certificate,
                client_certificate,
                client_key,
                ..
            } = transport
            {
                let ca_bundle = TlsCertificateBundle::from_file(base_dir.join(ca_certificate))
                    .await
                    .with_context(|| {
                        format!("Checking RBI remote broker `{name}` CA certificate")
                    })?;
                let mut root_store = rustls::RootCertStore::empty();
                for cert in ca_bundle.certificates() {
                    root_store.add(cert.clone()).with_context(|| {
                        format!("Checking RBI remote broker `{name}` CA certificate")
                    })?;
                }
                let certificate =
                    TlsCertificateBundle::from_file(base_dir.join(client_certificate))
                        .await
                        .with_context(|| {
                            format!("Checking RBI remote broker `{name}` client certificate")
                        })?;
                let private_key = TlsPrivateKey::from_file(base_dir.join(client_key))
                    .await
                    .with_context(|| {
                        format!("Checking RBI remote broker `{name}` client private key")
                    })?;
                TlsCertificateAndPrivateKey {
                    certificate,
                    private_key,
                }
                .verify_key_matches_certificate()
                .with_context(|| {
                    format!(
                        "Checking RBI remote broker `{name}` client certificate and key match"
                    )
                })?;
            }
        }
    }
    info!("No problems found");
    Ok(())
}
