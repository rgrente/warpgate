use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use async_trait::async_trait;

use crate::error::EgressProxyError;
use crate::ip_filter::validate_all_ips;

/// Default timeout for host-side DNS resolution.
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Host-side asynchronous DNS resolver abstraction.
///
/// Production code uses [`TokioDnsResolver`]; tests can inject a deterministic mock
/// to simulate DNS rebinding and multi-record responses.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, EgressProxyError>;
}

/// Default host-side DNS resolver backed by [`tokio::net::lookup_host`] with a bounded timeout.
#[derive(Debug, Clone, Copy)]
pub struct TokioDnsResolver {
    timeout: Duration,
}

impl Default for TokioDnsResolver {
    fn default() -> Self {
        Self::new(DEFAULT_DNS_TIMEOUT)
    }
}

impl TokioDnsResolver {
    pub const fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

#[async_trait]
impl DnsResolver for TokioDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, EgressProxyError> {
        let addrs = tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, port)))
            .await
            .map_err(|_| EgressProxyError::DnsResolutionFailed {
                host: host.to_owned(),
                message: "DNS resolution timed out".to_owned(),
            })?
            .map_err(|e| EgressProxyError::DnsResolutionFailed {
                host: host.to_owned(),
                message: e.to_string(),
            })?;
        Ok(addrs.map(|addr| addr.ip()).collect())
    }
}

/// Resolves `host` (or parses it directly if it is an IP literal), canonicalizes every
/// returned IP, fails closed if ANY IP is blocked, and returns pinned [`SocketAddr`]s
/// ready for direct TCP connection without re-resolving DNS.
pub async fn resolve_and_pin(
    resolver: &dyn DnsResolver,
    host: &str,
    port: u16,
    allow_private_egress: bool,
    host_management_ips: &[IpAddr],
) -> Result<Vec<SocketAddr>, EgressProxyError> {
    let raw_ips = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![ip]
    } else {
        resolver.resolve(host, port).await?
    };

    if raw_ips.is_empty() {
        return Err(EgressProxyError::DnsResolutionEmpty(host.to_owned()));
    }

    let validated = validate_all_ips(&raw_ips, allow_private_egress, host_management_ips).map_err(
        |(ip, reason)| EgressProxyError::IpBlocked {
            host: host.to_owned(),
            ip,
            reason,
        },
    )?;

    Ok(validated
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}
