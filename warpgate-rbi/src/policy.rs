use std::net::IpAddr;
use std::time::Duration;

use warpgate_common::{TargetId, TargetRemoteBrowserOptions, TargetSessionId, Tls, UserId};

use crate::dns::DEFAULT_DNS_TIMEOUT;
use crate::error::EgressProxyError;
use crate::origin::{NormalizedOrigin, OriginAllowlist};
use crate::tls_sni::{DEFAULT_MAX_CLIENT_HELLO_BYTES, DEFAULT_TLS_PEEK_TIMEOUT};

/// Default timeout for reading an HTTP proxy request or upstream response head.
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Default timeout for establishing an upstream TCP connection.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default timeout for selective-TLS upstream and downstream handshakes.
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default timeout for forwarding an HTTP request or response body.
pub const DEFAULT_HTTP_BODY_TIMEOUT: Duration = Duration::from_secs(60);
/// Default maximum HTTP request/response header block size (64 KiB).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;

/// Session-scoped identity metadata attached to audit events and proxy policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMetadata {
    pub session_id: TargetSessionId,
    pub user_id: UserId,
    pub target_id: TargetId,
    pub target_name: String,
}

/// Egress policy enforced by [`crate::EgressProxy`] for a single RBI session.
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    pub session: SessionMetadata,
    pub target_origin: NormalizedOrigin,
    pub allowed_origins: OriginAllowlist,
    pub allow_private_egress: bool,
    pub tls: Tls,
    pub host_management_ips: Vec<IpAddr>,
    pub dns_timeout: Duration,
    pub connect_timeout: Duration,
    pub header_read_timeout: Duration,
    pub http_body_timeout: Duration,
    pub tls_peek_timeout: Duration,
    pub tls_handshake_timeout: Duration,
    pub max_header_bytes: usize,
    pub max_client_hello_bytes: usize,
}

impl EgressPolicy {
    /// Derives an [`EgressPolicy`] from [`TargetRemoteBrowserOptions`] and [`SessionMetadata`].
    ///
    /// Parses `options.url` into `target_origin`, parses every entry in `options.allowed_origins`,
    /// and automatically includes `target_origin` in the effective allowlist.
    pub fn from_target_options(
        options: &TargetRemoteBrowserOptions,
        session: SessionMetadata,
    ) -> Result<Self, EgressProxyError> {
        let target_origin = NormalizedOrigin::parse_from_url(&options.url)?;
        let mut allowed_origins = OriginAllowlist::from_strings(
            options.allowed_origins.iter().map(String::as_str),
        )?;
        allowed_origins.insert(target_origin.clone());

        Ok(Self {
            session,
            target_origin,
            allowed_origins,
            allow_private_egress: options.allow_private_egress,
            tls: options.tls.clone(),
            host_management_ips: Vec::new(),
            dns_timeout: DEFAULT_DNS_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            header_read_timeout: DEFAULT_HEADER_READ_TIMEOUT,
            http_body_timeout: DEFAULT_HTTP_BODY_TIMEOUT,
            tls_peek_timeout: DEFAULT_TLS_PEEK_TIMEOUT,
            tls_handshake_timeout: DEFAULT_TLS_HANDSHAKE_TIMEOUT,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_client_hello_bytes: DEFAULT_MAX_CLIENT_HELLO_BYTES,
        })
    }

    /// Configures host management IP addresses that are unconditionally forbidden
    /// even when `allow_private_egress` is enabled.
    #[must_use]
    pub fn with_host_management_ips(mut self, ips: impl IntoIterator<Item = IpAddr>) -> Self {
        self.host_management_ips = ips.into_iter().map(|ip| ip.to_canonical()).collect();
        self
    }

    /// Overrides the host-side DNS resolution timeout.
    #[must_use]
    pub const fn with_dns_timeout(mut self, timeout: Duration) -> Self {
        self.dns_timeout = timeout;
        self
    }

    /// Overrides the TLS ClientHello peek timeout (useful for tests).
    #[must_use]
    pub const fn with_tls_peek_timeout(mut self, timeout: Duration) -> Self {
        self.tls_peek_timeout = timeout;
        self
    }

    /// Overrides the selective-TLS upstream/downstream handshake timeout.
    #[must_use]
    pub const fn with_tls_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.tls_handshake_timeout = timeout;
        self
    }

    /// Overrides the maximum TLS ClientHello peek size in bytes (useful for tests).
    #[must_use]
    pub const fn with_max_client_hello_bytes(mut self, max_bytes: usize) -> Self {
        self.max_client_hello_bytes = max_bytes;
        self
    }

    /// Overrides the HTTP header read timeout.
    #[must_use]
    pub const fn with_header_read_timeout(mut self, timeout: Duration) -> Self {
        self.header_read_timeout = timeout;
        self
    }

    /// Overrides the HTTP request/response body forwarding timeout.
    #[must_use]
    pub const fn with_http_body_timeout(mut self, timeout: Duration) -> Self {
        self.http_body_timeout = timeout;
        self
    }

    /// Overrides the upstream TCP connect timeout.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Returns `true` if `origin` is permitted by this session's allowlist.
    pub fn is_origin_allowed(&self, origin: &NormalizedOrigin) -> bool {
        self.allowed_origins.is_allowed(origin)
    }

    /// Returns `true` iff selective TLS termination should be performed for `origin`:
    /// ONLY when `tls.verify == false` AND `origin == target_origin`.
    ///
    /// All IdP / asset / secondary allowed origins remain end-to-end TLS pass-through tunnels.
    pub fn should_terminate_tls(&self, origin: &NormalizedOrigin) -> bool {
        !self.tls.verify && *origin == self.target_origin
    }
}
