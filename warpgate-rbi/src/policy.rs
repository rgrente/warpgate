use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use http::HeaderName;
use rustls::ClientConfig;
use sha2::{Digest, Sha256};
use warpgate_common::{
    MAX_EGRESS_AUTH_HEADERS, RemoteBrowserHttpAuth, SecretResolver, TargetId,
    TargetRemoteBrowserOptions, TargetSessionId, Tls, UserId, validate_egress_basic_credentials,
    validate_egress_basic_username, validate_egress_bearer_token, validate_egress_header_name,
    validate_egress_header_value, validate_egress_mtls_certificate_pem,
};
use warpgate_tls::TlsMode;
use zeroize::Zeroizing;

use crate::audit::EgressAuthFailureReason;
use crate::dns::DEFAULT_DNS_TIMEOUT;
use crate::error::EgressProxyError;
use crate::origin::{NormalizedOrigin, OriginAllowlist, OriginScheme};
use crate::tls_ca::build_upstream_client_config;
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

/// HTTP authentication mode resolved for host-side egress injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResolvedHttpAuthMode {
    #[default]
    None,
    Basic,
    Bearer,
    Headers,
}

impl ResolvedHttpAuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Basic => "basic",
            Self::Bearer => "bearer",
            Self::Headers => "headers",
        }
    }
}

/// Host-resident resolved egress authentication material for a single RBI session.
///
/// Secret header values are stored in [`Zeroizing<String>`] and zeroized on drop.
/// Upstream mTLS client private keys are immediately consumed into `upstream_tls_config`
/// and zeroized before broker spawn. Never serialized or exposed to the broker or guest.
#[derive(Clone, Default)]
pub struct ResolvedEgressAuth {
    http_mode: ResolvedHttpAuthMode,
    injected_headers: Vec<(HeaderName, Zeroizing<String>)>,
    upstream_tls_config: Option<Arc<ClientConfig>>,
    mtls_enabled: bool,
    mtls_cert_sha256: Option<String>,
}

impl fmt::Debug for ResolvedEgressAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedEgressAuth")
            .field("http_mode", &self.http_mode)
            .field("header_names", &self.sorted_header_names())
            .field("mtls_enabled", &self.mtls_enabled)
            .field("mtls_cert_sha256", &self.mtls_cert_sha256)
            .finish()
    }
}

impl ResolvedEgressAuth {
    /// Resolves and validates `options.egress_auth` on the Warpgate host before broker spawn.
    ///
    /// Fails closed on insecure target scheme, secret backend resolution failure, malformed
    /// credentials/headers, or invalid/mismatched mTLS PEM material.
    pub async fn resolve(
        options: &TargetRemoteBrowserOptions,
        secret_resolver: &dyn SecretResolver,
    ) -> Result<Self, (EgressAuthFailureReason, String)> {
        if !options.egress_auth.is_configured() {
            return Ok(Self::default());
        }

        let target_origin = NormalizedOrigin::parse_from_url(&options.url).map_err(|e| {
            (
                EgressAuthFailureReason::InsecureTargetScheme,
                format!("invalid target URL: {e}"),
            )
        })?;
        if target_origin.scheme != OriginScheme::Https || options.tls.mode == TlsMode::Disabled {
            return Err((
                EgressAuthFailureReason::InsecureTargetScheme,
                "egress authentication requires an https:// target URL and enabled TLS".to_owned(),
            ));
        }

        let (http_mode, injected_headers) = match &options.egress_auth.http {
            RemoteBrowserHttpAuth::None(_) => (ResolvedHttpAuthMode::None, Vec::new()),
            RemoteBrowserHttpAuth::Basic(auth) => {
                validate_egress_basic_username(&auth.username)
                    .map_err(|e| (EgressAuthFailureReason::InvalidCredentialFormat, e))?;
                let resolved_pw = auth
                    .password
                    .resolve(secret_resolver)
                    .await
                    .map_err(|e| {
                        (
                            EgressAuthFailureReason::SecretResolutionFailed,
                            format!("failed to resolve basic auth password: {e}"),
                        )
                    })?;
                let password = Zeroizing::new(resolved_pw.expose_secret().clone());
                validate_egress_basic_credentials(&auth.username, &password)
                    .map_err(|e| (EgressAuthFailureReason::InvalidCredentialFormat, e))?;
                let pair = Zeroizing::new(format!("{}:{}", auth.username, password.as_str()));
                let encoded = Zeroizing::new(data_encoding::BASE64.encode(pair.as_bytes()));
                let header_value = Zeroizing::new(format!("Basic {}", encoded.as_str()));
                (
                    ResolvedHttpAuthMode::Basic,
                    vec![(HeaderName::from_static("authorization"), header_value)],
                )
            }
            RemoteBrowserHttpAuth::Bearer(auth) => {
                let resolved_tok = auth.token.resolve(secret_resolver).await.map_err(|e| {
                    (
                        EgressAuthFailureReason::SecretResolutionFailed,
                        format!("failed to resolve bearer token: {e}"),
                    )
                })?;
                let token = Zeroizing::new(resolved_tok.expose_secret().clone());
                validate_egress_bearer_token(&token)
                    .map_err(|e| (EgressAuthFailureReason::InvalidCredentialFormat, e))?;
                let header_value = Zeroizing::new(format!("Bearer {}", token.as_str()));
                (
                    ResolvedHttpAuthMode::Bearer,
                    vec![(HeaderName::from_static("authorization"), header_value)],
                )
            }
            RemoteBrowserHttpAuth::Headers(auth) => {
                if auth.headers.is_empty() || auth.headers.len() > MAX_EGRESS_AUTH_HEADERS {
                    return Err((
                        EgressAuthFailureReason::InvalidCredentialFormat,
                        format!(
                            "custom headers auth requires between 1 and {MAX_EGRESS_AUTH_HEADERS} headers"
                        ),
                    ));
                }
                let mut seen = HashSet::with_capacity(auth.headers.len());
                let mut resolved_headers = Vec::with_capacity(auth.headers.len());
                for header in &auth.headers {
                    let parsed_name = validate_egress_header_name(&header.name)
                        .map_err(|e| (EgressAuthFailureReason::InvalidCredentialFormat, e))?;
                    let name = HeaderName::from_bytes(parsed_name.as_str().as_bytes()).map_err(
                        |_| {
                            (
                                EgressAuthFailureReason::InvalidCredentialFormat,
                                format!("invalid HTTP header name '{}'", header.name),
                            )
                        },
                    )?;
                    if !seen.insert(name.clone()) {
                        return Err((
                            EgressAuthFailureReason::InvalidCredentialFormat,
                            format!("duplicate custom header '{}'", name.as_str()),
                        ));
                    }
                    let resolved_val =
                        header.value.resolve(secret_resolver).await.map_err(|e| {
                            (
                                EgressAuthFailureReason::SecretResolutionFailed,
                                format!(
                                    "failed to resolve custom header '{}': {e}",
                                    name.as_str()
                                ),
                            )
                        })?;
                    let val = Zeroizing::new(resolved_val.expose_secret().clone());
                    validate_egress_header_value(&val)
                        .map_err(|e| (EgressAuthFailureReason::InvalidCredentialFormat, e))?;
                    resolved_headers.push((name, val));
                }
                (ResolvedHttpAuthMode::Headers, resolved_headers)
            }
        };

        let has_http_auth = !injected_headers.is_empty();

        let (upstream_tls_config, mtls_enabled, mtls_cert_sha256) =
            if let Some(mtls) = &options.egress_auth.client_certificate {
                let cert_pem = mtls.certificate.expose_secret();
                let certs = validate_egress_mtls_certificate_pem(cert_pem)
                    .map_err(|e| (EgressAuthFailureReason::InvalidClientCertificate, e))?;
                let leaf_digest = Sha256::digest(certs[0].as_ref());
                let sha256_hex = data_encoding::HEXLOWER.encode(&leaf_digest);

                let resolved_key =
                    mtls.private_key
                        .resolve(secret_resolver)
                        .await
                        .map_err(|e| {
                            (
                                EgressAuthFailureReason::SecretResolutionFailed,
                                format!("failed to resolve client certificate private key: {e}"),
                            )
                        })?;
                let key_pem = Zeroizing::new(resolved_key.expose_secret().clone());
                if key_pem.trim().is_empty() {
                    return Err((
                        EgressAuthFailureReason::InvalidClientCertificate,
                        "client certificate private key must not be empty".to_owned(),
                    ));
                }

                let cfg = build_upstream_client_config(
                    &options.tls,
                    Some((cert_pem.as_bytes(), key_pem.as_bytes())),
                    has_http_auth,
                )
                .map_err(|e| {
                    (
                        EgressAuthFailureReason::InvalidClientCertificate,
                        format!("invalid mTLS client certificate or private key: {e}"),
                    )
                })?;
                // Drop and zeroize the private key PEM buffer immediately after constructing ClientConfig.
                drop(key_pem);

                (Some(cfg), true, Some(sha256_hex))
            } else {
                let cfg = build_upstream_client_config(&options.tls, None, has_http_auth).map_err(
                    |e| {
                        (
                            EgressAuthFailureReason::InvalidClientCertificate,
                            format!("failed to build upstream TLS config: {e}"),
                        )
                    },
                )?;
                (Some(cfg), false, None)
            };

        Ok(Self {
            http_mode,
            injected_headers,
            upstream_tls_config,
            mtls_enabled,
            mtls_cert_sha256,
        })
    }

    pub const fn http_mode(&self) -> ResolvedHttpAuthMode {
        self.http_mode
    }

    pub fn is_active(&self) -> bool {
        self.has_http_auth() || self.mtls_enabled
    }

    pub fn has_http_auth(&self) -> bool {
        !self.injected_headers.is_empty()
    }

    pub const fn has_mtls(&self) -> bool {
        self.mtls_enabled
    }

    pub fn requires_tls_termination(&self) -> bool {
        self.is_active()
    }

    pub fn injected_headers(&self) -> &[(HeaderName, Zeroizing<String>)] {
        &self.injected_headers
    }

    pub fn sorted_header_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .injected_headers
            .iter()
            .map(|(name, _)| name.as_str().to_owned())
            .collect();
        names.sort();
        names
    }

    pub fn mtls_cert_sha256(&self) -> Option<&str> {
        self.mtls_cert_sha256.as_deref()
    }

    pub fn upstream_tls_config(&self) -> Option<&Arc<ClientConfig>> {
        self.upstream_tls_config.as_ref()
    }
}

type PolicyEventCallback = dyn Fn(&str, &str) + Send + Sync;

/// Non-blocking callback used by [`EgressPolicy`] to mirror secret-free policy events (such as
/// `egress_blocked` and `egress_auth_failed`) into an active session recorder.
#[derive(Clone)]
pub struct PolicyEventSink(Arc<PolicyEventCallback>);

impl PolicyEventSink {
    pub fn new(f: impl Fn(&str, &str) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    pub fn emit(&self, event: &str, detail: &str) {
        (self.0)(event, detail);
    }
}

impl fmt::Debug for PolicyEventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PolicyEventSink").finish()
    }
}

/// Egress policy enforced by [`crate::EgressProxy`] for a single RBI session.
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    pub session: SessionMetadata,
    pub target_origin: NormalizedOrigin,
    pub allowed_origins: OriginAllowlist,
    pub allow_private_egress: bool,
    pub tls: Tls,
    pub resolved_auth: ResolvedEgressAuth,
    pub policy_event_sink: Option<PolicyEventSink>,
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
            resolved_auth: ResolvedEgressAuth::default(),
            policy_event_sink: None,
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

    /// Attaches host-resolved egress authentication material to this session policy.
    #[must_use]
    pub fn with_resolved_auth(mut self, resolved_auth: ResolvedEgressAuth) -> Self {
        self.resolved_auth = resolved_auth;
        self
    }

    /// Attaches an optional secret-free policy event sink (e.g. `RemoteBrowserRecorder`).
    #[must_use]
    pub fn with_policy_event_sink(mut self, sink: Option<PolicyEventSink>) -> Self {
        self.policy_event_sink = sink;
        self
    }

    /// Forwards a secret-free policy event to the attached sink, if any.
    pub fn notify_policy_event(&self, event: &str, detail: &str) {
        if let Some(sink) = &self.policy_event_sink {
            sink.emit(event, detail);
        }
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
    /// ONLY over HTTPS when `origin == target_origin` AND (`tls.verify == false` OR host-side
    /// `egress_auth` is active).
    ///
    /// All IdP / asset / wildcard subdomain / secondary allowed origins remain end-to-end TLS
    /// pass-through tunnels.
    pub fn should_terminate_tls(&self, origin: &NormalizedOrigin) -> bool {
        origin.scheme == OriginScheme::Https
            && *origin == self.target_origin
            && (!self.tls.verify || self.resolved_auth.requires_tls_termination())
    }
}
