use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue};
use url::Url;
use uuid::Uuid;

use crate::config::{
    AuthorizationConfig, AuthorizationMode, AuthzenAuthScheme, AuthzenForwardClaim,
    AuthzenYamlConfig,
};
use crate::{Protocol, Secret};

/// Reserved claim names that cannot be forwarded via `forward_claims`.
pub const RESERVED_AUTHZEN_SUBJECT_CLAIMS: &[&str] = &[
    "issuer",
    "groups",
    "id",
    "type",
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "nonce",
    "at_hash",
    "c_hash",
    "s_hash",
    "jti",
    "sid",
    "auth_time",
    "azp",
];

/// Maximum number of additional claims allowed in `authorization.authzen.forward_claims`.
pub const MAX_FORWARDED_CLAIMS: usize = 16;

/// Maximum number of custom HTTP headers allowed in `authorization.authzen.headers`.
pub const MAX_AUTHZEN_CUSTOM_HEADERS: usize = 16;

/// Reserved HTTP header names that cannot be configured via `authorization.authzen.headers`
/// or [`crate::authzen::AuthzenClient::with_headers`] (matched case-insensitively).
pub const RESERVED_AUTHZEN_HTTP_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "content-type",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "accept-encoding",
    "content-encoding",
];

/// Lower bound (in seconds) for `authorization.authzen.native_approval_ttl_seconds`.
pub const MIN_NATIVE_APPROVAL_TTL_SECS: u64 = 60;

/// Upper bound (in seconds) for `authorization.authzen.native_approval_ttl_seconds`.
pub const MAX_NATIVE_APPROVAL_TTL_SECS: u64 = 3_600;

/// Network deadlines applied by [`crate::authzen::AuthzenClient`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthzenTimeouts {
    /// Maximum time allowed for the complete evaluation request.
    pub request: Duration,
    /// Maximum time allowed to establish a connection.
    pub connect: Duration,
}

impl Default for AuthzenTimeouts {
    fn default() -> Self {
        Self {
            request: Duration::from_secs(5),
            connect: Duration::from_secs(2),
        }
    }
}

/// A verified identity to present to the policy decision point.
///
/// The caller remains responsible for verifying these claims before constructing
/// this value. The client transmits them without deriving or modifying them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenSubject {
    pub issuer: String,
    pub sub: String,
    pub groups: Vec<String>,
    /// Additional allowlisted verified ID-token claims flattened into
    /// `subject.properties` (never overriding `issuer` or `groups`).
    pub extra_claims: BTreeMap<String, serde_json::Value>,
}

/// Filter verified extra OIDC claims through an explicit allowlist, dropping
/// reserved keys, applying optional per-claim defaults when absent, and capping
/// the number of forwarded attributes.
pub fn filter_forwarded_claims(
    claims: &BTreeMap<String, serde_json::Value>,
    allowlist: &[AuthzenForwardClaim],
) -> BTreeMap<String, serde_json::Value> {
    let mut out = BTreeMap::new();
    for entry in allowlist.iter().take(MAX_FORWARDED_CLAIMS) {
        let name = entry.name().trim();
        if name.is_empty() || RESERVED_AUTHZEN_SUBJECT_CLAIMS.contains(&name) {
            continue;
        }
        if let Some(value) = claims.get(name) {
            out.insert(name.to_owned(), value.clone());
        } else if let Some(default) = entry.default_value() {
            out.insert(name.to_owned(), default.clone());
        }
    }
    out
}

/// Configured AuthZEN action vocabulary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenAction(String);

impl AuthzenAction {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthzenClientError> {
        let value = value.into();
        validate_vocabulary_value(&value, "action")?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Configured AuthZEN resource-type vocabulary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenResourceType(String);

impl AuthzenResourceType {
    pub fn new(value: impl Into<String>) -> Result<Self, AuthzenClientError> {
        let value = value.into();
        validate_vocabulary_value(&value, "resource type")?;
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Policy-neutral action and resource-type names for target authorization.
///
/// The same value is consumed by Evaluation, Resource Search, and Batch
/// Evaluations, preventing AuthZEN operations from silently using different
/// vocabularies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenTargetVocabulary {
    action: AuthzenAction,
    resource_type: AuthzenResourceType,
}

impl AuthzenTargetVocabulary {
    pub fn new(
        action: impl Into<String>,
        resource_type: impl Into<String>,
    ) -> Result<Self, AuthzenClientError> {
        Ok(Self {
            action: AuthzenAction::new(action)?,
            resource_type: AuthzenResourceType::new(resource_type)?,
        })
    }

    pub fn action(&self) -> &AuthzenAction {
        &self.action
    }

    pub fn resource_type(&self) -> &AuthzenResourceType {
        &self.resource_type
    }

    pub fn protocol_default(_protocol: Protocol) -> Self {
        Self {
            action: AuthzenAction("connect".to_owned()),
            resource_type: AuthzenResourceType("target".to_owned()),
        }
    }
}

fn validate_vocabulary_value(value: &str, field: &'static str) -> Result<(), AuthzenClientError> {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(AuthzenClientError::InvalidVocabularyConfiguration(field));
    }
    Ok(())
}

/// AuthZEN vocabulary and candidate resources for one Access Evaluations Batch
/// operation (`POST /access/v1/evaluations`).
///
/// Used as an explicit alternative to Resource Search for stateless ABAC PDPs
/// (such as Cerbos or OPA adapters) that do not store a resource inventory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenBatchEvaluationsRequest {
    pub endpoint: Url,
    pub subject: AuthzenSubject,
    pub vocabulary: AuthzenTargetVocabulary,
    pub resources: Vec<AuthzenTargetResource>,
}

/// AuthZEN vocabulary and safety limits for one Resource Search operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenResourceSearchRequest {
    pub endpoint: Url,
    pub subject: AuthzenSubject,
    pub vocabulary: AuthzenTargetVocabulary,
    /// Requested maximum number of results in each standard AuthZEN page.
    ///
    /// A zero limit is intentionally unsupported as a local safety constraint,
    /// even if a particular PDP assigns it another meaning.
    pub page_limit: u64,
    /// Maximum number of response pages accepted for this operation.
    pub max_pages: usize,
    /// Maximum number of result entries accepted across all pages.
    pub max_results: usize,
}

/// A protocol-neutral request for a decision about access to one Warpgate
/// target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenDecisionRequest {
    pub subject: AuthzenSubject,
    pub resource: AuthzenTargetResource,
    pub vocabulary: AuthzenTargetVocabulary,
}

/// The typed target resource presented to an authorization decision service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthzenTargetResource {
    pub target_id: Uuid,
    pub protocol: Protocol,
}

/// Protocol-facing decision service contract.
#[async_trait::async_trait]
pub trait AuthorizationDecisionService {
    type Error;

    async fn evaluate(&self, decision: &AuthzenDecisionRequest) -> Result<bool, Self::Error>;
}

impl AuthzenDecisionRequest {
    /// Construct a target decision with the default target vocabulary.
    pub fn target(subject: AuthzenSubject, target_id: Uuid, protocol: Protocol) -> Self {
        Self {
            subject,
            resource: AuthzenTargetResource {
                target_id,
                protocol,
            },
            vocabulary: AuthzenTargetVocabulary::protocol_default(protocol),
        }
    }

    /// Construct a target decision with deployment-supplied policy vocabulary.
    pub fn target_with_vocabulary(
        subject: AuthzenSubject,
        target_id: Uuid,
        protocol: Protocol,
        vocabulary: AuthzenTargetVocabulary,
    ) -> Self {
        Self {
            subject,
            resource: AuthzenTargetResource {
                target_id,
                protocol,
            },
            vocabulary,
        }
    }
}

pub const fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Http => "http",
        Protocol::Ssh => "ssh",
        Protocol::MySql => "mysql",
        Protocol::Postgres => "postgres",
        Protocol::Kubernetes => "kubernetes",
        Protocol::Vnc => "vnc",
        Protocol::Rdp => "rdp",
        Protocol::RemoteBrowser => "remote_browser",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthzenClientError {
    #[error("invalid AuthZEN bearer token")]
    InvalidBearerToken,
    #[error("invalid AuthZEN custom header: {0}")]
    InvalidCustomHeader(String),
    #[error("invalid AuthZEN target-authorization vocabulary: malformed {0}")]
    InvalidVocabularyConfiguration(&'static str),
    #[error("could not configure TLS for AuthZEN HTTP client: {0}")]
    TlsSetup(#[from] warpgate_tls::RustlsSetupError),
    #[error("could not build AuthZEN HTTP client: {0}")]
    ClientBuild(reqwest::Error),
    #[error("AuthZEN request timed out")]
    Timeout,
    #[error("AuthZEN evaluation transport failed: {0}")]
    Transport(reqwest::Error),
    #[error("AuthZEN server returned HTTP {0}")]
    HttpStatus(reqwest::StatusCode),
    #[error("AuthZEN server did not return application/json")]
    InvalidContentType,
    #[error("AuthZEN response body exceeded {0} bytes")]
    ResponseTooLarge(usize),
    #[error("AuthZEN server returned an invalid decision: {0}")]
    InvalidDecision(serde_json::Error),
    #[error("invalid AuthZEN Resource Search configuration: {0}")]
    InvalidSearchConfiguration(&'static str),
    #[error("AuthZEN server returned an invalid Resource Search page: {0}")]
    InvalidSearchPage(serde_json::Error),
    #[error("AuthZEN Resource Search returned an empty resource ID")]
    EmptyResourceId,
    #[error("AuthZEN Resource Search returned resource type {actual:?}, expected {expected:?}")]
    MismatchedResourceType { expected: String, actual: String },
    #[error("AuthZEN Resource Search page declared {declared} results but contained {actual}")]
    SearchCountMismatch { declared: u64, actual: usize },
    #[error("AuthZEN Resource Search repeated a pagination token")]
    PaginationLoop,
    #[error("AuthZEN Resource Search exceeded the {0}-page limit")]
    PageLimitExceeded(usize),
    #[error("AuthZEN Resource Search exceeded the {0}-result limit")]
    ResultLimitExceeded(usize),
    #[error("AuthZEN server returned an invalid batch evaluations response: {0}")]
    InvalidBatchResponse(serde_json::Error),
    #[error("AuthZEN batch evaluations returned {actual} decisions, expected {expected}")]
    BatchCountMismatch { expected: usize, actual: usize },
}

/// Fail-fast startup configuration validation error for `authorization`.
#[derive(Debug, thiserror::Error)]
pub enum AuthorizationConfigError {
    #[error("`authorization.mode: external` requires an `authorization.authzen` block")]
    MissingAuthzenConfig,
    #[error(
        "`authorization.authzen.bearer_token` is required and must be non-empty in `mode: external`"
    )]
    MissingBearerToken,
    #[error("invalid `authorization.authzen.bearer_token` for the configured `auth_scheme`")]
    InvalidBearerToken,
    #[error("invalid `authorization.authzen.evaluation_endpoint`: {0}")]
    InvalidEvaluationEndpoint(&'static str),
    #[error(
        "`authorization.mode: external` requires at least one of `authorization.authzen.resource_search_endpoint` or `authorization.authzen.evaluations_endpoint`"
    )]
    MissingListingEndpoint,
    #[error("invalid `{field}`: {reason}")]
    InvalidListingEndpoint {
        field: &'static str,
        reason: &'static str,
    },
    #[error("invalid AuthZEN vocabulary: {0}")]
    InvalidVocabulary(AuthzenClientError),
    #[error(
        "`authorization.authzen.native_approval_ttl_seconds` ({0}) must be between {MIN_NATIVE_APPROVAL_TTL_SECS} and {MAX_NATIVE_APPROVAL_TTL_SECS}"
    )]
    InvalidNativeApprovalTtl(u64),
    #[error("invalid `authorization.authzen.headers`: {0}")]
    InvalidCustomHeader(String),
    #[error("invalid `authorization.authzen.forward_claims`: {0}")]
    InvalidForwardClaim(String),
    #[error("could not build AuthZEN HTTP client: {0}")]
    ClientBuild(#[from] AuthzenClientError),
}

/// Guaranteed non-empty target-listing endpoint configuration validated at
/// startup (`D6` Option A).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthzenListingEndpoints {
    ResourceSearch {
        search: Url,
        evaluations: Option<Url>,
    },
    BatchEvaluations {
        evaluations: Url,
    },
}

/// Validated, YAML-only AuthZEN runtime settings derived fail-fast from
/// [`AuthzenYamlConfig`].
#[derive(Clone)]
pub struct AuthzenSettings {
    pub evaluation_endpoint: Url,
    pub listing: AuthzenListingEndpoints,
    pub auth_scheme: AuthzenAuthScheme,
    pub bearer_token: Secret<String>,
    pub headers: BTreeMap<String, Secret<String>>,
    pub vocabulary: AuthzenTargetVocabulary,
    pub native_approval_ttl: Duration,
    pub forward_claims: Vec<AuthzenForwardClaim>,
}

impl fmt::Debug for AuthzenSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .keys()
            .map(|name| (name.as_str(), "[REDACTED]"))
            .collect();
        formatter
            .debug_struct("AuthzenSettings")
            .field("evaluation_endpoint", &self.evaluation_endpoint)
            .field("listing", &self.listing)
            .field("auth_scheme", &self.auth_scheme)
            .field("bearer_token", &"[REDACTED]")
            .field("headers", &redacted_headers)
            .field("vocabulary", &self.vocabulary)
            .field("native_approval_ttl", &self.native_approval_ttl)
            .field("forward_claims", &self.forward_claims)
            .finish()
    }
}

impl AuthzenSettings {
    /// Validate an [`AuthorizationConfig`] into `None` (`mode: local`) or
    /// `Some(AuthzenSettings)` (`mode: external`).
    pub fn from_authorization_config(
        authz: &AuthorizationConfig,
    ) -> Result<Option<Self>, AuthorizationConfigError> {
        match authz.mode {
            AuthorizationMode::Local => Ok(None),
            AuthorizationMode::External => {
                let cfg = authz
                    .authzen
                    .as_ref()
                    .ok_or(AuthorizationConfigError::MissingAuthzenConfig)?;
                Self::try_from(cfg).map(Some)
            }
        }
    }

    /// Construct a dedicated [`crate::authzen::AuthzenClient`] from these
    /// validated settings (zero global client pool).
    pub fn build_client(&self) -> Result<crate::authzen::AuthzenClient, AuthzenClientError> {
        let client = crate::authzen::AuthzenClient::new_with_scheme(
            self.evaluation_endpoint.clone(),
            self.bearer_token.expose_secret(),
            self.auth_scheme,
            AuthzenTimeouts::default(),
        )?;
        client.with_headers(
            self.headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.expose_secret().as_str())),
        )
    }
}

impl TryFrom<&AuthzenYamlConfig> for AuthzenSettings {
    type Error = AuthorizationConfigError;

    fn try_from(cfg: &AuthzenYamlConfig) -> Result<Self, Self::Error> {
        let Some(bearer_token) = cfg.bearer_token.as_ref() else {
            return Err(AuthorizationConfigError::MissingBearerToken);
        };
        let raw_token = bearer_token.expose_secret();
        if raw_token.is_empty() {
            return Err(AuthorizationConfigError::MissingBearerToken);
        }
        validate_auth_token(raw_token, cfg.auth_scheme)
            .map_err(|_| AuthorizationConfigError::InvalidBearerToken)?;

        let evaluation_endpoint = cfg
            .evaluation_endpoint
            .parse::<Url>()
            .map_err(|_| AuthorizationConfigError::InvalidEvaluationEndpoint("malformed URL"))?;
        let permitted_scheme = evaluation_endpoint.scheme() == "https"
            || (cfg.allow_insecure_http && evaluation_endpoint.scheme() == "http");
        if !permitted_scheme {
            return Err(AuthorizationConfigError::InvalidEvaluationEndpoint(
                "scheme must be https (or http only with allow_insecure_http: true)",
            ));
        }
        if evaluation_endpoint.host_str().is_none() {
            return Err(AuthorizationConfigError::InvalidEvaluationEndpoint(
                "missing host",
            ));
        }
        if !evaluation_endpoint.username().is_empty() || evaluation_endpoint.password().is_some() {
            return Err(AuthorizationConfigError::InvalidEvaluationEndpoint(
                "endpoint must not contain userinfo",
            ));
        }
        if evaluation_endpoint.fragment().is_some() {
            return Err(AuthorizationConfigError::InvalidEvaluationEndpoint(
                "endpoint must not contain a fragment",
            ));
        }

        let search_endpoint = cfg
            .resource_search_endpoint
            .as_deref()
            .map(|value| {
                let url = value.parse::<Url>().map_err(|_| {
                    AuthorizationConfigError::InvalidListingEndpoint {
                        field: "authorization.authzen.resource_search_endpoint",
                        reason: "malformed URL",
                    }
                })?;
                validate_resource_search_endpoint(&evaluation_endpoint, &url).map_err(|err| {
                    let reason = match err {
                        AuthzenClientError::InvalidSearchConfiguration(reason) => reason,
                        _ => "invalid search endpoint",
                    };
                    AuthorizationConfigError::InvalidListingEndpoint {
                        field: "authorization.authzen.resource_search_endpoint",
                        reason,
                    }
                })?;
                Ok::<_, AuthorizationConfigError>(url)
            })
            .transpose()?;

        let evaluations_endpoint = cfg
            .evaluations_endpoint
            .as_deref()
            .map(|value| {
                let url = value.parse::<Url>().map_err(|_| {
                    AuthorizationConfigError::InvalidListingEndpoint {
                        field: "authorization.authzen.evaluations_endpoint",
                        reason: "malformed URL",
                    }
                })?;
                validate_resource_search_endpoint(&evaluation_endpoint, &url).map_err(|err| {
                    let reason = match err {
                        AuthzenClientError::InvalidSearchConfiguration(reason) => reason,
                        _ => "invalid batch evaluations endpoint",
                    };
                    AuthorizationConfigError::InvalidListingEndpoint {
                        field: "authorization.authzen.evaluations_endpoint",
                        reason,
                    }
                })?;
                Ok::<_, AuthorizationConfigError>(url)
            })
            .transpose()?;

        let listing = match (search_endpoint, evaluations_endpoint) {
            (Some(search), evaluations) => AuthzenListingEndpoints::ResourceSearch {
                search,
                evaluations,
            },
            (None, Some(evaluations)) => AuthzenListingEndpoints::BatchEvaluations { evaluations },
            (None, None) => return Err(AuthorizationConfigError::MissingListingEndpoint),
        };

        if !(MIN_NATIVE_APPROVAL_TTL_SECS..=MAX_NATIVE_APPROVAL_TTL_SECS)
            .contains(&cfg.native_approval_ttl_seconds)
        {
            return Err(AuthorizationConfigError::InvalidNativeApprovalTtl(
                cfg.native_approval_ttl_seconds,
            ));
        }

        let vocabulary =
            AuthzenTargetVocabulary::new(cfg.action.clone(), cfg.resource_type.clone())
                .map_err(AuthorizationConfigError::InvalidVocabulary)?;

        validate_custom_headers(
            cfg.headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.expose_secret().as_str())),
        )
        .map_err(|err| AuthorizationConfigError::InvalidCustomHeader(err.to_string()))?;

        validate_forward_claims(&cfg.forward_claims)?;

        Ok(Self {
            evaluation_endpoint,
            listing,
            auth_scheme: cfg.auth_scheme,
            bearer_token: bearer_token.clone(),
            headers: cfg.headers.clone(),
            vocabulary,
            native_approval_ttl: Duration::from_secs(cfg.native_approval_ttl_seconds),
            forward_claims: cfg.forward_claims.clone(),
        })
    }
}

/// Validate a bearer or basic token value for the configured AuthZEN scheme.
pub(crate) fn validate_auth_token(
    token: &str,
    scheme: AuthzenAuthScheme,
) -> Result<HeaderValue, AuthzenClientError> {
    if token.trim().is_empty() {
        return Err(AuthzenClientError::InvalidBearerToken);
    }
    if scheme == AuthzenAuthScheme::Bearer && token.chars().any(char::is_whitespace) {
        return Err(AuthzenClientError::InvalidBearerToken);
    }
    let prefix = match scheme {
        AuthzenAuthScheme::Bearer => "Bearer",
        AuthzenAuthScheme::Basic => "Basic",
    };
    let mut header = HeaderValue::from_str(&format!("{prefix} {token}"))
        .map_err(|_| AuthzenClientError::InvalidBearerToken)?;
    header.set_sensitive(true);
    Ok(header)
}

/// Validate and parse custom AuthZEN HTTP headers, rejecting reserved headers
/// (case-insensitively), case-insensitive duplicates, invalid names/values,
/// empty values, and counts exceeding [`MAX_AUTHZEN_CUSTOM_HEADERS`].
pub fn validate_custom_headers<I, K, V>(
    headers: I,
) -> Result<Vec<(HeaderName, HeaderValue)>, AuthzenClientError>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut parsed = Vec::new();
    let mut seen_canonical = HashSet::new();

    for (raw_name, raw_value) in headers {
        if parsed.len() >= MAX_AUTHZEN_CUSTOM_HEADERS {
            return Err(AuthzenClientError::InvalidCustomHeader(format!(
                "exceeds maximum of {MAX_AUTHZEN_CUSTOM_HEADERS} custom headers"
            )));
        }
        let name_str = raw_name.as_ref();
        if name_str.is_empty()
            || name_str.trim() != name_str
            || name_str
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(AuthzenClientError::InvalidCustomHeader(format!(
                "invalid header name {name_str:?}"
            )));
        }
        let name = HeaderName::from_bytes(name_str.as_bytes()).map_err(|_| {
            AuthzenClientError::InvalidCustomHeader(format!("invalid header name {name_str:?}"))
        })?;
        if RESERVED_AUTHZEN_HTTP_HEADERS.contains(&name.as_str()) {
            return Err(AuthzenClientError::InvalidCustomHeader(format!(
                "reserved HTTP header {name_str:?} is not allowed"
            )));
        }
        if !seen_canonical.insert(name.as_str().to_owned()) {
            return Err(AuthzenClientError::InvalidCustomHeader(format!(
                "duplicate HTTP header {name_str:?} (case-insensitive collision)"
            )));
        }
        let val_str = raw_value.as_ref();
        if val_str.trim().is_empty() {
            return Err(AuthzenClientError::InvalidCustomHeader(format!(
                "header {name_str:?} value must be non-empty"
            )));
        }
        let mut value = HeaderValue::from_str(val_str).map_err(|_| {
            AuthzenClientError::InvalidCustomHeader(format!(
                "header {name_str:?} contains invalid characters"
            ))
        })?;
        value.set_sensitive(true);
        parsed.push((name, value));
    }

    Ok(parsed)
}

/// Fail-closed startup validation for `authorization.authzen.forward_claims`.
pub fn validate_forward_claims(
    claims: &[AuthzenForwardClaim],
) -> Result<(), AuthorizationConfigError> {
    if claims.len() > MAX_FORWARDED_CLAIMS {
        return Err(AuthorizationConfigError::InvalidForwardClaim(format!(
            "exceeds maximum of {MAX_FORWARDED_CLAIMS} forwarded claims"
        )));
    }
    let mut seen = HashSet::new();
    for entry in claims {
        let name = entry.name();
        if name.is_empty()
            || name.trim() != name
            || name.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(AuthorizationConfigError::InvalidForwardClaim(format!(
                "invalid claim name {name:?}"
            )));
        }
        if RESERVED_AUTHZEN_SUBJECT_CLAIMS.contains(&name) {
            return Err(AuthorizationConfigError::InvalidForwardClaim(format!(
                "reserved claim {name:?} cannot be forwarded"
            )));
        }
        if !seen.insert(name) {
            return Err(AuthorizationConfigError::InvalidForwardClaim(format!(
                "duplicate claim {name:?}"
            )));
        }
    }
    Ok(())
}

/// Validate a Resource Search or Batch Evaluations endpoint before any AuthZEN
/// operation is run.
pub fn validate_resource_search_endpoint(
    evaluation_endpoint: &Url,
    search_endpoint: &Url,
) -> Result<(), AuthzenClientError> {
    if !matches!(search_endpoint.scheme(), "http" | "https") {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "endpoint scheme is not HTTP(S)",
        ));
    }
    if !search_endpoint.username().is_empty() || search_endpoint.password().is_some() {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "endpoint contains userinfo",
        ));
    }
    if search_endpoint.fragment().is_some() {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "endpoint contains a fragment",
        ));
    }
    // Origin comparison includes scheme, host, and effective port. This keeps
    // an explicitly configured same-origin HTTP lab usable, while preventing
    // HTTPS-to-HTTP downgrade and cross-origin bearer disclosure.
    if search_endpoint.origin() != evaluation_endpoint.origin() {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "endpoint origin differs from the evaluation endpoint",
        ));
    }
    Ok(())
}

pub(crate) fn validate_search(
    evaluation_endpoint: &Url,
    search: &AuthzenResourceSearchRequest,
) -> Result<(), AuthzenClientError> {
    validate_resource_search_endpoint(evaluation_endpoint, &search.endpoint)?;
    if search.page_limit == 0 {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "page limit is zero",
        ));
    }
    if search.max_pages == 0 {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "page bound is zero",
        ));
    }
    if search.max_results == 0 {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "result bound is zero",
        ));
    }
    Ok(())
}
