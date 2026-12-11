//! OpenID AuthZEN 1.0 client and fail-fast runtime service.
//!
//! Warpgate uses AuthZEN to delegate target authorization decisions to an
//! external Policy Decision Point (OpenFGA, Topaz, Cerbos, OPA, etc.) while
//! keeping all enforcement fail-closed and strictly bound to verified OIDC
//! ID-token projections.

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use crate::Protocol;
use crate::config::{
    AuthorizationConfig, AuthorizationMode, AuthzenAuthScheme, AuthzenForwardClaim,
    AuthzenYamlConfig,
};

mod client;
#[cfg(test)]
mod tests;

pub use client::{
    AuthzenClient, AuthzenClientError, AuthzenTimeouts, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_REQUEST_TIMEOUT, DEFAULT_RESOURCE_SEARCH_MAX_PAGES,
    DEFAULT_RESOURCE_SEARCH_MAX_RESULTS, DEFAULT_RESOURCE_SEARCH_PAGE_LIMIT, MAX_BATCH_RESOURCES,
    MAX_RESPONSE_BODY_BYTES, validate_resource_search_endpoint,
};

pub const DEFAULT_AUTHZEN_ACTION: &str = "connect";
pub const DEFAULT_AUTHZEN_RESOURCE_TYPE: &str = "target";
pub const DEFAULT_NATIVE_APPROVAL_TTL_SECS: u64 = 600;
pub const MIN_NATIVE_APPROVAL_TTL_SECS: u64 = 60;
pub const MAX_NATIVE_APPROVAL_TTL_SECS: u64 = 3600;

/// Maximum number of additional verified OIDC claims forwarded per AuthZEN
/// request.
pub const MAX_FORWARDED_CLAIMS: usize = 16;

/// OIDC claim names that are never allowed in `forward_claims` because they
/// are either already projected explicitly (`issuer`, `groups`) or standard
/// JWT envelope / session-binding fields.
pub const RESERVED_AUTHZEN_SUBJECT_CLAIMS: &[&str] = &[
    "issuer",
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "nonce",
    "at_hash",
    "c_hash",
    "auth_time",
    "groups",
];

/// Verified OIDC subject projected into every AuthZEN request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenSubject {
    pub issuer: String,
    pub sub: String,
    pub groups: Vec<String>,
    /// Allowlisted additional verified ID-token claims flattened directly into
    /// `subject.properties` alongside `issuer` and `groups`.
    pub extra_claims: BTreeMap<String, Value>,
}

/// Configured AuthZEN action and resource type vocabulary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenTargetVocabulary {
    pub action: String,
    pub resource_type: String,
}

impl Default for AuthzenTargetVocabulary {
    fn default() -> Self {
        Self {
            action: DEFAULT_AUTHZEN_ACTION.to_owned(),
            resource_type: DEFAULT_AUTHZEN_RESOURCE_TYPE.to_owned(),
        }
    }
}

impl AuthzenTargetVocabulary {
    pub fn new(
        action: impl Into<String>,
        resource_type: impl Into<String>,
    ) -> Result<Self, AuthzenClientError> {
        let action = action.into();
        let resource_type = resource_type.into();
        if !is_valid_vocabulary_token(&action) {
            return Err(AuthzenClientError::InvalidVocabulary("action"));
        }
        if !is_valid_vocabulary_token(&resource_type) {
            return Err(AuthzenClientError::InvalidVocabulary("resource type"));
        }
        Ok(Self {
            action,
            resource_type,
        })
    }
}

fn is_valid_vocabulary_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b':' | b'.' | b'/')
        })
}

/// Candidate target passed to `POST /access/v1/evaluations` batch checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenTargetResource {
    pub target_id: Uuid,
    pub protocol: Protocol,
}

/// Single AuthZEN Access Evaluation request (`POST /access/v1/evaluation`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenDecisionRequest {
    pub subject: AuthzenSubject,
    pub protocol: Protocol,
    pub target_id: Uuid,
    pub vocabulary: AuthzenTargetVocabulary,
}

impl AuthzenDecisionRequest {
    pub fn target(subject: AuthzenSubject, target_id: Uuid, protocol: Protocol) -> Self {
        Self {
            subject,
            protocol,
            target_id,
            vocabulary: AuthzenTargetVocabulary::default(),
        }
    }

    pub fn with_vocabulary(
        subject: AuthzenSubject,
        target_id: Uuid,
        protocol: Protocol,
        vocabulary: AuthzenTargetVocabulary,
    ) -> Self {
        Self {
            subject,
            protocol,
            target_id,
            vocabulary,
        }
    }
}

/// AuthZEN Resource Search request (`POST /access/v1/search/resource`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenResourceSearchRequest {
    pub endpoint: Url,
    pub subject: AuthzenSubject,
    pub vocabulary: AuthzenTargetVocabulary,
    pub page_limit: usize,
    pub max_pages: usize,
    pub max_results: usize,
}

impl AuthzenResourceSearchRequest {
    pub fn targets(
        endpoint: Url,
        subject: AuthzenSubject,
        vocabulary: AuthzenTargetVocabulary,
    ) -> Self {
        Self {
            endpoint,
            subject,
            vocabulary,
            page_limit: DEFAULT_RESOURCE_SEARCH_PAGE_LIMIT,
            max_pages: DEFAULT_RESOURCE_SEARCH_MAX_PAGES,
            max_results: DEFAULT_RESOURCE_SEARCH_MAX_RESULTS,
        }
    }
}

/// AuthZEN Batch Evaluations request (`POST /access/v1/evaluations`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthzenBatchEvaluationsRequest {
    pub endpoint: Url,
    pub subject: AuthzenSubject,
    pub vocabulary: AuthzenTargetVocabulary,
    pub resources: Vec<AuthzenTargetResource>,
}

/// Filter verified extra OIDC claims through an explicit allowlist, dropping
/// reserved keys, applying optional per-claim defaults when absent, and capping
/// the number of forwarded attributes.
pub fn filter_forwarded_claims(
    claims: &BTreeMap<String, Value>,
    allowlist: &[AuthzenForwardClaim],
) -> BTreeMap<String, Value> {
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

/// Fail-fast validation errors when constructing [`AuthzenService`] at boot.
#[derive(Debug, Error)]
pub enum AuthzenServiceError {
    #[error("authorization.authzen is required when authorization.mode is not local")]
    MissingAuthzenConfig,
    #[error("invalid AuthZEN evaluation_endpoint: {0}")]
    InvalidEvaluationEndpoint(String),
    #[error("invalid AuthZEN resource_search_endpoint: {0}")]
    InvalidSearchEndpoint(String),
    #[error("invalid AuthZEN evaluations_endpoint: {0}")]
    InvalidEvaluationsEndpoint(String),
    #[error("cleartext HTTP AuthZEN endpoint requires allow_insecure_http: true")]
    InsecureHttpNotAllowed,
    #[error("AuthZEN authentication token missing (set bearer_token or bearer_token_env)")]
    MissingToken,
    #[error("AuthZEN bearer_token_env `{0}` is not set or empty")]
    MissingTokenEnv(String),
    #[error("AuthZEN model_id_header and model_id must be configured together")]
    IncompleteModelHeader,
    #[error(
        "AuthZEN native_approval_ttl_seconds must be between {MIN_NATIVE_APPROVAL_TTL_SECS} and {MAX_NATIVE_APPROVAL_TTL_SECS}"
    )]
    InvalidApprovalTtl,
    #[error("AuthZEN client error: {0}")]
    Client(#[from] AuthzenClientError),
}

#[derive(Clone, Debug)]
struct ActiveAuthzen {
    client: AuthzenClient,
    search_endpoint: Option<Url>,
    evaluations_endpoint: Option<Url>,
    vocabulary: AuthzenTargetVocabulary,
    native_approval_ttl: Duration,
    forward_claims: Vec<AuthzenForwardClaim>,
}

/// Runtime AuthZEN authorization service owned by `Services`.
///
/// Constructed fail-fast at startup from [`AuthorizationConfig`]; holds no
/// process-global mutable state and reuses a single connection-pooled
/// [`AuthzenClient`].
#[derive(Clone, Debug)]
pub struct AuthzenService {
    mode: AuthorizationMode,
    active: Option<ActiveAuthzen>,
}

impl Default for AuthzenService {
    fn default() -> Self {
        Self::disabled()
    }
}

impl AuthzenService {
    /// Returns a disabled (`mode: local`) service with no PDP configured.
    pub const fn disabled() -> Self {
        Self {
            mode: AuthorizationMode::Local,
            active: None,
        }
    }

    /// Validates `config` fail-fast and builds the runtime [`AuthzenService`].
    pub fn from_config(config: &AuthorizationConfig) -> Result<Self, AuthzenServiceError> {
        Self::from_config_with_env(config, |name| std::env::var(name).ok())
    }

    /// Same as [`Self::from_config`], with an injectable environment lookup for
    /// deterministic unit tests.
    pub fn from_config_with_env<F>(
        config: &AuthorizationConfig,
        env_get: F,
    ) -> Result<Self, AuthzenServiceError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if config.mode == AuthorizationMode::Local {
            return Ok(Self::disabled());
        }
        let yaml = config
            .authzen
            .as_ref()
            .ok_or(AuthzenServiceError::MissingAuthzenConfig)?;
        let active = build_active_authzen(yaml, env_get)?;
        Ok(Self {
            mode: config.mode.clone(),
            active: Some(active),
        })
    }

    pub fn mode(&self) -> AuthorizationMode {
        self.mode.clone()
    }

    pub const fn is_active(&self) -> bool {
        self.active.is_some()
    }

    pub fn is_external(&self) -> bool {
        self.mode == AuthorizationMode::External
    }

    pub fn native_approval_ttl(&self) -> Duration {
        self.active
            .as_ref()
            .map_or(Duration::from_secs(DEFAULT_NATIVE_APPROVAL_TTL_SECS), |a| {
                a.native_approval_ttl
            })
    }

    pub fn forward_claims(&self) -> &[AuthzenForwardClaim] {
        self.active
            .as_ref()
            .map_or(&[], |a| a.forward_claims.as_slice())
    }

    /// Applies the configured `forward_claims` allowlist (and optional
    /// per-claim defaults) to verified OIDC extra claims.
    pub fn project_claims(&self, raw: &BTreeMap<String, Value>) -> BTreeMap<String, Value> {
        filter_forwarded_claims(raw, self.forward_claims())
    }

    /// Evaluates whether `subject` may connect to `target_id` over `protocol`.
    /// Returns `Ok(true)` immediately when `mode == Local`.
    pub async fn evaluate_target(
        &self,
        subject: AuthzenSubject,
        target_id: Uuid,
        protocol: Protocol,
    ) -> Result<bool, AuthzenClientError> {
        let Some(active) = &self.active else {
            return Ok(true);
        };
        let req = AuthzenDecisionRequest::with_vocabulary(
            subject,
            target_id,
            protocol,
            active.vocabulary.clone(),
        );
        active.client.evaluate(&req).await
    }

    /// Filters a set of candidate targets using the configured discovery
    /// endpoint (`resource_search_endpoint` preferred, falling back to
    /// `evaluations_endpoint` batch evaluation).
    ///
    /// Returns `Ok(None)` when `mode == Local` (no filtering).
    /// Returns `Err(...)` (fail-closed) when active and neither endpoint is
    /// configured or the PDP call fails.
    pub async fn filter_targets(
        &self,
        subject: AuthzenSubject,
        candidates: &[AuthzenTargetResource],
    ) -> Result<Option<Vec<Uuid>>, AuthzenClientError> {
        let Some(active) = &self.active else {
            return Ok(None);
        };
        if let Some(search_endpoint) = &active.search_endpoint {
            let req = AuthzenResourceSearchRequest::targets(
                search_endpoint.clone(),
                subject,
                active.vocabulary.clone(),
            );
            return active.client.search_resources(&req).await.map(Some);
        }
        if let Some(evaluations_endpoint) = &active.evaluations_endpoint {
            let req = AuthzenBatchEvaluationsRequest {
                endpoint: evaluations_endpoint.clone(),
                subject,
                vocabulary: active.vocabulary.clone(),
                resources: candidates.to_vec(),
            };
            return active.client.evaluate_batch(&req).await.map(Some);
        }
        Err(AuthzenClientError::InvalidSearchConfiguration(
            "neither resource_search_endpoint nor evaluations_endpoint is configured",
        ))
    }

    /// Returns `true` when target-list filtering (`resource_search_endpoint` or
    /// `evaluations_endpoint`) is configured on an active service.
    pub fn has_target_filtering(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|a| a.search_endpoint.is_some() || a.evaluations_endpoint.is_some())
    }
}

fn parse_validated_url(raw: &str, allow_insecure_http: bool) -> Result<Url, AuthzenServiceError> {
    let url = Url::parse(raw.trim())
        .map_err(|e| AuthzenServiceError::InvalidEvaluationEndpoint(e.to_string()))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        "http" => return Err(AuthzenServiceError::InsecureHttpNotAllowed),
        other => {
            return Err(AuthzenServiceError::InvalidEvaluationEndpoint(format!(
                "unsupported scheme `{other}`"
            )));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuthzenServiceError::InvalidEvaluationEndpoint(
            "endpoint must not contain userinfo".to_owned(),
        ));
    }
    if url.fragment().is_some() {
        return Err(AuthzenServiceError::InvalidEvaluationEndpoint(
            "endpoint must not contain a fragment".to_owned(),
        ));
    }
    Ok(url)
}

fn build_active_authzen<F>(
    yaml: &AuthzenYamlConfig,
    env_get: F,
) -> Result<ActiveAuthzen, AuthzenServiceError>
where
    F: Fn(&str) -> Option<String>,
{
    if !(MIN_NATIVE_APPROVAL_TTL_SECS..=MAX_NATIVE_APPROVAL_TTL_SECS)
        .contains(&yaml.native_approval_ttl_seconds)
    {
        return Err(AuthzenServiceError::InvalidApprovalTtl);
    }

    let eval_url = parse_validated_url(&yaml.evaluation_endpoint, yaml.allow_insecure_http)?;

    let search_endpoint = match yaml
        .resource_search_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let url = Url::parse(raw)
                .map_err(|e| AuthzenServiceError::InvalidSearchEndpoint(e.to_string()))?;
            validate_resource_search_endpoint(&eval_url, &url)?;
            Some(url)
        }
        None => None,
    };

    let evaluations_endpoint = match yaml
        .evaluations_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let url = Url::parse(raw)
                .map_err(|e| AuthzenServiceError::InvalidEvaluationsEndpoint(e.to_string()))?;
            validate_resource_search_endpoint(&eval_url, &url)?;
            Some(url)
        }
        None => None,
    };

    let token: Option<String> = match yaml.auth_scheme {
        AuthzenAuthScheme::None => None,
        AuthzenAuthScheme::Bearer | AuthzenAuthScheme::Basic => {
            if let Some(env_name) = yaml
                .bearer_token_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let value = env_get(env_name)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| AuthzenServiceError::MissingTokenEnv(env_name.to_owned()))?;
                Some(value)
            } else if let Some(secret) = &yaml.bearer_token {
                let raw = secret.expose_secret();
                if raw.is_empty() {
                    return Err(AuthzenServiceError::MissingToken);
                }
                Some(raw.clone())
            } else {
                return Err(AuthzenServiceError::MissingToken);
            }
        }
    };

    let mut client = AuthzenClient::new_with_optional_auth(
        eval_url,
        token.as_deref(),
        yaml.auth_scheme,
        AuthzenTimeouts::default(),
    )?;

    match (
        yaml.model_id_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        yaml.model_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (Some(header), Some(id)) => {
            client = client.with_model_id_header(header, id)?;
        }
        (None, None) => {}
        _ => return Err(AuthzenServiceError::IncompleteModelHeader),
    }

    let vocabulary = AuthzenTargetVocabulary::new(&yaml.action, &yaml.resource_type)?;

    Ok(ActiveAuthzen {
        client,
        search_endpoint,
        evaluations_endpoint,
        vocabulary,
        native_approval_ttl: Duration::from_secs(yaml.native_approval_ttl_seconds),
        forward_claims: yaml.forward_claims.clone(),
    })
}
