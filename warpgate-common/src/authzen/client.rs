use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use url::Url;
use uuid::Uuid;

use super::{
    AuthzenBatchEvaluationsRequest, AuthzenDecisionRequest, AuthzenResourceSearchRequest,
    AuthzenSubject, AuthzenTargetResource, AuthzenTargetVocabulary,
};
use crate::config::AuthzenAuthScheme;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024;
pub const DEFAULT_RESOURCE_SEARCH_PAGE_LIMIT: usize = 100;
pub const DEFAULT_RESOURCE_SEARCH_MAX_PAGES: usize = 20;
pub const DEFAULT_RESOURCE_SEARCH_MAX_RESULTS: usize = 2_000;
pub const MAX_BATCH_RESOURCES: usize = 10_000;
const BATCH_CHUNK_SIZE: usize = 100;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuthzenTimeouts {
    pub connect: Duration,
    pub request: Duration,
}

impl Default for AuthzenTimeouts {
    fn default() -> Self {
        Self {
            connect: DEFAULT_CONNECT_TIMEOUT,
            request: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

#[derive(Debug, Error)]
pub enum AuthzenClientError {
    #[error("AuthZEN authorization token is empty or contains invalid HTTP header bytes")]
    InvalidBearerToken,
    #[error("AuthZEN model ID header name or value is invalid")]
    InvalidModelIdHeader,
    #[error("AuthZEN {0} vocabulary token is empty or contains unsupported characters")]
    InvalidVocabulary(&'static str),
    #[error("AuthZEN resource search configuration is invalid: {0}")]
    InvalidSearchConfiguration(&'static str),
    #[error("AuthZEN HTTP client initialization failed: {0}")]
    ClientInit(String),
    #[error("AuthZEN PDP request timed out")]
    Timeout,
    #[error("AuthZEN PDP transport error: {0}")]
    Transport(String),
    #[error("AuthZEN PDP returned non-200 status {0}")]
    UnexpectedStatus(StatusCode),
    #[error("AuthZEN PDP response missing JSON Content-Type")]
    UnexpectedContentType,
    #[error("AuthZEN PDP response body exceeded {MAX_RESPONSE_BODY_BYTES} bytes")]
    ResponseTooLarge,
    #[error("AuthZEN PDP returned malformed evaluation JSON: {0}")]
    InvalidResponse(serde_json::Error),
    #[error("AuthZEN PDP returned malformed resource search JSON: {0}")]
    InvalidSearchResponse(serde_json::Error),
    #[error("AuthZEN PDP returned malformed batch evaluations JSON: {0}")]
    InvalidBatchResponse(serde_json::Error),
    #[error("AuthZEN PDP batch response length mismatch (expected {expected}, got {actual})")]
    BatchCountMismatch { expected: usize, actual: usize },
    #[error("AuthZEN PDP resource search pagination looped")]
    PaginationLoop,
    #[error("AuthZEN PDP resource search exceeded page bound {0}")]
    PageLimitExceeded(usize),
    #[error("AuthZEN PDP response exceeded result bound {0}")]
    ResultLimitExceeded(usize),
    #[error(
        "AuthZEN PDP resource search declared count {declared} did not match returned {actual}"
    )]
    SearchCountMismatch { declared: usize, actual: usize },
}

/// Validates that a secondary AuthZEN endpoint (`resource_search_endpoint` or
/// `evaluations_endpoint`) shares the exact same origin as `evaluation_endpoint`,
/// preventing HTTPS-to-HTTP downgrades and cross-origin credential leakage.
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
    if search_endpoint.origin() != evaluation_endpoint.origin() {
        return Err(AuthzenClientError::InvalidSearchConfiguration(
            "endpoint origin differs from the evaluation endpoint",
        ));
    }
    Ok(())
}

#[derive(Clone)]
struct AuthorizationHeader {
    header: HeaderValue,
}

impl AuthorizationHeader {
    fn from_scheme(token: &str, scheme: AuthzenAuthScheme) -> Result<Self, AuthzenClientError> {
        if token.is_empty() {
            return Err(AuthzenClientError::InvalidBearerToken);
        }
        let prefix = match scheme {
            AuthzenAuthScheme::Bearer => "Bearer",
            AuthzenAuthScheme::Basic => "Basic",
            AuthzenAuthScheme::None => return Err(AuthzenClientError::InvalidBearerToken),
        };
        let mut header = HeaderValue::from_str(&format!("{prefix} {token}"))
            .map_err(|_| AuthzenClientError::InvalidBearerToken)?;
        header.set_sensitive(true);
        Ok(Self { header })
    }
}

impl fmt::Debug for AuthorizationHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizationHeader([redacted])")
    }
}

#[derive(Clone)]
struct ModelIdHeader {
    name: HeaderName,
    value: HeaderValue,
}

impl fmt::Debug for ModelIdHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelIdHeader")
            .field("name", &self.name)
            .field("value", &"[redacted]")
            .finish()
    }
}

#[derive(Clone)]
pub struct AuthzenClient {
    http: reqwest::Client,
    endpoint: Url,
    auth: Option<AuthorizationHeader>,
    model_id_header: Option<ModelIdHeader>,
    timeouts: AuthzenTimeouts,
}

impl fmt::Debug for AuthzenClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthzenClient")
            .field("endpoint", &self.endpoint.as_str())
            .field("auth", &self.auth)
            .field("model_id_header", &self.model_id_header)
            .field("timeouts", &self.timeouts)
            .finish()
    }
}

impl AuthzenClient {
    pub fn new(
        endpoint: Url,
        bearer_token: &str,
        timeouts: AuthzenTimeouts,
    ) -> Result<Self, AuthzenClientError> {
        Self::new_with_optional_auth(
            endpoint,
            Some(bearer_token),
            AuthzenAuthScheme::Bearer,
            timeouts,
        )
    }

    pub fn new_with_scheme(
        endpoint: Url,
        token: &str,
        scheme: AuthzenAuthScheme,
        timeouts: AuthzenTimeouts,
    ) -> Result<Self, AuthzenClientError> {
        Self::new_with_optional_auth(endpoint, Some(token), scheme, timeouts)
    }

    pub fn new_with_optional_auth(
        endpoint: Url,
        token: Option<&str>,
        scheme: AuthzenAuthScheme,
        timeouts: AuthzenTimeouts,
    ) -> Result<Self, AuthzenClientError> {
        let auth = match scheme {
            AuthzenAuthScheme::None => None,
            AuthzenAuthScheme::Bearer | AuthzenAuthScheme::Basic => {
                let raw = token.ok_or(AuthzenClientError::InvalidBearerToken)?;
                Some(AuthorizationHeader::from_scheme(raw, scheme)?)
            }
        };

        let unencrypted = if endpoint.scheme() == "http" {
            warpgate_tls::UnencryptedHttp::Allow
        } else {
            warpgate_tls::UnencryptedHttp::Refuse
        };
        let http = warpgate_tls::http_client_builder(
            warpgate_tls::ServerVerification::Roots { extra_roots: None },
            warpgate_tls::TlsCryptoLevel::default(),
            unencrypted,
        )
        .map_err(|err| AuthzenClientError::ClientInit(err.to_string()))?
        .redirect(Policy::none())
        .connect_timeout(timeouts.connect)
        .timeout(timeouts.request)
        .build()
        .map_err(|err| AuthzenClientError::ClientInit(err.to_string()))?;

        Ok(Self {
            http,
            endpoint,
            auth,
            model_id_header: None,
            timeouts,
        })
    }

    pub fn with_model_id_header(
        mut self,
        name: &str,
        value: &str,
    ) -> Result<Self, AuthzenClientError> {
        if name.trim().is_empty() || value.trim().is_empty() {
            return Err(AuthzenClientError::InvalidModelIdHeader);
        }
        let header_name = HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|_| AuthzenClientError::InvalidModelIdHeader)?;
        let mut header_value = HeaderValue::from_str(value.trim())
            .map_err(|_| AuthzenClientError::InvalidModelIdHeader)?;
        header_value.set_sensitive(true);
        self.model_id_header = Some(ModelIdHeader {
            name: header_name,
            value: header_value,
        });
        Ok(self)
    }

    fn apply_headers(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(auth) = &self.auth {
            req = req.header(AUTHORIZATION, auth.header.clone());
        }
        if let Some(model) = &self.model_id_header {
            req = req.header(model.name.clone(), model.value.clone());
        }
        req
    }

    /// Evaluates a single AuthZEN Access Evaluation (`POST /access/v1/evaluation`).
    pub async fn evaluate(
        &self,
        decision: &AuthzenDecisionRequest,
    ) -> Result<bool, AuthzenClientError> {
        let wire = EvaluationRequest::from(decision);
        let response = self
            .apply_headers(self.http.post(self.endpoint.clone()))
            .json(&wire)
            .send()
            .await
            .map_err(classify_request_error)?;

        let body = checked_json_body(response).await?;
        let parsed: EvaluationResponse =
            serde_json::from_slice(&body).map_err(AuthzenClientError::InvalidResponse)?;
        Ok(parsed.decision)
    }

    /// Evaluates an AuthZEN Resource Search (`POST /access/v1/search/resource`),
    /// bounded by overall deadline, max pages, max results, and loop detection.
    pub async fn search_resources(
        &self,
        search: &AuthzenResourceSearchRequest,
    ) -> Result<Vec<Uuid>, AuthzenClientError> {
        validate_search(&self.endpoint, search)?;

        let work = async {
            let mut results = Vec::new();
            let mut seen_tokens = HashSet::new();
            let mut token: Option<String> = None;

            for page_number in 0..search.max_pages {
                let wire = ResourceSearchRequest::new(search, token.as_deref());
                let response = self
                    .apply_headers(self.http.post(search.endpoint.clone()))
                    .json(&wire)
                    .send()
                    .await
                    .map_err(classify_request_error)?;

                let body = checked_json_body(response).await?;
                let parsed: ResourceSearchResponse = serde_json::from_slice(&body)
                    .map_err(AuthzenClientError::InvalidSearchResponse)?;

                if let Some(page) = &parsed.page
                    && let Some(count) = page.count
                    && count != parsed.results.len()
                {
                    return Err(AuthzenClientError::SearchCountMismatch {
                        declared: count,
                        actual: parsed.results.len(),
                    });
                }

                for resource in parsed.results {
                    if resource.r#type != search.vocabulary.resource_type {
                        continue;
                    }
                    if let Ok(uuid) = Uuid::parse_str(&resource.id) {
                        results.push(uuid);
                        if results.len() > search.max_results {
                            return Err(AuthzenClientError::ResultLimitExceeded(
                                search.max_results,
                            ));
                        }
                    }
                }

                let next_token = parsed
                    .page
                    .and_then(|p| p.next_token)
                    .filter(|t| !t.is_empty());
                let Some(next_token) = next_token else {
                    return Ok(results);
                };
                if !seen_tokens.insert(next_token.clone()) {
                    return Err(AuthzenClientError::PaginationLoop);
                }
                if page_number + 1 == search.max_pages {
                    return Err(AuthzenClientError::PageLimitExceeded(search.max_pages));
                }
                token = Some(next_token);
            }

            Err(AuthzenClientError::PageLimitExceeded(search.max_pages))
        };

        tokio::time::timeout(self.timeouts.request, work)
            .await
            .map_err(|_| AuthzenClientError::Timeout)?
    }

    /// Evaluates a bounded set of candidate targets in one or more AuthZEN
    /// Batch Evaluations requests (`POST /access/v1/evaluations`).
    pub async fn evaluate_batch(
        &self,
        batch: &AuthzenBatchEvaluationsRequest,
    ) -> Result<Vec<Uuid>, AuthzenClientError> {
        validate_resource_search_endpoint(&self.endpoint, &batch.endpoint)?;
        if batch.resources.is_empty() {
            return Ok(Vec::new());
        }
        if batch.resources.len() > MAX_BATCH_RESOURCES {
            return Err(AuthzenClientError::ResultLimitExceeded(MAX_BATCH_RESOURCES));
        }

        let work = async {
            let mut allowed_ids = Vec::new();
            for chunk in batch.resources.chunks(BATCH_CHUNK_SIZE) {
                let wire = BatchEvaluationsRequest::new(batch, chunk);
                let response = self
                    .apply_headers(self.http.post(batch.endpoint.clone()))
                    .json(&wire)
                    .send()
                    .await
                    .map_err(classify_request_error)?;

                let body = checked_json_body(response).await?;
                let parsed: BatchEvaluationsResponse = serde_json::from_slice(&body)
                    .map_err(AuthzenClientError::InvalidBatchResponse)?;
                if parsed.evaluations.len() != chunk.len() {
                    return Err(AuthzenClientError::BatchCountMismatch {
                        expected: chunk.len(),
                        actual: parsed.evaluations.len(),
                    });
                }
                for (resource, decision) in chunk.iter().zip(parsed.evaluations) {
                    if decision.decision {
                        allowed_ids.push(resource.target_id);
                    }
                }
            }
            Ok(allowed_ids)
        };

        tokio::time::timeout(self.timeouts.request, work)
            .await
            .map_err(|_| AuthzenClientError::Timeout)?
    }
}

fn validate_search(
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

fn classify_request_error(error: reqwest::Error) -> AuthzenClientError {
    if error.is_timeout() {
        AuthzenClientError::Timeout
    } else {
        AuthzenClientError::Transport(error.to_string())
    }
}

async fn checked_json_body(mut response: reqwest::Response) -> Result<Vec<u8>, AuthzenClientError> {
    if response.status() != StatusCode::OK {
        return Err(AuthzenClientError::UnexpectedStatus(response.status()));
    }
    let is_json = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.split(';')
                .next()
                .map(str::trim)
                .is_some_and(|mime| mime.eq_ignore_ascii_case("application/json"))
        });
    if !is_json {
        return Err(AuthzenClientError::UnexpectedContentType);
    }
    if let Some(len) = response.content_length()
        && len > MAX_RESPONSE_BODY_BYTES as u64
    {
        return Err(AuthzenClientError::ResponseTooLarge);
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(classify_request_error)? {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
            return Err(AuthzenClientError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// Wire JSON types (OpenID AuthZEN 1.0)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct WireSubject<'a> {
    #[serde(rename = "type")]
    r#type: &'static str,
    id: &'a str,
    properties: Map<String, Value>,
}

impl<'a> From<&'a AuthzenSubject> for WireSubject<'a> {
    fn from(subject: &'a AuthzenSubject) -> Self {
        let mut properties = Map::new();
        properties.insert("issuer".to_owned(), Value::String(subject.issuer.clone()));
        properties.insert(
            "groups".to_owned(),
            Value::Array(subject.groups.iter().cloned().map(Value::String).collect()),
        );
        for (key, value) in &subject.extra_claims {
            if !matches!(key.as_str(), "issuer" | "groups") {
                properties.insert(key.clone(), value.clone());
            }
        }
        Self {
            r#type: "user",
            id: &subject.sub,
            properties,
        }
    }
}

#[derive(Serialize)]
struct WireAction<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct WireResource<'a> {
    #[serde(rename = "type")]
    r#type: &'a str,
    id: String,
    properties: WireResourceProperties<'a>,
}

#[derive(Serialize)]
struct WireResourceProperties<'a> {
    protocol: &'a str,
}

#[derive(Serialize)]
struct EvaluationRequest<'a> {
    subject: WireSubject<'a>,
    resource: WireResource<'a>,
    action: WireAction<'a>,
}

fn protocol_property(protocol: crate::Protocol) -> &'static str {
    match protocol {
        crate::Protocol::Http => "http",
        crate::Protocol::Ssh => "ssh",
        crate::Protocol::MySql => "mysql",
        crate::Protocol::Postgres => "postgres",
        crate::Protocol::Kubernetes => "kubernetes",
        crate::Protocol::Rdp => "rdp",
        crate::Protocol::Vnc => "vnc",
    }
}

impl<'a> From<&'a AuthzenDecisionRequest> for EvaluationRequest<'a> {
    fn from(req: &'a AuthzenDecisionRequest) -> Self {
        Self {
            subject: WireSubject::from(&req.subject),
            resource: WireResource {
                r#type: &req.vocabulary.resource_type,
                id: req.target_id.to_string(),
                properties: WireResourceProperties {
                    protocol: protocol_property(req.protocol),
                },
            },
            action: WireAction {
                name: &req.vocabulary.action,
            },
        }
    }
}

#[derive(Deserialize)]
struct EvaluationResponse {
    decision: bool,
}

#[derive(Serialize)]
struct WireSearchResource<'a> {
    #[serde(rename = "type")]
    r#type: &'a str,
}

#[derive(Serialize)]
struct WireSearchPage<'a> {
    limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<&'a str>,
}

#[derive(Serialize)]
struct ResourceSearchRequest<'a> {
    subject: WireSubject<'a>,
    resource: WireSearchResource<'a>,
    action: WireAction<'a>,
    page: WireSearchPage<'a>,
}

impl<'a> ResourceSearchRequest<'a> {
    fn new(search: &'a AuthzenResourceSearchRequest, token: Option<&'a str>) -> Self {
        Self {
            subject: WireSubject::from(&search.subject),
            resource: WireSearchResource {
                r#type: &search.vocabulary.resource_type,
            },
            action: WireAction {
                name: &search.vocabulary.action,
            },
            page: WireSearchPage {
                limit: search.page_limit,
                token,
            },
        }
    }
}

#[derive(Deserialize)]
struct ResourceSearchItem {
    #[serde(rename = "type")]
    r#type: String,
    id: String,
}

#[derive(Deserialize)]
struct ResourceSearchPage {
    #[serde(default)]
    next_token: Option<String>,
    #[serde(default)]
    count: Option<usize>,
}

#[derive(Deserialize)]
struct ResourceSearchResponse {
    #[serde(default)]
    results: Vec<ResourceSearchItem>,
    #[serde(default)]
    page: Option<ResourceSearchPage>,
}

#[derive(Serialize)]
struct BatchEvaluationItem<'a> {
    resource: WireResource<'a>,
}

#[derive(Serialize)]
struct BatchEvaluationsRequest<'a> {
    subject: WireSubject<'a>,
    action: WireAction<'a>,
    evaluations: Vec<BatchEvaluationItem<'a>>,
}

impl<'a> BatchEvaluationsRequest<'a> {
    fn new(batch: &'a AuthzenBatchEvaluationsRequest, chunk: &'a [AuthzenTargetResource]) -> Self {
        let vocabulary: &AuthzenTargetVocabulary = &batch.vocabulary;
        Self {
            subject: WireSubject::from(&batch.subject),
            action: WireAction {
                name: &vocabulary.action,
            },
            evaluations: chunk
                .iter()
                .map(|r| BatchEvaluationItem {
                    resource: WireResource {
                        r#type: &vocabulary.resource_type,
                        id: r.target_id.to_string(),
                        properties: WireResourceProperties {
                            protocol: protocol_property(r.protocol),
                        },
                    },
                })
                .collect(),
        }
    }
}

#[derive(Deserialize)]
struct BatchEvaluationsResponse {
    evaluations: Vec<EvaluationResponse>,
}
