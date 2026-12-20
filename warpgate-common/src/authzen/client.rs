use std::collections::{BTreeMap, HashSet};
use std::fmt;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use super::types::{
    AuthorizationDecisionService, AuthzenBatchEvaluationsRequest, AuthzenClientError,
    AuthzenDecisionRequest, AuthzenResourceSearchRequest, AuthzenTargetResource, AuthzenTimeouts,
    protocol_name, validate_auth_token, validate_custom_headers, validate_resource_search_endpoint,
    validate_search,
};
use crate::config::AuthzenAuthScheme;

pub(crate) const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024;

/// AuthZEN implementation of the protocol-neutral target decision service.
pub struct AuthzenClient {
    endpoint: Url,
    bearer: BearerToken,
    http: reqwest::Client,
    timeouts: AuthzenTimeouts,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl fmt::Debug for AuthzenClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(name, _)| (name.as_str(), "[REDACTED]"))
            .collect();
        formatter
            .debug_struct("AuthzenClient")
            .field("endpoint", &self.endpoint)
            .field("bearer", &self.bearer)
            .field("timeouts", &self.timeouts)
            .field("headers", &redacted_headers)
            .finish_non_exhaustive()
    }
}

impl AuthzenClient {
    pub fn new(
        endpoint: Url,
        bearer_token: impl AsRef<str>,
        timeouts: AuthzenTimeouts,
    ) -> Result<Self, AuthzenClientError> {
        Self::new_with_scheme(endpoint, bearer_token, AuthzenAuthScheme::Bearer, timeouts)
    }

    pub fn new_with_scheme(
        endpoint: Url,
        token: impl AsRef<str>,
        scheme: AuthzenAuthScheme,
        timeouts: AuthzenTimeouts,
    ) -> Result<Self, AuthzenClientError> {
        #[cfg(test)]
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let bearer = BearerToken {
            header: validate_auth_token(token.as_ref(), scheme)?,
        };
        let unencrypted = if endpoint.scheme() == "https" {
            warpgate_tls::UnencryptedHttp::Refuse
        } else {
            warpgate_tls::UnencryptedHttp::Allow
        };
        let http = warpgate_tls::http_client_builder(
            warpgate_tls::ServerVerification::Roots { extra_roots: None },
            warpgate_tls::TlsCryptoLevel::default(),
            unencrypted,
        )?
        .connect_timeout(timeouts.connect)
        .timeout(timeouts.request)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(AuthzenClientError::ClientBuild)?;

        Ok(Self {
            endpoint,
            bearer,
            http,
            timeouts,
            headers: Vec::new(),
        })
    }

    /// Configure provider-specific HTTP headers sent on every AuthZEN request.
    ///
    /// Reserved HTTP headers (case-insensitive), duplicate names differing only
    /// by case, empty values, invalid header names/values, and counts above
    /// [`crate::authzen::MAX_AUTHZEN_CUSTOM_HEADERS`] are rejected fail-closed.
    /// All values are marked sensitive and never appear in `Debug` output.
    pub fn with_headers<I, K, V>(mut self, headers: I) -> Result<Self, AuthzenClientError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        self.headers = validate_custom_headers(headers)?;
        Ok(self)
    }

    fn apply_headers(&self, mut request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        request = request.header(AUTHORIZATION, self.bearer.header.clone());
        for (name, value) in &self.headers {
            request = request.header(name.clone(), value.clone());
        }
        request
    }

    /// Request a decision for access to one protocol target.
    ///
    /// Only an explicit JSON boolean in the response's `decision` field is
    /// accepted. All failures are returned as errors, so callers can fail closed.
    pub async fn evaluate(
        &self,
        decision: &AuthzenDecisionRequest,
    ) -> Result<bool, AuthzenClientError> {
        let request = self.apply_headers(self.http.post(self.endpoint.clone()));
        let response = request
            .json(&EvaluationRequest::from(decision))
            .send()
            .await
            .map_err(classify_request_error)?;

        let body = checked_json_body(response).await?;
        let response: EvaluationResponse =
            serde_json::from_slice(&body).map_err(AuthzenClientError::InvalidDecision)?;
        Ok(response.decision)
    }

    /// Return all resource IDs authorized for the verified subject and action.
    ///
    /// Pagination follows AuthZEN 1.0: the initial request contains a page
    /// limit, and later requests differ only by `page.token`. Repeated results
    /// are de-duplicated, while every received entry counts toward the bound.
    /// Any malformed, partial, cyclic, oversized, or timed-out search fails.
    pub async fn search_resources(
        &self,
        search: &AuthzenResourceSearchRequest,
    ) -> Result<Vec<String>, AuthzenClientError> {
        validate_search(&self.endpoint, search)?;
        tokio::time::timeout(self.timeouts.request, self.search_resources_inner(search))
            .await
            .map_err(|_| AuthzenClientError::Timeout)?
    }

    async fn search_resources_inner(
        &self,
        search: &AuthzenResourceSearchRequest,
    ) -> Result<Vec<String>, AuthzenClientError> {
        let mut token: Option<String> = None;
        let mut seen_tokens = HashSet::new();
        let mut seen_ids = HashSet::new();
        let mut ids = Vec::new();
        let mut received_results = 0usize;

        for page_number in 0..search.max_pages {
            let wire = ResourceSearchRequest::new(search, token.as_deref());
            let request = self.apply_headers(self.http.post(search.endpoint.clone()));
            let response = request
                .json(&wire)
                .send()
                .await
                .map_err(classify_request_error)?;
            let body = checked_json_body(response).await?;
            let page: ResourceSearchResponse =
                serde_json::from_slice(&body).map_err(AuthzenClientError::InvalidSearchPage)?;

            if let Some(declared) = page.page.as_ref().and_then(|page| page.count)
                && usize::try_from(declared) != Ok(page.results.len())
            {
                return Err(AuthzenClientError::SearchCountMismatch {
                    declared,
                    actual: page.results.len(),
                });
            }

            // Note: `page.limit` is treated as a pagination hint because some
            // AuthZEN PDPs (such as OpenFGA v1.23) ignore `page.limit` and
            // return all matching objects in a single response. Total results
            // remain strictly bounded by `search.max_results` and
            // `MAX_RESPONSE_BODY_BYTES`.
            received_results = received_results
                .checked_add(page.results.len())
                .ok_or(AuthzenClientError::ResultLimitExceeded(search.max_results))?;
            if received_results > search.max_results {
                return Err(AuthzenClientError::ResultLimitExceeded(search.max_results));
            }
            for result in page.results {
                if result.id.is_empty() {
                    return Err(AuthzenClientError::EmptyResourceId);
                }
                if result.kind != search.vocabulary.resource_type().as_str() {
                    return Err(AuthzenClientError::MismatchedResourceType {
                        expected: search.vocabulary.resource_type().as_str().to_string(),
                        actual: result.kind,
                    });
                }
                if seen_ids.insert(result.id.clone()) {
                    ids.push(result.id);
                }
            }

            let Some(next_token) = page.page.map(|page| page.next_token) else {
                return Ok(ids);
            };
            if next_token.is_empty() {
                return Ok(ids);
            }
            if !seen_tokens.insert(next_token.clone()) {
                return Err(AuthzenClientError::PaginationLoop);
            }
            if page_number + 1 == search.max_pages {
                return Err(AuthzenClientError::PageLimitExceeded(search.max_pages));
            }
            token = Some(next_token);
        }

        Err(AuthzenClientError::PageLimitExceeded(search.max_pages))
    }

    /// Evaluate a bounded set of candidate target resources in one or more
    /// AuthZEN Access Evaluations Batch requests (`POST /access/v1/evaluations`),
    /// returning the target UUIDs explicitly allowed by the PDP.
    pub async fn evaluate_batch(
        &self,
        batch: &AuthzenBatchEvaluationsRequest,
    ) -> Result<Vec<Uuid>, AuthzenClientError> {
        const CHUNK_SIZE: usize = 100;
        const MAX_BATCH_RESOURCES: usize = 1_000;

        validate_resource_search_endpoint(&self.endpoint, &batch.endpoint)?;
        if batch.resources.is_empty() {
            return Ok(Vec::new());
        }
        if batch.resources.len() > MAX_BATCH_RESOURCES {
            return Err(AuthzenClientError::ResultLimitExceeded(MAX_BATCH_RESOURCES));
        }

        let work = async {
            let mut allowed_ids = Vec::new();
            for chunk in batch.resources.chunks(CHUNK_SIZE) {
                let wire = BatchEvaluationsRequest::new(batch, chunk);
                let request = self.apply_headers(self.http.post(batch.endpoint.clone()));
                let response = request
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

async fn checked_json_body(mut response: reqwest::Response) -> Result<Vec<u8>, AuthzenClientError> {
    if response.status() != reqwest::StatusCode::OK {
        return Err(AuthzenClientError::HttpStatus(response.status()));
    }
    let is_json = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err(AuthzenClientError::InvalidContentType);
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BODY_BYTES as u64)
    {
        return Err(AuthzenClientError::ResponseTooLarge(
            MAX_RESPONSE_BODY_BYTES,
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(classify_request_error)? {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
            return Err(AuthzenClientError::ResponseTooLarge(
                MAX_RESPONSE_BODY_BYTES,
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[async_trait::async_trait]
impl AuthorizationDecisionService for AuthzenClient {
    type Error = AuthzenClientError;

    async fn evaluate(&self, decision: &AuthzenDecisionRequest) -> Result<bool, Self::Error> {
        AuthzenClient::evaluate(self, decision).await
    }
}

struct BearerToken {
    header: HeaderValue,
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BearerToken([REDACTED])")
    }
}

fn classify_request_error(error: reqwest::Error) -> AuthzenClientError {
    if error.is_timeout() {
        AuthzenClientError::Timeout
    } else {
        AuthzenClientError::Transport(error)
    }
}

#[derive(Serialize)]
pub(crate) struct EvaluationRequest<'a> {
    subject: Subject<'a>,
    action: Action<'a>,
    resource: Resource<'a>,
}

impl<'a> From<&'a AuthzenDecisionRequest> for EvaluationRequest<'a> {
    fn from(decision: &'a AuthzenDecisionRequest) -> Self {
        let subject = &decision.subject;
        Self {
            subject: Subject {
                id: &subject.sub,
                kind: "user",
                properties: SubjectProperties {
                    issuer: &subject.issuer,
                    groups: &subject.groups,
                    extra_claims: &subject.extra_claims,
                },
            },
            action: Action {
                name: decision.vocabulary.action().as_str(),
            },
            resource: Resource {
                id: decision.resource.target_id,
                kind: decision.vocabulary.resource_type().as_str(),
                properties: ResourceProperties {
                    protocol: protocol_name(decision.resource.protocol),
                },
            },
        }
    }
}

#[derive(Serialize)]
struct Subject<'a> {
    id: &'a str,
    #[serde(rename = "type")]
    kind: &'static str,
    properties: SubjectProperties<'a>,
}

#[derive(Serialize)]
struct SubjectProperties<'a> {
    issuer: &'a str,
    groups: &'a [String],
    #[serde(flatten)]
    extra_claims: &'a BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize)]
struct Action<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct Resource<'a> {
    id: Uuid,
    #[serde(rename = "type")]
    kind: &'a str,
    properties: ResourceProperties,
}

#[derive(Serialize)]
struct ResourceProperties {
    protocol: &'static str,
}

#[derive(Serialize)]
struct ResourceSearchRequest<'a> {
    subject: Subject<'a>,
    action: SearchAction<'a>,
    resource: SearchResource<'a>,
    page: SearchRequestPage<'a>,
}

impl<'a> ResourceSearchRequest<'a> {
    fn new(search: &'a AuthzenResourceSearchRequest, token: Option<&'a str>) -> Self {
        Self {
            subject: Subject {
                id: &search.subject.sub,
                kind: "user",
                properties: SubjectProperties {
                    issuer: &search.subject.issuer,
                    groups: &search.subject.groups,
                    extra_claims: &search.subject.extra_claims,
                },
            },
            action: SearchAction {
                name: search.vocabulary.action().as_str(),
            },
            resource: SearchResource {
                kind: search.vocabulary.resource_type().as_str(),
            },
            page: SearchRequestPage {
                token,
                limit: search.page_limit,
            },
        }
    }
}

#[derive(Serialize)]
struct SearchAction<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct SearchResource<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
}

#[derive(Serialize)]
struct SearchRequestPage<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<&'a str>,
    limit: u64,
}

#[derive(Deserialize)]
struct ResourceSearchResponse {
    results: Vec<SearchResultResource>,
    #[serde(default, deserialize_with = "deserialize_present_page")]
    page: Option<SearchResponsePage>,
    #[serde(default, rename = "context")]
    _context: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct SearchResultResource {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, rename = "properties")]
    _properties: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct SearchResponsePage {
    next_token: String,
    #[serde(default, rename = "count")]
    count: Option<u64>,
    #[serde(default, rename = "total")]
    _total: Option<u64>,
    #[serde(default, rename = "properties")]
    _properties: Option<serde_json::Map<String, serde_json::Value>>,
}

fn deserialize_present_page<'de, D>(deserializer: D) -> Result<Option<SearchResponsePage>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    SearchResponsePage::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct EvaluationResponse {
    decision: bool,
}

#[derive(Serialize)]
struct BatchEvaluationsRequest<'a> {
    subject: Subject<'a>,
    action: Action<'a>,
    evaluations: Vec<BatchEvaluationItem<'a>>,
}

#[derive(Serialize)]
struct BatchEvaluationItem<'a> {
    resource: Resource<'a>,
}

impl<'a> BatchEvaluationsRequest<'a> {
    fn new(batch: &'a AuthzenBatchEvaluationsRequest, chunk: &[AuthzenTargetResource]) -> Self {
        let subject = &batch.subject;
        let resource_type = batch.vocabulary.resource_type().as_str();
        Self {
            subject: Subject {
                id: &subject.sub,
                kind: "user",
                properties: SubjectProperties {
                    issuer: &subject.issuer,
                    groups: &subject.groups,
                    extra_claims: &subject.extra_claims,
                },
            },
            action: Action {
                name: batch.vocabulary.action().as_str(),
            },
            evaluations: chunk
                .iter()
                .map(|r| BatchEvaluationItem {
                    resource: Resource {
                        id: r.target_id,
                        kind: resource_type,
                        properties: ResourceProperties {
                            protocol: protocol_name(r.protocol),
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
