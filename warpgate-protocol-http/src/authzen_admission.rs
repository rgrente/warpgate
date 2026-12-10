use std::collections::HashSet;
use std::time::Duration;

use poem::session::Session;
use time::OffsetDateTime;
use tracing::info;
use url::Url;
use warpgate_common::authzen::{
    AuthorizationDecisionService, AuthzenClient, AuthzenDecisionRequest, AuthzenSubject,
    AuthzenResourceSearchRequest, AuthzenTargetVocabulary, AuthzenTimeouts,
    validate_resource_search_endpoint,
};
use warpgate_common::helpers::logging::format_related_ids;
use warpgate_common::{Protocol, Target, TargetId, UserId, UserSessionId};
use warpgate_common_http::AuthenticatedRequestContext;
use warpgate_sso::VerifiedOidcClaims;

use crate::common::SessionExt;

const ENDPOINT_ENV: &str = "WARPGATE_HTTP_AUTHZEN_ENDPOINT";
const BEARER_ENV: &str = "WARPGATE_HTTP_AUTHZEN_BEARER_TOKEN";
const MODEL_HEADER_ENV: &str = "WARPGATE_HTTP_AUTHZEN_MODEL_ID_HEADER";
const MODEL_ID_ENV: &str = "WARPGATE_HTTP_AUTHZEN_MODEL_ID";
const ALLOW_INSECURE_HTTP_ENV: &str = "WARPGATE_HTTP_AUTHZEN_ALLOW_INSECURE_HTTP";
const REQUIRED_ENV: &str = "WARPGATE_HTTP_AUTHZEN_REQUIRED";
const SEARCH_ENDPOINT_ENV: &str = "WARPGATE_HTTP_AUTHZEN_RESOURCE_SEARCH_ENDPOINT";
const ACTION_ENV: &str = "WARPGATE_HTTP_AUTHZEN_ACTION";
const RESOURCE_TYPE_ENV: &str = "WARPGATE_HTTP_AUTHZEN_RESOURCE_TYPE";

const SEARCH_PAGE_LIMIT: u64 = 100;
const SEARCH_MAX_PAGES: usize = 10;
const SEARCH_MAX_RESULTS: usize = 1_000;

#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigError {
    #[error("incomplete AuthZEN HTTP configuration")]
    Incomplete,
    #[error("invalid AuthZEN HTTP endpoint")]
    InvalidEndpoint,
    #[error("invalid AuthZEN HTTP client configuration")]
    InvalidClient,
    #[error("invalid AuthZEN HTTP insecure-HTTP opt-in")]
    InvalidInsecureHttpOptIn,
    #[error("invalid AuthZEN HTTP required-mode value")]
    InvalidRequired,
    #[error("invalid AuthZEN HTTP environment value")]
    InvalidEnvironment,
    #[error("invalid AuthZEN HTTP Resource Search endpoint")]
    InvalidSearchEndpoint,
    #[error("invalid AuthZEN HTTP vocabulary")]
    InvalidVocabulary,
    #[error("missing AuthZEN HTTP Resource Search endpoint")]
    MissingSearchEndpoint,
    #[error("AuthZEN HTTP Resource Search failed")]
    SearchFailed,
    #[error("AuthZEN HTTP Resource Search returned an invalid target ID")]
    InvalidSearchTargetId,
    #[error("verified AuthZEN HTTP identity is unavailable")]
    MissingIdentity,
    #[error("verified AuthZEN HTTP identity changed during Resource Search")]
    ChangedIdentity,
}

struct Config {
    endpoint: Url,
    search_endpoint: Option<Url>,
    bearer: String,
    model: Option<(String, String)>,
    vocabulary: AuthzenTargetVocabulary,
}

impl Config {
    fn from_env() -> Result<Option<Self>, ConfigError> {
        Self::from_os_environment(|name| std::env::var_os(name))
    }

    fn from_os_environment(
        mut get: impl FnMut(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Option<Self>, ConfigError> {
        let names = [
            ENDPOINT_ENV,
            BEARER_ENV,
            MODEL_HEADER_ENV,
            MODEL_ID_ENV,
            ALLOW_INSECURE_HTTP_ENV,
            REQUIRED_ENV,
            SEARCH_ENDPOINT_ENV,
            ACTION_ENV,
            RESOURCE_TYPE_ENV,
        ];
        let mut values = std::collections::HashMap::new();
        for name in names {
            if let Some(value) = get(name) {
                values.insert(
                    name,
                    value
                        .into_string()
                        .map_err(|_| ConfigError::InvalidEnvironment)?,
                );
            }
        }
        Self::parse(|name| values.get(name).cloned())
    }

    fn parse(mut get: impl FnMut(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        let endpoint = get(ENDPOINT_ENV);
        let bearer = get(BEARER_ENV);
        let model_header = get(MODEL_HEADER_ENV);
        let model_id = get(MODEL_ID_ENV);
        let search_endpoint = get(SEARCH_ENDPOINT_ENV);
        let action = get(ACTION_ENV);
        let resource_type = get(RESOURCE_TYPE_ENV);
        let required = match get(REQUIRED_ENV).as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err(ConfigError::InvalidRequired),
        };
        let allow_insecure_http = match get(ALLOW_INSECURE_HTTP_ENV).as_deref() {
            None => false,
            Some("true") => true,
            Some(_) => return Err(ConfigError::InvalidInsecureHttpOptIn),
        };

        if endpoint.is_none()
            && bearer.is_none()
            && model_header.is_none()
            && model_id.is_none()
            && search_endpoint.is_none()
            && action.is_none()
            && resource_type.is_none()
            && !allow_insecure_http
        {
            return if required { Err(ConfigError::Incomplete) } else { Ok(None) };
        }
        let (Some(endpoint), Some(bearer)) = (endpoint, bearer) else {
            return Err(ConfigError::Incomplete);
        };
        let model = match (model_header, model_id) {
            (None, None) => None,
            (Some(header), Some(id)) => Some((header, id)),
            _ => return Err(ConfigError::Incomplete),
        };
        let endpoint = endpoint
            .parse::<Url>()
            .map_err(|_| ConfigError::InvalidEndpoint)?;
        let permitted_scheme = endpoint.scheme() == "https"
            || (allow_insecure_http && endpoint.scheme() == "http");
        if !permitted_scheme
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(ConfigError::InvalidEndpoint);
        }
        let search_endpoint = search_endpoint
            .map(|value| value.parse::<Url>().map_err(|_| ConfigError::InvalidSearchEndpoint))
            .transpose()?;
        if required && search_endpoint.is_none() {
            return Err(ConfigError::MissingSearchEndpoint);
        }
        if let Some(search_endpoint) = &search_endpoint {
            validate_resource_search_endpoint(&endpoint, search_endpoint)
                .map_err(|_| ConfigError::InvalidSearchEndpoint)?;
        }
        let vocabulary = AuthzenTargetVocabulary::new(
            action.unwrap_or_else(|| "connect".to_owned()),
            resource_type.unwrap_or_else(|| "http_target".to_owned()),
        )
        .map_err(|_| ConfigError::InvalidVocabulary)?;
        Ok(Some(Self { endpoint, search_endpoint, bearer, model, vocabulary }))
    }

    fn client(&self) -> Result<AuthzenClient, ConfigError> {
        let client = AuthzenClient::new(
            self.endpoint.clone(),
            &self.bearer,
            AuthzenTimeouts {
                request: Duration::from_secs(5),
                connect: Duration::from_secs(2),
            },
        )
        .map_err(|_| ConfigError::InvalidClient)?;
        match &self.model {
            Some((header, id)) => client
                .with_model_id_header(header, id)
                .map_err(|_| ConfigError::InvalidClient),
            None => Ok(client),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebClientAuthzenOutcome {
    Disabled,
    Allowed,
    Denied,
}

/// Unconfigured HTTP retains its historical behavior. Every configured error,
/// missing verified identity, denial, timeout, and transport error fails closed.
pub async fn allows(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    target: &Target,
) -> bool {
    allows_for_protocol(session, ctx, target, Protocol::Http).await
        != WebClientAuthzenOutcome::Denied
}

/// Evaluates an in-browser client target (`ssh`, `rdp`, `vnc`) against the
/// HTTP AuthZEN PDP when configured.
pub async fn allows_web_client(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    target: &Target,
    protocol: Protocol,
) -> WebClientAuthzenOutcome {
    allows_for_protocol(session, ctx, target, protocol).await
}

async fn allows_for_protocol(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    target: &Target,
    protocol: Protocol,
) -> WebClientAuthzenOutcome {
    let config = match Config::from_env() {
        Ok(None) => return WebClientAuthzenOutcome::Disabled,
        Ok(Some(config)) => config,
        Err(error) => {
            audit_operational(ctx, session, target, &error.to_string());
            return WebClientAuthzenOutcome::Denied;
        }
    };
    let client = match config.client() {
        Ok(client) => client,
        Err(error) => {
            audit_operational(ctx, session, target, &error.to_string());
            return WebClientAuthzenOutcome::Denied;
        }
    };
    let result = evaluate(
        session,
        ctx,
        target,
        protocol,
        &client,
        config.vocabulary.clone(),
    )
    .await;
    match result {
        Ok(allowed) => {
            audit_decision(ctx, session, target, allowed);
            if allowed {
                WebClientAuthzenOutcome::Allowed
            } else {
                WebClientAuthzenOutcome::Denied
            }
        }
        Err(reason) => {
            audit_operational(ctx, session, target, reason);
            WebClientAuthzenOutcome::Denied
        }
    }
}

async fn evaluate<S: AuthorizationDecisionService>(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    target: &Target,
    protocol: Protocol,
    service: &S,
    vocabulary: AuthzenTargetVocabulary,
) -> Result<bool, &'static str> {
    let Some((user_id, session_id, subject)) = fresh_subject(session, ctx) else {
        return Ok(false);
    };
    let allowed = service
        .evaluate(&AuthzenDecisionRequest::target_with_vocabulary(
            subject.clone(),
            target.id.0,
            protocol,
            vocabulary,
        ))
        .await
        .map_err(|_| "policy evaluation failed")?;
    if !allowed {
        return Ok(false);
    }

    // Re-check the binding and token expiry at the actual allow point. This
    // also rejects a session projection changed during the PDP round trip.
    Ok(fresh_subject(session, ctx)
        .is_some_and(|fresh| fresh == (user_id, session_id, subject)))
}

/// Return the externally authorized HTTP target IDs for the exact browser
/// identity used by HTTP admission. `None` means HTTP AuthZEN is disabled.
pub(crate) async fn authorized_http_target_ids(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
) -> Result<Option<HashSet<TargetId>>, ConfigError> {
    let config = match Config::from_env() {
        Ok(None) => return Ok(None),
        Ok(Some(config)) => config,
        Err(error) => {
            audit_list_operational(ctx, session, &error.to_string());
            return Err(error);
        }
    };
    let result = search_http_target_ids(session, ctx, &config).await;
    if let Err(error) = &result {
        audit_list_operational(ctx, session, &error.to_string());
    }
    result.map(Some)
}

async fn search_http_target_ids(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    config: &Config,
) -> Result<HashSet<TargetId>, ConfigError> {
    let endpoint = config
        .search_endpoint
        .clone()
        .ok_or(ConfigError::MissingSearchEndpoint)?;
    let binding = fresh_subject(session, ctx).ok_or(ConfigError::MissingIdentity)?;
    let ids = config
        .client()?
        .search_resources(&AuthzenResourceSearchRequest {
            endpoint,
            subject: binding.2.clone(),
            vocabulary: config.vocabulary.clone(),
            page_limit: SEARCH_PAGE_LIMIT,
            max_pages: SEARCH_MAX_PAGES,
            max_results: SEARCH_MAX_RESULTS,
        })
        .await
        .map_err(|_| ConfigError::SearchFailed)?;
    if fresh_subject(session, ctx).as_ref() != Some(&binding) {
        return Err(ConfigError::ChangedIdentity);
    }
    ids.into_iter()
        .map(|id| {
            id.parse::<uuid::Uuid>()
                .map(TargetId)
                .map_err(|_| ConfigError::InvalidSearchTargetId)
        })
        .collect()
}

fn fresh_subject(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
) -> Option<(UserId, UserSessionId, AuthzenSubject)> {
    let user = ctx.auth.as_full_user()?;
    let session_id = session.get_session_id()?;
    let state = session.get_sso_login_state()?;
    let claims = state.claims_for(user.user_id(), session_id)?;
    subject_from_verified_claims(claims).map(|subject| (user.user_id(), session_id, subject))
}

fn subject_from_verified_claims(claims: &VerifiedOidcClaims) -> Option<AuthzenSubject> {
    if claims.expires_at() <= OffsetDateTime::now_utc().unix_timestamp() {
        return None;
    }
    // An absent/malformed configured authorization claim is not equivalent to
    // a verified empty group set and therefore cannot authorize a request.
    let groups = claims.groups()?.to_vec();
    Some(AuthzenSubject {
        issuer: claims.issuer().to_owned(),
        sub: claims.subject().to_owned(),
        groups,
    })
}

fn audit_identity(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
) -> (Option<UserId>, Option<UserSessionId>, Option<String>) {
    let user = ctx.auth.as_full_user();
    (
        user.as_ref().map(|user| user.user_id()),
        session.get_session_id(),
        user.map(|user| user.username().to_owned()),
    )
}

fn audit_decision(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
    target: &Target,
    allowed: bool,
) {
    let (user_id, session_id, username) = audit_identity(ctx, session);
    let related = user_id.into_iter().collect::<Vec<_>>();
    info!(target: "audit", _type = "HttpAuthzenDecision1", ?session_id,
        ?user_id, ?username, target_id = %target.id, target_name = %target.name,
        related_users = %format_related_ids(&related),
        decision = if allowed { "allowed" } else { "denied" },
        "HTTP AuthZEN admission decision");
}

fn audit_operational(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
    target: &Target,
    reason: &str,
) {
    let (user_id, session_id, username) = audit_identity(ctx, session);
    let related = user_id.into_iter().collect::<Vec<_>>();
    info!(target: "audit", _type = "HttpAuthzenOperationalFailure1", ?session_id,
        ?user_id, ?username, target_id = %target.id, target_name = %target.name, %reason,
        related_users = %format_related_ids(&related),
        "HTTP AuthZEN operational failure; request denied");
}

fn audit_list_operational(ctx: &AuthenticatedRequestContext, session: &Session, reason: &str) {
    let (user_id, session_id, username) = audit_identity(ctx, session);
    let related = user_id.into_iter().collect::<Vec<_>>();
    info!(target: "audit", _type = "HttpAuthzenTargetListOperationalFailure1",
        ?session_id, ?user_id, ?username, %reason,
        related_users = %format_related_ids(&related),
        "HTTP AuthZEN target-list search failed; list request denied");
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn claims(value: serde_json::Value) -> VerifiedOidcClaims {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn verified_subject_requires_groups_and_unexpired_verified_claims() {
        let future = OffsetDateTime::now_utc().unix_timestamp() + 300;
        let valid = claims(serde_json::json!({
            "issuer": "https://issuer.example",
            "subject": "subject-42",
            "groups": ["ops"],
            "expires_at": future,
        }));
        assert_eq!(
            subject_from_verified_claims(&valid),
            Some(AuthzenSubject {
                issuer: "https://issuer.example".into(),
                sub: "subject-42".into(),
                groups: vec!["ops".into()],
            })
        );

        let missing_groups = claims(serde_json::json!({
            "issuer": "https://issuer.example", "subject": "subject-42",
            "groups": null, "expires_at": future,
        }));
        assert!(subject_from_verified_claims(&missing_groups).is_none());
        let expired = claims(serde_json::json!({
            "issuer": "https://issuer.example", "subject": "subject-42",
            "groups": [], "expires_at": 1,
        }));
        assert!(subject_from_verified_claims(&expired).is_none());
    }

    #[test]
    fn config_is_separate_opt_in_and_malformed_configuration_fails_closed() {
        assert!(Config::parse(|_| None).unwrap().is_none());

        let required = HashMap::from([(REQUIRED_ENV, "true".to_owned())]);
        assert!(matches!(
            Config::parse(|name| required.get(name).cloned()),
            Err(ConfigError::Incomplete)
        ));

        let configured = HashMap::from([
            (ENDPOINT_ENV, "https://pdp.example/evaluation".to_owned()),
            (BEARER_ENV, "secret".to_owned()),
        ]);
        assert!(Config::parse(|name| configured.get(name).cloned())
            .unwrap()
            .is_some());

        let empty_required = HashMap::from([(REQUIRED_ENV, String::new())]);
        assert!(matches!(
            Config::parse(|name| empty_required.get(name).cloned()),
            Err(ConfigError::InvalidRequired)
        ));

        let required_without_search = HashMap::from([
            (ENDPOINT_ENV, "https://pdp.example/evaluation".to_owned()),
            (BEARER_ENV, "secret".to_owned()),
            (REQUIRED_ENV, "true".to_owned()),
        ]);
        assert!(matches!(
            Config::parse(|name| required_without_search.get(name).cloned()),
            Err(ConfigError::MissingSearchEndpoint)
        ));

        for invalid in ["1", "TRUE", " true"] {
            let values = HashMap::from([(REQUIRED_ENV, invalid.to_owned())]);
            assert!(matches!(
                Config::parse(|name| values.get(name).cloned()),
                Err(ConfigError::InvalidRequired)
            ));
        }
    }

    #[test]
    fn evaluation_and_search_share_configured_vocabulary() {
        let values = HashMap::from([
            (ENDPOINT_ENV, "https://pdp.example/evaluation".to_owned()),
            (BEARER_ENV, "secret".to_owned()),
            (
                SEARCH_ENDPOINT_ENV,
                "https://pdp.example/access/v1/search/resource".to_owned(),
            ),
            (ACTION_ENV, "enter".to_owned()),
            (RESOURCE_TYPE_ENV, "gateway_http_target".to_owned()),
        ]);
        let config = Config::parse(|name| values.get(name).cloned())
            .unwrap()
            .unwrap();
        assert_eq!(config.vocabulary.action().as_str(), "enter");
        assert_eq!(
            config.vocabulary.resource_type().as_str(),
            "gateway_http_target"
        );
        assert_eq!(
            config.search_endpoint.as_ref().map(Url::as_str),
            Some("https://pdp.example/access/v1/search/resource")
        );
    }

    #[test]
    fn search_endpoint_is_validated_during_configuration() {
        for search in [
            "not a URL",
            "https://other.example/access/v1/search/resource",
            "https://pdp.example/access/v1/search/resource#fragment",
        ] {
            let values = HashMap::from([
                (ENDPOINT_ENV, "https://pdp.example/evaluation".to_owned()),
                (BEARER_ENV, "secret".to_owned()),
                (SEARCH_ENDPOINT_ENV, search.to_owned()),
            ]);
            assert!(matches!(
                Config::parse(|name| values.get(name).cloned()),
                Err(ConfigError::InvalidSearchEndpoint)
            ));
        }
    }

    #[test]
    fn cleartext_pdp_needs_exact_explicit_opt_in() {
        for opt_in in [None, Some("false"), Some("TRUE"), Some("1")] {
            let mut values = HashMap::from([
                (ENDPOINT_ENV, "http://127.0.0.1/evaluation".to_owned()),
                (BEARER_ENV, "secret".to_owned()),
            ]);
            if let Some(value) = opt_in {
                values.insert(ALLOW_INSECURE_HTTP_ENV, value.to_owned());
            }
            assert!(Config::parse(|name| values.get(name).cloned()).is_err());
        }
        let values = HashMap::from([
            (ENDPOINT_ENV, "http://127.0.0.1/evaluation".to_owned()),
            (BEARER_ENV, "secret".to_owned()),
            (ALLOW_INSECURE_HTTP_ENV, "true".to_owned()),
        ]);
        assert!(Config::parse(|name| values.get(name).cloned()).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn nonunicode_environment_is_a_configuration_error() {
        use std::os::unix::ffi::OsStringExt;

        assert!(matches!(
            Config::from_os_environment(|name| {
                (name == REQUIRED_ENV).then(|| std::ffi::OsString::from_vec(vec![0xff]))
            }),
            Err(ConfigError::InvalidEnvironment)
        ));
    }
}
