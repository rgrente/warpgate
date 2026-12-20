use std::collections::{HashMap, HashSet};

use poem::session::Session;
use poem_openapi::param::Query;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::EntityTrait;
use serde::Serialize;
use warpgate_common::{Target as TargetConfig, TargetId, TargetOptions, WarpgateError};
use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
use warpgate_core::ConfigProvider;
use warpgate_core::authorization::TargetListError;
use warpgate_db_entities::Target::fuzzy_filter_targets;
use warpgate_db_entities::TargetGroup::BootstrapThemeColor;
use warpgate_db_entities::{Target, TargetGroup};

use crate::api::auth_scheme::AuthedSession;
use crate::oidc_claims_provider::PoemHttpOidcClaimsProvider;

pub struct Api;

#[derive(Debug, Serialize, Clone, Object)]
pub struct GroupInfo {
    pub id: warpgate_common::TargetGroupId,
    pub name: String,
    pub color: Option<BootstrapThemeColor>,
}

#[derive(Debug, Serialize, Clone, Object)]
pub struct TargetSnapshot {
    pub id: warpgate_common::TargetId,
    pub name: String,
    pub description: String,
    pub kind: Target::TargetKind,
    pub external_host: Option<String>,
    /// Initial HTTP path, query and fragment, omitted for the bare root path.
    pub default_http_path: Option<String>,
    pub group: Option<GroupInfo>,
    pub default_database_name: Option<String>,
}

#[derive(ApiResponse)]
enum GetTargetsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<TargetSnapshot>>),
    #[oai(status = 401)]
    Unauthorized(Json<String>),
    #[oai(status = 403)]
    Forbidden(Json<String>),
    #[oai(status = 503)]
    ServiceUnavailable(Json<String>),
}

#[OpenApi]
impl Api {
    #[oai(path = "/targets", method = "get", operation_id = "get_targets")]
    async fn api_get_all_targets(
        &self,
        session: &Session,
        ctx: AuthedSession,
        search: Query<Option<String>>,
    ) -> Result<GetTargetsResponse, WarpgateError> {
        // Fetch target groups for group information
        let services = ctx.services();
        let groups: Vec<TargetGroup::Model> = {
            let db = &services.db;
            TargetGroup::Entity::find().all(db).await
        }?;

        let group_map: HashMap<warpgate_common::TargetGroupId, &TargetGroup::Model> =
            groups.iter().map(|g| (g.id, g)).collect();

        let all_targets: Vec<TargetConfig> = services.config_provider.list_targets().await?;

        // Establish the complete authorized set before applying the
        // attacker-controlled fuzzy query. Otherwise a query that hides targets
        // could suppress a required PDP search and act as an existence oracle.
        let visible_ids: HashSet<TargetId> = match &ctx.auth {
            RequestAuthorization::AdminToken => HashSet::new(),
            RequestAuthorization::Session(SessionAuthorization::Ticket { target_id, .. }) => {
                if !services.authorizer.allows_ticket_access() {
                    return Ok(target_list_error_response(
                        &TargetListError::MissingIdentity,
                    ));
                }
                all_targets
                    .iter()
                    .filter(|t| t.id == *target_id)
                    .map(|t| t.id)
                    .collect()
            }
            auth => {
                if all_targets.is_empty() {
                    HashSet::new()
                } else {
                    let proof = PoemHttpOidcClaimsProvider::proof_source(session, auth);
                    match services
                        .authorizer
                        .list_authorized_target_ids(
                            &services.db,
                            services.config_provider.as_ref(),
                            auth.user_id(),
                            &all_targets,
                            &proof,
                        )
                        .await
                    {
                        Ok(ids) => ids,
                        Err(TargetListError::Internal(err)) => return Err(err),
                        Err(err) => return Ok(target_list_error_response(&err)),
                    }
                }
            }
        };

        let mut targets =
            fuzzy_filter_targets(&all_targets, &groups, search.as_deref().unwrap_or_default());
        targets.retain(|target| visible_ids.contains(&target.id));

        let result: Vec<TargetSnapshot> = targets
            .into_iter()
            .map(|t| {
                let group = t.group_id.and_then(|group_id| {
                    group_map.get(&group_id).map(|group| GroupInfo {
                        id: group.id,
                        name: group.name.clone(),
                        color: group.color.clone(),
                    })
                });

                TargetSnapshot {
                    id: t.id,
                    name: t.name.clone(),
                    description: t.description.clone(),
                    kind: (&t.options).into(),
                    external_host: t.options.external_host().map(ToString::to_string),
                    default_http_path: match &t.options {
                        TargetOptions::Http(options) => default_http_path(&options.url),
                        _ => None,
                    },
                    default_database_name: t
                        .options
                        .default_database_name()
                        .map(ToString::to_string),
                    group,
                }
            })
            .collect();

        Ok(GetTargetsResponse::Ok(Json(result)))
    }
}

fn target_list_error_response(error: &TargetListError) -> GetTargetsResponse {
    match error {
        TargetListError::ExpiredIdentity | TargetListError::ChangedIdentity => {
            GetTargetsResponse::Unauthorized(Json(
                "OIDC session expired; please sign in again via SSO".into(),
            ))
        }
        TargetListError::MissingIdentity => GetTargetsResponse::Forbidden(Json(
            "OIDC SSO authentication is required to list AuthZEN-governed targets".into(),
        )),
        TargetListError::PdpUnavailable
        | TargetListError::InvalidTargetId
        | TargetListError::Internal(_) => {
            GetTargetsResponse::ServiceUnavailable(Json("Authorization PDP is unavailable".into()))
        }
    }
}

fn default_http_path(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    let path = &url[url::Position::BeforePath..url::Position::AfterFragment];
    if path.is_empty() || path == "/" {
        None
    } else {
        Some(path.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::default_http_path;

    #[test]
    fn extracts_default_http_path() {
        for (url, expected) in [
            ("https://cluster.example.com", None),
            ("https://cluster.example.com/", None),
            ("", None),
            (
                "https://cluster.example.com/prometheus/",
                Some("/prometheus/"),
            ),
            (
                "https://cluster.example.com/prometheus/?view=graph&name=a%2Fb#section",
                Some("/prometheus/?view=graph&name=a%2Fb#section"),
            ),
            (
                "https://cluster.example.com/?view=graph",
                Some("/?view=graph"),
            ),
            ("https://cluster.example.com/#section", Some("/#section")),
        ] {
            assert_eq!(default_http_path(url).as_deref(), expected, "{url}");
        }
    }

    #[tokio::test]
    async fn authzen_target_list_errors_map_to_explicit_http_statuses() {
        use std::sync::Arc;

        use poem::IntoResponse;
        use poem::http::StatusCode;
        use poem::session::Session;
        use sea_orm::Database;
        use time::OffsetDateTime;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use warpgate_common::{
            AuthorizationConfig, AuthorizationMode, AuthzenYamlConfig, PostQuantumPolicy, Secret,
            UserId, UserSessionId,
        };
        use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
        use warpgate_core::authorization::{TargetAuthorizer, TargetListError};
        use warpgate_core::{CachedParameter, DatabaseConfigProvider};

        use super::target_list_error_response;
        use crate::oidc_claims_provider::PoemHttpOidcClaimsProvider;

        async fn response_parts(error: &TargetListError) -> (StatusCode, String) {
            let response = target_list_error_response(error).into_response();
            let status = response.status();
            let body_bytes = response.into_body().into_bytes().await.unwrap();
            let body: String = serde_json::from_slice(&body_bytes).unwrap();
            (status, body)
        }

        let db = Database::connect("sqlite::memory:").await.unwrap();
        let pq_cache = Arc::new(CachedParameter::new(db.clone(), |_| {
            Box::pin(async { Ok(PostQuantumPolicy::default()) })
        }));
        let config_provider = DatabaseConfigProvider::new(&db, pq_cache);

        let user_id = UserId(uuid::Uuid::new_v4());
        let session_id = UserSessionId(uuid::Uuid::new_v4());
        let session_auth = RequestAuthorization::Session(SessionAuthorization::User {
            user_id,
            username: "alice".into(),
        });
        let set_sso_state = |session: &Session, expires_at: i64, groups: serde_json::Value| {
            let state_json = serde_json::json!({
                "token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsInN1YiI6ImFsaWNlIiwiYXVkIjoid2FycGdhdGUiLCJleHAiOjE4OTM0NTYwMDAsImlhdCI6MTg5MzQ1MjQwMH0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "provider": "oidc",
                "supports_single_logout": false,
                "subject": "subject-42",
                "sid": null,
                "verified_oidc_claims": {
                    "issuer": "https://issuer.example",
                    "subject": "subject-42",
                    "groups": groups,
                    "expires_at": expires_at,
                },
                "claims_user_id": user_id,
                "claims_auth_session_id": session_id,
            });
            session.set("auth_sso_login_state", state_json.to_string());
        };
        let make_authorizer = |base_url: &str| {
            TargetAuthorizer::from_config(Some(&AuthorizationConfig {
                mode: AuthorizationMode::External,
                authzen: Some(AuthzenYamlConfig {
                    evaluation_endpoint: format!("{base_url}/access/v1/evaluation"),
                    resource_search_endpoint: Some(format!("{base_url}/access/v1/search/resource")),
                    evaluations_endpoint: None,
                    auth_scheme: Default::default(),
                    bearer_token: Some(Secret::new("secret".into())),
                    allow_insecure_http: true,
                    action: "connect".into(),
                    resource_type: "target".into(),
                    native_approval_ttl_seconds: 600,
                    headers: Default::default(),
                    forward_claims: Vec::new(),
                }),
            }))
            .unwrap()
        };

        let authorizer = make_authorizer("http://127.0.0.1:9");

        // 1. OIDC session expired -> HTTP 401 Unauthorized.
        let expired_session = Session::default();
        expired_session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
        set_sso_state(
            &expired_session,
            OffsetDateTime::now_utc().unix_timestamp() - 1,
            serde_json::json!(["ops"]),
        );
        let proof = PoemHttpOidcClaimsProvider::proof_source(&expired_session, &session_auth);
        let err = authorizer
            .list_authorized_target_ids(&db, &config_provider, user_id, &[], &proof)
            .await
            .unwrap_err();
        assert!(matches!(err, TargetListError::ExpiredIdentity));
        let (status, body) = response_parts(&err).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, "OIDC session expired; please sign in again via SSO");

        // 2a. Local password user (missing SSO login state) -> HTTP 403 Forbidden.
        let local_session = Session::default();
        local_session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
        let proof = PoemHttpOidcClaimsProvider::proof_source(&local_session, &session_auth);
        let err = authorizer
            .list_authorized_target_ids(&db, &config_provider, user_id, &[], &proof)
            .await
            .unwrap_err();
        assert!(matches!(err, TargetListError::MissingIdentity));
        let (status, body) = response_parts(&err).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            body,
            "OIDC SSO authentication is required to list AuthZEN-governed targets"
        );

        // 2b. API token / Basic auth (even if an SSO cookie is present) -> HTTP 403 Forbidden.
        let token_auth = RequestAuthorization::UserToken {
            user_id,
            username: "alice".into(),
        };
        let valid_sso_session = Session::default();
        valid_sso_session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
        set_sso_state(
            &valid_sso_session,
            OffsetDateTime::now_utc().unix_timestamp() + 300,
            serde_json::json!(["ops"]),
        );
        let proof = PoemHttpOidcClaimsProvider::proof_source(&valid_sso_session, &token_auth);
        let err = authorizer
            .list_authorized_target_ids(&db, &config_provider, user_id, &[], &proof)
            .await
            .unwrap_err();
        assert!(matches!(err, TargetListError::MissingIdentity));
        let (status, _) = response_parts(&err).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // 2c. Missing/malformed authorization groups claim -> HTTP 403 Forbidden (fail-closed).
        let no_groups_session = Session::default();
        no_groups_session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
        set_sso_state(
            &no_groups_session,
            OffsetDateTime::now_utc().unix_timestamp() + 300,
            serde_json::Value::Null,
        );
        let proof = PoemHttpOidcClaimsProvider::proof_source(&no_groups_session, &session_auth);
        let err = authorizer
            .list_authorized_target_ids(&db, &config_provider, user_id, &[], &proof)
            .await
            .unwrap_err();
        assert!(matches!(err, TargetListError::MissingIdentity));
        let (status, _) = response_parts(&err).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // 3. PDP search failure (HTTP 500 from mock PDP) -> HTTP 503 Service Unavailable.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });
        let failing_authorizer = make_authorizer(&format!("http://{addr}"));
        let proof = PoemHttpOidcClaimsProvider::proof_source(&valid_sso_session, &session_auth);
        let err = failing_authorizer
            .list_authorized_target_ids(&db, &config_provider, user_id, &[], &proof)
            .await
            .unwrap_err();
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("mock PDP should have received the search request")
            .unwrap();
        assert!(matches!(err, TargetListError::PdpUnavailable));
        let (status, body) = response_parts(&err).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, "Authorization PDP is unavailable");

        // 4. ChangedIdentity -> HTTP 401; InvalidTargetId -> HTTP 503.
        let (status, body) = response_parts(&TargetListError::ChangedIdentity).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, "OIDC session expired; please sign in again via SSO");

        let (status, body) = response_parts(&TargetListError::InvalidTargetId).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, "Authorization PDP is unavailable");
    }
}
