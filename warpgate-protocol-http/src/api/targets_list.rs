use std::collections::HashMap;

use poem::session::Session;
use poem_openapi::param::Query;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::EntityTrait;
use serde::Serialize;
use warpgate_common::{Target as TargetConfig, TargetOptions, WarpgateError};
use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
use warpgate_core::ConfigProvider;
use warpgate_db_entities::Target::fuzzy_filter_targets;
use warpgate_db_entities::TargetGroup::BootstrapThemeColor;
use warpgate_db_entities::{Target, TargetGroup};

use crate::api::auth_scheme::AuthedSession;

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

        // Establish the complete locally authorized set before applying the
        // attacker-controlled fuzzy query. Otherwise a query that hides every
        // HTTP target could suppress a required PDP search and reveal whether
        // a matching non-HTTP target exists.
        let mut targets: Vec<&TargetConfig> = all_targets.iter().collect();

        match &ctx.auth {
            RequestAuthorization::Session(SessionAuthorization::Ticket { target_id, .. }) => {
                targets.retain(|t| t.id == *target_id);
            }
            RequestAuthorization::AdminToken => {
                targets.clear();
            }
            auth => {
                if !warpgate_common::authzen::is_external_only_mode() {
                    let authorized_ids = services
                        .config_provider
                        .authorized_target_ids(auth.user_id())
                        .await?;
                    targets.retain(|t| authorized_ids.contains(&t.id));
                }
            }
        }

        // Do not require browser identity or contact the PDP when local
        // authorization left no governed targets (e.g. admin-token or empty
        // lists). Once any governed target is eligible, search failure fails
        // the complete request before anything is exposed.
        if has_governed_target(&targets) {
            let candidates: Vec<warpgate_common::authzen::AuthzenTargetResource> = targets
                .iter()
                .filter_map(|target| {
                    target_protocol(target).map(|protocol| {
                        warpgate_common::authzen::AuthzenTargetResource {
                            target_id: target.id.0,
                            protocol,
                        }
                    })
                })
                .collect();
            let authzen_ids =
                match crate::authzen_admission::authorized_target_ids(session, &ctx, &candidates)
                    .await
                {
                    Ok(ids) => ids,
                    Err(error) => return Ok(authzen_error_response(&error)),
                };
            if let Some(authzen_ids) = authzen_ids {
                targets.retain(|target| {
                    !is_governed_target(target) || authzen_ids.contains(&target.id)
                });
            }
        }

        let visible_ids = targets
            .iter()
            .map(|target| target.id)
            .collect::<std::collections::HashSet<_>>();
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

fn authzen_error_response(error: &crate::authzen_admission::ConfigError) -> GetTargetsResponse {
    use crate::authzen_admission::ConfigError;

    match error {
        ConfigError::ExpiredIdentity | ConfigError::ChangedIdentity => {
            GetTargetsResponse::Unauthorized(Json(
                "OIDC session expired; please sign in again via SSO".into(),
            ))
        }
        ConfigError::MissingIdentity => GetTargetsResponse::Forbidden(Json(
            "OIDC SSO authentication is required to list AuthZEN-governed targets".into(),
        )),
        ConfigError::SearchFailed
        | ConfigError::InvalidSearchTargetId
        | ConfigError::MissingSearchEndpoint
        | ConfigError::Env(_) => {
            GetTargetsResponse::ServiceUnavailable(Json("Authorization PDP is unavailable".into()))
        }
    }
}

fn target_protocol(target: &TargetConfig) -> Option<warpgate_common::Protocol> {
    match &target.options {
        TargetOptions::Http(_) => Some(warpgate_common::Protocol::Http),
        TargetOptions::Ssh(_) => Some(warpgate_common::Protocol::Ssh),
        TargetOptions::MySql(_) => Some(warpgate_common::Protocol::MySql),
        TargetOptions::Postgres(_) => Some(warpgate_common::Protocol::Postgres),
        TargetOptions::Kubernetes(_) => Some(warpgate_common::Protocol::Kubernetes),
        TargetOptions::Vnc(_) => Some(warpgate_common::Protocol::Vnc),
        TargetOptions::Rdp(_) => Some(warpgate_common::Protocol::Rdp),
        TargetOptions::RemoteBrowser(_) => Some(warpgate_common::Protocol::RemoteBrowser),
    }
}

fn is_governed_target(target: &TargetConfig) -> bool {
    target_protocol(target).is_some()
}

fn has_governed_target(targets: &[&TargetConfig]) -> bool {
    targets.iter().any(|target| is_governed_target(target))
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
    use warpgate_common::{
        Target as TargetConfig, TargetHTTPOptions, TargetOptions, TargetSSHOptions,
    };

    use super::{default_http_path, has_governed_target};

    fn target(options: TargetOptions) -> TargetConfig {
        TargetConfig {
            id: Default::default(),
            name: "target".into(),
            description: String::new(),
            allow_roles: vec![],
            options,
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
            provider: None,
        }
    }

    #[test]
    fn authzen_search_applies_to_all_governed_protocols() {
        let ssh = target(TargetOptions::Ssh(
            serde_json::from_str::<TargetSSHOptions>(r#"{"host":"ssh.example"}"#).unwrap(),
        ));
        let http = target(TargetOptions::Http(
            serde_json::from_str::<TargetHTTPOptions>(r#"{"url":"https://http.example"}"#).unwrap(),
        ));

        let rbi = target(TargetOptions::RemoteBrowser(
            serde_json::from_str::<warpgate_common::TargetRemoteBrowserOptions>(
                r#"{"url":"https://app.example"}"#,
            )
            .unwrap(),
        ));

        assert!(!has_governed_target(&[]));
        assert!(has_governed_target(&[&ssh]));
        assert!(has_governed_target(&[&rbi]));
        assert!(has_governed_target(&[&ssh, &http, &rbi]));
    }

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
        use poem::IntoResponse;
        use poem::http::StatusCode;
        use poem::session::Session;
        use time::OffsetDateTime;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use url::Url;
        use warpgate_common::authzen::{
            AuthzenEnvConfig, AuthzenEnvConfigError, AuthzenTargetVocabulary,
        };
        use warpgate_common::{AuthzenAuthScheme, Secret, UserId, UserSessionId};
        use warpgate_common_http::{RequestAuthorization, SessionAuthorization};

        use super::authzen_error_response;
        use crate::authzen_admission::{ConfigError, search_target_ids};

        async fn response_parts(error: &ConfigError) -> (StatusCode, String) {
            let response = authzen_error_response(error).into_response();
            let status = response.status();
            let body_bytes = response.into_body().into_bytes().await.unwrap();
            let body: String = serde_json::from_slice(&body_bytes).unwrap();
            (status, body)
        }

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
        let make_config = |search_endpoint: Option<Url>| AuthzenEnvConfig {
            endpoint: Url::parse("http://127.0.0.1:9/access/v1/evaluation").unwrap(),
            search_endpoint,
            evaluations_endpoint: None,
            auth_scheme: AuthzenAuthScheme::Bearer,
            bearer: Secret::new("secret".into()),
            model: None,
            vocabulary: AuthzenTargetVocabulary::new("connect", "target").unwrap(),
        };

        // 1. OIDC session expired -> HTTP 401 Unauthorized.
        let expired_session = Session::default();
        expired_session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
        set_sso_state(
            &expired_session,
            OffsetDateTime::now_utc().unix_timestamp() - 1,
            serde_json::json!(["ops"]),
        );
        let cfg = make_config(Some(
            Url::parse("http://127.0.0.1:9/access/v1/search/resource").unwrap(),
        ));
        let err = search_target_ids(&expired_session, &session_auth, &cfg, &[])
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigError::ExpiredIdentity));
        let (status, body) = response_parts(&err).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, "OIDC session expired; please sign in again via SSO");

        // 2a. Local password user (missing SSO login state) -> HTTP 403 Forbidden.
        let local_session = Session::default();
        local_session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
        let err = search_target_ids(&local_session, &session_auth, &cfg, &[])
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigError::MissingIdentity));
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
        let err = search_target_ids(&valid_sso_session, &token_auth, &cfg, &[])
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigError::MissingIdentity));
        let (status, _) = response_parts(&err).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // 2c. Missing authorization groups claim -> HTTP 403 Forbidden (fail-closed).
        let no_groups_session = Session::default();
        no_groups_session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
        set_sso_state(
            &no_groups_session,
            OffsetDateTime::now_utc().unix_timestamp() + 300,
            serde_json::Value::Null,
        );
        let err = search_target_ids(&no_groups_session, &session_auth, &cfg, &[])
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigError::MissingIdentity));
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
        let mut failing_cfg = make_config(Some(
            Url::parse(&format!("http://{addr}/access/v1/search/resource")).unwrap(),
        ));
        failing_cfg.endpoint = Url::parse(&format!("http://{addr}/access/v1/evaluation")).unwrap();
        let err = search_target_ids(&valid_sso_session, &session_auth, &failing_cfg, &[])
            .await
            .unwrap_err();
        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("mock PDP should have received the search request")
            .unwrap();
        assert!(matches!(err, ConfigError::SearchFailed));
        let (status, body) = response_parts(&err).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, "Authorization PDP is unavailable");

        // 4a. Missing search/evaluations endpoint -> HTTP 503 Service Unavailable (fail-closed).
        let missing_endpoint_cfg = make_config(None);
        let err = search_target_ids(&valid_sso_session, &session_auth, &missing_endpoint_cfg, &[])
            .await
            .unwrap_err();
        assert!(matches!(err, ConfigError::MissingSearchEndpoint));
        let (status, body) = response_parts(&err).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, "Authorization PDP is unavailable");

        // 4b. Invalid/incomplete config -> HTTP 503 Service Unavailable (fail-closed).
        for env_error in [
            AuthzenEnvConfigError::Incomplete,
            AuthzenEnvConfigError::InvalidEndpoint,
            AuthzenEnvConfigError::MissingSearchEndpoint,
        ] {
            let (status, body) = response_parts(&ConfigError::Env(env_error)).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(body, "Authorization PDP is unavailable");
        }
    }
}
