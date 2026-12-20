use std::sync::Arc;

use poem::session::Session;
use poem::web::websocket::WebSocket;
use poem::{Endpoint, EndpointExt, FromRequest, IntoResponse, Response};
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::{info, warn};
use uuid::Uuid;
use warpgate_admin::api::cluster_proxy::{Owner, forward_websocket};
use warpgate_common::{
    Protocol, TargetId, TargetOptions, UserId, UserSessionId, WarpgateConfig, WarpgateError,
};
use warpgate_common_http::auth::{
    AuthenticatedRequestContext, FullUserAuthorization, web_reauth_required,
};
use warpgate_common_http::{RequestAuthorization, SessionAuthorization};
use warpgate_core::authorization::{AuthorizationProofSource, TargetAuthorizationOutcome};
use warpgate_core::logging::{AuditEvent, CredentialChange, CredentialChangedVia};
use warpgate_core::{ConfigProvider, Services, SessionsFilter, TargetAuthorization};
use warpgate_db_entities as entities;
use warpgate_web_clients_common::PostApprovalCheck;

use crate::common::SessionExt;
use crate::oidc_claims_provider::PoemHttpOidcClaimsProvider;
use crate::session::SessionStore;

pub fn emit_unknown_authentication_failed_event(
    session_id: UserSessionId,
    remote_ip: Option<std::net::IpAddr>,
    username: &str,
    credentials: &str,
    reason: &str,
) {
    AuditEvent::UserAuthenticationFailed {
        session_id,
        client_ip: remote_ip,
        username: username.to_owned(),
        credentials: credentials.to_owned(),
        reason: reason.to_owned(),
    }
    .emit();
}

pub fn audit_own_credential(
    change: CredentialChange,
    credential_type: &str,
    credential_name: Option<&str>,
    user_id: UserId,
    username: &str,
) {
    AuditEvent::CredentialChanged {
        change,
        credential_type: credential_type.to_owned(),
        credential_name: credential_name.map(str::to_owned),
        via: CredentialChangedVia::SelfService,
        user_id,
        username: username.to_owned(),
        actor_user_id: user_id,
    }
    .emit();
}

pub fn local_logout_disabled(session: &Session, config: &WarpgateConfig) -> bool {
    session.get_sso_login_state().is_some_and(|state| {
        state.supports_single_logout
            && config
                .store
                .sso_providers
                .iter()
                .any(|p| p.name == state.provider && p.disable_local_logout)
    })
}

pub async fn logout(
    session: &Session,
    session_middleware: &Arc<Mutex<SessionStore>>,
    services: &Services,
) {
    let mut ids = session.web_client_session_ids();
    if let Some(http_session_id) = session.get_session_id()
        && !ids.contains(&http_session_id)
    {
        ids.push(http_session_id);
    }

    {
        session_middleware.lock().await.remove_session(session);
    }
    session.clear();

    if !ids.is_empty()
        && let Err(error) = services
            .close_sessions(SessionsFilter::Sessions { ids })
            .await
    {
        warn!(%error, "Failed to close associated sessions on logout");
    }
    info!("Logged out");
}

/// Outcome of the checks that guard the in-browser clients. Each endpoint maps
/// it onto its own `ApiResponse` enum.
#[allow(clippy::large_enum_variant)]
pub enum WebClientTargetAccess {
    Authorized {
        authorization: TargetAuthorization,
        proof: AuthorizationProofSource,
    },
    ReauthRequired,
    Forbidden,
    NotFound,
}

/// Gate for the in-browser SSH and desktop clients: a recent enough web login,
/// the global switch, and the user's authorization for the requested target.
pub async fn authorize_web_client_target(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
    target_id: TargetId,
) -> poem::Result<WebClientTargetAccess> {
    // A ticket is authorized for exactly one target; it must not be able to open
    // an in-browser client to any target the *user* can reach. Requiring a
    // full-user proof keeps this endpoint off the ticket path entirely.
    let Some(full) = ctx.auth.as_full_user() else {
        return Ok(WebClientTargetAccess::Forbidden);
    };

    if web_reauth_required(ctx, session).await? {
        return Ok(WebClientTargetAccess::ReauthRequired);
    }

    if !ctx.parameters().await?.web_clients_enabled {
        return Ok(WebClientTargetAccess::Forbidden);
    }

    let services = ctx.services();
    let config_provider = services.config_provider.as_ref();
    let Some(target) = config_provider.get_target_by_id(target_id).await? else {
        return Ok(WebClientTargetAccess::NotFound);
    };

    let Some(protocol) = web_client_protocol(&target.options) else {
        return Ok(WebClientTargetAccess::NotFound);
    };

    let identity = full.identity(protocol);
    let proof = PoemHttpOidcClaimsProvider::proof_source(session, &ctx.auth);
    match services
        .authorizer
        .authorize_target_outcome(&services.db, config_provider, &identity, target, &proof)
        .await?
    {
        TargetAuthorizationOutcome::Authorized(authorization) => {
            Ok(WebClientTargetAccess::Authorized {
                authorization,
                proof,
            })
        }
        TargetAuthorizationOutcome::ExpiredIdentity => Ok(WebClientTargetAccess::ReauthRequired),
        TargetAuthorizationOutcome::Denied => Ok(WebClientTargetAccess::Forbidden),
    }
}

/// Builds the HTTP-layer post-approval check run inside
/// `admit_target_session_with_revalidation` when `waited_for_approval == true`,
/// immediately before registering the `TargetSession` or dialing the backend.
///
/// Core identity/target/RBAC/AuthZEN revalidation is performed once by
/// `TargetAuthorizer::revalidate_target_authorization` inside `gate.rs` (`M2`);
/// this callback verifies only HTTP-layer invariants (parent session / API token
/// liveness, fresh `Parameters.web_clients_enabled`, and `web_reauth_required`)
/// with zero duplicate PDP calls.
pub fn web_client_post_approval_check(
    ctx: &AuthenticatedRequestContext,
    session: &Session,
) -> PostApprovalCheck {
    let ctx = ctx.clone();
    let session = session.clone();
    Box::new(move || {
        Box::pin(async move {
            if ctx.auth.as_full_user().is_none() {
                return false;
            }
            if !is_user_session_active(&ctx.services().db, &ctx.auth, &session).await {
                return false;
            }
            // Use a fresh per-check context so global `Parameters` are reloaded
            // from the DB rather than read from the pre-wait request cache.
            let fresh_ctx = ctx.for_request().to_authenticated(ctx.auth.clone());
            let Ok(params) = fresh_ctx.parameters().await else {
                return false;
            };
            if !params.web_clients_enabled {
                return false;
            }
            !web_reauth_required(&fresh_ctx, &session)
                .await
                .unwrap_or(true)
        })
    })
}

async fn is_user_session_active(
    db: &DatabaseConnection,
    auth: &RequestAuthorization,
    session: &Session,
) -> bool {
    let user_id = match auth {
        RequestAuthorization::Session(SessionAuthorization::User { user_id, .. }) => *user_id,
        RequestAuthorization::UserToken { user_id, .. } => {
            let now = OffsetDateTime::now_utc();
            return entities::ApiToken::Entity::find()
                .filter(entities::ApiToken::Column::UserId.eq(*user_id))
                .filter(entities::ApiToken::Column::Expiry.gt(now))
                .count(db)
                .await
                .is_ok_and(|count| count > 0);
        }
        _ => return false,
    };

    let Some(session_id) = session.get_session_id() else {
        return false;
    };

    let Ok(Some(user_session)) = entities::UserSession::Entity::find_by_id(session_id)
        .one(db)
        .await
    else {
        return false;
    };
    if user_session.ended.is_some() || user_session.user_id != Some(user_id) {
        return false;
    }

    // Also verify an unexpired backing HttpSession row still references this
    // user session: local logout clears `HttpSession.user_session_id`
    // immediately even before the orphan sweep marks `UserSession.ended`.
    let now = OffsetDateTime::now_utc();
    entities::HttpSession::Entity::find()
        .filter(entities::HttpSession::Column::UserSessionId.eq(session_id))
        .filter(
            Condition::any()
                .add(entities::HttpSession::Column::Expires.is_null())
                .add(entities::HttpSession::Column::Expires.gt(now)),
        )
        .count(db)
        .await
        .is_ok_and(|count| count > 0)
}

/// Only the protocols that can be proxied through a web client (SSH, RDP, VNC, RemoteBrowser)
const fn web_client_protocol(options: &TargetOptions) -> Option<Protocol> {
    match options {
        TargetOptions::Ssh(_) => Some(Protocol::Ssh),
        TargetOptions::Vnc(_) => Some(Protocol::Vnc),
        TargetOptions::Rdp(_) => Some(Protocol::Rdp),
        TargetOptions::RemoteBrowser(_) => Some(Protocol::RemoteBrowser),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(value: serde_json::Value) -> TargetOptions {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn web_client_protocol_selects_only_ssh_and_desktop_targets() {
        assert_eq!(
            web_client_protocol(&options(
                serde_json::json!({"ssh": {"host": "ssh.example"}}),
            )),
            Some(Protocol::Ssh)
        );
        assert_eq!(
            web_client_protocol(&options(
                serde_json::json!({"rdp": {"host": "rdp.example"}}),
            )),
            Some(Protocol::Rdp)
        );
        assert_eq!(
            web_client_protocol(&options(
                serde_json::json!({"vnc": {"host": "vnc.example"}}),
            )),
            Some(Protocol::Vnc)
        );
        assert_eq!(
            web_client_protocol(&options(
                serde_json::json!({"http": {"url": "https://app.example"}}),
            )),
            None
        );
    }

    #[tokio::test]
    async fn post_approval_session_liveness_rejects_logged_out_revoked_and_expired_sessions() {
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, Database};
        use time::Duration;

        entities::Parameters::set_config_migration_values(
            entities::Parameters::ConfigMigrationValues::default(),
        );
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();

        let user_id = UserId(Uuid::new_v4());
        let other_user_id = UserId(Uuid::new_v4());
        let session_id = UserSessionId(Uuid::new_v4());
        let auth = RequestAuthorization::Session(SessionAuthorization::User {
            user_id,
            username: "alice".into(),
        });
        let wrong_user_auth = RequestAuthorization::Session(SessionAuthorization::User {
            user_id: other_user_id,
            username: "bob".into(),
        });
        let session = Session::default();

        // Missing session_id fails closed.
        assert!(!is_user_session_active(&db, &auth, &session).await);

        session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
        // Non-existent DB row fails closed.
        assert!(!is_user_session_active(&db, &auth, &session).await);

        let now = OffsetDateTime::now_utc();
        entities::UserSession::ActiveModel {
            id: Set(session_id),
            user_id: Set(Some(user_id)),
            username: Set(Some("alice".into())),
            remote_address: Set("127.0.0.1".into()),
            started: Set(now),
            ended: Set(None),
            protocol: Set(Protocol::Http.to_string()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();

        // No HttpSession backing row yet -> inactive.
        assert!(!is_user_session_active(&db, &auth, &session).await);

        entities::HttpSession::ActiveModel {
            id: Set("cookie-1".into()),
            expires: Set(Some(now + Duration::minutes(10))),
            data: Set("{}".into()),
            updated: Set(now),
            user_session_id: Set(Some(session_id)),
            sso_provider: Set(None),
            sso_subject: Set(None),
            sso_sid: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();

        // Active UserSession + unexpired HttpSession -> active.
        assert!(is_user_session_active(&db, &auth, &session).await);
        // Mismatched user_id -> inactive.
        assert!(!is_user_session_active(&db, &wrong_user_auth, &session).await);

        // Expired HttpSession -> inactive even before GC.
        entities::HttpSession::Entity::update_many()
            .col_expr(
                entities::HttpSession::Column::Expires,
                sea_orm::sea_query::Expr::value(Some(now - Duration::seconds(1))),
            )
            .filter(entities::HttpSession::Column::Id.eq("cookie-1"))
            .exec(&db)
            .await
            .unwrap();
        assert!(!is_user_session_active(&db, &auth, &session).await);

        // Restore expiry, then simulate local logout clearing HttpSession.user_session_id
        // while UserSession.ended is still None.
        entities::HttpSession::Entity::update_many()
            .col_expr(
                entities::HttpSession::Column::Expires,
                sea_orm::sea_query::Expr::value(Some(now + Duration::minutes(10))),
            )
            .filter(entities::HttpSession::Column::Id.eq("cookie-1"))
            .exec(&db)
            .await
            .unwrap();
        assert!(is_user_session_active(&db, &auth, &session).await);

        entities::HttpSession::Entity::update_many()
            .col_expr(
                entities::HttpSession::Column::UserSessionId,
                sea_orm::sea_query::Expr::value(Option::<UserSessionId>::None),
            )
            .filter(entities::HttpSession::Column::Id.eq("cookie-1"))
            .exec(&db)
            .await
            .unwrap();
        assert!(!is_user_session_active(&db, &auth, &session).await);

        // Re-link HttpSession, then simulate admin revocation / back-channel logout.
        entities::HttpSession::Entity::update_many()
            .col_expr(
                entities::HttpSession::Column::UserSessionId,
                sea_orm::sea_query::Expr::value(Some(session_id)),
            )
            .filter(entities::HttpSession::Column::Id.eq("cookie-1"))
            .exec(&db)
            .await
            .unwrap();
        assert!(is_user_session_active(&db, &auth, &session).await);

        warpgate_core::user_sessions::revoke(&db, session_id)
            .await
            .unwrap();
        assert!(!is_user_session_active(&db, &auth, &session).await);
    }

    #[tokio::test]
    async fn remote_browser_external_mode_authorize_and_post_approval_detects_revocation_and_claims_expiry()
     {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex as StdMutex};

        use poem::listener::{Acceptor, Listener, TcpListener};
        use poem::web::{Data, Json};
        use poem::{Route, Server, handler, post};
        use sea_orm::ActiveModelTrait;
        use sea_orm::ActiveValue::Set;
        use time::Duration;
        use warpgate_common::{
            AuthorizationConfig, AuthorizationMode, AuthzenAuthScheme, AuthzenYamlConfig,
            GlobalParams, RemoteBrowserSessionLimits, RemoteBrowserTransferPolicy, Secret,
            TargetRemoteBrowserOptions, Tls, WarpgateConfigStore,
        };
        use warpgate_common_http::auth::UnauthenticatedRequestContext;
        use warpgate_core::Services;

        #[handler]
        async fn mock_pdp_evaluate(
            body: Json<serde_json::Value>,
            allow: Data<&Arc<AtomicBool>>,
            seen: Data<&Arc<StdMutex<Vec<serde_json::Value>>>>,
        ) -> Json<serde_json::Value> {
            seen.lock().unwrap().push(body.0);
            Json(serde_json::json!({ "decision": allow.load(Ordering::SeqCst) }))
        }

        let allow = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(StdMutex::new(Vec::<serde_json::Value>::new()));
        let pdp_app = Route::new()
            .at("/access/v1/evaluation", post(mock_pdp_evaluate))
            .data(allow.clone())
            .data(seen.clone());
        let acceptor = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap();
        let pdp_addr = *acceptor.local_addr()[0].as_socket_addr().unwrap();
        let pdp_task = tokio::spawn(async move {
            let _ = Server::new_with_acceptor(acceptor).run(pdp_app).await;
        });

        let tmp = tempfile::Builder::new()
            .prefix("rbi-authzen-")
            .tempdir()
            .unwrap();
        let config_path = tmp.path().join("warpgate.yaml");
        let db_path = tmp.path().join("warpgate.sqlite");

        let mut config = WarpgateConfig {
            store: WarpgateConfigStore::default(),
        };
        config.store.database_url = Secret::new(format!("sqlite://{}?mode=rwc", db_path.display()));
        config.store.authorization = Some(AuthorizationConfig {
            mode: AuthorizationMode::External,
            authzen: Some(AuthzenYamlConfig {
                evaluation_endpoint: format!("http://{pdp_addr}/access/v1/evaluation"),
                resource_search_endpoint: Some(format!(
                    "http://{pdp_addr}/access/v1/search/resource"
                )),
                evaluations_endpoint: None,
                auth_scheme: AuthzenAuthScheme::Bearer,
                bearer_token: Some(Secret::new("test-pdp-secret".into())),
                allow_insecure_http: true,
                action: "connect".into(),
                resource_type: "target".into(),
                native_approval_ttl_seconds: 300,
                headers: std::collections::BTreeMap::new(),
                forward_claims: vec![],
            }),
        });
        let params = GlobalParams::new(config_path, false).unwrap();
        let services = Services::new(config, None, params).await.unwrap();

        let user_id = UserId(Uuid::new_v4());
        let session_id = UserSessionId(Uuid::new_v4());
        let target_id = TargetId(Uuid::new_v4());

        // Create user and RemoteBrowser target with NO local role assignments,
        // proving external mode authorizes solely through AuthZEN.
        entities::User::ActiveModel {
            id: Set(user_id),
            username: Set("alice".into()),
            credential_policy: Set(serde_json::json!({})),
            description: Set(String::new()),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::json!([])),
            provider: Set(None),
        }
        .insert(&services.db)
        .await
        .unwrap();

        let rbi_options = TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
            url: "https://rbi.example".into(),
            allowed_origins: vec![],
            allow_private_egress: false,
            tls: Tls::default(),
            transfer_policy: RemoteBrowserTransferPolicy::default(),
            session_limits: RemoteBrowserSessionLimits::default(),
            egress_auth: Default::default(),
        });
        entities::Target::ActiveModel {
            id: Set(target_id),
            name: Set("rbi-prod".into()),
            description: Set(String::new()),
            kind: Set(entities::Target::TargetKind::RemoteBrowser),
            options: Set(serde_json::to_value(&rbi_options).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(true),
            provider: Set(None),
        }
        .insert(&services.db)
        .await
        .unwrap();

        let now = OffsetDateTime::now_utc();
        entities::UserSession::ActiveModel {
            id: Set(session_id),
            user_id: Set(Some(user_id)),
            username: Set(Some("alice".into())),
            remote_address: Set("127.0.0.1".into()),
            started: Set(now),
            ended: Set(None),
            protocol: Set(Protocol::Http.to_string()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
        }
        .insert(&services.db)
        .await
        .unwrap();

        entities::HttpSession::ActiveModel {
            id: Set("rbi-cookie-1".into()),
            expires: Set(Some(now + Duration::minutes(10))),
            data: Set("{}".into()),
            updated: Set(now),
            user_session_id: Set(Some(session_id)),
            sso_provider: Set(None),
            sso_subject: Set(None),
            sso_sid: Set(None),
        }
        .insert(&services.db)
        .await
        .unwrap();

        let auth = RequestAuthorization::Session(SessionAuthorization::User {
            user_id,
            username: "alice".into(),
        });
        let ctx = UnauthenticatedRequestContext::new(services)
            .await
            .to_authenticated(auth);

        let session = Session::default();
        session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
        let set_claims_expiry = |expires_at: i64| {
            let state_json = serde_json::json!({
                "token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsInN1YiI6ImFsaWNlIiwiYXVkIjoid2FycGdhdGUiLCJleHAiOjE4OTM0NTYwMDAsImlhdCI6MTg5MzQ1MjQwMH0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "provider": "oidc",
                "supports_single_logout": false,
                "subject": "subject-42",
                "sid": null,
                "verified_oidc_claims": {
                    "issuer": "https://issuer.example",
                    "subject": "subject-42",
                    "groups": ["ops"],
                    "expires_at": expires_at,
                },
                "claims_user_id": user_id,
                "claims_auth_session_id": session_id,
            });
            session.set("auth_sso_login_state", state_json.to_string());
        };
        set_claims_expiry(OffsetDateTime::now_utc().unix_timestamp() + 300);

        // Initial session creation when PDP denies -> Forbidden.
        assert!(matches!(
            authorize_web_client_target(&ctx, &session, target_id)
                .await
                .unwrap(),
            WebClientTargetAccess::Forbidden
        ));

        // Initial session creation when PDP allows -> Authorized for Protocol::RemoteBrowser.
        allow.store(true, Ordering::SeqCst);
        let (authorization, proof) = match authorize_web_client_target(&ctx, &session, target_id)
            .await
            .unwrap()
        {
            WebClientTargetAccess::Authorized {
                authorization,
                proof,
            } => (authorization, proof),
            _ => panic!("expected RemoteBrowser target to be authorized in external mode"),
        };
        assert_eq!(authorization.protocol(), Protocol::RemoteBrowser);
        assert_eq!(authorization.target().id, target_id);

        // Build post-approval re-evaluation checks (TargetAuthorizer + HTTP-layer check, M2).
        let run_post_approval = || async {
            let core_ok = ctx
                .services()
                .authorizer
                .revalidate_target_authorization(
                    ctx.services(),
                    authorization.user_info(),
                    authorization.target(),
                    authorization.protocol(),
                    authorization.ticket_id(),
                    Some(&proof),
                )
                .await
                .unwrap_or(false);
            core_ok && web_client_post_approval_check(&ctx, &session)().await
        };

        // Post-approval re-evaluation while still allowed: allowed.
        assert!(run_post_approval().await);

        // Policy revoked during delayed admin approval: post-approval check denies.
        allow.store(false, Ordering::SeqCst);
        assert!(!run_post_approval().await);

        // Policy restored, but OIDC claims expired during delayed admin approval: denies.
        allow.store(true, Ordering::SeqCst);
        set_claims_expiry(OffsetDateTime::now_utc().unix_timestamp() - 1);
        assert!(!run_post_approval().await);

        // Verify PDP received RemoteBrowser evaluations for this target.
        let recorded = seen.lock().unwrap();
        assert_eq!(recorded.len(), 4);
        for req in recorded.iter() {
            assert_eq!(req["resource"]["id"], target_id.0.to_string());
            assert_eq!(req["resource"]["properties"]["protocol"], "remote_browser");
        }

        pdp_task.abort();
    }

    #[tokio::test]
    async fn web_client_authorize_and_create_session_returns_401_on_oidc_expiry_and_403_on_deny() {
        use std::sync::atomic::{AtomicU16, Ordering};
        use std::sync::{Arc, Mutex as StdMutex};

        use poem::http::StatusCode;
        use poem::listener::{Acceptor, Listener, TcpListener};
        use poem::web::{Data, Json};
        use poem::{IntoResponse, Response, Route, Server, handler, post};
        use sea_orm::ActiveModelTrait;
        use sea_orm::ActiveValue::Set;
        use time::Duration;
        use warpgate_common::{
            AuthorizationConfig, AuthorizationMode, AuthzenAuthScheme, AuthzenYamlConfig,
            GlobalParams, Secret, WarpgateConfigStore,
        };
        use warpgate_common_http::auth::UnauthenticatedRequestContext;
        use warpgate_core::Services;

        use crate::api::auth_scheme::AuthedSession;
        use crate::api::web_clients::create_web_client_session;

        #[handler]
        async fn mock_pdp_evaluate(
            body: Json<serde_json::Value>,
            mode: Data<&Arc<AtomicU16>>,
            seen: Data<&Arc<StdMutex<Vec<serde_json::Value>>>>,
        ) -> Response {
            seen.lock().unwrap().push(body.0);
            match mode.load(Ordering::SeqCst) {
                200 => Json(serde_json::json!({ "decision": true })).into_response(),
                403 => Json(serde_json::json!({ "decision": false })).into_response(),
                status => Response::builder()
                    .status(
                        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    )
                    .body("pdp error"),
            }
        }

        let pdp_mode = Arc::new(AtomicU16::new(200));
        let seen = Arc::new(StdMutex::new(Vec::<serde_json::Value>::new()));
        let pdp_app = Route::new()
            .at("/access/v1/evaluation", post(mock_pdp_evaluate))
            .data(pdp_mode.clone())
            .data(seen.clone());
        let acceptor = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap();
        let pdp_addr = *acceptor.local_addr()[0].as_socket_addr().unwrap();
        let pdp_task = tokio::spawn(async move {
            let _ = Server::new_with_acceptor(acceptor).run(pdp_app).await;
        });

        let tmp = tempfile::Builder::new()
            .prefix("web-client-expiry-")
            .tempdir()
            .unwrap();
        let config_path = tmp.path().join("warpgate.yaml");
        let db_path = tmp.path().join("warpgate.sqlite");

        let mut config = WarpgateConfig {
            store: WarpgateConfigStore::default(),
        };
        config.store.database_url = Secret::new(format!("sqlite://{}?mode=rwc", db_path.display()));
        config.store.authorization = Some(AuthorizationConfig {
            mode: AuthorizationMode::External,
            authzen: Some(AuthzenYamlConfig {
                evaluation_endpoint: format!("http://{pdp_addr}/access/v1/evaluation"),
                resource_search_endpoint: Some(format!(
                    "http://{pdp_addr}/access/v1/search/resource"
                )),
                evaluations_endpoint: None,
                auth_scheme: AuthzenAuthScheme::Bearer,
                bearer_token: Some(Secret::new("test-pdp-secret".into())),
                allow_insecure_http: true,
                action: "connect".into(),
                resource_type: "target".into(),
                native_approval_ttl_seconds: 300,
                headers: std::collections::BTreeMap::new(),
                forward_claims: vec![],
            }),
        });
        let params = GlobalParams::new(config_path, false).unwrap();
        let services = Services::new(config, None, params).await.unwrap();

        let user_id = UserId(Uuid::new_v4());
        let session_id = UserSessionId(Uuid::new_v4());

        entities::User::ActiveModel {
            id: Set(user_id),
            username: Set("alice".into()),
            credential_policy: Set(serde_json::json!({})),
            description: Set(String::new()),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::json!([])),
            provider: Set(None),
        }
        .insert(&services.db)
        .await
        .unwrap();

        let targets = [
            (
                "rbi-target",
                entities::Target::TargetKind::RemoteBrowser,
                options(serde_json::json!({"remote_browser": {"url": "https://rbi.example"}})),
            ),
            (
                "ssh-target",
                entities::Target::TargetKind::Ssh,
                options(serde_json::json!({"ssh": {"host": "ssh.example"}})),
            ),
            (
                "desktop-target",
                entities::Target::TargetKind::Rdp,
                options(serde_json::json!({"rdp": {"host": "rdp.example"}})),
            ),
        ];
        let mut target_ids = Vec::new();
        for (name, kind, opts) in targets {
            let id = TargetId(Uuid::new_v4());
            entities::Target::ActiveModel {
                id: Set(id),
                name: Set(name.into()),
                description: Set(String::new()),
                kind: Set(kind),
                options: Set(serde_json::to_value(&opts).unwrap()),
                rate_limit_bytes_per_second: Set(None),
                group_id: Set(None),
                ticket_max_duration_seconds: Set(None),
                ticket_requests_disabled: Set(false),
                ticket_require_approval: Set(false),
                ticket_max_uses: Set(None),
                require_approval: Set(false),
                provider: Set(None),
            }
            .insert(&services.db)
            .await
            .unwrap();
            target_ids.push((name, id));
        }

        let now = OffsetDateTime::now_utc();
        entities::UserSession::ActiveModel {
            id: Set(session_id),
            user_id: Set(Some(user_id)),
            username: Set(Some("alice".into())),
            remote_address: Set("127.0.0.1".into()),
            started: Set(now),
            ended: Set(None),
            protocol: Set(Protocol::Http.to_string()),
            node_id: Set(None),
            auth_state_node_id: Set(None),
        }
        .insert(&services.db)
        .await
        .unwrap();

        entities::HttpSession::ActiveModel {
            id: Set("web-cookie-1".into()),
            expires: Set(Some(now + Duration::minutes(10))),
            data: Set("{}".into()),
            updated: Set(now),
            user_session_id: Set(Some(session_id)),
            sso_provider: Set(None),
            sso_subject: Set(None),
            sso_sid: Set(None),
        }
        .insert(&services.db)
        .await
        .unwrap();

        let auth = RequestAuthorization::Session(SessionAuthorization::User {
            user_id,
            username: "alice".into(),
        });
        let ctx = UnauthenticatedRequestContext::new(services)
            .await
            .to_authenticated(auth);
        let authed = AuthedSession::for_test(ctx.clone());

        let session = Session::default();
        session.set(crate::session::SESSION_ID_SESSION_KEY, session_id);
        let set_claims_expiry = |expires_at: i64| {
            let state_json = serde_json::json!({
                "token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsInN1YiI6ImFsaWNlIiwiYXVkIjoid2FycGdhdGUiLCJleHAiOjE4OTM0NTYwMDAsImlhdCI6MTg5MzQ1MjQwMH0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "provider": "oidc",
                "supports_single_logout": false,
                "subject": "subject-42",
                "sid": null,
                "verified_oidc_claims": {
                    "issuer": "https://issuer.example",
                    "subject": "subject-42",
                    "groups": ["ops"],
                    "expires_at": expires_at,
                },
                "claims_user_id": user_id,
                "claims_auth_session_id": session_id,
            });
            session.set("auth_sso_login_state", state_json.to_string());
        };

        let create_status = |target_id: TargetId| {
            let authed = &authed;
            let session = &session;
            async move {
                let resp = create_web_client_session(authed, session, target_id, |_, _, _| async {
                    Ok(UserSessionId(Uuid::new_v4()))
                })
                .await
                .unwrap();
                resp.into_response().status()
            }
        };

        // 1. Missing OIDC claims -> Forbidden (403), 0 PDP calls
        assert!(matches!(
            authorize_web_client_target(&ctx, &session, target_ids[0].1)
                .await
                .unwrap(),
            WebClientTargetAccess::Forbidden
        ));
        assert_eq!(create_status(target_ids[0].1).await, StatusCode::FORBIDDEN);
        assert_eq!(seen.lock().unwrap().len(), 0);

        // 2. Expired OIDC claims -> ReauthRequired (401) for RemoteBrowser, SSH, and RDP, 0 PDP calls
        set_claims_expiry(OffsetDateTime::now_utc().unix_timestamp() - 10);
        for (name, target_id) in &target_ids {
            assert!(
                matches!(
                    authorize_web_client_target(&ctx, &session, *target_id)
                        .await
                        .unwrap(),
                    WebClientTargetAccess::ReauthRequired
                ),
                "expected ReauthRequired for expired OIDC claims on {name}"
            );
            assert_eq!(
                create_status(*target_id).await,
                StatusCode::UNAUTHORIZED,
                "expected 401 Unauthorized for expired OIDC claims on {name}"
            );
        }
        assert_eq!(
            seen.lock().unwrap().len(),
            0,
            "expired OIDC claims must fail before calling PDP"
        );

        // 3. Valid claims + AuthZEN PDP deny -> Forbidden (403)
        set_claims_expiry(OffsetDateTime::now_utc().unix_timestamp() + 300);
        pdp_mode.store(403, Ordering::SeqCst);
        assert!(matches!(
            authorize_web_client_target(&ctx, &session, target_ids[0].1)
                .await
                .unwrap(),
            WebClientTargetAccess::Forbidden
        ));
        assert_eq!(create_status(target_ids[0].1).await, StatusCode::FORBIDDEN);

        // 4. Valid claims + PDP error (500) -> Forbidden (403)
        pdp_mode.store(500, Ordering::SeqCst);
        assert!(matches!(
            authorize_web_client_target(&ctx, &session, target_ids[0].1)
                .await
                .unwrap(),
            WebClientTargetAccess::Forbidden
        ));
        assert_eq!(create_status(target_ids[0].1).await, StatusCode::FORBIDDEN);

        // 5. Valid claims + PDP allow -> Authorized (201)
        pdp_mode.store(200, Ordering::SeqCst);
        assert!(matches!(
            authorize_web_client_target(&ctx, &session, target_ids[0].1)
                .await
                .unwrap(),
            WebClientTargetAccess::Authorized { .. }
        ));
        assert_eq!(create_status(target_ids[0].1).await, StatusCode::CREATED);

        assert_eq!(seen.lock().unwrap().len(), 6);
        pdp_task.abort();
    }
}

/// Resolves the model for the authenticated account. Takes a
/// [`FullUserAuthorization`] rather than a raw `RequestAuthorization` so a
/// target-scoped ticket cannot be resolved to a full account here — the callers
/// that manage credentials and tokens all route through this.
///
/// Keyed by id, not username: a username is reusable, so a session issued to a
/// since-deleted account must not resolve to a new account carrying the same name.
pub async fn get_user(
    auth: &FullUserAuthorization,
    db: &DatabaseConnection,
) -> Result<Option<entities::User::Model>, WarpgateError> {
    Ok(entities::User::Entity::find_by_id(auth.user_id())
        .one(db)
        .await?)
}

/// The node holding a web-client session's live state. Web-client sessions
/// are direct-protocol user sessions, so the session id is the user-session
/// id and its row records the owning node. A missing or ended row resolves
/// `Local`, where the manager lookup then reports not-found.
pub async fn web_client_session_owner(
    ctx: &AuthenticatedRequestContext,
    session_id: UserSessionId,
) -> poem::Result<Owner> {
    let Some(row) = entities::UserSession::Entity::find_by_id(session_id)
        .one(&ctx.services().db)
        .await
        .map_err(WarpgateError::from)?
        .filter(|row| row.ended.is_none())
    else {
        return Ok(Owner::Local);
    };
    Ok(ctx.services().cluster.owner(row.node_id).await?)
}

/// Wraps a web-client websocket endpoint (`:session_id` in its path) with
/// session-owner forwarding: a stream request landing on a node that does not
/// hold the session's live state is forwarded to the node that does.
pub fn forward_ws_to_session_owner<E: Endpoint + 'static>(
    ep: E,
) -> impl Endpoint<Output = Response> {
    ep.around(|ep, req| async move {
        let Some(ctx) = req.data::<AuthenticatedRequestContext>().cloned() else {
            return ep.call(req).await.map(IntoResponse::into_response);
        };
        let session_id = req
            .raw_path_param("session_id")
            .and_then(|raw| raw.parse::<Uuid>().ok())
            .map(UserSessionId);
        let Some(session_id) = session_id else {
            return ep.call(req).await.map(IntoResponse::into_response);
        };
        match web_client_session_owner(&ctx, session_id).await? {
            Owner::Local => ep.call(req).await.map(IntoResponse::into_response),
            Owner::Remote(remote) => {
                let ws = WebSocket::from_request_without_body(&req).await?;
                forward_websocket(&ctx, &req, ws, remote).await
            }
        }
    })
}
