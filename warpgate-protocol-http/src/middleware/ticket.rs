use std::net::IpAddr;

use poem::session::{Session, SessionStatus};
use poem::web::{Data, FromRequest};
use poem::{Endpoint, Middleware, Request};
use serde::Deserialize;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::{Secret, TargetId, UserId};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::logging::get_client_ip;
use warpgate_common_http::{
    SessionAuthorization, WARPGATE_AUTH_SCHEME, X_WARPGATE_TICKET, authorization_token,
};
use warpgate_core::Services;
use warpgate_db_entities::Ticket;

use crate::common::{SessionExt, SessionRotation};

/// Request-data marker for a header-borne ticket: the request runs on a
/// detached session that is never stored, so the user session registered for
/// it is kept alive by the node's `SessionStore` entry rather than by a
/// stored cookie.
#[derive(Clone, Copy)]
pub struct TemporaryTicketSession;

/// What consecutive header-ticket requests are recognised by. The database id
/// distinguishes separate tickets issued to the same user for the same target
/// without keeping the secret around to key on.
pub type TicketSessionKey = (UserId, TargetId, Option<Uuid>);

/// The ticket identity of a request that carries a header-borne ticket, or
/// `None` for anything cookie-backed.
pub fn ticket_session_key(req: &Request, session: &Session) -> Option<TicketSessionKey> {
    req.data::<TemporaryTicketSession>()?;
    match session.get_auth()? {
        SessionAuthorization::Ticket {
            user_id,
            target_id,
            ticket_id,
            ..
        } => Some((user_id, target_id, ticket_id)),
        SessionAuthorization::User { .. } => None,
    }
}

pub struct TicketMiddleware {}

impl TicketMiddleware {
    pub const fn new() -> Self {
        Self {}
    }
}

pub struct TicketMiddlewareEndpoint<E: Endpoint> {
    inner: E,
}

impl<E: Endpoint> Middleware<E> for TicketMiddleware {
    type Output = TicketMiddlewareEndpoint<E>;

    fn transform(&self, inner: E) -> Self::Output {
        TicketMiddlewareEndpoint { inner }
    }
}

#[derive(Deserialize)]
struct QueryParams {
    #[serde(rename = "warpgate-ticket")]
    ticket: Option<String>,
}

impl<E: Endpoint> Endpoint for TicketMiddlewareEndpoint<E> {
    type Output = E::Output;

    async fn call(&self, req: Request) -> poem::Result<Self::Output> {
        let tickets_allowed =
            Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req)
                .await?
                .services()
                .authorizer
                .allows_ticket_access();
        self.call_with_tickets_allowed(req, tickets_allowed).await
    }
}

impl<E: Endpoint> TicketMiddlewareEndpoint<E> {
    async fn call_with_tickets_allowed(
        &self,
        mut req: Request,
        tickets_allowed: bool,
    ) -> poem::Result<E::Output> {
        let params: QueryParams = req.params()?;
        let header_ticket = authorization_token(&req, WARPGATE_AUTH_SCHEME)
            .or_else(|| {
                req.headers()
                    .get(&X_WARPGATE_TICKET)
                    .and_then(|value| value.to_str().ok())
            })
            .map(str::to_owned);
        let session_is_temporary = header_ticket.is_some();
        let ticket_value = header_ticket.or(params.ticket);

        // Fail closed BEFORE spending any ticket use or mutating session state
        // when external authorization mode is active: tickets cannot carry
        // verified browser OIDC claims (`D2`, `M1.1`).
        if ticket_value.is_some() && !tickets_allowed {
            warn!(
                "HTTP ticket authentication denied before spending: external authorization mode is active"
            );
            return Err(poem::Error::from_status(poem::http::StatusCode::FORBIDDEN));
        }

        let ctx = Data::<&UnauthenticatedRequestContext>::from_request_without_body(&req)
            .await?
            .clone();

        if session_is_temporary {
            // ticket/token requests get a fake temp session
            // which is never persisted into the store
            req.extensions_mut().insert(Session::default());
            req.set_data(TemporaryTicketSession);
        }
        let session = <&Session>::from_request_without_body(&req).await?.clone();
        let mut rotation = None;

        if let Some(ticket) = ticket_value {
            let client_ip: Option<IpAddr> = get_client_ip(&req, ctx.services())
                .await
                .and_then(|s| s.parse().ok());
            rotation = authenticate_ticket_request(
                &req,
                &session,
                session_is_temporary,
                Secret::new(ticket),
                ctx.services(),
                client_ip,
            )
            .await?;
        }

        let result = self.inner.call(req).await;

        // Rotating deletes the stored row until the session middleware writes
        // the new one, so doing it before the inner call would leave the user
        // session unbacked (and reapable) for the length of a proxied request.
        // It runs on error too: the ticket is spent and its grant is in the
        // session either way.
        if let Some(rotation) = rotation
            && session.status() != SessionStatus::Purged
            && let Err(error) = rotation.apply(&session).await
        {
            warn!(%error, "Could not rotate the session id after ticket auth");
            session.purge();
        }

        result
    }
}

async fn authenticate_ticket_request(
    req: &Request,
    session: &Session,
    session_is_temporary: bool,
    ticket_secret: Secret<String>,
    services: &Services,
    client_ip: Option<IpAddr>,
) -> poem::Result<Option<SessionRotation>> {
    if !services.authorizer.allows_ticket_access() {
        warn!(
            "HTTP ticket authentication denied before spending: external authorization mode is active"
        );
        return Err(poem::Error::from_status(poem::http::StatusCode::FORBIDDEN));
    }

    let presented = Ticket::for_secret(&services.db, &ticket_secret).await?;
    // Do not re-spend the ticket if it has authenticated the current session already
    let already_this_ticket = matches!(
        (session.get_auth(), presented),
        (
            Some(SessionAuthorization::Ticket {
                ticket_id: Some(session_ticket),
                ..
            }),
            Some(presented),
        ) if session_ticket == presented
    );

    if already_this_ticket {
        return Ok(None);
    }

    let mut rotation = None;
    if let Some(authorization) = services
        .authorize_and_spend_ticket(&ticket_secret, client_ip, crate::common::PROTOCOL_NAME)
        .await?
    {
        session.set_auth(SessionAuthorization::Ticket {
            user_id: authorization.user_info().id,
            username: authorization.user_info().username.clone(),
            target_id: authorization.target().id,
            ticket_id: authorization.ticket_id(),
        });
        if !session_is_temporary {
            rotation = SessionRotation::for_request(req).await?;
        }
    }
    Ok(rotation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporary_ticket_sessions_are_keyed_by_ticket_id() {
        let user_id = UserId(Uuid::new_v4());
        let target_id = TargetId(Uuid::new_v4());
        let first_ticket_id = Uuid::new_v4();
        let second_ticket_id = Uuid::new_v4();
        let mut req = Request::builder().finish();
        req.set_data(TemporaryTicketSession);
        let session = Session::default();
        session.set_auth(SessionAuthorization::Ticket {
            user_id,
            username: "alice".into(),
            target_id,
            ticket_id: Some(first_ticket_id),
        });
        let first_key = ticket_session_key(&req, &session);

        session.set_auth(SessionAuthorization::Ticket {
            user_id,
            username: "alice".into(),
            target_id,
            ticket_id: Some(second_ticket_id),
        });

        assert_ne!(first_key, ticket_session_key(&req, &session));
    }

    #[tokio::test]
    async fn middleware_rejects_ticket_with_403_without_mutating_session_when_authzen_active() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use poem::http::StatusCode;

        let inner_called = Arc::new(AtomicBool::new(false));
        let inner_called_flag = inner_called.clone();
        let endpoint = TicketMiddleware::new().transform(poem::endpoint::make_sync(move |_req| {
            inner_called_flag.store(true, Ordering::SeqCst);
            "ok"
        }));

        // Header-borne ticket must return 403 and leave session untouched.
        let session = Session::default();
        let mut req = Request::builder()
            .header(X_WARPGATE_TICKET.as_str(), "one-use-secret")
            .finish();
        req.extensions_mut().insert(session.clone());

        let err = endpoint
            .call_with_tickets_allowed(req, false)
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        assert!(!inner_called.load(Ordering::SeqCst));
        assert!(session.get_auth().is_none());

        // Query-parameter ticket must also return 403 and leave session untouched.
        let session = Session::default();
        let mut req = Request::builder()
            .uri("/?warpgate-ticket=one-use-secret".parse().unwrap())
            .finish();
        req.extensions_mut().insert(session.clone());

        let err = endpoint
            .call_with_tickets_allowed(req, false)
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        assert!(!inner_called.load(Ordering::SeqCst));
        assert!(session.get_auth().is_none());
    }

    #[tokio::test]
    async fn one_use_ticket_is_not_spent_when_http_authzen_is_active() {
        use std::sync::Arc;

        use poem::http::StatusCode;
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, EntityTrait};
        use time::OffsetDateTime;
        use warpgate_common::helpers::hash::hash_secret;
        use warpgate_common::{
            AuthorizationConfig, AuthorizationMode, AuthzenYamlConfig, GlobalParams,
            WarpgateConfig, WarpgateConfigStore,
        };
        use warpgate_core::authorization::TargetAuthorizer;
        use warpgate_db_entities as e;
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };

        set_config_migration_values(ConfigMigrationValues::default());
        let temp_dir = std::env::temp_dir().join(format!("wg-ticket-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let params = GlobalParams::new(temp_dir.join("warpgate.yaml"), false).unwrap();
        let mut config = WarpgateConfig {
            store: WarpgateConfigStore::default(),
        };
        config.store.database_url = Secret::new("sqlite::memory:".into());
        let local_services = Services::new(config, None, params).await.unwrap();
        let db = local_services.db.clone();

        let ext_authorizer = Arc::new(
            TargetAuthorizer::from_config(Some(&AuthorizationConfig {
                mode: AuthorizationMode::External,
                authzen: Some(AuthzenYamlConfig {
                    evaluation_endpoint: "https://pdp.example/access/v1/evaluation".into(),
                    resource_search_endpoint: Some(
                        "https://pdp.example/access/v1/search/resource".into(),
                    ),
                    evaluations_endpoint: None,
                    auth_scheme: Default::default(),
                    bearer_token: Some(Secret::new("secret".into())),
                    allow_insecure_http: false,
                    action: "connect".into(),
                    resource_type: "target".into(),
                    native_approval_ttl_seconds: 600,
                    headers: Default::default(),
                    forward_claims: Vec::new(),
                }),
            }))
            .unwrap(),
        );
        let mut ext_services = local_services.clone();
        ext_services.authorizer = ext_authorizer;

        let user_id = UserId(Uuid::new_v4());
        let target_id = TargetId(Uuid::new_v4());
        e::User::ActiveModel {
            id: Set(user_id),
            username: Set("alice".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        e::Target::ActiveModel {
            id: Set(target_id),
            name: Set("app".into()),
            description: Set(String::new()),
            kind: Set(e::Target::TargetKind::Http),
            options: Set(serde_json::json!({
                "http": {
                    "url": "http://127.0.0.1",
                    "tls": {},
                    "headers": {}
                }
            })),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        let ticket_id = Uuid::new_v4();
        e::Ticket::ActiveModel {
            id: Set(ticket_id),
            secret_hash: Set(hash_secret("one-use-ticket")),
            user_id: Set(user_id),
            description: Set(String::new()),
            target_id: Set(target_id),
            uses_left: Set(Some(1)),
            origin: Set(e::Ticket::TicketOrigin::AdminIssued),
            expiry: Set(None),
            created: Set(OffsetDateTime::now_utc()),
        }
        .insert(&db)
        .await
        .unwrap();

        let mut req = Request::builder().finish();
        req.set_data(crate::session_storage::SharedSessionStorage::new(
            db.clone(),
        ));
        let session = Session::default();

        // With external authorization active: fails closed (403), does NOT spend ticket, does NOT mutate session.
        let err = authenticate_ticket_request(
            &req,
            &session,
            false,
            Secret::new("one-use-ticket".into()),
            &ext_services,
            None,
        )
        .await
        .err()
        .expect("ticket must be rejected in external authorization mode");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        assert!(session.get_auth().is_none());
        let row = e::Ticket::Entity::find_by_id(ticket_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.uses_left, Some(1), "one-use ticket must not be spent");

        // With local authorization mode: the unspent ticket still works and is spent once.
        let session_for_ep = session.clone();
        let services_for_ep = local_services.clone();
        let rotated = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rotated_flag = rotated.clone();
        let ep = poem::EndpointExt::with(
            poem::endpoint::make(move |req: Request| {
                let session_for_ep = session_for_ep.clone();
                let services_for_ep = services_for_ep.clone();
                let rotated_flag = rotated_flag.clone();
                async move {
                    let rotation = authenticate_ticket_request(
                        &req,
                        &session_for_ep,
                        false,
                        Secret::new("one-use-ticket".into()),
                        &services_for_ep,
                        None,
                    )
                    .await?;
                    rotated_flag.store(rotation.is_some(), std::sync::atomic::Ordering::SeqCst);
                    Ok::<_, poem::Error>("ok")
                }
            }),
            poem::middleware::CookieJarManager::new(),
        );
        let resp = ep.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(rotated.load(std::sync::atomic::Ordering::SeqCst));
        assert!(matches!(
            session.get_auth(),
            Some(SessionAuthorization::Ticket {
                ticket_id: Some(id),
                ..
            }) if id == ticket_id
        ));
        let row = e::Ticket::Entity::find_by_id(ticket_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.uses_left, Some(0));
        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
