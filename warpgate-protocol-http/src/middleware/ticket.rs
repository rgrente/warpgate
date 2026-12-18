use std::net::IpAddr;

use poem::session::{Session, SessionStatus};
use poem::web::{Data, FromRequest};
use poem::{Endpoint, Middleware, Request};
use serde::Deserialize;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::{PostQuantumPolicy, Secret, TargetId, UserId};
use warpgate_common_http::auth::UnauthenticatedRequestContext;
use warpgate_common_http::logging::get_client_ip;
use warpgate_common_http::{
    SessionAuthorization, WARPGATE_AUTH_SCHEME, X_WARPGATE_TICKET, authorization_token,
};
use warpgate_core::authorize_and_spend_ticket;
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
        self.call_with_authzen_active(req, crate::authzen_admission::is_active())
            .await
    }
}

impl<E: Endpoint> TicketMiddlewareEndpoint<E> {
    async fn call_with_authzen_active(
        &self,
        mut req: Request,
        http_authzen_active: bool,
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
        // when HTTP AuthZEN is active or misconfigured: tickets cannot carry
        // verified browser OIDC claims.
        if ticket_value.is_some() && http_authzen_active {
            warn!("HTTP ticket authentication denied before spending: HTTP AuthZEN is active");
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
            let post_quantum_policy = ctx.services().post_quantum_policy().await?;
            rotation = authenticate_ticket_request(
                &req,
                &session,
                session_is_temporary,
                Secret::new(ticket),
                &ctx.services().db,
                &ctx.services().login_protection,
                client_ip,
                &post_quantum_policy,
                http_authzen_active,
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

#[allow(clippy::too_many_arguments)]
async fn authenticate_ticket_request(
    req: &Request,
    session: &Session,
    session_is_temporary: bool,
    ticket_secret: Secret<String>,
    db: &sea_orm::DatabaseConnection,
    login_protection: &warpgate_core::login_protection::LoginProtectionService,
    client_ip: Option<IpAddr>,
    post_quantum_policy: &PostQuantumPolicy,
    http_authzen_active: bool,
) -> poem::Result<Option<SessionRotation>> {
    if http_authzen_active {
        warn!("HTTP ticket authentication denied before spending: HTTP AuthZEN is active");
        return Err(poem::Error::from_status(poem::http::StatusCode::FORBIDDEN));
    }

    let presented = Ticket::for_secret(db, &ticket_secret).await?;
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
    if let Some(authorization) = authorize_and_spend_ticket(
        db,
        login_protection,
        &ticket_secret,
        client_ip,
        crate::common::PROTOCOL_NAME,
        post_quantum_policy,
    )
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
            .call_with_authzen_active(req, true)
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
            .call_with_authzen_active(req, true)
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        assert!(!inner_called.load(Ordering::SeqCst));
        assert!(session.get_auth().is_none());
    }

    #[tokio::test]
    async fn one_use_ticket_is_not_spent_when_http_authzen_is_active() {
        use poem::http::StatusCode;
        use sea_orm::ActiveValue::Set;
        use sea_orm::{ActiveModelTrait, Database, EntityTrait};
        use time::OffsetDateTime;
        use warpgate_common::helpers::hash::hash_secret;
        use warpgate_core::login_protection::LoginProtectionService;
        use warpgate_db_entities as e;
        use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        let login_protection = LoginProtectionService::new(db.clone()).await.unwrap();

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

        // With HTTP AuthZEN active: fails closed (403), does NOT spend ticket, does NOT mutate session.
        let pq_policy = PostQuantumPolicy::default();
        let err = authenticate_ticket_request(
            &req,
            &session,
            false,
            Secret::new("one-use-ticket".into()),
            &db,
            &login_protection,
            None,
            &pq_policy,
            true,
        )
        .await
        .err()
        .expect("ticket must be rejected when HTTP AuthZEN is active");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
        assert!(session.get_auth().is_none());
        let row = e::Ticket::Entity::find_by_id(ticket_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.uses_left, Some(1), "one-use ticket must not be spent");

        // With HTTP AuthZEN inactive: the unspent ticket still works and is spent once.
        let session_for_ep = session.clone();
        let db_for_ep = db.clone();
        let login_protection = std::sync::Arc::new(login_protection);
        let rotated = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rotated_flag = rotated.clone();
        let ep = poem::EndpointExt::with(
            poem::endpoint::make(move |req: Request| {
                let session_for_ep = session_for_ep.clone();
                let db_for_ep = db_for_ep.clone();
                let login_protection = login_protection.clone();
                let pq_policy = pq_policy.clone();
                let rotated_flag = rotated_flag.clone();
                async move {
                    let rotation = authenticate_ticket_request(
                        &req,
                        &session_for_ep,
                        false,
                        Secret::new("one-use-ticket".into()),
                        &db_for_ep,
                        login_protection.as_ref(),
                        None,
                        &pq_policy,
                        false,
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
    }
}
