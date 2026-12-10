use std::time::Duration;

use sea_orm::DatabaseConnection;
use tracing::warn;
use url::Url;
use warpgate_common::authzen::{
    AuthorizationDecisionService, AuthzenClient, AuthzenDecisionRequest,
    AuthzenTargetVocabulary, AuthzenTimeouts,
};
use warpgate_common::{Protocol, TargetId, UserId, UserSessionId};

use super::fresh_protocol_authzen_subject;

const ENDPOINT_ENV: &str = "WARPGATE_AUTHZEN_ENDPOINT";
const BEARER_ENV: &str = "WARPGATE_AUTHZEN_BEARER_TOKEN";
const MODEL_HEADER_ENV: &str = "WARPGATE_AUTHZEN_MODEL_ID_HEADER";
const MODEL_ID_ENV: &str = "WARPGATE_AUTHZEN_MODEL_ID";
const ALLOW_INSECURE_HTTP_ENV: &str = "WARPGATE_AUTHZEN_ALLOW_INSECURE_HTTP";
const REQUIRED_ENV: &str = "WARPGATE_AUTHZEN_REQUIRED";
const ACTION_ENV: &str = "WARPGATE_AUTHZEN_ACTION";
const RESOURCE_TYPE_ENV: &str = "WARPGATE_AUTHZEN_RESOURCE_TYPE";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolAuthzenOutcome {
    Disabled,
    Allowed,
    Denied,
}

#[derive(Debug, thiserror::Error)]
enum ConfigError {
    #[error("incomplete AuthZEN configuration")]
    Incomplete,
    #[error("invalid AuthZEN endpoint")]
    InvalidEndpoint,
    #[error("invalid AuthZEN client configuration")]
    InvalidClient,
    #[error("invalid AuthZEN insecure-HTTP opt-in")]
    InvalidInsecureHttpOptIn,
    #[error("invalid AuthZEN required-mode value")]
    InvalidRequired,
    #[error("invalid AuthZEN environment value")]
    InvalidEnvironment,
    #[error("invalid AuthZEN vocabulary")]
    InvalidVocabulary,
}

struct Config {
    endpoint: Url,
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
            ACTION_ENV,
            RESOURCE_TYPE_ENV,
        ];
        let mut values = std::collections::HashMap::new();
        for name in names {
            if let Some(raw) = get(name) {
                let value = raw.into_string().map_err(|_| ConfigError::InvalidEnvironment)?;
                values.insert(name, value);
            }
        }
        Self::parse(|name| values.get(name).cloned())
    }

    fn parse(mut get: impl FnMut(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        let endpoint = get(ENDPOINT_ENV);
        let bearer = get(BEARER_ENV);
        let model_header = get(MODEL_HEADER_ENV);
        let model_id = get(MODEL_ID_ENV);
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
            && action.is_none()
            && resource_type.is_none()
            && !required
            && !allow_insecure_http
        {
            return Ok(None);
        }

        let Some(endpoint) = endpoint else {
            return Err(ConfigError::Incomplete);
        };
        let Some(bearer) = bearer else {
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
        let permitted_scheme =
            endpoint.scheme() == "https" || (allow_insecure_http && endpoint.scheme() == "http");
        if !permitted_scheme
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(ConfigError::InvalidEndpoint);
        }
        let vocabulary = AuthzenTargetVocabulary::new(
            action.unwrap_or_else(|| "connect".to_owned()),
            resource_type.unwrap_or_else(|| "target".to_owned()),
        )
        .map_err(|_| ConfigError::InvalidVocabulary)?;
        Ok(Some(Self {
            endpoint,
            bearer,
            model,
            vocabulary,
        }))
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

/// Returns `true` when shared protocol AuthZEN (`WARPGATE_AUTHZEN_*`) is
/// enabled, required, or misconfigured (fail-closed).
pub fn protocol_authzen_active() -> bool {
    !matches!(Config::from_env(), Ok(None))
}

/// Evaluates target admission for native protocols (`Rdp`, `Vnc`, `MySql`,
/// `Postgres`, `Kubernetes`) using the fresh, consumed, target-bound web-approval
/// OIDC projection and the shared `WARPGATE_AUTHZEN_*` PDP configuration.
pub async fn evaluate_protocol_authzen(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    target_name: &str,
    target_id: TargetId,
    protocol: Protocol,
    user_id: UserId,
) -> ProtocolAuthzenOutcome {
    let config = match Config::from_env() {
        Ok(None) => return ProtocolAuthzenOutcome::Disabled,
        Ok(Some(config)) => config,
        Err(error) => {
            warn!(%error, %protocol, target = %target_name, "AuthZEN configuration error; failing closed");
            return ProtocolAuthzenOutcome::Denied;
        }
    };
    let client = match config.client() {
        Ok(client) => client,
        Err(error) => {
            warn!(%error, %protocol, target = %target_name, "AuthZEN client error; failing closed");
            return ProtocolAuthzenOutcome::Denied;
        }
    };
    match evaluate_with_service(
        db,
        session_id,
        target_name,
        target_id,
        protocol,
        user_id,
        &client,
        config.vocabulary,
    )
    .await
    {
        Ok(true) => ProtocolAuthzenOutcome::Allowed,
        Ok(false) => ProtocolAuthzenOutcome::Denied,
        Err(error) => {
            warn!(%error, %protocol, target = %target_name, "AuthZEN evaluation failed; failing closed");
            ProtocolAuthzenOutcome::Denied
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_with_service<S: AuthorizationDecisionService>(
    db: &DatabaseConnection,
    session_id: UserSessionId,
    target_name: &str,
    target_id: TargetId,
    protocol: Protocol,
    user_id: UserId,
    service: &S,
    vocabulary: AuthzenTargetVocabulary,
) -> Result<bool, String> {
    let Some(subject) =
        fresh_protocol_authzen_subject(db, session_id, target_name, protocol, user_id)
            .await
            .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };

    let allowed = service
        .evaluate(&AuthzenDecisionRequest::target_with_vocabulary(
            subject.clone(),
            target_id.0,
            protocol,
            vocabulary,
        ))
        .await
        .map_err(|_| "policy evaluation failed".to_owned())?;
    if !allowed {
        return Ok(false);
    }

    let fresh = fresh_protocol_authzen_subject(db, session_id, target_name, protocol, user_id)
        .await
        .map_err(|e| e.to_string())?;
    Ok(fresh.is_some_and(|current| current == subject))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use sea_orm::{Database, EntityTrait, Set};
    use time::OffsetDateTime;
    use uuid::Uuid;
    use warpgate_common::auth::ApprovalKind;
    use warpgate_common::authzen::AuthzenClientError;
    use warpgate_db_entities::SessionApprovalRequest;

    use super::*;

    struct MockPdp {
        result: Result<bool, AuthzenClientError>,
        seen: Mutex<Vec<AuthzenDecisionRequest>>,
    }

    #[async_trait::async_trait]
    impl AuthorizationDecisionService for MockPdp {
        type Error = AuthzenClientError;

        async fn evaluate(
            &self,
            request: &AuthzenDecisionRequest,
        ) -> Result<bool, AuthzenClientError> {
            self.seen.lock().unwrap().push(request.clone());
            match &self.result {
                Ok(v) => Ok(*v),
                Err(_) => Err(AuthzenClientError::Timeout),
            }
        }
    }

    async fn setup_db() -> DatabaseConnection {
        warpgate_db_entities::Parameters::set_config_migration_values(
            warpgate_db_entities::Parameters::ConfigMigrationValues::default(),
        );
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        db
    }

    async fn insert_consumed_approval(
        db: &DatabaseConnection,
        session_id: UserSessionId,
        user_id: UserId,
        target: &str,
        protocol: Protocol,
    ) {
        let now = OffsetDateTime::now_utc();
        SessionApprovalRequest::Entity::insert(SessionApprovalRequest::ActiveModel {
            session_id: Set(session_id),
            node_id: Set(warpgate_common::NodeId(Uuid::new_v4())),
            kind: Set(ApprovalKind::User),
            target: Set(target.to_owned()),
            user_id: Set(user_id),
            username: Set("alice".into()),
            protocol: Set(protocol.to_string()),
            ticket_id: Set(None),
            status: Set(SessionApprovalRequest::ApprovalRequestStatus::Approved),
            started: Set(now),
            resolved_at: Set(Some(now)),
            consumed_at: Set(Some(now)),
            oidc_issuer: Set(Some("https://idp.example".into())),
            oidc_subject: Set(Some("sub-1".into())),
            oidc_groups: Set(Some(serde_json::json!(["ops"]))),
            oidc_expires_at: Set(Some(now + Duration::from_secs(300))),
            ..Default::default()
        })
        .exec(db)
        .await
        .unwrap();
    }

    #[test]
    fn config_parsing_fails_closed_on_incomplete_or_malformed() {
        assert!(Config::parse(|_| None).unwrap().is_none());
        let req_only = HashMap::from([(REQUIRED_ENV, "true".to_owned())]);
        assert!(Config::parse(|k| req_only.get(k).cloned()).is_err());

        let valid = HashMap::from([
            (ENDPOINT_ENV, "https://pdp.example/access/v1/evaluation".to_owned()),
            (BEARER_ENV, "secret".to_owned()),
        ]);
        assert!(Config::parse(|k| valid.get(k).cloned()).unwrap().is_some());
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn evaluates_rdp_postgres_and_kubernetes_with_fresh_approval() {
        let db = setup_db().await;
        let session_id = UserSessionId(Uuid::new_v4());
        let user_id = UserId(Uuid::new_v4());
        let target_id = TargetId(Uuid::new_v4());
        let vocab = AuthzenTargetVocabulary::new("connect", "target").unwrap();

        for protocol in [Protocol::Rdp, Protocol::Postgres, Protocol::Kubernetes] {
            let target_name = format!("target-{protocol}");
            insert_consumed_approval(&db, session_id, user_id, &target_name, protocol).await;

            let allow_pdp = MockPdp {
                result: Ok(true),
                seen: Mutex::new(Vec::new()),
            };
            assert!(
                evaluate_with_service(
                    &db,
                    session_id,
                    &target_name,
                    target_id,
                    protocol,
                    user_id,
                    &allow_pdp,
                    vocab.clone(),
                )
                .await
                .unwrap()
            );
            assert_eq!(allow_pdp.seen.lock().unwrap().len(), 1);

            let deny_pdp = MockPdp {
                result: Ok(false),
                seen: Mutex::new(Vec::new()),
            };
            assert!(
                !evaluate_with_service(
                    &db,
                    session_id,
                    &target_name,
                    target_id,
                    protocol,
                    user_id,
                    &deny_pdp,
                    vocab.clone(),
                )
                .await
                .unwrap()
            );

            let err_pdp = MockPdp {
                result: Err(AuthzenClientError::Timeout),
                seen: Mutex::new(Vec::new()),
            };
            assert!(
                evaluate_with_service(
                    &db,
                    session_id,
                    &target_name,
                    target_id,
                    protocol,
                    user_id,
                    &err_pdp,
                    vocab.clone(),
                )
                .await
                .is_err()
            );
        }

        // Wrong protocol or missing approval must fail closed without calling PDP.
        let uncalled = MockPdp {
            result: Ok(true),
            seen: Mutex::new(Vec::new()),
        };
        assert!(
            !evaluate_with_service(
                &db,
                session_id,
                "target-rdp",
                target_id,
                Protocol::Vnc,
                user_id,
                &uncalled,
                vocab,
            )
            .await
            .unwrap()
        );
        assert!(uncalled.seen.lock().unwrap().is_empty());
    }
}
