use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, EntityTrait};
use serde_json::json;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;
use warpgate_common::auth::{
    ApprovalKind, ApprovalScope, AuthState, AuthStateUserInfo, CredentialKind, CredentialPolicy,
    CredentialPolicyResponse,
};
use warpgate_common::{
    AuthorizationConfig, AuthorizationMode, AuthzenAuthScheme, AuthzenForwardClaim,
    AuthzenYamlConfig, GlobalParams, Protocol, Secret, Target, TargetHTTPOptions, TargetId,
    TargetOptions, Tls, User, UserId, UserSessionId, WarpgateConfig, WarpgateConfigStore,
};
use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
use warpgate_db_entities::{
    Parameters, SessionApprovalRequest, Target as TargetEntity, Ticket, User as UserEntity,
};
use warpgate_db_migrations::migrate_database;
use warpgate_sso::VerifiedOidcClaims;

use super::*;
use crate::approvals::{
    ApprovalDecision, record_decision, record_decision_with_oidc_claims, try_web_approval_bypass,
};
use crate::auth_state_store::AuthStateStore;
use crate::cluster::Cluster;
use crate::config_providers::{AuthorizedIdentity, DatabaseConfigProvider};
use crate::login_protection::LoginProtectionService;
use crate::rate_limiting::RateLimiterRegistry;
use crate::recordings::SessionRecordings;
use crate::state::State;

async fn migrated_db() -> DatabaseConnection {
    set_config_migration_values(ConfigMigrationValues::default());
    let db = Database::connect("sqlite::memory:").await.unwrap();
    migrate_database(&db).await.unwrap();
    db
}

async fn make_services(db: &DatabaseConnection, authorizer: Arc<TargetAuthorizer>) -> Services {
    let params = GlobalParams::new(PathBuf::from("/warpgate.yaml"), false).unwrap();
    let rate_limiter_registry = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
    let cluster = Arc::new(Cluster::new(db.clone(), 0).await.unwrap());
    let secret_backends = Arc::new(crate::SecretBackendRegistry::new(db.clone()));
    let post_quantum_policy = Arc::new(crate::CachedParameter::new(db.clone(), |_| {
        Box::pin(async { Ok(Default::default()) })
    }));
    Services {
        db: db.clone(),
        recordings: Arc::new(SessionRecordings::new(db.clone(), &params, cluster.node_id)),
        config: Arc::new(Mutex::new(WarpgateConfig {
            store: WarpgateConfigStore::default(),
        })),
        state: State::new(
            db,
            &rate_limiter_registry,
            cluster.node_id,
            post_quantum_policy.clone(),
        ),
        cluster,
        rate_limiter_registry,
        config_provider: Arc::new(DatabaseConfigProvider::without_policy(db).into()),
        authorizer,
        auth_state_store: Arc::new(Mutex::new(AuthStateStore::without_request_recording())),
        admin_token: Arc::new(None),
        login_protection: Arc::new(LoginProtectionService::new(db.clone()).await.unwrap()),
        global_params: Arc::new(params),
        listener_status: Default::default(),
        secret_backends,
        post_quantum_policy,
    }
}

async fn seed_user_and_http_target(db: &DatabaseConnection, name: &str) -> (User, Target) {
    let user_id = UserId(Uuid::new_v4());
    UserEntity::Entity::insert(UserEntity::ActiveModel {
        id: Set(user_id),
        username: Set("alice".into()),
        description: Set(String::new()),
        credential_policy: Set(serde_json::Value::Null),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        allowed_ip_ranges: Set(serde_json::Value::Null),
        provider: Set(None),
    })
    .exec(db)
    .await
    .unwrap();

    let target_id = TargetId(Uuid::new_v4());
    let options = TargetOptions::Http(TargetHTTPOptions {
        url: format!("http://{name}.internal"),
        tls: Tls::default(),
        headers: Default::default(),
        external_host: None,
    });
    TargetEntity::Entity::insert(TargetEntity::ActiveModel {
        id: Set(target_id),
        name: Set(name.to_owned()),
        description: Set(String::new()),
        kind: Set(TargetEntity::TargetKind::Http),
        options: Set(serde_json::to_value(&options).unwrap()),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        require_approval: Set(false),
        ticket_max_uses: Set(None),
        provider: Set(None),
    })
    .exec(db)
    .await
    .unwrap();

    let user = User {
        id: user_id,
        username: "alice".into(),
        description: String::new(),
        credential_policy: None,
        rate_limit_bytes_per_second: None,
        ldap_server_id: None,
        allowed_ip_ranges: None,
    };
    let target = Target {
        id: target_id,
        name: name.to_owned(),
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
    };
    (user, target)
}

async fn mock_pdp_server(
    responses: Vec<(u16, String)>,
) -> (String, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut seen = Vec::new();
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0; 1024];
                let read = stream.read(&mut chunk).await.unwrap();
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&chunk[..read]);
                let Some(header_end) = request.windows(4).position(|p| p == b"\r\n\r\n") else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|v| v.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if request.len() >= header_end + 4 + content_length {
                    break;
                }
            }
            let status_text = if status == 200 { "OK" } else { "Error" };
            let resp = format!(
                "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            seen.push(String::from_utf8_lossy(&request).into_owned());
        }
        seen
    });
    (format!("http://{addr}"), task)
}

fn external_config(base_url: &str, use_batch: bool, ttl_secs: u64) -> AuthorizationConfig {
    let mut headers = BTreeMap::new();
    headers.insert(
        "Openfga-Authorization-Model-Id".to_owned(),
        Secret::new("01HVTESTMODEL".to_owned()),
    );
    AuthorizationConfig {
        mode: AuthorizationMode::External,
        authzen: Some(AuthzenYamlConfig {
            evaluation_endpoint: format!("{base_url}/access/v1/evaluation"),
            resource_search_endpoint: (!use_batch)
                .then(|| format!("{base_url}/access/v1/search/resource")),
            evaluations_endpoint: use_batch.then(|| format!("{base_url}/access/v1/evaluations")),
            auth_scheme: AuthzenAuthScheme::Bearer,
            bearer_token: Some(Secret::new("pdp-secret-token".to_owned())),
            allow_insecure_http: true,
            action: "connect".to_owned(),
            resource_type: "target".to_owned(),
            native_approval_ttl_seconds: ttl_secs,
            headers,
            forward_claims: vec![AuthzenForwardClaim::Name("department".to_owned())],
        }),
    }
}

struct SequenceClaimsProvider {
    results: StdMutex<std::collections::VecDeque<Result<VerifiedOidcClaims, SubjectLookupError>>>,
}

impl SequenceClaimsProvider {
    fn constant(claims: VerifiedOidcClaims, times: usize) -> Arc<Self> {
        let mut queue = std::collections::VecDeque::new();
        for _ in 0..times {
            queue.push_back(Ok(claims.clone()));
        }
        Arc::new(Self {
            results: StdMutex::new(queue),
        })
    }

    fn from_sequence(items: Vec<Result<VerifiedOidcClaims, SubjectLookupError>>) -> Arc<Self> {
        Arc::new(Self {
            results: StdMutex::new(items.into()),
        })
    }
}

impl HttpOidcClaimsProvider for SequenceClaimsProvider {
    fn verified_claims(
        &self,
        _user_id: UserId,
        _session_id: UserSessionId,
    ) -> Result<VerifiedOidcClaims, SubjectLookupError> {
        self.results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(SubjectLookupError::Missing))
    }
}

fn valid_claims(sub: &str, expires_in_secs: i64) -> VerifiedOidcClaims {
    serde_json::from_value(json!({
        "issuer": "https://idp.example",
        "subject": sub,
        "groups": ["ops"],
        "extra_claims": {
            "department": "platform"
        },
        "expires_at": OffsetDateTime::now_utc().unix_timestamp() + expires_in_secs,
    }))
    .unwrap()
}

#[tokio::test]
async fn external_authorizer_evaluates_pdp_projects_forward_claims_and_rechecks_post_rtt() {
    let db = migrated_db().await;
    let (user, target) = seed_user_and_http_target(&db, "app-1").await;
    let (base_url, requests_task) = mock_pdp_server(vec![
        (200, r#"{"decision":true}"#.to_owned()),
        (200, r#"{"decision":true}"#.to_owned()),
    ])
    .await;

    let authorizer = TargetAuthorizer::from_config(Some(&external_config(&base_url, false, 600)))
        .expect("valid external config");
    let services = make_services(&db, Arc::new(authorizer)).await;

    let identity = AuthorizedIdentity::for_authenticated_session(
        AuthStateUserInfo {
            id: user.id,
            username: user.username.clone(),
        },
        Protocol::Http,
    );
    let session_id = UserSessionId(Uuid::new_v4());

    // 1. Consistent pre/post RTT claims -> allowed (even with zero local roles!)
    let proof_ok = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", 300), 2),
    };
    let auth = services
        .authorizer
        .authorize_target(
            &db,
            services.config_provider.as_ref(),
            &identity,
            target.clone(),
            &proof_ok,
        )
        .await
        .unwrap();
    assert!(auth.is_some(), "external PDP allow must mint authorization");

    // 2. Identity drifts during PDP RTT -> fail closed
    let proof_drift = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::from_sequence(vec![
            Ok(valid_claims("alice-sub", 300)),
            Ok(valid_claims("other-sub", 300)),
        ]),
    };
    let denied = services
        .authorizer
        .authorize_target(
            &db,
            services.config_provider.as_ref(),
            &identity,
            target,
            &proof_drift,
        )
        .await
        .unwrap();
    assert!(
        denied.is_none(),
        "mid-flight identity drift must fail closed"
    );

    let seen = requests_task.await.unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen[0].contains("openfga-authorization-model-id: 01HVTESTMODEL"));
    assert!(seen[0].contains("\"department\":\"platform\""));
}

#[tokio::test]
async fn external_mode_denies_all_ticket_paths_before_lookup_and_spend() {
    let db = migrated_db().await;
    let (user, target) = seed_user_and_http_target(&db, "app-ticket").await;

    let raw_secret = Secret::new("ticket-secret-value-123".to_owned());
    let ticket_id = Uuid::new_v4();
    Ticket::Entity::insert(Ticket::ActiveModel {
        id: Set(ticket_id),
        secret_hash: Set(warpgate_common::helpers::hash::hash_secret(
            raw_secret.expose_secret(),
        )),
        user_id: Set(user.id),
        target_id: Set(target.id),
        uses_left: Set(Some(3)),
        expiry: Set(None),
        created: Set(OffsetDateTime::now_utc()),
        description: Set(String::new()),
        origin: Set(Ticket::TicketOrigin::AdminIssued),
    })
    .exec(&db)
    .await
    .unwrap();

    let (base_url, _task) = mock_pdp_server(vec![]).await;
    let ext_authorizer = Arc::new(
        TargetAuthorizer::from_config(Some(&external_config(&base_url, false, 600))).unwrap(),
    );
    let ext_services = make_services(&db, ext_authorizer).await;

    // M1.1: validate_ticket & authorize_and_spend_ticket fail closed BEFORE spending
    assert!(
        ext_services
            .validate_ticket(&raw_secret, None, Protocol::Http)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        ext_services
            .authorize_and_spend_ticket(&raw_secret, None, Protocol::Http)
            .await
            .unwrap()
            .is_none()
    );

    // M1.2: Residual HTTP ticket cookie session fails closed in external mode
    assert!(
        ext_services
            .authorizer
            .authorize_ticket_session::<TargetHTTPOptions, _>(
                ext_services.config_provider.as_ref(),
                AuthStateUserInfo {
                    id: user.id,
                    username: user.username.clone(),
                },
                target.id,
                Some(ticket_id),
                Protocol::Http,
            )
            .await
            .unwrap()
            .is_none()
    );

    // Verify ticket uses_left was NEVER decremented in external mode!
    let ticket_row = Ticket::Entity::find_by_id(ticket_id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ticket_row.uses_left, Some(3));

    // Contrast: local mode permits ticket cookie session and ticket spending
    let local_services = make_services(&db, Arc::new(TargetAuthorizer::local())).await;
    assert!(
        local_services
            .authorizer
            .authorize_ticket_session::<TargetHTTPOptions, _>(
                local_services.config_provider.as_ref(),
                AuthStateUserInfo {
                    id: user.id,
                    username: user.username.clone(),
                },
                target.id,
                Some(ticket_id),
                Protocol::Http,
            )
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        local_services
            .authorize_and_spend_ticket(&raw_secret, None, Protocol::Http)
            .await
            .unwrap()
            .is_some()
    );
    let after_local = Ticket::Entity::find_by_id(ticket_id)
        .one(&db)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_local.uses_left, Some(2));
}

#[tokio::test]
async fn list_authorized_target_ids_supports_search_batch_and_error_contracts() {
    let db = migrated_db().await;
    let (user, t1) = seed_user_and_http_target(&db, "app-a").await;
    let t2_id = TargetId(Uuid::new_v4());
    let t2 = Target {
        id: t2_id,
        name: "app-b".into(),
        ..t1.clone()
    };
    let candidates = vec![t1.clone(), t2.clone()];
    let session_id = UserSessionId(Uuid::new_v4());

    // 1. ResourceSearch mode: intersects with live candidates, ignores unknown UUIDs
    let ghost_id = Uuid::new_v4();
    let search_body = json!({
        "results": [
            { "type": "target", "id": t1.id.0.to_string() },
            { "type": "target", "id": ghost_id.to_string() }
        ]
    })
    .to_string();
    let (base_url, search_task) = mock_pdp_server(vec![(200, search_body)]).await;
    let search_authz =
        TargetAuthorizer::from_config(Some(&external_config(&base_url, false, 600))).unwrap();
    let cp = DatabaseConfigProvider::without_policy(&db);

    let proof = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", 300), 2),
    };
    let ids = search_authz
        .list_authorized_target_ids(&db, &cp, user.id, &candidates, &proof)
        .await
        .unwrap();
    assert_eq!(ids, HashSet::from([t1.id]));
    let _ = search_task.await.unwrap();

    // 2. Expired claims -> ExpiredIdentity (401)
    let expired_proof = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", -10), 1),
    };
    assert!(matches!(
        search_authz
            .list_authorized_target_ids(&db, &cp, user.id, &candidates, &expired_proof)
            .await,
        Err(TargetListError::ExpiredIdentity)
    ));

    // 3. NativeTargetApproval cannot be used for target listing -> MissingIdentity (403)
    let native_target_proof = AuthorizationProofSource::NativeTargetApproval { session_id };
    assert!(matches!(
        search_authz
            .list_authorized_target_ids(&db, &cp, user.id, &candidates, &native_target_proof)
            .await,
        Err(TargetListError::MissingIdentity)
    ));

    // 4. BatchEvaluations mode (D6)
    let batch_body = json!({
        "evaluations": [
            { "decision": false },
            { "decision": true }
        ]
    })
    .to_string();
    let (batch_url, batch_task) = mock_pdp_server(vec![(200, batch_body)]).await;
    let batch_authz =
        TargetAuthorizer::from_config(Some(&external_config(&batch_url, true, 600))).unwrap();
    let batch_proof = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", 300), 2),
    };
    let batch_ids = batch_authz
        .list_authorized_target_ids(&db, &cp, user.id, &candidates, &batch_proof)
        .await
        .unwrap();
    assert_eq!(batch_ids, HashSet::from([t2.id]));
    let _ = batch_task.await.unwrap();
}

struct RequireWebApproval;

impl CredentialPolicy for RequireWebApproval {
    fn is_sufficient(
        &self,
        _protocol: Protocol,
        valid_credentials: &HashSet<CredentialKind>,
    ) -> CredentialPolicyResponse {
        if valid_credentials.contains(&CredentialKind::WebUserApproval) {
            CredentialPolicyResponse::Ok
        } else {
            CredentialPolicyResponse::Need([CredentialKind::WebUserApproval].into_iter().collect())
        }
    }
}

#[tokio::test]
async fn try_web_approval_bypass_enforces_fresh_user_oidc_proof_within_min_grace_and_ttl() {
    let db = migrated_db().await;
    let (user, _target) = seed_user_and_http_target(&db, "prod").await;

    // Set web_approval_grace_period (3600s) > native_approval_ttl (120s)
    let params = Parameters::Entity::get(&db).await.unwrap();
    Parameters::ActiveModel {
        web_approval_grace_period_seconds: Set(Some(3600)),
        ..params.into()
    }
    .update(&db)
    .await
    .unwrap();

    let (base_url, _task) = mock_pdp_server(vec![]).await;
    let ext_authorizer = Arc::new(
        TargetAuthorizer::from_config(Some(&external_config(&base_url, false, 120))).unwrap(),
    );
    let services = make_services(&db, ext_authorizer).await;

    let ip = Some("10.0.0.1".parse().unwrap());
    let new_state = || {
        let (tx, _rx) = tokio::sync::broadcast::channel(4);
        Arc::new(Mutex::new(AuthState::new(
            UserSessionId(Uuid::new_v4()),
            ip,
            AuthStateUserInfo {
                id: user.id,
                username: user.username.clone(),
            },
            Protocol::Ssh,
            "prod".into(),
            Box::new(RequireWebApproval),
            tx,
            None,
        )))
    };

    // 1. Admin approval row with OIDC columns MUST NOT satisfy has_fresh_native_oidc_proof (MEA-66 note #1)
    let admin_sess = UserSessionId(Uuid::new_v4());
    SessionApprovalRequest::upsert_request(
        &db,
        SessionApprovalRequest::NewRequest {
            session_id: admin_sess,
            target: "prod".into(),
            target_id: None,
            node_id: services.cluster.node_id,
            protocol: Protocol::Ssh.to_string(),
            username: user.username.clone(),
            user_id: user.id,
            remote_address: Some("10.0.0.1".into()),
            match_digest: None,
            started: OffsetDateTime::now_utc(),
            about: SessionApprovalRequest::RequestAsk::Admin { ticket_id: None },
        },
    )
    .await
    .unwrap();
    let oidc = valid_claims("alice-sub", 600);
    record_decision_with_oidc_claims(
        &db,
        admin_sess,
        ApprovalKind::Admin,
        "prod",
        ApprovalDecision::Approved(ApprovalScope::Target),
        SessionApprovalRequest::ApprovalActor {
            username: Some("admin".into()),
            user_id: user.id,
        },
        &oidc,
        user.id,
        &[],
    )
    .await
    .unwrap();
    SessionApprovalRequest::mark_consumed(
        &db,
        SessionApprovalRequest::Key::new(admin_sess, ApprovalKind::Admin, "prod"),
    )
    .await
    .unwrap();
    assert!(
        !services
            .authorizer
            .has_fresh_native_oidc_proof(
                &db,
                user.id,
                "prod",
                Protocol::Ssh,
                Duration::from_secs(120)
            )
            .await
            .unwrap(),
        "Admin approval row must never satisfy user OIDC proof"
    );

    // 2. Remembered User approval WITHOUT OIDC claims -> try_web_approval_bypass returns false in external mode
    let state1 = new_state();
    let digest = state1
        .lock()
        .await
        .web_approval_match_key()
        .unwrap()
        .identity()
        .digest();
    let local_approval_sess = UserSessionId(Uuid::new_v4());
    SessionApprovalRequest::upsert_request(
        &db,
        SessionApprovalRequest::NewRequest {
            session_id: local_approval_sess,
            target: "prod".into(),
            target_id: None,
            node_id: services.cluster.node_id,
            protocol: Protocol::Ssh.to_string(),
            username: user.username.clone(),
            user_id: user.id,
            remote_address: Some("10.0.0.1".into()),
            match_digest: Some(digest.clone()),
            started: OffsetDateTime::now_utc(),
            about: SessionApprovalRequest::RequestAsk::User {
                identification_string: "CODE1".into(),
            },
        },
    )
    .await
    .unwrap();
    record_decision(
        &db,
        local_approval_sess,
        ApprovalKind::User,
        "prod",
        ApprovalDecision::Approved(ApprovalScope::Target),
        SessionApprovalRequest::ApprovalActor {
            username: Some(user.username.clone()),
            user_id: user.id,
        },
    )
    .await
    .unwrap();
    SessionApprovalRequest::mark_consumed(
        &db,
        SessionApprovalRequest::Key::new(local_approval_sess, ApprovalKind::User, "prod"),
    )
    .await
    .unwrap();
    assert!(
        !try_web_approval_bypass(&db, &services.cluster, &services.authorizer, &state1)
            .await
            .unwrap(),
        "Remembered approval without OIDC claims must NOT bypass in external mode"
    );

    // 3. Remembered User approval WITH fresh unexpired OIDC claims -> bypass succeeds
    let oidc_sess = UserSessionId(Uuid::new_v4());
    SessionApprovalRequest::upsert_request(
        &db,
        SessionApprovalRequest::NewRequest {
            session_id: oidc_sess,
            target: "prod".into(),
            target_id: None,
            node_id: services.cluster.node_id,
            protocol: Protocol::Ssh.to_string(),
            username: user.username.clone(),
            user_id: user.id,
            remote_address: Some("10.0.0.1".into()),
            match_digest: Some(digest),
            started: OffsetDateTime::now_utc(),
            about: SessionApprovalRequest::RequestAsk::User {
                identification_string: "CODE2".into(),
            },
        },
    )
    .await
    .unwrap();
    record_decision_with_oidc_claims(
        &db,
        oidc_sess,
        ApprovalKind::User,
        "prod",
        ApprovalDecision::Approved(ApprovalScope::Target),
        SessionApprovalRequest::ApprovalActor {
            username: Some(user.username.clone()),
            user_id: user.id,
        },
        &oidc,
        user.id,
        &[],
    )
    .await
    .unwrap();
    SessionApprovalRequest::mark_consumed(
        &db,
        SessionApprovalRequest::Key::new(oidc_sess, ApprovalKind::User, "prod"),
    )
    .await
    .unwrap();

    let state2 = new_state();
    assert!(
        try_web_approval_bypass(&db, &services.cluster, &services.authorizer, &state2)
            .await
            .unwrap(),
        "Fresh consumed user OIDC proof within min(grace, ttl) should bypass"
    );

    // 4. Backdate consumed_at past native_approval_ttl (120s) while still inside grace (3600s) -> must NOT bypass!
    use sea_orm::sea_query::Expr;
    SessionApprovalRequest::Entity::update_many()
        .col_expr(
            SessionApprovalRequest::Column::ConsumedAt,
            Expr::value(OffsetDateTime::now_utc() - time::Duration::seconds(180)),
        )
        .filter(SessionApprovalRequest::Column::SessionId.eq(oidc_sess))
        .exec(&db)
        .await
        .unwrap();
    let state3 = new_state();
    assert!(
        !try_web_approval_bypass(&db, &services.cluster, &services.authorizer, &state3)
            .await
            .unwrap(),
        "Expired native_approval_ttl must disable bypass even when web_approval_grace_period is longer"
    );
}

#[tokio::test]
async fn revalidate_target_authorization_enforces_snapshot_equality_and_external_proof() {
    let db = migrated_db().await;
    let (user, target) = seed_user_and_http_target(&db, "reval-app").await;
    let (base_url, pdp_task) = mock_pdp_server(vec![
        (200, r#"{"decision":true}"#.to_owned()),
        (200, r#"{"decision":false}"#.to_owned()),
    ])
    .await;
    let ext_authz = Arc::new(
        TargetAuthorizer::from_config(Some(&external_config(&base_url, false, 600))).unwrap(),
    );
    let services = make_services(&db, ext_authz).await;
    let user_info = AuthStateUserInfo {
        id: user.id,
        username: user.username.clone(),
    };
    let session_id = UserSessionId(Uuid::new_v4());

    // Missing proof in external mode -> fail closed without calling PDP
    assert!(
        !services
            .authorizer
            .revalidate_target_authorization(
                &services,
                &user_info,
                &target,
                Protocol::Http,
                None,
                None,
            )
            .await
            .unwrap()
    );

    // Matching target + valid proof + PDP allow -> true
    let proof_allow = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", 300), 2),
    };
    assert!(
        services
            .authorizer
            .revalidate_target_authorization(
                &services,
                &user_info,
                &target,
                Protocol::Http,
                None,
                Some(&proof_allow),
            )
            .await
            .unwrap()
    );

    // PDP flips to deny -> false
    let proof_deny = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", 300), 2),
    };
    assert!(
        !services
            .authorizer
            .revalidate_target_authorization(
                &services,
                &user_info,
                &target,
                Protocol::Http,
                None,
                Some(&proof_deny),
            )
            .await
            .unwrap()
    );

    // Target snapshot mutated -> false (does not even contact PDP)
    let mut mutated = target.clone();
    mutated.name = "mutated-name".into();
    assert!(
        !services
            .authorizer
            .revalidate_target_authorization(
                &services,
                &user_info,
                &mutated,
                Protocol::Http,
                None,
                Some(&proof_allow),
            )
            .await
            .unwrap()
    );

    let seen = pdp_task.await.unwrap();
    assert_eq!(seen.len(), 2);
}

#[tokio::test]
async fn parallel_target_authorizers_run_independently_with_zero_global_state() {
    let db = migrated_db().await;
    let (user, target) = seed_user_and_http_target(&db, "parallel-app").await;

    let (allow_url, allow_task) =
        mock_pdp_server(vec![(200, r#"{"decision":true}"#.to_owned())]).await;
    let (deny_url, deny_task) =
        mock_pdp_server(vec![(200, r#"{"decision":false}"#.to_owned())]).await;

    let local = TargetAuthorizer::local();
    let ext_allow =
        TargetAuthorizer::from_config(Some(&external_config(&allow_url, false, 600))).unwrap();
    let ext_deny =
        TargetAuthorizer::from_config(Some(&external_config(&deny_url, false, 600))).unwrap();

    let cp = DatabaseConfigProvider::without_policy(&db);
    let identity = AuthorizedIdentity::for_authenticated_session(
        AuthStateUserInfo {
            id: user.id,
            username: user.username.clone(),
        },
        Protocol::Http,
    );
    let session_id = UserSessionId(Uuid::new_v4());
    let proof_a = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", 300), 2),
    };
    let proof_b = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", 300), 2),
    };

    let (res_local, res_allow, res_deny) = tokio::join!(
        local.authorize_target(&db, &cp, &identity, target.clone(), &proof_a),
        ext_allow.authorize_target(&db, &cp, &identity, target.clone(), &proof_a),
        ext_deny.authorize_target(&db, &cp, &identity, target.clone(), &proof_b),
    );
    assert!(res_local.unwrap().is_none(), "no local role -> denied");
    assert!(res_allow.unwrap().is_some(), "allow PDP -> allowed");
    assert!(res_deny.unwrap().is_none(), "deny PDP -> denied");

    assert_eq!(allow_task.await.unwrap().len(), 1);
    assert_eq!(deny_task.await.unwrap().len(), 1);
}

#[tokio::test]
async fn authorize_target_outcome_distinguishes_expired_oidc_from_deny_and_missing_proof() {
    let db = migrated_db().await;
    let (user, target) = seed_user_and_http_target(&db, "outcome-app").await;
    let (base_url, pdp_task) = mock_pdp_server(vec![
        (200, r#"{"decision":false}"#.to_owned()),
        (500, r#"{"error":"boom"}"#.to_owned()),
        (200, r#"{"decision":true}"#.to_owned()),
        (200, r#"{"decision":true}"#.to_owned()),
        (200, r#"{"decision":true}"#.to_owned()),
    ])
    .await;

    let authorizer = TargetAuthorizer::from_config(Some(&external_config(&base_url, false, 600)))
        .expect("valid external config");
    let cp = DatabaseConfigProvider::without_policy(&db);
    let identity = AuthorizedIdentity::for_authenticated_session(
        AuthStateUserInfo {
            id: user.id,
            username: user.username.clone(),
        },
        Protocol::Http,
    );
    let session_id = UserSessionId(Uuid::new_v4());

    // 1. Pre-PDP expired claims -> ExpiredIdentity (and authorize_target stays fail-closed None)
    let expired_proof = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", -10), 2),
    };
    assert!(matches!(
        authorizer
            .authorize_target_outcome(&db, &cp, &identity, target.clone(), &expired_proof)
            .await
            .unwrap(),
        TargetAuthorizationOutcome::ExpiredIdentity
    ));
    assert!(
        authorizer
            .authorize_target(&db, &cp, &identity, target.clone(), &expired_proof)
            .await
            .unwrap()
            .is_none()
    );

    // 2. Missing claims -> Denied (fail-closed, 0 PDP requests)
    let missing_proof = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::from_sequence(vec![Err(SubjectLookupError::Missing)]),
    };
    assert!(matches!(
        authorizer
            .authorize_target_outcome(&db, &cp, &identity, target.clone(), &missing_proof)
            .await
            .unwrap(),
        TargetAuthorizationOutcome::Denied
    ));

    // 3. PDP deny -> Denied
    let valid_proof_1 = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", 300), 2),
    };
    assert!(matches!(
        authorizer
            .authorize_target_outcome(&db, &cp, &identity, target.clone(), &valid_proof_1)
            .await
            .unwrap(),
        TargetAuthorizationOutcome::Denied
    ));

    // 4. PDP 500 error -> Denied
    let valid_proof_2 = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", 300), 2),
    };
    assert!(matches!(
        authorizer
            .authorize_target_outcome(&db, &cp, &identity, target.clone(), &valid_proof_2)
            .await
            .unwrap(),
        TargetAuthorizationOutcome::Denied
    ));

    // 5. Post-RTT expiry during PDP allow -> ExpiredIdentity
    let post_rtt_expired = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::from_sequence(vec![
            Ok(valid_claims("alice-sub", 300)),
            Err(SubjectLookupError::Expired),
        ]),
    };
    assert!(matches!(
        authorizer
            .authorize_target_outcome(&db, &cp, &identity, target.clone(), &post_rtt_expired)
            .await
            .unwrap(),
        TargetAuthorizationOutcome::ExpiredIdentity
    ));

    // 6. Post-RTT identity drift during PDP allow -> Denied (not ExpiredIdentity)
    let post_rtt_drift = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::from_sequence(vec![
            Ok(valid_claims("alice-sub", 300)),
            Ok(valid_claims("other-sub", 300)),
        ]),
    };
    assert!(matches!(
        authorizer
            .authorize_target_outcome(&db, &cp, &identity, target.clone(), &post_rtt_drift)
            .await
            .unwrap(),
        TargetAuthorizationOutcome::Denied
    ));

    // 7. Valid unexpired claims + PDP allow -> Authorized
    let valid_proof_3 = AuthorizationProofSource::HttpSession {
        session_id,
        claims: SequenceClaimsProvider::constant(valid_claims("alice-sub", 300), 2),
    };
    assert!(matches!(
        authorizer
            .authorize_target_outcome(&db, &cp, &identity, target, &valid_proof_3)
            .await
            .unwrap(),
        TargetAuthorizationOutcome::Authorized(_)
    ));

    // Exactly the 5 PDP-reaching scenarios hit the mock server (expired/missing did not).
    assert_eq!(pdp_task.await.unwrap().len(), 5);
}
