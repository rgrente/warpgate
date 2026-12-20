use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, Condition, DatabaseConnection, EntityTrait, JoinType, PaginatorTrait, QueryFilter,
    QuerySelect, RelationTrait,
};
use time::OffsetDateTime;
use tokio::sync::{Mutex, broadcast};
use tracing::warn;
use uuid::Uuid;
use warpgate_common::auth::{AuthState, CredentialKind};
use warpgate_common::helpers::net::PreAuth;
use warpgate_common::{
    GlobalParams, PostQuantumPolicy, PostQuantumService, Protocol, Secret, TargetId, UserId,
    UserSessionId, WarpgateConfig, WarpgateError,
};
use warpgate_db_entities::Parameters::MfaEnforcement;
use warpgate_db_entities::{
    OtpCredential, Parameters, SessionApprovalRequest, SsoCredential, TargetSession, Ticket,
    TicketRequest, UserSession, begin_write,
};
use warpgate_tls::{HandshakeFuture, TlsCryptoLevel};

use crate::auth_state_store::ApprovalRequestSink;
use crate::authorization::TargetAuthorizer;
use crate::cluster::{Cluster, ClusterNotification, REAP_INTERVAL};
use crate::config_providers::{TargetAuthorization, ValidatedTicket};
use crate::db::connect_to_db_and_migrate;
use crate::helpers::i64_seconds_to_duration;
use crate::login_protection::LoginProtectionService;
use crate::rate_limiting::RateLimiterRegistry;
use crate::recordings::SessionRecordings;
use crate::resources::AdmittedSessions;
use crate::{
    AuthStateStore, CachedParameter, ConfigProvider, ConfigProviderEnum, DatabaseConfigProvider,
    ListenerStatusRegistry, SecretBackendRegistry, SessionsFilter, State,
};

#[derive(Clone)]
pub struct Services {
    pub db: DatabaseConnection,
    pub recordings: Arc<SessionRecordings>,
    pub config: Arc<Mutex<WarpgateConfig>>,
    pub cluster: Arc<Cluster>,
    pub state: Arc<Mutex<State>>,
    pub config_provider: Arc<ConfigProviderEnum>,
    pub authorizer: Arc<TargetAuthorizer>,
    pub auth_state_store: Arc<Mutex<AuthStateStore>>,
    pub admin_token: Arc<Option<Secret<String>>>,
    pub rate_limiter_registry: Arc<Mutex<RateLimiterRegistry>>,
    pub login_protection: Arc<LoginProtectionService>,
    pub global_params: Arc<GlobalParams>,
    pub listener_status: ListenerStatusRegistry,
    pub secret_backends: Arc<SecretBackendRegistry>,
    pub(crate) post_quantum_policy: Arc<CachedParameter<PostQuantumPolicy>>,
}

/// How often a node picks up self approvals decided elsewhere. One query per
/// node, so the interval is set by how long a user should wait after clicking.
const APPROVAL_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Session changes arrive in bursts (a scan opening connections, a mass
/// close); everything within this window becomes one cluster notification.
const SESSION_CHANGE_COALESCE_WINDOW: Duration = Duration::from_millis(100);

const TICKET_EXPIRY_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

impl Services {
    pub async fn close_sessions(&self, scope: SessionsFilter) -> Result<(), WarpgateError> {
        scope.revoke(&self.db).await?;
        self.close_everywhere(&scope).await;
        Ok(())
    }

    /// Closes the live handles of already-ended sessions on every node.
    async fn close_everywhere(&self, scope: &SessionsFilter) {
        State::close_local_sessions(&self.state, scope).await;
        self.cluster.close_sessions_on_peers(scope).await;
    }

    /// Joins the cluster and starts the reaper.
    pub async fn start_cluster(&self) -> Result<(), WarpgateError> {
        self.cluster.start().await?;
        let services = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(REAP_INTERVAL);
            loop {
                interval.tick().await;
                match crate::cluster::reap(&services.db).await {
                    Ok(ids) if !ids.is_empty() => {
                        services
                            .close_everywhere(&SessionsFilter::Sessions { ids })
                            .await;
                    }
                    Ok(_) => {}
                    Err(error) => warn!(%error, "Node reaper failed"),
                }
            }
        });
        Ok(())
    }

    pub async fn close_admitted_sessions(
        &self,
        sessions: AdmittedSessions,
    ) -> Result<(), WarpgateError> {
        if sessions.0.is_empty() {
            return Ok(());
        }
        self.close_sessions(SessionsFilter::Sessions { ids: sessions.0 })
            .await
    }

    pub async fn delete_ticket_closing_sessions(
        &self,
        ticket_id: Uuid,
    ) -> Result<(), WarpgateError> {
        let admitted = TargetSession::open_user_sessions_admitted_by_tickets(
            &self.db,
            Ticket::Column::Id.eq(ticket_id),
        )
        .await?;

        let txn = begin_write(&self.db).await?;
        TicketRequest::Entity::delete_many()
            .filter(TicketRequest::Column::TicketId.eq(Some(ticket_id)))
            .exec(&txn)
            .await?;
        Ticket::Entity::delete_by_id(ticket_id).exec(&txn).await?;
        txn.commit().await?;

        self.close_admitted_sessions(AdmittedSessions(admitted))
            .await
    }

    pub async fn close_sessions_of_expired_tickets(&self) -> Result<(), WarpgateError> {
        let ids = TargetSession::open_user_sessions_admitted_by_tickets(
            &self.db,
            Ticket::Column::Expiry.lt(OffsetDateTime::now_utc()),
        )
        .await?;
        self.close_admitted_sessions(AdmittedSessions(ids)).await
    }

    /// Close sessions whose role-based access has ended: their user no longer
    /// holds an active role assignment (not expired, not revoked) that grants
    /// the target. Includes sessions admitted by tickets that require role
    /// access; other ticket sessions are left to the ticket sweep.
    pub async fn close_sessions_without_role_access(&self) -> Result<(), WarpgateError> {
        if self.authorizer.is_external() {
            return Ok(());
        }
        let open: Vec<(UserSessionId, TargetId, Option<UserId>)> = TargetSession::Entity::find()
            .join(
                JoinType::InnerJoin,
                TargetSession::Relation::UserSession.def(),
            )
            .join(JoinType::LeftJoin, TargetSession::Relation::Ticket.def())
            .filter(TargetSession::Column::Ended.is_null())
            .filter(
                Condition::any()
                    .add(TargetSession::Column::TicketId.is_null())
                    .add(Ticket::Column::Origin.eq(Ticket::TicketOrigin::RoleAccess)),
            )
            .select_only()
            .column(TargetSession::Column::UserSessionId)
            .column(TargetSession::Column::TargetId)
            .column(UserSession::Column::UserId)
            .into_tuple()
            .all(&self.db)
            .await?;
        let mut allowed: HashMap<UserId, HashSet<TargetId>> = HashMap::new();
        let mut lost: HashSet<UserSessionId> = HashSet::new();
        for (session, target, user) in open {
            // Sessions without a user (e.g. the admin token) are not role-admitted.
            let Some(user) = user else { continue };
            if lost.contains(&session) {
                continue;
            }
            let targets = match allowed.entry(user) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    entry.insert(self.config_provider.authorized_target_ids(user).await?)
                }
            };
            if !targets.contains(&target) {
                lost.insert(session);
            }
        }
        self.close_admitted_sessions(AdmittedSessions(lost.into_iter().collect()))
            .await?;

        // Proactively abandon pending admin approvals whose user no longer
        // holds local role access to the target (defense-in-depth alongside
        // post-approval revalidation).
        let pending = SessionApprovalRequest::pending_admin_requests(&self.db).await?;
        let mut abandoned_any = false;
        for row in pending {
            let Some(target_id) = row.target_id else {
                continue;
            };
            if let Some(ticket_id) = row.ticket_id {
                let is_role_access_ticket = Ticket::Entity::find_by_id(ticket_id)
                    .one(&self.db)
                    .await?
                    .is_some_and(|t| t.origin == Ticket::TicketOrigin::RoleAccess);
                if !is_role_access_ticket {
                    continue;
                }
            }
            let targets = match allowed.entry(row.user_id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(
                    self.config_provider
                        .authorized_target_ids(row.user_id)
                        .await?,
                ),
            };
            if !targets.contains(&target_id)
                && SessionApprovalRequest::abandon_pending_row(&self.db, &row).await?
            {
                abandoned_any = true;
            }
        }
        if abandoned_any {
            self.cluster
                .notify_global(ClusterNotification::SessionApprovalsChanged);
        }
        Ok(())
    }

    /// Abandon pending admin approvals and invalidate remembered
    /// `ApprovalScope::Target` admin approvals for a target whose configuration
    /// changed or which was deleted.
    pub async fn invalidate_target_approvals(
        &self,
        target_id: TargetId,
        target_name: Option<&str>,
    ) -> Result<(), WarpgateError> {
        let abandoned = SessionApprovalRequest::abandon_pending_admin_requests_for_target(
            &self.db,
            target_id,
            target_name,
        )
        .await?;
        let _ = SessionApprovalRequest::invalidate_remembered_admin_approvals_for_target(
            &self.db,
            target_id,
            target_name,
        )
        .await?;
        if abandoned > 0 {
            self.cluster
                .notify_global(ClusterNotification::SessionApprovalsChanged);
        }
        Ok(())
    }

    /// Close every open session targeting `target_id` across the cluster so
    /// live target-policy edits take effect immediately, and abandon any
    /// pending admin approvals for that target.
    pub async fn close_sessions_for_target(
        &self,
        target_id: TargetId,
    ) -> Result<(), WarpgateError> {
        let ids: Vec<UserSessionId> = TargetSession::Entity::find()
            .filter(TargetSession::Column::TargetId.eq(target_id))
            .filter(TargetSession::Column::Ended.is_null())
            .select_only()
            .column(TargetSession::Column::UserSessionId)
            .distinct()
            .into_tuple()
            .all(&self.db)
            .await?;
        self.invalidate_target_approvals(target_id, None).await?;
        self.close_admitted_sessions(AdmittedSessions(ids)).await
    }

    pub async fn new(
        config: WarpgateConfig,
        admin_token: Option<String>,
        params: GlobalParams,
    ) -> Result<Self> {
        let authorizer = Arc::new(TargetAuthorizer::from_config(
            config.store.authorization.as_ref(),
        )?);
        let db = connect_to_db_and_migrate(&config, &params).await?;
        let cluster = Arc::new(Cluster::new(db.clone(), config.store.http.listen.port()).await?);
        let recordings = Arc::new(SessionRecordings::new(db.clone(), &params, cluster.node_id));

        let config = Arc::new(Mutex::new(config));

        let post_quantum_policy = Arc::new(CachedParameter::new(db.clone(), |db| {
            Box::pin(Parameters::Entity::post_quantum_policy(db))
        }));
        let config_provider =
            Arc::new(DatabaseConfigProvider::new(&db, post_quantum_policy.clone()).into());

        let login_protection = Arc::new(LoginProtectionService::new(db.clone()).await?);

        let auth_state_store = Arc::new(Mutex::new(AuthStateStore::new(ApprovalRequestSink {
            db: db.clone(),
            cluster: cluster.clone(),
            authorizer: authorizer.clone(),
        })));

        tokio::spawn({
            let auth_state_store = auth_state_store.clone();
            let db = db.clone();
            async move {
                loop {
                    auth_state_store.lock().await.vacuum();
                    // Approval requests are normally deleted by their resolver
                    // or their waiter; rows whose owning node died are aged out
                    // here.
                    if let Err(error) = crate::approvals::reap_stale(&db).await {
                        warn!("Failed to reap stale session approval requests: {error}");
                    }
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            }
        });

        let rate_limiter_registry = RateLimiterRegistry::new(db.clone());
        rate_limiter_registry.refresh().await?;
        let rate_limiter_registry = Arc::new(Mutex::new(rate_limiter_registry));

        // Opt-in usage analytics reporter. Always spawned; it re-reads consent
        // from the DB on every run and reports nothing unless enabled.
        crate::analytics::start(db.clone());

        // Background cleanup task — always started; cleanup_expired() skips
        // work (and logs its own summary) when there is something to do, and
        // re-reads the enabled flag from the DB on each run.
        {
            let login_protection = login_protection.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(3600));
                loop {
                    interval.tick().await;
                    if let Err(e) = login_protection.cleanup_expired().await {
                        warn!("Login protection cleanup failed: {e}");
                    }
                }
            });
        }

        let secret_backends = Arc::new(SecretBackendRegistry::new(db.clone()));

        let services = Self {
            db: db.clone(),
            recordings,
            config: config.clone(),
            state: State::new(
                &db,
                &rate_limiter_registry,
                cluster.node_id,
                post_quantum_policy.clone(),
            ),
            cluster,
            rate_limiter_registry,
            config_provider,
            authorizer,
            auth_state_store,
            admin_token: Arc::new(admin_token.map(Secret::new)),
            login_protection,
            global_params: Arc::new(params),
            listener_status: Arc::default(),
            secret_backends,
            post_quantum_policy,
        };

        {
            let mut rx = services.state.lock().await.subscribe();
            let cluster = services.cluster.clone();
            tokio::spawn(async move {
                // A missed burst still means "changed" - one notification covers it
                while let Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) = rx.recv().await {
                    tokio::time::sleep(SESSION_CHANGE_COALESCE_WINDOW).await;
                    while !matches!(
                        rx.try_recv(),
                        Err(broadcast::error::TryRecvError::Empty
                            | broadcast::error::TryRecvError::Closed)
                    ) {}
                    cluster.notify_global(ClusterNotification::SessionsChanged);
                }
            });
        }

        {
            let services = services.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(TICKET_EXPIRY_SWEEP_INTERVAL);
                loop {
                    interval.tick().await;
                    if let Err(error) = services.close_sessions_of_expired_tickets().await {
                        warn!("Failed to close sessions of expired tickets: {error}");
                    }
                    if let Err(error) = services.close_sessions_without_role_access().await {
                        warn!("Failed to close sessions without role access: {error}");
                    }
                }
            });
        }

        // Asynchronously detect user approvals received by other nodes
        // and apply them to our AuthStates
        {
            let services = services.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(APPROVAL_SWEEP_INTERVAL);
                loop {
                    interval.tick().await;
                    if let Err(error) = services.apply_decided_user_approvals().await {
                        warn!("Failed to apply resolved session approvals: {error}");
                    }
                }
            });
        }

        Ok(services)
    }

    /// The policy in force on this node. It is re-read from the database
    /// every few seconds, which applies a change on every node without a
    /// restart
    pub async fn post_quantum_policy(&self) -> Result<PostQuantumPolicy, WarpgateError> {
        self.post_quantum_policy.get().await
    }

    pub async fn service_crypto_level(
        &self,
        service: PostQuantumService,
    ) -> Result<TlsCryptoLevel, WarpgateError> {
        Ok(self.post_quantum_policy().await?.service_level(service))
    }

    /// A predicate for `protocol`'s listener. It is true while clients
    /// without a post-quantum key exchange must be refused, and an error
    /// while the policy is unknown. The listener evaluates it per connection
    pub fn post_quantum_required_for_clients(
        &self,
        protocol: Protocol,
    ) -> impl Fn() -> HandshakeFuture<bool> + Send + Sync + 'static {
        let policy = self.post_quantum_policy.clone();
        move || {
            let policy = policy.clone();
            Box::pin(async move {
                let policy = policy.get().await.map_err(std::io::Error::other)?;
                Ok(policy.clients.contains(protocol))
            })
        }
    }

    pub async fn admin_approval_timeout(&self) -> Result<Duration, WarpgateError> {
        crate::approvals::admin_approval_timeout(&self.db).await
    }

    pub async fn admin_approval_grace_period(&self) -> Result<Option<Duration>, WarpgateError> {
        Ok(Parameters::Entity::get(&self.db)
            .await?
            .admin_approval_grace_period_seconds
            .and_then(i64_seconds_to_duration))
    }

    /// Resolves the user/policy (without the store lock) and inserts a new
    /// [`AuthState`] under a brief store lock. This is the only sanctioned way
    /// to create an auth state, so the "no DB I/O while holding the store lock"
    /// invariant is enforced structurally rather than by convention.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_auth_state(
        &self,
        session_id: &UserSessionId,
        username: &str,
        protocol: Protocol,
        target_name: &str,
        supported_credential_types: &[CredentialKind],
        remote_ip: Option<IpAddr>,
        rate_limit_credential_type: Option<&str>,
    ) -> Result<Arc<Mutex<AuthState>>, WarpgateError> {
        let (user, policy) = AuthStateStore::resolve_user_and_policy(
            &self.config_provider,
            &self.login_protection,
            username,
            protocol,
            supported_credential_types,
            remote_ip,
            rate_limit_credential_type,
        )
        .await?;

        // Link user session to this node which is gonna hold the auth state
        UserSession::Entity::update_many()
            .col_expr(
                UserSession::Column::AuthStateNodeId,
                Expr::value(self.cluster.node_id),
            )
            .filter(UserSession::Column::Id.eq(*session_id))
            .exec(&self.db)
            .await?;

        let pre_auth = self.pre_auth(session_id).await;

        Ok(self.auth_state_store.lock().await.create(
            session_id,
            &user,
            protocol,
            target_name,
            policy,
            remote_ip,
            pre_auth,
        ))
    }

    /// The unauthenticated phase of a local connection-bound session
    pub(crate) async fn pre_auth(&self, session_id: &UserSessionId) -> Option<PreAuth> {
        let session = self
            .state
            .lock()
            .await
            .user_sessions
            .get(session_id)
            .cloned()?;
        session.lock().await.pre_auth().cloned()
    }

    async fn user_has_sso_credential(&self, user_id: UserId) -> Result<bool, WarpgateError> {
        Ok(SsoCredential::Entity::find()
            .filter(SsoCredential::Column::UserId.eq(user_id))
            .count(&self.db)
            .await?
            > 0)
    }

    async fn user_has_otp_credential(&self, user_id: UserId) -> Result<bool, WarpgateError> {
        Ok(OtpCredential::Entity::find()
            .filter(OtpCredential::Column::UserId.eq(user_id))
            .count(&self.db)
            .await?
            > 0)
    }

    /// User's SSO credential can override MFA enforcement if configured
    pub async fn effective_mfa_enforcement(
        &self,
        parameters: &Parameters::Model,
        user_id: UserId,
    ) -> Result<MfaEnforcement, WarpgateError> {
        let has_sso = self.user_has_sso_credential(user_id).await?;
        Ok(parameters.effective_mfa_enforcement_for_user(has_sso))
    }

    pub async fn mfa_required_factor(
        &self,
        parameters: &Parameters::Model,
        user_id: UserId,
        protocol: Protocol,
    ) -> Result<Option<CredentialKind>, WarpgateError> {
        if parameters.mfa_enforcement == MfaEnforcement::Off {
            // quick exit without querying for creds
            return Ok(None);
        }
        let has_sso = self.user_has_sso_credential(user_id).await?;
        let has_totp = self.user_has_otp_credential(user_id).await?;
        Ok(parameters.mfa_required_factor(protocol, has_sso, has_totp))
    }

    pub async fn mfa_setup_required(
        &self,
        parameters: &Parameters::Model,
        user_id: UserId,
    ) -> Result<bool, WarpgateError> {
        if self.effective_mfa_enforcement(parameters, user_id).await? == MfaEnforcement::Off {
            return Ok(false);
        }
        Ok(!self.user_has_otp_credential(user_id).await?)
    }

    /// Configured web-approval caching window, or `None` if caching is disabled.
    pub async fn web_approval_grace_period(&self) -> Result<Option<Duration>, WarpgateError> {
        crate::approvals::web_approval_grace_period(&self.db).await
    }

    /// If a matching web approval is still within the grace period, satisfies the
    /// pending `WebUserApproval` requirement and logs an audit event.
    pub async fn try_web_approval_bypass(
        &self,
        state_arc: &Arc<Mutex<AuthState>>,
    ) -> Result<bool, WarpgateError> {
        crate::approvals::try_web_approval_bypass(
            &self.db,
            &self.cluster,
            &self.authorizer,
            state_arc,
        )
        .await
    }

    /// Validate a ticket credential without spending a use (`M1.1`, `D2`).
    ///
    /// Fails closed immediately before any database lookup when
    /// `authorization.mode: external` is active.
    pub async fn validate_ticket(
        &self,
        secret: &Secret<String>,
        remote_ip: Option<IpAddr>,
        protocol: Protocol,
    ) -> Result<Option<ValidatedTicket>, WarpgateError> {
        if !self.authorizer.allows_ticket_access() {
            warn!(
                %protocol,
                "Ticket rejected before lookup: tickets are disabled in external authorization mode"
            );
            return Ok(None);
        }
        let policy = self.post_quantum_policy().await?;
        crate::config_providers::validate_ticket(
            &self.db,
            &self.login_protection,
            secret,
            remote_ip,
            protocol,
            &policy,
        )
        .await
    }

    /// Validate and spend one use of a ticket credential (`M1.1`, `D2`).
    ///
    /// Fails closed immediately before any database lookup or use-count
    /// decrement when `authorization.mode: external` is active.
    pub async fn authorize_and_spend_ticket(
        &self,
        secret: &Secret<String>,
        remote_ip: Option<IpAddr>,
        protocol: Protocol,
    ) -> Result<Option<TargetAuthorization>, WarpgateError> {
        if !self.authorizer.allows_ticket_access() {
            warn!(
                %protocol,
                "Ticket rejected before spending: tickets are disabled in external authorization mode"
            );
            return Ok(None);
        }
        let policy = self.post_quantum_policy().await?;
        crate::config_providers::authorize_and_spend_ticket(
            &self.db,
            &self.login_protection,
            secret,
            remote_ip,
            protocol,
            &policy,
        )
        .await
    }
}

#[cfg(all(test, feature = "sqlite"))]
pub(crate) mod tests {
    use std::path::PathBuf;

    use sea_orm::{Database, Set};
    use warpgate_common::{NodeId, TargetSessionId, WarpgateConfigStore};
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_migrations::migrate_database;

    use super::*;

    pub(crate) async fn test_services(db: &DatabaseConnection) -> Services {
        let params = GlobalParams::new(PathBuf::from("/warpgate.yaml"), false).unwrap();
        let rate_limiter_registry = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
        let cluster = Arc::new(Cluster::new(db.clone(), 0).await.unwrap());
        let secret_backends = Arc::new(SecretBackendRegistry::new(db.clone()));
        let post_quantum_policy = Arc::new(CachedParameter::new(db.clone(), |_| {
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
            auth_state_store: Arc::new(Mutex::new(AuthStateStore::without_request_recording())),
            admin_token: Arc::new(None),
            login_protection: Arc::new(LoginProtectionService::new(db.clone()).await.unwrap()),
            global_params: Arc::new(params),
            listener_status: Default::default(),
            secret_backends,
            post_quantum_policy,
            authorizer: Arc::new(TargetAuthorizer::local()),
        }
    }

    pub(crate) async fn insert_open_target_session(
        db: &DatabaseConnection,
        target_id: TargetId,
        node_id: NodeId,
        protocol: Protocol,
    ) -> (UserSessionId, TargetSessionId) {
        let user_session_id = UserSessionId(Uuid::new_v4());
        UserSession::Entity::insert(UserSession::ActiveModel {
            id: Set(user_session_id),
            username: Set(Some("alice".into())),
            user_id: Set(Some(UserId(Uuid::new_v4()))),
            remote_address: Set("127.0.0.1:12345".into()),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            protocol: Set(protocol.to_string()),
            node_id: Set(Some(node_id)),
            auth_state_node_id: Set(None),
        })
        .exec_without_returning(db)
        .await
        .unwrap();

        let target_session_id = TargetSessionId(Uuid::new_v4());
        TargetSession::Entity::insert(TargetSession::ActiveModel {
            id: Set(target_session_id),
            user_session_id: Set(user_session_id),
            target_snapshot: Set(r#"{"name":"target"}"#.into()),
            target_id: Set(target_id),
            started: Set(OffsetDateTime::now_utc()),
            ended: Set(None),
            ticket_id: Set(None),
            node_id: Set(Some(node_id)),
        })
        .exec_without_returning(db)
        .await
        .unwrap();

        (user_session_id, target_session_id)
    }

    #[tokio::test]
    async fn close_sessions_for_target_ends_only_matching_target_sessions() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let services = test_services(&db).await;
        let node_id = services.cluster.node_id;
        let target_a = TargetId(Uuid::new_v4());
        let target_b = TargetId(Uuid::new_v4());

        let (_, ts_a1) =
            insert_open_target_session(&db, target_a, node_id, Protocol::RemoteBrowser).await;
        let (_, ts_a2) =
            insert_open_target_session(&db, target_a, node_id, Protocol::RemoteBrowser).await;
        let (_, ts_b) =
            insert_open_target_session(&db, target_b, node_id, Protocol::RemoteBrowser).await;

        services.close_sessions_for_target(target_a).await.unwrap();

        let row_a1 = TargetSession::Entity::find_by_id(ts_a1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let row_a2 = TargetSession::Entity::find_by_id(ts_a2)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let row_b = TargetSession::Entity::find_by_id(ts_b)
            .one(&db)
            .await
            .unwrap()
            .unwrap();

        assert!(
            row_a1.ended.is_some(),
            "first open session for target_a should be ended"
        );
        assert!(
            row_a2.ended.is_some(),
            "second open session for target_a should be ended"
        );
        assert!(
            row_b.ended.is_none(),
            "open session for another target should remain open"
        );
    }
}
