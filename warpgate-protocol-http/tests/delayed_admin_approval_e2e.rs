#![recursion_limit = "256"]

//! End-to-end security test matrix for delayed admin-approval mutations & L17
//! premature session registration (`stack-kubernetes-integration` L8 / L9 / L17,
//! scenarios DA-01..DA-12 and DA-14; DA-13 is verified in `warpgate-desktop-auth`
//! and `warpgate-core`).
//!
//! Every test runs against a real `HTTPProtocolServer`, a fresh SQLite DB, a
//! real `BrokerService` + `MockGuestRuntime`, a programmable HTTP AuthZEN mock
//! PDP, and an in-process tracing audit capture layer.

#[tokio::test(flavor = "current_thread")]
async fn da_02_removed_hybrid_mode_fails_closed_at_startup() {
    // `mode: hybrid` was removed in the binary `local` / `external` refactoring;
    // deserializing a YAML config with `mode: hybrid` must fail closed at startup.
    let parsed: Result<warpgate_common::AuthorizationConfig, _> =
        serde_json::from_value(serde_json::json!({
            "mode": "hybrid",
            "authzen": {
                "evaluation_endpoint": "http://127.0.0.1:8080/access/v1/evaluation",
                "resource_search_endpoint": "http://127.0.0.1:8080/access/v1/search/resource",
                "bearer_token": "secret",
                "allow_insecure_http": true
            }
        }));
    assert!(
        parsed.is_err(),
        "[DA-02] removed `mode: hybrid` must be rejected fail-closed at startup"
    );
}

#[cfg(target_os = "linux")]
mod linux_tests {
    use std::collections::{BTreeMap, HashMap};
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use async_trait::async_trait;
    use futures::StreamExt;
    use http::StatusCode;
    use nix::unistd::getuid;
    use poem::listener::{Acceptor, Listener, TcpListener};
    use poem::web::{Data, Json};
    use poem::{EndpointExt, IntoResponse, Response, Route, Server, handler, post};
    use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, Set};
    use serde_json::{Value, json};
    use tempfile::TempDir;
    use time::OffsetDateTime;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    use tokio::sync::{Mutex, MutexGuard};
    use tokio_tungstenite::tungstenite::Message as WsMessage;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_util::sync::CancellationToken;
    use tracing::field::{Field, Visit};
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use tracing_subscriber::{Layer, Registry};
    use uuid::Uuid;
    use warpgate_common::auth::{ApprovalKind, AuthSelector};
    use warpgate_common::helpers::hash::{hash_password, hash_secret};
    use warpgate_common::{
        AuthorizationConfig, AuthorizationMode, AuthzenAuthScheme, AuthzenYamlConfig, GlobalParams,
        Protocol, RemoteBrowserClipboardMode, RemoteBrowserSessionLimits,
        RemoteBrowserTransferPolicy, RoleId, Secret, TargetId, TargetOptions,
        TargetRemoteBrowserOptions, Tls, UserId, UserSessionId, WarpgateConfig,
        WarpgateConfigStore, WarpgateError,
    };
    use warpgate_common_http::SessionAuthorization;
    use warpgate_core::{AuthOkPermit, DbAuthTransport, Services, run_db_authorization};
    use warpgate_db_entities::{
        ApiToken, HttpSession, Parameters, PasswordCredential, Role, SessionApprovalRequest,
        Target, TargetRoleAssignment, TargetSession, User, UserLockout, UserRoleAssignment,
        UserSession,
    };
    use warpgate_protocol_http::HTTPProtocolServer;
    use warpgate_rbi::{RbiClientManager, RbiManagerConfig};
    use warpgate_rbi_broker::{
        BrokerClient, BrokerConfig, BrokerError, BrokerServerHandle, BrokerService, CgroupManager,
        ContainerRuntime, DEFAULT_GUEST_PROXY_ADDR, DEFAULT_SOCKET_MODE, GuestFsPaths,
        MockContainerRuntime, PeerAuthPolicy, RuntimeSpawnSpec, RuntimeTaskInfo, SessionProfile,
        handle_single_shot_handshake_stream,
    };

    // Each `Services` instance owns an isolated `Arc<TargetAuthorizer>` with zero
    // process-global AuthZEN state; keep a lightweight harness lock only for shared
    // tracing subscriber registration within a single test binary.
    static AUTHZ_TEST_LOCK: std::sync::LazyLock<Mutex<()>> =
        std::sync::LazyLock::new(|| Mutex::new(()));

    // ---------------------------------------------------------------------------
    // Audit event capture layer
    // ---------------------------------------------------------------------------

    #[derive(Clone, Default)]
    struct CapturedAuditEvents {
        events: Arc<StdMutex<Vec<BTreeMap<String, String>>>>,
    }

    impl CapturedAuditEvents {
        fn snapshot(&self) -> Vec<BTreeMap<String, String>> {
            self.events.lock().unwrap().clone()
        }

        fn count_target_session_started(&self, target_id: TargetId) -> usize {
            let tid = target_id.0.to_string();
            self.snapshot()
                .into_iter()
                .filter(|ev| {
                    ev.get("_type").map(String::as_str) == Some("TargetSessionStarted1")
                        && ev.get("target_id").is_some_and(|v| v.contains(&tid))
                })
                .count()
        }

        fn count_rbi_session_admitted(&self, target_id: TargetId) -> usize {
            let tid = target_id.0.to_string();
            self.snapshot()
                .into_iter()
                .filter(|ev| {
                    ev.get("_type").map(String::as_str) == Some("rbi_session_admitted")
                        && ev.get("target_id").is_some_and(|v| v.contains(&tid))
                })
                .count()
        }
    }

    struct FieldCollector(BTreeMap<String, String>);

    impl Visit for FieldCollector {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }

        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }

        fn record_u64(&mut self, field: &Field, value: u64) {
            self.0.insert(field.name().to_owned(), value.to_string());
        }

        fn record_i64(&mut self, field: &Field, value: i64) {
            self.0.insert(field.name().to_owned(), value.to_string());
        }

        fn record_bool(&mut self, field: &Field, value: bool) {
            self.0.insert(field.name().to_owned(), value.to_string());
        }
    }

    impl<S: tracing::Subscriber> Layer<S> for CapturedAuditEvents {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            if event.metadata().target() != "audit" {
                return;
            }
            let mut collector = FieldCollector(BTreeMap::new());
            event.record(&mut collector);
            if let Ok(mut guard) = self.events.lock() {
                guard.push(collector.0);
            }
        }
    }

    // ---------------------------------------------------------------------------
    // Programmable mock AuthZEN PDP
    // ---------------------------------------------------------------------------

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum PdpBehavior {
        Allow,
        Deny,
        ServiceUnavailable,
    }

    struct MockPdp {
        addr: SocketAddr,
        behavior: Arc<StdMutex<PdpBehavior>>,
        seen: Arc<StdMutex<Vec<Value>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl MockPdp {
        async fn start(initial: PdpBehavior) -> Self {
            #[handler]
            async fn evaluate(
                body: Json<Value>,
                behavior: Data<&Arc<StdMutex<PdpBehavior>>>,
                seen: Data<&Arc<StdMutex<Vec<Value>>>>,
            ) -> Response {
                seen.lock().unwrap().push(body.0);
                match *behavior.lock().unwrap() {
                    PdpBehavior::Allow => Json(json!({ "decision": true })).into_response(),
                    PdpBehavior::Deny => Json(json!({ "decision": false })).into_response(),
                    PdpBehavior::ServiceUnavailable => Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .finish(),
                }
            }

            let behavior = Arc::new(StdMutex::new(initial));
            let seen = Arc::new(StdMutex::new(Vec::<Value>::new()));
            let app = Route::new()
                .at("/access/v1/evaluation", post(evaluate))
                .data(behavior.clone())
                .data(seen.clone());
            let acceptor = TcpListener::bind("127.0.0.1:0")
                .into_acceptor()
                .await
                .unwrap();
            let addr = *acceptor.local_addr()[0].as_socket_addr().unwrap();
            let task = tokio::spawn(async move {
                let _ = Server::new_with_acceptor(acceptor).run(app).await;
            });
            Self {
                addr,
                behavior,
                seen,
                task,
            }
        }

        fn set_behavior(&self, b: PdpBehavior) {
            *self.behavior.lock().unwrap() = b;
        }

        fn eval_url(&self) -> String {
            format!("http://{}/access/v1/evaluation", self.addr)
        }

        fn seen_requests(&self) -> Vec<Value> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl Drop for MockPdp {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    // ---------------------------------------------------------------------------
    // Mock guest runtime recording spawns + CDP Page.navigate URLs
    // ---------------------------------------------------------------------------

    struct MockGuestRuntime {
        inner: MockContainerRuntime,
        guest_fs_root: PathBuf,
        spawn_count: AtomicUsize,
        cancels: Mutex<HashMap<Uuid, CancellationToken>>,
        recorded_cdp_commands: Arc<StdMutex<Vec<Value>>>,
    }

    impl MockGuestRuntime {
        fn new(guest_fs_root: PathBuf) -> Self {
            Self {
                inner: MockContainerRuntime::new(),
                guest_fs_root,
                spawn_count: AtomicUsize::new(0),
                cancels: Mutex::new(HashMap::new()),
                recorded_cdp_commands: Arc::new(StdMutex::new(Vec::new())),
            }
        }

        fn spawn_count(&self) -> usize {
            self.spawn_count.load(Ordering::SeqCst)
        }

        fn navigated_urls(&self) -> Vec<String> {
            self.recorded_cdp_commands
                .lock()
                .unwrap()
                .iter()
                .filter(|cmd| cmd.get("method") == Some(&json!("Page.navigate")))
                .filter_map(|cmd| cmd.pointer("/params/url").and_then(Value::as_str))
                .map(ToOwned::to_owned)
                .collect()
        }
    }

    async fn write_nul_json<W: AsyncWriteExt + Unpin>(
        writer: &mut W,
        json_str: &str,
    ) -> std::io::Result<()> {
        writer.write_all(json_str.as_bytes()).await?;
        writer.write_all(&[0u8]).await?;
        writer.flush().await
    }

    #[async_trait]
    impl ContainerRuntime for MockGuestRuntime {
        async fn spawn(&self, spec: &RuntimeSpawnSpec) -> Result<RuntimeTaskInfo, BrokerError> {
            self.spawn_count.fetch_add(1, Ordering::SeqCst);
            let info = self.inner.spawn(spec).await?;

            if let Some(parent) = info.vsock_uds_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let _ = std::fs::remove_file(&info.vsock_uds_path);
            let listener = UnixListener::bind(&info.vsock_uds_path)?;

            let cancel = CancellationToken::new();
            self.cancels
                .lock()
                .await
                .insert(spec.session_id, cancel.clone());

            let guest_paths = GuestFsPaths {
                policy_dir: self
                    .guest_fs_root
                    .join(spec.session_id.to_string())
                    .join("managed"),
                ca_cert_path: self
                    .guest_fs_root
                    .join(spec.session_id.to_string())
                    .join("ca.pem"),
            };
            let recorded = Arc::clone(&self.recorded_cdp_commands);

            tokio::spawn(async move {
                let accept_res = tokio::select! {
                    () = cancel.cancelled() => return,
                    res = listener.accept() => res,
                };
                drop(listener);
                let Ok((mut stream, _)) = accept_res else {
                    return;
                };
                if handle_single_shot_handshake_stream(
                    &mut stream,
                    &guest_paths,
                    DEFAULT_GUEST_PROXY_ADDR,
                )
                .await
                .is_err()
                {
                    return;
                }

                let (read_half, mut write_half) = tokio::io::split(stream);
                let mut reader = BufReader::new(read_half);
                let attach_evt = json!({
                    "method": "Target.attachedToTarget",
                    "params": {
                        "sessionId": "page-sid-1",
                        "targetInfo": {
                            "targetId": "target-primary-1",
                            "type": "page",
                            "url": "about:blank"
                        }
                    }
                })
                .to_string();
                if write_nul_json(&mut write_half, &attach_evt).await.is_err() {
                    return;
                }

                let mut frame_seq = 1u64;
                loop {
                    let mut buf = Vec::new();
                    let read_res = tokio::select! {
                        () = cancel.cancelled() => break,
                        res = reader.read_until(0u8, &mut buf) => res,
                    };
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if buf.last() == Some(&0) {
                                buf.pop();
                            }
                            if let Ok(cmd) = serde_json::from_slice::<Value>(&buf) {
                                let method = cmd
                                    .get("method")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                let id = cmd.get("id").and_then(Value::as_u64);
                                if let Ok(mut guard) = recorded.lock() {
                                    guard.push(cmd);
                                }
                                if let Some(cmd_id) = id {
                                    let ack = json!({ "id": cmd_id, "result": {} }).to_string();
                                    if write_nul_json(&mut write_half, &ack).await.is_err() {
                                        break;
                                    }
                                }
                                if method == "Page.startScreencast" {
                                    let frame_evt = json!({
                                        "method": "Page.screencastFrame",
                                        "sessionId": "page-sid-1",
                                        "params": {
                                            "data": "AAECAw==",
                                            "metadata": {
                                                "deviceWidth": 1280,
                                                "deviceHeight": 720,
                                                "timestamp": 1.0
                                            },
                                            "sessionId": frame_seq
                                        }
                                    })
                                    .to_string();
                                    frame_seq = frame_seq.saturating_add(1);
                                    if write_nul_json(&mut write_half, &frame_evt).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            });

            Ok(info)
        }

        async fn destroy(&self, session_id: Uuid) -> Result<(), BrokerError> {
            if let Some(cancel) = self.cancels.lock().await.remove(&session_id) {
                cancel.cancel();
            }
            self.inner.destroy(session_id).await
        }

        async fn list_tasks(&self) -> Result<Vec<Uuid>, BrokerError> {
            self.inner.list_tasks().await
        }
    }

    // ---------------------------------------------------------------------------
    // Full-stack E2E Harness
    // ---------------------------------------------------------------------------

    #[derive(Clone)]
    enum ClientAuth {
        Token(String),
        Cookie(String),
    }

    struct DelayedApprovalHarness {
        _lock: MutexGuard<'static, ()>,
        _tmp: TempDir,
        addr: SocketAddr,
        services: Services,
        admin_token: String,
        pdp: Option<MockPdp>,
        broker_handle: Option<BrokerServerHandle>,
        broker_client: BrokerClient,
        runtime: Arc<MockGuestRuntime>,
        rbi_manager: Arc<RbiClientManager>,
        http_client: reqwest::Client,
        server_task: tokio::task::JoinHandle<()>,
    }

    impl DelayedApprovalHarness {
        async fn start(mode: AuthorizationMode, initial_pdp: PdpBehavior) -> Self {
            let lock = AUTHZ_TEST_LOCK.lock().await;

            let pdp = if mode == AuthorizationMode::Local {
                None
            } else {
                Some(MockPdp::start(initial_pdp).await)
            };

            let tmp = tempfile::Builder::new()
                .prefix("da-e2e-")
                .tempdir_in("/tmp")
                .unwrap();
            let config_path = tmp.path().join("warpgate.yaml");
            let db_path = tmp.path().join("warpgate.sqlite");
            let admin_token = format!("admin-token-{}", Uuid::new_v4());

            let mut config = WarpgateConfig {
                store: WarpgateConfigStore::default(),
            };
            config.store.database_url =
                Secret::new(format!("sqlite://{}?mode=rwc", db_path.display()));
            config.store.authorization = pdp.as_ref().map(|p| AuthorizationConfig {
                mode,
                authzen: Some(AuthzenYamlConfig {
                    evaluation_endpoint: p.eval_url(),
                    resource_search_endpoint: Some(format!(
                        "http://{}/access/v1/search/resource",
                        p.addr
                    )),
                    evaluations_endpoint: None,
                    auth_scheme: AuthzenAuthScheme::Bearer,
                    bearer_token: Some(Secret::new("test-pdp-secret".into())),
                    allow_insecure_http: true,
                    action: "connect".into(),
                    resource_type: "target".into(),
                    native_approval_ttl_seconds: 300,
                    headers: BTreeMap::new(),
                    forward_claims: vec![],
                }),
            });
            let params = GlobalParams::new(config_path, false).unwrap();
            let services = Services::new(config, Some(admin_token.clone()), params)
                .await
                .unwrap();

            let uid = getuid().as_raw();
            let cgroup = CgroupManager::new(tmp.path().join("cgroups/warpgate-rbi.slice"));
            let runtime = Arc::new(MockGuestRuntime::new(tmp.path().join("guest-fs")));
            let broker_sock = tmp.path().join("broker/broker.sock");
            let vsock_dir = tmp.path().join("vsock");
            let egress_dir = tmp.path().join("egress");

            let broker_cfg = BrokerConfig {
                socket_path: broker_sock.clone(),
                socket_mode: DEFAULT_SOCKET_MODE,
                peer_auth: PeerAuthPolicy::allow_uids(vec![uid]),
                vsock_dir,
                egress_dir: egress_dir.clone(),
                max_lease_ttl: Duration::from_secs(600),
                heartbeat_ttl: Duration::from_secs(600),
                reconcile_interval: Duration::from_secs(60),
                max_sessions: 16,
                warm_pool_size: 0,
            };
            let broker_service = Arc::new(BrokerService::new(broker_cfg, cgroup, runtime.clone()));
            let broker_handle = broker_service.start_background().await.unwrap();
            let broker_client = BrokerClient::new(broker_handle.socket_path());

            let rbi_manager = Arc::new(RbiClientManager::with_config(RbiManagerConfig {
                broker_socket_path: broker_sock,
                egress_socket_dir: egress_dir,
                profile: SessionProfile::Standard,
                ..RbiManagerConfig::default()
            }));

            let app =
                HTTPProtocolServer::build_app_with_rbi_manager(&services, rbi_manager.clone())
                    .await;
            let acceptor = TcpListener::bind("127.0.0.1:0")
                .into_acceptor()
                .await
                .unwrap();
            let addr = *acceptor.local_addr()[0].as_socket_addr().unwrap();
            let server_task = tokio::spawn(async move {
                let _ = Server::new_with_acceptor(acceptor).run(app).await;
            });

            Self {
                _lock: lock,
                _tmp: tmp,
                addr,
                services,
                admin_token,
                pdp,
                broker_handle: Some(broker_handle),
                broker_client,
                runtime,
                rbi_manager,
                http_client: reqwest::Client::new(),
                server_task,
            }
        }

        fn base_url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn ws_url(&self, session_id: UserSessionId) -> String {
            format!(
                "ws://{}/@warpgate/api/web-rbi/sessions/{}/stream",
                self.addr, session_id.0
            )
        }

        async fn create_user(&self, username: &str) -> UserId {
            let user_id = UserId(Uuid::new_v4());
            User::ActiveModel {
                id: Set(user_id),
                username: Set(username.to_owned()),
                credential_policy: Set(json!({})),
                description: Set(String::new()),
                rate_limit_bytes_per_second: Set(None),
                ldap_server_id: Set(None),
                ldap_object_uuid: Set(None),
                allowed_ip_ranges: Set(json!([])),
                provider: Set(None),
            }
            .insert(&self.services.db)
            .await
            .unwrap();
            user_id
        }

        async fn create_user_token(&self, user_id: UserId, username: &str) -> ClientAuth {
            let token = format!("wg-user-token-{username}-{}", Uuid::new_v4());
            ApiToken::ActiveModel {
                id: Set(Uuid::new_v4()),
                user_id: Set(user_id),
                created: Set(OffsetDateTime::now_utc()),
                expiry: Set(OffsetDateTime::now_utc() + time::Duration::hours(24)),
                label: Set(format!("{username}-e2e-token")),
                secret_hash: Set(hash_secret(&token)),
            }
            .insert(&self.services.db)
            .await
            .unwrap();
            ClientAuth::Token(token)
        }

        async fn create_cookie_session_with_oidc(
            &self,
            user_id: UserId,
            username: &str,
            oidc_expires_at: i64,
        ) -> (ClientAuth, UserSessionId, String) {
            let parent_session_id = UserSessionId(Uuid::new_v4());
            let cookie_id = format!("cookie-{}", Uuid::new_v4());
            let now = OffsetDateTime::now_utc();
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();

            UserSession::ActiveModel {
                id: Set(parent_session_id),
                user_id: Set(Some(user_id)),
                username: Set(Some(username.to_owned())),
                remote_address: Set("127.0.0.1".into()),
                started: Set(now),
                ended: Set(None),
                protocol: Set(Protocol::Http.to_string()),
                node_id: Set(None),
                auth_state_node_id: Set(None),
            }
            .insert(&self.services.db)
            .await
            .unwrap();

            let sso_state_json = json!({
                "token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsInN1YiI6ImFsaWNlIiwiYXVkIjoid2FycGdhdGUiLCJleHAiOjE4OTM0NTYwMDAsImlhdCI6MTg5MzQ1MjQwMH0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "provider": "oidc",
                "supports_single_logout": false,
                "subject": "subject-42",
                "sid": null,
                "verified_oidc_claims": {
                    "issuer": "https://issuer.example",
                    "subject": "subject-42",
                    "groups": ["ops"],
                    "expires_at": oidc_expires_at,
                },
                "claims_user_id": user_id,
                "claims_auth_session_id": parent_session_id,
            });

            let session_data = json!({
                HttpSession::SESSION_ID_DATA_KEY: parent_session_id,
                "auth": SessionAuthorization::User {
                    user_id,
                    username: username.to_owned(),
                },
                "auth_sso_login_state": sso_state_json.to_string(),
                "auth_time": now_unix,
            });

            HttpSession::ActiveModel {
                id: Set(cookie_id.clone()),
                expires: Set(Some(now + time::Duration::minutes(10))),
                data: Set(session_data.to_string()),
                updated: Set(now),
                user_session_id: Set(Some(parent_session_id)),
                sso_provider: Set(Some("oidc".into())),
                sso_subject: Set(Some("subject-42".into())),
                sso_sid: Set(None),
            }
            .insert(&self.services.db)
            .await
            .unwrap();

            (
                ClientAuth::Cookie(cookie_id.clone()),
                parent_session_id,
                cookie_id,
            )
        }

        async fn create_role(&self, name: &str) -> RoleId {
            let role_id = RoleId(Uuid::new_v4());
            Role::ActiveModel {
                id: Set(role_id),
                name: Set(name.to_owned()),
                description: Set(String::new()),
                is_default: Set(false),
                provider: Set(None),
            }
            .insert(&self.services.db)
            .await
            .unwrap();
            role_id
        }

        async fn assign_user_role(&self, user_id: UserId, role_id: RoleId) {
            UserRoleAssignment::ActiveModel {
                user_id: Set(user_id),
                role_id: Set(role_id),
                granted_at: Set(Some(OffsetDateTime::now_utc())),
                expires_at: Set(None),
                revoked_at: Set(None),
            }
            .insert(&self.services.db)
            .await
            .unwrap();
        }

        async fn revoke_user_role(&self, user_id: UserId, role_id: RoleId) {
            UserRoleAssignment::Entity::delete_many()
                .filter(UserRoleAssignment::Column::UserId.eq(user_id))
                .filter(UserRoleAssignment::Column::RoleId.eq(role_id))
                .exec(&self.services.db)
                .await
                .unwrap();
        }

        async fn create_rbi_target(
            &self,
            name: &str,
            options: TargetRemoteBrowserOptions,
            require_approval: bool,
        ) -> TargetId {
            let target_id = TargetId(Uuid::new_v4());
            let wrapped = TargetOptions::RemoteBrowser(options);
            Target::ActiveModel {
                id: Set(target_id),
                name: Set(name.to_owned()),
                description: Set(String::new()),
                kind: Set(Target::TargetKind::RemoteBrowser),
                options: Set(serde_json::to_value(&wrapped).unwrap()),
                rate_limit_bytes_per_second: Set(None),
                group_id: Set(None),
                ticket_max_duration_seconds: Set(None),
                ticket_requests_disabled: Set(false),
                ticket_require_approval: Set(false),
                ticket_max_uses: Set(None),
                require_approval: Set(require_approval),
                provider: Set(None),
            }
            .insert(&self.services.db)
            .await
            .unwrap();
            target_id
        }

        async fn assign_target_role(&self, target_id: TargetId, role_id: RoleId) {
            TargetRoleAssignment::ActiveModel {
                target_id: Set(target_id),
                role_id: Set(role_id),
            }
            .insert(&self.services.db)
            .await
            .unwrap();
        }

        async fn create_rbi_session(
            &self,
            auth: &ClientAuth,
            target_id: TargetId,
        ) -> UserSessionId {
            let mut req = self
                .http_client
                .post(format!(
                    "{}/@warpgate/api/web-rbi/sessions",
                    self.base_url()
                ))
                .json(&json!({
                    "target_id": target_id.0,
                    "width": 1280,
                    "height": 720,
                }));
            req = match auth {
                ClientAuth::Token(t) => req.header("X-Warpgate-Token", t),
                ClientAuth::Cookie(c) => req.header("Cookie", format!("warpgate-http-session={c}")),
            };
            let resp = req.send().await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::CREATED,
                "create_rbi_session failed with {}",
                resp.status()
            );
            let body: Value = resp.json().await.unwrap();
            UserSessionId(Uuid::parse_str(body["session_id"].as_str().unwrap()).unwrap())
        }

        async fn connect_ws(
            &self,
            auth: &ClientAuth,
            session_id: UserSessionId,
        ) -> tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        > {
            let mut req = self.ws_url(session_id).into_client_request().unwrap();
            match auth {
                ClientAuth::Token(t) => {
                    req.headers_mut()
                        .insert("X-Warpgate-Token", t.parse().unwrap());
                }
                ClientAuth::Cookie(c) => {
                    req.headers_mut().insert(
                        "Cookie",
                        format!("warpgate-http-session={c}").parse().unwrap(),
                    );
                }
            }
            let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
            ws
        }

        async fn wait_for_pending_approval(&self, session_id: UserSessionId, target_name: &str) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let row = SessionApprovalRequest::Entity::find()
                    .filter(SessionApprovalRequest::Column::SessionId.eq(session_id))
                    .filter(SessionApprovalRequest::Column::Kind.eq(ApprovalKind::Admin))
                    .filter(SessionApprovalRequest::Column::Target.eq(target_name))
                    .one(&self.services.db)
                    .await
                    .unwrap();
                if let Some(r) = row
                    && r.status == SessionApprovalRequest::ApprovalRequestStatus::Pending
                {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for pending approval for session {session_id}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        async fn admin_approve(&self, session_id: UserSessionId, target_name: &str) -> StatusCode {
            self.admin_approve_with_scope(session_id, target_name, "Once")
                .await
        }

        async fn admin_approve_with_scope(
            &self,
            session_id: UserSessionId,
            target_name: &str,
            scope: &str,
        ) -> StatusCode {
            let resp = self
                .http_client
                .post(format!(
                    "{}/@warpgate/admin/api/session-approvals/{}/approve",
                    self.base_url(),
                    session_id.0
                ))
                .header("X-Warpgate-Token", &self.admin_token)
                .json(&json!({
                    "scope": scope,
                    "target": target_name,
                }))
                .send()
                .await
                .unwrap();
            resp.status()
        }

        async fn wait_for_rbi_session_settled(&self, session_id: UserSessionId) {
            // Wait until either the sandbox launched (connected) or the session was removed from RbiClientManager.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
            loop {
                let still_registered = self.rbi_manager.total_sessions().await > 0;
                if !still_registered || self.runtime.spawn_count() > 0 {
                    // Allow a short settle window for DB writes / audit events / CDP Page.navigate.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for RBI session {session_id} to settle after approval"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        async fn wait_for_rbi_connected(&self, session_id: UserSessionId) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
            loop {
                if self.runtime.spawn_count() > 0 && !self.runtime.navigated_urls().is_empty() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for RBI session {session_id} to connect"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        async fn db_snapshot(&self, session_id: UserSessionId) -> DbSnapshot {
            let target_sessions_total = TargetSession::Entity::find()
                .filter(TargetSession::Column::UserSessionId.eq(session_id))
                .count(&self.services.db)
                .await
                .unwrap();
            let target_sessions_open = TargetSession::Entity::find()
                .filter(TargetSession::Column::UserSessionId.eq(session_id))
                .filter(TargetSession::Column::Ended.is_null())
                .count(&self.services.db)
                .await
                .unwrap();
            let user_session = UserSession::Entity::find_by_id(session_id)
                .one(&self.services.db)
                .await
                .unwrap();
            let approval = SessionApprovalRequest::Entity::find()
                .filter(SessionApprovalRequest::Column::SessionId.eq(session_id))
                .filter(SessionApprovalRequest::Column::Kind.eq(ApprovalKind::Admin))
                .one(&self.services.db)
                .await
                .unwrap();
            DbSnapshot {
                target_sessions_total,
                target_sessions_open,
                user_session_exists: user_session.is_some(),
                user_session_ended: user_session.and_then(|u| u.ended).is_some(),
                approval_status: approval.as_ref().map(|a| format!("{:?}", a.status)),
                approval_match_digest_present: approval
                    .as_ref()
                    .is_some_and(|a| a.match_digest.is_some()),
            }
        }

        async fn shutdown(mut self) {
            self.server_task.abort();
            if let Some(handle) = self.broker_handle.take() {
                handle.shutdown().await;
            }
        }
    }

    #[derive(Debug)]
    struct DbSnapshot {
        target_sessions_total: u64,
        target_sessions_open: u64,
        user_session_exists: bool,
        user_session_ended: bool,
        approval_status: Option<String>,
        approval_match_digest_present: bool,
    }

    fn default_rbi_options(url: &str) -> TargetRemoteBrowserOptions {
        TargetRemoteBrowserOptions {
            url: url.to_owned(),
            allowed_origins: vec![],
            allow_private_egress: false,
            tls: Tls::default(),
            transfer_policy: RemoteBrowserTransferPolicy::default(),
            session_limits: RemoteBrowserSessionLimits::default(),
            egress_auth: Default::default(),
        }
    }

    fn print_evidence(
        id: &str,
        mode: &str,
        mutation: &str,
        approve_status: StatusCode,
        h: &DelayedApprovalHarness,
        db: &DbSnapshot,
        audit: &CapturedAuditEvents,
        target_id: TargetId,
    ) {
        let pdp_calls = h.pdp.as_ref().map_or(0, |p| p.seen_requests().len());
        eprintln!(
            "[{id}] mode={mode} mutation={mutation} approve_http={approve_status} \
         spawn_count={} navigated_urls={:?} target_sessions_total={} target_sessions_open={} \
         user_session_exists={} user_session_ended={} approval_status={:?} \
         audit_target_session_started={} audit_rbi_admitted={} pdp_calls={}",
            h.runtime.spawn_count(),
            h.runtime.navigated_urls(),
            db.target_sessions_total,
            db.target_sessions_open,
            db.user_session_exists,
            db.user_session_ended,
            db.approval_status,
            audit.count_target_session_started(target_id),
            audit.count_rbi_session_admitted(target_id),
            pdp_calls,
        );
    }

    async fn assert_clean_denial(
        id: &str,
        h: &DelayedApprovalHarness,
        db: &DbSnapshot,
        audit: &CapturedAuditEvents,
        target_id: TargetId,
    ) {
        assert_eq!(
            h.runtime.spawn_count(),
            0,
            "[{id}] stale/revoked session MUST NOT launch RBI sandbox"
        );
        assert!(
            h.broker_client.list_sessions().await.unwrap().is_empty(),
            "[{id}] denied session MUST leave 0 active broker leases"
        );
        assert_eq!(
            db.target_sessions_total, 0,
            "[{id}] L17: denied session MUST leave 0 target_sessions rows"
        );
        assert_eq!(
            audit.count_target_session_started(target_id),
            0,
            "[{id}] L17: denied session MUST emit 0 TargetSessionStarted audit events"
        );
        assert_eq!(
            audit.count_rbi_session_admitted(target_id),
            0,
            "[{id}] denied session MUST emit 0 rbi_session_admitted audit events"
        );
        assert!(
            !db.user_session_exists,
            "[{id}] L17: provisional user_sessions row MUST be discarded cleanly on denial"
        );
    }

    // ===========================================================================
    // DA-01: local mode — revoke local role during approval wait
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_01_local_role_revoked_during_approval_wait_is_denied_cleanly() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h = DelayedApprovalHarness::start(AuthorizationMode::Local, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let alice_auth = h.create_user_token(alice_id, "alice").await;
        let role_id = h.create_role("rbi-users").await;
        h.assign_user_role(alice_id, role_id).await;
        let target_id = h
            .create_rbi_target(
                "rbi-da01",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;
        h.assign_target_role(target_id, role_id).await;

        let session_id = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_id, "rbi-da01").await;

        // Revoke local role directly before admin approves (race where approval lands before sweep).
        h.revoke_user_role(alice_id, role_id).await;
        let approve_status = h.admin_approve(session_id, "rbi-da01").await;
        h.wait_for_rbi_session_settled(session_id).await;

        let db = h.db_snapshot(session_id).await;
        print_evidence(
            "DA-01",
            "local",
            "revoke_local_role",
            approve_status,
            &h,
            &db,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-01", &h, &db, &audit, target_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-02: hybrid mode — revoke local role while PDP remains allow
    // ===========================================================================

    // ===========================================================================
    // DA-03: local mode — delete target during approval wait
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_03_local_target_deleted_during_approval_wait_is_denied_cleanly() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h = DelayedApprovalHarness::start(AuthorizationMode::Local, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let alice_auth = h.create_user_token(alice_id, "alice").await;
        let role_id = h.create_role("rbi-users").await;
        h.assign_user_role(alice_id, role_id).await;
        let target_id = h
            .create_rbi_target(
                "rbi-da03",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;
        h.assign_target_role(target_id, role_id).await;

        let session_id = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_id, "rbi-da03").await;

        // Delete target via real admin API.
        let del_resp = h
            .http_client
            .delete(format!(
                "{}/@warpgate/admin/api/targets/{}",
                h.base_url(),
                target_id.0
            ))
            .header("X-Warpgate-Token", &h.admin_token)
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

        let approve_status = h.admin_approve(session_id, "rbi-da03").await;
        h.wait_for_rbi_session_settled(session_id).await;

        let db = h.db_snapshot(session_id).await;
        print_evidence(
            "DA-03",
            "local",
            "delete_target_admin_api",
            approve_status,
            &h,
            &db,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-03", &h, &db, &audit, target_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-04: external mode — delete target while PDP still allows (PDP lag)
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_04_external_target_deleted_with_pdp_lag_is_denied_cleanly() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h =
            DelayedApprovalHarness::start(AuthorizationMode::External, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let expires = OffsetDateTime::now_utc().unix_timestamp() + 300;
        let (alice_auth, _, _) = h
            .create_cookie_session_with_oidc(alice_id, "alice", expires)
            .await;
        let target_id = h
            .create_rbi_target(
                "rbi-da04",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;

        let session_id = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_id, "rbi-da04").await;

        // Delete target directly in DB (simulating race where admin approves before proactive abandon)
        // while PDP still returns allow.
        Target::Entity::delete_by_id(target_id)
            .exec(&h.services.db)
            .await
            .unwrap();

        let approve_status = h.admin_approve(session_id, "rbi-da04").await;
        h.wait_for_rbi_session_settled(session_id).await;

        let db = h.db_snapshot(session_id).await;
        print_evidence(
            "DA-04",
            "external",
            "delete_target_pdp_lag",
            approve_status,
            &h,
            &db,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-04", &h, &db, &audit, target_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-05: local mode — mutate RBI target URL during approval wait
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_05_local_target_url_mutated_during_approval_wait_is_denied_cleanly() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h = DelayedApprovalHarness::start(AuthorizationMode::Local, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let alice_auth = h.create_user_token(alice_id, "alice").await;
        let role_id = h.create_role("rbi-users").await;
        h.assign_user_role(alice_id, role_id).await;
        let target_id = h
            .create_rbi_target(
                "rbi-da05",
                default_rbi_options("https://app-v1.corp.example/"),
                true,
            )
            .await;
        h.assign_target_role(target_id, role_id).await;

        let session_id = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_id, "rbi-da05").await;

        // Mutate target URL directly in DB (testing post-approval snapshot check even if approve wins).
        let updated_options =
            TargetOptions::RemoteBrowser(default_rbi_options("https://app-v2.corp.example/"));
        Target::Entity::update_many()
            .col_expr(
                Target::Column::Options,
                sea_orm::sea_query::Expr::value(serde_json::to_value(&updated_options).unwrap()),
            )
            .filter(Target::Column::Id.eq(target_id))
            .exec(&h.services.db)
            .await
            .unwrap();

        let approve_status = h.admin_approve(session_id, "rbi-da05").await;
        h.wait_for_rbi_session_settled(session_id).await;

        let db = h.db_snapshot(session_id).await;
        print_evidence(
            "DA-05",
            "local",
            "mutate_target_url_v1_to_v2",
            approve_status,
            &h,
            &db,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-05", &h, &db, &audit, target_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-06: hybrid mode — mutate RBI origins / private egress / transfer_policy / tls.verify
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_06_target_options_hardened_during_approval_wait_is_denied_cleanly() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        for mode in [AuthorizationMode::Local, AuthorizationMode::External] {
            let h = DelayedApprovalHarness::start(mode, PdpBehavior::Allow).await;

            let alice_id = h.create_user("alice").await;
            let alice_auth = if mode == AuthorizationMode::Local {
                h.create_user_token(alice_id, "alice").await
            } else {
                let expires = OffsetDateTime::now_utc().unix_timestamp() + 300;
                h.create_cookie_session_with_oidc(alice_id, "alice", expires)
                    .await
                    .0
            };

            let initial_opts = TargetRemoteBrowserOptions {
                url: "https://app.corp.example/".into(),
                allowed_origins: vec!["https://cdn.corp.example".into()],
                allow_private_egress: true,
                tls: Tls {
                    verify: false,
                    ..Tls::default()
                },
                transfer_policy: RemoteBrowserTransferPolicy {
                    clipboard: RemoteBrowserClipboardMode::Bidirectional,
                    upload: true,
                    download: true,
                    print: true,
                    ..Default::default()
                },
                session_limits: RemoteBrowserSessionLimits::default(),
                egress_auth: Default::default(),
            };
            let target_id = h.create_rbi_target("rbi-da06", initial_opts, true).await;
            if mode == AuthorizationMode::Local {
                let role_id = h.create_role("rbi-local-da06").await;
                h.assign_user_role(alice_id, role_id).await;
                h.assign_target_role(target_id, role_id).await;
            }

            let session_id = h.create_rbi_session(&alice_auth, target_id).await;
            h.wait_for_pending_approval(session_id, "rbi-da06").await;

            // Tighten target options during the wait (remove allowed_origins, disable private egress,
            // harden transfer_policy, enable tls.verify).
            let hardened_opts = TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
                url: "https://app.corp.example/".into(),
                allowed_origins: vec![],
                allow_private_egress: false,
                tls: Tls {
                    verify: true,
                    ..Tls::default()
                },
                transfer_policy: RemoteBrowserTransferPolicy::default(),
                session_limits: RemoteBrowserSessionLimits::default(),
                egress_auth: Default::default(),
            });
            Target::Entity::update_many()
                .col_expr(
                    Target::Column::Options,
                    sea_orm::sea_query::Expr::value(serde_json::to_value(&hardened_opts).unwrap()),
                )
                .filter(Target::Column::Id.eq(target_id))
                .exec(&h.services.db)
                .await
                .unwrap();

            let approve_status = h.admin_approve(session_id, "rbi-da06").await;
            h.wait_for_rbi_session_settled(session_id).await;

            let db = h.db_snapshot(session_id).await;
            print_evidence(
                "DA-06",
                &format!("{mode:?}"),
                "mutate_origins_egress_transfer_tls",
                approve_status,
                &h,
                &db,
                &audit,
                target_id,
            );
            assert_clean_denial("DA-06", &h, &db, &audit, target_id).await;
            h.shutdown().await;
        }
    }

    // ===========================================================================
    // DA-07: hybrid/external — PDP flips allow -> deny during wait (L17!)
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_07_external_pdp_deny_during_wait_denies_without_l17_side_effects() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h =
            DelayedApprovalHarness::start(AuthorizationMode::External, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let expires = OffsetDateTime::now_utc().unix_timestamp() + 300;
        let (alice_auth, _, _) = h
            .create_cookie_session_with_oidc(alice_id, "alice", expires)
            .await;
        let target_id = h
            .create_rbi_target(
                "rbi-da07",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;

        let session_id = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_id, "rbi-da07").await;

        // PDP switches from allow -> deny before admin approves.
        h.pdp.as_ref().unwrap().set_behavior(PdpBehavior::Deny);
        let approve_status = h.admin_approve(session_id, "rbi-da07").await;
        h.wait_for_rbi_session_settled(session_id).await;

        let db = h.db_snapshot(session_id).await;
        print_evidence(
            "DA-07",
            "external",
            "pdp_allow_to_deny",
            approve_status,
            &h,
            &db,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-07", &h, &db, &audit, target_id).await;
        assert_eq!(
            h.pdp.as_ref().unwrap().seen_requests().len(),
            2,
            "[DA-07] PDP must be evaluated exactly twice (pre- and post-approval, M2)"
        );
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-08: external/hybrid — OIDC claims expiry + parent logout during wait (L17!)
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_08a_external_oidc_expiry_denies_without_l17_side_effects() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h =
            DelayedApprovalHarness::start(AuthorizationMode::External, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let target_id = h
            .create_rbi_target(
                "rbi-da08a",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;

        let short_expires = OffsetDateTime::now_utc().unix_timestamp() + 2;
        let (alice_auth_a, _, _) = h
            .create_cookie_session_with_oidc(alice_id, "alice", short_expires)
            .await;
        let session_a = h.create_rbi_session(&alice_auth_a, target_id).await;
        h.wait_for_pending_approval(session_a, "rbi-da08a").await;

        tokio::time::sleep(Duration::from_secs(3)).await;
        let approve_a = h.admin_approve(session_a, "rbi-da08a").await;
        h.wait_for_rbi_session_settled(session_a).await;

        let db_a = h.db_snapshot(session_a).await;
        print_evidence(
            "DA-08a",
            "external",
            "oidc_claims_expired",
            approve_a,
            &h,
            &db_a,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-08a", &h, &db_a, &audit, target_id).await;
        h.shutdown().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn da_08b_external_parent_logout_denies_without_l17_side_effects() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h =
            DelayedApprovalHarness::start(AuthorizationMode::External, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let target_id = h
            .create_rbi_target(
                "rbi-da08b",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;

        let long_expires = OffsetDateTime::now_utc().unix_timestamp() + 300;
        let (alice_auth_b, _, cookie_id_b) = h
            .create_cookie_session_with_oidc(alice_id, "alice", long_expires)
            .await;
        let session_b = h.create_rbi_session(&alice_auth_b, target_id).await;
        h.wait_for_pending_approval(session_b, "rbi-da08b").await;

        // Logout clears HttpSession.user_session_id (matching warpgate logout behavior).
        HttpSession::Entity::update_many()
            .col_expr(
                HttpSession::Column::UserSessionId,
                sea_orm::sea_query::Expr::value(Option::<UserSessionId>::None),
            )
            .filter(HttpSession::Column::Id.eq(&cookie_id_b))
            .exec(&h.services.db)
            .await
            .unwrap();

        let approve_b = h.admin_approve(session_b, "rbi-da08b").await;
        h.wait_for_rbi_session_settled(session_b).await;

        let db_b = h.db_snapshot(session_b).await;
        print_evidence(
            "DA-08b",
            "external",
            "parent_http_logout",
            approve_b,
            &h,
            &db_b,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-08b", &h, &db_b, &audit, target_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-09: external CONTROL — revoking local role only MUST still ALLOW
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_09_external_control_local_role_revoked_still_allows() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h =
            DelayedApprovalHarness::start(AuthorizationMode::External, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let expires = OffsetDateTime::now_utc().unix_timestamp() + 300;
        let (alice_auth, _, _) = h
            .create_cookie_session_with_oidc(alice_id, "alice", expires)
            .await;
        let role_id = h.create_role("unused-local-role").await;
        h.assign_user_role(alice_id, role_id).await;
        let target_id = h
            .create_rbi_target(
                "rbi-da09",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;
        h.assign_target_role(target_id, role_id).await;

        let session_id = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_id, "rbi-da09").await;

        // Revoke local role ONLY while target is unchanged and PDP stays allow.
        h.revoke_user_role(alice_id, role_id).await;
        let approve_status = h.admin_approve(session_id, "rbi-da09").await;
        assert_eq!(approve_status, StatusCode::OK);
        h.wait_for_rbi_connected(session_id).await;

        let db = h.db_snapshot(session_id).await;
        print_evidence(
            "DA-09",
            "external",
            "revoke_local_role_only_control",
            approve_status,
            &h,
            &db,
            &audit,
            target_id,
        );
        assert_eq!(
            h.runtime.spawn_count(),
            1,
            "[DA-09] external control must allow"
        );
        assert_eq!(db.target_sessions_total, 1);
        assert_eq!(audit.count_target_session_started(target_id), 1);
        assert!(
            h.pdp.as_ref().unwrap().seen_requests().len() >= 2,
            "[DA-09] PDP must be called pre- and post-approval"
        );

        h.rbi_manager.remove_session(session_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-10: local/hybrid/external CONTROL — no wait (require_approval = false)
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_10_no_wait_control_allows_immediately_across_modes() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        for mode in [AuthorizationMode::Local, AuthorizationMode::External] {
            let h = DelayedApprovalHarness::start(mode, PdpBehavior::Allow).await;

            let alice_id = h.create_user("alice").await;
            let auth = if mode == AuthorizationMode::Local {
                h.create_user_token(alice_id, "alice").await
            } else {
                let expires = OffsetDateTime::now_utc().unix_timestamp() + 300;
                h.create_cookie_session_with_oidc(alice_id, "alice", expires)
                    .await
                    .0
            };
            let target_id = h
                .create_rbi_target(
                    "rbi-da10",
                    default_rbi_options("https://app.corp.example/"),
                    false,
                )
                .await;
            if mode != AuthorizationMode::External {
                let role_id = h.create_role("rbi-nowait").await;
                h.assign_user_role(alice_id, role_id).await;
                h.assign_target_role(target_id, role_id).await;
            }

            let session_id = h.create_rbi_session(&auth, target_id).await;
            h.wait_for_rbi_connected(session_id).await;

            let db = h.db_snapshot(session_id).await;
            print_evidence(
                "DA-10",
                &format!("{mode:?}"),
                "no_wait_control",
                StatusCode::OK,
                &h,
                &db,
                &audit,
                target_id,
            );
            assert_eq!(h.runtime.spawn_count(), 1, "[DA-10/{mode:?}] must allow");
            assert_eq!(db.target_sessions_total, 1);
            assert_eq!(audit.count_target_session_started(target_id), 1);
            if mode == AuthorizationMode::External {
                assert_eq!(
                    h.pdp.as_ref().unwrap().seen_requests().len(),
                    1,
                    "[DA-10/External] immediate admission without wait must invoke PDP exactly once (M2)"
                );
            }

            h.rbi_manager.remove_session(session_id).await;
            h.shutdown().await;
        }
    }

    // ===========================================================================
    // DA-11: local/hybrid — web_clients_enabled=false OR user deleted during wait
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_11a_local_global_web_clients_disabled_during_wait_is_denied_cleanly() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h = DelayedApprovalHarness::start(AuthorizationMode::Local, PdpBehavior::Allow).await;

        let role_id = h.create_role("rbi-da11a").await;
        let target_id = h
            .create_rbi_target(
                "rbi-da11a",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;
        h.assign_target_role(target_id, role_id).await;

        let alice_id = h.create_user("alice").await;
        let alice_auth = h.create_user_token(alice_id, "alice").await;
        h.assign_user_role(alice_id, role_id).await;

        let session_a = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_a, "rbi-da11a").await;

        let params = Parameters::Entity::get(&h.services.db).await.unwrap();
        let mut am: Parameters::ActiveModel = params.into();
        am.web_clients_enabled = Set(false);
        am.update(&h.services.db).await.unwrap();

        let approve_a = h.admin_approve(session_a, "rbi-da11a").await;
        h.wait_for_rbi_session_settled(session_a).await;

        let db_a = h.db_snapshot(session_a).await;
        print_evidence(
            "DA-11a",
            "local",
            "web_clients_enabled_false",
            approve_a,
            &h,
            &db_a,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-11a", &h, &db_a, &audit, target_id).await;
        h.shutdown().await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn da_11b_local_user_deleted_during_wait_is_denied_cleanly() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h = DelayedApprovalHarness::start(AuthorizationMode::Local, PdpBehavior::Allow).await;

        let role_id = h.create_role("rbi-da11b").await;
        let target_id = h
            .create_rbi_target(
                "rbi-da11b",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;
        h.assign_target_role(target_id, role_id).await;

        let bob_id = h.create_user("bob").await;
        let bob_auth = h.create_user_token(bob_id, "bob").await;
        h.assign_user_role(bob_id, role_id).await;

        let session_b = h.create_rbi_session(&bob_auth, target_id).await;
        h.wait_for_pending_approval(session_b, "rbi-da11b").await;

        let del_user_resp = h
            .http_client
            .delete(format!(
                "{}/@warpgate/admin/api/users/{}",
                h.base_url(),
                bob_id.0
            ))
            .header("X-Warpgate-Token", &h.admin_token)
            .send()
            .await
            .unwrap();
        assert_eq!(del_user_resp.status(), StatusCode::NO_CONTENT);

        let approve_b = h.admin_approve(session_b, "rbi-da11b").await;
        h.wait_for_rbi_session_settled(session_b).await;

        let db_b = h.db_snapshot(session_b).await;
        print_evidence(
            "DA-11b",
            "local",
            "user_deleted",
            approve_b,
            &h,
            &db_b,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-11b", &h, &db_b, &audit, target_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-12: hybrid/external — PDP returns HTTP 503 during post-approval revalidation
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_12_external_pdp_503_during_post_approval_fails_closed_cleanly() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h =
            DelayedApprovalHarness::start(AuthorizationMode::External, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let expires = OffsetDateTime::now_utc().unix_timestamp() + 300;
        let (alice_auth, _, _) = h
            .create_cookie_session_with_oidc(alice_id, "alice", expires)
            .await;
        let target_id = h
            .create_rbi_target(
                "rbi-da12",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;

        let session_id = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_id, "rbi-da12").await;

        h.pdp
            .as_ref()
            .unwrap()
            .set_behavior(PdpBehavior::ServiceUnavailable);
        let approve_status = h.admin_approve(session_id, "rbi-da12").await;
        h.wait_for_rbi_session_settled(session_id).await;

        let db = h.db_snapshot(session_id).await;
        print_evidence(
            "DA-12",
            "external",
            "pdp_http_503",
            approve_status,
            &h,
            &db,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-12", &h, &db, &audit, target_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-14: WS client already attached during approval wait -> post-approval denial
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_14_ws_attached_during_wait_receives_close_error_with_zero_target_sessions() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h =
            DelayedApprovalHarness::start(AuthorizationMode::External, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let expires = OffsetDateTime::now_utc().unix_timestamp() + 300;
        let (alice_auth, _, _) = h
            .create_cookie_session_with_oidc(alice_id, "alice", expires)
            .await;
        let target_id = h
            .create_rbi_target(
                "rbi-da14",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;

        let session_id = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_id, "rbi-da14").await;

        // Attach WS client WHILE approval is pending so `run_stream_loop` holds an `Arc<RbiSession>`.
        let mut ws = h.connect_ws(&alice_auth, session_id).await;

        // Wait for `awaiting_approval` phase over WS.
        let mut saw_awaiting = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !saw_awaiting {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out waiting for awaiting_approval on WS"
            );
            if let Some(Ok(WsMessage::Text(txt))) =
                tokio::time::timeout(rem, ws.next()).await.unwrap()
            {
                let v: Value = serde_json::from_str(txt.as_str()).unwrap();
                if v.get("type") == Some(&json!("phase"))
                    && v.get("phase") == Some(&json!("awaiting_approval"))
                {
                    saw_awaiting = true;
                }
            }
        }

        // Flip PDP to deny, then admin approves.
        h.pdp.as_ref().unwrap().set_behavior(PdpBehavior::Deny);
        let approve_status = h.admin_approve(session_id, "rbi-da14").await;

        // Observe WS messages until close; expect `phase: closed` with `reason: error`.
        let mut closed_reason: Option<String> = None;
        let close_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let rem = close_deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for WS close on DA-14");
            match tokio::time::timeout(rem, ws.next()).await {
                Ok(Some(Ok(WsMessage::Text(txt)))) => {
                    if let Ok(v) = serde_json::from_str::<Value>(txt.as_str())
                        && v.get("type") == Some(&json!("phase"))
                        && v.get("phase") == Some(&json!("closed"))
                    {
                        closed_reason = v
                            .get("reason")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned);
                    }
                }
                Ok(Some(Ok(WsMessage::Close(_))) | None | Some(Err(_))) => break,
                Ok(Some(Ok(_))) => {}
                Err(_) => panic!("WS did not close promptly"),
            }
        }

        // Inspect DB BEFORE dropping client WS handle and AFTER dropping it.
        let db_before_drop = h.db_snapshot(session_id).await;
        drop(ws);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let db_after_drop = h.db_snapshot(session_id).await;

        eprintln!(
            "[DA-14] ws_closed_reason={closed_reason:?} before_drop={db_before_drop:?} after_drop={db_after_drop:?}"
        );
        print_evidence(
            "DA-14",
            "external",
            "ws_attached_pdp_deny",
            approve_status,
            &h,
            &db_after_drop,
            &audit,
            target_id,
        );

        assert_eq!(closed_reason.as_deref(), Some("error"));
        assert_eq!(
            db_before_drop.target_sessions_total, 0,
            "[DA-14] L17: must have 0 target_sessions even before WS drops"
        );
        assert_clean_denial("DA-14", &h, &db_after_drop, &audit, target_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-13: Native Postgres — ApprovalScope::Target reuse after post-approval denial
    //        AND homonym target delete+recreate must NOT reuse remembered approval
    // ===========================================================================

    struct MockPostgresTransport {
        password: String,
        waited_tx: Option<tokio::sync::oneshot::Sender<()>>,
        denied: bool,
    }

    impl DbAuthTransport for MockPostgresTransport {
        type Error = WarpgateError;
        const PROTOCOL: Protocol = Protocol::Postgres;
        const SUPPORTS_WEB_APPROVAL: bool = false;

        async fn prompt_password(&mut self) -> Result<Option<Secret<String>>, Self::Error> {
            Ok(Some(Secret::new(self.password.clone())))
        }

        async fn send_auth_ok(&mut self, _permit: AuthOkPermit) -> Result<(), Self::Error> {
            Ok(())
        }

        async fn external_url(&mut self) -> Result<url::Url, Self::Error> {
            Ok(url::Url::parse("https://warpgate.example/").unwrap())
        }

        async fn send_web_approval_prompt(
            &mut self,
            _url: &url::Url,
            _identification_string: &str,
        ) -> Result<bool, Self::Error> {
            Ok(false)
        }

        async fn send_denied(&mut self) -> Result<(), Self::Error> {
            self.denied = true;
            Ok(())
        }

        async fn notify_awaiting_admin_approval(
            &mut self,
            _auth_ok: &mut Option<AuthOkPermit>,
        ) -> Result<(), Self::Error> {
            if let Some(tx) = self.waited_tx.take() {
                let _ = tx.send(());
            }
            Ok(())
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn da_13_native_postgres_denied_remembered_approval_is_not_reused_and_homonym_isolated() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h =
            DelayedApprovalHarness::start(AuthorizationMode::External, PdpBehavior::Allow).await;

        // Enable admin approval grace period so ApprovalScope::Target can be remembered.
        let params = Parameters::Entity::get(&h.services.db).await.unwrap();
        let mut am: Parameters::ActiveModel = params.into();
        am.admin_approval_grace_period_seconds = Set(Some(300));
        am.update(&h.services.db).await.unwrap();

        let alice_id = h.create_user("alice").await;
        let password = "SuperSecretPassword123!";
        PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(alice_id),
            argon_hash: Set(hash_password(password)),
        }
        .insert(&h.services.db)
        .await
        .unwrap();

        let role_id = h.create_role("pg-users").await;
        h.assign_user_role(alice_id, role_id).await;

        let pg_opts: TargetOptions = serde_json::from_value(json!({
            "postgres": { "host": "127.0.0.1" }
        }))
        .unwrap();
        let target_id_1 = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(target_id_1),
            name: Set("pg-da13".into()),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Postgres),
            options: Set(serde_json::to_value(&pg_opts).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(true),
            provider: Set(None),
        }
        .insert(&h.services.db)
        .await
        .unwrap();
        h.assign_target_role(target_id_1, role_id).await;

        // Seed a consumed web-user approval with fresh OIDC claims for native protocol AuthZEN.
        let now = OffsetDateTime::now_utc();
        SessionApprovalRequest::Entity::insert(SessionApprovalRequest::ActiveModel {
            session_id: Set(UserSessionId(Uuid::new_v4())),
            node_id: Set(h.services.cluster.node_id),
            kind: Set(ApprovalKind::User),
            target: Set("pg-da13".into()),
            user_id: Set(alice_id),
            username: Set("alice".into()),
            protocol: Set(Protocol::Postgres.to_string()),
            ticket_id: Set(None),
            status: Set(SessionApprovalRequest::ApprovalRequestStatus::Approved),
            started: Set(now),
            resolved_at: Set(Some(now)),
            consumed_at: Set(Some(now)),
            oidc_issuer: Set(Some("https://issuer.example".into())),
            oidc_subject: Set(Some("subject-42".into())),
            oidc_groups: Set(Some(json!(["ops"]))),
            oidc_expires_at: Set(Some(now + time::Duration::minutes(10))),
            ..Default::default()
        })
        .exec(&h.services.db)
        .await
        .unwrap();

        let remote_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();

        // --- Connection 1: Admin approves with scope=Target ("remember"), then PDP denies post-approval ---
        let session_1 = UserSessionId(Uuid::new_v4());
        let (wait1_tx, wait1_rx) = tokio::sync::oneshot::channel();
        let services_1 = h.services.clone();
        let task_1 = tokio::spawn(async move {
            let mut transport = MockPostgresTransport {
                password: password.to_owned(),
                waited_tx: Some(wait1_tx),
                denied: false,
            };
            let res = run_db_authorization(
                &mut transport,
                &services_1,
                session_1,
                AuthSelector::User {
                    username: "alice".into(),
                    target_name: "pg-da13".into(),
                },
                remote_ip,
            )
            .await;
            (res, transport.denied)
        });

        tokio::time::timeout(Duration::from_secs(5), wait1_rx)
            .await
            .expect("Connection 1 must enter admin approval wait")
            .unwrap();
        h.wait_for_pending_approval(session_1, "pg-da13").await;

        // PDP flips to Deny during wait, then admin approves with scope="Target" (remember!).
        h.pdp.as_ref().unwrap().set_behavior(PdpBehavior::Deny);
        let approve_1 = h
            .admin_approve_with_scope(session_1, "pg-da13", "Target")
            .await;
        assert_eq!(approve_1, StatusCode::OK);

        let (res_1, denied_1) = tokio::time::timeout(Duration::from_secs(5), task_1)
            .await
            .unwrap()
            .unwrap();
        assert!(
            res_1.unwrap().is_none(),
            "[DA-13] Connection 1 must be denied"
        );
        assert!(denied_1);

        // --- Connection 2: PDP flips back to Allow within grace period -> MUST NOT bypass admin approval! ---
        h.pdp.as_ref().unwrap().set_behavior(PdpBehavior::Allow);
        let session_2 = UserSessionId(Uuid::new_v4());
        let (wait2_tx, wait2_rx) = tokio::sync::oneshot::channel();
        let services_2 = h.services.clone();
        let task_2 = tokio::spawn(async move {
            let mut transport = MockPostgresTransport {
                password: password.to_owned(),
                waited_tx: Some(wait2_tx),
                denied: false,
            };
            let res = run_db_authorization(
                &mut transport,
                &services_2,
                session_2,
                AuthSelector::User {
                    username: "alice".into(),
                    target_name: "pg-da13".into(),
                },
                remote_ip,
            )
            .await;
            (res, transport.denied)
        });

        let waited_2 = tokio::time::timeout(Duration::from_secs(3), wait2_rx).await;
        let conn2_waited = matches!(waited_2, Ok(Ok(())));
        let db_row_1 = h.db_snapshot(session_1).await;
        eprintln!(
            "[DA-13a] conn1_denied={denied_1} conn1_approval_digest_present={} conn2_required_fresh_approval={conn2_waited}",
            db_row_1.approval_match_digest_present,
        );
        assert!(
            conn2_waited,
            "[DA-13a] L17: Connection 2 MUST NOT bypass admin approval using a remembered approval whose post-approval check failed!"
        );

        // Approve Connection 2 legitimately with scope="Target" so it succeeds and IS remembered for target_id_1.
        h.wait_for_pending_approval(session_2, "pg-da13").await;
        assert_eq!(
            h.admin_approve_with_scope(session_2, "pg-da13", "Target")
                .await,
            StatusCode::OK
        );
        let (res_2, _) = tokio::time::timeout(Duration::from_secs(5), task_2)
            .await
            .unwrap()
            .unwrap();
        assert!(
            res_2.unwrap().is_some(),
            "[DA-13a] Connection 2 should succeed after fresh approval"
        );

        // --- DA-13b: Delete target_id_1 directly in DB (bypassing admin API invalidation)
        // and recreate a NEW target with the SAME name "pg-da13" ---
        TargetRoleAssignment::Entity::delete_many()
            .filter(TargetRoleAssignment::Column::TargetId.eq(target_id_1))
            .exec(&h.services.db)
            .await
            .unwrap();
        Target::Entity::delete_by_id(target_id_1)
            .exec(&h.services.db)
            .await
            .unwrap();
        let target_id_2 = TargetId(Uuid::new_v4());
        Target::ActiveModel {
            id: Set(target_id_2),
            name: Set("pg-da13".into()),
            description: Set("Recreated target with different ID".into()),
            kind: Set(Target::TargetKind::Postgres),
            options: Set(serde_json::to_value(&pg_opts).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(true),
            provider: Set(None),
        }
        .insert(&h.services.db)
        .await
        .unwrap();
        h.assign_target_role(target_id_2, role_id).await;

        let session_3 = UserSessionId(Uuid::new_v4());
        let (wait3_tx, wait3_rx) = tokio::sync::oneshot::channel();
        let services_3 = h.services.clone();
        let task_3 = tokio::spawn(async move {
            let mut transport = MockPostgresTransport {
                password: password.to_owned(),
                waited_tx: Some(wait3_tx),
                denied: false,
            };
            let res = run_db_authorization(
                &mut transport,
                &services_3,
                session_3,
                AuthSelector::User {
                    username: "alice".into(),
                    target_name: "pg-da13".into(),
                },
                remote_ip,
            )
            .await;
            (res, transport.denied)
        });

        let waited_3 = tokio::time::timeout(Duration::from_secs(3), wait3_rx).await;
        let conn3_waited = matches!(waited_3, Ok(Ok(())));
        eprintln!("[DA-13b] homonym_recreated_target_required_fresh_approval={conn3_waited}");
        assert!(
            conn3_waited,
            "[DA-13b] I3: Recreated homonym target with new TargetId MUST NOT inherit remembered ApprovalScope::Target from deleted target!"
        );
        task_3.abort();

        h.shutdown().await;
    }

    // ===========================================================================
    // DA-15: User lockout & API token revocation during approval wait
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_15_user_lockout_and_api_token_revocation_during_wait_are_denied_cleanly() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h = DelayedApprovalHarness::start(AuthorizationMode::Local, PdpBehavior::Allow).await;

        let role_id = h.create_role("rbi-da15").await;
        let target_id = h
            .create_rbi_target(
                "rbi-da15",
                default_rbi_options("https://app.corp.example/"),
                true,
            )
            .await;
        h.assign_target_role(target_id, role_id).await;

        // Subcase A: User locked out during wait.
        let alice_id = h.create_user("alice").await;
        let alice_auth = h.create_user_token(alice_id, "alice").await;
        h.assign_user_role(alice_id, role_id).await;

        let session_a = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_a, "rbi-da15").await;

        let now = OffsetDateTime::now_utc();
        UserLockout::ActiveModel {
            id: Set(Uuid::new_v4()),
            username: Set("alice".into()),
            locked_at: Set(now),
            expires_at: Set(Some(now + time::Duration::minutes(10))),
            failed_attempt_count: Set(5),
            reason: Set("test lockout".into()),
        }
        .insert(&h.services.db)
        .await
        .unwrap();

        let approve_a = h.admin_approve(session_a, "rbi-da15").await;
        h.wait_for_rbi_session_settled(session_a).await;
        let db_a = h.db_snapshot(session_a).await;
        print_evidence(
            "DA-15a",
            "local",
            "user_locked_out",
            approve_a,
            &h,
            &db_a,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-15a", &h, &db_a, &audit, target_id).await;

        // Subcase B: User's API token deleted during wait.
        let bob_id = h.create_user("bob").await;
        let bob_auth = h.create_user_token(bob_id, "bob").await;
        h.assign_user_role(bob_id, role_id).await;

        let session_b = h.create_rbi_session(&bob_auth, target_id).await;
        h.wait_for_pending_approval(session_b, "rbi-da15").await;

        ApiToken::Entity::delete_many()
            .filter(ApiToken::Column::UserId.eq(bob_id))
            .exec(&h.services.db)
            .await
            .unwrap();

        let approve_b = h.admin_approve(session_b, "rbi-da15").await;
        h.wait_for_rbi_session_settled(session_b).await;
        let db_b = h.db_snapshot(session_b).await;
        print_evidence(
            "DA-15b",
            "local",
            "api_token_revoked",
            approve_b,
            &h,
            &db_b,
            &audit,
            target_id,
        );
        assert_clean_denial("DA-15b", &h, &db_b, &audit, target_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-16: Proactive abandonment on role revocation & live admin target PUT
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_16_proactive_abandonment_on_role_revoke_and_target_update() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h = DelayedApprovalHarness::start(AuthorizationMode::Local, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let alice_auth = h.create_user_token(alice_id, "alice").await;
        let role_id = h.create_role("rbi-da16").await;
        h.assign_user_role(alice_id, role_id).await;
        let target_id = h
            .create_rbi_target(
                "rbi-da16",
                default_rbi_options("https://app-v1.corp.example/"),
                true,
            )
            .await;
        h.assign_target_role(target_id, role_id).await;

        // Part A: PUT /@warpgate/admin/api/targets/:id proactively abandons pending approval.
        let session_a = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_a, "rbi-da16").await;

        let update_req = json!({
            "name": "rbi-da16",
            "description": "Updated URL",
            "options": {
                "kind": "RemoteBrowser",
                "url": "https://app-v2.corp.example/",
                "allowed_origins": [],
                "allow_private_egress": false,
                "tls": { "mode": "Preferred", "verify": true },
                "transfer_policy": { "clipboard": "disabled", "upload": false, "download": false, "print": false },
                "session_limits": {}
            },
            "rate_limit_bytes_per_second": null,
            "group_id": null,
            "ticket_max_duration_seconds": null,
            "ticket_requests_disabled": false,
            "ticket_require_approval": false,
            "require_approval": true,
            "ticket_max_uses": null
        });
        let put_resp = h
            .http_client
            .put(format!(
                "{}/@warpgate/admin/api/targets/{}",
                h.base_url(),
                target_id.0
            ))
            .header("X-Warpgate-Token", &h.admin_token)
            .json(&update_req)
            .send()
            .await
            .unwrap();
        assert_eq!(put_resp.status(), StatusCode::OK);

        // Pending approval was proactively abandoned -> approve endpoint must return 404.
        let approve_a = h.admin_approve(session_a, "rbi-da16").await;
        assert_eq!(approve_a, StatusCode::NOT_FOUND);
        h.wait_for_rbi_session_settled(session_a).await;
        let db_a = h.db_snapshot(session_a).await;
        print_evidence(
            "DA-16a",
            "local",
            "proactive_abandon_on_put_target",
            approve_a,
            &h,
            &db_a,
            &audit,
            target_id,
        );
        assert_eq!(db_a.approval_status.as_deref(), Some("Abandoned"));
        assert_clean_denial("DA-16a", &h, &db_a, &audit, target_id).await;

        // Part B: Role revocation + close_sessions_without_role_access proactively abandons pending approval.
        let session_b = h.create_rbi_session(&alice_auth, target_id).await;
        h.wait_for_pending_approval(session_b, "rbi-da16").await;
        h.revoke_user_role(alice_id, role_id).await;
        h.services
            .close_sessions_without_role_access()
            .await
            .unwrap();

        let approve_b = h.admin_approve(session_b, "rbi-da16").await;
        assert_eq!(approve_b, StatusCode::NOT_FOUND);
        h.wait_for_rbi_session_settled(session_b).await;
        let db_b = h.db_snapshot(session_b).await;
        print_evidence(
            "DA-16b",
            "local",
            "proactive_abandon_on_role_revoke",
            approve_b,
            &h,
            &db_b,
            &audit,
            target_id,
        );
        assert_eq!(db_b.approval_status.as_deref(), Some("Abandoned"));
        assert_clean_denial("DA-16b", &h, &db_b, &audit, target_id).await;
        h.shutdown().await;
    }

    // ===========================================================================
    // DA-17: Web-SSH delayed admin approval mutation (multi-protocol web client)
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn da_17_web_ssh_role_revoked_during_approval_wait_is_denied_cleanly() {
        let audit = CapturedAuditEvents::default();
        let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
        let h = DelayedApprovalHarness::start(AuthorizationMode::Local, PdpBehavior::Allow).await;

        let alice_id = h.create_user("alice").await;
        let alice_auth = h.create_user_token(alice_id, "alice").await;
        let role_id = h.create_role("web-ssh-users").await;
        h.assign_user_role(alice_id, role_id).await;

        let ssh_target_id = TargetId(Uuid::new_v4());
        let ssh_opts: TargetOptions = serde_json::from_value(json!({
            "ssh": { "host": "127.0.0.1", "port": 2222 }
        }))
        .unwrap();
        Target::ActiveModel {
            id: Set(ssh_target_id),
            name: Set("ssh-da17".into()),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Ssh),
            options: Set(serde_json::to_value(&ssh_opts).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(true),
            provider: Set(None),
        }
        .insert(&h.services.db)
        .await
        .unwrap();
        h.assign_target_role(ssh_target_id, role_id).await;

        let token = match &alice_auth {
            ClientAuth::Token(t) => t,
            ClientAuth::Cookie(_) => unreachable!(),
        };
        let create_resp = h
            .http_client
            .post(format!("{}/@warpgate/api/web-ssh/sessions", h.base_url()))
            .header("X-Warpgate-Token", token)
            .json(&json!({ "target_id": ssh_target_id.0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::CREATED);
        let body: Value = create_resp.json().await.unwrap();
        let session_id =
            UserSessionId(Uuid::parse_str(body["session_id"].as_str().unwrap()).unwrap());

        h.wait_for_pending_approval(session_id, "ssh-da17").await;
        h.revoke_user_role(alice_id, role_id).await;
        let approve_status = h.admin_approve(session_id, "ssh-da17").await;
        assert_eq!(approve_status, StatusCode::OK);

        // Wait for provisional UserSession to be discarded.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let db = h.db_snapshot(session_id).await;
            if !db.user_session_exists {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "[DA-17] timed out waiting for denied Web-SSH provisional session to be discarded: {db:?}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let db = h.db_snapshot(session_id).await;
        print_evidence(
            "DA-17",
            "local(web-ssh)",
            "revoke_local_role",
            approve_status,
            &h,
            &db,
            &audit,
            ssh_target_id,
        );
        assert_eq!(db.target_sessions_total, 0);
        assert!(!db.user_session_exists);
        assert_eq!(audit.count_target_session_started(ssh_target_id), 0);
        h.shutdown().await;
    }

    // ===========================================================================
    // Lot 2.1 (rbi-egress-auth): AuthZEN external + require_approval gating,
    // Admin API 400 validation / encrypted-envelope edit, and live session
    // revocation + approval invalidation in both Local & External modes
    // ===========================================================================

    #[tokio::test(flavor = "current_thread")]
    async fn rbi_egress_auth_authzen_gating_admin_api_validation_and_live_revocation() {
        use warpgate_common::{
            MaybeSecretRef, RemoteBrowserBearerAuth, RemoteBrowserEgressAuth, RemoteBrowserHttpAuth,
        };

        for mode in [AuthorizationMode::Local, AuthorizationMode::External] {
            let audit = CapturedAuditEvents::default();
            let _sub = tracing::subscriber::set_default(Registry::default().with(audit.clone()));
            let h = DelayedApprovalHarness::start(mode, PdpBehavior::Allow).await;

            let alice_id = h.create_user("alice").await;
            let (alice_auth, role_id) = if mode == AuthorizationMode::Local {
                let role_id = h.create_role("rbi-egress-local").await;
                h.assign_user_role(alice_id, role_id).await;
                (h.create_user_token(alice_id, "alice").await, Some(role_id))
            } else {
                let expires = OffsetDateTime::now_utc().unix_timestamp() + 300;
                let (auth, _, _) = h
                    .create_cookie_session_with_oidc(alice_id, "alice", expires)
                    .await;
                (auth, None)
            };

            // 1. Denied / unapproved session MUST NEVER resolve egress_auth secrets.
            let mut gated_opts = default_rbi_options("https://app.corp.example/");
            gated_opts.egress_auth = RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                    token: "secret://missing-vault/kv/app#token"
                        .parse::<MaybeSecretRef>()
                        .unwrap(),
                }),
                client_certificate: None,
            };
            let gated_target_id = h
                .create_rbi_target("rbi-egress-gated", gated_opts, true)
                .await;
            if let Some(rid) = role_id {
                h.assign_target_role(gated_target_id, rid).await;
            }

            let gated_sid = h.create_rbi_session(&alice_auth, gated_target_id).await;
            h.wait_for_pending_approval(gated_sid, "rbi-egress-gated")
                .await;

            if mode == AuthorizationMode::External {
                h.pdp.as_ref().unwrap().set_behavior(PdpBehavior::Deny);
            } else {
                h.revoke_user_role(alice_id, role_id.unwrap()).await;
            }
            let approve_status = h.admin_approve(gated_sid, "rbi-egress-gated").await;
            assert_eq!(approve_status, StatusCode::OK);
            h.wait_for_rbi_session_settled(gated_sid).await;

            assert_eq!(
                h.runtime.spawn_count(),
                0,
                "{mode:?}: denied session must never spawn sandbox"
            );
            let egress_audit_count = audit
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|e| {
                    matches!(
                        e.get("event").map(String::as_str),
                        Some("rbi_egress_auth_configured" | "rbi_egress_auth_failed")
                    )
                })
                .count();
            assert_eq!(
                egress_audit_count, 0,
                "{mode:?}: denied/unapproved session must NEVER resolve egress_auth secrets"
            );

            // Restore access for next checks.
            if mode == AuthorizationMode::External {
                h.pdp.as_ref().unwrap().set_behavior(PdpBehavior::Allow);
            } else {
                h.assign_user_role(alice_id, role_id.unwrap()).await;
            }

            // 2. Admin API rejects private key pasted in client_certificate.certificate and http:// target with 400.
            let fake_key_pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END PRIVATE KEY-----\n";
            let bad_cert_resp = h
                .http_client
                .post(format!("{}/@warpgate/admin/api/targets", h.base_url()))
                .header("X-Warpgate-Token", &h.admin_token)
                .json(&json!({
                    "name": "rbi-bad-cert-api",
                    "ticket_requests_disabled": false,
                    "ticket_require_approval": false,
                    "require_approval": false,
                    "options": {
                        "kind": "RemoteBrowser",
                        "url": "https://app.corp.example",
                        "egress_auth": {
                            "http": { "kind": "None" },
                            "client_certificate": {
                                "certificate": fake_key_pem,
                                "private_key": fake_key_pem,
                            }
                        }
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad_cert_resp.status(), StatusCode::BAD_REQUEST);
            let bad_cert_body = bad_cert_resp.text().await.unwrap();
            assert!(
                bad_cert_body.contains("options.egress_auth"),
                "unexpected 400 body: {bad_cert_body}"
            );

            let bad_http_resp = h
                .http_client
                .post(format!("{}/@warpgate/admin/api/targets", h.base_url()))
                .header("X-Warpgate-Token", &h.admin_token)
                .json(&json!({
                    "name": "rbi-bad-http-api",
                    "ticket_requests_disabled": false,
                    "ticket_require_approval": false,
                    "require_approval": false,
                    "options": {
                        "kind": "RemoteBrowser",
                        "url": "http://app.corp.example",
                        "egress_auth": {
                            "http": { "kind": "Bearer", "token": "tok-123" }
                        }
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad_http_resp.status(), StatusCode::BAD_REQUEST);
            let bad_http_body = bad_http_resp.text().await.unwrap();
            assert!(
                bad_http_body.contains("options.egress_auth"),
                "unexpected 400 body: {bad_http_body}"
            );

            // 3. Create valid RBI target with inline Bearer token via Admin API.
            let create_resp = h
                .http_client
                .post(format!("{}/@warpgate/admin/api/targets", h.base_url()))
                .header("X-Warpgate-Token", &h.admin_token)
                .json(&json!({
                    "name": "rbi-egress-live",
                    "description": "v1",
                    "ticket_requests_disabled": false,
                    "ticket_require_approval": false,
                    "require_approval": false,
                    "options": {
                        "kind": "RemoteBrowser",
                        "url": "https://app.corp.example",
                        "egress_auth": {
                            "http": { "kind": "Bearer", "token": "super-live-secret-token" }
                        }
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(create_resp.status(), StatusCode::CREATED);
            let created_target: Value = create_resp.json().await.unwrap();
            let live_target_id =
                TargetId(Uuid::parse_str(created_target["id"].as_str().unwrap()).unwrap());
            if let Some(rid) = role_id {
                h.assign_target_role(live_target_id, rid).await;
            }

            // Launch an active RBI session and wait for sandbox spawn.
            let active_sid = h.create_rbi_session(&alice_auth, live_target_id).await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if h.runtime.spawn_count() >= 1 {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{mode:?}: timed out waiting for active RBI sandbox launch"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                h.rbi_manager
                    .list_sessions_for_user(alice_id)
                    .await
                    .iter()
                    .any(|s| s.id() == active_sid),
                "{mode:?}: RBI session must be active before target edit"
            );

            // Verify TargetSession snapshot in DB is redacted (zero secret value).
            let target_sessions = TargetSession::Entity::find()
                .filter(TargetSession::Column::UserSessionId.eq(active_sid))
                .all(&h.services.db)
                .await
                .unwrap();
            assert_eq!(target_sessions.len(), 1);
            let snap_str = serde_json::to_string(&target_sessions[0].target_snapshot).unwrap();
            assert!(
                !snap_str.contains("super-live-secret-token"),
                "TargetSession snapshot must never contain inline egress_auth secrets"
            );

            // 4. Update target via Admin API (echoing back unchanged encrypted inline token) ->
            //    MUST succeed (200 OK) AND immediately revoke the active RBI session!
            let mut update_payload = created_target.clone();
            update_payload["description"] = json!("v2-rotated");
            let put_resp = h
                .http_client
                .put(format!(
                    "{}/@warpgate/admin/api/targets/{}",
                    h.base_url(),
                    live_target_id.0
                ))
                .header("X-Warpgate-Token", &h.admin_token)
                .json(&update_payload)
                .send()
                .await
                .unwrap();
            assert_eq!(
                put_resp.status(),
                StatusCode::OK,
                "{mode:?}: updating target with unchanged encrypted inline secret must succeed"
            );

            // Active RBI session MUST be immediately revoked & removed from RbiClientManager.
            let revoke_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                if !h
                    .rbi_manager
                    .list_sessions_for_user(alice_id)
                    .await
                    .iter()
                    .any(|s| s.id() == active_sid)
                {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < revoke_deadline,
                    "{mode:?}: active RBI session was NOT revoked after target egress_auth update"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }

            // 5. Updating a target with egress_auth while an admin approval is pending MUST invalidate
            //    the pending approval in both Local and External modes.
            let pending_create = h
                .http_client
                .post(format!("{}/@warpgate/admin/api/targets", h.base_url()))
                .header("X-Warpgate-Token", &h.admin_token)
                .json(&json!({
                    "name": "rbi-egress-pending",
                    "ticket_requests_disabled": false,
                    "ticket_require_approval": false,
                    "require_approval": true,
                    "options": {
                        "kind": "RemoteBrowser",
                        "url": "https://app.corp.example",
                        "egress_auth": {
                            "http": { "kind": "Bearer", "token": "pending-tok-1" }
                        }
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(pending_create.status(), StatusCode::CREATED);
            let pending_target: Value = pending_create.json().await.unwrap();
            let pending_target_id =
                TargetId(Uuid::parse_str(pending_target["id"].as_str().unwrap()).unwrap());
            if let Some(rid) = role_id {
                h.assign_target_role(pending_target_id, rid).await;
            }

            let pending_sid = h.create_rbi_session(&alice_auth, pending_target_id).await;
            h.wait_for_pending_approval(pending_sid, "rbi-egress-pending")
                .await;

            let mut rotated_pending = pending_target.clone();
            rotated_pending["options"]["egress_auth"]["http"]["token"] = json!("pending-tok-2");
            let put_pending = h
                .http_client
                .put(format!(
                    "{}/@warpgate/admin/api/targets/{}",
                    h.base_url(),
                    pending_target_id.0
                ))
                .header("X-Warpgate-Token", &h.admin_token)
                .json(&rotated_pending)
                .send()
                .await
                .unwrap();
            assert_eq!(put_pending.status(), StatusCode::OK);

            // Pending approval must be invalidated (no longer Pending) and session settled cleanly.
            h.wait_for_rbi_session_settled(pending_sid).await;
            let approval_row = SessionApprovalRequest::Entity::find()
                .filter(SessionApprovalRequest::Column::SessionId.eq(pending_sid))
                .one(&h.services.db)
                .await
                .unwrap()
                .unwrap();
            assert_ne!(
                approval_row.status,
                SessionApprovalRequest::ApprovalRequestStatus::Pending,
                "{mode:?}: pending approval must be invalidated when target egress_auth changes"
            );

            h.shutdown().await;
        }
    }
}
