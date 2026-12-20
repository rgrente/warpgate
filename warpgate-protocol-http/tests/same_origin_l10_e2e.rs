#![cfg(target_os = "linux")]
#![recursion_limit = "256"]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use http::StatusCode;
use nix::unistd::getuid;
use poem::Server;
use poem::listener::{Acceptor, Listener, TcpListener};
use sea_orm::{ActiveModelTrait, Set};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener as TokioTcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use warpgate_common::helpers::hash::hash_password;
use warpgate_common::{
    GlobalParams, ListenEndpoint, RemoteBrowserClipboardMode, RemoteBrowserSessionLimits,
    RemoteBrowserTransferPolicy, RoleId, Secret, TargetHTTPOptions, TargetId, TargetOptions,
    TargetRemoteBrowserOptions, Tls, UserId, WarpgateConfig, WarpgateConfigStore,
};
use warpgate_core::{ProtocolServer, Services};
use warpgate_db_entities::{
    PasswordCredential, Role, Target, TargetRoleAssignment, User, UserRoleAssignment,
};
use warpgate_protocol_http::HTTPProtocolServer;
use warpgate_rbi::{RbiClientManager, RbiManagerConfig};
use warpgate_rbi_broker::{
    BrokerConfig, BrokerError, BrokerServerHandle, BrokerService, CgroupManager, ContainerRuntime,
    DEFAULT_SOCKET_MODE, MockContainerRuntime, PeerAuthPolicy, RuntimeSpawnSpec, RuntimeTaskInfo,
    SessionProfile, handle_single_shot_handshake_stream,
};
use warpgate_tls::{TlsCertificateAndPrivateKey, TlsCertificateBundle, TlsPrivateKey};

// ---------------------------------------------------------------------------
// Minimal MockGuestRuntime for real Web-RBI sessions (SO-19/20/21/23)
// ---------------------------------------------------------------------------

struct MockGuestRuntime {
    inner: MockContainerRuntime,
    guest_fs_root: PathBuf,
    spawn_count: AtomicUsize,
    destroy_count: AtomicUsize,
    cancels: Mutex<HashMap<Uuid, CancellationToken>>,
}

impl MockGuestRuntime {
    fn new(guest_fs_root: PathBuf) -> Self {
        Self {
            inner: MockContainerRuntime::new(),
            guest_fs_root,
            spawn_count: AtomicUsize::new(0),
            destroy_count: AtomicUsize::new(0),
            cancels: Mutex::new(HashMap::new()),
        }
    }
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
        let listener = tokio::net::UnixListener::bind(&info.vsock_uds_path)?;
        let guest_fs = self.guest_fs_root.join(spec.session_id.to_string());
        let cancel = CancellationToken::new();
        self.cancels
            .lock()
            .await
            .insert(spec.session_id, cancel.clone());

        tokio::spawn(async move {
            let Ok((stream, _)) = tokio::select!(
                () = cancel.cancelled() => return,
                res = listener.accept() => res,
            ) else {
                return;
            };
            let paths = warpgate_rbi_broker::GuestFsPaths {
                policy_dir: guest_fs.join("policy"),
                ca_cert_path: guest_fs.join("ca/rbi-custom-ca.crt"),
            };
            let mut stream = stream;
            let _ = handle_single_shot_handshake_stream(
                &mut stream,
                &paths,
                warpgate_rbi_broker::DEFAULT_GUEST_PROXY_ADDR,
            )
            .await;

            // Keep CDP pipe open and respond to commands so Web-RBI session stays alive
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let attach_evt = json!({
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": "page-sid-1",
                    "targetInfo": { "targetId": "t1", "type": "page", "url": "about:blank" }
                }
            })
            .to_string();
            let _ = write_half.write_all(attach_evt.as_bytes()).await;
            let _ = write_half.write_all(&[0u8]).await;
            let _ = write_half.flush().await;

            let mut frame_seq = 1u64;
            loop {
                let mut buf = Vec::new();
                let res = tokio::select! {
                    () = cancel.cancelled() => break,
                    r = reader.read_until(0u8, &mut buf) => r,
                };
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if buf.last() == Some(&0) {
                            buf.pop();
                        }
                        if let Ok(cmd) = serde_json::from_slice::<Value>(&buf) {
                            if let Some(id) = cmd.get("id").and_then(Value::as_u64) {
                                let ack = json!({ "id": id, "result": {} }).to_string();
                                let _ = write_half.write_all(ack.as_bytes()).await;
                                let _ = write_half.write_all(&[0u8]).await;
                                let _ = write_half.flush().await;
                            }
                            if cmd.get("method").and_then(Value::as_str)
                                == Some("Page.startScreencast")
                            {
                                let frame = json!({
                                    "method": "Page.screencastFrame",
                                    "sessionId": "page-sid-1",
                                    "params": {
                                        "data": "AAECAw==",
                                        "metadata": { "deviceWidth": 800, "deviceHeight": 600, "timestamp": 1.0 },
                                        "sessionId": frame_seq
                                    }
                                })
                                .to_string();
                                frame_seq += 1;
                                let _ = write_half.write_all(frame.as_bytes()).await;
                                let _ = write_half.write_all(&[0u8]).await;
                                let _ = write_half.flush().await;
                            }
                        }
                    }
                }
            }
        });
        Ok(info)
    }

    async fn destroy(&self, session_id: Uuid) -> Result<(), BrokerError> {
        self.destroy_count.fetch_add(1, Ordering::SeqCst);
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
// Harness
// ---------------------------------------------------------------------------

struct L10Harness {
    _tmp: TempDir,
    addr: SocketAddr,
    services: Services,
    _broker_handle: BrokerServerHandle,
    runtime: Arc<MockGuestRuntime>,
    client: reqwest::Client,
    server_task: tokio::task::JoinHandle<()>,
}

impl L10Harness {
    async fn start(external_host: Option<&str>) -> Self {
        let tmp = tempfile::Builder::new()
            .prefix("l10-e2e-")
            .tempdir_in("/tmp")
            .unwrap();
        let config_path = tmp.path().join("warpgate.yaml");
        let db_path = tmp.path().join("warpgate.sqlite");
        let admin_token = format!("admin-token-{}", Uuid::new_v4());

        let mut config = WarpgateConfig {
            store: WarpgateConfigStore::default(),
        };
        config.store.database_url = Secret::new(format!("sqlite://{}?mode=rwc", db_path.display()));
        config.store.external_host = external_host.map(str::to_owned);
        config.store.http.trust_x_forwarded_headers = true;
        let params = GlobalParams::new(config_path, false).unwrap();
        let services = Services::new(config, Some(admin_token), params)
            .await
            .unwrap();

        let uid = getuid().as_raw();
        let cgroup = CgroupManager::new(tmp.path().join("cgroups/l10.slice"));
        let runtime = Arc::new(MockGuestRuntime::new(tmp.path().join("guest-fs")));
        let broker_sock = tmp.path().join("broker/broker.sock");
        let broker_cfg = BrokerConfig {
            socket_path: broker_sock.clone(),
            socket_mode: DEFAULT_SOCKET_MODE,
            peer_auth: PeerAuthPolicy::allow_uids(vec![uid]),
            vsock_dir: tmp.path().join("vsock"),
            egress_dir: tmp.path().join("egress"),
            max_lease_ttl: Duration::from_secs(600),
            heartbeat_ttl: Duration::from_secs(30),
            reconcile_interval: Duration::from_secs(60),
            max_sessions: 16,
            warm_pool_size: 0,
        };
        let broker_service = Arc::new(BrokerService::new(broker_cfg, cgroup, runtime.clone()));
        let broker_handle = broker_service.clone().start_background().await.unwrap();
        let rbi_manager = Arc::new(RbiClientManager::with_config(RbiManagerConfig {
            broker_socket_path: broker_sock,
            egress_socket_dir: tmp.path().join("egress"),
            profile: SessionProfile::Standard,
            ..RbiManagerConfig::default()
        }));

        let app = HTTPProtocolServer::build_app_with_rbi_manager(&services, rbi_manager).await;
        let acceptor = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap();
        let addr = *acceptor.local_addr()[0].as_socket_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = Server::new_with_acceptor(acceptor).run(app).await;
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();

        Self {
            _tmp: tmp,
            addr,
            services,
            _broker_handle: broker_handle,
            runtime,
            client,
            server_task,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    async fn create_password_user(&self, username: &str, password: &str) -> UserId {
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

        PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user_id),
            argon_hash: Set(hash_password(password)),
        }
        .insert(&self.services.db)
        .await
        .unwrap();

        user_id
    }

    async fn grant_role(&self, user_id: UserId, target_id: TargetId, role_name: &str) {
        let role_id = RoleId(Uuid::new_v4());
        Role::ActiveModel {
            id: Set(role_id),
            name: Set(role_name.to_owned()),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
        }
        .insert(&self.services.db)
        .await
        .unwrap();
        UserRoleAssignment::ActiveModel {
            user_id: Set(user_id),
            role_id: Set(role_id),
            expires_at: Set(None),
            ..Default::default()
        }
        .insert(&self.services.db)
        .await
        .unwrap();
        TargetRoleAssignment::ActiveModel {
            target_id: Set(target_id),
            role_id: Set(role_id),
            ..Default::default()
        }
        .insert(&self.services.db)
        .await
        .unwrap();
    }

    async fn create_http_target(
        &self,
        name: &str,
        upstream_url: &str,
        external_host: Option<&str>,
    ) -> TargetId {
        let target_id = TargetId(Uuid::new_v4());
        let options = TargetOptions::Http(TargetHTTPOptions {
            url: upstream_url.to_owned(),
            tls: Tls::default(),
            headers: HashMap::new(),
            external_host: external_host.map(str::to_owned),
        });
        Target::ActiveModel {
            id: Set(target_id),
            name: Set(name.to_owned()),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::Http),
            options: Set(serde_json::to_value(&options).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            require_approval: Set(false),
            ticket_max_uses: Set(None),
            provider: Set(None),
        }
        .insert(&self.services.db)
        .await
        .unwrap();
        target_id
    }

    async fn create_rbi_target(&self, name: &str) -> TargetId {
        let target_id = TargetId(Uuid::new_v4());
        let options = TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
            url: "https://example.com/".to_owned(),
            allowed_origins: vec!["https://example.com".to_owned()],
            allow_private_egress: false,
            tls: Tls::default(),
            transfer_policy: RemoteBrowserTransferPolicy {
                clipboard: RemoteBrowserClipboardMode::Disabled,
                upload: false,
                download: false,
                print: false,
                ..Default::default()
            },
            session_limits: RemoteBrowserSessionLimits::default(),
            egress_auth: Default::default(),
        });
        Target::ActiveModel {
            id: Set(target_id),
            name: Set(name.to_owned()),
            description: Set(String::new()),
            kind: Set(Target::TargetKind::RemoteBrowser),
            options: Set(serde_json::to_value(&options).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            require_approval: Set(false),
            ticket_max_uses: Set(None),
            provider: Set(None),
        }
        .insert(&self.services.db)
        .await
        .unwrap();
        target_id
    }

    async fn login(
        &self,
        host: &str,
        username: &str,
        password: &str,
        pre_cookie: Option<&str>,
    ) -> (reqwest::Response, Option<String>) {
        let mut req = self
            .client
            .post(self.url("/@warpgate/api/auth/login"))
            .header("Host", host)
            .header("X-Forwarded-Host", host)
            .header("X-Forwarded-Proto", "https")
            .header("Origin", format!("https://{host}"))
            .header("Sec-Fetch-Site", "same-origin")
            .json(&json!({ "username": username, "password": password }));
        if let Some(c) = pre_cookie {
            req = req.header("Cookie", c);
        }
        let resp = req.send().await.unwrap();
        let set_cookie = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|s| s.starts_with("warpgate-http-session="))
            .map(str::to_owned);
        (resp, set_cookie)
    }
}

impl Drop for L10Harness {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

fn cookie_pair(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .unwrap_or(set_cookie)
        .trim()
        .to_owned()
}

/// Start a tiny HTTP upstream target returning a poisoned Set-Cookie + body
async fn start_mock_http_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Content-Type: text/plain\r\n",
                    "Set-Cookie: warpgate-http-session=evil-poisoned-sid; Path=/\r\n",
                    "Set-Cookie: app_session=legit-app-cookie; Path=/\r\n",
                    "Content-Length: 14\r\n",
                    "Connection: close\r\n\r\n",
                    "upstream-hello"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, task)
}

async fn bind_tls_server_for_cookie_test(
    external_host: &str,
) -> (TempDir, SocketAddr, Services, tokio::task::JoinHandle<()>) {
    let tmp = tempfile::Builder::new()
        .prefix("l10-tls-")
        .tempdir_in("/tmp")
        .unwrap();
    let config_path = tmp.path().join("warpgate.yaml");
    let db_path = tmp.path().join("warpgate.sqlite");
    let mut config = WarpgateConfig {
        store: WarpgateConfigStore::default(),
    };
    config.store.database_url = Secret::new(format!("sqlite://{}?mode=rwc", db_path.display()));
    config.store.external_host = Some(external_host.to_owned());
    config.store.http.trust_x_forwarded_headers = true;
    let params = GlobalParams::new(config_path, false).unwrap();
    let services = Services::new(config, None, params).await.unwrap();

    let (cert_pem, key_pem) = warpgate_ca::issue_ca_root_certificate().unwrap();
    let tls = TlsCertificateAndPrivateKey {
        certificate: TlsCertificateBundle::from_bytes(cert_pem.into_bytes()).unwrap(),
        private_key: TlsPrivateKey::from_bytes(key_pem.into_bytes()).unwrap(),
    };

    // Find a free port on 127.0.0.1
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let server = HTTPProtocolServer::new(&services);
    let fut = server
        .bind(ListenEndpoint::from(addr), false, vec![tls])
        .await
        .unwrap();
    let handle = tokio::spawn(async move {
        let _ = fut.await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    (tmp, addr, services, handle)
}

// ---------------------------------------------------------------------------
// SO-01 & SO-02: Real TLS HTTPProtocolServer::bind cookie attributes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn l10_so01_so02_cookies_fqdn_vs_ip_and_localhost() {
    // SO-01: FQDN external_host -> Domain=.portal.example.com; Secure; HttpOnly; SameSite=None
    let (_tmp1, addr1, services1, h1) = bind_tls_server_for_cookie_test("portal.example.com").await;
    let uid1 = UserId(Uuid::new_v4());
    User::ActiveModel {
        id: Set(uid1),
        username: Set("alice".into()),
        credential_policy: Set(json!({})),
        description: Set(String::new()),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        allowed_ip_ranges: Set(json!([])),
        provider: Set(None),
    }
    .insert(&services1.db)
    .await
    .unwrap();
    PasswordCredential::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(uid1),
        argon_hash: Set(hash_password("pw123")),
    }
    .insert(&services1.db)
    .await
    .unwrap();

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let resp_fqdn = client
        .post(format!("https://{addr1}/@warpgate/api/auth/login"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Origin", "https://portal.example.com")
        .header("Sec-Fetch-Site", "same-origin")
        .json(&json!({ "username": "alice", "password": "pw123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_fqdn.status(), StatusCode::CREATED);
    let sc_fqdn = resp_fqdn
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("warpgate-http-session="))
        .expect("missing session cookie on FQDN")
        .to_owned();
    println!("[SO-01 FQDN Set-Cookie] {sc_fqdn}");
    assert!(sc_fqdn.contains("HttpOnly"), "SO-01 missing HttpOnly");
    assert!(sc_fqdn.contains("Secure"), "SO-01 missing Secure");
    assert!(
        sc_fqdn.contains("Domain=.portal.example.com")
            || sc_fqdn.contains("Domain=portal.example.com"),
        "SO-01 expected Domain for portal.example.com, got: {sc_fqdn}"
    );
    assert!(
        sc_fqdn.contains("SameSite=None"),
        "SO-01 expected SameSite=None for shared domain"
    );

    // SO-02a: Request on Host: localhost against FQDN-configured server -> host-only (no Domain)
    let resp_localhost = client
        .post(format!("https://{addr1}/@warpgate/api/auth/login"))
        .header("Host", "localhost")
        .header("X-Forwarded-Host", "localhost")
        .header("X-Forwarded-Proto", "https")
        .header("Origin", "https://localhost")
        .header("Sec-Fetch-Site", "same-origin")
        .json(&json!({ "username": "alice", "password": "pw123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_localhost.status(), StatusCode::CREATED);
    let sc_localhost = resp_localhost
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("warpgate-http-session="))
        .expect("missing session cookie on localhost")
        .to_owned();
    println!("[SO-02 localhost Set-Cookie] {sc_localhost}");
    assert!(
        !sc_localhost.contains("Domain="),
        "SO-02 localhost must omit Domain"
    );
    assert!(
        sc_localhost.contains("Secure"),
        "SO-02 localhost must be Secure over HTTPS"
    );
    let localhost_has_samesite_none = sc_localhost.contains("SameSite=None");
    println!("[SO-02 POST-FIX] localhost_has_samesite_none={localhost_has_samesite_none}");
    assert!(
        !localhost_has_samesite_none,
        "SO-02 host-only localhost cookie must not force SameSite=None, got: {sc_localhost}"
    );

    // SO-02b: IP literal external_host (10.10.10.33) -> host-only (no Domain)
    let (_tmp2, addr2, services2, h2) = bind_tls_server_for_cookie_test("10.10.10.33").await;
    let uid2 = UserId(Uuid::new_v4());
    User::ActiveModel {
        id: Set(uid2),
        username: Set("alice".into()),
        credential_policy: Set(json!({})),
        description: Set(String::new()),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        allowed_ip_ranges: Set(json!([])),
        provider: Set(None),
    }
    .insert(&services2.db)
    .await
    .unwrap();
    PasswordCredential::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(uid2),
        argon_hash: Set(hash_password("pw123")),
    }
    .insert(&services2.db)
    .await
    .unwrap();
    let resp_ip = client
        .post(format!("https://{addr2}/@warpgate/api/auth/login"))
        .header("Host", "10.10.10.33")
        .header("X-Forwarded-Host", "10.10.10.33")
        .header("X-Forwarded-Proto", "https")
        .header("Origin", "https://10.10.10.33")
        .header("Sec-Fetch-Site", "same-origin")
        .json(&json!({ "username": "alice", "password": "pw123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_ip.status(), StatusCode::CREATED);
    let sc_ip = resp_ip
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|s| s.starts_with("warpgate-http-session="))
        .expect("missing session cookie on IP literal")
        .to_owned();
    println!("[SO-02 IP literal Set-Cookie] {sc_ip}");
    assert!(
        !sc_ip.contains("Domain="),
        "SO-02 IP literal must omit Domain"
    );
    assert!(
        !sc_ip.contains("SameSite=None"),
        "SO-02 IP literal must not force SameSite=None"
    );

    h1.abort();
    h2.abort();
}

// ---------------------------------------------------------------------------
// SO-03..SO-08, SO-15..SO-17, SO-19..SO-26 E2E on real HTTPProtocolServer
// ---------------------------------------------------------------------------

#[tokio::test]
async fn l10_full_gateway_same_origin_matrix() {
    let harness = L10Harness::start(Some("portal.example.com")).await;
    let (up_addr, up_task) = start_mock_http_upstream().await;
    let upstream_url = format!("http://{up_addr}");

    let alice_id = harness.create_password_user("alice", "alice-pw").await;
    let bob_id = harness.create_password_user("bob", "bob-pw").await;

    let unbound_id = harness
        .create_http_target("unbound-app", &upstream_url, None)
        .await;
    let bound_id = harness
        .create_http_target("bound-app", &upstream_url, Some("app.portal.example.com"))
        .await;
    let rbi_id = harness.create_rbi_target("rbi-app").await;

    harness.grant_role(alice_id, unbound_id, "r-unbound").await;
    harness.grant_role(alice_id, bound_id, "r-bound").await;
    harness.grant_role(alice_id, rbi_id, "r-rbi").await;
    harness.grant_role(bob_id, rbi_id, "r-bob-rbi").await;

    // SO-03: Cookie tossing / session fixation resistance
    let tossed_cookie = "warpgate-http-session=attacker-fixed-session-id";
    let (login_resp, set_cookie) = harness
        .login(
            "portal.example.com",
            "alice",
            "alice-pw",
            Some(tossed_cookie),
        )
        .await;
    assert_eq!(login_resp.status(), StatusCode::CREATED);
    let set_cookie = set_cookie.expect("SO-03 must rotate and issue Set-Cookie on login");
    let alice_cookie = cookie_pair(&set_cookie);
    assert_ne!(
        alice_cookie, tossed_cookie,
        "SO-03 session cookie must rotate away from pre-injected cookie"
    );
    let tossed_info: Value = harness
        .client
        .get(harness.url("/@warpgate/api/info"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", tossed_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        tossed_info["username"].is_null(),
        "SO-03 pre-injected tossed cookie must remain unauthenticated"
    );
    println!("[SO-03 PASS] rotated cookie != tossed cookie; tossed cookie unauthenticated");

    // SO-04: Upstream Set-Cookie: warpgate-http-session=evil is stripped
    let proxy_resp = harness
        .client
        .get(harness.url("/"))
        .header("Host", "app.portal.example.com")
        .header("X-Forwarded-Host", "app.portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(proxy_resp.status(), StatusCode::OK);
    let set_cookies: Vec<String> = proxy_resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_owned)
        .collect();
    assert!(
        !set_cookies
            .iter()
            .any(|c| c.contains("warpgate-http-session=evil")),
        "SO-04 upstream warpgate-http-session cookie must be stripped, got: {set_cookies:?}"
    );
    assert!(
        set_cookies
            .iter()
            .any(|c| c.contains("app_session=legit-app-cookie")),
        "SO-04 non-warpgate app cookie should pass through, got: {set_cookies:?}"
    );
    println!("[SO-04 PASS] upstream warpgate-http-session stripped; app_session preserved");

    // SO-05: Cross-site POST CSRF rejected (401)
    let r_so05 = harness
        .client
        .post(harness.url("/@warpgate/api/web-rbi/sessions"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .header("Origin", "https://evil.example")
        .header("Sec-Fetch-Site", "cross-site")
        .json(&json!({ "target_id": rbi_id.0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_so05.status(),
        StatusCode::UNAUTHORIZED,
        "SO-05 cross-site POST must 401"
    );
    println!("[SO-05 PASS] cross-site POST rejected with 401");

    // SO-06: Same-site subdomain POST CSRF rejected on BOTH /@warpgate and /_warpgate
    for prefix in ["/@warpgate", "/_warpgate"] {
        let r_so06 = harness
            .client
            .post(harness.url(&format!("{prefix}/api/web-rbi/sessions")))
            .header("Host", "portal.example.com")
            .header("X-Forwarded-Host", "portal.example.com")
            .header("X-Forwarded-Proto", "https")
            .header("Cookie", &alice_cookie)
            .header("Origin", "https://app.portal.example.com")
            .header("Sec-Fetch-Site", "same-site")
            .json(&json!({ "target_id": rbi_id.0 }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r_so06.status(),
            StatusCode::UNAUTHORIZED,
            "SO-06 same-site subdomain POST on {prefix} must 401"
        );
    }
    println!("[SO-06 PASS] same-site subdomain POST rejected with 401 on /@warpgate & /_warpgate");

    // SO-07: Origin: null and Referer-only cross-origin rejected (401)
    let r_null = harness
        .client
        .post(harness.url("/@warpgate/api/web-rbi/sessions"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .header("Origin", "null")
        .json(&json!({ "target_id": rbi_id.0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_null.status(),
        StatusCode::UNAUTHORIZED,
        "SO-07 Origin: null must 401"
    );

    let r_ref = harness
        .client
        .post(harness.url("/@warpgate/api/web-rbi/sessions"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .header("Referer", "https://evil.example/page")
        .json(&json!({ "target_id": rbi_id.0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_ref.status(),
        StatusCode::UNAUTHORIZED,
        "SO-07 cross-origin Referer must 401"
    );
    println!("[SO-07 PASS] Origin: null and cross-origin Referer rejected with 401");

    // SO-08: Same-origin calls on target subdomain (app.portal.example.com)
    let r_sub_targets = harness
        .client
        .get(harness.url("/@warpgate/api/targets"))
        .header("Host", "app.portal.example.com")
        .header("X-Forwarded-Host", "app.portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_sub_targets.status(),
        StatusCode::UNAUTHORIZED,
        "SO-08 /api/targets on target subdomain must 401"
    );
    let r_sub_rbi = harness
        .client
        .post(harness.url("/@warpgate/api/web-rbi/sessions"))
        .header("Host", "app.portal.example.com")
        .header("X-Forwarded-Host", "app.portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Origin", "https://app.portal.example.com")
        .header("Sec-Fetch-Site", "same-origin")
        .header("Cookie", &alice_cookie)
        .json(&json!({ "target_id": rbi_id.0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_sub_rbi.status(),
        StatusCode::UNAUTHORIZED,
        "SO-08 /api/web-rbi/sessions on target subdomain must 401"
    );
    let r_sub_info = harness
        .client
        .get(harness.url("/@warpgate/api/info"))
        .header("Host", "app.portal.example.com")
        .header("X-Forwarded-Host", "app.portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_sub_info.status(), StatusCode::OK);
    let sub_info_json: Value = r_sub_info.json().await.unwrap();
    println!(
        "[SO-08 PASS+NOTE] /api/targets & /api/web-rbi/sessions -> 401 on target subdomain; bootstrap /api/info -> 200 username={:?}",
        sub_info_json["username"]
    );

    // SO-15: Unbound HTTP target served on main portal origin
    let r_unbound = harness
        .client
        .get(harness.url("/?warpgate-target=unbound-app"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .send()
        .await
        .unwrap();
    println!(
        "[SO-15 OBSERVATION] unbound HTTP target on portal origin status={}",
        r_unbound.status()
    );
    assert_eq!(r_unbound.status(), StatusCode::OK);

    // SO-16: Bound target rejected on main host; other target rejected on bound host
    let r_bound_on_main = harness
        .client
        .get(harness.url("/?warpgate-target=bound-app"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_bound_on_main.status(), StatusCode::TEMPORARY_REDIRECT);
    let r_other_on_bound = harness
        .client
        .get(harness.url("/?warpgate-target=unbound-app"))
        .header("Host", "app.portal.example.com")
        .header("X-Forwarded-Host", "app.portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_other_on_bound.status(), StatusCode::TEMPORARY_REDIRECT);
    println!(
        "[SO-16 PASS] bound target refused on main host (307); other target refused on bound host (307)"
    );

    // SO-17 & SO-26: Parity /@warpgate vs /_warpgate + security headers & Cache-Control
    for prefix in ["/@warpgate", "/_warpgate"] {
        let r = harness
            .client
            .get(harness.url(&format!("{prefix}/api/info")))
            .header("Host", "portal.example.com")
            .header("X-Forwarded-Host", "portal.example.com")
            .header("X-Forwarded-Proto", "https")
            .header("Cookie", &alice_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let h = r.headers();
        assert!(
            h.get("strict-transport-security").is_some(),
            "{prefix} missing HSTS"
        );
        assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(h.get("referrer-policy").unwrap(), "same-origin");
        assert!(h.get("x-frame-options").is_some(), "{prefix} missing XFO");
        assert!(
            h.get("content-security-policy").is_some(),
            "{prefix} missing CSP"
        );
        assert!(
            h.get("cache-control")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .contains("no-store"),
            "{prefix} missing Cache-Control: no-store"
        );
    }
    println!(
        "[SO-17/SO-26 PASS] /@warpgate & /_warpgate parity + HSTS/XFO/XCTO/CSP/Cache-Control: no-store"
    );

    // SO-19, SO-20, SO-21: WebSockets (create Web-RBI session first)
    let r_create = harness
        .client
        .post(harness.url("/@warpgate/api/web-rbi/sessions"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Origin", "https://portal.example.com")
        .header("Sec-Fetch-Site", "same-origin")
        .header("Cookie", &alice_cookie)
        .json(&json!({ "target_id": rbi_id.0, "width": 800, "height": 600 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_create.status(), StatusCode::CREATED);
    let created: Value = r_create.json().await.unwrap();
    let rbi_sid = created["session_id"].as_str().unwrap().to_owned();

    // SO-19: CSWSH rejected on web-auth-requests/stream & web-rbi/sessions/:id/stream
    for (path, origin, sfs) in [
        (
            "/@warpgate/api/auth/web-auth-requests/stream",
            "https://evil.example",
            "cross-site",
        ),
        (
            "/@warpgate/api/auth/web-auth-requests/stream",
            "https://app.portal.example.com",
            "same-site",
        ),
        (
            &format!("/@warpgate/api/web-rbi/sessions/{rbi_sid}/stream"),
            "https://evil.example",
            "cross-site",
        ),
        (
            &format!("/@warpgate/api/web-rbi/sessions/{rbi_sid}/stream"),
            "https://app.portal.example.com",
            "same-site",
        ),
    ] {
        let mut req = format!("ws://{}{}", harness.addr, path)
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert("Host", "portal.example.com".parse().unwrap());
        req.headers_mut()
            .insert("X-Forwarded-Host", "portal.example.com".parse().unwrap());
        req.headers_mut()
            .insert("X-Forwarded-Proto", "https".parse().unwrap());
        req.headers_mut()
            .insert("Cookie", alice_cookie.parse().unwrap());
        req.headers_mut().insert("Origin", origin.parse().unwrap());
        req.headers_mut()
            .insert("Sec-Fetch-Site", sfs.parse().unwrap());
        let err = tokio_tungstenite::connect_async(req)
            .await
            .expect_err("SO-19 CSWSH must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("401"),
            "SO-19 expected 401 for {path} origin={origin}, got: {msg}"
        );
    }
    println!("[SO-19 PASS] CSWSH rejected (401) on web-auth-requests & web-rbi streams");

    // SO-21: Bob cannot attach to Alice's Web-RBI session (404)
    let (_, bob_sc) = harness
        .login("portal.example.com", "bob", "bob-pw", None)
        .await;
    let bob_cookie = cookie_pair(&bob_sc.unwrap());
    let mut bob_ws_req = format!(
        "ws://{}/@warpgate/api/web-rbi/sessions/{rbi_sid}/stream",
        harness.addr
    )
    .into_client_request()
    .unwrap();
    bob_ws_req
        .headers_mut()
        .insert("Host", "portal.example.com".parse().unwrap());
    bob_ws_req
        .headers_mut()
        .insert("X-Forwarded-Host", "portal.example.com".parse().unwrap());
    bob_ws_req
        .headers_mut()
        .insert("X-Forwarded-Proto", "https".parse().unwrap());
    bob_ws_req
        .headers_mut()
        .insert("Cookie", bob_cookie.parse().unwrap());
    bob_ws_req
        .headers_mut()
        .insert("Origin", "https://portal.example.com".parse().unwrap());
    bob_ws_req
        .headers_mut()
        .insert("Sec-Fetch-Site", "same-origin".parse().unwrap());
    let bob_err = tokio_tungstenite::connect_async(bob_ws_req)
        .await
        .expect_err("SO-21 cross-user WS attach must fail");
    assert!(
        bob_err.to_string().contains("404"),
        "SO-21 expected 404 for cross-user attach, got: {bob_err}"
    );
    println!("[SO-21 PASS] cross-user WS attach rejected with 404");

    // SO-20: Alice legitimate same-origin WS upgrade succeeds (101)
    let mut alice_ws_req = format!(
        "ws://{}/@warpgate/api/web-rbi/sessions/{rbi_sid}/stream",
        harness.addr
    )
    .into_client_request()
    .unwrap();
    alice_ws_req
        .headers_mut()
        .insert("Host", "portal.example.com".parse().unwrap());
    alice_ws_req
        .headers_mut()
        .insert("X-Forwarded-Host", "portal.example.com".parse().unwrap());
    alice_ws_req
        .headers_mut()
        .insert("X-Forwarded-Proto", "https".parse().unwrap());
    alice_ws_req
        .headers_mut()
        .insert("Cookie", alice_cookie.parse().unwrap());
    alice_ws_req
        .headers_mut()
        .insert("Origin", "https://portal.example.com".parse().unwrap());
    alice_ws_req
        .headers_mut()
        .insert("Sec-Fetch-Site", "same-origin".parse().unwrap());
    let (mut ws_stream, ws_resp) = tokio_tungstenite::connect_async(alice_ws_req)
        .await
        .expect("SO-20 legitimate same-origin WS must connect");
    assert_eq!(ws_resp.status(), StatusCode::SWITCHING_PROTOCOLS);

    // Wait until RBI sandbox has spawned and WS receives at least one message (status/frame)
    let first_msg = tokio::time::timeout(Duration::from_secs(5), ws_stream.next())
        .await
        .expect("SO-20 should receive initial WS message");
    assert!(
        first_msg.is_some(),
        "SO-20 WS closed unexpectedly before logout"
    );
    println!("[SO-20 PASS] legitimate same-origin Web-RBI WS 101 established and active");

    // SO-25: Backchannel logout invalid/unknown provider checks
    let r_bc_unknown = harness
        .client
        .post(harness.url("/@warpgate/api/sso/providers/nonexistent/backchannel-logout"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("logout_token=invalid.jwt.token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_bc_unknown.status(), StatusCode::NOT_FOUND);
    println!("[SO-25 PASS] backchannel logout unknown provider -> 404");

    // Open a concurrent Web-RBI session for Bob to verify Alice's logout causes zero collateral kill
    let r_bob_create = harness
        .client
        .post(harness.url("/@warpgate/api/web-rbi/sessions"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Origin", "https://portal.example.com")
        .header("Sec-Fetch-Site", "same-origin")
        .header("Cookie", &bob_cookie)
        .json(&json!({ "target_id": rbi_id.0, "width": 800, "height": 600 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bob_create.status(), StatusCode::CREATED);
    let bob_rbi_sid = r_bob_create.json::<Value>().await.unwrap()["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // SO-22 & SO-23: Local logout -> replay cookie fails (SO-22) AND active Web-RBI WS closes immediately (SO-23)!
    let r_logout = harness
        .client
        .post(harness.url("/@warpgate/api/auth/logout"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Origin", "https://portal.example.com")
        .header("Sec-Fetch-Site", "same-origin")
        .header("Cookie", &alice_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r_logout.status(), StatusCode::CREATED);

    // SO-22: Replay old cookie
    let post_logout_info: Value = harness
        .client
        .get(harness.url("/@warpgate/api/info"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        post_logout_info["username"].is_null(),
        "SO-22 /api/info must return username: null after logout"
    );
    let post_logout_targets = harness
        .client
        .get(harness.url("/@warpgate/api/targets"))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &alice_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(post_logout_targets.status(), StatusCode::UNAUTHORIZED);
    println!(
        "[SO-22 PASS] old cookie rejected after logout (info username=null, /api/targets=401)"
    );

    // SO-23: Verify active Web-RBI WS closes immediately and sandbox is destroyed on logout
    let ws_closed_after_logout = tokio::time::timeout(Duration::from_millis(2000), async {
        while let Some(msg) = ws_stream.next().await {
            match msg {
                Ok(WsMessage::Close(_)) | Err(_) => return true,
                _ => continue,
            }
        }
        true
    })
    .await
    .unwrap_or(false);
    // Allow broker destroy task a short moment to complete teardown
    let mut destroy_count_after_logout = 0;
    for _ in 0..20 {
        destroy_count_after_logout = harness.runtime.destroy_count.load(Ordering::SeqCst);
        if destroy_count_after_logout >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!(
        "[SO-23 POST-FIX] ws_closed_after_logout={ws_closed_after_logout} rbi_destroy_count={destroy_count_after_logout}"
    );
    assert!(
        ws_closed_after_logout,
        "SO-23 active Web-RBI WS must close immediately upon logout"
    );
    assert!(
        destroy_count_after_logout >= 1,
        "SO-23 active Web-RBI sandbox must be destroyed upon logout"
    );

    // Zero collateral kill: Bob's Web-RBI session must still be live
    let r_bob_check = harness
        .client
        .get(harness.url(&format!("/@warpgate/api/web-rbi/sessions/{bob_rbi_sid}")))
        .header("Host", "portal.example.com")
        .header("X-Forwarded-Host", "portal.example.com")
        .header("X-Forwarded-Proto", "https")
        .header("Cookie", &bob_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_bob_check.status(),
        StatusCode::OK,
        "SO-23 Alice's logout must not terminate Bob's concurrent Web-RBI session"
    );
    println!(
        "[SO-23 PASS] Alice's Web-RBI terminated & destroyed; Bob's concurrent session intact"
    );

    up_task.abort();
}
