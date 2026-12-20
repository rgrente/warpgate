#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use data_encoding::HEXLOWER;
use http::StatusCode;
use poem::Endpoint;
use poem::http::{HeaderValue, header};
use poem::test::TestClient;
use sea_orm::{ActiveModelTrait, Set};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;
use warpgate_common::helpers::hash::hash_secret;
use warpgate_common::{
    GlobalParams, IcapFailMode, IcapScannerConfig, Protocol, RbiServerConfig,
    RemoteBrowserClipboardMode, RemoteBrowserFileTransferPolicy, RemoteBrowserSessionLimits,
    RemoteBrowserTransferPolicy, RoleId, Secret, TargetId, TargetOptions,
    TargetRemoteBrowserOptions, Tls, UserId, UserSessionId, WarpgateConfig, WarpgateConfigStore,
};
use warpgate_common_http::SessionAuthorization;
use warpgate_core::Services;
use warpgate_db_entities::{
    ApiToken, HttpSession, Role, Target, TargetRoleAssignment, User, UserRoleAssignment,
    UserSession,
};
use warpgate_protocol_http::HTTPProtocolServer;
use warpgate_rbi::{
    ChannelCdpPeer, ChannelCdpTransport, GuestFileTransferConnector, LocalUdsFileTransferConnector,
    RbiClientManager, RbiError, RbiManagerConfig, RbiSandboxInstance, RbiSandboxLauncher,
    RbiServerMessage, ResolvedEgressAuth, SessionMetadata, SessionRevokeReason,
};
use warpgate_rbi_broker::{
    GUEST_SAS_OUT_SUBDIR, GuestFileTransferConfig, prepare_guest_sas_dirs, serve_file_transfer_uds,
};

struct TestLauncher {
    ft_sock: std::path::PathBuf,
    peers: Mutex<Vec<(Uuid, ChannelCdpPeer)>>,
}

impl TestLauncher {
    async fn take_peer(&self, sid: Uuid) -> ChannelCdpPeer {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                {
                    let mut p = self.peers.lock().await;
                    if let Some(pos) = p.iter().position(|(id, _)| *id == sid) {
                        return p.remove(pos).1;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap()
    }
}

#[async_trait]
impl RbiSandboxLauncher for TestLauncher {
    async fn launch(
        &self,
        session_id: Uuid,
        _options: &TargetRemoteBrowserOptions,
        _metadata: &SessionMetadata,
        _viewport: (u16, u16),
        _resolved_auth: ResolvedEgressAuth,
    ) -> Result<RbiSandboxInstance, RbiError> {
        let (transport, peer) = ChannelCdpTransport::pair(64);
        self.peers.lock().await.push((session_id, peer));
        let connector: Arc<dyn GuestFileTransferConnector> =
            Arc::new(LocalUdsFileTransferConnector::new(self.ft_sock.clone()));
        Ok(RbiSandboxInstance::without_teardown(transport)
            .with_file_transfer_connector(Some(connector)))
    }
}

async fn setup_http_harness(
    icap_scanners: BTreeMap<String, IcapScannerConfig>,
) -> (
    TempDir,
    Services,
    Arc<RbiClientManager>,
    Arc<TestLauncher>,
    std::path::PathBuf,
    TestClient<impl Endpoint>,
    tokio::sync::watch::Sender<bool>,
) {
    let dir = TempDir::new().unwrap();
    let guest_sas = dir.path().join("guest-sas");
    let host_sas = dir.path().join("host-sas");
    let ft_sock = dir.path().join("ft.sock");
    prepare_guest_sas_dirs(&guest_sas, nix::unistd::Gid::effective().as_raw()).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ft_cfg = GuestFileTransferConfig {
        sas_dir: guest_sas.clone(),
        allow_upload: true,
        allow_download: true,
        max_file_size_bytes: 1024,
        chromium_gid: nix::unistd::Gid::effective().as_raw(),
    };
    let ft_sock_clone = ft_sock.clone();
    tokio::spawn(async move {
        let _ = serve_file_transfer_uds(&ft_sock_clone, ft_cfg, shutdown_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(40)).await;

    let mut store = WarpgateConfigStore::default();
    store.database_url = Secret::new(format!(
        "sqlite://{}?mode=rwc",
        dir.path().join("db.sqlite").display()
    ));
    store.external_host = Some("warpgate.test".into());
    store.rbi = Some(RbiServerConfig {
        icap_scanners: icap_scanners.clone(),
        ..Default::default()
    });
    let config = WarpgateConfig { store };
    let params = GlobalParams::new(dir.path().join("warpgate.yaml"), false).unwrap();
    let services = Services::new(config, Some("admin-secret-token".into()), params)
        .await
        .unwrap();

    let mut rbi_cfg = RbiManagerConfig::default();
    rbi_cfg.sas_root_dir = host_sas;
    rbi_cfg.icap_scanners = icap_scanners;
    let launcher = Arc::new(TestLauncher {
        ft_sock,
        peers: Mutex::new(Vec::new()),
    });
    let manager = Arc::new(RbiClientManager::with_launcher(rbi_cfg, launcher.clone()));
    let app = HTTPProtocolServer::build_app_with_rbi_manager(&services, Arc::clone(&manager)).await;
    let client = TestClient::new(app);
    (
        dir,
        services,
        manager,
        launcher,
        guest_sas,
        client,
        shutdown_tx,
    )
}

async fn create_user_with_token(services: &Services, username: &str, token: &str) -> UserId {
    let uid = UserId(Uuid::new_v4());
    User::ActiveModel {
        id: Set(uid),
        username: Set(username.into()),
        description: Set(String::new()),
        credential_policy: Set(json!({})),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        allowed_ip_ranges: Set(json!([])),
        provider: Set(None),
    }
    .insert(&services.db)
    .await
    .unwrap();
    ApiToken::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(uid),
        label: Set("tok".into()),
        secret_hash: Set(hash_secret(token)),
        created: Set(OffsetDateTime::now_utc()),
        expiry: Set(OffsetDateTime::now_utc() + time::Duration::hours(1)),
    }
    .insert(&services.db)
    .await
    .unwrap();
    uid
}

async fn create_rbi_target_for_role(
    services: &Services,
    role_id: RoleId,
    ft: RemoteBrowserFileTransferPolicy,
) -> TargetId {
    let tid = TargetId(Uuid::new_v4());
    let opts = TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
        url: "https://app.internal.example/".into(),
        allowed_origins: vec![],
        allow_private_egress: false,
        tls: Tls::default(),
        transfer_policy: RemoteBrowserTransferPolicy {
            clipboard: RemoteBrowserClipboardMode::Disabled,
            upload: true,
            download: true,
            print: false,
            file_transfer: ft,
        },
        session_limits: RemoteBrowserSessionLimits::default(),
        egress_auth: Default::default(),
    });
    Target::ActiveModel {
        id: Set(tid),
        name: Set(format!("rbi-{tid}")),
        description: Set(String::new()),
        kind: Set(Target::TargetKind::RemoteBrowser),
        options: Set(serde_json::to_value(&opts).unwrap()),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        require_approval: Set(false),
        ticket_max_uses: Set(None),
        provider: Set(None),
    }
    .insert(&services.db)
    .await
    .unwrap();
    TargetRoleAssignment::ActiveModel {
        target_id: Set(tid),
        role_id: Set(role_id),
    }
    .insert(&services.db)
    .await
    .unwrap();
    tid
}

async fn wait_for_server_msg<T>(
    session: &warpgate_rbi::RbiSession,
    timeout: Duration,
    mut pred: impl FnMut(RbiServerMessage) -> Option<T>,
) -> T {
    tokio::time::timeout(timeout, async {
        loop {
            for msg in session.drain_buffer().await {
                if let Some(val) = pred(msg) {
                    return val;
                }
            }
            session.wait_buffer().await;
        }
    })
    .await
    .expect("timed out waiting for expected RbiServerMessage")
}

async fn open_session_with_chooser(
    client: &TestClient<impl Endpoint>,
    token: &str,
    target_id: TargetId,
    manager: &RbiClientManager,
    launcher: &TestLauncher,
    alice_id: UserId,
) -> (
    UserSessionId,
    Uuid,
    ChannelCdpPeer,
    Arc<warpgate_rbi::RbiSession>,
) {
    let resp = client
        .post("/@warpgate/api/web-rbi/sessions")
        .header("host", "warpgate.test")
        .header("x-warpgate-token", token)
        .content_type("application/json")
        .body(json!({ "target_id": target_id }).to_string())
        .send()
        .await;
    resp.assert_status(StatusCode::CREATED);
    let created: serde_json::Value = resp.json().await.value().deserialize();
    let sid = UserSessionId(Uuid::parse_str(created["session_id"].as_str().unwrap()).unwrap());
    let alice = warpgate_common_http::auth::RequestAuthorization::UserToken {
        user_id: alice_id,
        username: "alice".into(),
    }
    .as_full_user()
    .unwrap();
    let session = manager.lookup_user_session(sid, &alice).await.unwrap();
    let mut peer = launcher.take_peer(sid.0).await;
    let _ = peer.inbound_commands.recv().await.unwrap();
    let _ = peer.inbound_commands.recv().await.unwrap();
    let _ = peer.inbound_commands.recv().await.unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": "page-1",
                    "targetInfo": { "targetId": "t1", "type": "page", "url": "about:blank" }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    peer.outbound_events
        .send(
            json!({
                "method": "Page.fileChooserOpened",
                "sessionId": "page-1",
                "params": { "backendNodeId": 99, "mode": "selectSingle" }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let req_id = wait_for_server_msg(&session, Duration::from_secs(3), |msg| match msg {
        RbiServerMessage::FileChooserRequested { request_id, .. } => Some(request_id),
        _ => None,
    })
    .await;
    (sid, req_id, peer, session)
}

#[tokio::test]
async fn http_file_transfer_security_matrix_upload_download_cross_user_icap_and_headers() {
    // Mock ICAP server: EICAR -> Infected, else 204 Clean
    let icap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let icap_addr = icap_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = icap_listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = s.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let parts: Vec<usize> = buf
                    .windows(4)
                    .enumerate()
                    .filter_map(|(i, w)| (w == b"\r\n\r\n").then_some(i + 4))
                    .collect();
                if parts.len() >= 2 {
                    let body = &buf[parts[1]..];
                    if body == b"0\r\n\r\n"
                        || body == b"0; ieof\r\n\r\n"
                        || body.ends_with(b"\r\n0\r\n\r\n")
                        || body.ends_with(b"\r\n0; ieof\r\n\r\n")
                    {
                        break;
                    }
                }
            }
            if buf.windows(5).any(|w| w == b"EICAR") {
                let _ = s
                    .write_all(b"ICAP/1.0 200 OK\r\nX-Infection-Found: Threat=Eicar-Test\r\n\r\n")
                    .await;
            } else {
                let _ = s.write_all(b"ICAP/1.0 204 No Modifications\r\n\r\n").await;
            }
        }
    });

    // Dead port for ICAP outage -> 503 fail-closed
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let mut scanners = BTreeMap::new();
    scanners.insert(
        "av".into(),
        IcapScannerConfig {
            url: format!("icap://{icap_addr}/av"),
            tls: Tls::default(),
            connect_timeout_seconds: 2,
            scan_timeout_seconds: 5,
            preview_bytes: 4096,
            fail_mode: IcapFailMode::FailClosed,
        },
    );
    scanners.insert(
        "down-av".into(),
        IcapScannerConfig {
            url: format!("icap://{dead_addr}/av"),
            tls: Tls::default(),
            connect_timeout_seconds: 1,
            scan_timeout_seconds: 2,
            preview_bytes: 4096,
            fail_mode: IcapFailMode::FailClosed,
        },
    );

    let (_dir, services, manager, launcher, guest_sas, client, shutdown_tx) =
        setup_http_harness(scanners).await;

    let alice_tok = "alice-secret-token";
    let bob_tok = "bob-secret-token";
    let alice_id = create_user_with_token(&services, "alice", alice_tok).await;
    let _bob_id = create_user_with_token(&services, "bob", bob_tok).await;

    let role_id = RoleId(Uuid::new_v4());
    Role::ActiveModel {
        id: Set(role_id),
        name: Set("rbi-users".into()),
        description: Set(String::new()),
        is_default: Set(false),
        provider: Set(None),
    }
    .insert(&services.db)
    .await
    .unwrap();
    UserRoleAssignment::ActiveModel {
        user_id: Set(alice_id),
        role_id: Set(role_id),
        granted_at: Set(Some(OffsetDateTime::now_utc())),
        expires_at: Set(None),
        revoked_at: Set(None),
    }
    .insert(&services.db)
    .await
    .unwrap();

    let target_ok = create_rbi_target_for_role(
        &services,
        role_id,
        RemoteBrowserFileTransferPolicy {
            max_file_size_bytes: 512,
            max_session_total_bytes: 2048,
            max_files_per_session: 10,
            allowed_mime_types: vec!["application/pdf".into(), "text/plain".into()],
            icap_profile: Some("av".into()),
        },
    )
    .await;
    let target_down = create_rbi_target_for_role(
        &services,
        role_id,
        RemoteBrowserFileTransferPolicy {
            max_file_size_bytes: 512,
            max_session_total_bytes: 2048,
            max_files_per_session: 10,
            allowed_mime_types: vec!["text/plain".into()],
            icap_profile: Some("down-av".into()),
        },
    )
    .await;

    let (sid, req_id, peer, session) =
        open_session_with_chooser(&client, alice_tok, target_ok, &manager, &launcher, alice_id)
            .await;

    // 1. Cross-user upload MUST return 404
    let resp_xuser = client
        .post(format!(
            "/@warpgate/api/web-rbi/sessions/{sid}/transfers/upload?request_id={req_id}"
        ))
        .header("host", "warpgate.test")
        .header("x-warpgate-token", bob_tok)
        .header("x-filename", "a.txt")
        .body("hello")
        .send()
        .await;
    resp_xuser.assert_status(StatusCode::NOT_FOUND);

    // 2. Spoofed MIME (ELF renamed .txt) returns 415
    let resp_mime = client
        .post(format!(
            "/@warpgate/api/web-rbi/sessions/{sid}/transfers/upload?request_id={req_id}"
        ))
        .header("host", "warpgate.test")
        .header("x-warpgate-token", alice_tok)
        .header("x-filename", "notes.txt")
        .body(b"\x7fELF\x02\x01\x01\x00".as_slice())
        .send()
        .await;
    let status_mime = resp_mime.0.status();
    let body_mime = resp_mime.0.into_body().into_string().await.unwrap();
    assert_eq!(
        status_mime,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unexpected body: {body_mime}"
    );

    // 3. Lying Content-Length (claims 10 bytes, sends 600 bytes) returns 413
    let resp_size = client
        .post(format!(
            "/@warpgate/api/web-rbi/sessions/{sid}/transfers/upload?request_id={req_id}"
        ))
        .header("host", "warpgate.test")
        .header("x-warpgate-token", alice_tok)
        .header("x-filename", "big.txt")
        .header("content-length", "10")
        .body(vec![b'A'; 600])
        .send()
        .await;
    resp_size.assert_status(StatusCode::PAYLOAD_TOO_LARGE);

    // 4. EICAR upload returns 422
    let resp_eicar = client
        .post(format!(
            "/@warpgate/api/web-rbi/sessions/{sid}/transfers/upload?request_id={req_id}"
        ))
        .header("host", "warpgate.test")
        .header("x-warpgate-token", alice_tok)
        .header("x-filename", "eicar.txt")
        .body("payload EICAR signature")
        .send()
        .await;
    resp_eicar.assert_status(StatusCode::UNPROCESSABLE_ENTITY);

    // 5. Valid multipart/form-data upload returns 200 with exact SHA-256
    let pdf = b"%PDF-1.7\nmultipart upload";
    let expected_pdf_sha = HEXLOWER.encode(&Sha256::digest(pdf));
    let boundary = "----WgTestBoundary123";
    let mut mp = Vec::new();
    mp.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"doc.pdf\"\r\nContent-Type: application/pdf\r\n\r\n"
        )
        .as_bytes(),
    );
    mp.extend_from_slice(pdf);
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let resp_ok = client
        .post(format!(
            "/@warpgate/api/web-rbi/sessions/{sid}/transfers/upload?request_id={req_id}"
        ))
        .header("host", "warpgate.test")
        .header("x-warpgate-token", alice_tok)
        .content_type(&format!("multipart/form-data; boundary={boundary}"))
        .body(mp)
        .send()
        .await;
    resp_ok.assert_status(StatusCode::OK);
    let up_json: serde_json::Value = resp_ok.json().await.value().deserialize();
    assert_eq!(up_json["sha256"], expected_pdf_sha);
    assert_eq!(up_json["detected_mime"], "application/pdf");

    // 6. Download ready -> cross-user GET 404 -> owner GET 200 with hardened headers -> replay GET 404
    let dl_bytes = b"downloaded secret-free text";
    let dl_guid = "http-dl-guid";
    fs::write(guest_sas.join(GUEST_SAS_OUT_SUBDIR).join(dl_guid), dl_bytes).unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Browser.downloadWillBegin",
                "params": { "guid": dl_guid, "suggestedFilename": "out.txt" }
            })
            .to_string(),
        )
        .await
        .unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Browser.downloadProgress",
                "params": { "guid": dl_guid, "state": "completed", "totalBytes": dl_bytes.len(), "receivedBytes": dl_bytes.len() }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let dl_tid = wait_for_server_msg(&session, Duration::from_secs(3), |msg| match msg {
        RbiServerMessage::DownloadReady { transfer_id, .. } => Some(transfer_id),
        _ => None,
    })
    .await;

    let dl_path = format!("/@warpgate/api/web-rbi/sessions/{sid}/transfers/{dl_tid}");
    client
        .get(&dl_path)
        .header("host", "warpgate.test")
        .header("x-warpgate-token", bob_tok)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);

    let dl_resp = client
        .get(&dl_path)
        .header("host", "warpgate.test")
        .header("x-warpgate-token", alice_tok)
        .send()
        .await;
    dl_resp.assert_status(StatusCode::OK);
    let headers = dl_resp.0.headers().clone();
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(
        headers.get(header::CONTENT_DISPOSITION).unwrap(),
        &HeaderValue::from_static("attachment; filename=\"out.txt\"")
    );
    assert_eq!(
        headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(
        headers.get(header::CONTENT_SECURITY_POLICY).unwrap(),
        "default-src 'none'; sandbox"
    );
    assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    let body_bytes = dl_resp.0.into_body().into_bytes().await.unwrap();
    assert_eq!(&body_bytes[..], dl_bytes);

    // One-shot consumption: second fetch returns 404
    client
        .get(&dl_path)
        .header("host", "warpgate.test")
        .header("x-warpgate-token", alice_tok)
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);

    // 7. ICAP outage fails closed with 503
    let (sid_down, req_down, _peer_down, _sess_down) = open_session_with_chooser(
        &client,
        alice_tok,
        target_down,
        &manager,
        &launcher,
        alice_id,
    )
    .await;
    let resp_503 = client
        .post(format!(
            "/@warpgate/api/web-rbi/sessions/{sid_down}/transfers/upload?request_id={req_down}"
        ))
        .header("host", "warpgate.test")
        .header("x-warpgate-token", alice_tok)
        .header("x-filename", "ok.txt")
        .body("harmless text")
        .send()
        .await;
    resp_503.assert_status(StatusCode::SERVICE_UNAVAILABLE);

    let _ = shutdown_tx.send(true);
}

async fn create_cookie_session(services: &Services, user_id: UserId, username: &str) -> String {
    let parent_session_id = UserSessionId(Uuid::new_v4());
    let cookie_id = format!("cookie-{}", Uuid::new_v4());
    let now = OffsetDateTime::now_utc();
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
    .insert(&services.db)
    .await
    .unwrap();
    let session_data = json!({
        HttpSession::SESSION_ID_DATA_KEY: parent_session_id,
        "auth": SessionAuthorization::User {
            user_id,
            username: username.to_owned(),
        },
    });
    HttpSession::ActiveModel {
        id: Set(cookie_id.clone()),
        expires: Set(Some(now + time::Duration::minutes(10))),
        data: Set(session_data.to_string()),
        updated: Set(now),
        user_session_id: Set(Some(parent_session_id)),
        sso_provider: Set(None),
        sso_subject: Set(None),
        sso_sid: Set(None),
    }
    .insert(&services.db)
    .await
    .unwrap();
    cookie_id
}

async fn setup_alice_with_target(
    services: &Services,
    ft: RemoteBrowserFileTransferPolicy,
) -> (UserId, TargetId) {
    let alice_id = create_user_with_token(services, "alice", "alice-secret-token").await;
    let role_id = RoleId(Uuid::new_v4());
    Role::ActiveModel {
        id: Set(role_id),
        name: Set("rbi-users".into()),
        description: Set(String::new()),
        is_default: Set(false),
        provider: Set(None),
    }
    .insert(&services.db)
    .await
    .unwrap();
    UserRoleAssignment::ActiveModel {
        user_id: Set(alice_id),
        role_id: Set(role_id),
        granted_at: Set(Some(OffsetDateTime::now_utc())),
        expires_at: Set(None),
        revoked_at: Set(None),
    }
    .insert(&services.db)
    .await
    .unwrap();
    let tid = create_rbi_target_for_role(services, role_id, ft).await;
    (alice_id, tid)
}

#[tokio::test]
async fn http_file_transfer_csrf_and_non_control_plane_host_rejected() {
    let (_dir, services, manager, launcher, _guest_sas, client, shutdown_tx) =
        setup_http_harness(BTreeMap::new()).await;
    let (alice_id, target_id) = setup_alice_with_target(
        &services,
        RemoteBrowserFileTransferPolicy {
            max_file_size_bytes: 512,
            max_session_total_bytes: 2048,
            max_files_per_session: 10,
            allowed_mime_types: vec!["text/plain".into()],
            icap_profile: None,
        },
    )
    .await;
    let (sid, req_id, _peer, _session) = open_session_with_chooser(
        &client,
        "alice-secret-token",
        target_id,
        &manager,
        &launcher,
        alice_id,
    )
    .await;
    let cookie_id = create_cookie_session(&services, alice_id, "alice").await;
    let cookie_hdr = format!("warpgate-http-session={cookie_id}");
    let upload_path =
        format!("/@warpgate/api/web-rbi/sessions/{sid}/transfers/upload?request_id={req_id}");

    // Cross-site Origin + Sec-Fetch-Site with browser session cookie must fail closed (401).
    let resp_csrf = client
        .post(&upload_path)
        .header("host", "warpgate.test")
        .header("cookie", &cookie_hdr)
        .header("origin", "https://evil.example")
        .header("sec-fetch-site", "cross-site")
        .header("x-filename", "note.txt")
        .body("hello")
        .send()
        .await;
    resp_csrf.assert_status(StatusCode::UNAUTHORIZED);

    // Non-control-plane Host header with browser session cookie must also be rejected (401).
    let resp_host = client
        .post(&upload_path)
        .header("host", "evil.example")
        .header("cookie", &cookie_hdr)
        .header("x-filename", "note.txt")
        .body("hello")
        .send()
        .await;
    resp_host.assert_status(StatusCode::UNAUTHORIZED);

    // Subdomain target Host header must also be rejected on control-plane upload API (401).
    let resp_sub = client
        .post(&upload_path)
        .header("host", "target.warpgate.test")
        .header("cookie", &cookie_hdr)
        .header("x-filename", "note.txt")
        .body("hello")
        .send()
        .await;
    resp_sub.assert_status(StatusCode::UNAUTHORIZED);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn http_file_transfer_inflight_revocation_wipes_sas_and_returns_404() {
    let (_dir, services, manager, launcher, guest_sas, client, shutdown_tx) =
        setup_http_harness(BTreeMap::new()).await;
    let (alice_id, target_id) = setup_alice_with_target(
        &services,
        RemoteBrowserFileTransferPolicy {
            max_file_size_bytes: 512,
            max_session_total_bytes: 2048,
            max_files_per_session: 10,
            allowed_mime_types: vec!["text/plain".into()],
            icap_profile: None,
        },
    )
    .await;
    let (sid, req_id, peer, session) = open_session_with_chooser(
        &client,
        "alice-secret-token",
        target_id,
        &manager,
        &launcher,
        alice_id,
    )
    .await;

    let dl_guid = "revoke-dl-guid";
    let dl_bytes = b"sensitive staged download";
    fs::write(guest_sas.join(GUEST_SAS_OUT_SUBDIR).join(dl_guid), dl_bytes).unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Browser.downloadWillBegin",
                "params": { "guid": dl_guid, "suggestedFilename": "secret.txt" }
            })
            .to_string(),
        )
        .await
        .unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Browser.downloadProgress",
                "params": { "guid": dl_guid, "state": "completed", "totalBytes": dl_bytes.len(), "receivedBytes": dl_bytes.len() }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let dl_tid = wait_for_server_msg(&session, Duration::from_secs(3), |msg| match msg {
        RbiServerMessage::DownloadReady { transfer_id, .. } => Some(transfer_id),
        _ => None,
    })
    .await;

    let sas_dir = session
        .file_transfer_handle()
        .await
        .unwrap()
        .sas()
        .session_dir()
        .to_path_buf();
    assert!(sas_dir.exists(), "SAS dir should exist before revocation");

    // Revoke session in flight and verify immediate staging wipe + HTTP 404 on upload & download.
    session.revoke(SessionRevokeReason::AdminRevoked).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !sas_dir.exists(),
        "SAS dir must be wiped immediately on revocation"
    );

    client
        .get(format!(
            "/@warpgate/api/web-rbi/sessions/{sid}/transfers/{dl_tid}"
        ))
        .header("host", "warpgate.test")
        .header("x-warpgate-token", "alice-secret-token")
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);

    client
        .post(format!(
            "/@warpgate/api/web-rbi/sessions/{sid}/transfers/upload?request_id={req_id}"
        ))
        .header("host", "warpgate.test")
        .header("x-warpgate-token", "alice-secret-token")
        .header("x-filename", "after.txt")
        .body("late upload")
        .send()
        .await
        .assert_status(StatusCode::NOT_FOUND);

    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn admin_api_icap_profiles_redacted_and_invalid_file_transfer_policy_rejected() {
    let mut scanners = BTreeMap::new();
    scanners.insert(
        "down-av".into(),
        IcapScannerConfig {
            url: "icap://127.0.0.1:1344/down".into(),
            tls: Tls::default(),
            connect_timeout_seconds: 1,
            scan_timeout_seconds: 2,
            preview_bytes: 4096,
            fail_mode: IcapFailMode::FailClosed,
        },
    );
    scanners.insert(
        "av".into(),
        IcapScannerConfig {
            url: "icaps://scanner.internal.example:11344/av".into(),
            tls: Tls::default(),
            connect_timeout_seconds: 2,
            scan_timeout_seconds: 5,
            preview_bytes: 4096,
            fail_mode: IcapFailMode::FailClosed,
        },
    );

    let (_dir, _services, _manager, _launcher, _guest_sas, client, shutdown_tx) =
        setup_http_harness(scanners).await;

    // GET /@warpgate/admin/api/rbi/icap-profiles returns sorted names only (no URLs/hostnames/CAs).
    let resp = client
        .get("/@warpgate/admin/api/rbi/icap-profiles")
        .header("host", "warpgate.test")
        .header("x-warpgate-token", "admin-secret-token")
        .send()
        .await;
    resp.assert_status(StatusCode::OK);
    let raw_body = resp.0.into_body().into_string().await.unwrap();
    assert!(!raw_body.contains("icap://"));
    assert!(!raw_body.contains("icaps://"));
    assert!(!raw_body.contains("127.0.0.1"));
    assert!(!raw_body.contains("scanner.internal.example"));
    let names: Vec<String> = serde_json::from_str(&raw_body).unwrap();
    assert_eq!(names, vec!["av".to_owned(), "down-av".to_owned()]);

    // Wildcard MIME "*/*" must be rejected with 400 Bad Request.
    let bad_mime_opts = TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
        url: "https://app.internal.example/".into(),
        allowed_origins: vec![],
        allow_private_egress: false,
        tls: Tls::default(),
        transfer_policy: RemoteBrowserTransferPolicy {
            clipboard: RemoteBrowserClipboardMode::Disabled,
            upload: true,
            download: true,
            print: false,
            file_transfer: RemoteBrowserFileTransferPolicy {
                max_file_size_bytes: 512,
                max_session_total_bytes: 2048,
                max_files_per_session: 10,
                allowed_mime_types: vec!["*/*".into()],
                icap_profile: None,
            },
        },
        session_limits: RemoteBrowserSessionLimits::default(),
        egress_auth: Default::default(),
    });
    let bad_mime = json!({
        "name": "bad-mime-rbi",
        "options": bad_mime_opts,
        "ticket_requests_disabled": false,
        "ticket_require_approval": false,
        "require_approval": false,
    });
    client
        .post("/@warpgate/admin/api/targets")
        .header("host", "warpgate.test")
        .header("x-warpgate-token", "admin-secret-token")
        .content_type("application/json")
        .body(serde_json::to_string(&bad_mime).unwrap())
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    // Invalid icap_profile name must be rejected with 400 Bad Request.
    let bad_profile_opts = TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
        url: "https://app.internal.example/".into(),
        allowed_origins: vec![],
        allow_private_egress: false,
        tls: Tls::default(),
        transfer_policy: RemoteBrowserTransferPolicy {
            clipboard: RemoteBrowserClipboardMode::Disabled,
            upload: true,
            download: true,
            print: false,
            file_transfer: RemoteBrowserFileTransferPolicy {
                max_file_size_bytes: 512,
                max_session_total_bytes: 2048,
                max_files_per_session: 10,
                allowed_mime_types: vec!["text/plain".into()],
                icap_profile: Some("bad profile!".into()),
            },
        },
        session_limits: RemoteBrowserSessionLimits::default(),
        egress_auth: Default::default(),
    });
    let bad_profile = json!({
        "name": "bad-profile-rbi",
        "options": bad_profile_opts,
        "ticket_requests_disabled": false,
        "ticket_require_approval": false,
        "require_approval": false,
    });
    client
        .post("/@warpgate/admin/api/targets")
        .header("host", "warpgate.test")
        .header("x-warpgate-token", "admin-secret-token")
        .content_type("application/json")
        .body(serde_json::to_string(&bad_profile).unwrap())
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let _ = shutdown_tx.send(true);
}
