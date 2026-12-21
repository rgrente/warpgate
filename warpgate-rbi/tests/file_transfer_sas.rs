#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use data_encoding::HEXLOWER;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{
    GlobalParams, IcapFailMode, IcapScannerConfig, Protocol, RemoteBrowserClipboardMode,
    RemoteBrowserEgressAuth, RemoteBrowserFileTransferPolicy, RemoteBrowserSessionLimits,
    RemoteBrowserTransferPolicy, Secret, Target, TargetId, TargetOptions,
    TargetRemoteBrowserOptions, Tls, UserId, WarpgateConfig, WarpgateConfigStore,
};
use warpgate_common_http::auth::RequestAuthorization;
use warpgate_core::recordings::{RecordingFile, RemoteBrowserRecordingItem};
use warpgate_core::{Services, TargetAuthorization};
use warpgate_db_entities::Parameters::{self, ConfigMigrationValues, set_config_migration_values};
use warpgate_db_entities::Recording::{self, RecordingKind};
use warpgate_rbi::{
    CdpDriver, CdpDriverEvent, ChannelCdpTransport, FileTransferBlockReason, FileUploadError,
    GuestFileTransferConnector, LocalUdsFileTransferConnector, RbiClientManager, RbiClientMessage,
    RbiError, RbiManagerConfig, RbiSandboxInstance, RbiSandboxLauncher, RbiServerMessage,
    ResolvedEgressAuth, SessionMetadata,
};
use warpgate_rbi_broker::{
    GUEST_SAS_IN_SUBDIR, GUEST_SAS_OUT_SUBDIR, GUEST_SAS_UPLOAD_FILE_MODE, GuestFileTransferConfig,
    prepare_guest_sas_dirs, serve_file_transfer_uds,
};
use warpgate_web_clients_common::PostApprovalCheck;

fn allow_check() -> PostApprovalCheck {
    Box::new(|| Box::pin(async { true }))
}

async fn make_services(
    recordings_enable: bool,
    icap_scanners: BTreeMap<String, IcapScannerConfig>,
) -> (tempfile::TempDir, Services) {
    use sea_orm::{ActiveModelTrait, IntoActiveModel, Set};
    set_config_migration_values(ConfigMigrationValues::default());
    let dir = tempdir().unwrap();
    let config_path = dir.path().join("warpgate.yaml");
    let db_path = dir.path().join("db.sqlite");
    let mut store = WarpgateConfigStore::default();
    store.database_url = Secret::new(format!("sqlite://{}?mode=rwc", db_path.display()));
    if !icap_scanners.is_empty() {
        store.rbi = Some(warpgate_common::RbiServerConfig {
            icap_scanners,
            ..Default::default()
        });
    }
    let config = WarpgateConfig { store };
    let params = GlobalParams::new(config_path, false).unwrap();
    let services = Services::new(config, None, params).await.unwrap();
    let mut p = Parameters::Entity::get(&services.db)
        .await
        .unwrap()
        .into_active_model();
    p.recordings_enable = Set(recordings_enable);
    p.update(&services.db).await.unwrap();
    (dir, services)
}

fn make_target(transfer_policy: RemoteBrowserTransferPolicy) -> Target {
    Target {
        id: TargetId(Uuid::new_v4()),
        name: "rbi-sas".into(),
        description: String::new(),
        allow_roles: Vec::new(),
        options: TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
            url: "https://app.internal.example/".into(),
            allowed_origins: Vec::new(),
            allow_private_egress: false,
            tls: Tls::default(),
            transfer_policy,
            session_limits: RemoteBrowserSessionLimits::default(),
            egress_auth: RemoteBrowserEgressAuth::default(),
        }),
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

fn make_auth(user_id: UserId, target: Target) -> TargetAuthorization {
    TargetAuthorization::new_for_test(
        AuthStateUserInfo {
            id: user_id,
            username: "alice".into(),
        },
        target,
        Protocol::RemoteBrowser,
        None,
    )
}

struct SasMockLauncher {
    ft_socket_path: std::path::PathBuf,
    peers: Mutex<Vec<(Uuid, warpgate_rbi::ChannelCdpPeer)>>,
}

#[async_trait]
impl RbiSandboxLauncher for SasMockLauncher {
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
        let connector: Arc<dyn GuestFileTransferConnector> = Arc::new(
            LocalUdsFileTransferConnector::new(self.ft_socket_path.clone()),
        );
        Ok(RbiSandboxInstance::without_teardown(transport)
            .with_file_transfer_connector(Some(connector)))
    }
}

impl SasMockLauncher {
    async fn take_peer(&self, session_id: Uuid) -> warpgate_rbi::ChannelCdpPeer {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                {
                    let mut peers = self.peers.lock().await;
                    if let Some(pos) = peers.iter().position(|(id, _)| *id == session_id) {
                        return peers.remove(pos).1;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap()
    }
}

async fn read_icap_chunked<S: AsyncReadExt + Unpin>(s: &mut S) {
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
}

async fn spawn_mock_icap(response: &'static [u8]) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            read_icap_chunked(&mut s).await;
            let _ = s.write_all(response).await;
        }
    });
    addr
}

#[tokio::test]
async fn cdp_driver_always_intercepts_file_chooser_and_sets_download_behavior() {
    let (transport, mut peer) = ChannelCdpTransport::pair(32);
    let driver = CdpDriver::new(transport);
    let meta = SessionMetadata {
        session_id: warpgate_common::TargetSessionId(Uuid::new_v4()),
        user_id: UserId(Uuid::new_v4()),
        target_id: TargetId(Uuid::new_v4()),
        target_name: "t".into(),
    };
    let policy = RemoteBrowserTransferPolicy {
        clipboard: RemoteBrowserClipboardMode::Disabled,
        upload: true,
        download: true,
        print: false,
        file_transfer: RemoteBrowserFileTransferPolicy {
            allowed_mime_types: vec!["application/pdf".into()],
            ..Default::default()
        },
    };
    driver.apply_initial_policies(&policy).await.unwrap();
    let _auto = peer.inbound_commands.recv().await.unwrap();
    let dl_cmd: serde_json::Value =
        serde_json::from_str(&peer.inbound_commands.recv().await.unwrap()).unwrap();
    assert_eq!(dl_cmd["method"], "Browser.setDownloadBehavior");
    assert_eq!(dl_cmd["params"]["behavior"], "allowAndName");
    assert_eq!(
        dl_cmd["params"]["downloadPath"],
        "/run/warpgate-rbi-guest/sas/out"
    );

    driver
        .apply_child_target_policies("page-1", &policy)
        .await
        .unwrap();
    let mut methods = Vec::new();
    for _ in 0..6 {
        let v: serde_json::Value =
            serde_json::from_str(&peer.inbound_commands.recv().await.unwrap()).unwrap();
        methods.push(v["method"].as_str().unwrap().to_owned());
    }
    assert!(methods.contains(&"Page.setInterceptFileChooserDialog".to_owned()));
    assert!(methods.contains(&"DOM.enable".to_owned()));

    let mut media = warpgate_rbi::AdaptiveMediaController::new(
        warpgate_rbi::AdaptiveMediaConfig::default(),
        1280,
        720,
    );
    let fc_evt = driver
        .process_raw_frame(
            &json!({
                "method": "Page.fileChooserOpened",
                "sessionId": "page-1",
                "params": { "backendNodeId": 77, "mode": "selectMultiple" }
            })
            .to_string(),
            &policy,
            &meta,
            &mut media,
        )
        .await
        .unwrap();
    assert_eq!(
        fc_evt,
        Some(CdpDriverEvent::FileChooserOpened {
            cdp_session_id: Some("page-1".into()),
            backend_node_id: Some(77),
            multiple: true,
        })
    );

    let prog_evt = driver
        .process_raw_frame(
            &json!({
                "method": "Browser.downloadProgress",
                "params": { "guid": "g1", "state": "inProgress", "totalBytes": -1, "receivedBytes": 512 }
            })
            .to_string(),
            &policy,
            &meta,
            &mut media,
        )
        .await
        .unwrap();
    assert_eq!(
        prog_evt,
        Some(CdpDriverEvent::DownloadProgress {
            guid: "g1".into(),
            state: "inProgress".into(),
            total_bytes: 0,
            received_bytes: 512,
        })
    );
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

#[tokio::test]
async fn e2e_upload_download_sha256_recording_early_cancel_icap_and_revocation() {
    let tmp = tempdir().unwrap();
    let guest_sas = tmp.path().join("guest-sas");
    let host_sas = tmp.path().join("host-sas");
    let ft_sock = tmp.path().join("ft.sock");
    #[cfg(unix)]
    #[allow(unsafe_code)]
    let egid = unsafe { libc::getegid() };
    #[cfg(not(unix))]
    let egid = 0u32;
    prepare_guest_sas_dirs(&guest_sas, egid).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ft_cfg = GuestFileTransferConfig {
        sas_dir: guest_sas.clone(),
        allow_upload: true,
        allow_download: true,
        max_file_size_bytes: 1024,
        chromium_gid: egid,
        resize_controller: None,
    };
    let ft_sock_clone = ft_sock.clone();
    tokio::spawn(async move {
        let _ = serve_file_transfer_uds(&ft_sock_clone, ft_cfg, shutdown_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Spawn mock ICAP server that flags EICAR and passes clean files.
    let icap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let icap_addr = icap_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = icap_listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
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

    let mut scanners = BTreeMap::new();
    scanners.insert(
        "av".into(),
        IcapScannerConfig {
            url: format!("icap://{icap_addr}/avscan"),
            tls: Tls::default(),
            connect_timeout_seconds: 2,
            scan_timeout_seconds: 5,
            preview_bytes: 4096,
            fail_mode: IcapFailMode::FailClosed,
        },
    );
    let (_db_dir, services) = make_services(true, scanners).await;

    let mut cfg = RbiManagerConfig::default();
    cfg.sas_root_dir = host_sas.clone();
    cfg.icap_scanners = services
        .config
        .lock()
        .await
        .store
        .rbi
        .as_ref()
        .unwrap()
        .icap_scanners
        .clone();
    let launcher = Arc::new(SasMockLauncher {
        ft_socket_path: ft_sock,
        peers: Mutex::new(Vec::new()),
    });
    let manager = RbiClientManager::with_launcher(cfg, launcher.clone());

    let alice_id = UserId(Uuid::new_v4());
    let alice = RequestAuthorization::UserToken {
        user_id: alice_id,
        username: "alice".into(),
    }
    .as_full_user()
    .unwrap();
    let target = make_target(RemoteBrowserTransferPolicy {
        clipboard: RemoteBrowserClipboardMode::Disabled,
        upload: true,
        download: true,
        print: false,
        file_transfer: RemoteBrowserFileTransferPolicy {
            max_file_size_bytes: 1024,
            max_session_total_bytes: 4096,
            max_files_per_session: 10,
            allowed_mime_types: vec!["application/pdf".into(), "text/plain".into()],
            icap_profile: Some("av".into()),
        },
    });
    let sid = manager
        .create_session(
            &services,
            make_auth(alice_id, target),
            None,
            None,
            None,
            allow_check(),
        )
        .await
        .unwrap();
    let session = manager.lookup_user_session(sid, &alice).await.unwrap();
    let mut peer = launcher.take_peer(sid.0).await;

    // Drain initial commands & attach page target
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

    let ft_handle = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Some(h) = session.file_transfer_handle().await {
                return h;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // 1. Trigger file chooser -> Upload valid PDF -> verify guest 0444 + host deleted + DOM.setFileInputFiles
    peer.outbound_events
        .send(
            json!({
                "method": "Page.fileChooserOpened",
                "sessionId": "page-1",
                "params": { "backendNodeId": 42, "mode": "selectSingle" }
            })
            .to_string(),
        )
        .await
        .unwrap();

    let request_id = wait_for_server_msg(&session, Duration::from_secs(3), |msg| match msg {
        RbiServerMessage::FileChooserRequested { request_id, .. } => Some(request_id),
        _ => None,
    })
    .await;

    let pdf = b"%PDF-1.7\nclean document";
    let expected_pdf_sha = HEXLOWER.encode(&Sha256::digest(pdf));
    let up_ok = ft_handle
        .handle_upload(request_id, "clean.pdf", Cursor::new(pdf))
        .await
        .unwrap();
    assert_eq!(up_ok.sha256, expected_pdf_sha);
    assert_eq!(up_ok.detected_mime, "application/pdf");

    // Host `.verified` copy wiped immediately!
    let verified_path = ft_handle
        .sas()
        .session_dir()
        .join(format!("{}.verified", up_ok.transfer_id));
    assert!(!verified_path.exists());

    // Guest file exists with mode 0444 and CDP DOM.setFileInputFiles received it
    let guest_uploaded = guest_sas
        .join(GUEST_SAS_IN_SUBDIR)
        .join(up_ok.transfer_id.to_string())
        .join("clean.pdf");
    assert_eq!(fs::read(&guest_uploaded).unwrap(), pdf);
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(&guest_uploaded).unwrap().permissions().mode() & 0o777,
        GUEST_SAS_UPLOAD_FILE_MODE
    );
    let mut saw_set_files = false;
    while let Ok(raw) = peer.inbound_commands.try_recv() {
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        if v["method"] == "DOM.setFileInputFiles" {
            assert_eq!(v["params"]["backendNodeId"], 42);
            assert_eq!(
                v["params"]["files"][0],
                guest_uploaded.to_string_lossy().as_ref()
            );
            saw_set_files = true;
        }
    }
    assert!(saw_set_files, "expected DOM.setFileInputFiles CDP command");

    // 2. EICAR upload rejected fail-closed by ICAP
    peer.outbound_events
        .send(
            json!({
                "method": "Page.fileChooserOpened",
                "sessionId": "page-1",
                "params": { "backendNodeId": 43, "mode": "selectSingle" }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let req2 = wait_for_server_msg(&session, Duration::from_secs(3), |msg| match msg {
        RbiServerMessage::FileChooserRequested { request_id, .. } => Some(request_id),
        _ => None,
    })
    .await;
    let eicar_err = ft_handle
        .handle_upload(req2, "bad.txt", Cursor::new(b"test EICAR string"))
        .await
        .unwrap_err();
    assert!(matches!(
        eicar_err,
        FileUploadError::Rejected(ref r) if r.reason == FileTransferBlockReason::IcapInfected
    ));

    // 3. Oversized download triggers early Browser.cancelDownload
    peer.outbound_events
        .send(
            json!({
                "method": "Browser.downloadWillBegin",
                "params": { "guid": "big-dl", "suggestedFilename": "huge.pdf" }
            })
            .to_string(),
        )
        .await
        .unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Browser.downloadProgress",
                "params": { "guid": "big-dl", "state": "inProgress", "totalBytes": 2048, "receivedBytes": 100 }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let mut saw_cancel = false;
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(raw) = peer.inbound_commands.recv().await.ok_or(()) {
                let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
                if v["method"] == "Browser.cancelDownload" && v["params"]["guid"] == "big-dl" {
                    saw_cancel = true;
                    break;
                }
            }
        }
    })
    .await
    .unwrap();
    assert!(saw_cancel);

    // 4. Valid download pulled from guest (immediately unlinked), SHA-256 parity verified, DownloadReady emitted
    let dl_guid = "good-dl-guid";
    let dl_bytes = b"clean report text";
    let expected_dl_sha = HEXLOWER.encode(&Sha256::digest(dl_bytes));
    let dl_guest_path = guest_sas.join(GUEST_SAS_OUT_SUBDIR).join(dl_guid);
    fs::write(&dl_guest_path, dl_bytes).unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Browser.downloadWillBegin",
                "params": { "guid": dl_guid, "suggestedFilename": "report.txt" }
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
    let (dl_tid, dl_sha) = wait_for_server_msg(&session, Duration::from_secs(3), |msg| match msg {
        RbiServerMessage::DownloadReady {
            transfer_id,
            sha256,
            ..
        } => Some((transfer_id, sha256)),
        _ => None,
    })
    .await;
    assert_eq!(dl_sha, expected_dl_sha);
    assert!(
        !dl_guest_path.exists(),
        "guest download must be unlinked after pull"
    );

    // 5. Revoking session wipes host staging dir immediately
    let session_sas_dir = ft_handle.sas().session_dir().to_path_buf();
    assert!(session_sas_dir.join(format!("{dl_tid}.verified")).exists());
    session
        .revoke(warpgate_rbi::SessionRevokeReason::AdminRevoked)
        .await;
    manager.remove_session(sid).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !session_sas_dir.exists(),
        "revocation must wipe staging dir"
    );

    // 6. Verify RemoteBrowserRecorder captured file_transfer_allowed and file_transfer_blocked SHA-256 PolicyEvents
    let recs = Recording::Entity::find()
        .filter(Recording::Column::Kind.eq(RecordingKind::RemoteBrowser))
        .all(&services.db)
        .await
        .unwrap();
    assert_eq!(recs.len(), 1);
    let access = services
        .recordings
        .access(&recs[0], RecordingFile::NDJsonData)
        .await
        .unwrap();
    let data = String::from_utf8(fs::read(access.local_path().unwrap()).unwrap()).unwrap();
    let items: Vec<RemoteBrowserRecordingItem> = data
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let has_upload_allowed = items.iter().any(|item| {
        matches!(
            item,
            RemoteBrowserRecordingItem::PolicyEvent { event, detail, .. }
                if event == "file_transfer_allowed" && detail.contains(&expected_pdf_sha)
        )
    });
    let has_eicar_blocked = items.iter().any(|item| {
        matches!(
            item,
            RemoteBrowserRecordingItem::PolicyEvent { event, detail, .. }
                if event == "file_transfer_blocked" && detail.contains("icap_infected")
        )
    });
    let has_download_allowed = items.iter().any(|item| {
        matches!(
            item,
            RemoteBrowserRecordingItem::PolicyEvent { event, detail, .. }
                if event == "file_transfer_allowed" && detail.contains(&expected_dl_sha)
        )
    });
    assert!(
        has_upload_allowed,
        "missing upload PolicyEvent in {items:?}"
    );
    assert!(
        has_eicar_blocked,
        "missing EICAR blocked PolicyEvent in {items:?}"
    );
    assert!(
        has_download_allowed,
        "missing download PolicyEvent in {items:?}"
    );

    // Ensure unused warning doesn't trigger for helpers
    let _ = (spawn_mock_icap, RbiClientMessage::RequestKeyframe);
    let _ = shutdown_tx.send(true);
}
