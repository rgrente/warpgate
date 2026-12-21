#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nix::unistd::{getgid, getuid};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::{Layer, Registry};
use uuid::Uuid;
use warpgate_rbi_broker::{
    BrokerClient, BrokerConfig, BrokerError, BrokerRequest, BrokerResponse, BrokerService,
    CdpBridgeOutcome, CgroupKillMethod, CgroupManager, ChromiumLaunchConfig, ChromiumLaunchSpec,
    ContainerRuntime, CtrKataConfig, CtrKataRuntime, DEFAULT_GUEST_PROXY_ADDR,
    DEFAULT_LOOPBACK_PROXY_MAX_CONNS, DEFAULT_MAX_VSOCK_EGRESS_CONNS_PER_CID, DEFAULT_SOCKET_MODE,
    ErrorCode, GuestClipboardMode, GuestFsPaths, GuestHandshakeAck, GuestSessionConfig,
    GuestTransferPolicy, KernelEgressRejectReason, KernelEgressRouter, LoopbackProxyForwarder,
    MAX_FRAME_BYTES, MockContainerRuntime, OrphanReapReason, OrphanReapSource, PeerAuthPolicy,
    RuntimeSpawnSpec, RuntimeTaskInfo, SessionProfile, SessionState, TMPFS_DIR_MODE,
    TMPFS_FILE_MODE, UdsEgressDialer, accept_single_shot_handshake_uds,
    accept_single_shot_handshake_uds_with_stream, apply_guest_session_files,
    bridge_stream_to_cdp_pipe, build_chromium_launch_spec, build_chromium_managed_policy,
    container_id_for_session, find_qemu_guest_cid_in_proc, read_frame, spawn_command_with_cdp_pipe,
    terminate_child_gracefully, validate_custom_ca_pem, verify_peer_cred, write_frame,
};

#[derive(Clone, Default)]
struct CapturedAuditEvents {
    events: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
}

struct FieldRecorder {
    fields: BTreeMap<String, String>,
}

impl Visit for FieldRecorder {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.fields
            .insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_owned(), value.to_owned());
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_owned(), value.to_string());
    }
}

impl<S> Layer<S> for CapturedAuditEvents
where
    S: tracing::Subscriber,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() != "audit" {
            return;
        }
        let mut recorder = FieldRecorder {
            fields: BTreeMap::new(),
        };
        event.record(&mut recorder);
        if let Ok(mut guard) = self.events.lock() {
            guard.push(recorder.fields);
        }
    }
}

fn current_uid_gid() -> (u32, u32) {
    (getuid().as_raw(), getgid().as_raw())
}

fn make_broker_config(
    tmp: &TempDir,
    peer_auth: PeerAuthPolicy,
    max_lease_ttl: Duration,
    reconcile_interval: Duration,
) -> BrokerConfig {
    BrokerConfig {
        socket_path: tmp.path().join("broker.sock"),
        socket_mode: DEFAULT_SOCKET_MODE,
        peer_auth,
        vsock_dir: tmp.path().join("vsock"),
        egress_dir: tmp.path().join("egress"),
        max_lease_ttl,
        heartbeat_ttl: warpgate_rbi_broker::DEFAULT_HEARTBEAT_TTL,
        reconcile_interval,
        max_sessions: 16,
        warm_pool_size: 0,
    }
}

#[test]
fn broker_service_uses_config_egress_dir_and_defaults_when_empty() {
    let tmp = TempDir::new().unwrap();
    let (uid, _) = current_uid_gid();
    let custom_egress = tmp.path().join("custom-egress");
    let mut cfg = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_secs(60),
        Duration::from_secs(10),
    );
    cfg.egress_dir = custom_egress.clone();
    let svc = BrokerService::new(
        cfg.clone(),
        CgroupManager::new(tmp.path().join("cgroups")),
        Arc::new(MockContainerRuntime::new()),
    );
    assert_eq!(svc.egress_socket_dir(), custom_egress.as_path());
    assert_eq!(svc.config().egress_dir, custom_egress);

    let mut empty_cfg = cfg;
    empty_cfg.egress_dir = PathBuf::new();
    let svc_default = BrokerService::new(
        empty_cfg,
        CgroupManager::new(tmp.path().join("cgroups-default")),
        Arc::new(MockContainerRuntime::new()),
    );
    assert_eq!(
        svc_default.egress_socket_dir(),
        Path::new(warpgate_rbi_broker::DEFAULT_EGRESS_SOCKET_DIR)
    );
}

// ---------------------------------------------------------------------------
// 1. SO_PEERCRED allow / deny tests on real Unix domain socket
// ---------------------------------------------------------------------------

#[tokio::test]
async fn peer_cred_allows_and_denies_on_real_uds() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("peercred.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let (uid, gid) = current_uid_gid();
    let wrong_uid = uid.wrapping_add(1);
    let wrong_gid = gid.wrapping_add(1);

    let accept_task = tokio::spawn(async move {
        let mut results = Vec::new();
        for _ in 0..5 {
            let (stream, _) = listener.accept().await.unwrap();
            results.push(stream);
        }
        results
    });

    let mut clients = Vec::new();
    for _ in 0..5 {
        clients.push(UnixStream::connect(&sock_path).await.unwrap());
    }
    let server_streams = accept_task.await.unwrap();

    // 1. Matching UID allowed.
    let id = verify_peer_cred(&server_streams[0], &PeerAuthPolicy::allow_uids(vec![uid])).unwrap();
    assert_eq!(id.uid, uid);
    assert_eq!(id.gid, gid);
    assert!(id.pid.is_some());

    // 2. Matching UID + GID allowed.
    let id2 = verify_peer_cred(
        &server_streams[1],
        &PeerAuthPolicy::allow_uids_and_gids(vec![uid], vec![gid]),
    )
    .unwrap();
    assert_eq!(id2.uid, uid);
    assert_eq!(id2.gid, gid);

    // 3. Mismatched UID denied.
    let err = verify_peer_cred(
        &server_streams[2],
        &PeerAuthPolicy::allow_uids(vec![wrong_uid]),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        BrokerError::UnauthorizedPeer { uid: u, gid: g } if u == uid && g == gid
    ));

    // 4. Matching UID but mismatched GID denied.
    let err = verify_peer_cred(
        &server_streams[3],
        &PeerAuthPolicy::allow_uids_and_gids(vec![uid], vec![wrong_gid]),
    )
    .unwrap_err();
    assert!(matches!(err, BrokerError::UnauthorizedPeer { .. }));

    // 5. Empty allowlist fails closed.
    let err =
        verify_peer_cred(&server_streams[4], &PeerAuthPolicy::allow_uids(vec![])).unwrap_err();
    assert!(matches!(err, BrokerError::UnauthorizedPeer { .. }));

    drop(clients);
}

#[tokio::test]
async fn broker_uds_rejects_unauthorized_peer_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let (uid, _gid) = current_uid_gid();
    let denied_policy = PeerAuthPolicy::allow_uids(vec![uid.wrapping_add(42)]);

    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(MockContainerRuntime::new());
    let config = make_broker_config(
        &tmp,
        denied_policy,
        Duration::from_secs(600),
        Duration::from_secs(60),
    );

    let service = Arc::new(BrokerService::new(config, cgroup, runtime.clone()));
    let handle = service.start_background().await.unwrap();
    let client = BrokerClient::new(handle.socket_path());

    let err = client
        .spawn_session(Uuid::new_v4(), SessionProfile::Standard)
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::Protocol(_) | BrokerError::Io(_)));
    assert!(
        runtime.active_specs().is_empty(),
        "unauthorized peer must never spawn a sandbox"
    );

    handle.shutdown().await;
}

// ---------------------------------------------------------------------------
// 2. Declarative protocol serialization & rejection of unknown fields
// ---------------------------------------------------------------------------

#[test]
fn declarative_protocol_roundtrips_and_rejects_unknown_fields() {
    let session_id = Uuid::new_v4();
    let spawn = BrokerRequest::SpawnSession {
        session_id,
        profile: SessionProfile::Standard,
    };
    let json = serde_json::to_string(&spawn).unwrap();
    let parsed: BrokerRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, spawn);

    let destroy = BrokerRequest::DestroySession { session_id };
    let parsed_destroy: BrokerRequest =
        serde_json::from_str(&serde_json::to_string(&destroy).unwrap()).unwrap();
    assert_eq!(parsed_destroy, destroy);

    let list = BrokerRequest::ListSessions;
    let parsed_list: BrokerRequest =
        serde_json::from_str(&serde_json::to_string(&list).unwrap()).unwrap();
    assert_eq!(parsed_list, list);

    // Strictly reject raw OCI specs, image refs, host mounts, arbitrary env vars, or commands.
    let forbidden_payloads = [
        format!(
            r#"{{"type":"spawn_session","session_id":"{session_id}","profile":"standard","image_ref":"evil:latest"}}"#
        ),
        format!(
            r#"{{"type":"spawn_session","session_id":"{session_id}","profile":"standard","oci_spec":{{"root":{{"path":"/"}}}}}}"#
        ),
        format!(
            r#"{{"type":"spawn_session","session_id":"{session_id}","profile":"standard","mounts":["/:/host"]}}"#
        ),
        format!(
            r#"{{"type":"spawn_session","session_id":"{session_id}","profile":"standard","env":["LD_PRELOAD=/tmp/pwn.so"]}}"#
        ),
        format!(
            r#"{{"type":"spawn_session","session_id":"{session_id}","profile":"custom_unapproved"}}"#
        ),
        format!(r#"{{"type":"destroy_session","session_id":"{session_id}","extra":true}}"#),
        r#"{"type":"list_sessions","filter":"*"}"#.to_owned(),
    ];

    for payload in forbidden_payloads {
        let res = serde_json::from_str::<BrokerRequest>(&payload);
        assert!(
            res.is_err(),
            "expected declarative protocol to reject payload: {payload}"
        );
    }
}

#[tokio::test]
async fn broker_uds_rejects_raw_request_with_unknown_fields_and_oversized_frame() {
    let tmp = TempDir::new().unwrap();
    let (uid, _) = current_uid_gid();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(MockContainerRuntime::new());
    let config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_secs(600),
        Duration::from_secs(60),
    );
    let service = Arc::new(BrokerService::new(config, cgroup, runtime.clone()));
    let handle = service.start_background().await.unwrap();

    // Send a raw framed JSON payload containing forbidden `image_ref`.
    let mut stream = UnixStream::connect(handle.socket_path()).await.unwrap();
    let raw_payload = format!(
        r#"{{"type":"spawn_session","session_id":"{}","profile":"standard","image_ref":"alpine:latest"}}"#,
        Uuid::new_v4()
    );
    let len = u32::try_from(raw_payload.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    stream.write_all(raw_payload.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let resp: BrokerResponse = read_frame(&mut stream).await.unwrap().unwrap();
    assert!(matches!(
        resp,
        BrokerResponse::Error {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));
    assert!(runtime.active_specs().is_empty());

    // Send an oversized frame header (> MAX_FRAME_BYTES) and assert rejection.
    let mut stream2 = UnixStream::connect(handle.socket_path()).await.unwrap();
    let oversized_len = u32::try_from(MAX_FRAME_BYTES + 1).unwrap();
    stream2
        .write_all(&oversized_len.to_be_bytes())
        .await
        .unwrap();
    stream2.flush().await.unwrap();

    let resp2: BrokerResponse = read_frame(&mut stream2).await.unwrap().unwrap();
    assert!(matches!(
        resp2,
        BrokerResponse::Error {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));

    handle.shutdown().await;
}

// ---------------------------------------------------------------------------
// 3. Cgroup v2 manager tests on tempdir + CtrKataRuntime command invariants
// ---------------------------------------------------------------------------

#[test]
fn cgroup_v2_manager_writes_limits_kills_and_cleans_up() {
    let tmp = TempDir::new().unwrap();
    let mgr = CgroupManager::new(tmp.path().join("warpgate-rbi.slice"));
    let session_id = Uuid::new_v4();
    let limits = SessionProfile::Standard.default_cgroup_limits();

    let dir = mgr.create_session_cgroup(session_id, &limits).unwrap();
    assert!(dir.is_dir());

    assert_eq!(
        fs::read_to_string(dir.join("cpu.max")).unwrap(),
        "300000 100000"
    );
    assert_eq!(
        fs::read_to_string(dir.join("memory.max")).unwrap(),
        (1536u64 * 1024 * 1024).to_string()
    );
    assert_eq!(fs::read_to_string(dir.join("pids.max")).unwrap(), "512");
    assert_eq!(mgr.list_session_cgroups().unwrap(), vec![session_id]);

    // Step 1: verify `cgroup.kill` receives `"1"`.
    let method = mgr.kill_session_cgroup(session_id).unwrap();
    assert_eq!(method, CgroupKillMethod::CgroupKillFile);
    assert_eq!(fs::read_to_string(dir.join("cgroup.kill")).unwrap(), "1");

    // Step 2: destroy cleans up the cgroup directory completely.
    mgr.destroy_session_cgroup(session_id).unwrap();
    assert!(!dir.exists());
    assert!(mgr.list_session_cgroups().unwrap().is_empty());

    // Step 3: idempotent destroy on already-removed cgroup succeeds.
    mgr.destroy_session_cgroup(session_id).unwrap();
}

#[test]
fn cgroup_v2_manager_falls_back_to_cgroup_procs_when_kill_file_unwritable() {
    let tmp = TempDir::new().unwrap();
    let mgr = CgroupManager::new(tmp.path().join("warpgate-rbi.slice"));
    let session_id = Uuid::new_v4();
    let limits = SessionProfile::Compact.default_cgroup_limits();

    let dir = mgr.create_session_cgroup(session_id, &limits).unwrap();
    // Create a directory named `cgroup.kill` so writing `"1"` fails with EISDIR and forces
    // the `cgroup.procs` fallback path.
    fs::create_dir(dir.join("cgroup.kill")).unwrap();
    // Populate `cgroup.procs` with invalid/non-killable PIDs (0, 1, and a high unused PID).
    fs::write(dir.join("cgroup.procs"), "0\n1\n99999999\n").unwrap();

    let method = mgr.kill_session_cgroup(session_id).unwrap();
    assert_eq!(method, CgroupKillMethod::ProcsFallback { signaled_pids: 0 });

    mgr.destroy_session_cgroup(session_id).unwrap();
    assert!(!dir.exists());
}

#[test]
fn cgroup_v2_manager_removes_nested_sub_cgroup_directories() {
    let tmp = TempDir::new().unwrap();
    let mgr = CgroupManager::new(tmp.path().join("warpgate-rbi.slice"));
    let session_id = Uuid::new_v4();
    let dir = mgr.session_path(session_id);

    // Simulate a real cgroupfs layout with nested sub-cgroups and zero regular files so
    // `remove_session_dir` cleans up purely via depth-first `rmdir` (no `remove_dir_all`).
    fs::create_dir_all(dir.join("kata-sandbox/nested-leaf")).unwrap();
    assert!(dir.join("kata-sandbox/nested-leaf").is_dir());

    mgr.destroy_session_cgroup(session_id).unwrap();
    assert!(!dir.exists());
}

#[test]
fn ctr_kata_runtime_builds_hardened_args_and_parses_containers() {
    let runtime = CtrKataRuntime::new(CtrKataConfig {
        ctr_binary: PathBuf::from("/usr/bin/ctr"),
        namespace: "warpgate-rbi".to_owned(),
        runtime: "io.containerd.kata.v2".to_owned(),
        runtime_config_path: PathBuf::from("/etc/warpgate-rbi/kata-configuration.toml"),
        image_ref: "ghcr.io/warp-tech/warpgate-rbi-guest@sha256:deadbeef".to_owned(),
        seccomp_profile_path: Some(PathBuf::from("/etc/warpgate-rbi/seccomp-container.json")),
    });

    let id = Uuid::new_v4();
    let spec = RuntimeSpawnSpec {
        session_id: id,
        container_id: container_id_for_session(id),
        profile: SessionProfile::Standard,
        cgroup_path: format!("/warpgate-rbi.slice/rbi-session-{id}"),
        vsock_uds_path: PathBuf::from(format!("/run/warpgate-rbi/vsock/rbi-{id}.vsock")),
    };

    let args = runtime.build_run_args(&spec);
    assert!(
        args.windows(2)
            .any(|w| w == ["--runtime", "io.containerd.kata.v2"])
    );
    assert!(args.windows(2).any(|w| {
        w == [
            "--runtime-config-path",
            "/etc/warpgate-rbi/kata-configuration.toml",
        ]
    }));
    assert!(
        args.windows(2)
            .any(|w| w == ["--cgroup", spec.cgroup_path.as_str()])
    );
    assert!(args.iter().any(|a| a == "--read-only"));

    // Writable tmpfs mounts required under `--read-only` rootfs, WITHOUT overlaying `/etc/ssl/certs`.
    for expected_mount in [
        "type=tmpfs,src=tmpfs,dst=/etc/chromium/policies/managed,options=rw:nosuid:nodev:noexec:mode=0755",
        "type=tmpfs,src=tmpfs,dst=/run/warpgate-rbi-guest,options=rw:nosuid:nodev:mode=0711",
        "type=tmpfs,src=tmpfs,dst=/run/warpgate-rbi-guest/sas,options=rw:nosuid:nodev:noexec:mode=0755:size=268435456",
        "type=tmpfs,src=tmpfs,dst=/tmp,options=rw:nosuid:nodev:mode=1777:size=268435456",
    ] {
        assert!(
            args.windows(2).any(|w| w == ["--mount", expected_mount]),
            "missing expected tmpfs mount: {expected_mount}"
        );
    }
    assert!(
        !args.iter().any(|a| a.contains("/etc/ssl/certs")),
        "must NOT mount tmpfs over /etc/ssl/certs so system CAs remain intact"
    );

    // SessionProfile resource limits propagated to `ctr run`.
    for (profile, expected_mem, expected_quota, expected_period) in [
        (
            SessionProfile::Compact,
            (1024u64 * 1024 * 1024).to_string(),
            "100000",
            "100000",
        ),
        (
            SessionProfile::Standard,
            (1536u64 * 1024 * 1024).to_string(),
            "300000",
            "100000",
        ),
        (
            SessionProfile::HighMemory,
            (3072u64 * 1024 * 1024).to_string(),
            "300000",
            "100000",
        ),
    ] {
        let mut profiled_spec = spec.clone();
        profiled_spec.profile = profile;
        let profiled_args = runtime.build_run_args(&profiled_spec);
        assert!(
            profiled_args
                .windows(2)
                .any(|w| w == ["--memory-limit", expected_mem.as_str()]),
            "profile {profile:?} missing --memory-limit {expected_mem}"
        );
        assert!(
            profiled_args
                .windows(2)
                .any(|w| w == ["--cpu-quota", expected_quota]),
            "profile {profile:?} missing --cpu-quota {expected_quota}"
        );
        assert!(
            profiled_args
                .windows(2)
                .any(|w| w == ["--cpu-period", expected_period]),
            "profile {profile:?} missing --cpu-period {expected_period}"
        );
    }

    // Session & vsock UDS metadata labels wired into `ctr run`.
    let expected_session_label = format!("warpgate.rbi.session_id={id}");
    let expected_vsock_label = format!(
        "warpgate.rbi.vsock_uds_path={}",
        spec.vsock_uds_path.display()
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--label", expected_session_label.as_str()])
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--label", expected_vsock_label.as_str()])
    );

    // Container-level seccomp passed only when configured.
    assert!(args.windows(2).any(|w| {
        w == [
            "--seccomp-profile",
            "/etc/warpgate-rbi/seccomp-container.json",
        ]
    }));
    let runtime_no_seccomp = CtrKataRuntime::new(CtrKataConfig {
        seccomp_profile_path: None,
        ..runtime.config().clone()
    });
    let args_no_seccomp = runtime_no_seccomp.build_run_args(&spec);
    assert!(
        !args_no_seccomp
            .iter()
            .any(|a| a == "--seccomp" || a == "--seccomp-profile")
    );

    let id2 = Uuid::new_v4();
    let stdout = format!(
        "unrelated-container\nwarpgate-rbi-{id}\nwarpgate-rbi-not-a-uuid\nwarpgate-rbi-{id2}\n"
    );
    let parsed = CtrKataRuntime::parse_container_list(&stdout);
    let mut expected = vec![id, id2];
    expected.sort_unstable();
    assert_eq!(parsed, expected);
}

// ---------------------------------------------------------------------------
// 4. Full SpawnSession -> ListSessions -> DestroySession lifecycle over UDS
// ---------------------------------------------------------------------------

#[tokio::test]
async fn full_broker_lifecycle_over_uds_with_mock_runtime() {
    let tmp = TempDir::new().unwrap();
    let (uid, gid) = current_uid_gid();
    let cgroup_root = tmp.path().join("cgroups");
    let cgroup = CgroupManager::new(&cgroup_root);
    let runtime = Arc::new(MockContainerRuntime::new());
    let config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids_and_gids(vec![uid], vec![gid]),
        Duration::from_secs(600),
        Duration::from_secs(60),
    );

    let service = Arc::new(BrokerService::new(config, cgroup.clone(), runtime.clone()));
    let handle = service.start_background().await.unwrap();
    let client = BrokerClient::new(handle.socket_path());

    // Initially empty.
    assert!(client.list_sessions().await.unwrap().is_empty());

    // SpawnSession
    let session_id = Uuid::new_v4();
    let spawned = client
        .spawn_session(session_id, SessionProfile::HighMemory)
        .await
        .unwrap();
    assert_eq!(spawned.session_id, session_id);
    assert_eq!(spawned.state, SessionState::Running);
    assert!(
        spawned
            .vsock_uds_path
            .to_string_lossy()
            .contains(&session_id.to_string())
    );

    // Verify cgroup limits written on host filesystem.
    let cg_dir = cgroup.session_path(session_id);
    assert!(cg_dir.is_dir());
    assert_eq!(
        fs::read_to_string(cg_dir.join("memory.max")).unwrap(),
        (3072u64 * 1024 * 1024).to_string()
    );
    assert_eq!(fs::read_to_string(cg_dir.join("pids.max")).unwrap(), "768");

    // Duplicate SpawnSession fails with AlreadyExists.
    let dup_err = client
        .spawn_session(session_id, SessionProfile::Standard)
        .await
        .unwrap_err();
    assert!(matches!(dup_err, BrokerError::SessionAlreadyExists(id) if id == session_id));

    // ListSessions returns the active session.
    let listed = client.list_sessions().await.unwrap();
    assert_eq!(listed, vec![spawned]);

    // Runtime failure during spawn rolls back cgroup and lease cleanly.
    let failing_id = Uuid::new_v4();
    runtime.fail_next_spawn("simulated kata shim failure");
    let spawn_err = client
        .spawn_session(failing_id, SessionProfile::Standard)
        .await
        .unwrap_err();
    assert!(matches!(spawn_err, BrokerError::Runtime(_)));
    assert!(
        !cgroup.session_path(failing_id).exists(),
        "failed spawn must roll back its host cgroup"
    );

    // DestroySession removes runtime task, cgroup, and lease.
    client.destroy_session(session_id).await.unwrap();
    assert!(!cg_dir.exists());
    assert!(runtime.active_specs().is_empty());
    assert!(runtime.destroyed_sessions().contains(&session_id));
    assert!(client.list_sessions().await.unwrap().is_empty());

    // Destroying unknown session returns NotFound.
    let missing = Uuid::new_v4();
    let not_found = client.destroy_session(missing).await.unwrap_err();
    assert!(matches!(not_found, BrokerError::SessionNotFound(id) if id == missing));

    handle.shutdown().await;
}

#[tokio::test]
async fn broker_enforces_max_sessions_limit_reached() {
    let tmp = TempDir::new().unwrap();
    let (uid, _) = current_uid_gid();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(MockContainerRuntime::new());
    let mut config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_secs(600),
        Duration::from_secs(60),
    );
    config.max_sessions = 2;

    let service = Arc::new(BrokerService::new(config, cgroup, runtime));
    let handle = service.clone().start_background().await.unwrap();
    let client = BrokerClient::new(handle.socket_path());

    let s1 = Uuid::new_v4();
    let s2 = Uuid::new_v4();
    let s3 = Uuid::new_v4();

    client
        .spawn_session(s1, SessionProfile::Compact)
        .await
        .unwrap();
    client
        .spawn_session(s2, SessionProfile::Standard)
        .await
        .unwrap();

    // Third session over raw UDS returns `ErrorCode::LimitReached`.
    let mut stream = UnixStream::connect(handle.socket_path()).await.unwrap();
    write_frame(
        &mut stream,
        &BrokerRequest::SpawnSession {
            session_id: s3,
            profile: SessionProfile::Standard,
        },
    )
    .await
    .unwrap();
    let resp: BrokerResponse = read_frame(&mut stream).await.unwrap().unwrap();
    assert!(matches!(
        resp,
        BrokerResponse::Error {
            code: ErrorCode::LimitReached,
            ..
        }
    ));

    // Direct call also surfaces `MaxSessionsReached(2)`.
    let err = service
        .spawn_session(s3, SessionProfile::Standard)
        .await
        .unwrap_err();
    assert!(matches!(err, BrokerError::MaxSessionsReached(2)));

    // Freeing one slot allows spawning `s3`.
    client.destroy_session(s1).await.unwrap();
    client
        .spawn_session(s3, SessionProfile::Standard)
        .await
        .unwrap();

    handle.shutdown().await;
}

// ---------------------------------------------------------------------------
// 5. Startup & periodic orphan reconciliation with `rbi_orphan_reaped` events
// ---------------------------------------------------------------------------

#[tokio::test]
async fn startup_and_periodic_orphan_reconciliation_emits_audit_events() {
    let captured = CapturedAuditEvents::default();
    let subscriber = Registry::default().with(captured.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let tmp = TempDir::new().unwrap();
    let (uid, _) = current_uid_gid();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(MockContainerRuntime::new());

    // Pre-seed three orphans before broker startup:
    // 1. Present in both cgroup and runtime
    // 2. Present in cgroup only
    // 3. Present in runtime only
    let orphan_both = Uuid::new_v4();
    let orphan_cgroup_only = Uuid::new_v4();
    let orphan_runtime_only = Uuid::new_v4();

    let limits = SessionProfile::Standard.default_cgroup_limits();
    cgroup.create_session_cgroup(orphan_both, &limits).unwrap();
    runtime.insert_orphan_task(orphan_both);

    cgroup
        .create_session_cgroup(orphan_cgroup_only, &limits)
        .unwrap();
    runtime.insert_orphan_task(orphan_runtime_only);

    // Short lease TTL and reconcile interval to also test periodic reconciliation!
    let config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_millis(120),
        Duration::from_millis(50),
    );
    let service = Arc::new(BrokerService::new(config, cgroup.clone(), runtime.clone()));

    // Startup reconciliation runs during `start_background` before accepting connections.
    let handle = service.clone().start_background().await.unwrap();

    // Verify all 3 startup orphans were reaped cleanly.
    assert!(cgroup.list_session_cgroups().unwrap().is_empty());
    assert!(runtime.active_session_ids().is_empty());

    let startup_events: Vec<_> = captured
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|ev| ev.get("_type").map(String::as_str) == Some("rbi_orphan_reaped"))
        .cloned()
        .collect();
    assert_eq!(startup_events.len(), 3, "got events: {startup_events:?}");

    let find_event = |events: &[BTreeMap<String, String>], id: Uuid| {
        let id_str = id.to_string();
        events
            .iter()
            .find(|ev| ev.get("session_id").map(String::as_str) == Some(id_str.as_str()))
            .cloned()
    };

    let ev_both = find_event(&startup_events, orphan_both).unwrap();
    assert_eq!(
        ev_both.get("reason").map(String::as_str),
        Some(OrphanReapReason::NotInActiveLeases.as_str())
    );
    assert_eq!(
        ev_both.get("source").map(String::as_str),
        Some(OrphanReapSource::Both.as_str())
    );

    let ev_cg = find_event(&startup_events, orphan_cgroup_only).unwrap();
    assert_eq!(
        ev_cg.get("source").map(String::as_str),
        Some(OrphanReapSource::Cgroup.as_str())
    );

    let ev_rt = find_event(&startup_events, orphan_runtime_only).unwrap();
    assert_eq!(
        ev_rt.get("source").map(String::as_str),
        Some(OrphanReapSource::Runtime.as_str())
    );

    // Spawn a real session whose short lease TTL will expire, and inject a runtime orphan;
    // verify the periodic reconciler reaps both automatically!
    let client = BrokerClient::new(handle.socket_path());
    let expiring_session = Uuid::new_v4();
    client
        .spawn_session(expiring_session, SessionProfile::Standard)
        .await
        .unwrap();

    let late_orphan = Uuid::new_v4();
    runtime.insert_orphan_task(late_orphan);

    // Poll until periodic reconciliation reaps both (generous timeout to avoid flakiness).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let sessions = client.list_sessions().await.unwrap();
        let active_rt = runtime.active_session_ids();
        let active_cg = cgroup.list_session_cgroups().unwrap();
        if sessions.is_empty() && active_rt.is_empty() && active_cg.is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "periodic reconciler did not reap expired/orphaned sessions in time: sessions={sessions:?}, rt={active_rt:?}, cg={active_cg:?}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    // Stop the background reconciler before running direct deterministic `reap_orphans` checks
    // so the background timer cannot race with our scoped subscriber assertions.
    handle.shutdown().await;

    let expired_direct = Uuid::new_v4();
    service
        .spawn_session(expired_direct, SessionProfile::Standard)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(140)).await;
    let reaped = service.reap_orphans().await.unwrap();
    let entry = reaped
        .iter()
        .find(|r| r.session_id == expired_direct)
        .expect("expired lease must be reaped");
    assert_eq!(entry.reason, OrphanReapReason::LeaseExpired);
    let all_events = captured.events.lock().unwrap().clone();
    let ev =
        find_event(&all_events, expired_direct).expect("rbi_orphan_reaped event must be emitted");
    assert_eq!(
        ev.get("_type").map(String::as_str),
        Some("rbi_orphan_reaped")
    );
    assert_eq!(
        ev.get("reason").map(String::as_str),
        Some(OrphanReapReason::LeaseExpired.as_str())
    );

    // If runtime teardown fails, `reap_orphans` must NOT emit a false `rbi_orphan_reaped` event,
    // and must succeed on the subsequent pass once teardown works.
    let failing_orphan = Uuid::new_v4();
    runtime.insert_orphan_task(failing_orphan);
    runtime.fail_next_destroy("transient shim failure");

    let failed_reap = service.reap_orphans().await.unwrap();
    assert!(
        !failed_reap.iter().any(|r| r.session_id == failing_orphan),
        "failed teardown must not be reported as reaped"
    );
    let events_after_fail = captured.events.lock().unwrap().clone();
    assert!(
        find_event(&events_after_fail, failing_orphan).is_none(),
        "failed teardown must not emit rbi_orphan_reaped"
    );

    let retry_reap = service.reap_orphans().await.unwrap();
    assert!(retry_reap.iter().any(|r| r.session_id == failing_orphan));
    let events_after_retry = captured.events.lock().unwrap().clone();
    assert!(find_event(&events_after_retry, failing_orphan).is_some());
}

// ---------------------------------------------------------------------------
// 6. Guest supervisor tests (handshake, loopback proxy, Chromium invariants)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn guest_single_shot_handshake_writes_policy_and_ca_with_0755_0644_and_closes() {
    let tmp = TempDir::new().unwrap();
    let control_sock = tmp.path().join("control.sock");
    let fs_paths = GuestFsPaths {
        policy_dir: tmp.path().join("etc/chromium/policies/managed"),
        ca_cert_path: tmp.path().join("etc/ssl/certs/warpgate-rbi-ca.pem"),
    };

    let session_id = Uuid::new_v4();
    let sample_ca =
        "-----BEGIN CERTIFICATE-----\nMIIBTESTCERTDATA\n-----END CERTIFICATE-----\n".to_owned();
    let config = GuestSessionConfig {
        session_id,
        target_url: "https://internal.corp.example/app".to_owned(),
        transfer_policy: GuestTransferPolicy {
            clipboard: GuestClipboardMode::Disabled,
            upload: false,
            download: false,
            print: true,
            ..Default::default()
        },
        custom_ca_pem: Some(sample_ca.clone()),
        viewport_width: Some(1600),
        viewport_height: Some(900),
        h264_capture: false,
        max_viewport_width: None,
        max_viewport_height: None,
        h264_bitrate_kbps: None,
    };

    let sock_clone = control_sock.clone();
    let paths_clone = fs_paths.clone();
    let server_task = tokio::spawn(async move {
        accept_single_shot_handshake_uds(&sock_clone, &paths_clone, DEFAULT_GUEST_PROXY_ADDR).await
    });

    // Wait briefly until control socket is bound.
    let mut client_stream = loop {
        match UnixStream::connect(&control_sock).await {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    };

    write_frame(&mut client_stream, &config).await.unwrap();
    let ack: GuestHandshakeAck = read_frame(&mut client_stream).await.unwrap().unwrap();
    let (received_cfg, server_ack) = server_task.await.unwrap().unwrap();

    assert_eq!(received_cfg, config);
    assert_eq!(ack, server_ack);
    assert_eq!(ack.session_id, session_id);
    assert_eq!(ack.policy_path, fs_paths.policy_file_path());
    assert_eq!(ack.ca_cert_path, Some(fs_paths.ca_cert_path.clone()));

    // Verify 0755 directory mode and 0644 file mode on policy + CA files.
    let dir_mode = fs::metadata(&fs_paths.policy_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, TMPFS_DIR_MODE);

    let policy_mode = fs::metadata(&ack.policy_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(policy_mode, TMPFS_FILE_MODE);

    let ca_mode = fs::metadata(&fs_paths.ca_cert_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(ca_mode, TMPFS_FILE_MODE);
    assert_eq!(
        fs::read_to_string(&fs_paths.ca_cert_path).unwrap(),
        sample_ca
    );

    // Verify rendered Chromium managed policy JSON contents.
    let policy_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&ack.policy_path).unwrap()).unwrap();
    assert_eq!(policy_val["ProxyMode"], "fixed_servers");
    assert_eq!(policy_val["ProxyServer"], "http://127.0.0.1:3128");
    assert_eq!(policy_val["ProxyBypassList"], "<-loopback>");
    assert_eq!(
        policy_val["CACertificates"],
        serde_json::json!([sample_ca.trim()])
    );
    assert_eq!(policy_val["DnsOverHttpsMode"], "off");
    assert_eq!(policy_val["DownloadRestrictions"], 3);
    assert_eq!(policy_val["EncryptedClientHelloEnabled"], false);
    assert_eq!(policy_val["AllowFileSelectionDialogs"], false);
    assert_eq!(policy_val["PrintingEnabled"], true);
    assert_eq!(policy_val["DefaultClipboardSetting"], 2);
    assert_eq!(policy_val["DeveloperToolsAvailability"], 1);
    assert_eq!(
        policy_val["FileSystemReadBlockedForUrls"],
        serde_json::json!(["*"])
    );
    assert_eq!(
        policy_val["FileSystemWriteBlockedForUrls"],
        serde_json::json!(["*"])
    );
    assert_eq!(
        policy_val["URLBlocklist"],
        serde_json::json!([
            "file://*",
            "chrome://*",
            "chrome-extension://*",
            "devtools://*",
            "mailto:*",
            "tel:*"
        ])
    );

    // Without custom_ca_pem, CACertificates is omitted from policy.
    let mut cfg_no_ca = config.clone();
    cfg_no_ca.custom_ca_pem = None;
    let policy_no_ca = build_chromium_managed_policy(&cfg_no_ca, DEFAULT_GUEST_PROXY_ADDR);
    assert_eq!(policy_no_ca["ProxyBypassList"], "<-loopback>");
    assert_eq!(policy_no_ca["EncryptedClientHelloEnabled"], false);
    assert!(policy_no_ca.get("CACertificates").is_none());

    // Strict PEM validation rejects reversed END/BEGIN, empty body, and unclosed blocks.
    for bad_pem in [
        "-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\nMIIBTEST\n",
        "junk-----BEGIN CERTIFICATE-----\nMIIBTEST\n-----END CERTIFICATE-----",
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
    ] {
        assert!(
            validate_custom_ca_pem(bad_pem).is_err(),
            "expected invalid PEM to be rejected: {bad_pem:?}"
        );
    }

    // Zero viewport dimensions must be rejected inside `apply_guest_session_files` before ack.
    let mut zero_width_cfg = config.clone();
    zero_width_cfg.viewport_width = Some(0);
    assert!(
        apply_guest_session_files(&zero_width_cfg, &fs_paths, DEFAULT_GUEST_PROXY_ADDR).is_err()
    );

    let mut zero_height_cfg = config;
    zero_height_cfg.viewport_height = Some(0);
    assert!(
        apply_guest_session_files(&zero_height_cfg, &fs_paths, DEFAULT_GUEST_PROXY_ADDR).is_err()
    );

    // Verify single-shot guarantee: control socket is gone and a second connection fails.
    assert!(!control_sock.exists());
    assert!(UnixStream::connect(&control_sock).await.is_err());

    // Verify GuestSessionConfig rejects unknown fields.
    let bad_cfg = serde_json::from_str::<GuestSessionConfig>(&format!(
        r#"{{"session_id":"{session_id}","target_url":"https://example.com","extra_flag":"--no-sandbox"}}"#
    ));
    assert!(bad_cfg.is_err());
}

#[test]
fn chromium_managed_policy_disables_encrypted_client_hello_across_configs() {
    let restrictive_cfg = GuestSessionConfig {
        session_id: Uuid::new_v4(),
        target_url: "https://example.com/".to_owned(),
        transfer_policy: GuestTransferPolicy::default(),
        custom_ca_pem: None,
        viewport_width: Some(1280),
        viewport_height: Some(720),
        h264_capture: false,
        max_viewport_width: None,
        max_viewport_height: None,
        h264_bitrate_kbps: None,
    };
    let permissive_cfg = GuestSessionConfig {
        session_id: Uuid::new_v4(),
        target_url: "https://example.com/".to_owned(),
        transfer_policy: GuestTransferPolicy {
            clipboard: GuestClipboardMode::Bidirectional,
            upload: true,
            download: true,
            print: true,
            ..Default::default()
        },
        custom_ca_pem: Some(
            "-----BEGIN CERTIFICATE-----\nMIIBTEST\n-----END CERTIFICATE-----\n".to_owned(),
        ),
        viewport_width: Some(1920),
        viewport_height: Some(1080),
        h264_capture: true,
        max_viewport_width: None,
        max_viewport_height: None,
        h264_bitrate_kbps: None,
    };

    for cfg in [&restrictive_cfg, &permissive_cfg] {
        let policy = build_chromium_managed_policy(cfg, DEFAULT_GUEST_PROXY_ADDR);
        assert_eq!(
            policy["EncryptedClientHelloEnabled"],
            serde_json::json!(false),
            "EncryptedClientHelloEnabled must be strictly false to suppress ECH and ECH GREASE (0xfe0d)"
        );
        assert_eq!(policy["DnsOverHttpsMode"], "off");
        assert_eq!(policy["ProxyMode"], "fixed_servers");
    }
}

#[tokio::test]
async fn guest_loopback_proxy_forwards_streams_and_rejects_non_loopback_bind() {
    assert_eq!(
        DEFAULT_GUEST_PROXY_ADDR,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3128)
    );

    let tmp = TempDir::new().unwrap();
    let egress_sock = tmp.path().join("egress.sock");
    let dialer = Arc::new(UdsEgressDialer::new(&egress_sock));

    // Must refuse 0.0.0.0 and IPv6 loopback binds (strictly 127.0.0.1 only).
    assert!(
        LoopbackProxyForwarder::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 3128),
            dialer.clone(),
        )
        .is_err()
    );
    assert!(
        LoopbackProxyForwarder::new(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3128),
            dialer.clone(),
        )
        .is_err()
    );

    // Mock host egress listener accepting vsock/UDS stream from the guest forwarder.
    let connect_req = b"CONNECT app.example.com:443 HTTP/1.1\r\nHost: app.example.com:443\r\n\r\n";
    let expected_len = connect_req.len();
    let egress_listener = UnixListener::bind(&egress_sock).unwrap();
    let egress_task = tokio::spawn(async move {
        let (mut stream, _) = egress_listener.accept().await.unwrap();
        let mut buf = vec![0u8; expected_len];
        stream.read_exact(&mut buf).await.unwrap();
        let received = String::from_utf8_lossy(&buf).into_owned();
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        received
    });

    // Bind guest loopback proxy on 127.0.0.1:0 (ephemeral loopback port for parallel test safety).
    let forwarder =
        LoopbackProxyForwarder::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), dialer)
            .unwrap();
    let proxy_handle = forwarder.start().await.unwrap();
    assert_eq!(
        proxy_handle.local_addr().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );

    let mut client = TcpStream::connect(proxy_handle.local_addr()).await.unwrap();
    client.write_all(connect_req).await.unwrap();

    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();

    let received_by_host = egress_task.await.unwrap();
    assert_eq!(received_by_host, String::from_utf8_lossy(connect_req));
    assert_eq!(response, b"HTTP/1.1 200 Connection Established\r\n\r\n");

    proxy_handle.shutdown().await;
}

#[test]
fn chromium_launch_spec_enforces_hardening_invariants() {
    let cfg = ChromiumLaunchConfig::hardened("https://app.internal.example/");
    let spec = build_chromium_launch_spec(&cfg).unwrap();

    assert_eq!(spec.uid, 1000);
    assert_eq!(spec.gid, 1000);
    assert_eq!(spec.home_dir, cfg.user_data_dir);

    // Verify `to_std_command` explicitly sets child `HOME` (never inheriting `/root`).
    let cmd = spec.to_std_command();
    let home_env = cmd
        .get_envs()
        .find(|(k, _)| *k == "HOME")
        .and_then(|(_, v)| v);
    assert_eq!(home_env, Some(spec.home_dir.as_os_str()));

    // Verify `to_std_command` invokes `cmd.groups(&[])` to drop supplementary groups:
    // - When unprivileged (typical test host), `setgroups(&[])` fails with `PermissionDenied`
    //   even when uid/gid equal the caller's own uid/gid (where uid/gid alone would succeed).
    // - When privileged (CAP_SETGID / root), `/usr/bin/id -G` reports strictly `gid` with zero
    //   supplementary groups.
    let (cur_uid, cur_gid) = current_uid_gid();
    let (probe_uid, probe_gid) = if cur_uid != 0 && cur_gid != 0 {
        (cur_uid, cur_gid)
    } else {
        (1000, 1000)
    };
    let probe_spec = ChromiumLaunchSpec {
        program: PathBuf::from("/usr/bin/id"),
        args: vec!["-G".to_owned()],
        uid: probe_uid,
        gid: probe_gid,
        home_dir: cfg.user_data_dir.clone(),
        x11_display: None,
    };
    match probe_spec.to_std_command().output() {
        Ok(out) => {
            assert!(out.status.success(), "id -G exited with {}", out.status);
            let groups = String::from_utf8_lossy(&out.stdout);
            assert_eq!(
                groups.trim(),
                probe_gid.to_string(),
                "supplementary groups must be cleared by cmd.groups(&[])"
            );
        }
        Err(err) => {
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "expected EPERM from setgroups(&[]) when running unprivileged, got {err}"
            );
        }
    }

    assert!(spec.args.iter().any(|a| a == "--remote-debugging-pipe"));
    assert!(
        spec.args
            .iter()
            .any(|a| a == "--proxy-server=http://127.0.0.1:3128")
    );
    assert!(
        spec.args
            .iter()
            .any(|a| a == "--disable-features=EncryptedClientHello")
    );
    assert!(
        !spec
            .args
            .iter()
            .any(|a| a.contains("--ignore-certificate-errors")),
        "Chromium args must NEVER include --ignore-certificate-errors"
    );
    assert!(
        !spec
            .args
            .iter()
            .any(|a| a.starts_with("--remote-debugging-port")),
        "Chromium args must NEVER open a loopback CDP listener"
    );
    assert!(spec.args.iter().any(|a| a == "--headless=new"));
    for x11_only in [
        "--ozone-platform=x11",
        "--kiosk",
        "--test-type",
        "--noerrdialogs",
        "--disable-infobars",
        "--disable-session-crashed-bubble",
        "--window-position=0,0",
    ] {
        assert!(
            !spec.args.iter().any(|a| a == x11_only),
            "headless Chromium args must not include X11-only flag {x11_only}"
        );
    }
    assert_eq!(
        spec.args.last().map(String::as_str),
        Some("https://app.internal.example/")
    );

    // X11 mode (`x11_display: Some(":99")`) launches chromeless `--kiosk` without `--headless=new`
    // while preserving all hardening invariants.
    let mut x11_cfg = cfg.clone();
    x11_cfg.x11_display = Some(":99".to_owned());
    let x11_spec = build_chromium_launch_spec(&x11_cfg).unwrap();
    assert_eq!(x11_spec.x11_display.as_deref(), Some(":99"));
    assert!(!x11_spec.args.iter().any(|a| a == "--headless=new"));
    for required in [
        "--remote-debugging-pipe",
        "--ozone-platform=x11",
        "--kiosk",
        "--test-type",
        "--noerrdialogs",
        "--disable-infobars",
        "--disable-session-crashed-bubble",
        "--window-position=0,0",
        "--window-size=1920,1080",
    ] {
        assert!(
            x11_spec.args.iter().any(|a| a == required),
            "X11 Chromium args missing required flag {required}"
        );
    }
    assert!(
        !x11_spec
            .args
            .iter()
            .any(|a| a.contains("--ignore-certificate-errors")),
        "X11 Chromium args must NEVER include --ignore-certificate-errors"
    );
    assert!(
        !x11_spec
            .args
            .iter()
            .any(|a| a.starts_with("--remote-debugging-port")),
        "X11 Chromium args must NEVER open a loopback CDP listener"
    );

    // Reject root UID/GID.
    let mut root_uid = cfg.clone();
    root_uid.uid = 0;
    assert!(build_chromium_launch_spec(&root_uid).is_err());

    let mut root_gid = cfg.clone();
    root_gid.gid = 0;
    assert!(build_chromium_launch_spec(&root_gid).is_err());

    // Reject non-loopback proxy address.
    let mut bad_proxy = cfg.clone();
    bad_proxy.proxy_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 3128);
    assert!(build_chromium_launch_spec(&bad_proxy).is_err());

    // Reject non-HTTP(S) URLs.
    let mut file_url = cfg;
    file_url.target_url = "file:///etc/passwd".to_owned();
    assert!(build_chromium_launch_spec(&file_url).is_err());
}

// ---------------------------------------------------------------------------
// 7. Deploy artifact validation (seccomp JSON & Kata configuration)
// ---------------------------------------------------------------------------

#[test]
fn deploy_seccomp_and_kata_config_enforce_required_hardening() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // Validate seccomp-chromium.json
    let seccomp_raw =
        fs::read_to_string(manifest_dir.join("deploy/seccomp-chromium.json")).unwrap();
    let seccomp: serde_json::Value = serde_json::from_str(&seccomp_raw).unwrap();
    assert_eq!(seccomp["defaultAction"], "SCMP_ACT_ERRNO");

    let syscalls = seccomp["syscalls"].as_array().unwrap();
    let denies_af_vsock = syscalls.iter().any(|rule| {
        rule["action"] == "SCMP_ACT_ERRNO"
            && rule["names"]
                .as_array()
                .is_some_and(|names| names.iter().any(|n| n == "socket"))
            && rule["args"].as_array().is_some_and(|args| {
                args.iter().any(|arg| {
                    arg["index"] == 0 && arg["value"] == 40 && arg["op"] == "SCMP_CMP_EQ"
                })
            })
    });
    assert!(
        denies_af_vsock,
        "seccomp-chromium.json must deny socket(AF_VSOCK == 40)"
    );

    for denied in [
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        "ptrace",
        "process_vm_readv",
        "process_vm_writev",
    ] {
        let found = syscalls.iter().any(|rule| {
            rule["action"] == "SCMP_ACT_ERRNO"
                && rule["names"]
                    .as_array()
                    .is_some_and(|names| names.iter().any(|n| n == denied))
        });
        assert!(found, "seccomp-chromium.json must deny {denied}");
    }

    // Validate kata-configuration.toml
    let kata_cfg = fs::read_to_string(manifest_dir.join("deploy/kata-configuration.toml")).unwrap();
    for required_line in [
        r#"internetworking_model = "none""#,
        "disable_vhost_net = true",
        "rootless = true",
        "default_vcpus = 3",
        "default_memory = 1536",
        "sandbox_cgroup_only = true",
    ] {
        assert!(
            kata_cfg.contains(required_line),
            "kata-configuration.toml must contain `{required_line}`"
        );
    }

    // Validate kata-clh-configuration.toml
    let clh_cfg =
        fs::read_to_string(manifest_dir.join("deploy/kata-clh-configuration.toml")).unwrap();
    for required_line in [
        r#"internetworking_model = "none""#,
        r#"shared_fs = "none""#,
        r#"virtio_fs_daemon = """#,
        "rootless = true",
        "use_vsock = true",
        "sandbox_cgroup_only = true",
        "enable_debug = false",
    ] {
        assert!(
            clh_cfg.lines().any(|line| line.trim() == required_line),
            "kata-clh-configuration.toml must contain `{required_line}`"
        );
    }
    for forbidden_prefix in [
        "enable_template",
        "virtio_fs_cache",
        "virtio_fs_queue_size",
        "virtio_fs_extra_args",
    ] {
        assert!(
            !clh_cfg
                .lines()
                .any(|line| line.trim_start().starts_with(forbidden_prefix)),
            "kata-clh-configuration.toml must not configure `{forbidden_prefix}`"
        );
    }

    // Validate Containerfile supply-chain pinning & Debian Trixie reconciliation
    let containerfile = fs::read_to_string(manifest_dir.join("deploy/Containerfile")).unwrap();
    let from_lines: Vec<&str> = containerfile
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("FROM "))
        .collect();
    assert_eq!(
        from_lines.len(),
        2,
        "Containerfile must declare exactly builder and runtime FROM stages"
    );
    for from_line in &from_lines {
        let image_ref = from_line
            .split_whitespace()
            .nth(1)
            .expect("FROM line must include image ref");
        let (_, digest) = image_ref
            .split_once("@sha256:")
            .unwrap_or_else(|| panic!("FROM image must be pinned by @sha256: digest: {from_line}"));
        assert_eq!(
            digest.len(),
            64,
            "FROM @sha256: digest must be 64 hex chars: {from_line}"
        );
        assert!(
            digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "FROM @sha256: digest must be hexadecimal: {from_line}"
        );
        assert!(
            !image_ref.contains("bookworm"),
            "Containerfile must not reference legacy bookworm base image: {from_line}"
        );
    }
    assert!(
        from_lines[0].contains("rust:trixie@sha256:"),
        "builder stage must pin rust:trixie@sha256:..."
    );
    assert!(
        from_lines[1].contains("debian:trixie-slim@sha256:"),
        "runtime stage must pin debian:trixie-slim@sha256:..."
    );
    assert!(
        !containerfile
            .lines()
            .any(|line| line.trim_start().starts_with("VOLUME ")),
        "Containerfile must not declare VOLUME directives"
    );
    for required_pkg in ["chromium", "ffmpeg", "xvfb", "ca-certificates", "libnss3"] {
        assert!(
            containerfile.contains(required_pkg),
            "Containerfile runtime stage must install `{required_pkg}`"
        );
    }

    // Validate seccomp-container.json allows link/linkat for Xvfb `/tmp/.X99-lock` under --read-only,
    // fchown for SAS dir ownership, and creat(2) for Chromium downloads in `/run/warpgate-rbi-guest/sas/out`
    let container_seccomp_raw =
        fs::read_to_string(manifest_dir.join("deploy/seccomp-container.json")).unwrap();
    let container_seccomp: serde_json::Value =
        serde_json::from_str(&container_seccomp_raw).unwrap();
    let container_syscalls = container_seccomp["syscalls"].as_array().unwrap();
    for needed in ["link", "linkat", "fchown", "creat"] {
        let allowed = container_syscalls.iter().any(|rule| {
            rule["action"] == "SCMP_ACT_ALLOW"
                && rule["names"]
                    .as_array()
                    .is_some_and(|names| names.iter().any(|n| n == needed))
        });
        assert!(
            allowed,
            "seccomp-container.json must allow `{needed}` for Xvfb lock file / sas downloads in WRBI v2/2.3"
        );
    }
}

// ---------------------------------------------------------------------------
// 8. Guest CDP pipe bridge (FD 3 / FD 4) & vsock bounded readiness poll
// ---------------------------------------------------------------------------

#[tokio::test]
async fn guest_handshake_bridges_open_control_stream_to_child_cdp_fds_3_and_4() {
    let tmp = TempDir::new().unwrap();
    let control_sock = tmp.path().join("control.sock");
    let fs_paths = GuestFsPaths {
        policy_dir: tmp.path().join("etc/chromium/policies/managed"),
        ca_cert_path: tmp.path().join("run/ca/warpgate-rbi-ca.pem"),
    };

    let session_id = Uuid::new_v4();
    let config = GuestSessionConfig {
        session_id,
        target_url: "https://internal.corp.example/".to_owned(),
        transfer_policy: GuestTransferPolicy::default(),
        custom_ca_pem: None,
        viewport_width: Some(1280),
        viewport_height: Some(720),
        h264_capture: false,
        max_viewport_width: None,
        max_viewport_height: None,
        h264_bitrate_kbps: None,
    };

    let sock_clone = control_sock.clone();
    let paths_clone = fs_paths.clone();
    let guest_task = tokio::spawn(async move {
        let (_cfg, _ack, stream) = accept_single_shot_handshake_uds_with_stream(
            &sock_clone,
            &paths_clone,
            DEFAULT_GUEST_PROXY_ADDR,
        )
        .await
        .unwrap();

        // Spawn a real subprocess reading NUL-delimited CDP frames from FD 3 and echoing
        // responses onto FD 4 (matching Chromium's `--remote-debugging-pipe` ABI).
        let mut cmd = std::process::Command::new("python3");
        cmd.args([
            "-c",
            concat!(
                "import os\n",
                "r = os.fdopen(3, 'rb', 0)\n",
                "w = os.fdopen(4, 'wb', 0)\n",
                "buf = b''\n",
                "while True:\n",
                "    chunk = r.read(1024)\n",
                "    if not chunk:\n",
                "        break\n",
                "    buf += chunk\n",
                "    while b'\\x00' in buf:\n",
                "        msg, buf = buf.split(b'\\x00', 1)\n",
                "        w.write(b'echo:' + msg + b'\\x00')\n",
            ),
        ]);
        let mut spawned = spawn_command_with_cdp_pipe(cmd).unwrap();
        let outcome = bridge_stream_to_cdp_pipe(stream, spawned.to_chromium, spawned.from_chromium)
            .await
            .unwrap();
        let status = match tokio::time::timeout(Duration::from_secs(2), spawned.child.wait()).await
        {
            Ok(res) => res.unwrap(),
            Err(_) => terminate_child_gracefully(&mut spawned.child, Duration::from_secs(2))
                .await
                .unwrap(),
        };
        (outcome, status)
    });

    let mut host_stream = loop {
        match UnixStream::connect(&control_sock).await {
            Ok(s) => break s,
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    };

    write_frame(&mut host_stream, &config).await.unwrap();
    let ack: GuestHandshakeAck = read_frame(&mut host_stream).await.unwrap().unwrap();
    assert_eq!(ack.session_id, session_id);
    // Control socket must already be unlinked (strictly single-shot).
    assert!(!control_sock.exists());

    // Now exchange NUL-delimited CDP messages over the SAME open control stream!
    let msg1 = br#"{"id":1,"method":"Target.setDiscoverTargets"}"#;
    host_stream.write_all(msg1).await.unwrap();
    host_stream.write_all(&[0u8]).await.unwrap();
    host_stream.flush().await.unwrap();

    let expected1 = [b"echo:".as_slice(), msg1.as_slice(), &[0u8]].concat();
    let mut got1 = vec![0u8; expected1.len()];
    host_stream.read_exact(&mut got1).await.unwrap();
    assert_eq!(got1, expected1);

    let msg2 = br#"{"id":2,"method":"Page.navigate"}"#;
    host_stream.write_all(msg2).await.unwrap();
    host_stream.write_all(&[0u8]).await.unwrap();
    host_stream.flush().await.unwrap();

    let expected2 = [b"echo:".as_slice(), msg2.as_slice(), &[0u8]].concat();
    let mut got2 = vec![0u8; expected2.len()];
    host_stream.read_exact(&mut got2).await.unwrap();
    assert_eq!(got2, expected2);

    // Half-closing the host write side delivers EOF on child FD 3; child exits cleanly.
    host_stream.shutdown().await.unwrap();
    let (outcome, status) = guest_task.await.unwrap();
    assert!(matches!(
        outcome,
        CdpBridgeOutcome::ControlStreamClosed | CdpBridgeOutcome::ChildPipeClosed
    ));
    assert!(status.success(), "child should exit cleanly: {status}");
}

#[tokio::test]
async fn terminate_child_gracefully_handles_sigterm_and_sigkill_fallback() {
    // 1. Child that exits on SIGTERM.
    let mut cmd_term = std::process::Command::new("/bin/sh");
    cmd_term.args(["-c", "sleep 30"]);
    let mut spawned = spawn_command_with_cdp_pipe(cmd_term).unwrap();
    let status = terminate_child_gracefully(&mut spawned.child, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(!status.success());

    // 2. Child that ignores SIGTERM triggers SIGKILL fallback after bounded grace.
    let mut cmd_ignore = std::process::Command::new("/bin/sh");
    cmd_ignore.args(["-c", "trap '' TERM; sleep 30"]);
    let mut spawned2 = spawn_command_with_cdp_pipe(cmd_ignore).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let status2 = terminate_child_gracefully(&mut spawned2.child, Duration::from_millis(150))
        .await
        .unwrap();
    assert!(!status2.success());
}

#[tokio::test]
async fn resolve_vsock_uds_path_polls_for_delayed_kata_hvsock_and_falls_back_boundedly() {
    let tmp = TempDir::new().unwrap();
    let kata_root = tmp.path().join("vc/vm");
    let vsock_dir = tmp.path().join("vsock");
    let runtime = CtrKataRuntime::new(CtrKataConfig::default());

    // Case 1: `kata.hvsock` materializes after ~60ms; bounded poll discovers and symlinks it.
    let id1 = Uuid::new_v4();
    let container_id1 = container_id_for_session(id1);
    let spec1 = RuntimeSpawnSpec {
        session_id: id1,
        container_id: container_id1.clone(),
        profile: SessionProfile::Standard,
        cgroup_path: format!("/warpgate-rbi.slice/rbi-session-{id1}"),
        vsock_uds_path: vsock_dir.join(format!("rbi-{id1}.vsock")),
    };

    let delayed_sock = kata_root.join(&container_id1).join("kata.hvsock");
    let delayed_sock_clone = delayed_sock.clone();
    let creator = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        fs::create_dir_all(delayed_sock_clone.parent().unwrap()).unwrap();
        fs::write(&delayed_sock_clone, b"").unwrap();
    });

    let resolved1 = runtime
        .resolve_vsock_uds_path_in_root(&kata_root, &spec1, 10, Duration::from_millis(20))
        .await
        .expect("delayed kata.hvsock should resolve");
    creator.await.unwrap();

    assert_eq!(resolved1, spec1.vsock_uds_path);
    assert_eq!(fs::read_link(&resolved1).unwrap(), delayed_sock);

    // Case 2: `kata.hvsock` never appears; poll finishes boundedly and fails closed with Runtime error.
    let id2 = Uuid::new_v4();
    let spec2 = RuntimeSpawnSpec {
        session_id: id2,
        container_id: container_id_for_session(id2),
        profile: SessionProfile::Standard,
        cgroup_path: format!("/warpgate-rbi.slice/rbi-session-{id2}"),
        vsock_uds_path: vsock_dir.join(format!("rbi-{id2}.vsock")),
    };
    let start = tokio::time::Instant::now();
    let resolved2 = runtime
        .resolve_vsock_uds_path_in_root(&kata_root, &spec2, 4, Duration::from_millis(15))
        .await;
    let elapsed = start.elapsed();

    match &resolved2 {
        Err(BrokerError::Runtime(msg)) => {
            assert!(
                msg.contains("kata.hvsock") && msg.contains("guest_cid"),
                "timeout error should mention both kata.hvsock and guest_cid, got: {msg}"
            );
        }
        other => panic!("expected BrokerError::Runtime, got {other:?}"),
    }
    assert!(
        elapsed >= Duration::from_millis(45) && elapsed < Duration::from_secs(2),
        "expected bounded poll duration, got {elapsed:?}"
    );
}

#[tokio::test]
async fn chromium_seccomp_bpf_enforced_in_child_blocks_af_vsock() {
    use std::os::unix::process::CommandExt;

    let bpf = warpgate_rbi_broker::build_chromium_seccomp_bpf();
    assert_eq!(bpf.len(), warpgate_rbi_broker::CHROMIUM_SECCOMP_BPF_LEN);

    // Unprivileged processes can install PR_SET_NO_NEW_PRIVS + SECCOMP_MODE_FILTER in pre_exec.
    let x32_check = if cfg!(target_arch = "x86_64") {
        concat!(
            "# 4. x32 ABI syscall (nr >= 0x4000_0000) must fail with EPERM\n",
            "rc_x32 = libc_cdll.syscall(0x40000000 | {sys_getpid})\n",
            "if rc_x32 != -1 or ctypes.get_errno() != errno.EPERM:\n",
            "    sys.exit(5)\n",
        )
        .replace("{sys_getpid}", &libc::SYS_getpid.to_string())
    } else {
        String::new()
    };
    let mut cmd = std::process::Command::new("/usr/bin/python3");
    cmd.args([
        "-c",
        &concat!(
            "import socket, errno, ctypes, sys\n",
            "# 1. Normal AF_INET socket must succeed\n",
            "s_inet = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "s_inet.close()\n",
            "# 2. AF_VSOCK (40) must fail with EPERM\n",
            "try:\n",
            "    socket.socket(40, socket.SOCK_STREAM)\n",
            "    sys.exit(2)\n",
            "except OSError as e:\n",
            "    if e.errno != errno.EPERM:\n",
            "        sys.exit(3)\n",
            "# 3. io_uring_setup / ptrace must fail with EPERM\n",
            "libc_cdll = ctypes.CDLL(None, use_errno=True)\n",
            "rc = libc_cdll.syscall(",
            // pass SYS_io_uring_setup from Rust
            "{sys_io_uring_setup}, 0, 0)\n",
            "if rc != -1 or ctypes.get_errno() != errno.EPERM:\n",
            "    sys.exit(4)\n",
            "{x32_check}",
            "sys.exit(0)\n",
        )
        .replace(
            "{sys_io_uring_setup}",
            &libc::SYS_io_uring_setup.to_string(),
        )
        .replace("{x32_check}", &x32_check),
    ]);
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(|| warpgate_rbi_broker::install_chromium_seccomp_filter());
    }
    let status = tokio::process::Command::from(cmd)
        .status()
        .await
        .expect("python3 seccomp child should run");
    assert!(
        status.success(),
        "expected seccomp-BPF child to block AF_VSOCK and io_uring_setup with EPERM while allowing AF_INET, got {status}"
    );
}

#[test]
fn find_qemu_guest_cid_validates_cgroup_uid_exe_and_rejects_reserved_cids() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let proc_root = tmp.path().join("proc");
    fs::create_dir_all(&proc_root).unwrap();

    let write_fake_proc = |pid: &str, exe_target: &str, uid: u32, args: &[&str]| {
        let dir = proc_root.join(pid);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        symlink(exe_target, dir.join("exe")).unwrap();
        fs::write(
            dir.join("status"),
            format!("Name:\tqemu\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        let mut cmdline = Vec::new();
        for arg in args {
            cmdline.extend_from_slice(arg.as_bytes());
            cmdline.push(0);
        }
        fs::write(dir.join("cmdline"), cmdline).unwrap();
    };

    let target_id = "warpgate-rbi-11111111-2222-3333-4444-555555555555";
    let target_name = format!("sandbox-{target_id}");

    // 1. Rejects non-matching container ID, untrusted UID, and non-QEMU exe in fallback /proc scan.
    write_fake_proc(
        "101",
        "/opt/kata/bin/qemu-system-x86_64",
        0,
        &[
            "/opt/kata/bin/qemu-system-x86_64",
            "-name",
            "sandbox-warpgate-rbi-other",
            "-device",
            "vhost-vsock-pci,id=vsock-1,guest-cid=41",
        ],
    );
    write_fake_proc(
        "102",
        "/opt/kata/bin/qemu-system-x86_64",
        9999,
        &[
            "/opt/kata/bin/qemu-system-x86_64",
            "-name",
            &target_name,
            "-device",
            "vhost-vsock-pci,id=vsock-1,guest-cid=42",
        ],
    );
    write_fake_proc(
        "103",
        "/usr/bin/python3",
        0,
        &[
            "/usr/bin/python3",
            "-name",
            &target_name,
            "-device",
            "vhost-vsock-pci,id=vsock-1,guest-cid=43",
        ],
    );
    assert_eq!(
        find_qemu_guest_cid_in_proc(&proc_root, target_id, None, &[0, 1234]),
        None,
        "non-matching container, untrusted UID, and non-QEMU exe must all be rejected"
    );

    // 2. Rejects reserved AF_VSOCK CIDs (0, 1, 2, u32::MAX) even for trusted QEMU processes.
    for reserved in [0u32, 1, 2, u32::MAX] {
        let dev = format!("vhost-vsock-pci,id=vsock-1,guest-cid={reserved}");
        write_fake_proc(
            "104",
            "/opt/kata/bin/qemu-system-x86_64",
            0,
            &[
                "/opt/kata/bin/qemu-system-x86_64",
                "-name",
                &target_name,
                "-device",
                &dev,
            ],
        );
        assert_eq!(
            find_qemu_guest_cid_in_proc(&proc_root, target_id, None, &[0, 1234]),
            None,
            "reserved CID {reserved} must be rejected"
        );
    }

    // 3. Accepts valid CID from a trusted QEMU process (UID 0 or broker UID 1234).
    write_fake_proc(
        "104",
        "/opt/kata/bin/qemu-system-x86_64",
        1234,
        &[
            "/opt/kata/bin/qemu-system-x86_64",
            "-name",
            &target_name,
            "-device",
            "vhost-vsock-pci,id=vsock-1,guest-cid=55,vhostfd=3",
        ],
    );
    assert_eq!(
        find_qemu_guest_cid_in_proc(&proc_root, target_id, None, &[0, 1234]),
        Some(55)
    );

    // 4. Cgroup-restricted mode ignores PIDs outside cgroup.procs even if otherwise valid.
    let cgroup_procs = tmp.path().join("cgroup.procs");
    fs::write(&cgroup_procs, "200\n").unwrap();
    assert_eq!(
        find_qemu_guest_cid_in_proc(&proc_root, target_id, Some(&cgroup_procs), &[0, 1234]),
        None,
        "PID 104 is outside cgroup.procs and must not be returned"
    );

    // 5. Reserved CIDs are still rejected inside cgroup.procs.
    write_fake_proc(
        "200",
        "/opt/kata/bin/qemu-system-x86_64",
        0,
        &[
            "/opt/kata/bin/qemu-system-x86_64",
            "-name",
            &target_name,
            "-device",
            "vhost-vsock-pci,id=vsock-1,guest-cid=2",
        ],
    );
    assert_eq!(
        find_qemu_guest_cid_in_proc(&proc_root, target_id, Some(&cgroup_procs), &[0, 1234]),
        None
    );

    // 6. Valid QEMU PID inside cgroup.procs resolves its guest_cid.
    write_fake_proc(
        "200",
        "/opt/kata/bin/qemu-system-x86_64",
        0,
        &[
            "/opt/kata/bin/qemu-system-x86_64",
            "-name",
            &format!("{target_name},debug-threads=on"),
            "-device",
            "vhost-vsock-pci,id=vsock-1,guest-cid=77",
        ],
    );
    assert_eq!(
        find_qemu_guest_cid_in_proc(&proc_root, target_id, Some(&cgroup_procs), &[0, 1234]),
        Some(77)
    );
}

#[tokio::test]
async fn warm_pool_claims_prebooted_slot_skips_reap_and_drains_on_shutdown() {
    let tmp = TempDir::new().unwrap();
    let uid = unsafe { libc::geteuid() };
    let mut cfg = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_secs(600),
        Duration::from_secs(60),
    );
    cfg.warm_pool_size = 1;

    let cgroup = CgroupManager::new(tmp.path().join("cgroup"));
    let runtime = Arc::new(MockContainerRuntime::new());
    let service = Arc::new(BrokerService::new(cfg.clone(), cgroup, runtime.clone()));
    let handle = Arc::clone(&service).start_background().await.unwrap();

    // Wait for the background warm pool task to pre-boot 1 standby sandbox.
    for _ in 0..50 {
        if runtime.active_session_ids().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let active_before = runtime.active_session_ids();
    assert_eq!(active_before.len(), 1);
    let prebooted_slot_id = active_before.into_iter().next().unwrap();

    // Orphan reconciliation must NOT reap the standby warm slot.
    let reaped = service.reap_orphans().await.unwrap();
    assert!(reaped.is_empty());
    assert_eq!(
        runtime.active_session_ids(),
        std::collections::HashSet::from([prebooted_slot_id])
    );

    // Claiming a Standard session must reuse the pre-booted slot_id.
    let client = BrokerClient::new(&cfg.socket_path);
    let session_id = Uuid::new_v4();
    let spawned = client
        .spawn_session(session_id, SessionProfile::Standard)
        .await
        .unwrap();
    assert_eq!(spawned.session_id, session_id);
    assert!(runtime.active_session_ids().contains(&prebooted_slot_id));

    // Destroying the session must destroy the underlying pre-booted slot_id.
    client.destroy_session(session_id).await.unwrap();
    assert!(runtime.destroyed_sessions().contains(&prebooted_slot_id));

    // Wait for background refill of 1 warm slot, then verify shutdown drains it cleanly.
    for _ in 0..50 {
        if runtime.active_session_ids().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(runtime.active_session_ids().len(), 1);

    handle.shutdown().await;
    assert!(runtime.active_session_ids().is_empty());
}

// ---------------------------------------------------------------------------
// 9. Per-CID AF_VSOCK egress isolation & LoopbackProxyForwarder bounded concurrency ([H-02])
// ---------------------------------------------------------------------------

#[tokio::test]
async fn kernel_egress_router_isolates_per_cid_concurrency_quotas() {
    assert_eq!(DEFAULT_MAX_VSOCK_EGRESS_CONNS_PER_CID, 128);

    let tmp = TempDir::new().unwrap();
    let egress_a_path = tmp.path().join("egress-a.sock");
    let egress_b_path = tmp.path().join("egress-b.sock");
    let listener_a = UnixListener::bind(&egress_a_path).unwrap();
    let listener_b = UnixListener::bind(&egress_b_path).unwrap();

    // Echo servers for sessions A and B that keep streams open until the client closes them.
    let srv_a = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener_a.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });
    let srv_b = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener_b.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let router = KernelEgressRouter::new(2);
    let cid_a = 10u32;
    let cid_b = 20u32;
    let cid_unknown = 99u32;

    router.register(cid_a, egress_a_path.clone());
    router.register(cid_b, egress_b_path.clone());

    // Unknown CID is rejected immediately.
    let (_u_client, u_guest) = tokio::io::duplex(64);
    assert_eq!(
        router.dispatch_stream(cid_unknown, u_guest).unwrap_err(),
        KernelEgressRejectReason::UnknownCid
    );

    // Saturate CID A's 2-permit quota with 2 open long-lived streams.
    let (mut a1_client, a1_guest) = tokio::io::duplex(64);
    let (mut a2_client, a2_guest) = tokio::io::duplex(64);
    let a1_task = router.dispatch_stream(cid_a, a1_guest).unwrap();
    let a2_task = router.dispatch_stream(cid_a, a2_guest).unwrap();

    // Verify CID A's 2 streams are active and echoing.
    a1_client.write_all(b"a1").await.unwrap();
    let mut buf = [0u8; 2];
    a1_client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"a1");

    a2_client.write_all(b"a2").await.unwrap();
    a2_client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"a2");

    // 3rd concurrent stream on CID A MUST be rejected with QuotaExceeded.
    let (_a3_client, a3_guest) = tokio::io::duplex(64);
    assert_eq!(
        router.dispatch_stream(cid_a, a3_guest).unwrap_err(),
        KernelEgressRejectReason::QuotaExceeded
    );

    // Meanwhile, CID B MUST NOT be starved by CID A saturating its quota!
    let (mut b1_client, b1_guest) = tokio::io::duplex(64);
    let (mut b2_client, b2_guest) = tokio::io::duplex(64);
    let b1_task = router.dispatch_stream(cid_b, b1_guest).unwrap();
    let b2_task = router.dispatch_stream(cid_b, b2_guest).unwrap();

    b1_client.write_all(b"b1").await.unwrap();
    b1_client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"b1");

    b2_client.write_all(b"b2").await.unwrap();
    b2_client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"b2");

    // CID B's own 3rd stream is independently capped at 2.
    let (_b3_client, b3_guest) = tokio::io::duplex(64);
    assert_eq!(
        router.dispatch_stream(cid_b, b3_guest).unwrap_err(),
        KernelEgressRejectReason::QuotaExceeded
    );

    // Closing one of CID A's streams releases its permit so a new CID A stream succeeds.
    drop(a1_client);
    a1_task.await.unwrap();

    let (mut a4_client, a4_guest) = tokio::io::duplex(64);
    let a4_task = router.dispatch_stream(cid_a, a4_guest).unwrap();
    a4_client.write_all(b"a4").await.unwrap();
    a4_client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"a4");

    // Unregistering CID A rejects future streams with UnknownCid.
    router.unregister(cid_a);
    let (_a5_client, a5_guest) = tokio::io::duplex(64);
    assert_eq!(
        router.dispatch_stream(cid_a, a5_guest).unwrap_err(),
        KernelEgressRejectReason::UnknownCid
    );

    drop(a2_client);
    drop(a4_client);
    drop(b1_client);
    drop(b2_client);
    let _ = tokio::join!(a2_task, a4_task, b1_task, b2_task);
    srv_a.abort();
    srv_b.abort();
}

#[tokio::test]
async fn loopback_proxy_forwarder_bounds_concurrent_connections() {
    assert_eq!(DEFAULT_LOOPBACK_PROXY_MAX_CONNS, 128);

    let tmp = TempDir::new().unwrap();
    let egress_sock = tmp.path().join("egress-bounded.sock");
    let listener = UnixListener::bind(&egress_sock).unwrap();

    let echo_srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let dialer = Arc::new(UdsEgressDialer::new(&egress_sock));
    let forwarder =
        LoopbackProxyForwarder::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), dialer)
            .unwrap()
            .with_max_concurrent_connections(2);
    let handle = forwarder.start().await.unwrap();

    // Hold 2 active connections to saturate the concurrency limit.
    let mut c1 = TcpStream::connect(handle.local_addr()).await.unwrap();
    c1.write_all(b"ok").await.unwrap();
    let mut buf = [0u8; 2];
    c1.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");

    let mut c2 = TcpStream::connect(handle.local_addr()).await.unwrap();
    c2.write_all(b"ok").await.unwrap();
    c2.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");

    // 3rd concurrent connection is dropped immediately by the forwarder (EOF / reset).
    let mut c3 = TcpStream::connect(handle.local_addr()).await.unwrap();
    let mut extra = [0u8; 8];
    let read_res = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut extra))
        .await
        .expect("3rd connection should be closed promptly when limit is reached");
    match read_res {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("expected 3rd connection to be dropped, but read {n} bytes"),
    }

    // Releasing c1 restores capacity for a new connection.
    drop(c1);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut c4 = TcpStream::connect(handle.local_addr()).await.unwrap();
    c4.write_all(b"go").await.unwrap();
    c4.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"go");

    drop(c2);
    drop(c4);
    handle.shutdown().await;
    echo_srv.abort();
}

// ---------------------------------------------------------------------------
// 10. Cancellation/revocation during SessionState::Starting ([M-02])
// ---------------------------------------------------------------------------

struct BlockingSpawnRuntime {
    inner: MockContainerRuntime,
    spawn_entered: Arc<tokio::sync::Notify>,
    spawn_release: Arc<tokio::sync::Notify>,
    block_next: std::sync::atomic::AtomicBool,
}

impl BlockingSpawnRuntime {
    fn new() -> Self {
        Self {
            inner: MockContainerRuntime::new(),
            spawn_entered: Arc::new(tokio::sync::Notify::new()),
            spawn_release: Arc::new(tokio::sync::Notify::new()),
            block_next: std::sync::atomic::AtomicBool::new(true),
        }
    }
}

#[async_trait::async_trait]
impl ContainerRuntime for BlockingSpawnRuntime {
    async fn spawn(&self, spec: &RuntimeSpawnSpec) -> Result<RuntimeTaskInfo, BrokerError> {
        let should_block = self
            .block_next
            .swap(false, std::sync::atomic::Ordering::SeqCst);
        if should_block {
            self.spawn_entered.notify_one();
            self.spawn_release.notified().await;
        }
        self.inner.spawn(spec).await
    }

    async fn destroy(&self, session_id: Uuid) -> Result<(), BrokerError> {
        self.inner.destroy(session_id).await
    }

    async fn list_tasks(&self) -> Result<Vec<Uuid>, BrokerError> {
        self.inner.list_tasks().await
    }
}

#[tokio::test]
async fn destroy_session_during_starting_cleans_up_vm_and_frees_max_sessions_slot() {
    let tmp = TempDir::new().unwrap();
    let (uid, _) = current_uid_gid();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(BlockingSpawnRuntime::new());
    let mut config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_secs(600),
        Duration::from_secs(60),
    );
    // Strict 1-session limit so any leaked lease immediately blocks the replacement session.
    config.max_sessions = 1;

    let service = Arc::new(BrokerService::new(config, cgroup.clone(), runtime.clone()));
    let handle = Arc::clone(&service).start_background().await.unwrap();
    let client = BrokerClient::new(handle.socket_path());

    let cancelled_session = Uuid::new_v4();
    let svc_for_spawn = Arc::clone(&service);
    let spawn_task = tokio::spawn(async move {
        svc_for_spawn
            .spawn_session(cancelled_session, SessionProfile::Standard)
            .await
    });

    // Wait until `spawn_session` has inserted the `Starting` lease and entered `runtime.spawn()`.
    tokio::time::timeout(Duration::from_secs(2), runtime.spawn_entered.notified())
        .await
        .expect("runtime.spawn() should start");

    // Verify the session is visible in `Starting` state and occupies the 1-session limit.
    let listed = client.list_sessions().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].session_id, cancelled_session);
    assert_eq!(listed[0].state, SessionState::Starting);

    let blocked_id = Uuid::new_v4();
    assert!(matches!(
        service
            .spawn_session(blocked_id, SessionProfile::Standard)
            .await,
        Err(BrokerError::MaxSessionsReached(1))
    ));

    // Request destruction while the session is still in `SessionState::Starting`.
    client.destroy_session(cancelled_session).await.unwrap();

    // Release `runtime.spawn()`; `spawn_session` must detect cancellation, destroy the microVM,
    // cgroup, and lease immediately, and return an error instead of transitioning to `Running`.
    runtime.spawn_release.notify_one();
    let spawn_err = spawn_task
        .await
        .unwrap()
        .expect_err("spawn_session cancelled during Starting must return an error");
    assert!(
        matches!(spawn_err, BrokerError::Runtime(ref msg) if msg.contains("cancelled")),
        "expected cancellation error, got {spawn_err:?}"
    );

    // Zero leaked VMs, cgroups, or leases, and `runtime.destroy` was called for the cancelled VM.
    assert!(
        runtime.inner.active_session_ids().is_empty(),
        "cancelled Starting VM must be destroyed immediately"
    );
    assert!(
        runtime
            .inner
            .destroyed_sessions()
            .contains(&cancelled_session),
        "runtime.destroy must be invoked for cancelled Starting session"
    );
    assert!(
        cgroup.list_session_cgroups().unwrap().is_empty(),
        "cgroup must be cleaned up for cancelled Starting session"
    );
    assert!(
        client.list_sessions().await.unwrap().is_empty(),
        "lease must be removed for cancelled Starting session"
    );

    // The `max_sessions = 1` slot MUST be freed so a new session can immediately spawn.
    let replacement = Uuid::new_v4();
    let info = client
        .spawn_session(replacement, SessionProfile::Standard)
        .await
        .expect("max_sessions slot must be free after Starting cancellation");
    assert_eq!(info.session_id, replacement);
    assert_eq!(info.state, SessionState::Running);

    client.destroy_session(replacement).await.unwrap();
    handle.shutdown().await;
}

// ---------------------------------------------------------------------------
// 11. Bridge setup failure rollback sets SessionState::Destroying ([INFO-01])
// ---------------------------------------------------------------------------

struct FailingBridgeRollbackRuntime {
    inner: MockContainerRuntime,
    bad_vsock_path: PathBuf,
    destroy_entered: Arc<tokio::sync::Notify>,
    destroy_release: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl ContainerRuntime for FailingBridgeRollbackRuntime {
    async fn spawn(&self, spec: &RuntimeSpawnSpec) -> Result<RuntimeTaskInfo, BrokerError> {
        let mut info = self.inner.spawn(spec).await?;
        // Point at a non-existent parent directory with `kata.hvsock` so
        // `spawn_hvsock_egress_bridge` fails and triggers `rollback_spawned_session`.
        info.vsock_uds_path = self.bad_vsock_path.clone();
        Ok(info)
    }

    async fn destroy(&self, session_id: Uuid) -> Result<(), BrokerError> {
        self.destroy_entered.notify_one();
        self.destroy_release.notified().await;
        self.inner.destroy(session_id).await
    }

    async fn list_tasks(&self) -> Result<Vec<Uuid>, BrokerError> {
        self.inner.list_tasks().await
    }
}

#[tokio::test]
async fn bridge_setup_failure_rollback_marks_destroying_and_prevents_reap_race() {
    let tmp = TempDir::new().unwrap();
    let (uid, _) = current_uid_gid();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(FailingBridgeRollbackRuntime {
        inner: MockContainerRuntime::new(),
        bad_vsock_path: tmp.path().join("missing-dir").join("kata.hvsock"),
        destroy_entered: Arc::new(tokio::sync::Notify::new()),
        destroy_release: Arc::new(tokio::sync::Notify::new()),
    });
    // Zero TTL so any non-Destroying lease would be immediately reaped by `reap_orphans()`.
    let config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::ZERO,
        Duration::from_secs(60),
    );

    let service = Arc::new(BrokerService::new(config, cgroup.clone(), runtime.clone()));
    let session_id = Uuid::new_v4();
    let svc_for_spawn = Arc::clone(&service);
    let spawn_task = tokio::spawn(async move {
        svc_for_spawn
            .spawn_session(session_id, SessionProfile::Standard)
            .await
    });

    // Wait until bridge setup fails and `rollback_spawned_session` enters `runtime.destroy()`.
    tokio::time::timeout(Duration::from_secs(2), runtime.destroy_entered.notified())
        .await
        .expect("rollback should enter runtime.destroy()");

    // The lease MUST already be marked `Destroying` while rollback is in progress.
    let listed = service.list_sessions().await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].session_id, session_id);
    assert_eq!(listed[0].state, SessionState::Destroying);

    // Even with an expired TTL, `reap_orphans()` MUST skip the `Destroying` lease and not race.
    let reaped = service.reap_orphans().await.unwrap();
    assert!(
        reaped.is_empty(),
        "reap_orphans must not race with rollback_spawned_session, got {reaped:?}"
    );

    // Release `runtime.destroy()` and verify spawn returns the bridge error with clean state.
    runtime.destroy_release.notify_one();
    let err = spawn_task
        .await
        .unwrap()
        .expect_err("spawn_session must fail when bridge setup fails");
    assert!(
        matches!(err, BrokerError::Io(_)),
        "expected I/O error from failed bridge bind, got {err:?}"
    );
    assert!(service.list_sessions().await.is_empty());
    assert!(runtime.inner.active_session_ids().is_empty());
    assert!(cgroup.list_session_cgroups().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// 12. WRBI v2 Broker media_uds_path bridge (ch-vm.sock -> vsock:3130) & teardown
// ---------------------------------------------------------------------------

struct ChHvsockMockRuntime {
    inner: MockContainerRuntime,
    hvsock_path: PathBuf,
}

#[async_trait::async_trait]
impl ContainerRuntime for ChHvsockMockRuntime {
    async fn spawn(&self, spec: &RuntimeSpawnSpec) -> Result<RuntimeTaskInfo, BrokerError> {
        let mut info = self.inner.spawn(spec).await?;
        info.vsock_uds_path = self.hvsock_path.clone();
        Ok(info)
    }

    async fn destroy(&self, session_id: Uuid) -> Result<(), BrokerError> {
        self.inner.destroy(session_id).await
    }

    async fn list_tasks(&self) -> Result<Vec<Uuid>, BrokerError> {
        self.inner.list_tasks().await
    }
}

#[tokio::test]
async fn broker_exposes_media_uds_bridge_for_ch_hvsock_and_cleans_up_on_destroy_and_reap() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use warpgate_rbi_broker::{
        DEFAULT_MEDIA_VSOCK_PORT, GuestMediaAuFrame, read_media_au_frame, write_media_au_frame,
    };

    let tmp = TempDir::new().unwrap();
    let (uid, _) = current_uid_gid();
    let hvsock_dir = tmp.path().join("clh");
    fs::create_dir_all(&hvsock_dir).unwrap();
    let ch_vm_sock = hvsock_dir.join("ch-vm.sock");
    let hvsock_listener = UnixListener::bind(&ch_vm_sock).unwrap();

    // Fake Cloud Hypervisor hybrid-vsock endpoint responding to `CONNECT 3130\n` with `OK 999\n`
    // and streaming one framed H.264 Access Unit.
    let hvsock_task = tokio::spawn(async move {
        let (stream, _) = hvsock_listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line, format!("CONNECT {DEFAULT_MEDIA_VSOCK_PORT}\n"));
        let mut stream = reader.into_inner();
        stream.write_all(b"OK 999\n").await.unwrap();
        write_media_au_frame(
            &mut stream,
            &GuestMediaAuFrame {
                width: 1280,
                height: 720,
                timestamp_ms: 42,
                annex_b: vec![0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x65, 0x88],
            },
        )
        .await
        .unwrap();
        stream.shutdown().await.unwrap();
    });

    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(ChHvsockMockRuntime {
        inner: MockContainerRuntime::new(),
        hvsock_path: ch_vm_sock.clone(),
    });
    let config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_secs(60),
        Duration::from_secs(60),
    );
    let service = Arc::new(BrokerService::new(config, cgroup.clone(), runtime.clone()));

    let session_id = Uuid::new_v4();
    let info = service
        .spawn_session(session_id, SessionProfile::Standard)
        .await
        .unwrap();
    let media_path = info
        .media_uds_path
        .clone()
        .expect("ch-vm.sock session must expose media_uds_path");
    assert!(media_path.exists());

    // Connect to broker's media_uds_path and verify it bridges to `CONNECT 3130\n` and delivers AU.
    let mut media_client = UnixStream::connect(&media_path).await.unwrap();
    let frame = read_media_au_frame(&mut media_client)
        .await
        .unwrap()
        .expect("expected H.264 AU over media UDS bridge");
    assert_eq!(frame.width, 1280);
    assert_eq!(frame.height, 720);
    assert_eq!(frame.timestamp_ms, 42);
    assert_eq!(
        frame.annex_b,
        vec![0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x65, 0x88]
    );
    hvsock_task.await.unwrap();

    // Destroy cleans up all bridges and removes any remaining socket files.
    service.destroy_session(session_id).await.unwrap();
    assert!(!media_path.exists());
    assert!(!info.vsock_uds_path.exists());

    // Also verify `reap_orphans` cleans up an expired session's media UDS socket.
    let short_config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::ZERO,
        Duration::from_secs(60),
    );
    let expiring_service = Arc::new(BrokerService::new(short_config, cgroup, runtime));
    let orphan_id = Uuid::new_v4();
    let orphan_info = expiring_service
        .spawn_session(orphan_id, SessionProfile::Standard)
        .await
        .unwrap();
    let orphan_media = orphan_info.media_uds_path.clone().unwrap();
    assert!(orphan_media.exists());
    let reaped = expiring_service.reap_orphans().await.unwrap();
    assert_eq!(reaped.len(), 1);
    assert!(!orphan_media.exists());
    assert!(!orphan_info.vsock_uds_path.exists());
}

// ---------------------------------------------------------------------------
// 13. Remote QUIC+mTLS broker: strict mTLS rejection & heartbeat_ttl reaping
// ---------------------------------------------------------------------------

struct TestMtlsPki {
    ca_cert_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
    untrusted_client_cert_pem: Vec<u8>,
    untrusted_client_key_pem: Vec<u8>,
}

impl TestMtlsPki {
    fn generate(server_name: &str) -> Self {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
        };

        let make_ca = |cn: &str| {
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let cert = params.self_signed(&key).unwrap();
            let pem = cert.pem().into_bytes();
            let issuer = Issuer::new(params, key);
            (pem, issuer)
        };

        let (ca_cert_pem, ca_issuer) = make_ca("Warpgate RBI Test Root CA");
        let (_untrusted_ca_pem, untrusted_issuer) = make_ca("Untrusted Rogue CA");

        let sign_leaf = |cn: &str,
                         sans: Vec<String>,
                         eku: ExtendedKeyUsagePurpose,
                         issuer: &Issuer<'_, KeyPair>| {
            let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::new(sans).unwrap();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            params.distinguished_name = dn;
            params.is_ca = IsCa::NoCa;
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            params.extended_key_usages = vec![eku];
            let cert = params.signed_by(&key, issuer).unwrap();
            (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
        };

        let (server_cert_pem, server_key_pem) = sign_leaf(
            server_name,
            vec![server_name.to_owned()],
            ExtendedKeyUsagePurpose::ServerAuth,
            &ca_issuer,
        );
        let (client_cert_pem, client_key_pem) = sign_leaf(
            "warpgate-client.local",
            vec!["warpgate-client.local".to_owned()],
            ExtendedKeyUsagePurpose::ClientAuth,
            &ca_issuer,
        );
        let (untrusted_client_cert_pem, untrusted_client_key_pem) = sign_leaf(
            "rogue-client.local",
            vec!["rogue-client.local".to_owned()],
            ExtendedKeyUsagePurpose::ClientAuth,
            &untrusted_issuer,
        );

        Self {
            ca_cert_pem,
            server_cert_pem,
            server_key_pem,
            client_cert_pem,
            client_key_pem,
            untrusted_client_cert_pem,
            untrusted_client_key_pem,
        }
    }
}

fn build_test_quic_client_endpoint(
    server_ca_pem: &[u8],
    client_identity: Option<(&[u8], &[u8])>,
) -> quinn::Endpoint {
    use rustls::RootCertStore;
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use warpgate_rbi_broker::REMOTE_BROKER_ALPN;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(server_ca_pem) {
        roots.add(cert.unwrap()).unwrap();
    }

    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);

    let mut tls_config = match client_identity {
        Some((cert_pem, key_pem)) => {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
            builder.with_client_auth_cert(certs, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    tls_config.alpn_protocols = vec![REMOTE_BROKER_ALPN.to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).unwrap();
    let client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut endpoint =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).unwrap();
    endpoint.set_default_client_config(client_config);
    endpoint
}

async fn quic_control_request(
    conn: &quinn::Connection,
    req: &BrokerRequest,
) -> Result<BrokerResponse, String> {
    use warpgate_rbi_broker::STREAM_KIND_CONTROL;

    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    send.write_all(&[STREAM_KIND_CONTROL])
        .await
        .map_err(|e| e.to_string())?;
    write_frame(&mut send, req)
        .await
        .map_err(|e| e.to_string())?;
    let _ = send.finish();
    let resp = read_frame::<_, BrokerResponse>(&mut recv)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "EOF before response".to_owned())?;
    Ok(resp)
}

#[tokio::test]
async fn remote_quic_broker_enforces_strict_mtls_and_rejects_missing_or_untrusted_client_cert() {
    use warpgate_rbi_broker::{RemoteQuicBrokerListener, RemoteQuicTlsConfig};

    let captured = CapturedAuditEvents::default();
    let subscriber = Registry::default().with(captured.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let pki = TestMtlsPki::generate("rbi-worker.local");

    // Empty client CA bundle MUST fail closed at config build time.
    let empty_ca_cfg = RemoteQuicTlsConfig::from_pem_bytes(
        pki.server_cert_pem.clone(),
        pki.server_key_pem.clone(),
        Vec::new(),
    );
    assert!(
        empty_ca_cfg.build_server_config().is_err(),
        "listener must refuse to start fail-open without a trusted client CA"
    );

    let tmp = TempDir::new().unwrap();
    let (uid, _) = current_uid_gid();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(MockContainerRuntime::new());
    let config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_secs(60),
        Duration::from_secs(60),
    );
    let service = Arc::new(BrokerService::new(config, cgroup, runtime));
    let tls_cfg = RemoteQuicTlsConfig::from_pem_bytes(
        pki.server_cert_pem.clone(),
        pki.server_key_pem.clone(),
        pki.ca_cert_pem.clone(),
    );
    let listener = RemoteQuicBrokerListener::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &tls_cfg,
        Arc::clone(&service),
    )
    .unwrap();
    let server_addr = listener.local_addr();
    let server_handle = listener.start_background();

    // 1. Missing client certificate MUST fail the QUIC+mTLS handshake.
    let no_cert_ep = build_test_quic_client_endpoint(&pki.ca_cert_pem, None);
    let no_cert_outcome = tokio::time::timeout(Duration::from_secs(5), async {
        let conn = no_cert_ep
            .connect(server_addr, "rbi-worker.local")
            .unwrap()
            .await
            .map_err(|e| e.to_string())?;
        quic_control_request(&conn, &BrokerRequest::ListSessions).await
    })
    .await
    .expect("no-client-cert handshake attempt must not hang");
    assert!(
        no_cert_outcome.is_err(),
        "missing client cert must be rejected by strict mTLS, got {no_cert_outcome:?}"
    );
    no_cert_ep.close(0u32.into(), b"done");

    // 2. Client certificate signed by an untrusted CA MUST fail the QUIC+mTLS handshake.
    let untrusted_ep = build_test_quic_client_endpoint(
        &pki.ca_cert_pem,
        Some((
            &pki.untrusted_client_cert_pem,
            &pki.untrusted_client_key_pem,
        )),
    );
    let untrusted_outcome = tokio::time::timeout(Duration::from_secs(5), async {
        let conn = untrusted_ep
            .connect(server_addr, "rbi-worker.local")
            .unwrap()
            .await
            .map_err(|e| e.to_string())?;
        quic_control_request(&conn, &BrokerRequest::ListSessions).await
    })
    .await
    .expect("untrusted-client-cert handshake attempt must not hang");
    assert!(
        untrusted_outcome.is_err(),
        "untrusted client cert must be rejected by strict mTLS, got {untrusted_outcome:?}"
    );
    untrusted_ep.close(0u32.into(), b"done");

    // Verify both failed handshakes emitted secret-free `rbi_broker_remote_peer_denied` audit events.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let count = captured
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|e| {
                    e.get("event").map(String::as_str) == Some("rbi_broker_remote_peer_denied")
                })
                .count();
            if count >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected 2 rbi_broker_remote_peer_denied audit events");

    // 3. Trusted client certificate succeeds and serves a 0x01 ListSessions request.
    let trusted_ep = build_test_quic_client_endpoint(
        &pki.ca_cert_pem,
        Some((&pki.client_cert_pem, &pki.client_key_pem)),
    );
    let trusted_conn = tokio::time::timeout(
        Duration::from_secs(5),
        trusted_ep.connect(server_addr, "rbi-worker.local").unwrap(),
    )
    .await
    .expect("trusted mTLS handshake timed out")
    .expect("trusted client cert must complete QUIC+mTLS handshake");
    let resp = quic_control_request(&trusted_conn, &BrokerRequest::ListSessions)
        .await
        .expect("ListSessions over trusted mTLS connection must succeed");
    assert!(
        matches!(resp, BrokerResponse::SessionList { ref sessions, capacity: Some(_) } if sessions.is_empty()),
        "expected empty SessionList with capacity, got {resp:?}"
    );

    trusted_conn.close(0u32.into(), b"done");
    trusted_ep.close(0u32.into(), b"done");
    server_handle.shutdown().await;
}

#[tokio::test]
async fn remote_quic_heartbeat_ttl_expiry_reaps_orphan_vm_cgroup_and_frees_max_sessions() {
    use warpgate_rbi_broker::{RemoteQuicBrokerListener, RemoteQuicTlsConfig};

    let captured = CapturedAuditEvents::default();
    let subscriber = Registry::default().with(captured.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let pki = TestMtlsPki::generate("rbi-worker-hb.local");
    let tmp = TempDir::new().unwrap();
    let (uid, _) = current_uid_gid();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(MockContainerRuntime::new());
    let mut config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_secs(3600),
        Duration::from_secs(60),
    );
    config.max_sessions = 1;
    config.heartbeat_ttl = Duration::from_millis(120);

    let service = Arc::new(BrokerService::new(config, cgroup.clone(), runtime.clone()));
    let tls_cfg = RemoteQuicTlsConfig::from_pem_bytes(
        pki.server_cert_pem.clone(),
        pki.server_key_pem.clone(),
        pki.ca_cert_pem.clone(),
    );
    let listener = RemoteQuicBrokerListener::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &tls_cfg,
        Arc::clone(&service),
    )
    .unwrap();
    let server_addr = listener.local_addr();
    let server_handle = listener.start_background();

    let client_ep = build_test_quic_client_endpoint(
        &pki.ca_cert_pem,
        Some((&pki.client_cert_pem, &pki.client_key_pem)),
    );
    let conn = client_ep
        .connect(server_addr, "rbi-worker-hb.local")
        .unwrap()
        .await
        .unwrap();

    // 1. Spawn session 1 -> fills max_sessions = 1.
    let sid1 = Uuid::new_v4();
    let spawn1 = quic_control_request(
        &conn,
        &BrokerRequest::SpawnSession {
            session_id: sid1,
            profile: SessionProfile::Standard,
        },
    )
    .await
    .unwrap();
    assert!(matches!(spawn1, BrokerResponse::SessionSpawned { .. }));
    assert!(runtime.active_session_ids().contains(&sid1));
    assert_eq!(runtime.active_session_ids().len(), 1);
    assert_eq!(cgroup.list_session_cgroups().unwrap(), vec![sid1]);

    // 2. Spawning a second session is rejected with LimitReached while sid1 holds the slot.
    let sid2 = Uuid::new_v4();
    let spawn2_blocked = quic_control_request(
        &conn,
        &BrokerRequest::SpawnSession {
            session_id: sid2,
            profile: SessionProfile::Standard,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(
            spawn2_blocked,
            BrokerResponse::Error {
                code: ErrorCode::LimitReached,
                ..
            }
        ),
        "expected LimitReached while max_sessions=1 is occupied, got {spawn2_blocked:?}"
    );

    // 3. Renewing HeartbeatLease extends deadline so reap_orphans() does NOT reap sid1 yet.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let hb = quic_control_request(&conn, &BrokerRequest::HeartbeatLease { session_id: sid1 })
        .await
        .unwrap();
    match hb {
        BrokerResponse::HeartbeatAck {
            session_id,
            capacity,
        } => {
            assert_eq!(session_id, sid1);
            assert_eq!(capacity.active_sessions, 1);
            assert_eq!(capacity.max_sessions, 1);
        }
        other => panic!("expected HeartbeatAck, got {other:?}"),
    }
    assert!(
        service.reap_orphans().await.unwrap().is_empty(),
        "session with freshly renewed heartbeat must not be reaped"
    );

    // 4. Let heartbeat_ttl expire without renewal -> reap_orphans() cleans VM/cgroup & frees slot.
    tokio::time::sleep(Duration::from_millis(160)).await;
    let reaped = service.reap_orphans().await.unwrap();
    assert_eq!(reaped.len(), 1);
    assert_eq!(reaped[0].session_id, sid1);
    assert_eq!(reaped[0].reason, OrphanReapReason::HeartbeatExpired);
    assert_eq!(reaped[0].source, OrphanReapSource::Both);

    assert!(runtime.active_session_ids().is_empty());
    assert!(cgroup.list_session_cgroups().unwrap().is_empty());
    assert!(service.list_sessions().await.is_empty());
    assert_eq!(service.capacity().await.active_sessions, 0);

    let events = captured.events.lock().unwrap();
    assert!(
        events.iter().any(|e| {
            e.get("event").map(String::as_str) == Some("rbi_orphan_reaped")
                && e.get("reason").map(String::as_str) == Some("heartbeat_expired")
                && e.get("session_id").map(String::as_str) == Some(sid1.to_string().as_str())
        }),
        "expected rbi_orphan_reaped audit event with reason=heartbeat_expired, got {events:?}"
    );
    drop(events);

    // 5. max_sessions slot is now free -> sid2 succeeds cleanly.
    let spawn2_ok = quic_control_request(
        &conn,
        &BrokerRequest::SpawnSession {
            session_id: sid2,
            profile: SessionProfile::Standard,
        },
    )
    .await
    .unwrap();
    assert!(
        matches!(spawn2_ok, BrokerResponse::SessionSpawned { .. }),
        "expected sid2 to succeed after heartbeat_ttl reap freed max_sessions, got {spawn2_ok:?}"
    );

    let _ = quic_control_request(&conn, &BrokerRequest::DestroySession { session_id: sid2 }).await;
    conn.close(0u32.into(), b"done");
    client_ep.close(0u32.into(), b"done");
    server_handle.shutdown().await;
}

#[tokio::test]
async fn guest_file_transfer_stage_pull_unlink_symlink_and_traversal() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use warpgate_rbi_broker::{
        DEFAULT_GUEST_SAS_DIR, GUEST_SAS_IN_SUBDIR, GUEST_SAS_OUT_SUBDIR,
        GUEST_SAS_UPLOAD_FILE_MODE, GuestFileTransferConfig, GuestFileTransferErrorCode,
        GuestFileTransferRequest, GuestFileTransferResponse, handle_file_transfer_stream,
        prepare_guest_sas_dirs,
    };

    let tmp = TempDir::new().unwrap();
    let sas_dir = tmp.path().join("sas");
    prepare_guest_sas_dirs(&sas_dir, nix::unistd::Gid::effective().as_raw()).unwrap();

    // Policy check: PromptForDownloadLocation == false & DownloadDirectory set when download=true.
    let dl_cfg = GuestSessionConfig {
        session_id: Uuid::new_v4(),
        target_url: "https://app.example.com/".into(),
        transfer_policy: GuestTransferPolicy {
            clipboard: GuestClipboardMode::Disabled,
            upload: true,
            download: true,
            print: false,
            max_file_size_bytes: Some(1024),
        },
        custom_ca_pem: None,
        viewport_width: Some(1280),
        viewport_height: Some(720),
        h264_capture: false,
        max_viewport_width: None,
        max_viewport_height: None,
        h264_bitrate_kbps: None,
    };
    let managed = build_chromium_managed_policy(&dl_cfg, DEFAULT_GUEST_PROXY_ADDR);
    assert_eq!(managed["DownloadRestrictions"], 0);
    assert_eq!(managed["PromptForDownloadLocation"], false);
    assert_eq!(
        managed["DownloadDirectory"],
        format!("{DEFAULT_GUEST_SAS_DIR}/{GUEST_SAS_OUT_SUBDIR}")
    );
    assert_eq!(
        managed["FileSystemReadBlockedForUrls"],
        serde_json::json!(["*"])
    );
    assert_eq!(
        managed["FileSystemWriteBlockedForUrls"],
        serde_json::json!(["*"])
    );

    let ft_cfg = GuestFileTransferConfig {
        sas_dir: sas_dir.clone(),
        allow_upload: true,
        allow_download: true,
        max_file_size_bytes: 1024,
        chromium_gid: nix::unistd::Gid::effective().as_raw(),
        resize_controller: None,
    };

    // 1. StageUpload writes flat sanitized basename with mode 0444.
    let transfer_id = Uuid::new_v4();
    let payload = b"%PDF-1.7 test upload bytes";
    let (mut client, server) = tokio::io::duplex(4096);
    let cfg_clone = ft_cfg.clone();
    let srv = tokio::spawn(async move {
        handle_file_transfer_stream(server, &cfg_clone)
            .await
            .unwrap();
    });
    write_frame(
        &mut client,
        &GuestFileTransferRequest::StageUpload {
            transfer_id,
            filename: "../../etc/passwd/report.pdf".into(),
            size_bytes: payload.len() as u64,
        },
    )
    .await
    .unwrap();
    client.write_all(payload).await.unwrap();
    client.flush().await.unwrap();
    let resp: GuestFileTransferResponse = read_frame(&mut client).await.unwrap().unwrap();
    srv.await.unwrap();
    let guest_path = match resp {
        GuestFileTransferResponse::UploadStaged { guest_path } => guest_path,
        other => panic!("expected UploadStaged, got {other:?}"),
    };
    assert!(
        guest_path.starts_with(
            sas_dir
                .join(GUEST_SAS_IN_SUBDIR)
                .join(transfer_id.to_string())
        )
    );
    assert_eq!(guest_path.file_name().unwrap(), "report.pdf");
    assert_eq!(fs::read(&guest_path).unwrap(), payload);
    assert_eq!(
        fs::metadata(&guest_path).unwrap().permissions().mode() & 0o777,
        GUEST_SAS_UPLOAD_FILE_MODE
    );

    // 2. CleanupUpload removes staged directory cleanly.
    let (mut client, server) = tokio::io::duplex(4096);
    let cfg_clone = ft_cfg.clone();
    let srv = tokio::spawn(async move {
        handle_file_transfer_stream(server, &cfg_clone)
            .await
            .unwrap();
    });
    write_frame(
        &mut client,
        &GuestFileTransferRequest::CleanupUpload { transfer_id },
    )
    .await
    .unwrap();
    let resp: GuestFileTransferResponse = read_frame(&mut client).await.unwrap().unwrap();
    srv.await.unwrap();
    assert!(matches!(
        resp,
        GuestFileTransferResponse::UploadCleaned { .. }
    ));
    assert!(!guest_path.exists());

    // 3. PullDownload streams regular file and immediately unlinks it in guest.
    let dl_guid = Uuid::new_v4().to_string();
    let dl_path = sas_dir.join(GUEST_SAS_OUT_SUBDIR).join(&dl_guid);
    let dl_bytes = b"verified download content";
    fs::write(&dl_path, dl_bytes).unwrap();
    let (mut client, server) = tokio::io::duplex(4096);
    let cfg_clone = ft_cfg.clone();
    let srv = tokio::spawn(async move {
        handle_file_transfer_stream(server, &cfg_clone)
            .await
            .unwrap();
    });
    write_frame(
        &mut client,
        &GuestFileTransferRequest::PullDownload {
            guid: dl_guid.clone(),
            max_bytes: 1024,
        },
    )
    .await
    .unwrap();
    let resp: GuestFileTransferResponse = read_frame(&mut client).await.unwrap().unwrap();
    let sz = match resp {
        GuestFileTransferResponse::DownloadReady { size_bytes, .. } => size_bytes,
        other => panic!("expected DownloadReady, got {other:?}"),
    };
    let mut got = vec![0u8; sz as usize];
    client.read_exact(&mut got).await.unwrap();
    srv.await.unwrap();
    assert_eq!(got, dl_bytes);
    assert!(
        !dl_path.exists(),
        "guest download file MUST be unlinked immediately"
    );

    // 4. Symlink attack inside sas/out/<guid> is rejected via O_NOFOLLOW.
    let secret_file = tmp.path().join("secret.txt");
    fs::write(&secret_file, b"TOP_SECRET").unwrap();
    let sym_guid = "symlink-attack-guid";
    let sym_path = sas_dir.join(GUEST_SAS_OUT_SUBDIR).join(sym_guid);
    std::os::unix::fs::symlink(&secret_file, &sym_path).unwrap();
    let (mut client, server) = tokio::io::duplex(4096);
    let cfg_clone = ft_cfg.clone();
    let srv = tokio::spawn(async move {
        handle_file_transfer_stream(server, &cfg_clone)
            .await
            .unwrap();
    });
    write_frame(
        &mut client,
        &GuestFileTransferRequest::PullDownload {
            guid: sym_guid.into(),
            max_bytes: 1024,
        },
    )
    .await
    .unwrap();
    let resp: GuestFileTransferResponse = read_frame(&mut client).await.unwrap().unwrap();
    srv.await.unwrap();
    assert!(matches!(
        resp,
        GuestFileTransferResponse::Error {
            code: GuestFileTransferErrorCode::SymlinkRejected,
            ..
        }
    ));

    // 5. Path traversal guid is rejected with InvalidRequest.
    for bad_guid in ["../secret.txt", "a/b", "..", ".hidden", "bad\\name"] {
        let (mut client, server) = tokio::io::duplex(4096);
        let cfg_clone = ft_cfg.clone();
        let srv = tokio::spawn(async move {
            handle_file_transfer_stream(server, &cfg_clone)
                .await
                .unwrap();
        });
        write_frame(
            &mut client,
            &GuestFileTransferRequest::PullDownload {
                guid: bad_guid.into(),
                max_bytes: 1024,
            },
        )
        .await
        .unwrap();
        let resp: GuestFileTransferResponse = read_frame(&mut client).await.unwrap().unwrap();
        srv.await.unwrap();
        assert!(
            matches!(
                resp,
                GuestFileTransferResponse::Error {
                    code: GuestFileTransferErrorCode::InvalidRequest,
                    ..
                }
            ),
            "expected InvalidRequest for {bad_guid:?}, got {resp:?}"
        );
    }
}

#[tokio::test]
async fn remote_quic_0x05_file_transfer_tunnel_bridges_host_initiated_rpcs() {
    use tokio::io::AsyncWriteExt;
    use warpgate_rbi_broker::{
        GuestFileTransferConfig, GuestFileTransferRequest, GuestFileTransferResponse,
        RemoteQuicBrokerListener, RemoteQuicTlsConfig, STREAM_KIND_FILE_TRANSFER_TUNNEL,
        serve_file_transfer_uds,
    };

    let tmp = TempDir::new().unwrap();
    let pki = TestMtlsPki::generate("rbi-worker.local");
    let (uid, _) = current_uid_gid();
    let runtime = Arc::new(MockContainerRuntime::new());
    let broker_cfg = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_secs(60),
        Duration::from_secs(15),
    );
    let cgroup = CgroupManager::new(tmp.path().join("cgroup"));
    let service = Arc::new(BrokerService::new(broker_cfg, cgroup, runtime));
    let tls_cfg = RemoteQuicTlsConfig::from_pem_bytes(
        pki.server_cert_pem.clone(),
        pki.server_key_pem.clone(),
        pki.ca_cert_pem.clone(),
    );
    let listener = RemoteQuicBrokerListener::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &tls_cfg,
        Arc::clone(&service),
    )
    .unwrap();
    let server_addr = listener.local_addr();
    let server_handle = listener.start_background();
    let client_ep = build_test_quic_client_endpoint(
        &pki.ca_cert_pem,
        Some((&pki.client_cert_pem, &pki.client_key_pem)),
    );
    let conn = client_ep
        .connect(server_addr, "rbi-worker.local")
        .unwrap()
        .await
        .unwrap();

    let sid = Uuid::new_v4();
    let spawn = quic_control_request(
        &conn,
        &BrokerRequest::SpawnSession {
            session_id: sid,
            profile: SessionProfile::Standard,
        },
    )
    .await
    .unwrap();
    assert!(matches!(spawn, BrokerResponse::SessionSpawned { .. }));

    let sas_dir = tmp.path().join("guest-sas");
    warpgate_rbi_broker::prepare_guest_sas_dirs(&sas_dir, nix::unistd::Gid::effective().as_raw())
        .unwrap();
    let ft_uds = service.file_transfer_uds_path(sid);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ft_cfg = GuestFileTransferConfig {
        sas_dir,
        allow_upload: true,
        allow_download: true,
        max_file_size_bytes: 1024,
        chromium_gid: nix::unistd::Gid::effective().as_raw(),
        resize_controller: None,
    };
    let ft_task = tokio::spawn(async move {
        let _ = serve_file_transfer_uds(&ft_uds, ft_cfg, shutdown_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut header = [0u8; 17];
    header[0] = STREAM_KIND_FILE_TRANSFER_TUNNEL;
    header[1..].copy_from_slice(sid.as_bytes());
    send.write_all(&header).await.unwrap();
    let tid = Uuid::new_v4();
    write_frame(
        &mut send,
        &GuestFileTransferRequest::StageUpload {
            transfer_id: tid,
            filename: "quic.txt".into(),
            size_bytes: 5,
        },
    )
    .await
    .unwrap();
    send.write_all(b"hello").await.unwrap();
    send.flush().await.unwrap();
    let resp: GuestFileTransferResponse = read_frame(&mut recv).await.unwrap().unwrap();
    assert!(matches!(
        resp,
        GuestFileTransferResponse::UploadStaged { .. }
    ));

    let _ = shutdown_tx.send(true);
    let _ = ft_task.await;
    service.destroy_session(sid).await.unwrap();
    conn.close(0u32.into(), b"done");
    client_ep.close(0u32.into(), b"done");
    server_handle.shutdown().await;
}

struct BlockingDestroyRuntime {
    inner: MockContainerRuntime,
    destroy_entered: Arc<tokio::sync::Notify>,
    destroy_release: Arc<tokio::sync::Notify>,
    block_next_destroy: std::sync::atomic::AtomicBool,
}

impl BlockingDestroyRuntime {
    fn new() -> Self {
        Self {
            inner: MockContainerRuntime::new(),
            destroy_entered: Arc::new(tokio::sync::Notify::new()),
            destroy_release: Arc::new(tokio::sync::Notify::new()),
            block_next_destroy: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

#[async_trait::async_trait]
impl ContainerRuntime for BlockingDestroyRuntime {
    async fn spawn(&self, spec: &RuntimeSpawnSpec) -> Result<RuntimeTaskInfo, BrokerError> {
        self.inner.spawn(spec).await
    }

    async fn destroy(&self, session_id: Uuid) -> Result<(), BrokerError> {
        if self
            .block_next_destroy
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            self.destroy_entered.notify_one();
            self.destroy_release.notified().await;
        }
        self.inner.destroy(session_id).await
    }

    async fn list_tasks(&self) -> Result<Vec<Uuid>, BrokerError> {
        self.inner.list_tasks().await
    }
}

#[tokio::test]
async fn remote_quic_cdp_pipe_rejects_double_claim_unknown_and_destroying_sessions() {
    use warpgate_rbi_broker::{
        RemoteQuicBrokerListener, RemoteQuicTlsConfig, STREAM_KIND_CDP_PIPE,
    };

    let pki = TestMtlsPki::generate("rbi-worker-cdp.local");
    let tmp = TempDir::new().unwrap();
    let (uid, _) = current_uid_gid();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(BlockingDestroyRuntime::new());
    let config = make_broker_config(
        &tmp,
        PeerAuthPolicy::allow_uids(vec![uid]),
        Duration::from_secs(3600),
        Duration::from_secs(60),
    );
    let service = Arc::new(BrokerService::new(config, cgroup, runtime.clone()));
    let tls_cfg = RemoteQuicTlsConfig::from_pem_bytes(
        pki.server_cert_pem.clone(),
        pki.server_key_pem.clone(),
        pki.ca_cert_pem.clone(),
    );
    let listener = RemoteQuicBrokerListener::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &tls_cfg,
        Arc::clone(&service),
    )
    .unwrap();
    let server_addr = listener.local_addr();
    let server_handle = listener.start_background();

    let client_ep = build_test_quic_client_endpoint(
        &pki.ca_cert_pem,
        Some((&pki.client_cert_pem, &pki.client_key_pem)),
    );
    let conn = client_ep
        .connect(server_addr, "rbi-worker-cdp.local")
        .unwrap()
        .await
        .unwrap();

    let open_cdp_raw = |conn: quinn::Connection, sid: Uuid| async move {
        let (mut send, recv) = conn.open_bi().await.unwrap();
        let mut header = [0u8; 17];
        header[0] = STREAM_KIND_CDP_PIPE;
        header[1..17].copy_from_slice(sid.as_bytes());
        send.write_all(&header).await.unwrap();
        (send, recv)
    };

    // 1. Unknown session ID MUST be rejected with stream reset code 4.
    let (_send_unknown, mut recv_unknown) = open_cdp_raw(conn.clone(), Uuid::new_v4()).await;
    let mut probe = [0u8; 16];
    let unknown_res = tokio::time::timeout(Duration::from_secs(3), recv_unknown.read(&mut probe))
        .await
        .expect("unknown 0x02 stream must be rejected promptly");
    assert!(
        matches!(unknown_res, Err(quinn::ReadError::Reset(code)) if code == 4u32.into()),
        "expected QUIC reset(4) for unknown session 0x02 claim, got {unknown_res:?}"
    );

    // 2. Active session: first 0x02 claim succeeds and proxies to guest UDS; second claim is rejected.
    let sid1 = Uuid::new_v4();
    let spawned1 = match quic_control_request(
        &conn,
        &BrokerRequest::SpawnSession {
            session_id: sid1,
            profile: SessionProfile::Standard,
        },
    )
    .await
    .unwrap()
    {
        BrokerResponse::SessionSpawned { session } => session,
        other => panic!("expected SessionSpawned, got {other:?}"),
    };
    if let Some(parent) = spawned1.vsock_uds_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(&spawned1.vsock_uds_path);
    let guest_listener = UnixListener::bind(&spawned1.vsock_uds_path).unwrap();
    let guest_echo = tokio::spawn(async move {
        let (mut s, _) = guest_listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        s.write_all(b"pong").await.unwrap();
    });

    let (mut send_first, mut recv_first) = open_cdp_raw(conn.clone(), sid1).await;
    send_first.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(3), recv_first.read_exact(&mut reply))
        .await
        .expect("first 0x02 claim timed out")
        .unwrap();
    assert_eq!(&reply, b"pong");
    guest_echo.await.unwrap();

    // Double-claim on sid1 MUST be rejected with stream reset code 4.
    let (_send_dup, mut recv_dup) = open_cdp_raw(conn.clone(), sid1).await;
    let dup_res = tokio::time::timeout(Duration::from_secs(3), recv_dup.read(&mut probe))
        .await
        .expect("double-claimed 0x02 stream must be rejected promptly");
    assert!(
        matches!(dup_res, Err(quinn::ReadError::Reset(code)) if code == 4u32.into()),
        "expected QUIC reset(4) for double-claimed 0x02 stream, got {dup_res:?}"
    );
    drop((send_first, recv_first));
    let _ = quic_control_request(&conn, &BrokerRequest::DestroySession { session_id: sid1 }).await;

    // 3. Session in `SessionState::Destroying` MUST reject 0x02 claim with reset code 4.
    let sid2 = Uuid::new_v4();
    let spawn2 = quic_control_request(
        &conn,
        &BrokerRequest::SpawnSession {
            session_id: sid2,
            profile: SessionProfile::Standard,
        },
    )
    .await
    .unwrap();
    assert!(matches!(spawn2, BrokerResponse::SessionSpawned { .. }));

    runtime
        .block_next_destroy
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let svc_destroy = Arc::clone(&service);
    let destroy_task = tokio::spawn(async move { svc_destroy.destroy_session(sid2).await });

    tokio::time::timeout(Duration::from_secs(2), runtime.destroy_entered.notified())
        .await
        .expect("destroy_session should enter runtime.destroy()");

    let listed = service.list_sessions().await;
    assert!(
        listed
            .iter()
            .any(|s| s.session_id == sid2 && s.state == SessionState::Destroying),
        "expected sid2 to be in Destroying state, got {listed:?}"
    );

    let (_send_destroying, mut recv_destroying) = open_cdp_raw(conn.clone(), sid2).await;
    let destroying_res =
        tokio::time::timeout(Duration::from_secs(3), recv_destroying.read(&mut probe))
            .await
            .expect("Destroying session 0x02 claim must be rejected promptly");
    assert!(
        matches!(destroying_res, Err(quinn::ReadError::Reset(code)) if code == 4u32.into()),
        "expected QUIC reset(4) for Destroying session 0x02 claim, got {destroying_res:?}"
    );

    runtime.destroy_release.notify_one();
    destroy_task.await.unwrap().unwrap();

    // 4. Cancelling/destroying a session while 0x02 connect retries are in-flight aborts promptly.
    let sid3 = Uuid::new_v4();
    let spawn3 = quic_control_request(
        &conn,
        &BrokerRequest::SpawnSession {
            session_id: sid3,
            profile: SessionProfile::Standard,
        },
    )
    .await
    .unwrap();
    assert!(matches!(spawn3, BrokerResponse::SessionSpawned { .. }));

    // Do NOT bind sid3's guest UDS so broker enters the connect retry loop; then destroy sid3.
    let (_send_retry, mut recv_retry) = open_cdp_raw(conn.clone(), sid3).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    service.destroy_session(sid3).await.unwrap();

    let cancel_res = tokio::time::timeout(Duration::from_secs(3), recv_retry.read(&mut probe))
        .await
        .expect("destroying session must cancel in-flight 0x02 connect retry promptly");
    assert!(
        matches!(cancel_res, Err(quinn::ReadError::Reset(code)) if code == 4u32.into()),
        "expected QUIC reset(4) on cancelled 0x02 connect retry, got {cancel_res:?}"
    );

    conn.close(0u32.into(), b"done");
    client_ep.close(0u32.into(), b"done");
    server_handle.shutdown().await;
}
