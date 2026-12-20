//! Reproducible `--release` 1080p 2-vCPU RBI performance benchmark harness.
//!
//! Drives the real `warpgate-rbi` (`RbiClientManager` + `EgressProxy` + `BrokerClient` +
//! binary WRBI v1/v2 framing) against a live `warpgate-rbi-broker` + Kata microVM.
//!
//! Usage:
//!   rbi_bench_1080p \
//!     --broker-socket /path/to/broker.sock \
//!     --egress-dir /path/to/egress \
//!     --cgroup-parent /sys/fs/cgroup/warpgate-rbi-bench.slice \
//!     --target-url http://172.17.0.1:18080/fixture.html \
//!     --mode wrbi-v2 \
//!     --width 1920 --height 1080 \
//!     --warmup-secs 3 --window-secs 10 --trials 3

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use sea_orm::{ActiveModelTrait, Set};
use serde::Serialize;
use serde_json::json;
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{
    GlobalParams, Protocol, RemoteBrowserSessionLimits, RemoteBrowserTransferPolicy,
    RemoteBrowserViewport, RoleId, Secret, Target, TargetId, TargetOptions,
    TargetRemoteBrowserOptions, Tls, UserId, WarpgateConfig, WarpgateConfigStore,
};
use warpgate_common_http::auth::RequestAuthorization;
use warpgate_core::{Services, TargetAuthorization};
use warpgate_db_entities::{
    Role as DbRole, Target as DbTarget, TargetRoleAssignment as DbTargetRoleAssignment,
    User as DbUser, UserRoleAssignment as DbUserRoleAssignment,
};
use warpgate_rbi::{
    FrameFormat, MouseButtonKind, RbiClientManager, RbiClientMessage, RbiManagerConfig,
    RbiServerMessage, encode_server_ws_message,
};
use warpgate_rbi_broker::SessionProfile;
use warpgate_web_clients_common::SessionPhase;

#[derive(Debug, Clone, Default)]
struct StageTimings {
    spawn_ms: Option<u64>,
    handshake_ms: Option<u64>,
    target_attach_ms: Option<u64>,
    first_frame_ms: Option<u64>,
    transport: Option<String>,
}

#[derive(Clone, Default)]
struct TelemetryCaptureLayer {
    timings: Arc<StdMutex<StageTimings>>,
}

struct TimingVisitor(HashMap<String, String>);

impl Visit for TimingVisitor {
    fn record_u64(&mut self, field: &Field, value: u64) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }
}

impl<S: tracing::Subscriber> Layer<S> for TelemetryCaptureLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = TimingVisitor(HashMap::new());
        event.record(&mut visitor);
        if visitor.0.get("message").map(String::as_str) == Some("RBI first frame delivered")
            && let Ok(mut guard) = self.timings.lock()
        {
            guard.spawn_ms = visitor.0.get("spawn_ms").and_then(|v| v.parse().ok());
            guard.handshake_ms = visitor.0.get("handshake_ms").and_then(|v| v.parse().ok());
            guard.target_attach_ms = visitor
                .0
                .get("target_attach_ms")
                .and_then(|v| v.parse().ok());
            guard.first_frame_ms = visitor.0.get("first_frame_ms").and_then(|v| v.parse().ok());
            guard.transport = visitor.0.get("transport").cloned();
        }
    }
}

#[derive(Debug, Clone)]
struct Args {
    broker_socket: PathBuf,
    egress_dir: PathBuf,
    cgroup_parent: Option<PathBuf>,
    target_url: String,
    mode: String,
    width: u16,
    height: u16,
    warmup_secs: u64,
    window_secs: u64,
    trials: usize,
    first_frame_timeout_secs: u64,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut broker_socket = PathBuf::from("/run/warpgate-rbi/broker.sock");
        let mut egress_dir = PathBuf::from("/run/warpgate-rbi/egress");
        let mut cgroup_parent: Option<PathBuf> = None;
        let mut target_url = String::new();
        let mut mode = "wrbi-v2".to_owned();
        let mut width: u16 = 1920;
        let mut height: u16 = 1080;
        let mut warmup_secs: u64 = 3;
        let mut window_secs: u64 = 10;
        let mut trials: usize = 3;
        let mut first_frame_timeout_secs: u64 = 30;

        let mut it = std::env::args().skip(1);
        let next_val =
            |it: &mut std::iter::Skip<std::env::Args>, flag: &str| -> Result<String, String> {
                it.next().ok_or_else(|| format!("missing value for {flag}"))
            };
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--broker-socket" => {
                    broker_socket = PathBuf::from(next_val(&mut it, "--broker-socket")?)
                }
                "--egress-dir" => egress_dir = PathBuf::from(next_val(&mut it, "--egress-dir")?),
                "--cgroup-parent" => {
                    cgroup_parent = Some(PathBuf::from(next_val(&mut it, "--cgroup-parent")?));
                }
                "--target-url" => target_url = next_val(&mut it, "--target-url")?,
                "--mode" => mode = next_val(&mut it, "--mode")?,
                "--width" => {
                    width = next_val(&mut it, "--width")?
                        .parse()
                        .map_err(|e| format!("invalid --width: {e}"))?;
                }
                "--height" => {
                    height = next_val(&mut it, "--height")?
                        .parse()
                        .map_err(|e| format!("invalid --height: {e}"))?;
                }
                "--warmup-secs" => {
                    warmup_secs = next_val(&mut it, "--warmup-secs")?
                        .parse()
                        .map_err(|e| format!("invalid --warmup-secs: {e}"))?;
                }
                "--window-secs" => {
                    window_secs = next_val(&mut it, "--window-secs")?
                        .parse()
                        .map_err(|e| format!("invalid --window-secs: {e}"))?;
                }
                "--trials" => {
                    trials = next_val(&mut it, "--trials")?
                        .parse()
                        .map_err(|e| format!("invalid --trials: {e}"))?;
                }
                "--first-frame-timeout-secs" => {
                    first_frame_timeout_secs = next_val(&mut it, "--first-frame-timeout-secs")?
                        .parse()
                        .map_err(|e| format!("invalid --first-frame-timeout-secs: {e}"))?;
                }
                other => return Err(format!("Unknown argument: {other}")),
            }
        }
        if target_url.is_empty() {
            return Err(
                "--target-url is required (e.g. http://172.17.0.1:18080/fixture.html)".to_owned(),
            );
        }
        if !matches!(mode.as_str(), "wrbi-v1" | "wrbi-v2") {
            return Err("--mode must be wrbi-v1 or wrbi-v2".to_owned());
        }
        Ok(Self {
            broker_socket,
            egress_dir,
            cgroup_parent,
            target_url,
            mode,
            width,
            height,
            warmup_secs,
            window_secs,
            trials,
            first_frame_timeout_secs,
        })
    }
}

#[derive(Debug, Serialize)]
struct TrialMetrics {
    trial: usize,
    session_id: String,
    mode: String,
    observed_transport: String,
    viewport_width: u16,
    viewport_height: u16,
    spawn_ms: Option<u64>,
    handshake_ms: Option<u64>,
    target_attach_ms: Option<u64>,
    first_frame_ms: Option<u64>,
    connected_wall_ms: Option<u64>,
    first_frame_wall_ms: Option<u64>,
    teardown_ms: u64,
    warmup_secs: u64,
    window_secs: f64,
    frames_received: u64,
    wrbi_v1_frames: u64,
    wrbi_v2_frames: u64,
    wrbi_v2_keyframes: u64,
    fps: f64,
    total_wire_bytes: u64,
    bitrate_kbps: f64,
    avg_frame_kb: f64,
    inter_frame_p50_ms: Option<f64>,
    inter_frame_p95_ms: Option<f64>,
    inter_frame_p99_ms: Option<f64>,
    inter_frame_max_ms: Option<f64>,
    outbox_drops: u64,
    vm_cgroup_cpu_pct_of_1cpu: Option<f64>,
    vm_cgroup_memory_peak_mib: Option<f64>,
    vm_cgroup_memory_end_mib: Option<f64>,
    host_bench_rss_mib: Option<f64>,
    host_bench_hwm_mib: Option<f64>,
}

#[derive(Debug, Serialize)]
struct BenchReport {
    mode: String,
    width: u16,
    height: u16,
    target_url: String,
    trials: Vec<TrialMetrics>,
}

fn read_cgroup_usage_usec(cgroup_dir: &Path) -> Option<u64> {
    let raw = fs::read_to_string(cgroup_dir.join("cpu.stat")).ok()?;
    for line in raw.lines() {
        if let Some(val) = line.strip_prefix("usage_usec ") {
            return val.trim().parse().ok();
        }
    }
    None
}

fn read_cgroup_bytes_mib(cgroup_dir: &Path, filename: &str) -> Option<f64> {
    let raw = fs::read_to_string(cgroup_dir.join(filename)).ok()?;
    let bytes: u64 = raw.trim().parse().ok()?;
    Some((bytes as f64) / (1024.0 * 1024.0))
}

fn read_self_rss_and_hwm_mib() -> (Option<f64>, Option<f64>) {
    let Ok(raw) = fs::read_to_string("/proc/self/status") else {
        return (None, None);
    };
    let mut rss = None;
    let mut hwm = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
            {
                rss = Some(kb / 1024.0);
            }
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
            {
                hwm = Some(kb / 1024.0);
            }
        }
    }
    (rss, hwm)
}

fn percentile_ms(sorted: &[f64], p: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted.get(idx.min(sorted.len() - 1)).copied().map(round2)
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse()?;

    let capture = TelemetryCaptureLayer::default();
    let timings_ref = Arc::clone(&capture.timings);
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,warpgate_rbi=info"));
    tracing_subscriber::registry()
        .with(env_filter)
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .with(capture)
        .init();

    let tmp_dir = tempfile::tempdir()?;
    let config_path = tmp_dir.path().join("warpgate.yaml");
    let db_path = tmp_dir.path().join("db.sqlite");
    let mut wg_cfg = WarpgateConfig {
        store: WarpgateConfigStore::default(),
    };
    wg_cfg.store.database_url = Secret::new(format!("sqlite://{}?mode=rwc", db_path.display()));
    let params = GlobalParams::new(config_path, false)?;
    let services = Services::new(wg_cfg, None, params).await?;

    let want_h264 = args.mode == "wrbi-v2";
    let rbi_cfg = RbiManagerConfig {
        broker_socket_path: args.broker_socket.clone(),
        egress_socket_dir: args.egress_dir.clone(),
        // Benchmark targets a local non-loopback HTTP fixture server on the host bridge;
        // clear host_management_ips strictly inside this benchmark harness so the real
        // EgressProxy + allow_private_egress path can reach the local fixture.
        host_management_ips: Vec::new(),
        profile: SessionProfile::Standard,
        frame_format: FrameFormat::Jpeg,
        enable_h264_capture: want_h264,
        ..RbiManagerConfig::default()
    };
    let manager = Arc::new(RbiClientManager::with_config(rbi_cfg));

    let user_id = UserId(Uuid::new_v4());
    let role_id = RoleId(Uuid::new_v4());
    let target_id = TargetId(Uuid::new_v4());
    let username = "bench-user".to_owned();
    let target_name = format!("bench-1080p-{}", args.mode);
    let rbi_options = TargetRemoteBrowserOptions {
        url: args.target_url.clone(),
        allowed_origins: Vec::new(),
        allow_private_egress: true,
        tls: Tls::default(),
        transfer_policy: RemoteBrowserTransferPolicy::default(),
        session_limits: RemoteBrowserSessionLimits {
            max_duration_seconds: Some(300),
            idle_timeout_seconds: Some(300),
            viewport_max: Some(RemoteBrowserViewport {
                width: args.width,
                height: args.height,
            }),
        },
        egress_auth: Default::default(),
    };
    let target_options = TargetOptions::RemoteBrowser(rbi_options.clone());

    // Seed user, role, target, and bindings in SQLite so warpgate-core's 5s periodic
    // `close_sessions_without_role_access()` sweep keeps the benchmark session authorized.
    DbUser::ActiveModel {
        id: Set(user_id),
        username: Set(username.clone()),
        credential_policy: Set(json!({})),
        description: Set(String::new()),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        allowed_ip_ranges: Set(json!([])),
        provider: Set(None),
    }
    .insert(&services.db)
    .await?;

    DbRole::ActiveModel {
        id: Set(role_id),
        name: Set("bench-role".to_owned()),
        description: Set(String::new()),
        is_default: Set(false),
        provider: Set(None),
    }
    .insert(&services.db)
    .await?;

    DbUserRoleAssignment::ActiveModel {
        user_id: Set(user_id),
        role_id: Set(role_id),
        granted_at: Set(None),
        expires_at: Set(None),
        revoked_at: Set(None),
    }
    .insert(&services.db)
    .await?;

    DbTarget::ActiveModel {
        id: Set(target_id),
        name: Set(target_name.clone()),
        description: Set(String::new()),
        kind: Set(DbTarget::TargetKind::RemoteBrowser),
        options: Set(serde_json::to_value(&target_options)?),
        rate_limit_bytes_per_second: Set(None),
        group_id: Set(None),
        ticket_max_duration_seconds: Set(None),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        ticket_max_uses: Set(None),
        require_approval: Set(false),
        provider: Set(None),
    }
    .insert(&services.db)
    .await?;

    DbTargetRoleAssignment::ActiveModel {
        target_id: Set(target_id),
        role_id: Set(role_id),
    }
    .insert(&services.db)
    .await?;

    let full_user = RequestAuthorization::UserToken {
        user_id,
        username: username.clone(),
    }
    .as_full_user()
    .ok_or("failed to build FullUserAuthorization")?;

    let mut trial_results = Vec::with_capacity(args.trials);

    for trial in 1..=args.trials {
        if let Ok(mut guard) = timings_ref.lock() {
            *guard = StageTimings::default();
        }

        let target = Target {
            id: target_id,
            name: target_name.clone(),
            description: String::new(),
            allow_roles: vec!["bench-role".to_owned()],
            options: target_options.clone(),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: false,
            ticket_max_uses: None,
            provider: None,
        };
        let auth = TargetAuthorization::new_for_test(
            AuthStateUserInfo {
                id: user_id,
                username: username.clone(),
            },
            target,
            Protocol::RemoteBrowser,
            None,
        );

        let wall_start = Instant::now();
        let session_id = manager
            .create_session(
                &services,
                auth,
                None,
                None,
                Some((args.width, args.height)),
                Box::new(|| Box::pin(async { true })),
            )
            .await?;
        let session = manager
            .lookup_user_session(session_id, &full_user)
            .await
            .ok_or("lookup_user_session returned None")?;
        session.cancel_disconnect_timer().await;

        let cgroup_dir = args
            .cgroup_parent
            .as_ref()
            .map(|p| p.join(format!("rbi-session-{}", session_id.0)));

        let mut connected_wall_ms: Option<u64> = None;
        let mut first_frame_wall_ms: Option<u64> = None;
        let mut caps_sent = false;
        let mut obs_w = args.width;
        let mut obs_h = args.height;

        let mut measure_start: Option<Instant> = None;
        let mut measure_end: Option<Instant> = None;
        let mut cg_cpu_start: Option<u64> = None;
        let mut last_frame_at: Option<Instant> = None;
        let mut inter_frame_ms: Vec<f64> = Vec::new();
        let mut frames_received: u64 = 0;
        let mut wrbi_v1_frames: u64 = 0;
        let mut wrbi_v2_frames: u64 = 0;
        let mut wrbi_v2_keyframes: u64 = 0;
        let mut total_wire_bytes: u64 = 0;
        let mut last_interaction_at = Instant::now();

        let ff_deadline = wall_start + Duration::from_secs(args.first_frame_timeout_secs);

        loop {
            let now = Instant::now();
            if let Some(end) = measure_end {
                if now >= end {
                    break;
                }
            } else if first_frame_wall_ms.is_none() && now >= ff_deadline {
                return Err(format!(
                    "Timed out waiting {}s for first frame on trial {trial}",
                    args.first_frame_timeout_secs
                )
                .into());
            }

            if let (Some(ms), Some(cg)) = (measure_start, cgroup_dir.as_deref()) {
                if cg_cpu_start.is_none() && now >= ms {
                    cg_cpu_start = read_cgroup_usage_usec(cg);
                }
            }

            // Send mild mouse/wheel activity every 1s during steady state so input path is active.
            if caps_sent && now.duration_since(last_interaction_at) >= Duration::from_secs(1) {
                last_interaction_at = now;
                session.send_input(RbiClientMessage::MouseMove {
                    x: 400.0 + ((frames_received % 200) as f64),
                    y: 300.0,
                    modifiers: 0,
                });
                if frames_received % 5 == 0 {
                    session.send_input(RbiClientMessage::MouseButton {
                        x: 400.0,
                        y: 300.0,
                        button: MouseButtonKind::Left,
                        pressed: true,
                        click_count: 1,
                        modifiers: 0,
                    });
                    session.send_input(RbiClientMessage::MouseButton {
                        x: 400.0,
                        y: 300.0,
                        button: MouseButtonKind::Left,
                        pressed: false,
                        click_count: 1,
                        modifiers: 0,
                    });
                }
            }

            let wait_dur = Duration::from_millis(100);
            let _ = tokio::time::timeout(wait_dur, session.wait_buffer()).await;
            let batch = session.drain_buffer().await;

            for msg in batch {
                let recv_at = Instant::now();
                let encoded = encode_server_ws_message(&msg);
                let wire_len = match &encoded {
                    poem::web::websocket::Message::Binary(b) => b.len() as u64,
                    poem::web::websocket::Message::Text(t) => t.len() as u64,
                    _ => 0,
                };

                match msg {
                    RbiServerMessage::Phase(SessionPhase::Connected) => {
                        if connected_wall_ms.is_none() {
                            connected_wall_ms = Some(wall_start.elapsed().as_millis() as u64);
                        }
                        if !caps_sent {
                            caps_sent = true;
                            session.send_input(RbiClientMessage::MediaCapabilities {
                                h264_webcodecs: want_h264,
                            });
                            if want_h264 {
                                session.send_input(RbiClientMessage::RequestKeyframe);
                            }
                        }
                    }
                    RbiServerMessage::Phase(SessionPhase::Closed { reason, message }) => {
                        return Err(format!(
                            "Session closed prematurely during trial {trial}: {reason:?} {message:?}"
                        )
                        .into());
                    }
                    RbiServerMessage::Frame { width, height, .. } => {
                        obs_w = width;
                        obs_h = height;
                        if first_frame_wall_ms.is_none() {
                            first_frame_wall_ms = Some(wall_start.elapsed().as_millis() as u64);
                            let ms = recv_at + Duration::from_secs(args.warmup_secs);
                            measure_start = Some(ms);
                            measure_end = Some(ms + Duration::from_secs(args.window_secs));
                        }
                        if let (Some(ms), Some(me)) = (measure_start, measure_end) {
                            if recv_at >= ms && recv_at < me {
                                if cg_cpu_start.is_none() {
                                    cg_cpu_start =
                                        cgroup_dir.as_deref().and_then(read_cgroup_usage_usec);
                                }
                                if let Some(prev) = last_frame_at {
                                    inter_frame_ms
                                        .push(recv_at.duration_since(prev).as_secs_f64() * 1000.0);
                                }
                                last_frame_at = Some(recv_at);
                                frames_received += 1;
                                wrbi_v1_frames += 1;
                                total_wire_bytes += wire_len;
                            }
                        }
                    }
                    RbiServerMessage::H264Frame {
                        width,
                        height,
                        is_keyframe,
                        ..
                    } => {
                        obs_w = width;
                        obs_h = height;
                        if first_frame_wall_ms.is_none() {
                            first_frame_wall_ms = Some(wall_start.elapsed().as_millis() as u64);
                            let ms = recv_at + Duration::from_secs(args.warmup_secs);
                            measure_start = Some(ms);
                            measure_end = Some(ms + Duration::from_secs(args.window_secs));
                        }
                        if let (Some(ms), Some(me)) = (measure_start, measure_end) {
                            if recv_at >= ms && recv_at < me {
                                if cg_cpu_start.is_none() {
                                    cg_cpu_start =
                                        cgroup_dir.as_deref().and_then(read_cgroup_usage_usec);
                                }
                                if let Some(prev) = last_frame_at {
                                    inter_frame_ms
                                        .push(recv_at.duration_since(prev).as_secs_f64() * 1000.0);
                                }
                                last_frame_at = Some(recv_at);
                                frames_received += 1;
                                wrbi_v2_frames += 1;
                                if is_keyframe {
                                    wrbi_v2_keyframes += 1;
                                }
                                total_wire_bytes += wire_len;
                            }
                        }
                    }
                    RbiServerMessage::Error { message } => {
                        eprintln!("[trial {trial}] server error: {message}");
                    }
                    _ => {}
                }
            }
        }

        let actual_window_s = measure_start
            .map(|ms| Instant::now().duration_since(ms).as_secs_f64())
            .unwrap_or(args.window_secs as f64)
            .max(0.1);

        let cg_cpu_end = cgroup_dir.as_deref().and_then(read_cgroup_usage_usec);
        let vm_cgroup_cpu_pct = match (cg_cpu_start, cg_cpu_end) {
            (Some(s), Some(e)) if e >= s => Some(round2(
                ((e - s) as f64 / (actual_window_s * 1_000_000.0)) * 100.0,
            )),
            _ => None,
        };
        let vm_cgroup_memory_peak_mib = cgroup_dir
            .as_deref()
            .and_then(|d| read_cgroup_bytes_mib(d, "memory.peak"))
            .map(round2);
        let vm_cgroup_memory_end_mib = cgroup_dir
            .as_deref()
            .and_then(|d| read_cgroup_bytes_mib(d, "memory.current"))
            .map(round2);
        let (host_rss, host_hwm) = read_self_rss_and_hwm_mib();
        let outbox_drops = session.dropped_frames();

        // Trigger active teardown and wait for the session cgroup (if configured) to disappear.
        let teardown_start = Instant::now();
        session.mark_user_closed();
        manager.remove_session(session_id).await;
        if let Some(cg) = cgroup_dir.as_deref() {
            let td_deadline = teardown_start + Duration::from_secs(15);
            while cg.exists() && Instant::now() < td_deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        } else {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let teardown_ms = teardown_start.elapsed().as_millis() as u64;

        let captured = timings_ref
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        inter_frame_ms.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

        let observed_transport = if wrbi_v2_frames > 0 {
            "wrbi_v2_h264".to_owned()
        } else if wrbi_v1_frames > 0 {
            "wrbi_v1_jpeg".to_owned()
        } else {
            captured.transport.unwrap_or_else(|| "none".to_owned())
        };

        let fps = round2((frames_received as f64) / actual_window_s);
        let bitrate_kbps = round2(((total_wire_bytes as f64) * 8.0) / actual_window_s / 1000.0);
        let avg_frame_kb = if frames_received > 0 {
            round2(((total_wire_bytes as f64) / (frames_received as f64)) / 1024.0)
        } else {
            0.0
        };

        let metrics = TrialMetrics {
            trial,
            session_id: session_id.0.to_string(),
            mode: args.mode.clone(),
            observed_transport,
            viewport_width: obs_w,
            viewport_height: obs_h,
            spawn_ms: captured.spawn_ms,
            handshake_ms: captured.handshake_ms,
            target_attach_ms: captured.target_attach_ms,
            first_frame_ms: captured.first_frame_ms,
            connected_wall_ms,
            first_frame_wall_ms,
            teardown_ms,
            warmup_secs: args.warmup_secs,
            window_secs: round2(actual_window_s),
            frames_received,
            wrbi_v1_frames,
            wrbi_v2_frames,
            wrbi_v2_keyframes,
            fps,
            total_wire_bytes,
            bitrate_kbps,
            avg_frame_kb,
            inter_frame_p50_ms: percentile_ms(&inter_frame_ms, 0.50),
            inter_frame_p95_ms: percentile_ms(&inter_frame_ms, 0.95),
            inter_frame_p99_ms: percentile_ms(&inter_frame_ms, 0.99),
            inter_frame_max_ms: inter_frame_ms.last().copied().map(round2),
            outbox_drops,
            vm_cgroup_cpu_pct_of_1cpu: vm_cgroup_cpu_pct,
            vm_cgroup_memory_peak_mib,
            vm_cgroup_memory_end_mib,
            host_bench_rss_mib: host_rss.map(round2),
            host_bench_hwm_mib: host_hwm.map(round2),
        };
        eprintln!(
            "[trial {trial}/{}] transport={} fps={} bitrate={}kbps ttff={:?}ms cpu={:?}% mem_peak={:?}MiB teardown={}ms",
            args.trials,
            metrics.observed_transport,
            metrics.fps,
            metrics.bitrate_kbps,
            metrics.first_frame_ms,
            metrics.vm_cgroup_cpu_pct_of_1cpu,
            metrics.vm_cgroup_memory_peak_mib,
            metrics.teardown_ms
        );
        trial_results.push(metrics);
    }

    let report = BenchReport {
        mode: args.mode,
        width: args.width,
        height: args.height,
        target_url: args.target_url,
        trials: trial_results,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
