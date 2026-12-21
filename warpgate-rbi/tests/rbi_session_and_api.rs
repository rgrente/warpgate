use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{
    GlobalParams, Protocol, RemoteBrowserClipboardMode, RemoteBrowserSessionLimits,
    RemoteBrowserTransferPolicy, RemoteBrowserViewport, Secret, Target, TargetId, TargetOptions,
    TargetRemoteBrowserOptions, TargetSessionId, Tls, UserId, WarpgateConfig, WarpgateConfigStore,
    WarpgateError,
};
use warpgate_common_http::auth::{FullUserAuthorization, RequestAuthorization};
use warpgate_core::{Services, TargetAuthorization};
use warpgate_db_entities::Target::TargetKind;
use warpgate_rbi::{
    AdaptiveMediaConfig, AdaptiveMediaController, BoundedFrameQueue, CURSOR_EXECUTION_WORLD_NAME,
    CdpDriver, CdpDriverEvent, CdpTransport, ChannelCdpPeer, ChannelCdpTransport, FrameFormat,
    InputDispatchOutcome, KeyEventType, MouseButtonKind, NulDelimitedCdpTransport,
    RbiClientManager, RbiClientMessage, RbiError, RbiManagerConfig, RbiSandboxInstance,
    RbiSandboxLauncher, RbiServerMessage, RbiSession, RbiSessionTimers, ScreencastParams,
    SessionMetadata, SessionRevokeReason, TransferChannel, clamp_viewport,
    encode_server_ws_message, run_limit_timers, sanitize_css_cursor,
};
use warpgate_web_clients_common::{
    CloseReason, LiveSessionPhase, PostApprovalCheck, SessionPhase, Sheddable,
    register_provisional_web_client_session,
};

// ---------------------------------------------------------------------------
// Shared test helpers
// ---------------------------------------------------------------------------

fn allow_post_approval_check() -> PostApprovalCheck {
    Box::new(|| Box::pin(async { true }))
}

#[derive(Debug, Clone)]
struct CapturedAuditEvent {
    fields: HashMap<String, String>,
}

#[derive(Clone, Default)]
struct AuditCaptureLayer {
    events: Arc<StdMutex<Vec<CapturedAuditEvent>>>,
}

struct FieldCollector(HashMap<String, String>);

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

impl<S: tracing::Subscriber> Layer<S> for AuditCaptureLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() != "audit" {
            return;
        }
        let mut collector = FieldCollector(HashMap::new());
        event.record(&mut collector);
        self.events.lock().unwrap().push(CapturedAuditEvent {
            fields: collector.0,
        });
    }
}

fn test_metadata() -> SessionMetadata {
    SessionMetadata {
        session_id: TargetSessionId(Uuid::new_v4()),
        user_id: UserId(Uuid::new_v4()),
        target_id: TargetId(Uuid::new_v4()),
        target_name: "rbi-unit-target".to_owned(),
    }
}

async fn make_test_services() -> (tempfile::TempDir, Services) {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("warpgate.yaml");
    let db_path = dir.path().join("db.sqlite");
    let mut config = WarpgateConfig {
        store: WarpgateConfigStore::default(),
    };
    config.store.database_url = Secret::new(format!("sqlite://{}?mode=rwc", db_path.display()));
    let params = GlobalParams::new(config_path, false).unwrap();
    let services = Services::new(config, None, params).await.unwrap();
    (dir, services)
}

fn make_full_user(user_id: UserId, username: &str) -> FullUserAuthorization {
    RequestAuthorization::UserToken {
        user_id,
        username: username.to_owned(),
    }
    .as_full_user()
    .expect("UserToken must produce FullUserAuthorization")
}

fn make_rbi_target(name: &str, url: &str) -> Target {
    Target {
        id: TargetId(Uuid::new_v4()),
        name: name.to_owned(),
        description: String::new(),
        allow_roles: Vec::new(),
        options: TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
            url: url.to_owned(),
            allowed_origins: Vec::new(),
            allow_private_egress: false,
            tls: Tls::default(),
            transfer_policy: RemoteBrowserTransferPolicy::default(),
            session_limits: RemoteBrowserSessionLimits::default(),
            egress_auth: Default::default(),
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

fn make_rbi_auth(user_id: UserId, username: &str, target: Target) -> TargetAuthorization {
    TargetAuthorization::new_for_test(
        AuthStateUserInfo {
            id: user_id,
            username: username.to_owned(),
        },
        target,
        Protocol::RemoteBrowser,
        None,
    )
}

async fn make_test_rbi_session(
    services: &Services,
    user_id: UserId,
    max_frames: usize,
    max_bytes: usize,
) -> Arc<RbiSession> {
    let cancel = CancellationToken::new();
    let server_handle =
        register_provisional_web_client_session(services, Protocol::RemoteBrowser, None, &cancel)
            .await
            .unwrap();
    let id = server_handle.lock().await.user_session_id();
    Arc::new(RbiSession::new(
        id,
        user_id,
        "rbi-target".to_owned(),
        TargetKind::RemoteBrowser,
        server_handle,
        cancel,
        max_frames,
        max_bytes,
    ))
}

struct MockSandboxLauncher {
    peers: Mutex<Vec<(Uuid, ChannelCdpPeer)>>,
    teardown_count: Arc<std::sync::atomic::AtomicUsize>,
    auto_attach_page_sid: Option<String>,
}

impl MockSandboxLauncher {
    fn new(auto_attach_page_sid: Option<&str>) -> Self {
        Self {
            peers: Mutex::new(Vec::new()),
            teardown_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            auto_attach_page_sid: auto_attach_page_sid.map(str::to_owned),
        }
    }

    async fn take_peer(&self, session_id: Uuid) -> Option<ChannelCdpPeer> {
        let mut peers = self.peers.lock().await;
        let idx = peers.iter().position(|(id, _)| *id == session_id)?;
        Some(peers.remove(idx).1)
    }
}

#[async_trait]
impl RbiSandboxLauncher for MockSandboxLauncher {
    async fn launch(
        &self,
        session_id: Uuid,
        _options: &TargetRemoteBrowserOptions,
        _metadata: &SessionMetadata,
        _viewport: (u16, u16),
        _resolved_auth: warpgate_rbi::ResolvedEgressAuth,
    ) -> Result<RbiSandboxInstance, RbiError> {
        let (transport, peer) = ChannelCdpTransport::pair(64);
        if let Some(page_sid) = &self.auto_attach_page_sid {
            let attach_evt = json!({
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": page_sid,
                    "targetInfo": {
                        "targetId": "target-primary-1",
                        "type": "page",
                        "url": "about:blank"
                    }
                }
            })
            .to_string();
            let _ = peer.outbound_events.send(attach_evt).await;
        }
        self.peers.lock().await.push((session_id, peer));
        let teardowns = Arc::clone(&self.teardown_count);
        Ok(RbiSandboxInstance::new(transport, move || {
            Box::pin(async move {
                teardowns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
        }))
    }
}

async fn recv_cdp_cmd(peer: &mut ChannelCdpPeer) -> Value {
    let raw = tokio::time::timeout(Duration::from_secs(2), peer.inbound_commands.recv())
        .await
        .expect("timed out waiting for CDP command")
        .expect("CDP command channel closed unexpectedly");
    serde_json::from_str(&raw).expect("valid CDP JSON command")
}

// ---------------------------------------------------------------------------
// 1. RbiClientMessage strict deserialization & Runtime.evaluate rejection
// ---------------------------------------------------------------------------

#[test]
fn client_message_rejects_runtime_evaluate_and_unknown_fields() {
    // Raw CDP Runtime.evaluate JSON-RPC payload must be rejected.
    assert!(
        RbiClientMessage::parse(
            r#"{"id":1,"method":"Runtime.evaluate","params":{"expression":"alert(document.cookie)"}}"#
        )
        .is_err()
    );

    // Tagged variant spoofing Runtime.evaluate must be rejected.
    assert!(RbiClientMessage::parse(r#"{"type":"Runtime.evaluate","expression":"1+1"}"#).is_err());
    assert!(RbiClientMessage::parse(r#"{"type":"runtime_evaluate","expression":"1+1"}"#).is_err());

    // Unknown fields on valid variants must be rejected (`deny_unknown_fields`).
    assert!(
        RbiClientMessage::parse(r#"{"type":"mouse_move","x":10,"y":20,"extra":"nope"}"#).is_err()
    );
    assert!(
        RbiClientMessage::parse(
            r#"{"type":"key","event_type":"key_down","key":"a","method":"Runtime.evaluate"}"#
        )
        .is_err()
    );
    assert!(RbiClientMessage::parse(r#"{"type":"ping","ts":123,"injected":true}"#).is_err());
    assert!(
        RbiClientMessage::parse(r#"{"type":"resize","width":1280,"height":720,"scale":2}"#)
            .is_err()
    );

    // Valid typed inputs parse cleanly and classify user activity accurately.
    let mv = RbiClientMessage::parse(r#"{"type":"mouse_move","x":12.5,"y":34.0}"#).unwrap();
    assert!(mv.is_user_activity());

    let btn = RbiClientMessage::parse(
        r#"{"type":"mouse_button","x":10,"y":20,"button":"left","pressed":true}"#,
    )
    .unwrap();
    assert!(btn.is_user_activity());

    let wheel =
        RbiClientMessage::parse(r#"{"type":"wheel","x":10,"y":20,"delta_x":0,"delta_y":120}"#)
            .unwrap();
    assert!(wheel.is_user_activity());

    let key = RbiClientMessage::parse(
        r#"{"type":"key","event_type":"key_down","key":"a","code":"KeyA","text":"a"}"#,
    )
    .unwrap();
    assert!(key.is_user_activity());

    let resize = RbiClientMessage::parse(r#"{"type":"resize","width":1280,"height":720}"#).unwrap();
    assert!(resize.is_user_activity());

    let ping = RbiClientMessage::parse(r#"{"type":"ping","ts":999}"#).unwrap();
    assert!(
        !ping.is_user_activity(),
        "Ping keepalives must NOT count as user activity"
    );
}

// ---------------------------------------------------------------------------
// 2. Sheddable & bounded drop-oldest frame queue (count + byte limits, zero drift)
// ---------------------------------------------------------------------------

#[test]
fn sheddable_marks_only_frame_droppable() {
    let phase = RbiServerMessage::Phase(SessionPhase::Connected);
    let resize_ack = RbiServerMessage::ResizeAck {
        width: 1280,
        height: 720,
        stream_width: 1280,
        stream_height: 720,
        effective_dpr: 1.0,
    };
    let transfer_blocked = RbiServerMessage::TransferBlocked {
        channel: TransferChannel::Download,
    };
    let err = RbiServerMessage::Error {
        message: "timeout".to_owned(),
    };
    let frame = RbiServerMessage::frame("abcdef".to_owned(), 1280, 720, 1);

    assert!(!phase.is_droppable());
    assert_eq!(phase.droppable_bytes(), 0);
    assert!(!resize_ack.is_droppable());
    assert_eq!(resize_ack.droppable_bytes(), 0);
    assert!(!transfer_blocked.is_droppable());
    assert_eq!(transfer_blocked.droppable_bytes(), 0);
    assert!(!err.is_droppable());
    assert_eq!(err.droppable_bytes(), 0);

    assert!(frame.is_droppable());
    assert_eq!(frame.droppable_bytes(), 6);
}

#[test]
fn bounded_frame_queue_evicts_oldest_on_count_and_byte_limits_preserving_control() {
    let mut queue = BoundedFrameQueue::new(3, 100);

    // Interleave structural messages and frames.
    assert!(
        queue
            .push(RbiServerMessage::Phase(SessionPhase::Connected))
            .accepted
    );
    assert_eq!(
        queue
            .push(RbiServerMessage::frame("a".repeat(30), 800, 600, 1))
            .dropped_frames,
        0
    );
    assert_eq!(
        queue
            .push(RbiServerMessage::ResizeAck {
                width: 800,
                height: 600,
                stream_width: 800,
                stream_height: 600,
                effective_dpr: 1.0,
            })
            .dropped_frames,
        0
    );
    assert_eq!(
        queue
            .push(RbiServerMessage::frame("b".repeat(30), 800, 600, 2))
            .dropped_frames,
        0
    );
    assert_eq!(
        queue
            .push(RbiServerMessage::frame("c".repeat(30), 800, 600, 3))
            .dropped_frames,
        0
    );
    assert_eq!(queue.queued_frames(), 3);
    assert_eq!(queue.queued_frame_bytes(), 90);

    // 4th frame hits BOTH count cap (3) and byte cap (120 > 100): evicts oldest (seq=1).
    let out4 = queue.push(RbiServerMessage::frame("d".repeat(30), 800, 600, 4));
    assert!(out4.accepted);
    assert_eq!(out4.dropped_frames, 1);
    assert_eq!(queue.queued_frames(), 3);
    assert_eq!(queue.queued_frame_bytes(), 90);

    // Pushing a 75-byte frame must evict TWO oldest frames (seq=2 and seq=3) to fit 30+75 > 100 -> 75 <= 100!
    // Wait: seq=2 (30B), seq=3 (30B), seq=4 (30B). Adding 75B needs >=65B freed -> evict seq=2 (60+75=135>100),
    // evict seq=3 (30+75=105>100), evict seq=4 (0+75=75<=100)! All 3 old frames evicted, newest retained.
    let out5 = queue.push(RbiServerMessage::frame("e".repeat(75), 800, 600, 5));
    assert!(out5.accepted);
    assert_eq!(out5.dropped_frames, 3);
    assert_eq!(queue.queued_frames(), 1);
    assert_eq!(queue.queued_frame_bytes(), 75);

    // Single oversized frame (> 100B) is shed immediately without evicting seq=5.
    let oversized = queue.push(RbiServerMessage::frame("x".repeat(101), 800, 600, 6));
    assert!(!oversized.accepted);
    assert_eq!(oversized.dropped_frames, 1);
    assert_eq!(queue.queued_frames(), 1);
    assert_eq!(queue.queued_frame_bytes(), 75);

    let drained = queue.drain_all();
    assert_eq!(queue.queued_frames(), 0);
    assert_eq!(queue.queued_frame_bytes(), 0);
    assert_eq!(drained.len(), 3);
    assert!(matches!(
        drained[0],
        RbiServerMessage::Phase(SessionPhase::Connected)
    ));
    assert!(matches!(
        drained[1],
        RbiServerMessage::ResizeAck {
            width: 800,
            height: 600,
            stream_width: 800,
            stream_height: 600,
            ..
        }
    ));
    assert!(matches!(drained[2], RbiServerMessage::Frame { seq: 5, .. }));
}

#[tokio::test]
async fn rbi_session_outbox_drops_oldest_on_count_and_byte_caps_without_drift_across_disconnect() {
    let (_dir, services) = make_test_services().await;
    // Cap at 4 frames and 100 bytes total.
    let session = make_test_rbi_session(&services, UserId(Uuid::new_v4()), 4, 100).await;

    // 1. Test true drop-oldest on byte budget (NOT drop-newest!).
    session.set_phase(LiveSessionPhase::Connected).await;
    assert_eq!(
        session
            .push_frame(RbiServerMessage::frame("a".repeat(40), 800, 600, 1))
            .await,
        0
    );
    assert_eq!(
        session
            .push_frame(RbiServerMessage::frame("b".repeat(40), 800, 600, 2))
            .await,
        0
    );
    session
        .push(RbiServerMessage::TransferBlocked {
            channel: TransferChannel::Clipboard,
        })
        .await;
    // Pushing 50B when 80B are queued (80 + 50 = 130 > 100) MUST evict oldest frame seq=1 (40B),
    // retaining seq=2 (40B) + seq=3 (50B) = 90B!
    assert_eq!(
        session
            .push_frame(RbiServerMessage::frame("c".repeat(50), 800, 600, 3))
            .await,
        1
    );

    let stats = session.outbox_stats().await;
    assert_eq!(stats.queued_droppable, 2);
    assert_eq!(stats.queued_droppable_bytes, 90);
    assert_eq!(stats.dropped_droppable, 1);
    assert_eq!(session.dropped_frames(), 1);

    // Oversized single frame (120B > 100B) is rejected without touching queued frames.
    assert_eq!(
        session
            .push_frame(RbiServerMessage::frame("z".repeat(120), 800, 600, 4))
            .await,
        1
    );
    let stats = session.outbox_stats().await;
    assert_eq!(stats.queued_droppable, 2);
    assert_eq!(stats.queued_droppable_bytes, 90);
    assert_eq!(stats.dropped_droppable, 2);

    // 2. Simulate drain + mid-batch WebSocket write error (client disconnects mid-drain).
    // Accounting MUST reset atomically on drain_buffer() with ZERO drift!
    let batch = session.drain_buffer().await;
    let stats_after_drain = session.outbox_stats().await;
    assert_eq!(stats_after_drain.queued_droppable, 0);
    assert_eq!(stats_after_drain.queued_droppable_bytes, 0);

    // Verify FIFO order & retained frames: Phase(Connected), Frame(seq=2), TransferBlocked, Frame(seq=3).
    assert_eq!(batch.len(), 4);
    assert!(matches!(
        batch[0],
        RbiServerMessage::Phase(SessionPhase::Connected)
    ));
    assert!(matches!(batch[1], RbiServerMessage::Frame { seq: 2, .. }));
    assert!(matches!(
        batch[2],
        RbiServerMessage::TransferBlocked {
            channel: TransferChannel::Clipboard
        }
    ));
    assert!(matches!(batch[3], RbiServerMessage::Frame { seq: 3, .. }));

    // 3. Simulate frames arriving while disconnected (hitting count cap of 4 with 10B frames).
    for seq in 10..=15 {
        let _ = session
            .push_frame(RbiServerMessage::frame("x".repeat(10), 800, 600, seq))
            .await;
    }
    let stats_disconnected = session.outbox_stats().await;
    assert_eq!(stats_disconnected.queued_droppable, 4);
    assert_eq!(stats_disconnected.queued_droppable_bytes, 40);

    // Client reconnects: replay_phase + drain_buffer works with no livelock and latest 4 frames (12..=15).
    session.replay_phase().await;
    let reconnected_batch = session.drain_buffer().await;
    let seqs: Vec<u64> = reconnected_batch
        .iter()
        .filter_map(|m| match m {
            RbiServerMessage::Frame { seq, .. } => Some(*seq),
            _ => None,
        })
        .collect();
    assert_eq!(seqs, vec![12, 13, 14, 15]);
    assert!(
        reconnected_batch
            .iter()
            .any(|m| matches!(m, RbiServerMessage::Phase(SessionPhase::Connected)))
    );

    // After reconnect drain, pushing a full 100B frame succeeds with 0 drops (proving zero byte drift).
    assert_eq!(
        session
            .push_frame(RbiServerMessage::frame("y".repeat(100), 800, 600, 20))
            .await,
        0
    );
    let final_stats = session.outbox_stats().await;
    assert_eq!(final_stats.queued_droppable, 1);
    assert_eq!(final_stats.queued_droppable_bytes, 100);
}

#[test]
fn adaptive_media_controller_degrades_on_drops_and_recovers_on_healthy_streak() {
    let mut ctrl = AdaptiveMediaController::new(
        AdaptiveMediaConfig {
            format: FrameFormat::Jpeg,
            initial_quality: 50,
            min_quality: 35,
            max_quality: 60,
            quality_step_down: 15,
            quality_step_up: 10,
            max_every_nth_frame: 3,
            healthy_frames_before_upgrade: 2,
        },
        1280,
        720,
    );

    // Drop 1: quality steps down 50 -> 35.
    let p1 = ctrl.on_frame_delivery(1).expect("quality should step down");
    assert_eq!(p1.quality, 35);
    assert_eq!(p1.every_nth_frame, 1);

    // Drop 2: at min quality, every_nth_frame increases 1 -> 2.
    let p2 = ctrl.on_frame_delivery(2).expect("skip factor should rise");
    assert_eq!(p2.quality, 35);
    assert_eq!(p2.every_nth_frame, 2);

    // Healthy streak of 2 restores every_nth_frame 2 -> 1 first.
    assert!(ctrl.on_frame_delivery(0).is_none());
    let p3 = ctrl
        .on_frame_delivery(0)
        .expect("skip factor should recover");
    assert_eq!(p3.every_nth_frame, 1);
    assert_eq!(p3.quality, 35);

    // Another healthy streak of 2 raises quality 35 -> 45.
    assert!(ctrl.on_frame_delivery(0).is_none());
    let p4 = ctrl.on_frame_delivery(0).expect("quality should recover");
    assert_eq!(p4.quality, 45);
}

// ---------------------------------------------------------------------------
// 3. clamp_viewport enforces [320x240, viewport_max]
// ---------------------------------------------------------------------------

#[test]
fn clamp_viewport_enforces_lower_and_upper_bounds() {
    let default_limits = RemoteBrowserSessionLimits {
        max_duration_seconds: None,
        idle_timeout_seconds: None,
        viewport_max: None,
    };
    // Lower bound [320, 240]
    assert_eq!(clamp_viewport(0, 0, &default_limits), (320, 240));
    assert_eq!(clamp_viewport(120, 90, &default_limits), (320, 240));
    // Default upper bound [1920, 1080]
    assert_eq!(clamp_viewport(3840, 2160, &default_limits), (1920, 1080));
    // In-range passthrough
    assert_eq!(clamp_viewport(1280, 720, &default_limits), (1280, 720));

    let custom_limits = RemoteBrowserSessionLimits {
        max_duration_seconds: None,
        idle_timeout_seconds: None,
        viewport_max: Some(RemoteBrowserViewport {
            width: 1600,
            height: 900,
        }),
    };
    assert_eq!(clamp_viewport(2560, 1440, &custom_limits), (1600, 900));
    assert_eq!(clamp_viewport(640, 480, &custom_limits), (640, 480));
    assert_eq!(clamp_viewport(100, 1000, &custom_limits), (320, 900));

    // Degenerate viewport_max below minimum still respects [320, 240] without panicking.
    let tiny_limits = RemoteBrowserSessionLimits {
        max_duration_seconds: None,
        idle_timeout_seconds: None,
        viewport_max: Some(RemoteBrowserViewport {
            width: 100,
            height: 100,
        }),
    };
    assert_eq!(clamp_viewport(800, 600, &tiny_limits), (320, 240));
}

// ---------------------------------------------------------------------------
// 4. CDP driver policies, Page sessionId targeting, shortcuts, errors, audit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cdp_driver_policies_page_session_targeting_shortcuts_errors_and_audit() {
    let (transport, mut peer) = ChannelCdpTransport::pair(64);
    let driver = CdpDriver::new(transport);
    let meta = test_metadata();
    let policy = RemoteBrowserTransferPolicy {
        clipboard: RemoteBrowserClipboardMode::Disabled,
        upload: false,
        download: false,
        print: false,
        ..Default::default()
    };
    let limits = RemoteBrowserSessionLimits::default();

    // 1. apply_initial_policies sends browser-scoped commands without sessionId.
    driver.apply_initial_policies(&policy).await.unwrap();

    let cmd1 = recv_cdp_cmd(&mut peer).await;
    assert_eq!(cmd1["method"], "Target.setAutoAttach");
    assert_eq!(cmd1["params"]["autoAttach"], true);
    assert_eq!(cmd1["params"]["flatten"], true);
    assert!(cmd1.get("sessionId").is_none());

    let cmd2 = recv_cdp_cmd(&mut peer).await;
    assert_eq!(cmd2["method"], "Browser.setDownloadBehavior");
    assert_eq!(cmd2["params"]["behavior"], "deny");
    assert_eq!(cmd2["params"]["eventsEnabled"], true);
    assert!(cmd2.get("sessionId").is_none());

    let cmd3 = recv_cdp_cmd(&mut peer).await;
    assert_eq!(cmd3["method"], "Browser.setPermission");
    assert_eq!(cmd3["params"]["permission"]["name"], "clipboard-read-write");
    assert_eq!(cmd3["params"]["setting"], "denied");
    assert!(cmd3.get("sessionId").is_none());

    let cmd4 = recv_cdp_cmd(&mut peer).await;
    assert_eq!(cmd4["method"], "Browser.setPermission");
    assert_eq!(
        cmd4["params"]["permission"]["name"],
        "clipboard-sanitized-write"
    );
    assert_eq!(cmd4["params"]["setting"], "denied");
    assert!(cmd4.get("sessionId").is_none());

    // 2. Receive CDP error response + Target.attachedToTarget for primary page.
    let mut media = AdaptiveMediaController::new(AdaptiveMediaConfig::default(), 1280, 720);
    // Inject a CDP error response before the real Target.attachedToTarget event; driver must log
    // and continue cleanly.
    peer.outbound_events
        .send(
            json!({
                "id": cmd1["id"],
                "error": { "code": -32601, "message": "Simulated benign CDP error" }
            })
            .to_string(),
        )
        .await
        .unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": "page-session-1",
                    "targetInfo": { "targetId": "t-1", "type": "page", "url": "about:blank" }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

    let evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .expect("expected ChildTargetAttached");
    assert_eq!(
        evt,
        CdpDriverEvent::ChildTargetAttached {
            session_id: "page-session-1".to_owned(),
            is_primary_page: true,
        }
    );
    assert_eq!(
        driver.primary_page_session_id().await.as_deref(),
        Some("page-session-1")
    );

    // Child target attachment immediately enables Page domain, upload interception, and cursor binding on page-session-1.
    let page_enable = recv_cdp_cmd(&mut peer).await;
    assert_eq!(page_enable["method"], "Page.enable");
    assert_eq!(page_enable["sessionId"], "page-session-1");

    let file_chooser_hook = recv_cdp_cmd(&mut peer).await;
    assert_eq!(
        file_chooser_hook["method"],
        "Page.setInterceptFileChooserDialog"
    );
    assert_eq!(file_chooser_hook["params"]["enabled"], true);
    assert_eq!(file_chooser_hook["sessionId"], "page-session-1");

    let runtime_enable = recv_cdp_cmd(&mut peer).await;
    assert_eq!(runtime_enable["method"], "Runtime.enable");
    assert_eq!(runtime_enable["sessionId"], "page-session-1");

    let cursor_binding = recv_cdp_cmd(&mut peer).await;
    assert_eq!(cursor_binding["method"], "Runtime.addBinding");
    assert_eq!(cursor_binding["params"]["name"], "__warpgateCursor");
    assert_eq!(
        cursor_binding["params"]["executionContextName"],
        CURSOR_EXECUTION_WORLD_NAME
    );
    assert_eq!(cursor_binding["sessionId"], "page-session-1");

    let cursor_script = recv_cdp_cmd(&mut peer).await;
    assert_eq!(
        cursor_script["method"],
        "Page.addScriptToEvaluateOnNewDocument"
    );
    assert!(
        cursor_script["params"]["source"]
            .as_str()
            .unwrap()
            .contains("__warpgateCursor")
    );
    assert_eq!(
        cursor_script["params"]["worldName"],
        CURSOR_EXECUTION_WORLD_NAME
    );
    assert_eq!(cursor_script["sessionId"], "page-session-1");

    // 3. A secondary iframe target attaches: must NOT hijack primary_page_session_id,
    //    but MUST still receive Page.enable + Page.setInterceptFileChooserDialog + cursor hooks.
    peer.outbound_events
        .send(
            json!({
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": "iframe-session-2",
                    "targetInfo": { "targetId": "t-2", "type": "iframe", "url": "https://idp.example" }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let iframe_evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        iframe_evt,
        CdpDriverEvent::ChildTargetAttached {
            session_id: "iframe-session-2".to_owned(),
            is_primary_page: false,
        }
    );
    assert_eq!(
        driver.primary_page_session_id().await.as_deref(),
        Some("page-session-1")
    );
    for _ in 0..5 {
        assert_eq!(
            recv_cdp_cmd(&mut peer).await["sessionId"],
            "iframe-session-2"
        );
    }

    // 4. All Page.*, Emulation.*, and Input.* commands target `page-session-1`!
    driver.set_viewport(1280, 720).await.unwrap();
    let vp_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(vp_cmd["method"], "Emulation.setDeviceMetricsOverride");
    assert_eq!(vp_cmd["sessionId"], "page-session-1");

    driver.navigate("https://app.internal").await.unwrap();
    let nav_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(nav_cmd["method"], "Page.navigate");
    assert_eq!(nav_cmd["sessionId"], "page-session-1");

    driver
        .start_screencast(ScreencastParams {
            format: FrameFormat::Jpeg,
            quality: 75,
            max_width: 1280,
            max_height: 720,
            every_nth_frame: 1,
        })
        .await
        .unwrap();
    let sc_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(sc_cmd["method"], "Page.startScreencast");
    assert_eq!(sc_cmd["sessionId"], "page-session-1");

    let mouse_out = driver
        .dispatch_input(
            &RbiClientMessage::MouseMove {
                x: 100.0,
                y: 200.0,
                modifiers: 0,
            },
            &policy,
            &limits,
            &meta,
        )
        .await
        .unwrap();
    assert_eq!(mouse_out, InputDispatchOutcome::Dispatched);
    let mouse_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(mouse_cmd["method"], "Input.dispatchMouseEvent");
    assert_eq!(mouse_cmd["sessionId"], "page-session-1");

    let key_out = driver
        .dispatch_input(
            &RbiClientMessage::Key {
                event_type: KeyEventType::KeyDown,
                key: "a".to_owned(),
                code: "KeyA".to_owned(),
                text: Some("a".to_owned()),
                windows_virtual_key_code: Some(65),
                modifiers: 0,
            },
            &policy,
            &limits,
            &meta,
        )
        .await
        .unwrap();
    assert_eq!(key_out, InputDispatchOutcome::Dispatched);
    let key_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(key_cmd["method"], "Input.dispatchKeyEvent");
    assert_eq!(key_cmd["sessionId"], "page-session-1");

    // 5. Blocked clipboard & print shortcuts (including Shift+Insert and Ctrl+Insert)
    //    must NOT dispatch to CDP and must emit secret-free `rbi_transfer_blocked`.
    let audit_layer = AuditCaptureLayer::default();
    let audit_events = Arc::clone(&audit_layer.events);
    let subscriber = tracing_subscriber::registry().with(audit_layer);
    let _guard = tracing::subscriber::set_default(subscriber);

    // Ctrl+C (copy), Ctrl+V (paste), Ctrl+Insert (copy), Shift+Insert (paste), Ctrl+P (print)
    let blocked_cases = [
        ("c", 2u8, TransferChannel::Clipboard),      // Ctrl+C
        ("v", 2u8, TransferChannel::Clipboard),      // Ctrl+V
        ("Insert", 2u8, TransferChannel::Clipboard), // Ctrl+Insert
        ("Insert", 8u8, TransferChannel::Clipboard), // Shift+Insert
        ("p", 2u8, TransferChannel::Print),          // Ctrl+P
        ("p", 4u8, TransferChannel::Print),          // Meta+P
    ];
    for (key, modifiers, expected_channel) in blocked_cases {
        let out = driver
            .dispatch_input(
                &RbiClientMessage::Key {
                    event_type: KeyEventType::KeyDown,
                    key: key.to_owned(),
                    code: key.to_owned(),
                    text: Some("TOP_SECRET_CLIPBOARD_TEXT".to_owned()),
                    windows_virtual_key_code: None,
                    modifiers,
                },
                &policy,
                &limits,
                &meta,
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            InputDispatchOutcome::TransferBlocked(expected_channel),
            "expected key={key} modifiers={modifiers} to be blocked"
        );
    }

    // No CDP command should have been sent for any of the blocked shortcuts.
    assert!(
        peer.inbound_commands.try_recv().is_err(),
        "blocked shortcuts must never be forwarded to Chromium"
    );

    // 6. File chooser opened & download initiated emit TransferBlocked + secret-free audit events
    //    (and download sends Browser.cancelDownload).
    peer.outbound_events
        .send(
            json!({
                "method": "Page.fileChooserOpened",
                "sessionId": "page-session-1",
                "params": { "frameId": "f1", "mode": "selectSingle" }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let upload_evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        upload_evt,
        CdpDriverEvent::TransferBlocked(TransferChannel::Upload)
    );

    peer.outbound_events
        .send(
            json!({
                "method": "Browser.downloadWillBegin",
                "params": {
                    "guid": "dl-secret-123",
                    "url": "https://secret.internal/export?token=SUPER_SECRET_TOKEN",
                    "suggestedFilename": "payroll-confidential.csv"
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let dl_evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        dl_evt,
        CdpDriverEvent::TransferBlocked(TransferChannel::Download)
    );
    let cancel_dl = recv_cdp_cmd(&mut peer).await;
    assert_eq!(cancel_dl["method"], "Browser.cancelDownload");
    assert_eq!(cancel_dl["params"]["guid"], "dl-secret-123");

    // Verify captured `rbi_transfer_blocked` audit events are structured and strictly secret-free!
    let captured = audit_events.lock().unwrap().clone();
    assert_eq!(captured.len(), 8);
    for ev in &captured {
        assert_eq!(
            ev.fields.get("event").map(String::as_str),
            Some("rbi_transfer_blocked")
        );
        assert!(ev.fields.contains_key("channel"));
        assert!(ev.fields.contains_key("reason"));
        assert!(ev.fields.contains_key("session_id"));
        assert!(ev.fields.contains_key("user_id"));
        assert!(ev.fields.contains_key("target_id"));
        let serialized = format!("{:?}", ev.fields);
        assert!(!serialized.contains("TOP_SECRET_CLIPBOARD_TEXT"));
        assert!(!serialized.contains("SUPER_SECRET_TOKEN"));
        assert!(!serialized.contains("payroll-confidential.csv"));
    }

    // 7. Page.screencastFrame yields Frame event and acknowledges on page-session-1.
    peer.outbound_events
        .send(
            json!({
                "method": "Page.screencastFrame",
                "sessionId": "page-session-1",
                "params": {
                    "data": "ZmFrZS1qcGVn",
                    "sessionId": 42,
                    "metadata": { "deviceWidth": 1280, "deviceHeight": 720 }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let frame_evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        frame_evt,
        CdpDriverEvent::Frame(RbiServerMessage::Frame {
            width: 1280,
            height: 720,
            seq: 1,
            ..
        })
    ));
    let ack_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(ack_cmd["method"], "Page.screencastFrameAck");
    assert_eq!(ack_cmd["params"]["sessionId"], 42);
    assert_eq!(ack_cmd["sessionId"], "page-session-1");

    // 8. Directional clipboard policy check for Ctrl+Insert vs Shift+Insert.
    let copy_only = RemoteBrowserTransferPolicy {
        clipboard: RemoteBrowserClipboardMode::CopyOnly,
        upload: true,
        download: true,
        print: true,
        ..Default::default()
    };
    assert_eq!(
        driver
            .dispatch_input(
                &RbiClientMessage::Key {
                    event_type: KeyEventType::KeyDown,
                    key: "Insert".to_owned(),
                    code: "Insert".to_owned(),
                    text: None,
                    windows_virtual_key_code: None,
                    modifiers: 2, // Ctrl+Insert (copy) allowed in CopyOnly
                },
                &copy_only,
                &limits,
                &meta,
            )
            .await
            .unwrap(),
        InputDispatchOutcome::Dispatched
    );
    let _ = recv_cdp_cmd(&mut peer).await;
    assert_eq!(
        driver
            .dispatch_input(
                &RbiClientMessage::Key {
                    event_type: KeyEventType::KeyDown,
                    key: "Insert".to_owned(),
                    code: "Insert".to_owned(),
                    text: None,
                    windows_virtual_key_code: None,
                    modifiers: 8, // Shift+Insert (paste) blocked in CopyOnly
                },
                &copy_only,
                &limits,
                &meta,
            )
            .await
            .unwrap(),
        InputDispatchOutcome::TransferBlocked(TransferChannel::Clipboard)
    );
}

#[tokio::test]
async fn nul_delimited_cdp_transport_round_trip_and_limits() {
    let (a, b) = tokio::io::duplex(4096);
    let tx_side = NulDelimitedCdpTransport::from_stream(a).with_max_frame_bytes(64);
    let rx_side = NulDelimitedCdpTransport::from_stream(b).with_max_frame_bytes(64);

    // Rejects embedded NUL byte and oversized outbound frames.
    assert!(tx_side.send("bad\0frame".to_owned()).await.is_err());
    assert!(tx_side.send("x".repeat(65)).await.is_err());

    tx_side
        .send(r#"{"id":1,"method":"Page.enable"}"#.to_owned())
        .await
        .unwrap();
    let received = rx_side.recv().await.unwrap().unwrap();
    assert_eq!(received, r#"{"id":1,"method":"Page.enable"}"#);

    tx_side.close().await.unwrap();
    assert_eq!(rx_side.recv().await.unwrap(), None);
}

#[tokio::test]
async fn nul_delimited_cdp_transport_recv_is_cancel_safe_across_select() {
    use tokio::io::AsyncWriteExt;

    let (mut writer, reader) = tokio::io::duplex(64 * 1024);
    let rx_side = NulDelimitedCdpTransport::from_stream(reader);

    // Construct a realistic multi-chunk CDP screencast frame (> 8 KiB BufReader capacity).
    let payload = "A".repeat(16 * 1024);
    let frame = json!({
        "method": "Page.screencastFrame",
        "sessionId": "page-session-1",
        "params": {
            "data": payload,
            "sessionId": 7,
            "metadata": { "deviceWidth": 1280, "deviceHeight": 720 }
        }
    })
    .to_string();
    let bytes = frame.as_bytes();
    let (chunk1, rest) = bytes.split_at(bytes.len() / 3);
    let (chunk2, chunk3) = rest.split_at(rest.len() / 2);

    // 1. Write the first chunk without a NUL terminator, poll recv() inside tokio::select!
    //    so it consumes chunk1 into its pending buffer and awaits more data, then cancel it.
    writer.write_all(chunk1).await.unwrap();
    writer.flush().await.unwrap();

    tokio::select! {
        biased;
        res = rx_side.recv() => {
            panic!("recv() must not finish before NUL terminator; got {res:?}");
        }
        () = tokio::task::yield_now() => {}
    }

    // 2. Write the second chunk and cancel recv() a second time mid-frame.
    writer.write_all(chunk2).await.unwrap();
    writer.flush().await.unwrap();

    tokio::select! {
        biased;
        res = rx_side.recv() => {
            panic!("recv() must not finish before NUL terminator; got {res:?}");
        }
        () = tokio::task::yield_now() => {}
    }

    // 3. Write the final chunk + NUL delimiter, plus a follow-up frame to verify clean framing.
    let followup = r#"{"id":2,"result":{}}"#;
    writer.write_all(chunk3).await.unwrap();
    writer.write_all(&[0u8]).await.unwrap();
    writer.write_all(followup.as_bytes()).await.unwrap();
    writer.write_all(&[0u8]).await.unwrap();
    writer.flush().await.unwrap();

    // 4. Subsequent recv() calls must return the intact multi-chunk frame and follow-up frame.
    let received = rx_side.recv().await.unwrap().expect("expected full frame");
    assert_eq!(received, frame);

    let received_followup = rx_side
        .recv()
        .await
        .unwrap()
        .expect("expected follow-up frame");
    assert_eq!(received_followup, followup);
}

// ---------------------------------------------------------------------------
// 5. max_duration & idle_timeout timers (with Ping excluded from activity)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn max_duration_cancels_session_promptly_even_with_active_input() {
    let (_dir, services) = make_test_services().await;
    let session = make_test_rbi_session(&services, UserId(Uuid::new_v4()), 4, 4096).await;
    let (input_tx, _input_rx) = mpsc::channel(16);
    session.bind_input(input_tx);

    let timer_session = Arc::clone(&session);
    let timer_handle = tokio::spawn(run_limit_timers(
        timer_session,
        RbiSessionTimers {
            max_duration: Some(Duration::from_millis(120)),
            idle_timeout: Some(Duration::from_secs(30)),
        },
    ));

    // Keep sending real user activity; max_duration must STILL fire promptly.
    let started = Instant::now();
    let cancel = session.cancellation().clone();
    while !cancel.is_cancelled() && started.elapsed() < Duration::from_secs(2) {
        session.send_input(RbiClientMessage::MouseMove {
            x: 1.0,
            y: 2.0,
            modifiers: 0,
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    timer_handle.await.unwrap();
    assert!(session.cancellation().is_cancelled());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "max_duration should cancel session promptly"
    );
    assert_eq!(
        session.revoke_reason().await,
        Some(SessionRevokeReason::MaxDurationExceeded)
    );
    let drained = session.drain_buffer().await;
    assert!(
        drained
            .iter()
            .any(|m| matches!(m, RbiServerMessage::Error { .. })),
        "expiry should push an informative Error message"
    );
}

#[tokio::test]
async fn idle_timeout_ignores_ping_and_resets_on_real_user_activity() {
    let (_dir, services) = make_test_services().await;

    // Part A: Ping does NOT reset idle_timeout.
    let ping_session = make_test_rbi_session(&services, UserId(Uuid::new_v4()), 4, 4096).await;
    let (input_tx, _input_rx) = mpsc::channel(16);
    ping_session.bind_input(input_tx);

    let timer_handle = tokio::spawn(run_limit_timers(
        Arc::clone(&ping_session),
        RbiSessionTimers {
            max_duration: Some(Duration::from_secs(30)),
            idle_timeout: Some(Duration::from_millis(120)),
        },
    ));

    let started = Instant::now();
    while !ping_session.cancellation().is_cancelled() && started.elapsed() < Duration::from_secs(2)
    {
        ping_session.send_input(RbiClientMessage::Ping { ts: Some(1) });
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    timer_handle.await.unwrap();

    assert!(ping_session.cancellation().is_cancelled());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "idle_timeout must fire promptly when only Ping arrives"
    );
    assert_eq!(
        ping_session.revoke_reason().await,
        Some(SessionRevokeReason::IdleTimeoutExceeded)
    );

    // Part B: Real user activity resets idle_timeout; stopping activity allows it to fire.
    let active_session = make_test_rbi_session(&services, UserId(Uuid::new_v4()), 4, 4096).await;
    let (input_tx2, _input_rx2) = mpsc::channel(16);
    active_session.bind_input(input_tx2);

    let timer_handle2 = tokio::spawn(run_limit_timers(
        Arc::clone(&active_session),
        RbiSessionTimers {
            max_duration: None,
            idle_timeout: Some(Duration::from_millis(120)),
        },
    ));

    // Send mouse clicks every 40ms for 200ms (> 120ms idle_timeout): session must stay alive.
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        active_session.send_input(RbiClientMessage::MouseButton {
            x: 5.0,
            y: 5.0,
            button: MouseButtonKind::Left,
            pressed: true,
            click_count: 1,
            modifiers: 0,
        });
    }
    assert!(
        !active_session.cancellation().is_cancelled(),
        "real user activity must keep idle_timeout from firing"
    );

    // Now stop sending activity and verify idle_timeout cancels promptly.
    tokio::time::timeout(
        Duration::from_secs(1),
        active_session.cancellation().cancelled(),
    )
    .await
    .expect("idle_timeout should fire after user activity stops");
    timer_handle2.await.unwrap();
    assert_eq!(
        active_session.revoke_reason().await,
        Some(SessionRevokeReason::IdleTimeoutExceeded)
    );
}

// ---------------------------------------------------------------------------
// 6. RbiClientManager admission, cross-user denial, capacity limits, grace vs revoke
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rbi_client_manager_enforces_admission_cross_user_denial_and_capacity_limits() {
    let (_dir, services) = make_test_services().await;
    let launcher = Arc::new(MockSandboxLauncher::new(Some("page-main-1")));
    let config = RbiManagerConfig {
        max_sessions_per_user: 1,
        max_total_sessions: 2,
        ..RbiManagerConfig::default()
    };
    let manager = RbiClientManager::with_launcher(config, launcher.clone());

    let alice_id = UserId(Uuid::new_v4());
    let bob_id = UserId(Uuid::new_v4());
    let charlie_id = UserId(Uuid::new_v4());
    let alice_auth_user = make_full_user(alice_id, "alice");
    let bob_auth_user = make_full_user(bob_id, "bob");

    let target = make_rbi_target("corp-app", "https://corp.internal/app");

    // 1. Alice creates a session -> admitted and sandbox launched.
    let alice_sid = manager
        .create_session(
            &services,
            make_rbi_auth(alice_id, "alice", target.clone()),
            None,
            None,
            Some((1280, 720)),
            allow_post_approval_check(),
        )
        .await
        .unwrap();

    // Wait for sandbox launch and verify Page.* / Emulation.* commands target "page-main-1".
    let mut peer = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = launcher.take_peer(alice_sid.0).await {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sandbox launcher should be invoked after admission");

    let mut seen_methods: Vec<(String, Option<String>)> = Vec::new();
    for _ in 0..12 {
        let cmd = recv_cdp_cmd(&mut peer).await;
        seen_methods.push((
            cmd["method"].as_str().unwrap().to_owned(),
            cmd.get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_owned),
        ));
    }
    // Browser-level policies have sessionId = None; Page/Emulation/Runtime commands have sessionId = Some("page-main-1").
    assert!(seen_methods.contains(&("Target.setAutoAttach".to_owned(), None)));
    assert!(seen_methods.contains(&("Browser.setDownloadBehavior".to_owned(), None)));
    assert!(seen_methods.contains(&("Page.enable".to_owned(), Some("page-main-1".to_owned()))));
    assert!(seen_methods.contains(&(
        "Page.setInterceptFileChooserDialog".to_owned(),
        Some("page-main-1".to_owned())
    )));
    assert!(seen_methods.contains(&(
        "Runtime.addBinding".to_owned(),
        Some("page-main-1".to_owned())
    )));
    assert!(seen_methods.contains(&(
        "Page.addScriptToEvaluateOnNewDocument".to_owned(),
        Some("page-main-1".to_owned())
    )));
    assert!(seen_methods.contains(&(
        "Emulation.setDeviceMetricsOverride".to_owned(),
        Some("page-main-1".to_owned())
    )));
    assert!(seen_methods.contains(&("Page.navigate".to_owned(), Some("page-main-1".to_owned()))));
    assert!(seen_methods.contains(&(
        "Page.startScreencast".to_owned(),
        Some("page-main-1".to_owned())
    )));

    // 2. Ownership enforcement: Alice can look up her session; Bob is denied (None).
    assert!(
        manager
            .lookup_user_session(alice_sid, &alice_auth_user)
            .await
            .is_some()
    );
    assert!(
        manager
            .lookup_user_session(alice_sid, &bob_auth_user)
            .await
            .is_none(),
        "cross-user session lookup must be denied"
    );
    assert_eq!(manager.list_user_sessions(&alice_auth_user).await.len(), 1);
    assert!(manager.list_user_sessions(&bob_auth_user).await.is_empty());

    // 3. Per-user capacity limit (max_sessions_per_user = 1): Alice's 2nd session rejected.
    let err_per_user = manager
        .create_session(
            &services,
            make_rbi_auth(alice_id, "alice", target.clone()),
            None,
            None,
            None,
            allow_post_approval_check(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_per_user, WarpgateError::SessionLimitReached));

    // 4. Bob can create 1 session (total = 2 == max_total_sessions).
    let bob_sid = manager
        .create_session(
            &services,
            make_rbi_auth(bob_id, "bob", target.clone()),
            None,
            None,
            None,
            allow_post_approval_check(),
        )
        .await
        .unwrap();
    assert_eq!(manager.total_sessions().await, 2);

    // 5. Total node capacity limit (max_total_sessions = 2): Charlie is rejected.
    let err_total = manager
        .create_session(
            &services,
            make_rbi_auth(charlie_id, "charlie", target),
            None,
            None,
            None,
            allow_post_approval_check(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err_total, WarpgateError::SessionLimitReached));

    // Cleanup sessions and verify sandbox teardown runs.
    manager.remove_session(alice_sid).await;
    manager.remove_session(bob_sid).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while launcher
            .teardown_count
            .load(std::sync::atomic::Ordering::SeqCst)
            < 1
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sandbox teardown should execute on session close");
}

#[tokio::test]
async fn manager_distinguishes_disconnect_grace_expiry_from_admin_revocation() {
    let (_dir, services) = make_test_services().await;
    let launcher = Arc::new(MockSandboxLauncher::new(Some("page-audit-1")));
    let manager = RbiClientManager::with_launcher(RbiManagerConfig::default(), launcher.clone());

    let audit_layer = AuditCaptureLayer::default();
    let audit_events = Arc::clone(&audit_layer.events);
    let subscriber = tracing_subscriber::registry().with(audit_layer);
    let _guard = tracing::subscriber::set_default(subscriber);

    let target = make_rbi_target("audit-app", "https://audit.internal");

    // Case A: Disconnect grace timer expires -> rbi_session_closed(user_disconnected), NO rbi_session_revoked.
    let user_a = UserId(Uuid::new_v4());
    let auth_a = make_full_user(user_a, "grace-user");
    let sid_a = manager
        .create_session(
            &services,
            make_rbi_auth(user_a, "grace-user", target.clone()),
            None,
            None,
            None,
            allow_post_approval_check(),
        )
        .await
        .unwrap();
    let _peer_a = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = launcher.take_peer(sid_a.0).await {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let session_a = manager.lookup_user_session(sid_a, &auth_a).await.unwrap();
    // Arm a short grace timer so it expires immediately.
    session_a
        .start_disconnect_timer_with_grace((*manager).clone(), Duration::from_millis(30))
        .await;

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let has_closed = audit_events.lock().unwrap().iter().any(|ev| {
                ev.fields.get("event").map(String::as_str) == Some("rbi_session_closed")
                    && ev.fields.get("user_id").map(String::as_str) == Some(&user_a.to_string())
            });
            if has_closed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("grace-timer expiry should emit rbi_session_closed");

    {
        let events = audit_events.lock().unwrap();
        let a_events: Vec<_> = events
            .iter()
            .filter(|ev| ev.fields.get("user_id").map(String::as_str) == Some(&user_a.to_string()))
            .collect();
        assert!(
            !a_events
                .iter()
                .any(|ev| ev.fields.get("event").map(String::as_str) == Some("rbi_session_revoked")),
            "grace-timer expiry must NOT emit rbi_session_revoked; got {a_events:?}"
        );
        assert!(
            a_events.iter().any(|ev| {
                ev.fields.get("event").map(String::as_str) == Some("rbi_session_closed")
                    && ev.fields.get("reason").map(String::as_str) == Some("user_disconnected")
            }),
            "grace-timer expiry must emit rbi_session_closed with reason=user_disconnected; got {a_events:?}"
        );
    }

    // Case B: External admin cancellation -> rbi_session_revoked(admin_revoked) AND rbi_session_closed(revoked).
    let user_b = UserId(Uuid::new_v4());
    let auth_b = make_full_user(user_b, "revoked-user");
    let sid_b = manager
        .create_session(
            &services,
            make_rbi_auth(user_b, "revoked-user", target),
            None,
            None,
            None,
            allow_post_approval_check(),
        )
        .await
        .unwrap();
    let _peer_b = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = launcher.take_peer(sid_b.0).await {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let session_b = manager.lookup_user_session(sid_b, &auth_b).await.unwrap();
    session_b.cancel_disconnect_timer().await;
    // Simulate admin revocation via cancellation handle (not user-closed, not grace-expired).
    session_b.abort();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let has_closed = audit_events.lock().unwrap().iter().any(|ev| {
                ev.fields.get("event").map(String::as_str) == Some("rbi_session_closed")
                    && ev.fields.get("user_id").map(String::as_str) == Some(&user_b.to_string())
            });
            if has_closed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("admin revocation should emit rbi_session_closed");

    {
        let events = audit_events.lock().unwrap();
        let b_events: Vec<_> = events
            .iter()
            .filter(|ev| ev.fields.get("user_id").map(String::as_str) == Some(&user_b.to_string()))
            .collect();
        assert!(
            b_events.iter().any(|ev| {
                ev.fields.get("event").map(String::as_str) == Some("rbi_session_revoked")
                    && ev.fields.get("reason").map(String::as_str) == Some("admin_revoked")
            }),
            "admin revocation must emit rbi_session_revoked(admin_revoked); got {b_events:?}"
        );
        assert!(
            b_events.iter().any(|ev| {
                ev.fields.get("event").map(String::as_str) == Some("rbi_session_closed")
                    && ev.fields.get("reason").map(String::as_str) == Some("revoked")
            }),
            "admin revocation must emit rbi_session_closed(revoked); got {b_events:?}"
        );
    }

    // Confirm CloseReason is accessible and session transitions cleanly.
    assert_eq!(CloseReason::Disconnected, CloseReason::Disconnected);
}

#[tokio::test]
async fn clipboard_paste_and_non_page_worker_target_and_fallback_page_session() {
    let (transport, mut peer) = ChannelCdpTransport::pair(64);
    let driver = CdpDriver::new(transport);
    let meta = test_metadata();
    let limits = RemoteBrowserSessionLimits::default();

    let copy_only = RemoteBrowserTransferPolicy {
        clipboard: RemoteBrowserClipboardMode::CopyOnly,
        upload: false,
        download: false,
        print: false,
        ..Default::default()
    };
    let paste_only = RemoteBrowserTransferPolicy {
        clipboard: RemoteBrowserClipboardMode::PasteOnly,
        upload: false,
        download: false,
        print: false,
        ..Default::default()
    };

    // Attach primary page, secondary page, and a non-page worker target.
    for (sid, ttype) in [
        ("page-1", "page"),
        ("page-2", "page"),
        ("worker-1", "service_worker"),
    ] {
        peer.outbound_events
            .send(
                json!({
                    "method": "Target.attachedToTarget",
                    "params": {
                        "sessionId": sid,
                        "targetInfo": { "targetId": sid, "type": ttype, "url": "https://app.example" }
                    }
                })
                .to_string(),
            )
            .await
            .unwrap();
    }

    let mut media = AdaptiveMediaController::new(AdaptiveMediaConfig::default(), 1280, 720);
    let _ = driver
        .next_event(&paste_only, &meta, &mut media)
        .await
        .unwrap();
    for _ in 0..5 {
        let _ = recv_cdp_cmd(&mut peer).await; // page-1 hooks
    }

    let _ = driver
        .next_event(&paste_only, &meta, &mut media)
        .await
        .unwrap();
    for _ in 0..5 {
        let _ = recv_cdp_cmd(&mut peer).await; // page-2 hooks
    }

    let _ = driver
        .next_event(&paste_only, &meta, &mut media)
        .await
        .unwrap();
    // P2-5: worker-1 must NOT receive Page.enable; primary_page_session_id stays page-1.
    assert_eq!(
        driver.primary_page_session_id().await.as_deref(),
        Some("page-1")
    );

    // P1-4: CopyOnly blocks ClipboardPaste, PasteOnly dispatches Input.insertText.
    let paste_msg = RbiClientMessage::ClipboardPaste {
        text: "hello-rbi".to_owned(),
    };
    assert_eq!(
        driver
            .dispatch_input(&paste_msg, &copy_only, &limits, &meta)
            .await
            .unwrap(),
        InputDispatchOutcome::TransferBlocked(TransferChannel::Clipboard)
    );
    assert_eq!(
        driver
            .dispatch_input(&paste_msg, &paste_only, &limits, &meta)
            .await
            .unwrap(),
        InputDispatchOutcome::Dispatched
    );
    let insert_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(insert_cmd["method"], "Input.insertText");
    assert_eq!(insert_cmd["params"]["text"], "hello-rbi");
    assert_eq!(insert_cmd["sessionId"], "page-1");

    // P2-5: detaching page-1 promotes page-2 as primary_page_session_id.
    peer.outbound_events
        .send(
            json!({
                "method": "Target.detachedFromTarget",
                "params": { "sessionId": "page-1" }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let _ = driver.set_viewport(800, 600).await;
    let vp_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(vp_cmd["sessionId"], "page-1"); // before next_event processes detach
    // Process detach event via a dummy screencast frame after it so next_event returns
    peer.outbound_events
        .send(
            json!({
                "method": "Page.screencastFrame",
                "params": { "data": "AA==", "sessionId": 1, "metadata": {} }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let _ = driver
        .next_event(&paste_only, &meta, &mut media)
        .await
        .unwrap();
    assert_eq!(
        driver.primary_page_session_id().await.as_deref(),
        Some("page-2")
    );
}

#[tokio::test]
async fn cdp_driver_request_targets_attaches_only_unattached_page_targets() {
    let (transport, peer) = ChannelCdpTransport::pair(64);
    let ChannelCdpPeer {
        mut inbound_commands,
        outbound_events,
    } = peer;
    let driver = CdpDriver::new(transport);
    let meta = test_metadata();
    let policy = RemoteBrowserTransferPolicy::default();
    let mut media = AdaptiveMediaController::new(AdaptiveMediaConfig::default(), 1280, 720);

    driver.request_targets().await.unwrap();
    let raw_get_targets = tokio::time::timeout(Duration::from_secs(2), inbound_commands.recv())
        .await
        .expect("timed out waiting for Target.getTargets command")
        .expect("CDP command channel closed unexpectedly");
    let get_targets_cmd: Value =
        serde_json::from_str(&raw_get_targets).expect("valid Target.getTargets JSON");
    assert_eq!(get_targets_cmd["method"], "Target.getTargets");
    assert!(get_targets_cmd.get("sessionId").is_none());

    outbound_events
        .send(
            json!({
                "id": get_targets_cmd["id"],
                "result": {
                    "targetInfos": [
                        {
                            "targetId": "browser-ui-1",
                            "type": "browser_ui",
                            "url": "chrome://browser",
                            "attached": false
                        },
                        {
                            "targetId": "page-unattached-1",
                            "type": "page",
                            "url": "about:blank",
                            "attached": false
                        },
                        {
                            "targetId": "page-attached-2",
                            "type": "page",
                            "url": "https://already-attached.example",
                            "attached": true
                        }
                    ]
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    // Close outbound_events so next_event finishes processing the response and exits with Ok(None).
    drop(outbound_events);

    assert_eq!(
        driver.next_event(&policy, &meta, &mut media).await.unwrap(),
        None
    );

    let raw_attach = tokio::time::timeout(Duration::from_secs(2), inbound_commands.recv())
        .await
        .expect("timed out waiting for Target.attachToTarget command")
        .expect("CDP command channel closed unexpectedly");
    let attach_cmd: Value =
        serde_json::from_str(&raw_attach).expect("valid Target.attachToTarget JSON");
    assert_eq!(attach_cmd["method"], "Target.attachToTarget");
    assert_eq!(attach_cmd["params"]["targetId"], "page-unattached-1");
    assert_eq!(attach_cmd["params"]["flatten"], true);
    assert!(attach_cmd.get("sessionId").is_none());

    // Neither the browser_ui target nor the already-attached page target should be attached.
    assert!(
        inbound_commands.try_recv().is_err(),
        "expected Target.attachToTarget only for the unattached page target"
    );
}

#[tokio::test]
async fn cdp_driver_blocks_devtools_shortcuts_even_with_permissive_transfer_policy() {
    let (transport, mut peer) = ChannelCdpTransport::pair(64);
    let driver = CdpDriver::new(transport);
    driver
        .set_primary_page_session_id(Some("page-devtools-1".to_owned()))
        .await;

    let meta = test_metadata();
    let limits = RemoteBrowserSessionLimits::default();
    let permissive_policy = RemoteBrowserTransferPolicy {
        clipboard: RemoteBrowserClipboardMode::Bidirectional,
        upload: true,
        download: true,
        print: true,
        ..Default::default()
    };

    // Alt = 1, Ctrl = 2, Meta = 4, Shift = 8
    let blocked_shortcuts = [
        ("F12", 0u8), // F12
        ("f12", 2u8), // Ctrl+F12
        ("I", 2 | 8), // Ctrl+Shift+I
        ("J", 2 | 8), // Ctrl+Shift+J
        ("C", 2 | 8), // Ctrl+Shift+C (Inspect Element)
        ("i", 4 | 8), // Meta+Shift+I
        ("j", 4 | 8), // Meta+Shift+J
        ("c", 4 | 8), // Meta+Shift+C
        ("i", 4 | 1), // Meta+Alt+I (macOS DevTools)
        ("j", 4 | 1), // Meta+Alt+J
        ("c", 4 | 1), // Meta+Alt+C
    ];

    for (key, modifiers) in blocked_shortcuts {
        let outcome = driver
            .dispatch_input(
                &RbiClientMessage::Key {
                    event_type: KeyEventType::KeyDown,
                    key: key.to_owned(),
                    code: key.to_owned(),
                    text: None,
                    windows_virtual_key_code: None,
                    modifiers,
                },
                &permissive_policy,
                &limits,
                &meta,
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            InputDispatchOutcome::Ignored,
            "DevTools shortcut ({key}, modifiers={modifiers}) must be blocked"
        );
        assert!(
            peer.inbound_commands.try_recv().is_err(),
            "blocked DevTools shortcut ({key}, modifiers={modifiers}) must not reach CDP"
        );
    }

    // Non-DevTools keys (including Ctrl+C when clipboard is Bidirectional) remain allowed.
    for (key, modifiers) in [("i", 0u8), ("i", 2u8), ("c", 2u8), ("F11", 0u8)] {
        let outcome = driver
            .dispatch_input(
                &RbiClientMessage::Key {
                    event_type: KeyEventType::KeyDown,
                    key: key.to_owned(),
                    code: key.to_owned(),
                    text: None,
                    windows_virtual_key_code: None,
                    modifiers,
                },
                &permissive_policy,
                &limits,
                &meta,
            )
            .await
            .unwrap();
        assert_eq!(
            outcome,
            InputDispatchOutcome::Dispatched,
            "normal key ({key}, modifiers={modifiers}) must be dispatched"
        );
        let cmd = recv_cdp_cmd(&mut peer).await;
        assert_eq!(cmd["method"], "Input.dispatchKeyEvent");
        assert_eq!(cmd["params"]["key"], key);
    }
}

#[tokio::test]
async fn manager_polls_target_get_targets_repeatedly_until_delayed_page_attaches_then_disarms() {
    let (_dir, services) = make_test_services().await;
    // No auto-attached page on startup: manager must poll Target.getTargets repeatedly.
    let launcher = Arc::new(MockSandboxLauncher::new(None));
    let manager = RbiClientManager::with_launcher(RbiManagerConfig::default(), launcher.clone());

    let user_id = UserId(Uuid::new_v4());
    let target = make_rbi_target("delayed-page-app", "https://delayed.internal/app");
    let sid = manager
        .create_session(
            &services,
            make_rbi_auth(user_id, "delayed-user", target),
            None,
            None,
            Some((1280, 720)),
            allow_post_approval_check(),
        )
        .await
        .unwrap();

    let mut peer = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = launcher.take_peer(sid.0).await {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("sandbox launcher should be invoked");

    // Drain initial Browser-scoped commands until the first Target.getTargets poll (~500ms).
    let first_poll = loop {
        let cmd = recv_cdp_cmd(&mut peer).await;
        if cmd["method"] == "Target.getTargets" {
            break cmd;
        }
    };

    // Respond with an empty target list so the manager must poll again on the next 500ms tick.
    peer.outbound_events
        .send(
            json!({
                "id": first_poll["id"],
                "result": { "targetInfos": [] }
            })
            .to_string(),
        )
        .await
        .unwrap();

    let second_poll = recv_cdp_cmd(&mut peer).await;
    assert_eq!(
        second_poll["method"], "Target.getTargets",
        "manager should keep polling Target.getTargets when first response had no page target"
    );

    // Respond to the second poll with an unattached page target.
    peer.outbound_events
        .send(
            json!({
                "id": second_poll["id"],
                "result": {
                    "targetInfos": [
                        {
                            "targetId": "delayed-page-1",
                            "type": "page",
                            "url": "about:blank",
                            "attached": false
                        }
                    ]
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

    let attach_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(attach_cmd["method"], "Target.attachToTarget");
    assert_eq!(attach_cmd["params"]["targetId"], "delayed-page-1");

    // Simulate Chromium confirming attachment of the primary page target.
    peer.outbound_events
        .send(
            json!({
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": "delayed-page-sid-1",
                    "targetInfo": {
                        "targetId": "delayed-page-1",
                        "type": "page",
                        "url": "about:blank"
                    }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

    let mut page_methods = Vec::new();
    for _ in 0..8 {
        let cmd = recv_cdp_cmd(&mut peer).await;
        if cmd.get("sessionId").and_then(Value::as_str) == Some("delayed-page-sid-1") {
            page_methods.push(cmd["method"].as_str().unwrap().to_owned());
        }
    }
    assert!(page_methods.contains(&"Page.enable".to_owned()));
    assert!(page_methods.contains(&"Emulation.setDeviceMetricsOverride".to_owned()));
    assert!(page_methods.contains(&"Page.navigate".to_owned()));
    assert!(page_methods.contains(&"Page.startScreencast".to_owned()));

    // Once navigated, the poll interval must be disarmed (no further Target.getTargets after 700ms).
    let unexpected =
        tokio::time::timeout(Duration::from_millis(700), peer.inbound_commands.recv()).await;
    assert!(
        unexpected.is_err(),
        "expected Target.getTargets polling to disarm after page navigation, but got: {unexpected:?}"
    );

    manager.remove_session(sid).await;
}

// ---------------------------------------------------------------------------
// 7. Navigation messages, cursor sanitization, credential stripping & F12 blocking
// ---------------------------------------------------------------------------

#[test]
fn client_message_parses_navigation_variants_and_rejects_unknown_fields() {
    let nav =
        RbiClientMessage::parse(r#"{"type":"navigate","url":"https://app.internal/dashboard"}"#)
            .unwrap();
    assert_eq!(
        nav,
        RbiClientMessage::Navigate {
            url: "https://app.internal/dashboard".to_owned(),
        }
    );
    assert!(nav.is_user_activity());

    let back = RbiClientMessage::parse(r#"{"type":"go_back"}"#).unwrap();
    assert_eq!(back, RbiClientMessage::GoBack);
    assert!(back.is_user_activity());

    let forward = RbiClientMessage::parse(r#"{"type":"go_forward"}"#).unwrap();
    assert_eq!(forward, RbiClientMessage::GoForward);
    assert!(forward.is_user_activity());

    let reload = RbiClientMessage::parse(r#"{"type":"reload"}"#).unwrap();
    assert_eq!(reload, RbiClientMessage::Reload);
    assert!(reload.is_user_activity());

    // Strict deny_unknown_fields on every navigation variant.
    assert!(
        RbiClientMessage::parse(r#"{"type":"navigate","url":"https://a.test","extra":1}"#).is_err()
    );
    assert!(RbiClientMessage::parse(r#"{"type":"navigate"}"#).is_err());
    assert!(RbiClientMessage::parse(r#"{"type":"go_back","steps":2}"#).is_err());
    assert!(RbiClientMessage::parse(r#"{"type":"go_forward","steps":2}"#).is_err());
    assert!(RbiClientMessage::parse(r#"{"type":"reload","ignoreCache":true}"#).is_err());

    // NavigationState is non-droppable; CursorChanged is droppable to bound outbox growth.
    let nav_state = RbiServerMessage::NavigationState {
        url: "https://app.internal/home".to_owned(),
        can_go_back: true,
        can_go_forward: false,
    };
    assert!(!nav_state.is_droppable());
    let nav_json: Value = serde_json::from_str(&nav_state.to_json_string()).unwrap();
    assert_eq!(nav_json["type"], "navigation_state");
    assert_eq!(nav_json["url"], "https://app.internal/home");
    assert_eq!(nav_json["can_go_back"], true);
    assert_eq!(nav_json["can_go_forward"], false);

    let cursor_msg = RbiServerMessage::CursorChanged {
        cursor: "pointer".to_owned(),
    };
    assert!(cursor_msg.is_droppable());
    assert_eq!(cursor_msg.droppable_bytes(), "pointer".len());
    let cursor_json: Value = serde_json::from_str(&cursor_msg.to_json_string()).unwrap();
    assert_eq!(cursor_json["type"], "cursor_changed");
    assert_eq!(cursor_json["cursor"], "pointer");
}

#[tokio::test]
async fn cdp_driver_sanitizes_cursor_binding_and_strips_navigation_credentials() {
    let (transport, mut peer) = ChannelCdpTransport::pair(64);
    let driver = CdpDriver::new(transport);
    driver
        .set_primary_page_session_id(Some("page-ux-1".to_owned()))
        .await;

    let meta = test_metadata();
    let policy = RemoteBrowserTransferPolicy::default();
    let limits = RemoteBrowserSessionLimits::default();
    let mut media = AdaptiveMediaController::new(AdaptiveMediaConfig::default(), 1280, 720);

    // 1. Valid CSS cursor passes allowlist.
    peer.outbound_events
        .send(
            json!({
                "method": "Runtime.bindingCalled",
                "sessionId": "page-ux-1",
                "params": {
                    "name": "__warpgateCursor",
                    "payload": "pointer",
                    "executionContextId": 1
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        evt,
        CdpDriverEvent::CursorChanged {
            cursor: "pointer".to_owned(),
        }
    );

    // 2. Invalid / XSS / CSS-injection cursor payloads fall back to "default" and deduplicate.
    for untrusted in [
        "url(https://evil.example/track.png), pointer",
        "pointer; background:url(javascript:alert(1))",
        "<script>alert(1)</script>",
        "auto",
        "",
    ] {
        assert_eq!(
            sanitize_css_cursor(untrusted),
            "default",
            "untrusted cursor payload {untrusted:?} must sanitize to \"default\""
        );
        peer.outbound_events
            .send(
                json!({
                    "method": "Runtime.bindingCalled",
                    "sessionId": "page-ux-1",
                    "params": {
                        "name": "__warpgateCursor",
                        "payload": untrusted,
                        "executionContextId": 1
                    }
                })
                .to_string(),
            )
            .await
            .unwrap();
    }
    // Only the first transition ("pointer" -> "default") is emitted; the remaining 4 are deduplicated.
    let evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        evt,
        CdpDriverEvent::CursorChanged {
            cursor: "default".to_owned(),
        }
    );

    // 3. Top-level Page.frameNavigated strips username/password credentials; subframes are ignored.
    peer.outbound_events
        .send(
            json!({
                "method": "Page.frameNavigated",
                "sessionId": "page-ux-1",
                "params": {
                    "frame": {
                        "id": "subframe-1",
                        "parentId": "main-frame-1",
                        "url": "https://sub.internal/embed"
                    }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Page.frameNavigated",
                "sessionId": "page-ux-1",
                "params": {
                    "frame": {
                        "id": "main-frame-1",
                        "url": "https://alice:topsecret@app.internal:8443/home?x=1#top"
                    }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

    let nav_evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        nav_evt,
        CdpDriverEvent::NavigationState {
            url: "https://app.internal:8443/home?x=1#top".to_owned(),
            can_go_back: false,
            can_go_forward: false,
        }
    );
    // Drain the automatic Page.getNavigationHistory sync sent on Page.frameNavigated.
    let hist_sync_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(hist_sync_cmd["method"], "Page.getNavigationHistory");
    assert_eq!(hist_sync_cmd["sessionId"], "page-ux-1");

    // 4. GoBack -> Page.getNavigationHistory -> Page.navigateToHistoryEntry & credential stripping.
    let back_out = driver
        .dispatch_input(&RbiClientMessage::GoBack, &policy, &limits, &meta)
        .await
        .unwrap();
    assert_eq!(back_out, InputDispatchOutcome::Dispatched);
    let hist_back_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(hist_back_cmd["method"], "Page.getNavigationHistory");
    assert_eq!(hist_back_cmd["sessionId"], "page-ux-1");

    peer.outbound_events
        .send(
            json!({
                "id": hist_back_cmd["id"],
                "result": {
                    "currentIndex": 1,
                    "entries": [
                        { "id": 10, "url": "https://app.internal/page1" },
                        { "id": 11, "url": "https://user:pw@app.internal/page2" },
                        { "id": 12, "url": "https://app.internal/page3" }
                    ]
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

    let hist_evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        hist_evt,
        CdpDriverEvent::NavigationState {
            url: "https://app.internal/page2".to_owned(),
            can_go_back: true,
            can_go_forward: true,
        }
    );
    let nav_entry_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(nav_entry_cmd["method"], "Page.navigateToHistoryEntry");
    assert_eq!(nav_entry_cmd["params"]["entryId"], 10);
    assert_eq!(nav_entry_cmd["sessionId"], "page-ux-1");

    // 5. Reload -> Page.reload.
    let reload_out = driver
        .dispatch_input(&RbiClientMessage::Reload, &policy, &limits, &meta)
        .await
        .unwrap();
    assert_eq!(reload_out, InputDispatchOutcome::Dispatched);
    let reload_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(reload_cmd["method"], "Page.reload");
    assert_eq!(reload_cmd["sessionId"], "page-ux-1");
}

#[tokio::test]
async fn cdp_driver_blocks_f12_via_code_and_windows_virtual_key_code() {
    let (transport, mut peer) = ChannelCdpTransport::pair(64);
    let driver = CdpDriver::new(transport);
    driver
        .set_primary_page_session_id(Some("page-f12-1".to_owned()))
        .await;

    let meta = test_metadata();
    let limits = RemoteBrowserSessionLimits::default();
    let permissive_policy = RemoteBrowserTransferPolicy {
        clipboard: RemoteBrowserClipboardMode::Bidirectional,
        upload: true,
        download: true,
        print: true,
        ..Default::default()
    };

    // Blocked via `code == "F12"` (case-insensitive) even when `key` is Unidentified.
    let by_code = driver
        .dispatch_input(
            &RbiClientMessage::Key {
                event_type: KeyEventType::KeyDown,
                key: "Unidentified".to_owned(),
                code: "f12".to_owned(),
                text: None,
                windows_virtual_key_code: None,
                modifiers: 0,
            },
            &permissive_policy,
            &limits,
            &meta,
        )
        .await
        .unwrap();
    assert_eq!(by_code, InputDispatchOutcome::Ignored);
    assert!(peer.inbound_commands.try_recv().is_err());

    // Blocked via `windows_virtual_key_code == Some(123)` even when `key` and `code` are empty.
    let by_vk = driver
        .dispatch_input(
            &RbiClientMessage::Key {
                event_type: KeyEventType::RawKeyDown,
                key: String::new(),
                code: String::new(),
                text: None,
                windows_virtual_key_code: Some(123),
                modifiers: 0,
            },
            &permissive_policy,
            &limits,
            &meta,
        )
        .await
        .unwrap();
    assert_eq!(by_vk, InputDispatchOutcome::Ignored);
    assert!(peer.inbound_commands.try_recv().is_err());
}

#[tokio::test]
async fn manager_enforces_allowed_origins_on_navigate_and_forwards_nav_and_cursor_events() {
    let (_dir, services) = make_test_services().await;
    let launcher = Arc::new(MockSandboxLauncher::new(Some("page-nav-1")));
    let manager = RbiClientManager::with_launcher(RbiManagerConfig::default(), launcher.clone());

    let user_id = UserId(Uuid::new_v4());
    let auth_user = make_full_user(user_id, "nav-user");
    let mut target = make_rbi_target("nav-app", "https://corp.internal/start");
    if let TargetOptions::RemoteBrowser(ref mut opts) = target.options {
        opts.allowed_origins = vec!["https://sso.internal".to_owned()];
    }

    let sid = manager
        .create_session(
            &services,
            make_rbi_auth(user_id, "nav-user", target),
            None,
            None,
            Some((1280, 720)),
            allow_post_approval_check(),
        )
        .await
        .unwrap();

    let mut peer = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = launcher.take_peer(sid.0).await {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Drain initial setup commands (12 commands including Page.navigate to start URL).
    for _ in 0..12 {
        let _ = recv_cdp_cmd(&mut peer).await;
    }

    let session = manager.lookup_user_session(sid, &auth_user).await.unwrap();
    let _ = session.drain_buffer().await;

    let audit_layer = AuditCaptureLayer::default();
    let audit_events = Arc::clone(&audit_layer.events);
    let subscriber = tracing_subscriber::registry().with(audit_layer);
    let _guard = tracing::subscriber::set_default(subscriber);

    // 1. Disallowed origin, embedded credentials, and non-http scheme must be blocked without CDP navigate
    //    and emit secret-free `rbi_egress_blocked` audit events.
    for blocked_url in [
        "https://evil.example/phish",
        "https://user:pass@corp.internal/secret",
        "javascript:alert(1)",
        "file:///etc/passwd",
    ] {
        session.send_input(RbiClientMessage::Navigate {
            url: blocked_url.to_owned(),
        });
    }

    // 2. Allowed secondary origin must dispatch Page.navigate.
    session.send_input(RbiClientMessage::Navigate {
        url: "https://sso.internal/login".to_owned(),
    });
    let nav_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(nav_cmd["method"], "Page.navigate");
    assert_eq!(nav_cmd["params"]["url"], "https://sso.internal/login");
    assert_eq!(nav_cmd["sessionId"], "page-nav-1");

    let drained = session.drain_buffer().await;
    let blocked_errors: Vec<_> = drained
        .iter()
        .filter(|m| {
            matches!(
                m,
                RbiServerMessage::Error { message }
                    if message == "Navigation blocked: origin not allowed by target policy"
            )
        })
        .collect();
    assert_eq!(blocked_errors.len(), 4);

    // Verify all 4 blocked navigations emitted secret-free `rbi_egress_blocked` audit events.
    let egress_blocked_events: Vec<_> = audit_events
        .lock()
        .unwrap()
        .iter()
        .filter(|ev| ev.fields.get("event").map(String::as_str) == Some("rbi_egress_blocked"))
        .cloned()
        .collect();
    assert_eq!(egress_blocked_events.len(), 4);
    assert!(egress_blocked_events.iter().any(|ev| {
        ev.fields.get("destination_host").map(String::as_str) == Some("evil.example")
            && ev.fields.get("reason").map(String::as_str) == Some("origin_not_allowed")
    }));
    for ev in &egress_blocked_events {
        let serialized = format!("{:?}", ev.fields);
        assert!(!serialized.contains("user:pass"));
        assert!(!serialized.contains("/secret"));
        assert!(!serialized.contains("/phish"));
        assert!(!serialized.contains("alert(1)"));
        assert!(!serialized.contains("/etc/passwd"));
    }

    // 3. CursorChanged & NavigationState CDP events forward to client outbox.
    peer.outbound_events
        .send(
            json!({
                "method": "Runtime.bindingCalled",
                "sessionId": "page-nav-1",
                "params": {
                    "name": "__warpgateCursor",
                    "payload": "grab",
                    "executionContextId": 1
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Page.frameNavigated",
                "sessionId": "page-nav-1",
                "params": {
                    "frame": {
                        "id": "main-1",
                        "url": "https://sso.internal/login"
                    }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

    let mut saw_cursor = false;
    let mut saw_nav = false;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !(saw_cursor && saw_nav) {
            for msg in session.drain_buffer().await {
                match msg {
                    RbiServerMessage::CursorChanged { cursor } if cursor == "grab" => {
                        saw_cursor = true;
                    }
                    RbiServerMessage::NavigationState { url, .. }
                        if url == "https://sso.internal/login" =>
                    {
                        saw_nav = true;
                    }
                    _ => {}
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected CursorChanged and NavigationState messages to be forwarded");

    // 4. Reconnecting viewer replays cached latest NavigationState.
    let _ = session.drain_buffer().await;
    session.replay_navigation_state().await;
    let replayed = session.drain_buffer().await;
    assert_eq!(
        replayed,
        vec![RbiServerMessage::NavigationState {
            url: "https://sso.internal/login".to_owned(),
            can_go_back: false,
            can_go_forward: false,
        }]
    );

    manager.remove_session(sid).await;
}

#[tokio::test]
async fn transfer_capabilities_replay_is_fail_closed_and_cleared_on_cleanup() {
    let (_db, services) = make_test_services().await;
    let user = UserId(Uuid::new_v4());
    let cancel = CancellationToken::new();
    let handle =
        register_provisional_web_client_session(&services, Protocol::RemoteBrowser, None, &cancel)
            .await
            .unwrap();
    let sid = handle.lock().await.user_session_id();
    let session = RbiSession::with_default_buffers(
        sid,
        user,
        "rbi-caps".to_owned(),
        TargetKind::RemoteBrowser,
        handle,
        cancel,
    );

    // Fresh session has no cached capabilities and replays nothing (fail closed).
    session.replay_transfer_capabilities().await;
    assert!(session.drain_buffer().await.is_empty());

    // Effective capabilities are replayed on viewer attach/reconnect.
    session.set_transfer_capabilities(true, false).await;
    session.replay_transfer_capabilities().await;
    assert_eq!(
        session.drain_buffer().await,
        vec![RbiServerMessage::TransferCapabilities {
            upload: true,
            download: false,
        }]
    );

    // Cleanup clears cached capabilities so revoked/closed sessions fail closed.
    session.clear_file_transfer().await;
    session.replay_transfer_capabilities().await;
    assert!(session.drain_buffer().await.is_empty());
}

#[tokio::test]
async fn cdp_driver_go_forward_about_blank_guard_and_navigated_within_document() {
    let (transport, mut peer) = ChannelCdpTransport::pair(64);
    let driver = CdpDriver::new(transport);
    driver
        .set_primary_page_session_id(Some("page-nav-2".to_owned()))
        .await;

    let meta = test_metadata();
    let policy = RemoteBrowserTransferPolicy::default();
    let limits = RemoteBrowserSessionLimits::default();
    let mut media = AdaptiveMediaController::new(AdaptiveMediaConfig::default(), 1280, 720);

    // 1. Initial Page.frameNavigated establishes primary_frame_id ("main-frame-2").
    peer.outbound_events
        .send(
            json!({
                "method": "Page.frameNavigated",
                "sessionId": "page-nav-2",
                "params": {
                    "frame": {
                        "id": "main-frame-2",
                        "url": "https://app.internal/start"
                    }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        evt,
        CdpDriverEvent::NavigationState {
            url: "https://app.internal/start".to_owned(),
            can_go_back: false,
            can_go_forward: false,
        }
    );
    let sync_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(sync_cmd["method"], "Page.getNavigationHistory");

    // 2. History with initial about:blank at index 0 and current page at index 1:
    //    can_go_back MUST be false, and GoBack MUST NOT navigate back to about:blank.
    let back_out = driver
        .dispatch_input(&RbiClientMessage::GoBack, &policy, &limits, &meta)
        .await
        .unwrap();
    assert_eq!(back_out, InputDispatchOutcome::Dispatched);
    let hist_back_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(hist_back_cmd["method"], "Page.getNavigationHistory");

    peer.outbound_events
        .send(
            json!({
                "id": hist_back_cmd["id"],
                "result": {
                    "currentIndex": 1,
                    "entries": [
                        { "id": 1, "url": "about:blank" },
                        { "id": 2, "url": "https://app.internal/start" },
                        { "id": 3, "url": "https://app.internal/next" }
                    ]
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let hist_evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        hist_evt,
        CdpDriverEvent::NavigationState {
            url: "https://app.internal/start".to_owned(),
            can_go_back: false,
            can_go_forward: true,
        }
    );
    assert!(
        peer.inbound_commands.try_recv().is_err(),
        "GoBack must not issue Page.navigateToHistoryEntry when previous entry is initial about:blank"
    );

    // 3. GoForward steps from index 1 -> index 2 (entryId 3).
    let fwd_out = driver
        .dispatch_input(&RbiClientMessage::GoForward, &policy, &limits, &meta)
        .await
        .unwrap();
    assert_eq!(fwd_out, InputDispatchOutcome::Dispatched);
    let hist_fwd_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(hist_fwd_cmd["method"], "Page.getNavigationHistory");

    peer.outbound_events
        .send(
            json!({
                "id": hist_fwd_cmd["id"],
                "result": {
                    "currentIndex": 1,
                    "entries": [
                        { "id": 1, "url": "about:blank" },
                        { "id": 2, "url": "https://app.internal/start" },
                        { "id": 3, "url": "https://app.internal/next" }
                    ]
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    // Same NavigationState (start, false, true) is deduplicated while Page.navigateToHistoryEntry
    // is still sent! Send a subsequent navigatedWithinDocument so next_event returns cleanly.
    peer.outbound_events
        .send(
            json!({
                "method": "Page.navigatedWithinDocument",
                "sessionId": "page-nav-2",
                "params": {
                    "frameId": "subframe-ignored",
                    "url": "https://app.internal/subframe#ignored"
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    peer.outbound_events
        .send(
            json!({
                "method": "Page.navigatedWithinDocument",
                "sessionId": "page-nav-2",
                "params": {
                    "frameId": "main-frame-2",
                    "url": "https://alice:secret@app.internal/next#section-2"
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

    let spa_evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        spa_evt,
        CdpDriverEvent::NavigationState {
            url: "https://app.internal/next#section-2".to_owned(),
            can_go_back: false,
            can_go_forward: true,
        }
    );

    let nav_entry_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(nav_entry_cmd["method"], "Page.navigateToHistoryEntry");
    assert_eq!(nav_entry_cmd["params"]["entryId"], 3);
    assert_eq!(nav_entry_cmd["sessionId"], "page-nav-2");

    let spa_hist_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(spa_hist_cmd["method"], "Page.getNavigationHistory");
    assert_eq!(spa_hist_cmd["sessionId"], "page-nav-2");
}

#[tokio::test]
async fn cdp_driver_blocks_shortcuts_uniformly_via_code_and_windows_vk() {
    let (transport, mut peer) = ChannelCdpTransport::pair(64);
    let driver = CdpDriver::new(transport);
    driver
        .set_primary_page_session_id(Some("page-vk-1".to_owned()))
        .await;

    let meta = test_metadata();
    let limits = RemoteBrowserSessionLimits::default();
    let restrictive_policy = RemoteBrowserTransferPolicy {
        clipboard: RemoteBrowserClipboardMode::Disabled,
        upload: false,
        download: false,
        print: false,
        ..Default::default()
    };

    // DevTools shortcuts blocked via `code` or `windows_virtual_key_code` even with obfuscated `key`.
    let devtools_cases: [(&str, Option<i32>, u8); 10] = [
        ("KeyI", None, 2 | 8), // Ctrl+Shift+KeyI
        ("", Some(73), 2 | 8), // Ctrl+Shift+VK 73 (I)
        ("KeyJ", None, 4 | 8), // Meta+Shift+KeyJ
        ("", Some(74), 4 | 8), // Meta+Shift+VK 74 (J)
        ("KeyC", None, 2 | 8), // Ctrl+Shift+KeyC
        ("", Some(67), 2 | 8), // Ctrl+Shift+VK 67 (C)
        ("KeyI", None, 4 | 1), // Meta+Alt+KeyI (macOS Option produces non-ASCII `key`)
        ("", Some(73), 4 | 1), // Meta+Alt+VK 73
        ("KeyJ", None, 4 | 1), // Meta+Alt+KeyJ
        ("", Some(67), 4 | 1), // Meta+Alt+VK 67
    ];
    for (code, vk, modifiers) in devtools_cases {
        let out = driver
            .dispatch_input(
                &RbiClientMessage::Key {
                    event_type: KeyEventType::KeyDown,
                    key: "Unidentified".to_owned(),
                    code: code.to_owned(),
                    text: None,
                    windows_virtual_key_code: vk,
                    modifiers,
                },
                &restrictive_policy,
                &limits,
                &meta,
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            InputDispatchOutcome::Ignored,
            "DevTools shortcut code={code:?} vk={vk:?} modifiers={modifiers} must be blocked"
        );
    }

    // Print & Clipboard shortcuts blocked via `code` or `windows_virtual_key_code`.
    let transfer_cases: [(&str, Option<i32>, u8, TransferChannel); 12] = [
        ("KeyP", None, 2, TransferChannel::Print),     // Ctrl+KeyP
        ("", Some(80), 4, TransferChannel::Print),     // Meta+VK 80 (P)
        ("KeyC", None, 2, TransferChannel::Clipboard), // Ctrl+KeyC
        ("", Some(67), 4, TransferChannel::Clipboard), // Meta+VK 67 (C)
        ("KeyX", None, 2, TransferChannel::Clipboard), // Ctrl+KeyX
        ("", Some(88), 4, TransferChannel::Clipboard), // Meta+VK 88 (X)
        ("KeyV", None, 2, TransferChannel::Clipboard), // Ctrl+KeyV
        ("", Some(86), 4, TransferChannel::Clipboard), // Meta+VK 86 (V)
        ("Insert", None, 2, TransferChannel::Clipboard), // Ctrl+Insert (code)
        ("", Some(45), 2, TransferChannel::Clipboard), // Ctrl+VK 45 (Insert)
        ("Insert", None, 8, TransferChannel::Clipboard), // Shift+Insert (code)
        ("", Some(45), 8, TransferChannel::Clipboard), // Shift+VK 45 (Insert)
    ];
    for (code, vk, modifiers, expected) in transfer_cases {
        let out = driver
            .dispatch_input(
                &RbiClientMessage::Key {
                    event_type: KeyEventType::RawKeyDown,
                    key: "Unidentified".to_owned(),
                    code: code.to_owned(),
                    text: None,
                    windows_virtual_key_code: vk,
                    modifiers,
                },
                &restrictive_policy,
                &limits,
                &meta,
            )
            .await
            .unwrap();
        assert_eq!(
            out,
            InputDispatchOutcome::TransferBlocked(expected),
            "transfer shortcut code={code:?} vk={vk:?} modifiers={modifiers} must be blocked"
        );
    }

    assert!(
        peer.inbound_commands.try_recv().is_err(),
        "no blocked shortcut may reach CDP"
    );
}

#[tokio::test]
async fn cdp_driver_deduplicates_cursor_and_navigation_state_events() {
    let (transport, peer) = ChannelCdpTransport::pair(64);
    let driver = CdpDriver::new(transport);
    driver
        .set_primary_page_session_id(Some("page-dedup-1".to_owned()))
        .await;

    let meta = test_metadata();
    let policy = RemoteBrowserTransferPolicy::default();
    let mut media = AdaptiveMediaController::new(AdaptiveMediaConfig::default(), 1280, 720);

    // Send duplicate cursor events ("pointer", "pointer", "text"): only "pointer" and "text" emit.
    for payload in ["pointer", "pointer", "text", "text"] {
        peer.outbound_events
            .send(
                json!({
                    "method": "Runtime.bindingCalled",
                    "sessionId": "page-dedup-1",
                    "params": {
                        "name": "__warpgateCursor",
                        "payload": payload,
                        "executionContextId": 2
                    }
                })
                .to_string(),
            )
            .await
            .unwrap();
    }
    assert_eq!(
        driver.next_event(&policy, &meta, &mut media).await.unwrap(),
        Some(CdpDriverEvent::CursorChanged {
            cursor: "pointer".to_owned(),
        })
    );
    assert_eq!(
        driver.next_event(&policy, &meta, &mut media).await.unwrap(),
        Some(CdpDriverEvent::CursorChanged {
            cursor: "text".to_owned(),
        })
    );

    // Send duplicate NavigationState events (same url/flags), followed by a changed url.
    for url in [
        "https://app.internal/a",
        "https://app.internal/a",
        "https://app.internal/b",
    ] {
        peer.outbound_events
            .send(
                json!({
                    "method": "Page.frameNavigated",
                    "sessionId": "page-dedup-1",
                    "params": {
                        "frame": {
                            "id": "main-dedup",
                            "url": url
                        }
                    }
                })
                .to_string(),
            )
            .await
            .unwrap();
    }

    assert_eq!(
        driver.next_event(&policy, &meta, &mut media).await.unwrap(),
        Some(CdpDriverEvent::NavigationState {
            url: "https://app.internal/a".to_owned(),
            can_go_back: false,
            can_go_forward: false,
        })
    );
    assert_eq!(
        driver.next_event(&policy, &meta, &mut media).await.unwrap(),
        Some(CdpDriverEvent::NavigationState {
            url: "https://app.internal/b".to_owned(),
            can_go_back: false,
            can_go_forward: false,
        })
    );
}

#[test]
fn server_message_to_binary_frame_encodes_wrbi_v1_header_and_rejects_non_frames() {
    // 1. WebP frame encodes exact 18-byte WRBI v1 big-endian header + decoded raw payload.
    let webp_msg = RbiServerMessage::frame_with_format(
        "AAECAw==".to_owned(),
        1280,
        720,
        0x0102_0304_0506_0708,
        FrameFormat::Webp,
    );
    let encoded_webp = webp_msg
        .to_binary_frame()
        .expect("valid base64 WebP frame must encode to binary");
    assert_eq!(encoded_webp.len(), 18 + 4);
    assert_eq!(&encoded_webp[0..4], b"WRBI");
    assert_eq!(encoded_webp[4], 1u8);
    assert_eq!(encoded_webp[5], 1u8);
    assert_eq!(&encoded_webp[6..8], &1280u16.to_be_bytes());
    assert_eq!(&encoded_webp[8..10], &720u16.to_be_bytes());
    assert_eq!(
        &encoded_webp[10..18],
        &0x0102_0304_0506_0708u64.to_be_bytes()
    );
    assert_eq!(&encoded_webp[18..], &[0x00, 0x01, 0x02, 0x03]);

    // 2. JPEG frame sets format byte to 0.
    let jpeg_msg =
        RbiServerMessage::frame_with_format("/9j/".to_owned(), 800, 600, 42, FrameFormat::Jpeg);
    let encoded_jpeg = jpeg_msg
        .to_binary_frame()
        .expect("valid base64 JPEG frame must encode to binary");
    assert_eq!(encoded_jpeg.len(), 18 + 3);
    assert_eq!(&encoded_jpeg[0..4], b"WRBI");
    assert_eq!(encoded_jpeg[4], 1u8);
    assert_eq!(encoded_jpeg[5], 0u8);
    assert_eq!(&encoded_jpeg[6..8], &800u16.to_be_bytes());
    assert_eq!(&encoded_jpeg[8..10], &600u16.to_be_bytes());
    assert_eq!(&encoded_jpeg[10..18], &42u64.to_be_bytes());
    assert_eq!(&encoded_jpeg[18..], &[0xff, 0xd8, 0xff]);

    // 3. Invalid base64 returns None.
    let invalid_b64 = RbiServerMessage::frame_with_format(
        "!!!not-valid-base64!!!".to_owned(),
        1280,
        720,
        1,
        FrameFormat::Webp,
    );
    assert!(invalid_b64.to_binary_frame().is_none());

    // 4. Non-Frame server messages return None.
    assert!(
        RbiServerMessage::Phase(SessionPhase::Connected)
            .to_binary_frame()
            .is_none()
    );
    assert!(
        RbiServerMessage::ResizeAck {
            width: 1280,
            height: 720,
            stream_width: 1280,
            stream_height: 720,
            effective_dpr: 1.0,
        }
        .to_binary_frame()
        .is_none()
    );
    assert!(
        RbiServerMessage::TransferBlocked {
            channel: TransferChannel::Clipboard,
        }
        .to_binary_frame()
        .is_none()
    );
    assert!(
        RbiServerMessage::NavigationState {
            url: "https://app.internal".to_owned(),
            can_go_back: false,
            can_go_forward: false,
        }
        .to_binary_frame()
        .is_none()
    );
    assert!(
        RbiServerMessage::CursorChanged {
            cursor: "pointer".to_owned(),
        }
        .to_binary_frame()
        .is_none()
    );
    assert!(
        RbiServerMessage::Error {
            message: "err".to_owned(),
        }
        .to_binary_frame()
        .is_none()
    );

    // 5. AdaptiveMediaController::with_format overrides format while default remains Jpeg.
    let default_media = AdaptiveMediaController::new(AdaptiveMediaConfig::default(), 1280, 720);
    assert_eq!(default_media.format(), FrameFormat::Jpeg);
    assert_eq!(RbiManagerConfig::default().frame_format, FrameFormat::Jpeg);
    assert_eq!(FrameFormat::Jpeg.cdp_format(), "jpeg");
    assert_eq!(FrameFormat::Webp.cdp_format(), "jpeg");
    let webp_media = default_media.with_format(FrameFormat::Webp);
    assert_eq!(webp_media.format(), FrameFormat::Webp);
    assert_eq!(webp_media.current_params().format, FrameFormat::Webp);

    // 6. Magic-byte detection overrides mislabeled format bytes so frames are never mislabeled.
    let mislabeled_jpeg_as_webp = RbiServerMessage::frame_with_format(
        "/9j/4AAQ".to_owned(), // 0xFF 0xD8 0xFF 0xE0 0x00 0x10 (JPEG SOI + APP0)
        640,
        480,
        99,
        FrameFormat::Webp,
    );
    let corrected_jpeg = mislabeled_jpeg_as_webp
        .to_binary_frame()
        .expect("mislabeled JPEG must still encode to binary");
    assert_eq!(
        corrected_jpeg[5], 0u8,
        "JPEG magic bytes must override Webp label to JPEG format byte 0"
    );

    let mislabeled_webp_as_jpeg = RbiServerMessage::frame_with_format(
        "UklGRgAAAABXRUJQ".to_owned(), // b"RIFF\0\0\0\0WEBP"
        640,
        480,
        100,
        FrameFormat::Jpeg,
    );
    let corrected_webp = mislabeled_webp_as_jpeg
        .to_binary_frame()
        .expect("mislabeled WebP must still encode to binary");
    assert_eq!(
        corrected_webp[5], 1u8,
        "RIFF+WEBP magic bytes must override Jpeg label to WebP format byte 1"
    );
}

#[test]
fn api_encode_server_ws_message_falls_back_to_text_on_invalid_base64_frame() {
    // Valid base64 Frame encodes to Message::Binary with WRBI v1 header.
    let valid_frame = RbiServerMessage::frame("/9j/".to_owned(), 1280, 720, 7);
    match encode_server_ws_message(&valid_frame) {
        poem::web::websocket::Message::Binary(bytes) => {
            assert_eq!(&bytes[0..4], b"WRBI");
            assert_eq!(bytes[4], 1u8);
            assert_eq!(bytes[5], 0u8);
            assert_eq!(&bytes[18..], &[0xff, 0xd8, 0xff]);
        }
        other => panic!("expected Message::Binary for valid frame, got {other:?}"),
    }

    // Invalid base64 Frame cannot decode to binary and MUST fall back to Message::Text JSON.
    let invalid_b64_frame = RbiServerMessage::frame_with_format(
        "!!!not-valid-base64!!!".to_owned(),
        1280,
        720,
        8,
        FrameFormat::Jpeg,
    );
    assert!(invalid_b64_frame.to_binary_frame().is_none());
    match encode_server_ws_message(&invalid_b64_frame) {
        poem::web::websocket::Message::Text(text) => {
            let parsed: Value =
                serde_json::from_str(&text).expect("fallback Message::Text must be valid JSON");
            assert_eq!(parsed["type"], "frame");
            assert_eq!(parsed["data"], "!!!not-valid-base64!!!");
            assert_eq!(parsed["width"], 1280);
            assert_eq!(parsed["height"], 720);
            assert_eq!(parsed["seq"], 8);
            assert_eq!(parsed["format"], "jpeg");
        }
        other => panic!("expected Message::Text fallback for invalid base64 frame, got {other:?}"),
    }

    // Non-Frame control messages always encode as Message::Text.
    match encode_server_ws_message(&RbiServerMessage::ResizeAck {
        width: 1024,
        height: 768,
        stream_width: 1024,
        stream_height: 768,
        effective_dpr: 1.0,
    }) {
        poem::web::websocket::Message::Text(text) => {
            let parsed: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(parsed["type"], "resize_ack");
            assert_eq!(parsed["width"], 1024);
            assert_eq!(parsed["height"], 768);
            assert_eq!(parsed["stream_width"], 1024);
            assert_eq!(parsed["stream_height"], 768);
            assert_eq!(parsed["effective_dpr"], 1.0);
        }
        other => panic!("expected Message::Text for ResizeAck, got {other:?}"),
    }
}

#[tokio::test]
async fn cdp_driver_screencast_frame_detects_magic_bytes_and_guards_zero_dimensions() {
    let (transport, peer) = ChannelCdpTransport::pair(16);
    let driver = CdpDriver::new(transport);
    driver
        .set_primary_page_session_id(Some("page-magic-1".to_owned()))
        .await;

    let meta = test_metadata();
    let policy = RemoteBrowserTransferPolicy::default();
    // Even if AdaptiveMediaController was configured with Webp, JPEG magic bytes from Chromium
    // must be stamped as FrameFormat::Jpeg, and deviceWidth/deviceHeight == 0 must fall back to
    // the active media viewport dimensions (1280x720).
    let mut media = AdaptiveMediaController::new(AdaptiveMediaConfig::default(), 1280, 720)
        .with_format(FrameFormat::Webp);

    peer.outbound_events
        .send(
            json!({
                "method": "Page.screencastFrame",
                "sessionId": "page-magic-1",
                "params": {
                    "data": "/9j/4AAQ",
                    "metadata": {
                        "deviceWidth": 0,
                        "deviceHeight": 0
                    },
                    "sessionId": 1
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

    let evt = driver
        .next_event(&policy, &meta, &mut media)
        .await
        .unwrap()
        .expect("expected Frame event");
    assert_eq!(
        evt,
        CdpDriverEvent::Frame(RbiServerMessage::Frame {
            data: "/9j/4AAQ".to_owned(),
            width: 1280,
            height: 720,
            seq: 1,
            format: FrameFormat::Jpeg,
        })
    );
}

#[tokio::test]
async fn cdp_transport_and_driver_preserve_frame_integrity_under_select_cancellation() {
    use tokio::io::AsyncWriteExt;

    // 1. Verify NulDelimitedCdpTransport::send() is atomic under tokio::select! cancellation even
    //    when the underlying stream is backpressured (8-byte duplex buffer < message length).
    let (client_stream, peer_stream) = tokio::io::duplex(8);
    let tx_transport = Arc::new(NulDelimitedCdpTransport::from_stream(client_stream));
    let rx_transport = Arc::new(NulDelimitedCdpTransport::from_stream(peer_stream));

    let msg1 = json!({
        "id": 1,
        "method": "Page.navigate",
        "params": { "url": "https://example.internal/select-cancel-test-1" }
    })
    .to_string();
    let msg2 = json!({
        "id": 2,
        "method": "Page.screencastFrameAck",
        "params": { "sessionId": 42 }
    })
    .to_string();

    // Cancel `send(msg1)` while the dedicated writer task is blocked on the 8-byte duplex buffer.
    let cancel_notify = Arc::new(tokio::sync::Notify::new());
    let notify_trigger = Arc::clone(&cancel_notify);
    let trigger_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        notify_trigger.notify_one();
    });

    let cancelled = tokio::select! {
        biased;
        () = cancel_notify.notified() => true,
        res = tx_transport.send(msg1.clone()) => {
            res.expect("unexpected send error");
            false
        }
    };
    trigger_task.await.unwrap();
    assert!(
        cancelled,
        "expected send(msg1) to be cancelled while blocked on 8-byte duplex buffer"
    );

    // Concurrently send msg2 while draining peer side; BOTH msg1 and msg2 must arrive as intact,
    // NUL-delimited JSON frames with zero torn writes or concatenation.
    let tx_clone = Arc::clone(&tx_transport);
    let msg2_clone = msg2.clone();
    let send2_task = tokio::spawn(async move { tx_clone.send(msg2_clone).await });

    let got1 = tokio::time::timeout(Duration::from_secs(2), rx_transport.recv())
        .await
        .expect("timed out receiving msg1")
        .unwrap()
        .expect("expected msg1 frame");
    let got2 = tokio::time::timeout(Duration::from_secs(2), rx_transport.recv())
        .await
        .expect("timed out receiving msg2")
        .unwrap()
        .expect("expected msg2 frame");
    send2_task.await.unwrap().unwrap();

    assert_eq!(got1, msg1);
    assert_eq!(got2, msg2);

    // 2. Verify CdpDriver::recv_raw_frame() + process_raw_frame() under tokio::select! biased:
    //    - Cancelling recv_raw_frame() mid-frame (before trailing '\0') preserves buffered bytes.
    //    - Outbound CDP responses (apply_child_target_policies, ack_screencast_frame,
    //      cancel_download) execute outside select! and are never dropped or corrupted by
    //      concurrent higher-priority input events.
    let (driver_stream, peer_raw) = tokio::io::duplex(32);
    let (peer_read, mut peer_write) = tokio::io::split(peer_raw);
    let peer_rx = Arc::new(NulDelimitedCdpTransport::new(peer_read, tokio::io::sink()));

    let driver_transport: Arc<dyn CdpTransport> =
        Arc::new(NulDelimitedCdpTransport::from_stream(driver_stream));
    let driver = CdpDriver::new(driver_transport);
    let meta = test_metadata();
    let policy = RemoteBrowserTransferPolicy {
        clipboard: RemoteBrowserClipboardMode::Disabled,
        upload: false,
        download: false,
        print: false,
        ..Default::default()
    };
    let mut media = AdaptiveMediaController::new(AdaptiveMediaConfig::default(), 1280, 720);

    let attach_frame = json!({
        "method": "Target.attachedToTarget",
        "params": {
            "sessionId": "page-cancel-safe",
            "targetInfo": { "targetId": "t1", "type": "page", "url": "about:blank" }
        }
    })
    .to_string();
    let screencast_frame = json!({
        "method": "Page.screencastFrame",
        "sessionId": "page-cancel-safe",
        "params": {
            "data": "/9j/4AAQ",
            "metadata": { "deviceWidth": 1280, "deviceHeight": 720 },
            "sessionId": 77
        }
    })
    .to_string();
    let download_frame = json!({
        "method": "Browser.downloadWillBegin",
        "params": { "guid": "dl-cancel-safe-1" }
    })
    .to_string();

    // Write only the first partial chunk of `attach_frame` (smaller than the 32-byte duplex
    // buffer, with no NUL terminator yet).
    let split_at = 24.min(attach_frame.len() / 2);
    peer_write
        .write_all(&attach_frame.as_bytes()[..split_at])
        .await
        .unwrap();
    peer_write.flush().await.unwrap();

    // Let `driver.recv_raw_frame()` pull the 24-byte partial chunk into its internal `pending`
    // buffer, then cancel it before the trailing NUL terminator arrives.
    let (input_tx, mut input_rx) = mpsc::channel::<RbiClientMessage>(8);
    let delayed_tx = input_tx.clone();
    let ping_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        delayed_tx
            .send(RbiClientMessage::Ping { ts: Some(1) })
            .await
            .unwrap();
    });
    let saw_ping = tokio::select! {
        biased;
        Some(RbiClientMessage::Ping { ts: Some(1) }) = input_rx.recv() => true,
        _ = driver.recv_raw_frame() => {
            panic!("recv_raw_frame must not complete before NUL terminator");
        }
    };
    ping_task.await.unwrap();
    assert!(saw_ping);

    // Spawn a peer task that finishes writing the rest of `attach_frame`, followed by
    // `screencast_frame` and `download_frame`, while concurrently draining all outbound CDP
    // commands emitted by the driver (needed because the duplex buffer is only 32 bytes).
    let peer_rx_clone = Arc::clone(&peer_rx);
    let collector_task = tokio::spawn(async move {
        let mut cmds = Vec::new();
        while let Ok(Some(raw)) = tokio::time::timeout(Duration::from_secs(2), peer_rx_clone.recv())
            .await
            .unwrap()
        {
            let v: Value = serde_json::from_str(&raw)
                .expect("every outbound CDP command must be valid intact JSON");
            cmds.push(v);
            if cmds.iter().any(|c| c["method"] == "Browser.cancelDownload") {
                break;
            }
        }
        cmds
    });

    let writer_task = tokio::spawn(async move {
        peer_write
            .write_all(&attach_frame.as_bytes()[split_at..])
            .await
            .unwrap();
        peer_write.write_all(&[0u8]).await.unwrap();
        peer_write
            .write_all(screencast_frame.as_bytes())
            .await
            .unwrap();
        peer_write.write_all(&[0u8]).await.unwrap();
        peer_write
            .write_all(download_frame.as_bytes())
            .await
            .unwrap();
        peer_write.write_all(&[0u8]).await.unwrap();
        peer_write.flush().await.unwrap();
        peer_write
    });

    // Interleave higher-priority input notifications while processing all 3 CDP events using the
    // exact cancel-safe pattern from `drive_admitted_session()`.
    input_tx
        .send(RbiClientMessage::Ping { ts: Some(2) })
        .await
        .unwrap();
    let mut events = Vec::new();
    while events.len() < 3 {
        tokio::select! {
            biased;
            Some(_msg) = input_rx.recv() => {}
            raw = driver.recv_raw_frame() => {
                let raw = raw.unwrap().expect("expected raw CDP frame");
                if let Some(evt) = driver
                    .process_raw_frame(&raw, &policy, &meta, &mut media)
                    .await
                    .unwrap()
                {
                    events.push(evt);
                }
            }
        }
    }

    let _peer_write = writer_task.await.unwrap();
    let outbound_cmds = collector_task.await.unwrap();

    assert!(matches!(
        events[0],
        CdpDriverEvent::ChildTargetAttached {
            is_primary_page: true,
            ..
        }
    ));
    assert!(matches!(events[1], CdpDriverEvent::Frame(_)));
    assert_eq!(
        events[2],
        CdpDriverEvent::TransferBlocked(TransferChannel::Download)
    );

    let methods: Vec<&str> = outbound_cmds
        .iter()
        .filter_map(|c| c["method"].as_str())
        .collect();
    assert!(
        methods.contains(&"Page.enable")
            && methods.contains(&"Page.setInterceptFileChooserDialog")
            && methods.contains(&"Runtime.addBinding")
            && methods.contains(&"Page.addScriptToEvaluateOnNewDocument")
            && methods.contains(&"Page.screencastFrameAck")
            && methods.contains(&"Browser.cancelDownload"),
        "expected all outbound CDP responses to arrive intact, got {methods:?}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn manager_streams_wrbi_v2_h264_with_gop_shedding_and_automatic_v1_fallback() {
    use std::path::PathBuf;

    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixListener;
    use warpgate_rbi::{WRBI_V2_FORMAT_H264_ANNEX_B, decode_wrbi_v2_header};
    use warpgate_rbi_broker::{GuestMediaAuFrame, write_media_au_frame};

    struct MediaMockSandboxLauncher {
        inner: MockSandboxLauncher,
        media_uds_path: PathBuf,
    }

    #[async_trait::async_trait]
    impl RbiSandboxLauncher for MediaMockSandboxLauncher {
        async fn launch(
            &self,
            session_id: Uuid,
            options: &TargetRemoteBrowserOptions,
            metadata: &SessionMetadata,
            viewport: (u16, u16),
            resolved_auth: warpgate_rbi::ResolvedEgressAuth,
        ) -> Result<RbiSandboxInstance, RbiError> {
            let inst = self
                .inner
                .launch(session_id, options, metadata, viewport, resolved_auth)
                .await?;
            Ok(inst.with_media_uds_path(Some(self.media_uds_path.clone())))
        }
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let media_sock = tmp.path().join("guest-media.sock");
    let media_listener = UnixListener::bind(&media_sock).unwrap();

    let (_dir, services) = make_test_services().await;
    let inner_launcher = MockSandboxLauncher::new(Some("page-v2-1"));
    let launcher = Arc::new(MediaMockSandboxLauncher {
        inner: inner_launcher,
        media_uds_path: media_sock.clone(),
    });
    let manager = RbiClientManager::with_launcher(RbiManagerConfig::default(), launcher.clone());

    let user_id = UserId(Uuid::new_v4());
    let auth_user = make_full_user(user_id, "wrbi-v2-user");
    let target = make_rbi_target("v2-app", "https://corp.internal/app");

    let sid = manager
        .create_session(
            &services,
            make_rbi_auth(user_id, "wrbi-v2-user", target),
            None,
            None,
            Some((1280, 720)),
            allow_post_approval_check(),
        )
        .await
        .unwrap();

    let mut peer = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = launcher.inner.take_peer(sid.0).await {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Drain initial setup commands (including initial WRBI v1 Page.startScreencast).
    let mut saw_initial_screencast = false;
    for _ in 0..12 {
        let cmd = recv_cdp_cmd(&mut peer).await;
        if cmd["method"] == "Page.startScreencast" {
            saw_initial_screencast = true;
        }
    }
    assert!(saw_initial_screencast);

    let session = manager.lookup_user_session(sid, &auth_user).await.unwrap();
    let _ = session.drain_buffer().await;

    let keyframe_1 = vec![
        0, 0, 0, 1, 0x67, 0x42, 0xE0, 0x1F, // SPS
        0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // PPS
        0, 0, 0, 1, 0x65, 0x88, 0x84, // IDR
    ];
    let delta_1 = vec![0, 0, 0, 1, 0x41, 0x9A, 0x11];
    let delta_after_req = vec![0, 0, 0, 1, 0x41, 0x9A, 0x22];
    let keyframe_2 = vec![0, 0, 0, 1, 0x65, 0x88, 0x99];

    let send_second_batch = Arc::new(tokio::sync::Notify::new());
    let send_second_waiter = Arc::clone(&send_second_batch);
    let kf1_clone = keyframe_1.clone();
    let d1_clone = delta_1.clone();
    let d2_clone = delta_after_req.clone();
    let kf2_clone = keyframe_2.clone();
    let guest_media_task = tokio::spawn(async move {
        let (mut stream, _) = media_listener.accept().await.unwrap();
        // Leading delta before first keyframe must be ignored on activation.
        write_media_au_frame(
            &mut stream,
            &GuestMediaAuFrame {
                width: 1280,
                height: 720,
                timestamp_ms: 10,
                annex_b: vec![0, 0, 0, 1, 0x41, 0x9A, 0x00],
            },
        )
        .await
        .unwrap();
        write_media_au_frame(
            &mut stream,
            &GuestMediaAuFrame {
                width: 1280,
                height: 720,
                timestamp_ms: 50,
                annex_b: kf1_clone,
            },
        )
        .await
        .unwrap();
        write_media_au_frame(
            &mut stream,
            &GuestMediaAuFrame {
                width: 1280,
                height: 720,
                timestamp_ms: 90,
                annex_b: d1_clone,
            },
        )
        .await
        .unwrap();
        stream.flush().await.unwrap();

        // Wait until test sends RequestKeyframe, then emit a delta (must be shed) + keyframe 2.
        send_second_waiter.notified().await;
        write_media_au_frame(
            &mut stream,
            &GuestMediaAuFrame {
                width: 1280,
                height: 720,
                timestamp_ms: 130,
                annex_b: d2_clone,
            },
        )
        .await
        .unwrap();
        write_media_au_frame(
            &mut stream,
            &GuestMediaAuFrame {
                width: 1280,
                height: 720,
                timestamp_ms: 170,
                annex_b: kf2_clone,
            },
        )
        .await
        .unwrap();
        stream.shutdown().await.unwrap();
    });

    // 1. Report WebCodecs H.264 capability -> activates WRBI v2 and stops CDP screencast.
    session.send_input(RbiClientMessage::MediaCapabilities {
        h264_webcodecs: true,
    });

    let stop_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(stop_cmd["method"], "Page.stopScreencast");

    // Collect the first 2 WRBI v2 frames (keyframe_1 and delta_1).
    let mut received_v2 = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while received_v2.len() < 2 {
            for msg in session.drain_buffer().await {
                if matches!(msg, RbiServerMessage::H264Frame { .. }) {
                    received_v2.push(msg);
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected 2 initial WRBI v2 frames");

    let bin0 = received_v2[0].to_binary_frame().unwrap();
    let (h0, p0) = decode_wrbi_v2_header(&bin0).unwrap();
    assert_eq!(h0.format, WRBI_V2_FORMAT_H264_ANNEX_B);
    assert!(h0.is_keyframe);
    assert_eq!(h0.width, 1280);
    assert_eq!(h0.height, 720);
    assert_eq!(h0.timestamp_ms, 50);
    assert_eq!(p0, keyframe_1.as_slice());

    let bin1 = received_v2[1].to_binary_frame().unwrap();
    let (h1, p1) = decode_wrbi_v2_header(&bin1).unwrap();
    assert!(!h1.is_keyframe);
    assert_eq!(h1.timestamp_ms, 90);
    assert_eq!(p1, delta_1.as_slice());

    // 2. RequestKeyframe causes GopShedder to skip delta_after_req and forward only keyframe_2.
    session.send_input(RbiClientMessage::RequestKeyframe);
    tokio::time::sleep(Duration::from_millis(30)).await;
    send_second_batch.notify_one();

    let mut post_req = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while post_req.is_empty() {
            for msg in session.drain_buffer().await {
                if matches!(msg, RbiServerMessage::H264Frame { .. }) {
                    post_req.push(msg);
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected keyframe_2 after RequestKeyframe");

    guest_media_task.await.unwrap();

    assert_eq!(
        post_req.len(),
        1,
        "delta_after_req must be skipped by GopShedder"
    );
    let bin2 = post_req[0].to_binary_frame().unwrap();
    let (h2, p2) = decode_wrbi_v2_header(&bin2).unwrap();
    assert!(h2.is_keyframe);
    assert_eq!(h2.timestamp_ms, 170);
    assert_eq!(p2, keyframe_2.as_slice());

    // 3. When the guest media stream closes, manager automatically falls back to WRBI v1 CDP screencast.
    let fallback_cmd = recv_cdp_cmd(&mut peer).await;
    assert_eq!(fallback_cmd["method"], "Page.startScreencast");

    session.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn manager_h264_outbox_saturation_and_cursor_eviction_preserve_gop_integrity() {
    use std::path::PathBuf;

    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixListener;
    use warpgate_rbi::decode_wrbi_v2_header;
    use warpgate_rbi_broker::{GuestMediaAuFrame, write_media_au_frame};

    struct MediaMockSandboxLauncher {
        inner: MockSandboxLauncher,
        media_uds_path: PathBuf,
    }

    #[async_trait::async_trait]
    impl RbiSandboxLauncher for MediaMockSandboxLauncher {
        async fn launch(
            &self,
            session_id: Uuid,
            options: &TargetRemoteBrowserOptions,
            metadata: &SessionMetadata,
            viewport: (u16, u16),
            resolved_auth: warpgate_rbi::ResolvedEgressAuth,
        ) -> Result<RbiSandboxInstance, RbiError> {
            let inst = self
                .inner
                .launch(session_id, options, metadata, viewport, resolved_auth)
                .await?;
            Ok(inst.with_media_uds_path(Some(self.media_uds_path.clone())))
        }
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let media_sock = tmp.path().join("guest-media-gop.sock");
    let media_listener = UnixListener::bind(&media_sock).unwrap();

    let (_dir, services) = make_test_services().await;
    let inner_launcher = MockSandboxLauncher::new(Some("page-gop-1"));
    let launcher = Arc::new(MediaMockSandboxLauncher {
        inner: inner_launcher,
        media_uds_path: media_sock.clone(),
    });
    let cfg = RbiManagerConfig {
        max_buffered_frames: 2,
        ..RbiManagerConfig::default()
    };
    let manager = RbiClientManager::with_launcher(cfg, launcher.clone());

    let user_id = UserId(Uuid::new_v4());
    let auth_user = make_full_user(user_id, "wrbi-gop-user");
    let target = make_rbi_target("v2-gop-app", "https://corp.internal/app");

    let sid = manager
        .create_session(
            &services,
            make_rbi_auth(user_id, "wrbi-gop-user", target),
            None,
            None,
            Some((1280, 720)),
            allow_post_approval_check(),
        )
        .await
        .unwrap();

    let mut peer = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = launcher.inner.take_peer(sid.0).await {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // With H.264 transport available, Page.startScreencast is deferred by the 400ms grace timer,
    // so only the 11 initial policy/viewport/navigation commands are emitted before MediaCapabilities.
    for _ in 0..11 {
        let _ = recv_cdp_cmd(&mut peer).await;
    }

    let session = manager.lookup_user_session(sid, &auth_user).await.unwrap();
    let _ = session.drain_buffer().await;

    let kf = |tag: u8| {
        vec![
            0, 0, 0, 1, 0x67, 0x42, 0xE0, 0x1F, // SPS
            0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // PPS
            0, 0, 0, 1, 0x65, 0x88, tag, // IDR
        ]
    };
    let delta = |tag: u8| vec![0, 0, 0, 1, 0x41, 0x9A, tag];

    let step_after_sat_drain = Arc::new(tokio::sync::Notify::new());
    let step_after_sat_drain_w = Arc::clone(&step_after_sat_drain);
    let step_before_cursor = Arc::new(tokio::sync::Notify::new());
    let step_before_cursor_w = Arc::clone(&step_before_cursor);
    let step_after_cursor = Arc::new(tokio::sync::Notify::new());
    let step_after_cursor_w = Arc::clone(&step_after_cursor);
    let step_before_kf4 = Arc::new(tokio::sync::Notify::new());
    let step_before_kf4_w = Arc::clone(&step_before_kf4);

    let kf1 = kf(0x01);
    let p1 = delta(0x11);
    let p2 = delta(0x12);
    let p3 = delta(0x13);
    let p4 = delta(0x14);
    let kf2 = kf(0x02);
    let kf3 = kf(0x03);
    let p5 = delta(0x15);
    let p6 = delta(0x16);
    let kf4 = kf(0x04);

    let guest_media_task = tokio::spawn(async move {
        let (mut stream, _) = media_listener.accept().await.unwrap();

        // Batch 1: Fill the 2-frame outbox (KF1, P1) and send extra deltas (P2, P3) that must be
        // dropped before enqueue without evicting KF1.
        for (ts, payload) in [(10, kf1), (20, p1), (30, p2), (40, p3)] {
            write_media_au_frame(
                &mut stream,
                &GuestMediaAuFrame {
                    width: 1280,
                    height: 720,
                    timestamp_ms: ts,
                    annex_b: payload,
                },
            )
            .await
            .unwrap();
        }
        stream.flush().await.unwrap();

        // Batch 2: After outbox is drained, send delta P4 (must be shed by gop_shedder) then KF2.
        step_after_sat_drain_w.notified().await;
        for (ts, payload) in [(50, p4), (60, kf2)] {
            write_media_au_frame(
                &mut stream,
                &GuestMediaAuFrame {
                    width: 1280,
                    height: 720,
                    timestamp_ms: ts,
                    annex_b: payload,
                },
            )
            .await
            .unwrap();
        }
        stream.flush().await.unwrap();

        // Batch 3: Refill the 2-frame outbox with (KF3, P5) so CursorChanged evicts KF3.
        step_before_cursor_w.notified().await;
        for (ts, payload) in [(70, kf3), (80, p5)] {
            write_media_au_frame(
                &mut stream,
                &GuestMediaAuFrame {
                    width: 1280,
                    height: 720,
                    timestamp_ms: ts,
                    annex_b: payload,
                },
            )
            .await
            .unwrap();
        }
        stream.flush().await.unwrap();

        // Batch 4: After CursorChanged non-eviction + drain, send P6 (must NOT be shed),
        // then after drain send KF4.
        step_after_cursor_w.notified().await;
        write_media_au_frame(
            &mut stream,
            &GuestMediaAuFrame {
                width: 1280,
                height: 720,
                timestamp_ms: 90,
                annex_b: p6,
            },
        )
        .await
        .unwrap();
        stream.flush().await.unwrap();

        step_before_kf4_w.notified().await;
        write_media_au_frame(
            &mut stream,
            &GuestMediaAuFrame {
                width: 1280,
                height: 720,
                timestamp_ms: 100,
                annex_b: kf4,
            },
        )
        .await
        .unwrap();
        stream.shutdown().await.unwrap();
    });

    // Activate WRBI v2 H.264 transport within the 400ms grace window (no Page.startScreencast
    // was started, so no Page.stopScreencast is needed).
    session.send_input(RbiClientMessage::MediaCapabilities {
        h264_webcodecs: true,
    });

    // Wait for Batch 1 to saturate the 2-frame outbox and process P2/P3.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if session.outbox_stats().await.queued_droppable == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected 2 queued H.264 frames in outbox");
    // Give the loop a moment to process P2 and P3 while the outbox is full.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Drain outbox: KF1 MUST still be first (not evicted by P2/P3), followed by P1.
    let batch1_frames: Vec<_> = session
        .drain_buffer()
        .await
        .into_iter()
        .filter(|m| matches!(m, RbiServerMessage::H264Frame { .. }))
        .collect();
    assert_eq!(
        batch1_frames.len(),
        2,
        "outbox saturation must retain KF1 and P1 without evicting KF1"
    );
    let (h0, _) = decode_wrbi_v2_header(&batch1_frames[0].to_binary_frame().unwrap()).unwrap();
    let (h1, _) = decode_wrbi_v2_header(&batch1_frames[1].to_binary_frame().unwrap()).unwrap();
    assert!(h0.is_keyframe, "first queued frame must remain a keyframe");
    assert_eq!(h0.timestamp_ms, 10);
    assert!(!h1.is_keyframe);
    assert_eq!(h1.timestamp_ms, 20);
    assert_eq!(
        session.dropped_frames(),
        0,
        "pre-checked delta drop must not evict from outbox"
    );

    // Batch 2: Even though outbox is now empty, gop_shedder must shed P4 and only forward KF2.
    step_after_sat_drain.notify_one();
    let mut batch2_frames = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while batch2_frames.is_empty() {
            for msg in session.drain_buffer().await {
                if matches!(msg, RbiServerMessage::H264Frame { .. }) {
                    batch2_frames.push(msg);
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected KF2 after outbox-saturation GOP shedding");
    assert_eq!(batch2_frames.len(), 1, "P4 must be shed by gop_shedder");
    let (h2, _) = decode_wrbi_v2_header(&batch2_frames[0].to_binary_frame().unwrap()).unwrap();
    assert!(h2.is_keyframe);
    assert_eq!(h2.timestamp_ms, 60);

    // Batch 3: Fill the 2-frame outbox with (KF3, P5), then send CursorChanged to trigger eviction.
    step_before_cursor.notify_one();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if session.outbox_stats().await.queued_droppable == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected KF3 + P5 to fill outbox before CursorChanged");

    peer.outbound_events
        .send(
            json!({
                "method": "Runtime.bindingCalled",
                "sessionId": "page-gop-1",
                "params": {
                    "name": "__warpgateCursor",
                    "payload": "pointer",
                    "executionContextId": 1
                }
            })
            .to_string(),
        )
        .await
        .unwrap();

    // CursorChanged must NOT evict KF3 from the full outbox; it is held in pending_cursor
    // until outbox space frees up, keeping dropped_frames == 0.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        session.dropped_frames(),
        0,
        "CursorChanged must never evict queued H.264 frames"
    );

    // Drain outbox: BOTH KF3 (ts=70) and P5 (ts=80) remain intact.
    let drained_after_cursor = session.drain_buffer().await;
    let batch3_ts: Vec<u32> = drained_after_cursor
        .iter()
        .filter_map(|m| match m {
            RbiServerMessage::H264Frame { timestamp_ms, .. } => Some(*timestamp_ms),
            _ => None,
        })
        .collect();
    assert_eq!(
        batch3_ts,
        vec![70, 80],
        "KF3 and P5 must remain intact after CursorChanged on full outbox"
    );

    // Batch 4: Because CursorChanged never evicted a video frame or triggered GopShedder,
    // P6 (ts=90) is forwarded AND the pending cursor ("pointer") flushes cleanly.
    step_after_cursor.notify_one();
    let mut batch4_p6 = None;
    let mut saw_pointer_cursor = false;
    tokio::time::timeout(Duration::from_secs(2), async {
        while batch4_p6.is_none() || !saw_pointer_cursor {
            for msg in session.drain_buffer().await {
                match msg {
                    RbiServerMessage::H264Frame { .. } => batch4_p6 = Some(msg),
                    RbiServerMessage::CursorChanged { cursor } if cursor == "pointer" => {
                        saw_pointer_cursor = true;
                    }
                    _ => {}
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected P6 and flushed CursorChanged without GOP freeze");

    let (h_p6, _) = decode_wrbi_v2_header(&batch4_p6.unwrap().to_binary_frame().unwrap()).unwrap();
    assert!(!h_p6.is_keyframe);
    assert_eq!(h_p6.timestamp_ms, 90);
    assert!(saw_pointer_cursor);

    // Then KF4 (ts=100) also arrives cleanly.
    step_before_kf4.notify_one();
    let mut batch4_kf4 = None;
    tokio::time::timeout(Duration::from_secs(2), async {
        while batch4_kf4.is_none() {
            for msg in session.drain_buffer().await {
                if matches!(msg, RbiServerMessage::H264Frame { .. }) {
                    batch4_kf4 = Some(msg);
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected KF4 after P6");

    guest_media_task.await.unwrap();

    let (h_kf4, _) =
        decode_wrbi_v2_header(&batch4_kf4.unwrap().to_binary_frame().unwrap()).unwrap();
    assert!(h_kf4.is_keyframe);
    assert_eq!(h_kf4.timestamp_ms, 100);

    session.abort();
}

// ---------------------------------------------------------------------------
// Remote RBI Broker (QUIC+mTLS): multiplexed 0x01/0x02/0x03 & BrokerPool
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
struct RemoteBrokerTestPki {
    ca_cert_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    rogue_server_cert_pem: Vec<u8>,
    rogue_server_key_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl RemoteBrokerTestPki {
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

        let (ca_cert_pem, ca_issuer) = make_ca("Warpgate RBI Remote Test CA");
        let (_rogue_ca_pem, rogue_issuer) = make_ca("Rogue Worker CA");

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
        let (rogue_server_cert_pem, rogue_server_key_pem) = sign_leaf(
            server_name,
            vec![server_name.to_owned()],
            ExtendedKeyUsagePurpose::ServerAuth,
            &rogue_issuer,
        );
        let (client_cert_pem, client_key_pem) = sign_leaf(
            "warpgate-gateway.local",
            vec!["warpgate-gateway.local".to_owned()],
            ExtendedKeyUsagePurpose::ClientAuth,
            &ca_issuer,
        );

        Self {
            ca_cert_pem,
            server_cert_pem,
            server_key_pem,
            rogue_server_cert_pem,
            rogue_server_key_pem,
            client_cert_pem,
            client_key_pem,
        }
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn remote_quic_multiplexes_control_cdp_pipe_and_egress_tunnel_back_over_single_connection() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
    use warpgate_rbi::{
        DnsResolver, EgressPolicy, EgressProxy, EgressProxyError, RemoteBrokerEndpointConfig,
        RemoteQuicBrokerClient, UpstreamConnector, build_guest_session_config,
        perform_guest_handshake_on_stream,
    };
    use warpgate_rbi_broker::{
        BrokerConfig, BrokerService, CgroupManager, DEFAULT_HEARTBEAT_TTL, DEFAULT_SOCKET_MODE,
        GuestHandshakeAck, GuestSessionConfig, MockContainerRuntime, PeerAuthPolicy,
        RemoteQuicBrokerListener, RemoteQuicTlsConfig, SessionProfile, read_frame, write_frame,
    };

    struct StaticDnsResolver {
        records: HashMap<String, Vec<IpAddr>>,
    }

    #[async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressProxyError> {
            self.records
                .get(&host.to_ascii_lowercase())
                .cloned()
                .ok_or_else(|| EgressProxyError::DnsResolutionFailed {
                    host: host.to_owned(),
                    message: "no static test record".to_owned(),
                })
        }
    }

    struct StaticRedirectConnector {
        target_pinned: SocketAddr,
        local_upstream: SocketAddr,
    }

    #[async_trait]
    impl UpstreamConnector for StaticRedirectConnector {
        async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream> {
            assert_eq!(
                addr, self.target_pinned,
                "EgressProxy must connect to pinned public IP"
            );
            TcpStream::connect(self.local_upstream).await
        }
    }

    // 1. Local mock HTTP upstream representing `http://app.internal` (pinned to 203.0.113.10:80).
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.unwrap();
        let mut req_buf = [0u8; 1024];
        let n = stream.read(&mut req_buf).await.unwrap();
        let req_text = String::from_utf8_lossy(&req_buf[..n]);
        assert!(
            req_text.contains("GET /hello HTTP/1.1"),
            "unexpected upstream request: {req_text}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nhello-from-target")
            .await
            .unwrap();
        let _ = stream.shutdown().await;
    });

    // 2. Start remote QUIC+mTLS broker listener on localhost.
    let pki = RemoteBrokerTestPki::generate("worker-mux.local");
    let tmp = tempfile::TempDir::new().unwrap();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(MockContainerRuntime::new());
    let broker_cfg = BrokerConfig {
        socket_path: tmp.path().join("broker.sock"),
        socket_mode: DEFAULT_SOCKET_MODE,
        peer_auth: PeerAuthPolicy::allow_uids(vec![0]),
        vsock_dir: tmp.path().join("vsock"),
        egress_dir: tmp.path().join("egress"),
        max_lease_ttl: Duration::from_secs(3600),
        heartbeat_ttl: DEFAULT_HEARTBEAT_TTL,
        reconcile_interval: Duration::from_secs(60),
        max_sessions: 8,
        warm_pool_size: 0,
    };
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
    let broker_addr = listener.local_addr();
    let server_handle = listener.start_background();

    // 3. Build Warpgate RemoteQuicBrokerClient and establish a single QUIC+mTLS connection.
    let client_cfg = RemoteBrokerEndpointConfig {
        name: "worker-mux".to_owned(),
        addr: broker_addr,
        server_name: "worker-mux.local".to_owned(),
        ca_cert_pem: pki.ca_cert_pem.clone(),
        client_cert_pem: pki.client_cert_pem.clone(),
        client_key_pem: pki.client_key_pem.clone(),
        management_ips: Vec::new(),
    };
    let client = Arc::new(RemoteQuicBrokerClient::new(client_cfg).unwrap());
    let initial_conn = client.connect().await.unwrap();
    let single_conn_id = initial_conn.stable_id();

    // 4. Register Warpgate-resident EgressProxy for `session_id` (allows `http://app.internal`, denies `evil.example`).
    let session_id = Uuid::new_v4();
    let target_opts = TargetRemoteBrowserOptions {
        url: "http://app.internal/".to_owned(),
        allowed_origins: Vec::new(),
        allow_private_egress: false,
        tls: Tls::default(),
        transfer_policy: RemoteBrowserTransferPolicy::default(),
        session_limits: RemoteBrowserSessionLimits::default(),
        egress_auth: Default::default(),
    };
    let meta = SessionMetadata {
        session_id: TargetSessionId(session_id),
        user_id: UserId(Uuid::new_v4()),
        target_id: TargetId(Uuid::new_v4()),
        target_name: "remote-mux-app".to_owned(),
    };
    let policy = EgressPolicy::from_target_options(&target_opts, meta).unwrap();
    let mut records = HashMap::new();
    records.insert(
        "app.internal".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
    );
    records.insert(
        "evil.example".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))],
    );
    let proxy = Arc::new(
        EgressProxy::with_resolver_and_connector(
            policy,
            Arc::new(StaticDnsResolver { records }),
            Arc::new(StaticRedirectConnector {
                target_pinned: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 80),
                local_upstream: upstream_addr,
            }),
        )
        .unwrap(),
    );
    client.register_session_egress(session_id, proxy);

    // 5. Stream 0x01 (Control/Heartbeat): SpawnSession + HeartbeatLease.
    let spawned = client
        .spawn_session(session_id, SessionProfile::Standard)
        .await
        .unwrap();
    let cap = client.heartbeat_lease(session_id).await.unwrap();
    assert_eq!(cap.active_sessions, 1);
    assert_eq!(cap.max_sessions, 8);

    // 6. Stream 0x02 (CDP Pipe): Mock guest handles single-shot handshake + 2 NUL-delimited CDP frames.
    let guest_control_path = spawned.vsock_uds_path.clone();
    if let Some(parent) = guest_control_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let _ = std::fs::remove_file(&guest_control_path);
    let guest_listener = UnixListener::bind(&guest_control_path).unwrap();
    let guest_task = tokio::spawn(async move {
        let (mut stream, _) = guest_listener.accept().await.unwrap();
        let cfg = read_frame::<_, GuestSessionConfig>(&mut stream)
            .await
            .unwrap()
            .expect("expected GuestSessionConfig");
        assert_eq!(cfg.session_id, session_id);
        write_frame(
            &mut stream,
            &GuestHandshakeAck {
                session_id,
                policy_path: PathBuf::from("/tmp/rbi.json"),
                ca_cert_path: None,
            },
        )
        .await
        .unwrap();

        // Serve 2 NUL-delimited CDP requests over the same persistent 0x02 stream.
        for expected_id in [1u64, 2u64] {
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            loop {
                stream.read_exact(&mut b).await.unwrap();
                if b[0] == 0 {
                    break;
                }
                buf.push(b[0]);
            }
            let req: Value = serde_json::from_slice(&buf).unwrap();
            assert_eq!(req["id"].as_u64(), Some(expected_id));
            let reply = json!({
                "id": expected_id,
                "result": { "ok": true, "method": req["method"] }
            })
            .to_string();
            stream.write_all(reply.as_bytes()).await.unwrap();
            stream.write_all(&[0u8]).await.unwrap();
            stream.flush().await.unwrap();
        }
    });

    let guest_cfg = build_guest_session_config(session_id, &target_opts, (1280, 720), None);
    let raw_cdp_stream = client.open_cdp_stream(session_id).await.unwrap();
    let cdp_stream = perform_guest_handshake_on_stream(raw_cdp_stream, &guest_cfg)
        .await
        .unwrap();
    let cdp_transport = NulDelimitedCdpTransport::from_stream(cdp_stream);

    cdp_transport
        .send(json!({"id": 1, "method": "Target.getTargets"}).to_string())
        .await
        .unwrap();
    let cdp_reply_1: Value =
        serde_json::from_str(&cdp_transport.recv().await.unwrap().unwrap()).unwrap();
    assert_eq!(cdp_reply_1["id"], 1);
    assert_eq!(cdp_reply_1["result"]["method"], "Target.getTargets");

    // 7. Stream 0x03 (Egress Tunnel-Back -> EgressProxy::handle_stream) while 0x02 is still open!
    let remote_egress_uds = service.remote_egress_uds_path(session_id);

    // 7a. Allowed origin (`http://app.internal/hello`) -> 200 OK from Warpgate EgressProxy.
    let mut allowed_guest_egress = UnixStream::connect(&remote_egress_uds).await.unwrap();
    allowed_guest_egress
        .write_all(b"GET http://app.internal/hello HTTP/1.1\r\nHost: app.internal\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut allowed_resp = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        allowed_guest_egress.read_to_end(&mut allowed_resp),
    )
    .await
    .expect("allowed 0x03 egress tunnel timed out")
    .unwrap();
    let allowed_text = String::from_utf8_lossy(&allowed_resp);
    assert!(
        allowed_text.starts_with("HTTP/1.1 200 OK") && allowed_text.contains("hello-from-target"),
        "expected 200 OK with target body via 0x03 egress tunnel, got: {allowed_text}"
    );

    // 7b. Disallowed origin (`http://evil.example/steal`) -> 403 Forbidden from Warpgate EgressProxy.
    let mut blocked_guest_egress = UnixStream::connect(&remote_egress_uds).await.unwrap();
    blocked_guest_egress
        .write_all(b"GET http://evil.example/steal HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut blocked_resp = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        blocked_guest_egress.read_to_end(&mut blocked_resp),
    )
    .await
    .expect("blocked 0x03 egress tunnel timed out")
    .unwrap();
    let blocked_text = String::from_utf8_lossy(&blocked_resp);
    assert!(
        blocked_text.starts_with("HTTP/1.1 403"),
        "expected 403 Forbidden for disallowed origin over 0x03 egress tunnel, got: {blocked_text}"
    );

    // 8. Continue using 0x01 Heartbeat AND the same open 0x02 CDP pipe on the SAME QUIC connection.
    let cap2 = client.heartbeat_lease(session_id).await.unwrap();
    assert_eq!(cap2.active_sessions, 1);

    cdp_transport
        .send(json!({"id": 2, "method": "Page.reload"}).to_string())
        .await
        .unwrap();
    let cdp_reply_2: Value =
        serde_json::from_str(&cdp_transport.recv().await.unwrap().unwrap()).unwrap();
    assert_eq!(cdp_reply_2["id"], 2);
    assert_eq!(cdp_reply_2["result"]["method"], "Page.reload");

    // Verify all 0x01, 0x02, and 0x03 streams ran over the single QUIC+mTLS connection.
    assert_eq!(client.connect().await.unwrap().stable_id(), single_conn_id);

    guest_task.await.unwrap();
    upstream_task.await.unwrap();
    let _ = cdp_transport.close().await;
    client.destroy_session(session_id).await.unwrap();
    client.unregister_session_egress(session_id);
    client.shutdown().await;
    server_handle.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn broker_pool_selects_least_loaded_healthy_worker_over_quic_mtls() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use warpgate_rbi::{BrokerPool, BrokerTransport, RemoteBrokerEndpointConfig};
    use warpgate_rbi_broker::{
        BrokerConfig, BrokerError, BrokerService, CgroupManager, DEFAULT_HEARTBEAT_TTL,
        DEFAULT_SOCKET_MODE, MockContainerRuntime, PeerAuthPolicy, RemoteQuicBrokerListener,
        RemoteQuicTlsConfig, SessionProfile,
    };

    let pki = RemoteBrokerTestPki::generate("worker-pool.local");

    let start_worker = |max_sessions: usize, use_rogue_cert: bool| {
        let tmp = tempfile::TempDir::new().unwrap();
        let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
        let runtime = Arc::new(MockContainerRuntime::new());
        let cfg = BrokerConfig {
            socket_path: tmp.path().join("broker.sock"),
            socket_mode: DEFAULT_SOCKET_MODE,
            peer_auth: PeerAuthPolicy::allow_uids(vec![0]),
            vsock_dir: tmp.path().join("vsock"),
            egress_dir: tmp.path().join("egress"),
            max_lease_ttl: Duration::from_secs(3600),
            heartbeat_ttl: DEFAULT_HEARTBEAT_TTL,
            reconcile_interval: Duration::from_secs(60),
            max_sessions,
            warm_pool_size: 0,
        };
        let service = Arc::new(BrokerService::new(cfg, cgroup, runtime));
        let (cert, key) = if use_rogue_cert {
            (
                pki.rogue_server_cert_pem.clone(),
                pki.rogue_server_key_pem.clone(),
            )
        } else {
            (pki.server_cert_pem.clone(), pki.server_key_pem.clone())
        };
        let tls_cfg = RemoteQuicTlsConfig::from_pem_bytes(cert, key, pki.ca_cert_pem.clone());
        let listener = RemoteQuicBrokerListener::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            &tls_cfg,
            Arc::clone(&service),
        )
        .unwrap();
        let addr = listener.local_addr();
        let handle = listener.start_background();
        (tmp, service, addr, handle)
    };

    // Worker A: unhealthy (untrusted server cert -> immediate mTLS verification failure).
    let (_tmp_a, _svc_a, addr_a, handle_a) = start_worker(8, true);
    // Worker B: saturated (1/1 active sessions, 0 available).
    let (_tmp_b, svc_b, addr_b, handle_b) = start_worker(1, false);
    svc_b
        .spawn_session(Uuid::new_v4(), SessionProfile::Standard)
        .await
        .unwrap();
    // Worker C: moderately loaded (2/4 active sessions, 2 available).
    let (_tmp_c, svc_c, addr_c, handle_c) = start_worker(4, false);
    for _ in 0..2 {
        svc_c
            .spawn_session(Uuid::new_v4(), SessionProfile::Standard)
            .await
            .unwrap();
    }
    // Worker D: least loaded (0/4 active sessions, 4 available).
    let (_tmp_d, svc_d, addr_d, handle_d) = start_worker(4, false);

    let make_transport = |name: &str, addr: SocketAddr, extra_mgmt: Vec<IpAddr>| {
        BrokerTransport::RemoteQuicMtls(RemoteBrokerEndpointConfig {
            name: name.to_owned(),
            addr,
            server_name: "worker-pool.local".to_owned(),
            ca_cert_pem: pki.ca_cert_pem.clone(),
            client_cert_pem: pki.client_cert_pem.clone(),
            client_key_pem: pki.client_key_pem.clone(),
            management_ips: extra_mgmt,
        })
    };

    let extra_mgmt_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
    let pool = BrokerPool::from_transports(vec![
        make_transport("worker-a-unhealthy", addr_a, Vec::new()),
        make_transport("worker-b-saturated", addr_b, Vec::new()),
        make_transport("worker-c-moderate", addr_c, Vec::new()),
        make_transport("worker-d-least-loaded", addr_d, vec![extra_mgmt_ip]),
    ])
    .unwrap();

    // Management IPs from all remote workers must be aggregated for ip_filter SSRF protection.
    let mgmt_ips = pool.all_management_ips();
    assert!(mgmt_ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(mgmt_ips.contains(&extra_mgmt_ip));

    // 1. Pool must skip unhealthy worker A and saturated worker B, picking least-loaded worker D (4 avail vs C's 2).
    let picked_1 = pool.select_healthy_worker().await.unwrap();
    assert!(
        picked_1.label().contains("worker-d-least-loaded"),
        "expected worker-d-least-loaded (0/4), got {}",
        picked_1.label()
    );

    // 2. Load worker D to 3/4 (1 avail) so worker C (2/4 -> 2 avail) becomes least-loaded.
    for _ in 0..3 {
        svc_d
            .spawn_session(Uuid::new_v4(), SessionProfile::Standard)
            .await
            .unwrap();
    }
    let picked_2 = pool.select_healthy_worker().await.unwrap();
    assert!(
        picked_2.label().contains("worker-c-moderate"),
        "expected worker-c-moderate (2/4) after worker-d reached 3/4, got {}",
        picked_2.label()
    );

    // 3. Saturate remaining healthy workers (C -> 4/4, D -> 4/4) -> pool reports no available worker.
    for _ in 0..2 {
        svc_c
            .spawn_session(Uuid::new_v4(), SessionProfile::Standard)
            .await
            .unwrap();
    }
    svc_d
        .spawn_session(Uuid::new_v4(), SessionProfile::Standard)
        .await
        .unwrap();
    let err = pool
        .select_healthy_worker()
        .await
        .expect_err("all workers unhealthy or saturated must return an error");
    assert!(
        matches!(err, BrokerError::Runtime(_)),
        "expected BrokerError::Runtime when no healthy worker has capacity, got {err:?}"
    );

    pool.shutdown().await;
    handle_a.shutdown().await;
    handle_b.shutdown().await;
    handle_c.shutdown().await;
    handle_d.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn remote_quic_media_tunnel_is_single_shot_and_closes_receiver_for_wrbi_v1_fallback() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use tokio::io::AsyncReadExt;
    use warpgate_rbi::{RemoteBrokerEndpointConfig, RemoteQuicBrokerClient};
    use warpgate_rbi_broker::{
        BrokerConfig, BrokerService, CgroupManager, DEFAULT_HEARTBEAT_TTL, DEFAULT_SOCKET_MODE,
        GuestMediaAuFrame, MockContainerRuntime, PeerAuthPolicy, RemoteQuicBrokerListener,
        RemoteQuicTlsConfig, SessionProfile, write_media_au_frame,
    };

    let pki = RemoteBrokerTestPki::generate("worker-media.local");
    let tmp = tempfile::TempDir::new().unwrap();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(MockContainerRuntime::new());
    let broker_cfg = BrokerConfig {
        socket_path: tmp.path().join("broker.sock"),
        socket_mode: DEFAULT_SOCKET_MODE,
        peer_auth: PeerAuthPolicy::allow_uids(vec![0]),
        vsock_dir: tmp.path().join("vsock"),
        egress_dir: tmp.path().join("egress"),
        max_lease_ttl: Duration::from_secs(3600),
        heartbeat_ttl: DEFAULT_HEARTBEAT_TTL,
        reconcile_interval: Duration::from_secs(60),
        max_sessions: 4,
        warm_pool_size: 0,
    };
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
    let broker_addr = listener.local_addr();
    let server_handle = listener.start_background();

    let client_cfg = RemoteBrokerEndpointConfig {
        name: "worker-media".to_owned(),
        addr: broker_addr,
        server_name: "worker-media.local".to_owned(),
        ca_cert_pem: pki.ca_cert_pem.clone(),
        client_cert_pem: pki.client_cert_pem.clone(),
        client_key_pem: pki.client_key_pem.clone(),
        management_ips: Vec::new(),
    };
    let client = Arc::new(RemoteQuicBrokerClient::new(client_cfg).unwrap());
    let session_id = Uuid::new_v4();
    let mut media_rx = client.register_session_media(session_id);
    client
        .spawn_session(session_id, SessionProfile::Standard)
        .await
        .unwrap();

    // 1. First 0x04 MediaTunnel claims the session and delivers H.264 Access Units.
    let (mut primary_guest, primary_broker_side) = tokio::io::duplex(4096);
    let primary_task = service
        .tunnel_media_stream(session_id, primary_broker_side)
        .await
        .unwrap();

    let au_1 = GuestMediaAuFrame {
        width: 1280,
        height: 720,
        timestamp_ms: 100,
        annex_b: vec![0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x65, 0x88],
    };
    write_media_au_frame(&mut primary_guest, &au_1)
        .await
        .unwrap();
    let received_1 = tokio::time::timeout(Duration::from_secs(3), media_rx.recv())
        .await
        .expect("timed out waiting for first 0x04 H.264 AU")
        .expect("media_rx closed prematurely");
    assert_eq!(received_1.timestamp_ms, 100);
    assert_eq!(received_1.annex_b, au_1.annex_b);

    // 2. Duplicate 0x04 MediaTunnel for the same session MUST be rejected (single-shot claim).
    let (mut dup_guest, dup_broker_side) = tokio::io::duplex(4096);
    let dup_task = service
        .tunnel_media_stream(session_id, dup_broker_side)
        .await
        .unwrap();
    let au_dup = GuestMediaAuFrame {
        width: 1280,
        height: 720,
        timestamp_ms: 999,
        annex_b: vec![0, 0, 0, 1, 0x65, 0x99],
    };
    let _ = write_media_au_frame(&mut dup_guest, &au_dup).await;
    // Warpgate resets the duplicate 0x04 stream so the broker tunnel task exits promptly.
    tokio::time::timeout(Duration::from_secs(3), dup_task)
        .await
        .expect("duplicate 0x04 media tunnel should be rejected and terminate promptly")
        .unwrap();
    let mut drain = [0u8; 16];
    let dup_eof = tokio::time::timeout(Duration::from_secs(2), dup_guest.read(&mut drain))
        .await
        .expect("duplicate guest stream should reach EOF")
        .unwrap();
    assert_eq!(dup_eof, 0);

    // Primary 0x04 stream still delivers frames unaffected, and the rejected frame (999) never arrived.
    let au_2 = GuestMediaAuFrame {
        width: 1280,
        height: 720,
        timestamp_ms: 200,
        annex_b: vec![0, 0, 0, 1, 0x41, 0x9A],
    };
    write_media_au_frame(&mut primary_guest, &au_2)
        .await
        .unwrap();
    let received_2 = tokio::time::timeout(Duration::from_secs(3), media_rx.recv())
        .await
        .expect("timed out waiting for second 0x04 H.264 AU")
        .expect("media_rx should remain open while primary 0x04 is active");
    assert_eq!(received_2.timestamp_ms, 200);

    // 3. Closing the sole 0x04 stream drops the only mpsc::Sender so `media_rx.recv()` returns None
    //    (triggering automatic WRBI v1 CDP screencast fallback in `manager.rs`).
    drop(primary_guest);
    tokio::time::timeout(Duration::from_secs(3), primary_task)
        .await
        .expect("primary 0x04 tunnel task should finish after guest closes")
        .unwrap();
    let fallback_eof = tokio::time::timeout(Duration::from_secs(3), media_rx.recv())
        .await
        .expect("closing 0x04 must drop sole sender so media_rx resolves to None");
    assert!(
        fallback_eof.is_none(),
        "expected media_rx to close (None) for WRBI v1 fallback, got {fallback_eof:?}"
    );

    client.destroy_session(session_id).await.unwrap();
    client.shutdown().await;
    server_handle.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn remote_quic_reconnect_restores_egress_tunnel_and_kernel_egress_router_after_heartbeat() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UnixStream};
    use warpgate_rbi::{
        DnsResolver, EgressPolicy, EgressProxy, EgressProxyError, RemoteBrokerEndpointConfig,
        RemoteQuicBrokerClient, UpstreamConnector,
    };
    use warpgate_rbi_broker::{
        BrokerConfig, BrokerService, CgroupManager, DEFAULT_HEARTBEAT_TTL, DEFAULT_SOCKET_MODE,
        KernelEgressRouter, MockContainerRuntime, PeerAuthPolicy, RemoteQuicBrokerListener,
        RemoteQuicTlsConfig, SessionProfile,
    };

    struct StaticDnsResolver {
        records: HashMap<String, Vec<IpAddr>>,
    }

    #[async_trait]
    impl DnsResolver for StaticDnsResolver {
        async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressProxyError> {
            self.records
                .get(&host.to_ascii_lowercase())
                .cloned()
                .ok_or_else(|| EgressProxyError::DnsResolutionFailed {
                    host: host.to_owned(),
                    message: "no static test record".to_owned(),
                })
        }
    }

    struct StaticRedirectConnector {
        target_pinned: SocketAddr,
        local_upstream: SocketAddr,
    }

    #[async_trait]
    impl UpstreamConnector for StaticRedirectConnector {
        async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream> {
            assert_eq!(addr, self.target_pinned);
            TcpStream::connect(self.local_upstream).await
        }
    }

    // Local mock HTTP upstream serving requests before and after QUIC reconnect.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        for _ in 0..3 {
            let (mut stream, _) = upstream_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let n = stream.read(&mut req_buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            let body = if req_text.contains("/before") {
                "before-reconnect"
            } else if req_text.contains("/after-uds") {
                "after-reconnect-uds"
            } else {
                "after-reconnect-router"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            let _ = stream.shutdown().await;
        }
    });

    let pki = RemoteBrokerTestPki::generate("worker-reconnect.local");
    let tmp = tempfile::TempDir::new().unwrap();
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(MockContainerRuntime::new());
    let broker_cfg = BrokerConfig {
        socket_path: tmp.path().join("broker.sock"),
        socket_mode: DEFAULT_SOCKET_MODE,
        peer_auth: PeerAuthPolicy::allow_uids(vec![0]),
        vsock_dir: tmp.path().join("vsock"),
        egress_dir: tmp.path().join("egress"),
        max_lease_ttl: Duration::from_secs(3600),
        heartbeat_ttl: DEFAULT_HEARTBEAT_TTL,
        reconcile_interval: Duration::from_secs(60),
        max_sessions: 4,
        warm_pool_size: 0,
    };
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
    let broker_addr = listener.local_addr();
    let server_handle = listener.start_background();

    let client_cfg = RemoteBrokerEndpointConfig {
        name: "worker-reconnect".to_owned(),
        addr: broker_addr,
        server_name: "worker-reconnect.local".to_owned(),
        ca_cert_pem: pki.ca_cert_pem.clone(),
        client_cert_pem: pki.client_cert_pem.clone(),
        client_key_pem: pki.client_key_pem.clone(),
        management_ips: Vec::new(),
    };
    let client = Arc::new(RemoteQuicBrokerClient::new(client_cfg).unwrap());
    let conn1 = client.connect().await.unwrap();
    let conn1_id = conn1.stable_id();

    let session_id = Uuid::new_v4();
    let target_opts = TargetRemoteBrowserOptions {
        url: "http://app.internal/".to_owned(),
        allowed_origins: Vec::new(),
        allow_private_egress: false,
        tls: Tls::default(),
        transfer_policy: RemoteBrowserTransferPolicy::default(),
        session_limits: RemoteBrowserSessionLimits::default(),
        egress_auth: Default::default(),
    };
    let meta = SessionMetadata {
        session_id: TargetSessionId(session_id),
        user_id: UserId(Uuid::new_v4()),
        target_id: TargetId(Uuid::new_v4()),
        target_name: "reconnect-app".to_owned(),
    };
    let policy = EgressPolicy::from_target_options(&target_opts, meta).unwrap();
    let mut records = HashMap::new();
    records.insert(
        "app.internal".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
    );
    let proxy = Arc::new(
        EgressProxy::with_resolver_and_connector(
            policy,
            Arc::new(StaticDnsResolver { records }),
            Arc::new(StaticRedirectConnector {
                target_pinned: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 80),
                local_upstream: upstream_addr,
            }),
        )
        .unwrap(),
    );
    client.register_session_egress(session_id, proxy.clone());

    client
        .spawn_session(session_id, SessionProfile::Standard)
        .await
        .unwrap();
    let remote_egress_uds = service.remote_egress_uds_path(session_id);

    // 1. Egress 0x03 works over initial QUIC connection (conn1).
    let mut s1 = UnixStream::connect(&remote_egress_uds).await.unwrap();
    s1.write_all(b"GET http://app.internal/before HTTP/1.1\r\nHost: app.internal\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp1 = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s1.read_to_end(&mut resp1))
        .await
        .expect("0x03 egress before reconnect timed out")
        .unwrap();
    assert!(
        String::from_utf8_lossy(&resp1).contains("before-reconnect"),
        "expected before-reconnect body, got: {}",
        String::from_utf8_lossy(&resp1)
    );

    // 2. Drop conn1 (simulating transient QUIC link loss < 90s) and reconnect via HeartbeatLease.
    conn1.close(1u32.into(), b"simulated network drop");
    assert!(conn1.close_reason().is_some());

    let cap = client.heartbeat_lease(session_id).await.unwrap();
    assert_eq!(cap.active_sessions, 1);
    let conn2 = client.connect().await.unwrap();
    assert_ne!(
        conn2.stable_id(),
        conn1_id,
        "client must have established a fresh QUIC connection after conn1 closed"
    );

    // 3. Egress 0x03 through the SAME remote egress UDS bridge seamlessly uses conn2!
    let mut s2 = UnixStream::connect(&remote_egress_uds).await.unwrap();
    s2.write_all(b"GET http://app.internal/after-uds HTTP/1.1\r\nHost: app.internal\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp2 = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s2.read_to_end(&mut resp2))
        .await
        .expect("0x03 egress after reconnect timed out")
        .unwrap();
    assert!(
        String::from_utf8_lossy(&resp2).contains("after-reconnect-uds"),
        "expected after-reconnect-uds body over reconnected QUIC link, got: {}",
        String::from_utf8_lossy(&resp2)
    );

    // 4. Verify `KernelEgressRouter` with shared `RwLock<quinn::Connection>` also tunnels over a
    //    swapped/reconnected server-side QUIC connection without re-registering the CID route.
    let raw_server_cfg = tls_cfg.build_server_config().unwrap();
    let raw_ep = quinn::Endpoint::server(
        raw_server_cfg,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let raw_addr = raw_ep.local_addr().unwrap();
    let raw_client = Arc::new(
        RemoteQuicBrokerClient::new(RemoteBrokerEndpointConfig {
            name: "worker-router-test".to_owned(),
            addr: raw_addr,
            server_name: "worker-reconnect.local".to_owned(),
            ca_cert_pem: pki.ca_cert_pem.clone(),
            client_cert_pem: pki.client_cert_pem.clone(),
            client_key_pem: pki.client_key_pem.clone(),
            management_ips: Vec::new(),
        })
        .unwrap(),
    );
    raw_client.register_session_egress(session_id, proxy);

    let accept_pair = tokio::spawn({
        let raw_ep = raw_ep.clone();
        async move {
            let s_conn1 = raw_ep.accept().await.unwrap().await.unwrap();
            let s_conn2 = raw_ep.accept().await.unwrap().await.unwrap();
            (s_conn1, s_conn2)
        }
    });

    let c_conn1 = raw_client.connect().await.unwrap();
    c_conn1.close(1u32.into(), b"drop first router link");
    let _c_conn2 = raw_client.connect().await.unwrap();
    let (s_conn1, s_conn2) = accept_pair.await.unwrap();

    let shared_router_conn = Arc::new(std::sync::RwLock::new(s_conn1));
    let router = KernelEgressRouter::new(4);
    router.register_remote_quic(42, session_id, Arc::clone(&shared_router_conn));

    // Propagate reconnected server connection into the shared RwLock (as heartbeat_lease_with_conn does).
    *shared_router_conn.write().unwrap() = s_conn2;

    let (mut guest_side, router_side) = tokio::io::duplex(4096);
    let dispatch_task = router.dispatch_stream(42, router_side).unwrap();
    guest_side
        .write_all(b"GET http://app.internal/after-router HTTP/1.1\r\nHost: app.internal\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp3 = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), guest_side.read_to_end(&mut resp3))
        .await
        .expect("KernelEgressRouter 0x03 after reconnect timed out")
        .unwrap();
    assert!(
        String::from_utf8_lossy(&resp3).contains("after-reconnect-router"),
        "expected after-reconnect-router body via KernelEgressRouter, got: {}",
        String::from_utf8_lossy(&resp3)
    );
    drop(guest_side);
    tokio::time::timeout(Duration::from_secs(3), dispatch_task)
        .await
        .expect("KernelEgressRouter dispatch task should finish after guest closes")
        .unwrap();

    upstream_task.await.unwrap();
    raw_client.shutdown().await;
    raw_ep.close(0u32.into(), b"done");
    client.destroy_session(session_id).await.unwrap();
    client.unregister_session_egress(session_id);
    client.shutdown().await;
    server_handle.shutdown().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn manager_broker_transports_fails_closed_and_remote_client_drop_closes_connection() {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::net::UnixListener;
    use warpgate_rbi::{
        BrokerTransport, RbiClientManager, RbiManagerConfig, RemoteBrokerEndpointConfig,
        RemoteQuicBrokerClient,
    };
    use warpgate_rbi_broker::{
        BrokerConfig, BrokerError, BrokerService, CgroupManager, DEFAULT_HEARTBEAT_TTL,
        DEFAULT_SOCKET_MODE, MockContainerRuntime, PeerAuthPolicy, RemoteQuicBrokerListener,
        RemoteQuicTlsConfig,
    };

    // 1. LOW-1: Invalid PEM in `broker_transports` MUST fail closed (no silent local UDS fallback).
    let tmp = tempfile::TempDir::new().unwrap();
    let local_uds_path = tmp.path().join("local-broker.sock");
    let local_uds = UnixListener::bind(&local_uds_path).unwrap();
    let local_uds_hit = Arc::new(AtomicBool::new(false));
    let hit_flag = Arc::clone(&local_uds_hit);
    let uds_watcher = tokio::spawn(async move {
        if local_uds.accept().await.is_ok() {
            hit_flag.store(true, Ordering::SeqCst);
        }
    });

    let bad_cfg = RbiManagerConfig {
        broker_socket_path: local_uds_path,
        egress_socket_dir: tmp.path().join("egress"),
        broker_transports: vec![BrokerTransport::RemoteQuicMtls(
            RemoteBrokerEndpointConfig {
                name: "broken-worker".to_owned(),
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9443),
                server_name: "broken-worker.local".to_owned(),
                ca_cert_pem: b"not-valid-pem".to_vec(),
                client_cert_pem: b"not-valid-pem".to_vec(),
                client_key_pem: b"not-valid-pem".to_vec(),
                management_ips: Vec::new(),
            },
        )],
        ..RbiManagerConfig::default()
    };

    let try_err = RbiClientManager::try_with_config(bad_cfg.clone())
        .err()
        .expect("try_with_config must fail on invalid broker_transports PEM");
    assert!(
        matches!(try_err, BrokerError::Transport(_)),
        "expected BrokerError::Transport from try_with_config, got {try_err:?}"
    );

    let (_dir, services) = make_test_services().await;
    let manager = RbiClientManager::with_config(bad_cfg);
    let user_id = UserId(Uuid::new_v4());
    let target = make_rbi_target("fail-closed-app", "https://app.internal");
    let _sid = manager
        .create_session(
            &services,
            make_rbi_auth(user_id, "alice", target),
            None,
            None,
            None,
            allow_post_approval_check(),
        )
        .await
        .unwrap();

    // Wait for background session launch to fail closed and remove the session.
    tokio::time::timeout(Duration::from_secs(3), async {
        while manager.total_sessions().await > 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("fail-closed session should fail and clean up promptly");
    assert!(
        !local_uds_hit.load(Ordering::SeqCst),
        "RbiClientManager::with_config must NOT silently fall back to local UDS"
    );
    uds_watcher.abort();

    // 2. LOW-2: Dropping RemoteQuicBrokerClient without explicit shutdown() closes the active
    //    QUIC connection and aborts acceptor_task immediately (no Arc cycle leak).
    let pki = RemoteBrokerTestPki::generate("worker-drop.local");
    let cgroup = CgroupManager::new(tmp.path().join("cgroups"));
    let runtime = Arc::new(MockContainerRuntime::new());
    let broker_cfg = BrokerConfig {
        socket_path: tmp.path().join("broker2.sock"),
        socket_mode: DEFAULT_SOCKET_MODE,
        peer_auth: PeerAuthPolicy::allow_uids(vec![0]),
        vsock_dir: tmp.path().join("vsock"),
        egress_dir: tmp.path().join("egress"),
        max_lease_ttl: Duration::from_secs(3600),
        heartbeat_ttl: DEFAULT_HEARTBEAT_TTL,
        reconcile_interval: Duration::from_secs(60),
        max_sessions: 4,
        warm_pool_size: 0,
    };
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
    let addr = listener.local_addr();
    let server_handle = listener.start_background();

    let client = RemoteQuicBrokerClient::new(RemoteBrokerEndpointConfig {
        name: "worker-drop".to_owned(),
        addr,
        server_name: "worker-drop.local".to_owned(),
        ca_cert_pem: pki.ca_cert_pem.clone(),
        client_cert_pem: pki.client_cert_pem.clone(),
        client_key_pem: pki.client_key_pem.clone(),
        management_ips: Vec::new(),
    })
    .unwrap();
    let conn = client.connect().await.unwrap();
    assert!(conn.close_reason().is_none());

    // Drop client WITHOUT calling shutdown(); Drop must close `conn` and abort `acceptor_task`.
    drop(client);
    assert!(
        conn.close_reason().is_some(),
        "dropping RemoteQuicBrokerClient must immediately close ActiveQuicConnection (no Arc cycle leak)"
    );

    server_handle.shutdown().await;
}

#[tokio::test]
async fn manager_responds_to_ping_with_pong_and_ignores_keepalive_without_ts() {
    let (_dir, services) = make_test_services().await;
    let launcher = Arc::new(MockSandboxLauncher::new(Some("page-ping-1")));
    let manager = RbiClientManager::with_launcher(RbiManagerConfig::default(), launcher.clone());

    let user_id = UserId(Uuid::new_v4());
    let auth_user = make_full_user(user_id, "ping-user");
    let target = make_rbi_target("ping-app", "https://corp.internal/start");

    let sid = manager
        .create_session(
            &services,
            make_rbi_auth(user_id, "ping-user", target),
            None,
            None,
            Some((1280, 720)),
            allow_post_approval_check(),
        )
        .await
        .unwrap();

    let mut peer = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = launcher.take_peer(sid.0).await {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    for _ in 0..12 {
        let _ = recv_cdp_cmd(&mut peer).await;
    }

    let session = manager.lookup_user_session(sid, &auth_user).await.unwrap();
    let _ = session.drain_buffer().await;

    // 1. Keepalive ping without `ts` must not emit a Pong.
    session.send_input(RbiClientMessage::Ping { ts: None });
    tokio::time::sleep(Duration::from_millis(40)).await;
    let after_keepalive = session.drain_buffer().await;
    assert!(
        !after_keepalive
            .iter()
            .any(|m| matches!(m, RbiServerMessage::Pong { .. })),
        "keepalive Ping without ts must not emit Pong, got {after_keepalive:?}"
    );

    // 2. Ping with `ts: Some(...)` emits Pong carrying exact ts, h264_active, and outbox_queued.
    session.send_input(RbiClientMessage::Ping {
        ts: Some(42_424_242),
    });
    let pong = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            for msg in session.drain_buffer().await {
                if let RbiServerMessage::Pong {
                    ts,
                    h264_active,
                    outbox_queued,
                } = msg
                {
                    return (ts, h264_active, outbox_queued);
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected Pong response for Ping with ts");

    assert_eq!(pong.0, 42_424_242);
    assert!(!pong.1);
    assert_eq!(pong.2, 0);

    manager.remove_session(sid).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn manager_preserves_cold_boot_media_capabilities_during_sandbox_launch() {
    use std::path::PathBuf;

    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixListener;
    use warpgate_rbi_broker::{GuestMediaAuFrame, write_media_au_frame};

    struct DelayedMediaMockSandboxLauncher {
        inner: MockSandboxLauncher,
        media_uds_path: PathBuf,
        launch_delay: Duration,
    }

    #[async_trait::async_trait]
    impl RbiSandboxLauncher for DelayedMediaMockSandboxLauncher {
        async fn launch(
            &self,
            session_id: Uuid,
            options: &TargetRemoteBrowserOptions,
            metadata: &SessionMetadata,
            viewport: (u16, u16),
            resolved_auth: warpgate_rbi::ResolvedEgressAuth,
        ) -> Result<RbiSandboxInstance, RbiError> {
            tokio::time::sleep(self.launch_delay).await;
            let inst = self
                .inner
                .launch(session_id, options, metadata, viewport, resolved_auth)
                .await?;
            Ok(inst.with_media_uds_path(Some(self.media_uds_path.clone())))
        }
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let media_sock = tmp.path().join("guest-media-cold-boot.sock");
    let media_listener = UnixListener::bind(&media_sock).unwrap();

    let (_dir, services) = make_test_services().await;
    let launcher = Arc::new(DelayedMediaMockSandboxLauncher {
        inner: MockSandboxLauncher::new(Some("page-cold-boot-1")),
        media_uds_path: media_sock.clone(),
        launch_delay: Duration::from_millis(150),
    });
    let manager = RbiClientManager::with_launcher(RbiManagerConfig::default(), launcher.clone());

    let user_id = UserId(Uuid::new_v4());
    let auth_user = make_full_user(user_id, "cold-boot-user");
    let target = make_rbi_target("cold-boot-app", "https://corp.internal/cold-boot");

    let sid = manager
        .create_session(
            &services,
            make_rbi_auth(user_id, "cold-boot-user", target),
            None,
            None,
            Some((1280, 720)),
            allow_post_approval_check(),
        )
        .await
        .unwrap();

    // Simulate a real browser WebSocket attaching and sending MediaCapabilities at t = +10 ms,
    // while `launch(...)` is still blocked for 150 ms.
    tokio::time::sleep(Duration::from_millis(10)).await;
    let session = manager.lookup_user_session(sid, &auth_user).await.unwrap();
    assert!(
        launcher.inner.take_peer(sid.0).await.is_none(),
        "sandbox must still be launching when MediaCapabilities is sent"
    );
    session.send_input(RbiClientMessage::MediaCapabilities {
        h264_webcodecs: true,
    });

    let keyframe = vec![
        0, 0, 0, 1, 0x67, 0x42, 0xC0, 0x2A, // SPS (Baseline L4.2)
        0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, // PPS
        0, 0, 0, 1, 0x65, 0x88, 0x84, // IDR
    ];
    let guest_media_task = tokio::spawn(async move {
        let (mut stream, _) = media_listener.accept().await.unwrap();
        write_media_au_frame(
            &mut stream,
            &GuestMediaAuFrame {
                width: 1280,
                height: 720,
                timestamp_ms: 16,
                annex_b: keyframe,
            },
        )
        .await
        .unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
    });

    let mut peer = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = launcher.inner.take_peer(sid.0).await {
                return p;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Drain initial CDP commands and assert Page.startScreencast is NEVER called.
    let mut cdp_methods = Vec::new();
    while let Ok(cmd) = tokio::time::timeout(Duration::from_millis(100), recv_cdp_cmd(&mut peer)).await {
        if let Some(method) = cmd["method"].as_str() {
            cdp_methods.push(method.to_owned());
        }
    }
    assert!(
        !cdp_methods.iter().any(|m| m == "Page.startScreencast"),
        "cold-boot H.264 session must not call Page.startScreencast, saw: {cdp_methods:?}"
    );

    // Wait for first WRBI v2 H.264 IDR frame.
    let mut saw_h264_keyframe = false;
    let mut saw_v1_frame = false;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !saw_h264_keyframe {
            for msg in session.drain_buffer().await {
                match msg {
                    RbiServerMessage::H264Frame {
                        is_keyframe: true,
                        width: 1280,
                        height: 720,
                        ..
                    } => {
                        saw_h264_keyframe = true;
                    }
                    RbiServerMessage::Frame { .. } => {
                        saw_v1_frame = true;
                    }
                    _ => {}
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected WRBI v2 H264Frame keyframe after cold-boot MediaCapabilities");
    assert!(!saw_v1_frame, "must not deliver any WRBI v1 JPEG frame");

    // Verify Pong confirms h264_active == true.
    session.send_input(RbiClientMessage::Ping { ts: Some(98765) });
    let h264_active = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            for msg in session.drain_buffer().await {
                if let RbiServerMessage::Pong {
                    ts: 98765,
                    h264_active,
                    ..
                } = msg
                {
                    return h264_active;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected Pong confirming h264_active");
    assert!(h264_active);

    // Confirm no delayed Page.startScreencast arrived even after activation.
    while let Ok(cmd) = tokio::time::timeout(Duration::from_millis(50), recv_cdp_cmd(&mut peer)).await {
        assert_ne!(
            cmd["method"], "Page.startScreencast",
            "unexpected Page.startScreencast after H.264 activation"
        );
    }

    guest_media_task.abort();
    manager.remove_session(sid).await;
}
