use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::fs;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use futures::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(target_os = "linux")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, info, info_span, warn};
use uuid::Uuid;
use warpgate_common::{
    DEFAULT_RBI_BROKER_SOCKET_PATH, DEFAULT_RBI_EGRESS_SOCKET_DIR,
    DEFAULT_RBI_MAX_SESSIONS_PER_USER, DEFAULT_RBI_MAX_TOTAL_SESSIONS, IcapScannerConfig, Protocol,
    RbiBrokerTransportConfig, RbiServerConfig, RbiSessionProfileConfig, RemoteBrowserClipboardMode,
    TargetRemoteBrowserOptions, UserSessionId, WarpgateError,
};
use warpgate_core::authorization::AuthorizationProofSource;
use warpgate_core::recordings::{
    RemoteBrowserRecorder, RemoteBrowserRecordingMetadata, SessionRecordings,
};
use warpgate_core::{AdmittedTarget, SecretBackendRegistry, Services, TargetAuthorization};
use warpgate_db_entities::Target::TargetKind;
#[cfg(target_os = "linux")]
use warpgate_rbi_broker::DEFAULT_CONTROL_VSOCK_PORT;
#[cfg(unix)]
use warpgate_rbi_broker::read_media_au_frame;
use warpgate_rbi_broker::{
    BrokerError, GuestClipboardMode, GuestFileTransferRequest, GuestFileTransferResponse,
    GuestHandshakeAck, GuestMediaAuFrame, GuestSessionConfig, GuestTransferPolicy, SessionProfile,
    read_frame, write_frame,
};
use warpgate_web_clients_common::{
    ClientManager, LiveSessionPhase, PostApprovalCheck, register_provisional_web_client_session,
    run_web_client_lifecycle,
};

use crate::audit::{
    EgressBlockReason, SessionCloseReason, SessionRevokeReason, emit_egress_auth_configured,
    emit_egress_auth_failed, emit_egress_blocked, emit_session_admitted, emit_session_closed,
    emit_session_revoked, sanitize_destination_host,
};
use crate::cdp::{
    CdpDriver, CdpDriverEvent, CdpTransport, InputDispatchOutcome, NulDelimitedCdpTransport,
};
use crate::error::RbiError;
use crate::file_transfer::{DEFAULT_SAS_ROOT_DIR, SessionFileSas, sweep_orphan_sas_dirs};
use crate::icap::{IcapScanner, Rfc3507IcapClient};
use crate::ip_filter::merge_host_management_ips;
use crate::media::{
    AdaptiveMediaConfig, AdaptiveMediaController, CachedGopFrame, DEFAULT_MAX_BUFFERED_FRAME_BYTES,
    DEFAULT_MAX_BUFFERED_FRAMES, EffectiveViewport, GopShedder, InitialGopCache,
    compute_effective_viewport, effective_viewport_ceiling,
};
use crate::origin::NormalizedOrigin;
use crate::policy::{EgressPolicy, PolicyEventSink, ResolvedEgressAuth, SessionMetadata};
use crate::protocol::{
    FrameFormat, KeyEventType, MouseButtonKind, RbiClientMessage, RbiServerMessage,
    is_h264_keyframe_au,
};
use crate::proxy::EgressProxy;
#[cfg(target_os = "linux")]
use crate::proxy::UdsEgressListener;
#[cfg(not(target_os = "linux"))]
use crate::remote_broker::UNSUPPORTED_LOCAL_BROKER_PLATFORM_MSG;
use crate::remote_broker::{
    BrokerPool, BrokerPoolWorker, BrokerTransport, DEFAULT_HEARTBEAT_INTERVAL,
    RemoteBrokerEndpointConfig,
};
#[cfg(target_os = "linux")]
use crate::session::LocalUdsFileTransferConnector;
use crate::session::{
    GuestFileTransferConnector, INPUT_CHANNEL_CAPACITY, RbiFileTransferHandle, RbiSession,
    RbiSessionTimers, RemoteQuicFileTransferConnector, run_limit_timers,
};

/// Default maximum concurrent RBI sessions per user.
pub const DEFAULT_MAX_SESSIONS_PER_USER: usize = DEFAULT_RBI_MAX_SESSIONS_PER_USER;
/// Default maximum concurrent RBI sessions across all users on one Warpgate node.
pub const DEFAULT_MAX_TOTAL_SESSIONS: usize = DEFAULT_RBI_MAX_TOTAL_SESSIONS;
/// Default Unix domain socket path for `warpgate-rbi-broker`.
pub const DEFAULT_BROKER_SOCKET_PATH: &str = DEFAULT_RBI_BROKER_SOCKET_PATH;
/// Default directory for per-session host egress Unix domain sockets.
pub const DEFAULT_EGRESS_SOCKET_DIR: &str = DEFAULT_RBI_EGRESS_SOCKET_DIR;
/// Bounded timeout for sandbox spawn + single-shot guest handshake.
pub const SANDBOX_LAUNCH_TIMEOUT: Duration = Duration::from_secs(30);
/// Bounded fast backoff schedule for fallback `Target.getTargets` polls while awaiting initial
/// page attachment (`50ms`, `100ms`, `150ms`, then capped at `250ms`).
pub const TARGET_POLL_BACKOFF_SCHEDULE: [Duration; 4] = [
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(150),
    Duration::from_millis(250),
];
/// Initial interval between fallback `Target.getTargets` polls while awaiting initial page attachment.
pub const TARGET_POLL_INTERVAL: Duration = TARGET_POLL_BACKOFF_SCHEDULE[0];
/// Maximum number of fallback `Target.getTargets` poll attempts (~20s total budget with bounded
/// fast backoff: `50 + 100 + 150 + 78 * 250 = 19.8s`).
pub const TARGET_POLL_MAX_ATTEMPTS: usize = 81;
/// Interval between periodic steady-state media summary logs for active sessions.
const MEDIA_STATS_LOG_INTERVAL: Duration = Duration::from_secs(30);
/// Grace delay before starting fallback WRBI v1 `Page.startScreencast` when WRBI v2 H.264
/// transport is available, allowing WebCodecs clients to activate H.264 at `t = 0` without
/// ever starting or tearing down CDP JPEG screencasting.
const SCREENCAST_FALLBACK_GRACE: Duration = Duration::from_millis(400);
/// Extended grace delay once the viewer has advertised `MediaCapabilities { h264_webcodecs: true }`
/// and the guest H.264 media channel is available, giving `Xvfb`/`ffmpeg` time to emit the first
/// IDR without triggering a spurious fallback `Page.startScreencast`.
const SCREENCAST_H264_NEGOTIATED_GRACE: Duration = Duration::from_millis(1500);
/// Maximum number of queued client input messages drained and coalesced per `input_rx` wake.
const MAX_INPUT_COALESCE_BATCH: usize = 64;
/// Maximum number of H.264 AU inter-arrival samples retained per `MEDIA_STATS_LOG_INTERVAL` window.
const MAX_AU_DT_SAMPLES: usize = 2048;
/// Minimum server-side interval between consecutive guest display/encoder reconfigurations.
pub const MIN_SERVER_RESIZE_INTERVAL: Duration = Duration::from_millis(500);
/// Hard host-side timeout for a single guest `ResizeDisplay` RPC over `vsock:3131` / QUIC `0x05`.
pub const GUEST_RESIZE_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Coalesces consecutive `MouseMove` events (keeping the latest `(x, y, modifiers)`) and
/// consecutive `Wheel` events with identical `modifiers` (summing `(delta_x, delta_y)` at the
/// latest `(x, y)`), while treating all other messages as strict ordering barriers.
pub fn coalesce_input_batch(batch: Vec<RbiClientMessage>) -> Vec<RbiClientMessage> {
    let mut out = Vec::with_capacity(batch.len());
    for msg in batch {
        match msg {
            RbiClientMessage::MouseMove { x, y, modifiers } => {
                if let Some(RbiClientMessage::MouseMove {
                    x: prev_x,
                    y: prev_y,
                    modifiers: prev_mod,
                }) = out.last_mut()
                {
                    *prev_x = x;
                    *prev_y = y;
                    *prev_mod = modifiers;
                } else {
                    out.push(RbiClientMessage::MouseMove { x, y, modifiers });
                }
            }
            RbiClientMessage::Wheel {
                x,
                y,
                delta_x,
                delta_y,
                modifiers,
            } => {
                if let Some(RbiClientMessage::Wheel {
                    x: prev_x,
                    y: prev_y,
                    delta_x: prev_dx,
                    delta_y: prev_dy,
                    modifiers: prev_mod,
                }) = out.last_mut()
                    && *prev_mod == modifiers
                {
                    *prev_x = x;
                    *prev_y = y;
                    *prev_dx += delta_x;
                    *prev_dy += delta_y;
                } else {
                    out.push(RbiClientMessage::Wheel {
                        x,
                        y,
                        delta_x,
                        delta_y,
                        modifiers,
                    });
                }
            }
            other => {
                out.push(other);
            }
        }
    }
    out
}

/// Bounded per-window sampler for H.264 Access Unit inter-arrival intervals (`ms`).
#[derive(Debug, Default)]
struct AuInterArrivalStats {
    last_au_at: Option<Instant>,
    deltas_ms: Vec<u64>,
}

impl AuInterArrivalStats {
    fn record(&mut self, now: Instant) {
        if let Some(prev) = self.last_au_at
            && self.deltas_ms.len() < MAX_AU_DT_SAMPLES
        {
            self.deltas_ms
                .push(duration_ms(now.saturating_duration_since(prev)));
        }
        self.last_au_at = Some(now);
    }

    fn take_quantiles(&mut self) -> (u64, u64, u64) {
        if self.deltas_ms.is_empty() {
            return (0, 0, 0);
        }
        self.deltas_ms.sort_unstable();
        let n = self.deltas_ms.len();
        let p50 = self.deltas_ms.get((n - 1) / 2).copied().unwrap_or(0);
        let p95 = self.deltas_ms.get(((n - 1) * 95) / 100).copied().unwrap_or(0);
        let max = self.deltas_ms.last().copied().unwrap_or(0);
        self.deltas_ms.clear();
        (p50, p95, max)
    }
}

/// Returns the bounded backoff delay before the next fallback `Target.getTargets` poll
/// (`attempt` is 0-indexed: `50ms`, `100ms`, `150ms`, `250ms`, capped at `250ms`).
pub const fn target_poll_delay(attempt: usize) -> Duration {
    let [d0, d1, d2, d3] = TARGET_POLL_BACKOFF_SCHEDULE;
    match attempt {
        0 => d0,
        1 => d1,
        2 => d2,
        _ => d3,
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
/// Minimum interval between consecutive `NavigationState` messages pushed to the viewer client.
/// Rapid bursts (e.g., `history.pushState` loops) are coalesced and the latest state is flushed
/// once the interval elapses.
const NAVIGATION_STATE_MIN_INTERVAL: Duration = Duration::from_millis(100);

/// Configuration for [`RbiClientManager`].
#[derive(Debug, Clone)]
pub struct RbiManagerConfig {
    pub broker_socket_path: PathBuf,
    pub egress_socket_dir: PathBuf,
    /// Optional multi-worker broker transports (local UDS and/or remote QUIC+mTLS workers).
    /// When empty, defaults to a single `BrokerTransport::LocalUds` using `broker_socket_path`
    /// and `egress_socket_dir`.
    pub broker_transports: Vec<BrokerTransport>,
    pub host_management_ips: Vec<IpAddr>,
    pub profile: SessionProfile,
    pub max_sessions_per_user: usize,
    pub max_total_sessions: usize,
    pub max_buffered_frames: usize,
    pub max_buffered_frame_bytes: usize,
    pub frame_format: FrameFormat,
    /// Requests optional guest `Xvfb + ffmpeg` H.264 capture (falls back to WRBI v1 automatically
    /// if the client lacks WebCodecs H.264 or if the guest image lacks `Xvfb`/`ffmpeg`).
    pub enable_h264_capture: bool,
    /// Directory for session-scoped disk-backed RBI file-transfer staging dirs (`0700`/`0600`).
    pub sas_root_dir: PathBuf,
    /// Operator-managed named ICAP scanner profiles copied from server configuration.
    pub icap_scanners: BTreeMap<String, IcapScannerConfig>,
    /// Optional override for `max_duration` / `idle_timeout` timers (primarily for tests).
    pub timer_override: Option<RbiSessionTimers>,
}

impl Default for RbiManagerConfig {
    fn default() -> Self {
        Self {
            broker_socket_path: PathBuf::from(DEFAULT_BROKER_SOCKET_PATH),
            egress_socket_dir: PathBuf::from(DEFAULT_EGRESS_SOCKET_DIR),
            broker_transports: Vec::new(),
            host_management_ips: collect_local_host_management_ips(),
            profile: SessionProfile::Standard,
            max_sessions_per_user: DEFAULT_MAX_SESSIONS_PER_USER,
            max_total_sessions: DEFAULT_MAX_TOTAL_SESSIONS,
            max_buffered_frames: DEFAULT_MAX_BUFFERED_FRAMES,
            max_buffered_frame_bytes: DEFAULT_MAX_BUFFERED_FRAME_BYTES,
            frame_format: FrameFormat::Jpeg,
            enable_h264_capture: true,
            sas_root_dir: PathBuf::from(DEFAULT_SAS_ROOT_DIR),
            icap_scanners: BTreeMap::new(),
            timer_override: None,
        }
    }
}

impl RbiManagerConfig {
    /// Returns all host management IPs to block in `ip_filter`, including both local Warpgate
    /// management IPs and all configured remote broker worker IPs.
    pub fn effective_host_management_ips(&self) -> Vec<IpAddr> {
        let mut extra = Vec::new();
        for transport in &self.broker_transports {
            extra.extend(transport.management_ips());
        }
        merge_host_management_ips(&self.host_management_ips, &extra)
    }

    /// Builds configuration strictly from typed `warpgate.yaml` (`RbiServerConfig`) and
    /// `GlobalParams::paths_relative_to()` (`base_dir`).
    pub fn try_from_server_config(
        rbi: Option<&RbiServerConfig>,
        base_dir: &Path,
    ) -> Result<Self, RbiError> {
        let mut cfg = Self::default();
        cfg.sas_root_dir = base_dir.join("rbi-sas");

        let Some(rbi) = rbi else {
            return Ok(cfg);
        };

        rbi.validate()?;

        cfg.broker_socket_path = base_dir.join(&rbi.broker_socket_path);
        cfg.egress_socket_dir = base_dir.join(&rbi.egress_socket_dir);
        if let Some(sas_root_dir) = rbi.sas_root_dir.as_deref() {
            cfg.sas_root_dir = base_dir.join(sas_root_dir);
        }
        cfg.host_management_ips = merge_host_management_ips(
            &collect_local_host_management_ips(),
            &rbi.host_management_ips,
        );
        cfg.enable_h264_capture = rbi.enable_h264_capture;
        cfg.profile = match rbi.profile {
            RbiSessionProfileConfig::Standard => SessionProfile::Standard,
            RbiSessionProfileConfig::HighMemory => SessionProfile::HighMemory,
            RbiSessionProfileConfig::Compact => SessionProfile::Compact,
        };
        cfg.max_sessions_per_user = rbi.max_sessions_per_user;
        cfg.max_total_sessions = rbi.max_total_sessions;
        cfg.max_buffered_frames = rbi.max_buffered_frames;
        cfg.max_buffered_frame_bytes = rbi.max_buffered_frame_bytes;
        cfg.icap_scanners = rbi.icap_scanners.clone();

        let mut transports = Vec::with_capacity(rbi.broker_transports.len());
        for transport in &rbi.broker_transports {
            match transport {
                RbiBrokerTransportConfig::LocalUds {
                    socket_path,
                    egress_socket_dir,
                } => {
                    transports.push(BrokerTransport::LocalUds {
                        socket_path: socket_path
                            .as_deref()
                            .map(|p| base_dir.join(p))
                            .unwrap_or_else(|| cfg.broker_socket_path.clone()),
                        egress_socket_dir: egress_socket_dir
                            .as_deref()
                            .map(|p| base_dir.join(p))
                            .unwrap_or_else(|| cfg.egress_socket_dir.clone()),
                    });
                }
                RbiBrokerTransportConfig::RemoteQuicMtls {
                    name,
                    address,
                    server_name,
                    ca_certificate,
                    client_certificate,
                    client_key,
                    management_ips,
                } => {
                    let mut endpoint = RemoteBrokerEndpointConfig::from_pem_files(
                        name.clone(),
                        *address,
                        server_name.clone(),
                        &base_dir.join(ca_certificate),
                        &base_dir.join(client_certificate),
                        &base_dir.join(client_key),
                    )?;
                    endpoint.management_ips = management_ips.clone();
                    transports.push(BrokerTransport::RemoteQuicMtls(endpoint));
                }
            }
        }
        cfg.broker_transports = transports;

        Ok(cfg)
    }
}

/// Collects local non-loopback interface IP addresses on the Warpgate host
/// so `EgressPolicy` unconditionally blocks access to the host's own management/LAN IPs
/// even when `allow_private_egress = true`.
pub fn collect_local_host_management_ips() -> Vec<IpAddr> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut ips = Vec::new();
    #[cfg(unix)]
    #[allow(unsafe_code)]
    unsafe {
        let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&raw mut ifaddrs) == 0 {
            let mut cur = ifaddrs;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_addr.is_null() {
                    let family = i32::from((*ifa.ifa_addr).sa_family);
                    let ip_opt = if family == libc::AF_INET {
                        let sin =
                            std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>());
                        Some(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                            sin.sin_addr.s_addr,
                        ))))
                    } else if family == libc::AF_INET6 {
                        let sin6 =
                            std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>());
                        Some(IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
                    } else {
                        None
                    };
                    if let Some(ip) = ip_opt {
                        let canonical = ip.to_canonical();
                        if !canonical.is_loopback()
                            && !canonical.is_unspecified()
                            && !ips.contains(&canonical)
                        {
                            ips.push(canonical);
                        }
                    }
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(ifaddrs);
        }
    }
    ips
}

/// Converts Warpgate's `TargetRemoteBrowserOptions` into the guest supervisor's
/// `GuestSessionConfig` sent once during the single-shot control handshake.
pub fn build_guest_session_config(
    session_id: Uuid,
    options: &TargetRemoteBrowserOptions,
    viewport: (u16, u16),
    custom_ca_pem: Option<String>,
) -> GuestSessionConfig {
    let clipboard = match options.transfer_policy.clipboard {
        RemoteBrowserClipboardMode::Disabled => GuestClipboardMode::Disabled,
        RemoteBrowserClipboardMode::CopyOnly => GuestClipboardMode::CopyOnly,
        RemoteBrowserClipboardMode::PasteOnly => GuestClipboardMode::PasteOnly,
        RemoteBrowserClipboardMode::Bidirectional => GuestClipboardMode::Bidirectional,
    };

    GuestSessionConfig {
        session_id,
        target_url: options.url.clone(),
        transfer_policy: GuestTransferPolicy {
            clipboard,
            upload: options.transfer_policy.upload,
            download: options.transfer_policy.download,
            print: options.transfer_policy.print,
            max_file_size_bytes: Some(options.transfer_policy.file_transfer.max_file_size_bytes),
        },
        custom_ca_pem,
        viewport_width: Some(viewport.0),
        viewport_height: Some(viewport.1),
        h264_capture: false,
        max_viewport_width: None,
        max_viewport_height: None,
        h264_bitrate_kbps: None,
    }
}

/// Stage timing breakdown captured while launching an isolated sandbox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SandboxLaunchTimings {
    /// Milliseconds spent in broker `spawn_session` (cold spawn or warm-pool claim).
    pub spawn_ms: u64,
    /// Milliseconds spent completing the host-to-guest control handshake.
    pub handshake_ms: u64,
}

/// Running isolated sandbox instance returned by [`RbiSandboxLauncher`].
pub struct RbiSandboxInstance {
    pub cdp_transport: Arc<dyn CdpTransport>,
    /// Optional host UDS bridged to guest `vsock:3130` for WRBI v2 H.264 Access Unit streaming.
    pub media_uds_path: Option<PathBuf>,
    /// Optional pre-wired H.264 Access Unit receiver (used for remote QUIC `0x04` media tunnels).
    pub media_rx: Option<mpsc::Receiver<GuestMediaAuFrame>>,
    /// Optional host-initiated guest file-transfer connector (`vsock:3131` or remote QUIC `0x05`).
    pub file_transfer_connector: Option<Arc<dyn GuestFileTransferConnector>>,
    pub launch_timings: Option<SandboxLaunchTimings>,
    teardown: Option<Box<dyn FnOnce() -> BoxFuture<'static, ()> + Send>>,
}

impl RbiSandboxInstance {
    pub fn new(
        cdp_transport: Arc<dyn CdpTransport>,
        teardown: impl FnOnce() -> BoxFuture<'static, ()> + Send + 'static,
    ) -> Self {
        Self {
            cdp_transport,
            media_uds_path: None,
            media_rx: None,
            file_transfer_connector: None,
            launch_timings: None,
            teardown: Some(Box::new(teardown)),
        }
    }

    pub fn without_teardown(cdp_transport: Arc<dyn CdpTransport>) -> Self {
        Self {
            cdp_transport,
            media_uds_path: None,
            media_rx: None,
            file_transfer_connector: None,
            launch_timings: None,
            teardown: None,
        }
    }

    #[must_use]
    pub fn with_media_uds_path(mut self, media_uds_path: Option<PathBuf>) -> Self {
        self.media_uds_path = media_uds_path;
        self
    }

    #[must_use]
    pub fn with_media_rx(mut self, media_rx: Option<mpsc::Receiver<GuestMediaAuFrame>>) -> Self {
        self.media_rx = media_rx;
        self
    }

    #[must_use]
    pub fn with_file_transfer_connector(
        mut self,
        connector: Option<Arc<dyn GuestFileTransferConnector>>,
    ) -> Self {
        self.file_transfer_connector = connector;
        self
    }

    #[must_use]
    pub const fn with_launch_timings(mut self, timings: SandboxLaunchTimings) -> Self {
        self.launch_timings = Some(timings);
        self
    }

    /// Tears down the sandbox (egress proxy + broker `DestroySession`) unconditionally.
    pub async fn shutdown(mut self) {
        let _ = self.cdp_transport.close().await;
        if let Some(teardown) = self.teardown.take() {
            teardown().await;
        }
    }
}

/// Strategy for spawning and tearing down an isolated RBI sandbox.
///
/// Production uses [`BrokerSandboxLauncher`] backed by `warpgate-rbi-broker`'s [`BrokerClient`],
/// per-session [`EgressProxy`], single-shot [`GuestSessionConfig`] handshake, and NUL-delimited
/// CDP pipe. Tests can supply an in-memory launcher.
#[async_trait]
pub trait RbiSandboxLauncher: Send + Sync {
    async fn launch(
        &self,
        session_id: Uuid,
        options: &TargetRemoteBrowserOptions,
        metadata: &SessionMetadata,
        viewport: (u16, u16),
        resolved_auth: ResolvedEgressAuth,
    ) -> Result<RbiSandboxInstance, RbiError>;

    /// Launches the sandbox while observing `cancel` so mid-handshake cancellation
    /// tears down any partially spawned broker session / egress listener immediately.
    async fn launch_cancellable(
        &self,
        session_id: Uuid,
        options: &TargetRemoteBrowserOptions,
        metadata: &SessionMetadata,
        viewport: (u16, u16),
        resolved_auth: ResolvedEgressAuth,
        cancel: CancellationToken,
    ) -> Result<RbiSandboxInstance, RbiError> {
        tokio::select! {
            res = self.launch(session_id, options, metadata, viewport, resolved_auth) => res,
            () = cancel.cancelled() => Err(RbiError::Handshake(
                "session cancelled during sandbox launch".to_owned(),
            )),
        }
    }

    /// Launches the sandbox while observing `cancel` and optionally wiring a secret-free
    /// [`PolicyEventSink`] into the host-resident [`EgressProxy`].
    #[allow(clippy::too_many_arguments)]
    async fn launch_cancellable_with_policy_sink(
        &self,
        session_id: Uuid,
        options: &TargetRemoteBrowserOptions,
        metadata: &SessionMetadata,
        viewport: (u16, u16),
        resolved_auth: ResolvedEgressAuth,
        cancel: CancellationToken,
        _policy_event_sink: Option<PolicyEventSink>,
    ) -> Result<RbiSandboxInstance, RbiError> {
        self.launch_cancellable(
            session_id,
            options,
            metadata,
            viewport,
            resolved_auth,
            cancel,
        )
        .await
    }
}

/// Default production sandbox launcher backed by `warpgate-rbi-broker` (local UDS and/or remote
/// QUIC+mTLS worker pool) and Warpgate-resident `EgressProxy`.
#[derive(Debug, Clone)]
pub struct BrokerSandboxLauncher {
    pool: BrokerPool,
    profile: SessionProfile,
    host_management_ips: Vec<IpAddr>,
    enable_h264_capture: bool,
    heartbeat_interval: Duration,
}

impl BrokerSandboxLauncher {
    pub fn new(
        broker_socket_path: impl Into<PathBuf>,
        egress_socket_dir: impl Into<PathBuf>,
        profile: SessionProfile,
    ) -> Self {
        Self::from_pool(
            BrokerPool::single_local(broker_socket_path, egress_socket_dir),
            profile,
        )
    }

    /// Creates a launcher backed by a [`BrokerPool`] (local UDS and/or remote QUIC+mTLS workers),
    /// automatically adding all configured worker management IPs to `host_management_ips`.
    pub fn from_pool(pool: BrokerPool, profile: SessionProfile) -> Self {
        let local_mgmt = collect_local_host_management_ips();
        let host_management_ips =
            merge_host_management_ips(&local_mgmt, &pool.all_management_ips());
        Self {
            pool,
            profile,
            host_management_ips,
            enable_h264_capture: true,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
        }
    }

    /// Creates a launcher from an explicit list of [`BrokerTransport`] endpoints.
    pub fn with_transports(
        transports: Vec<BrokerTransport>,
        profile: SessionProfile,
    ) -> Result<Self, BrokerError> {
        let pool = BrokerPool::from_transports(transports)?;
        Ok(Self::from_pool(pool, profile))
    }

    /// Returns a reference to the underlying [`BrokerPool`].
    pub const fn pool(&self) -> &BrokerPool {
        &self.pool
    }

    pub fn with_host_management_ips(mut self, host_management_ips: Vec<IpAddr>) -> Self {
        self.host_management_ips =
            merge_host_management_ips(&host_management_ips, &self.pool.all_management_ips());
        self
    }

    pub const fn with_enable_h264_capture(mut self, enable: bool) -> Self {
        self.enable_h264_capture = enable;
        self
    }

    pub const fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }
}

#[async_trait]
impl RbiSandboxLauncher for BrokerSandboxLauncher {
    async fn launch(
        &self,
        session_id: Uuid,
        options: &TargetRemoteBrowserOptions,
        metadata: &SessionMetadata,
        viewport: (u16, u16),
        resolved_auth: ResolvedEgressAuth,
    ) -> Result<RbiSandboxInstance, RbiError> {
        self.launch_cancellable(
            session_id,
            options,
            metadata,
            viewport,
            resolved_auth,
            CancellationToken::new(),
        )
        .await
    }

    async fn launch_cancellable(
        &self,
        session_id: Uuid,
        options: &TargetRemoteBrowserOptions,
        metadata: &SessionMetadata,
        viewport: (u16, u16),
        resolved_auth: ResolvedEgressAuth,
        cancel: CancellationToken,
    ) -> Result<RbiSandboxInstance, RbiError> {
        self.launch_cancellable_with_policy_sink(
            session_id,
            options,
            metadata,
            viewport,
            resolved_auth,
            cancel,
            None,
        )
        .await
    }

    async fn launch_cancellable_with_policy_sink(
        &self,
        session_id: Uuid,
        options: &TargetRemoteBrowserOptions,
        metadata: &SessionMetadata,
        viewport: (u16, u16),
        resolved_auth: ResolvedEgressAuth,
        cancel: CancellationToken,
        policy_event_sink: Option<PolicyEventSink>,
    ) -> Result<RbiSandboxInstance, RbiError> {
        let effective_mgmt_ips =
            merge_host_management_ips(&self.host_management_ips, &self.pool.all_management_ips());
        let policy = EgressPolicy::from_target_options(options, metadata.clone())?
            .with_resolved_auth(resolved_auth)
            .with_policy_event_sink(policy_event_sink)
            .with_host_management_ips(effective_mgmt_ips);
        let proxy = EgressProxy::new(policy)?;

        let mut custom_ca_parts: Vec<String> = Vec::new();
        if let Some(target_ca) = &options.tls.ca
            && !target_ca.trim().is_empty()
        {
            custom_ca_parts.push(target_ca.trim().to_owned());
        }
        if let Some(ephemeral_ca_pem) = proxy.ca_cert_pem() {
            custom_ca_parts.push(ephemeral_ca_pem.to_owned());
        }

        let custom_ca_pem = if custom_ca_parts.is_empty() {
            None
        } else {
            Some(custom_ca_parts.join("\n"))
        };

        if cancel.is_cancelled() {
            return Err(RbiError::Handshake(
                "session cancelled before broker spawn_session".to_owned(),
            ));
        }

        let worker = self.pool.select_worker_for_launch().await?;
        match worker {
            #[cfg(target_os = "linux")]
            BrokerPoolWorker::LocalUds {
                client,
                egress_socket_dir,
                ..
            } => {
                fs::create_dir_all(egress_socket_dir)?;
                fs::set_permissions(egress_socket_dir, fs::Permissions::from_mode(0o700))?;

                let egress_socket_path =
                    egress_socket_dir.join(format!("rbi-egress-{session_id}.sock"));
                let egress_handle =
                    UdsEgressListener::bind(&egress_socket_path, Arc::new(proxy))?.spawn();

                let broker = client.clone();
                let spawn_started = Instant::now();
                let spawned = tokio::select! {
                    res = tokio::time::timeout(
                        SANDBOX_LAUNCH_TIMEOUT,
                        broker.spawn_session(session_id, self.profile),
                    ) => match res {
                        Ok(Ok(info)) => info,
                        Ok(Err(err)) => {
                            egress_handle.shutdown().await;
                            return Err(RbiError::Broker(err));
                        }
                        Err(_) => {
                            let _ = broker.destroy_session(session_id).await;
                            egress_handle.shutdown().await;
                            return Err(RbiError::Handshake(
                                "timed out waiting for broker spawn_session".to_owned(),
                            ));
                        }
                    },
                    () = cancel.cancelled() => {
                        let _ = broker.destroy_session(session_id).await;
                        egress_handle.shutdown().await;
                        return Err(RbiError::Handshake(
                            "session cancelled during broker spawn_session".to_owned(),
                        ));
                    }
                };
                let spawn_ms = duration_ms(spawn_started.elapsed());

                // Single-shot host-to-guest control handshake over the broker's vsock UDS channel.
                let mut guest_cfg =
                    build_guest_session_config(session_id, options, viewport, custom_ca_pem);
                let (max_w, max_h) =
                    effective_viewport_ceiling(&options.session_limits, self.profile);
                guest_cfg.h264_capture = self.enable_h264_capture;
                guest_cfg.max_viewport_width = Some(max_w);
                guest_cfg.max_viewport_height = Some(max_h);
                guest_cfg.h264_bitrate_kbps = Some(self.profile.h264_bitrate_kbps());
                let handshake_started = Instant::now();
                let cdp_stream = tokio::select! {
                    res = tokio::time::timeout(
                        SANDBOX_LAUNCH_TIMEOUT,
                        perform_guest_handshake(&spawned.vsock_uds_path, &guest_cfg),
                    ) => match res {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => {
                            let _ = broker.destroy_session(session_id).await;
                            egress_handle.shutdown().await;
                            return Err(err);
                        }
                        Err(_) => {
                            let _ = broker.destroy_session(session_id).await;
                            egress_handle.shutdown().await;
                            return Err(RbiError::Handshake(
                                "timed out waiting for guest control handshake".to_owned(),
                            ));
                        }
                    },
                    () = cancel.cancelled() => {
                        let _ = broker.destroy_session(session_id).await;
                        egress_handle.shutdown().await;
                        return Err(RbiError::Handshake(
                            "session cancelled during guest control handshake".to_owned(),
                        ));
                    }
                };
                let handshake_ms = duration_ms(handshake_started.elapsed());

                let transport: Arc<dyn CdpTransport> =
                    Arc::new(NulDelimitedCdpTransport::from_stream(cdp_stream));

                let file_transfer_connector: Option<Arc<dyn GuestFileTransferConnector>> =
                    spawned.file_transfer_uds_path.map(|p| {
                        Arc::new(LocalUdsFileTransferConnector::new(p))
                            as Arc<dyn GuestFileTransferConnector>
                    });

                Ok(RbiSandboxInstance::new(transport, move || {
                    Box::pin(async move {
                        if let Err(err) = broker.destroy_session(session_id).await {
                            warn!(
                                session_id = %session_id,
                                error = %err,
                                "Failed to destroy RBI sandbox via broker"
                            );
                        }
                        egress_handle.shutdown().await;
                    })
                })
                .with_media_uds_path(spawned.media_uds_path)
                .with_file_transfer_connector(file_transfer_connector)
                .with_launch_timings(SandboxLaunchTimings {
                    spawn_ms,
                    handshake_ms,
                }))
            }
            #[cfg(not(target_os = "linux"))]
            BrokerPoolWorker::LocalUds {
                label, socket_path, ..
            } => {
                warn!(
                    session_id = %session_id,
                    worker = %label,
                    socket_path = %socket_path.display(),
                    "Rejecting local-broker RBI session launch fail-closed on non-Linux host"
                );
                Err(RbiError::UnsupportedPlatform(
                    UNSUPPORTED_LOCAL_BROKER_PLATFORM_MSG.to_owned(),
                ))
            }
            BrokerPoolWorker::RemoteQuic { client, .. } => {
                let client = Arc::clone(client);
                // Register Warpgate-resident EgressProxy and media channel BEFORE spawning so any
                // immediate `0x03` / `0x04` tunnel-back stream from the remote worker is accepted.
                client.register_session_egress(session_id, Arc::new(proxy));
                let media_rx = client.register_session_media(session_id);

                let spawn_started = Instant::now();
                let _spawned = tokio::select! {
                    res = tokio::time::timeout(
                        SANDBOX_LAUNCH_TIMEOUT,
                        client.spawn_session(session_id, self.profile),
                    ) => match res {
                        Ok(Ok(info)) => info,
                        Ok(Err(err)) => {
                            client.unregister_session_egress(session_id);
                            client.unregister_session_media(session_id);
                            return Err(RbiError::Broker(err));
                        }
                        Err(_) => {
                            let _ = client.destroy_session(session_id).await;
                            client.unregister_session_egress(session_id);
                            client.unregister_session_media(session_id);
                            return Err(RbiError::Handshake(
                                "timed out waiting for remote broker spawn_session".to_owned(),
                            ));
                        }
                    },
                    () = cancel.cancelled() => {
                        let _ = client.destroy_session(session_id).await;
                        client.unregister_session_egress(session_id);
                        client.unregister_session_media(session_id);
                        return Err(RbiError::Handshake(
                            "session cancelled during remote broker spawn_session".to_owned(),
                        ));
                    }
                };
                let spawn_ms = duration_ms(spawn_started.elapsed());

                // Run periodic 30s `HeartbeatLease` task (`AbortOnDrop`) for the active remote session.
                let heartbeat_guard =
                    client.spawn_heartbeat_task(session_id, self.heartbeat_interval);

                let mut guest_cfg =
                    build_guest_session_config(session_id, options, viewport, custom_ca_pem);
                let (max_w, max_h) =
                    effective_viewport_ceiling(&options.session_limits, self.profile);
                guest_cfg.h264_capture = self.enable_h264_capture;
                guest_cfg.max_viewport_width = Some(max_w);
                guest_cfg.max_viewport_height = Some(max_h);
                guest_cfg.h264_bitrate_kbps = Some(self.profile.h264_bitrate_kbps());
                let handshake_started = Instant::now();
                let cdp_stream = tokio::select! {
                    res = tokio::time::timeout(
                        SANDBOX_LAUNCH_TIMEOUT,
                        async {
                            let stream = client.open_cdp_stream(session_id).await?;
                            perform_guest_handshake_on_stream(stream, &guest_cfg).await
                        },
                    ) => match res {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => {
                            drop(heartbeat_guard);
                            let _ = client.destroy_session(session_id).await;
                            client.unregister_session_egress(session_id);
                            client.unregister_session_media(session_id);
                            return Err(err);
                        }
                        Err(_) => {
                            drop(heartbeat_guard);
                            let _ = client.destroy_session(session_id).await;
                            client.unregister_session_egress(session_id);
                            client.unregister_session_media(session_id);
                            return Err(RbiError::Handshake(
                                "timed out waiting for remote guest control handshake".to_owned(),
                            ));
                        }
                    },
                    () = cancel.cancelled() => {
                        drop(heartbeat_guard);
                        let _ = client.destroy_session(session_id).await;
                        client.unregister_session_egress(session_id);
                        client.unregister_session_media(session_id);
                        return Err(RbiError::Handshake(
                            "session cancelled during remote guest control handshake".to_owned(),
                        ));
                    }
                };
                let handshake_ms = duration_ms(handshake_started.elapsed());

                let transport: Arc<dyn CdpTransport> =
                    Arc::new(NulDelimitedCdpTransport::from_stream(cdp_stream));

                let file_transfer_connector: Arc<dyn GuestFileTransferConnector> = Arc::new(
                    RemoteQuicFileTransferConnector::new(Arc::clone(&client), session_id),
                );

                Ok(RbiSandboxInstance::new(transport, move || {
                    Box::pin(async move {
                        drop(heartbeat_guard);
                        if let Err(err) = client.destroy_session(session_id).await {
                            warn!(
                                session_id = %session_id,
                                error = %err,
                                "Failed to destroy remote RBI sandbox via broker"
                            );
                        }
                        client.unregister_session_egress(session_id);
                        client.unregister_session_media(session_id);
                    })
                })
                .with_media_rx(Some(media_rx))
                .with_file_transfer_connector(Some(file_transfer_connector))
                .with_launch_timings(SandboxLaunchTimings {
                    spawn_ms,
                    handshake_ms,
                }))
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn is_kata_hvsock_path(path: &Path) -> bool {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    canonical.file_name().and_then(|n| n.to_str()) == Some("kata.hvsock")
}

#[cfg(target_os = "linux")]
async fn read_hvsock_line_unbuffered(stream: &mut UnixStream) -> Result<String, RbiError> {
    let mut bytes = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await.map_err(|e| {
            RbiError::Handshake(format!("failed to read Kata hvsock CONNECT response: {e}"))
        })?;
        if n == 0 {
            return Err(RbiError::Handshake(
                "Kata hvsock closed before CONNECT response".to_owned(),
            ));
        }
        bytes.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if bytes.len() > 256 {
            return Err(RbiError::Handshake(
                "Kata hvsock CONNECT response line too long".to_owned(),
            ));
        }
    }
    String::from_utf8(bytes).map_err(|_| {
        RbiError::Handshake("Kata hvsock CONNECT response was not valid UTF-8".to_owned())
    })
}

#[cfg(target_os = "linux")]
async fn perform_guest_handshake(
    vsock_uds_path: &Path,
    guest_cfg: &GuestSessionConfig,
) -> Result<UnixStream, RbiError> {
    let is_hvsock = is_kata_hvsock_path(vsock_uds_path);
    let stream = if is_hvsock {
        // Retry CONNECT 3127\n briefly while the Kata guest kernel + PID 1 finish booting.
        loop {
            match UnixStream::connect(vsock_uds_path).await {
                Ok(mut s) => {
                    let connect_cmd = format!("CONNECT {DEFAULT_CONTROL_VSOCK_PORT}\n");
                    if s.write_all(connect_cmd.as_bytes()).await.is_ok()
                        && let Ok(line) = read_hvsock_line_unbuffered(&mut s).await
                    {
                        if line.starts_with("OK ") {
                            break s;
                        }
                        if !line.trim().is_empty() {
                            return Err(RbiError::Handshake(format!(
                                "unexpected Kata hvsock CONNECT response: {}",
                                line.trim()
                            )));
                        }
                    }
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::NotFound
                            | std::io::ErrorKind::ConnectionReset
                    ) => {}
                Err(err) => {
                    return Err(RbiError::Handshake(format!(
                        "failed to connect to Kata hvsock: {err}"
                    )));
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    } else {
        UnixStream::connect(vsock_uds_path).await.map_err(|e| {
            RbiError::Handshake(format!("failed to connect to guest control socket: {e}"))
        })?
    };

    perform_guest_handshake_on_stream(stream, guest_cfg).await
}

/// Performs the single-shot `GuestSessionConfig` / `GuestHandshakeAck` exchange over any async
/// control stream (local UDS or remote QUIC `0x02` stream).
pub async fn perform_guest_handshake_on_stream<S>(
    mut stream: S,
    guest_cfg: &GuestSessionConfig,
) -> Result<S, RbiError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_frame(&mut stream, guest_cfg)
        .await
        .map_err(|e| RbiError::Handshake(format!("failed to send guest session config: {e}")))?;
    let ack: GuestHandshakeAck = read_frame(&mut stream)
        .await
        .map_err(|e| RbiError::Handshake(format!("failed to read guest handshake ack: {e}")))?
        .ok_or_else(|| {
            RbiError::Handshake("guest closed control socket before handshake ack".to_owned())
        })?;
    if ack.session_id != guest_cfg.session_id {
        return Err(RbiError::Handshake(format!(
            "guest handshake ack session_id mismatch: expected {}, got {}",
            guest_cfg.session_id, ack.session_id
        )));
    }
    Ok(stream)
}

/// Manages active Remote Browser Isolation (RBI) sessions across users, enforcing capacity limits,
/// `user_id` ownership, `warpgate-web-clients-common` admission/lifecycle, timers, and broker teardown.
pub struct RbiClientManager {
    registry: ClientManager<RbiSession>,
    config: RbiManagerConfig,
    launcher: Arc<dyn RbiSandboxLauncher>,
}

impl Default for RbiClientManager {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for RbiClientManager {
    type Target = ClientManager<RbiSession>;

    fn deref(&self) -> &Self::Target {
        &self.registry
    }
}

struct FailClosedSandboxLauncher {
    error_message: String,
}

#[async_trait]
impl RbiSandboxLauncher for FailClosedSandboxLauncher {
    async fn launch(
        &self,
        _session_id: Uuid,
        _options: &TargetRemoteBrowserOptions,
        _metadata: &SessionMetadata,
        _viewport: (u16, u16),
        _resolved_auth: ResolvedEgressAuth,
    ) -> Result<RbiSandboxInstance, RbiError> {
        Err(RbiError::Broker(BrokerError::Transport(
            self.error_message.clone(),
        )))
    }
}

impl RbiClientManager {
    pub fn new() -> Self {
        Self::with_config(RbiManagerConfig::default())
    }

    /// Builds an [`RbiClientManager`] strictly from [`Services`] YAML configuration, validating
    /// `rbi:` fail-fast (including `broker_transports` PEM files) and sweeping any leftover orphan
    /// staging directories at startup.
    pub async fn try_from_services(services: &Services) -> Result<Self, RbiError> {
        let cfg = {
            let wg_cfg = services.config.lock().await;
            RbiManagerConfig::try_from_server_config(
                wg_cfg.store.rbi.as_ref(),
                services.global_params.paths_relative_to(),
            )?
        };
        if let Err(err) = sweep_orphan_sas_dirs(&cfg.sas_root_dir) {
            warn!(
                path = %cfg.sas_root_dir.display(),
                error = %err,
                "Failed sweeping orphan RBI file-transfer staging dirs at startup"
            );
        }
        Ok(Self::try_with_config(cfg)?)
    }

    /// Constructs an [`RbiClientManager`] from `config`, returning any initialization error when
    /// non-empty `broker_transports` fail to initialize (for example, invalid PEM or UDP bind
    /// errors).
    pub fn try_with_config(config: RbiManagerConfig) -> Result<Self, BrokerError> {
        let effective_mgmt = config.effective_host_management_ips();
        let launcher_base = if !config.broker_transports.is_empty() {
            BrokerSandboxLauncher::with_transports(
                config.broker_transports.clone(),
                config.profile,
            )?
        } else {
            BrokerSandboxLauncher::new(
                config.broker_socket_path.clone(),
                config.egress_socket_dir.clone(),
                config.profile,
            )
        };
        let launcher = Arc::new(
            launcher_base
                .with_host_management_ips(effective_mgmt)
                .with_enable_h264_capture(config.enable_h264_capture),
        );
        Ok(Self::with_launcher(config, launcher))
    }

    /// Constructs an [`RbiClientManager`] from `config`.
    ///
    /// When `config.broker_transports` is non-empty and fails to initialize, this fails closed by
    /// preserving the initialization error in a fail-closed launcher instead of silently falling
    /// back to local UDS, so `launch()` returns the real configuration error.
    pub fn with_config(config: RbiManagerConfig) -> Self {
        let effective_mgmt = config.effective_host_management_ips();
        let launcher: Arc<dyn RbiSandboxLauncher> = if !config.broker_transports.is_empty() {
            match BrokerSandboxLauncher::with_transports(
                config.broker_transports.clone(),
                config.profile,
            ) {
                Ok(base) => Arc::new(
                    base.with_host_management_ips(effective_mgmt)
                        .with_enable_h264_capture(config.enable_h264_capture),
                ),
                Err(err) => {
                    warn!(
                        error = %err,
                        "Failed to initialize configured broker_transports pool; failing closed (refusing local UDS fallback)"
                    );
                    Arc::new(FailClosedSandboxLauncher {
                        error_message: format!(
                            "failed to initialize configured broker_transports: {err}"
                        ),
                    })
                }
            }
        } else {
            Arc::new(
                BrokerSandboxLauncher::new(
                    config.broker_socket_path.clone(),
                    config.egress_socket_dir.clone(),
                    config.profile,
                )
                .with_host_management_ips(effective_mgmt)
                .with_enable_h264_capture(config.enable_h264_capture),
            )
        };
        Self::with_launcher(config, launcher)
    }

    pub fn with_launcher(config: RbiManagerConfig, launcher: Arc<dyn RbiSandboxLauncher>) -> Self {
        Self {
            registry: ClientManager::new(),
            config,
            launcher,
        }
    }

    pub const fn config(&self) -> &RbiManagerConfig {
        &self.config
    }

    /// Creates, registers, and launches an RBI session for an authorized `RemoteBrowser` target.
    pub async fn create_session(
        &self,
        services: &Services,
        authorization: TargetAuthorization,
        proof: Option<AuthorizationProofSource>,
        remote_address: Option<SocketAddr>,
        viewport: Option<(u16, u16)>,
        post_approval_check: PostApprovalCheck,
    ) -> Result<UserSessionId, WarpgateError> {
        self.create_session_with_dpr(
            services,
            authorization,
            proof,
            remote_address,
            viewport,
            None,
            post_approval_check,
        )
        .await
    }

    /// Creates, registers, and launches an RBI session with an optional client `devicePixelRatio`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_session_with_dpr(
        &self,
        services: &Services,
        authorization: TargetAuthorization,
        proof: Option<AuthorizationProofSource>,
        remote_address: Option<SocketAddr>,
        viewport: Option<(u16, u16)>,
        device_pixel_ratio: Option<f32>,
        post_approval_check: PostApprovalCheck,
    ) -> Result<UserSessionId, WarpgateError> {
        let authorization = authorization.narrow::<TargetRemoteBrowserOptions>()?;
        let user_id = authorization.user_info().id;
        let username = authorization.user_info().username.clone();
        let target_name = authorization.target().name.clone();
        let target_kind = TargetKind::RemoteBrowser;

        let cancel = CancellationToken::new();
        let server_handle = register_provisional_web_client_session(
            services,
            Protocol::RemoteBrowser,
            remote_address,
            &cancel,
        )
        .await?;
        let session_id = server_handle.lock().await.user_session_id();

        let session = Arc::new(RbiSession::new(
            session_id,
            user_id,
            target_name.clone(),
            target_kind,
            server_handle,
            cancel,
            self.config.max_buffered_frames,
            self.config.max_buffered_frame_bytes,
        ));

        if let Err(err) = self
            .registry
            .try_insert_with_limits(
                session.clone(),
                self.config.max_sessions_per_user,
                Some(self.config.max_total_sessions),
            )
            .await
        {
            session.abort();
            return Err(err);
        }

        // Reaped unless a client attaches; attaching cancels the disconnect timer.
        session.start_disconnect_timer(self.registry.clone()).await;

        let config = self.config.clone();
        let launcher = Arc::clone(&self.launcher);
        let registry = self.registry.clone();
        let services = services.clone();

        tokio::spawn(
            run_session(
                session,
                authorization,
                proof,
                remote_address,
                viewport,
                device_pixel_ratio,
                post_approval_check,
                config,
                launcher,
                registry,
                services,
            )
            .instrument(info_span!("web-rbi", session = %session_id)),
        );

        debug!(session = %session_id, user = %username, target = %target_name, "Web-RBI session created");
        Ok(session_id)
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    session: Arc<RbiSession>,
    authorization: TargetAuthorization<TargetRemoteBrowserOptions>,
    proof: Option<AuthorizationProofSource>,
    remote_address: Option<SocketAddr>,
    requested_viewport: Option<(u16, u16)>,
    requested_dpr: Option<f32>,
    post_approval_check: PostApprovalCheck,
    config: RbiManagerConfig,
    launcher: Arc<dyn RbiSandboxLauncher>,
    registry: ClientManager<RbiSession>,
    services: Services,
) {
    let session_for_connect = Arc::clone(&session);
    let secret_backends = Arc::clone(&services.secret_backends);
    let recordings = Arc::clone(&services.recordings);
    run_web_client_lifecycle(
        &session,
        registry,
        &services,
        authorization,
        proof,
        remote_address,
        post_approval_check,
        |admitted| async move {
            drive_admitted_session(
                &session_for_connect,
                admitted,
                requested_viewport,
                requested_dpr,
                &config,
                &launcher,
                &secret_backends,
                &recordings,
            )
            .await
        },
    )
    .await;
}

fn mouse_button_bit(button: MouseButtonKind) -> u8 {
    match button {
        MouseButtonKind::None => 0,
        MouseButtonKind::Left => 1,
        MouseButtonKind::Middle => 2,
        MouseButtonKind::Right => 4,
        MouseButtonKind::Back => 8,
        MouseButtonKind::Forward => 16,
    }
}

/// Scales a logical CSS pointer coordinate into the physical recorded H.264 stream coordinate
/// space (`(coord * stream_dim / css_dim).round()`), clamped to `[0, stream_dim]`.
pub fn scale_pointer_coord_for_recording(coord: f64, css_dim: u16, stream_dim: u16) -> u16 {
    if !coord.is_finite() || coord <= 0.0 || css_dim == 0 {
        return 0;
    }
    let scaled = (coord * f64::from(stream_dim)) / f64::from(css_dim);
    scaled.round().clamp(0.0, f64::from(stream_dim)) as u16
}

enum GuestResizeOutcome {
    Resized {
        requested: EffectiveViewport,
        actual_stream_w: u16,
        actual_stream_h: u16,
    },
    Failed {
        requested: EffectiveViewport,
        previous: EffectiveViewport,
        error: String,
    },
}

type InFlightResizeFuture = Pin<Box<dyn Future<Output = GuestResizeOutcome> + Send>>;

async fn run_guest_resize_rpc(
    connector: Arc<dyn GuestFileTransferConnector>,
    requested: EffectiveViewport,
    previous: EffectiveViewport,
) -> GuestResizeOutcome {
    let rpc = async {
        let mut stream = connector
            .open()
            .await
            .map_err(|err| format!("failed opening guest control RPC stream: {err}"))?;
        write_frame(
            &mut stream,
            &GuestFileTransferRequest::ResizeDisplay {
                width: requested.stream_width,
                height: requested.stream_height,
            },
        )
        .await
        .map_err(|err| format!("failed sending ResizeDisplay RPC: {err}"))?;
        let resp: Option<GuestFileTransferResponse> = read_frame(&mut stream)
            .await
            .map_err(|err| format!("failed reading ResizeDisplay response: {err}"))?;
        match resp {
            Some(GuestFileTransferResponse::DisplayResized { width, height }) => {
                Ok((width, height))
            }
            Some(GuestFileTransferResponse::Error { code, message }) => {
                Err(format!("guest rejected ResizeDisplay ({code:?}): {message}"))
            }
            other => Err(format!("unexpected ResizeDisplay response: {other:?}")),
        }
    };

    match tokio::time::timeout(GUEST_RESIZE_RPC_TIMEOUT, rpc).await {
        Ok(Ok((actual_stream_w, actual_stream_h))) => GuestResizeOutcome::Resized {
            requested,
            actual_stream_w,
            actual_stream_h,
        },
        Ok(Err(error)) => GuestResizeOutcome::Failed {
            requested,
            previous,
            error,
        },
        Err(_) => GuestResizeOutcome::Failed {
            requested,
            previous,
            error: format!(
                "timed out after {} ms waiting for guest ResizeDisplay RPC",
                GUEST_RESIZE_RPC_TIMEOUT.as_millis()
            ),
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_admitted_session(
    session: &Arc<RbiSession>,
    admitted: AdmittedTarget<TargetRemoteBrowserOptions>,
    requested_viewport: Option<(u16, u16)>,
    requested_dpr: Option<f32>,
    config: &RbiManagerConfig,
    launcher: &Arc<dyn RbiSandboxLauncher>,
    secret_backends: &Arc<SecretBackendRegistry>,
    recordings: &Arc<SessionRecordings>,
) -> Result<(), RbiError> {
    let started_at = Instant::now();
    let target_session_id = admitted.id();
    let options = admitted.options().clone();
    let metadata = SessionMetadata {
        session_id: target_session_id,
        user_id: admitted.user_info().id,
        target_id: admitted.target().id,
        target_name: admitted.target().name.clone(),
    };

    emit_session_admitted(&metadata, &options.url);
    session.set_phase(LiveSessionPhase::Connecting).await;

    let initial_req = requested_viewport.unwrap_or((1280, 720));
    let initial_eff = compute_effective_viewport(
        initial_req.0,
        initial_req.1,
        requested_dpr,
        &options.session_limits,
        config.profile,
    );
    let initial_stream_viewport = (initial_eff.stream_width, initial_eff.stream_height);

    let recorder = {
        let rec_metadata = RemoteBrowserRecordingMetadata::RemoteBrowser {
            target_name: metadata.target_name.clone(),
            target_host: sanitize_destination_host(&options.url),
            initial_width: initial_eff.stream_width,
            initial_height: initial_eff.stream_height,
        };
        match recordings
            .start::<RemoteBrowserRecorder, _>(&target_session_id, rec_metadata)
            .await
        {
            Ok(Some(rec)) => {
                rec.attach_audit_context(
                    metadata.user_id,
                    metadata.target_id,
                    metadata.target_name.clone(),
                );
                rec.record_resize(initial_eff.stream_width, initial_eff.stream_height);
                Some(Arc::new(rec))
            }
            Ok(None) => None,
            Err(error) => {
                warn!(
                    session_id = %target_session_id,
                    %error,
                    "Failed to start RBI session recording; continuing session unrecorded"
                );
                None
            }
        }
    };
    let policy_event_sink_for_ft = recorder.as_ref().map(|rec| {
        let rec = Arc::clone(rec);
        PolicyEventSink::new(move |event, detail| {
            rec.record_policy_event(event, detail);
        })
    });
    let policy_event_sink = recorder.as_ref().map(|rec| {
        let rec = Arc::clone(rec);
        PolicyEventSink::new(move |event, detail| {
            rec.record_policy_event(event, detail);
        })
    });

    let resolved_auth = match ResolvedEgressAuth::resolve(&options, secret_backends.as_ref()).await
    {
        Ok(auth) => {
            if auth.is_active() {
                emit_egress_auth_configured(
                    &metadata,
                    &options.url,
                    auth.http_mode().as_str(),
                    &auth.sorted_header_names(),
                    auth.has_mtls(),
                    auth.mtls_cert_sha256(),
                );
            }
            auth
        }
        Err((reason, detail)) => {
            warn!(
                session_id = %target_session_id,
                reason = reason.as_str(),
                "Failed to resolve RBI egress authentication"
            );
            emit_egress_auth_failed(&metadata, &options.url, reason);
            if let Some(rec) = &recorder {
                rec.record_policy_event(
                    "egress_auth_failed",
                    &format!(
                        "{} ({})",
                        sanitize_destination_host(&options.url),
                        reason.as_str()
                    ),
                );
                rec.finalize().await;
            }
            emit_session_closed(
                &metadata,
                SessionCloseReason::Error,
                started_at.elapsed().as_secs(),
            );
            return Err(RbiError::EgressAuth(detail));
        }
    };

    let cancel = session.cancellation();
    let launch_started = Instant::now();
    let mut sandbox = match launcher
        .launch_cancellable_with_policy_sink(
            session.id().0,
            &options,
            &metadata,
            initial_stream_viewport,
            resolved_auth,
            cancel.clone(),
            policy_event_sink,
        )
        .await
    {
        Ok(s) => s,
        Err(err) => {
            if cancel.is_cancelled() {
                emit_session_revoked(&metadata, SessionRevokeReason::AdminRevoked);
                if let Some(rec) = &recorder {
                    rec.record_policy_event(
                        "session_revoked",
                        SessionRevokeReason::AdminRevoked.as_str(),
                    );
                    rec.finalize().await;
                }
                emit_session_closed(
                    &metadata,
                    SessionCloseReason::Revoked,
                    started_at.elapsed().as_secs(),
                );
            } else {
                warn!(
                    session_id = %target_session_id,
                    error = %err,
                    "Failed to launch RBI sandbox"
                );
                if let Some(rec) = &recorder {
                    rec.finalize().await;
                }
                emit_session_closed(
                    &metadata,
                    SessionCloseReason::Error,
                    started_at.elapsed().as_secs(),
                );
            }
            return Err(err);
        }
    };

    let launch_timings = sandbox
        .launch_timings
        .unwrap_or_else(|| SandboxLaunchTimings {
            spawn_ms: duration_ms(launch_started.elapsed()),
            handshake_ms: 0,
        });
    info!(
        session_id = %target_session_id,
        spawn_ms = launch_timings.spawn_ms,
        handshake_ms = launch_timings.handshake_ms,
        "RBI sandbox launched"
    );

    let timers = config
        .timer_override
        .unwrap_or_else(|| RbiSessionTimers::from_limits(&options.session_limits));
    let timer_handle = tokio::spawn(run_limit_timers(Arc::clone(session), timers));

    let driver = Arc::new(CdpDriver::new(Arc::clone(&sandbox.cdp_transport)));
    let mut input_rx = session.take_input_rx().unwrap_or_else(|| {
        let (tx, rx) = mpsc::channel::<RbiClientMessage>(INPUT_CHANNEL_CAPACITY);
        session.bind_input(tx);
        rx
    });

    // Always keep the guest `vsock:3131` / QUIC `0x05` control RPC connector available for
    // `ResizeDisplay`, while keeping `SessionFileSas` and `RbiFileTransferHandle` strictly gated
    // on `options.transfer_policy.upload || options.transfer_policy.download`.
    let guest_rpc_connector: Option<Arc<dyn GuestFileTransferConnector>> =
        sandbox.file_transfer_connector.take();

    let file_transfer_handle: Option<Arc<RbiFileTransferHandle>> = if options.transfer_policy.upload
        || options.transfer_policy.download
    {
        let icap_scanner: Option<Arc<dyn IcapScanner>> = options
            .transfer_policy
            .file_transfer
            .icap_profile
            .as_deref()
            .and_then(|profile_name| {
                let scanner_cfg = config.icap_scanners.get(profile_name)?;
                match Rfc3507IcapClient::new(profile_name, scanner_cfg) {
                    Ok(client) => Some(Arc::new(client) as Arc<dyn IcapScanner>),
                    Err(err) => {
                        warn!(
                            session_id = %target_session_id,
                            profile = profile_name,
                            error = %err,
                            "Failed initializing ICAP scanner client; transfers will fail closed"
                        );
                        None
                    }
                }
            });
        match SessionFileSas::new(
            &config.sas_root_dir,
            options.transfer_policy.file_transfer.clone(),
            metadata.clone(),
            icap_scanner,
        ) {
            Ok(sas) => {
                let handle = Arc::new(RbiFileTransferHandle::new(
                    Arc::new(sas),
                    options.transfer_policy.clone(),
                    metadata.clone(),
                    Arc::clone(&driver),
                    guest_rpc_connector.clone(),
                    policy_event_sink_for_ft,
                    cancel.clone(),
                    Arc::clone(session),
                ));
                session.bind_file_transfer(Arc::clone(&handle)).await;
                Some(handle)
            }
            Err(err) => {
                warn!(
                    session_id = %target_session_id,
                    error = %err,
                    "Failed creating session file-transfer staging directory; file transfers will fail closed"
                );
                None
            }
        }
    } else {
        None
    };

    let effective_upload = file_transfer_handle.is_some() && options.transfer_policy.upload;
    let effective_download = file_transfer_handle.is_some() && options.transfer_policy.download;
    session
        .set_transfer_capabilities(effective_upload, effective_download)
        .await;

    let mut media = AdaptiveMediaController::new(
        AdaptiveMediaConfig::default(),
        initial_eff.stream_width,
        initial_eff.stream_height,
    )
    .with_format(config.frame_format);

    let attach_started = Instant::now();
    let mut target_attach_ms: Option<u64> = None;
    let mut first_frame_ms: Option<u64> = None;

    let mut remote_media_rx = sandbox.media_rx.take();
    let h264_transport_available = sandbox.media_uds_path.is_some() || remote_media_rx.is_some();

    let run_result: Result<(), RbiError> = async {
        let egress_policy = EgressPolicy::from_target_options(&options, metadata.clone())?
            .with_host_management_ips(config.effective_host_management_ips());

        driver.apply_initial_policies(&options.transfer_policy).await?;

        let mut current_eff = initial_eff;
        let mut page_navigated = false;
        let mut screencast_started = false;

        if driver.primary_page_session_id().await.is_some() {
            let attach_ms = duration_ms(attach_started.elapsed());
            target_attach_ms = Some(attach_ms);
            info!(
                session_id = %target_session_id,
                target_attach_ms = attach_ms,
                poll_attempts = 0usize,
                "RBI primary page target attached"
            );
            driver.set_effective_viewport(current_eff).await?;
            driver.navigate(&options.url).await?;
            if !h264_transport_available {
                driver.start_screencast(media.current_params()).await?;
                screencast_started = true;
            }
            page_navigated = true;
        }

        session
            .push(RbiServerMessage::ResizeAck {
                width: current_eff.css_width,
                height: current_eff.css_height,
                stream_width: current_eff.stream_width,
                stream_height: current_eff.stream_height,
                effective_dpr: current_eff.effective_dpr,
            })
            .await;
        session
            .push(RbiServerMessage::TransferCapabilities {
                upload: effective_upload,
                download: effective_download,
            })
            .await;
        session.set_phase(LiveSessionPhase::Connected).await;

        let cancel = session.cancellation();
        let target_poll_sleep = tokio::time::sleep(target_poll_delay(0));
        tokio::pin!(target_poll_sleep);
        let mut target_poll_armed = !page_navigated;
        let mut target_poll_attempts: usize = 0;
        let screencast_grace_sleep = tokio::time::sleep(SCREENCAST_FALLBACK_GRACE);
        tokio::pin!(screencast_grace_sleep);
        let mut screencast_grace_armed =
            page_navigated && h264_transport_available && !screencast_started;
        let mut media_stats_interval = tokio::time::interval_at(
            tokio::time::Instant::now() + MEDIA_STATS_LOG_INTERVAL,
            MEDIA_STATS_LOG_INTERVAL,
        );
        media_stats_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_nav_pushed_at: Option<tokio::time::Instant> = None;
        let mut pending_nav_state: Option<(String, bool, bool)> = None;
        let nav_flush_sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(nav_flush_sleep);
        let mut nav_flush_armed = false;

        // Server-side 500ms anti-DoS resize coalescer (1-slot latest-wins + non-blocking RPC).
        let mut last_resize_started_at: Option<tokio::time::Instant> = None;
        let mut pending_resize: Option<EffectiveViewport> = None;
        let resize_cooldown_sleep = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(resize_cooldown_sleep);
        let mut resize_cooldown_armed = false;
        let mut in_flight_resize: Option<InFlightResizeFuture> = None;

        // WRBI v2 H.264 media transport state (automatic WRBI v1 CDP screencast fallback).
        struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
        impl AbortOnDrop {
            fn set(&mut self, handle: tokio::task::JoinHandle<()>) {
                if let Some(prev) = self.0.replace(handle) {
                    prev.abort();
                }
            }
            fn abort(&mut self) {
                if let Some(prev) = self.0.take() {
                    prev.abort();
                }
            }
        }
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.abort();
            }
        }
        let mut client_h264_webcodecs = false;
        let mut client_h264_disabled = false;
        let mut viewer_h264_active = false;
        let mut recorder_h264_active = false;
        let mut pointer_buttons_mask: u8 = 0;
        let mut gop_shedder = GopShedder::new();
        let mut initial_gop_cache = InitialGopCache::new();
        let mut au_dt_stats = AuInterArrivalStats::default();
        let mut last_sent_cursor: Option<String> = None;
        let mut pending_cursor: Option<String> = None;
        let mut media_rx: Option<mpsc::Receiver<GuestMediaAuFrame>> = None;
        let mut media_reader_task = AbortOnDrop(None);

        // When recording is enabled, attach the guest H.264 media stream immediately at session
        // start so audit recordings capture WRBI v2 H.264 even if the viewer uses WRBI v1 or
        // disconnects temporarily.
        if recorder.is_some() && media_rx.is_none() {
            if let Some(rx) = remote_media_rx.take() {
                media_rx = Some(rx);
            } else if let Some(media_path) = sandbox.media_uds_path.clone() {
                let (tx, rx) = mpsc::channel::<GuestMediaAuFrame>(16);
                let task = spawn_guest_media_reader(media_path, tx);
                media_rx = Some(rx);
                media_reader_task.set(task);
            }
        }

        loop {
            if let Some(cursor) = pending_cursor.take()
                && last_sent_cursor.as_deref() != Some(cursor.as_str())
            {
                if session
                    .try_push_without_eviction(RbiServerMessage::CursorChanged {
                        cursor: cursor.clone(),
                    })
                    .await
                {
                    last_sent_cursor = Some(cursor);
                } else {
                    pending_cursor = Some(cursor);
                }
            }

            tokio::select! {
                biased;

                () = cancel.cancelled() => break,

                () = &mut nav_flush_sleep, if nav_flush_armed => {
                    nav_flush_armed = false;
                    if let Some((url, can_go_back, can_go_forward)) = pending_nav_state.take() {
                        session
                            .push(RbiServerMessage::NavigationState {
                                url,
                                can_go_back,
                                can_go_forward,
                            })
                            .await;
                        last_nav_pushed_at = Some(tokio::time::Instant::now());
                    }
                }

                // G-SEC-03: poll the single in-flight guest `ResizeDisplay` RPC in its own
                // non-blocking `tokio::select!` branch so 60 fps `media_rx`, CDP events, and
                // `Ping`/`Pong` never stall during `ffmpeg` hot-reconfiguration.
                resize_outcome = async {
                    match in_flight_resize.as_mut() {
                        Some(fut) => fut.await,
                        None => std::future::pending().await,
                    }
                } => {
                    in_flight_resize = None;
                    match resize_outcome {
                        GuestResizeOutcome::Resized {
                            requested,
                            actual_stream_w,
                            actual_stream_h,
                        } => {
                            let applied = EffectiveViewport {
                                stream_width: actual_stream_w,
                                stream_height: actual_stream_h,
                                ..requested
                            };
                            if applied != requested
                                && driver.primary_page_session_id().await.is_some()
                            {
                                driver.set_effective_viewport(applied).await?;
                            }
                            current_eff = applied;
                            if let Some(rec) = &recorder {
                                rec.record_resize(current_eff.stream_width, current_eff.stream_height);
                            }
                            let _ = media
                                .set_viewport(current_eff.stream_width, current_eff.stream_height);
                            session
                                .push(RbiServerMessage::ResizeAck {
                                    width: current_eff.css_width,
                                    height: current_eff.css_height,
                                    stream_width: current_eff.stream_width,
                                    stream_height: current_eff.stream_height,
                                    effective_dpr: current_eff.effective_dpr,
                                })
                                .await;
                        }
                        GuestResizeOutcome::Failed {
                            requested,
                            previous,
                            error,
                        } => {
                            warn!(
                                session_id = %target_session_id,
                                requested_stream_w = requested.stream_width,
                                requested_stream_h = requested.stream_height,
                                previous_stream_w = previous.stream_width,
                                previous_stream_h = previous.stream_height,
                                %error,
                                "Guest ResizeDisplay RPC failed; realigning CDP and viewer to previous viewport"
                            );
                            current_eff = previous;
                            if driver.primary_page_session_id().await.is_some() {
                                driver.set_effective_viewport(current_eff).await?;
                            }
                            session
                                .push(RbiServerMessage::ResizeAck {
                                    width: current_eff.css_width,
                                    height: current_eff.css_height,
                                    stream_width: current_eff.stream_width,
                                    stream_height: current_eff.stream_height,
                                    effective_dpr: current_eff.effective_dpr,
                                })
                                .await;
                        }
                    }

                    if let Some(next_eff) = pending_resize {
                        if next_eff == current_eff {
                            pending_resize = None;
                            resize_cooldown_armed = false;
                        } else {
                            let now = tokio::time::Instant::now();
                            let elapsed_ok = last_resize_started_at.is_none_or(|prev| {
                                now.saturating_duration_since(prev) >= MIN_SERVER_RESIZE_INTERVAL
                            });
                            if elapsed_ok {
                                pending_resize = None;
                                resize_cooldown_armed = false;
                                last_resize_started_at = Some(now);
                                if driver.primary_page_session_id().await.is_some() {
                                    driver.set_effective_viewport(next_eff).await?;
                                }
                                let needs_guest_rpc = guest_rpc_connector.is_some()
                                    && h264_transport_available
                                    && (media_rx.is_some()
                                        || viewer_h264_active
                                        || recorder_h264_active)
                                    && (next_eff.stream_width != current_eff.stream_width
                                        || next_eff.stream_height != current_eff.stream_height);
                                if needs_guest_rpc
                                    && let Some(conn) = guest_rpc_connector.as_ref()
                                {
                                    in_flight_resize = Some(Box::pin(run_guest_resize_rpc(
                                        Arc::clone(conn),
                                        next_eff,
                                        current_eff,
                                    )));
                                } else {
                                    current_eff = next_eff;
                                    if let Some(rec) = &recorder {
                                        rec.record_resize(
                                            current_eff.stream_width,
                                            current_eff.stream_height,
                                        );
                                    }
                                    let new_params = media.set_viewport(
                                        current_eff.stream_width,
                                        current_eff.stream_height,
                                    );
                                    if !viewer_h264_active
                                        && screencast_started
                                        && driver.primary_page_session_id().await.is_some()
                                    {
                                        driver.start_screencast(new_params).await?;
                                    }
                                    session
                                        .push(RbiServerMessage::ResizeAck {
                                            width: current_eff.css_width,
                                            height: current_eff.css_height,
                                            stream_width: current_eff.stream_width,
                                            stream_height: current_eff.stream_height,
                                            effective_dpr: current_eff.effective_dpr,
                                        })
                                        .await;
                                }
                            } else if let Some(prev) = last_resize_started_at {
                                resize_cooldown_sleep
                                    .as_mut()
                                    .reset(prev + MIN_SERVER_RESIZE_INTERVAL);
                                resize_cooldown_armed = true;
                            }
                        }
                    }
                }

                () = &mut resize_cooldown_sleep, if resize_cooldown_armed => {
                    resize_cooldown_armed = false;
                    if in_flight_resize.is_none()
                        && let Some(next_eff) = pending_resize.take()
                        && next_eff != current_eff
                    {
                        last_resize_started_at = Some(tokio::time::Instant::now());
                        if driver.primary_page_session_id().await.is_some() {
                            driver.set_effective_viewport(next_eff).await?;
                        }
                        let needs_guest_rpc = guest_rpc_connector.is_some()
                            && h264_transport_available
                            && (media_rx.is_some()
                                || viewer_h264_active
                                || recorder_h264_active)
                            && (next_eff.stream_width != current_eff.stream_width
                                || next_eff.stream_height != current_eff.stream_height);
                        if needs_guest_rpc
                            && let Some(conn) = guest_rpc_connector.as_ref()
                        {
                            in_flight_resize = Some(Box::pin(run_guest_resize_rpc(
                                Arc::clone(conn),
                                next_eff,
                                current_eff,
                            )));
                        } else {
                            current_eff = next_eff;
                            if let Some(rec) = &recorder {
                                rec.record_resize(
                                    current_eff.stream_width,
                                    current_eff.stream_height,
                                );
                            }
                            let new_params = media.set_viewport(
                                current_eff.stream_width,
                                current_eff.stream_height,
                            );
                            if !viewer_h264_active
                                && screencast_started
                                && driver.primary_page_session_id().await.is_some()
                            {
                                driver.start_screencast(new_params).await?;
                            }
                            session
                                .push(RbiServerMessage::ResizeAck {
                                    width: current_eff.css_width,
                                    height: current_eff.css_height,
                                    stream_width: current_eff.stream_width,
                                    stream_height: current_eff.stream_height,
                                    effective_dpr: current_eff.effective_dpr,
                                })
                                .await;
                        }
                    }
                }

                maybe_input = input_rx.recv() => {
                    let Some(first_input) = maybe_input else {
                        break;
                    };
                    let mut raw_batch = Vec::with_capacity(MAX_INPUT_COALESCE_BATCH);
                    raw_batch.push(first_input);
                    while raw_batch.len() < MAX_INPUT_COALESCE_BATCH {
                        match input_rx.try_recv() {
                            Ok(next) => raw_batch.push(next),
                            Err(_) => break,
                        }
                    }
                    for input in coalesce_input_batch(raw_batch) {
                        match input {
                            RbiClientMessage::MediaCapabilities { h264_webcodecs } => {
                                client_h264_webcodecs = h264_webcodecs;
                                if h264_webcodecs {
                                    client_h264_disabled = false;
                                    if media_rx.is_none() {
                                        if let Some(rx) = remote_media_rx.take() {
                                            media_rx = Some(rx);
                                        } else if let Some(media_path) = sandbox.media_uds_path.clone() {
                                            let (tx, rx) = mpsc::channel::<GuestMediaAuFrame>(16);
                                            let task = spawn_guest_media_reader(media_path, tx);
                                            media_rx = Some(rx);
                                            media_reader_task.set(task);
                                        }
                                    }
                                    if viewer_h264_active {
                                        gop_shedder.request_keyframe();
                                    } else {
                                        let max_buffered_frames = config.max_buffered_frames.max(1);
                                        let max_buffered_frame_bytes =
                                            config.max_buffered_frame_bytes.max(1);
                                        if initial_gop_cache.can_replay_within(
                                            max_buffered_frames,
                                            max_buffered_frame_bytes,
                                        ) {
                                            let cached_frames = initial_gop_cache.drain();
                                            let replayed_count = cached_frames.len();
                                            viewer_h264_active = true;
                                            gop_shedder = GopShedder::new();
                                            screencast_grace_armed = false;
                                            if screencast_started {
                                                let _ = driver.stop_screencast().await;
                                                screencast_started = false;
                                            }
                                            info!(
                                                session_id = %target_session_id,
                                                replayed_frames = replayed_count,
                                                "Activated WRBI v2 H.264 media transport via InitialGopCache replay"
                                            );
                                            for cached in cached_frames {
                                                let frame_bytes = cached.annex_b.len();
                                                let seq = media.next_seq();
                                                let frame = RbiServerMessage::H264Frame {
                                                    data: cached.annex_b,
                                                    width: cached.width,
                                                    height: cached.height,
                                                    seq,
                                                    timestamp_ms: cached.timestamp_ms,
                                                    is_keyframe: cached.is_keyframe,
                                                };
                                                let oversized = frame_bytes > max_buffered_frame_bytes;
                                                let dropped_delta = session.push_frame(frame).await;
                                                gop_shedder.on_outbox_push(
                                                    cached.is_keyframe,
                                                    dropped_delta,
                                                    oversized,
                                                );
                                                if first_frame_ms.is_none() {
                                                    let ttff_ms = duration_ms(started_at.elapsed());
                                                    first_frame_ms = Some(ttff_ms);
                                                    info!(
                                                        session_id = %target_session_id,
                                                        spawn_ms = launch_timings.spawn_ms,
                                                        handshake_ms = launch_timings.handshake_ms,
                                                        target_attach_ms = target_attach_ms.unwrap_or(0),
                                                        first_frame_ms = ttff_ms,
                                                        transport = "wrbi_v2_h264",
                                                        "RBI first frame delivered"
                                                    );
                                                }
                                                let _ = media
                                                    .record_frame_delivery(frame_bytes, dropped_delta);
                                            }
                                            initial_gop_cache.clear();
                                        } else if media_rx.is_some() && !screencast_started {
                                            screencast_grace_sleep.as_mut().reset(
                                                tokio::time::Instant::now()
                                                    + SCREENCAST_H264_NEGOTIATED_GRACE,
                                            );
                                            screencast_grace_armed = page_navigated;
                                        }
                                    }
                                } else {
                                    client_h264_disabled = true;
                                    screencast_grace_armed = false;
                                    if recorder.is_none() {
                                        media_reader_task.abort();
                                        media_rx = None;
                                        initial_gop_cache.clear();
                                    }
                                    if viewer_h264_active {
                                        viewer_h264_active = false;
                                    }
                                    if !screencast_started
                                        && driver.primary_page_session_id().await.is_some()
                                    {
                                        driver.start_screencast(media.current_params()).await?;
                                        screencast_started = true;
                                    }
                                }
                            }
                            RbiClientMessage::RequestKeyframe => {
                                gop_shedder.request_keyframe();
                            }
                            RbiClientMessage::Ping { ts } => {
                                if let Some(ts) = ts {
                                    let stats = session.outbox_stats().await;
                                    let outbox_queued = u16::try_from(stats.queued_droppable)
                                        .unwrap_or(u16::MAX);
                                    session
                                        .push(RbiServerMessage::Pong {
                                            ts,
                                            h264_active: viewer_h264_active,
                                            outbox_queued,
                                        })
                                        .await;
                                }
                            }
                            RbiClientMessage::CancelFileChooser { request_id } => {
                                if let Some(ft) = &file_transfer_handle {
                                    ft.cancel_file_chooser(request_id).await;
                                }
                            }
                            RbiClientMessage::DismissDownload { transfer_id } => {
                                if let Some(ft) = &file_transfer_handle {
                                    let _ = ft.dismiss_download(transfer_id).await;
                                }
                            }
                            RbiClientMessage::Navigate { url } => {
                                match validate_navigation_url(&url, &egress_policy) {
                                    Ok(validated_url) => {
                                        if driver.primary_page_session_id().await.is_some() {
                                            driver.navigate(&validated_url).await?;
                                        }
                                    }
                                    Err((reason, audit_host)) => {
                                        emit_egress_blocked(&metadata, &audit_host, reason);
                                        if let Some(rec) = &recorder {
                                            rec.record_policy_event(
                                                "egress_blocked",
                                                &format!(
                                                    "{} ({})",
                                                    sanitize_destination_host(&audit_host),
                                                    reason.as_str()
                                                ),
                                            );
                                        }
                                        session
                                            .push(RbiServerMessage::Error {
                                                message: "Navigation blocked: origin not allowed by target policy"
                                                    .to_owned(),
                                            })
                                            .await;
                                    }
                                }
                            }
                            RbiClientMessage::Resize {
                                width,
                                height,
                                device_pixel_ratio,
                            } => {
                                let eff = compute_effective_viewport(
                                    width,
                                    height,
                                    device_pixel_ratio,
                                    &options.session_limits,
                                    config.profile,
                                );
                                if in_flight_resize.is_none()
                                    && pending_resize.is_none()
                                    && eff == current_eff
                                {
                                    continue;
                                }
                                let now = tokio::time::Instant::now();
                                let cooldown_ok = last_resize_started_at.is_none_or(|prev| {
                                    now.saturating_duration_since(prev)
                                        >= MIN_SERVER_RESIZE_INTERVAL
                                });
                                if in_flight_resize.is_none() && cooldown_ok {
                                    pending_resize = None;
                                    resize_cooldown_armed = false;
                                    last_resize_started_at = Some(now);
                                    if driver.primary_page_session_id().await.is_some() {
                                        driver.set_effective_viewport(eff).await?;
                                    }
                                    let needs_guest_rpc = guest_rpc_connector.is_some()
                                        && h264_transport_available
                                        && (media_rx.is_some()
                                            || viewer_h264_active
                                            || recorder_h264_active)
                                        && (eff.stream_width != current_eff.stream_width
                                            || eff.stream_height != current_eff.stream_height);
                                    if needs_guest_rpc
                                        && let Some(conn) = guest_rpc_connector.as_ref()
                                    {
                                        in_flight_resize = Some(Box::pin(run_guest_resize_rpc(
                                            Arc::clone(conn),
                                            eff,
                                            current_eff,
                                        )));
                                    } else {
                                        current_eff = eff;
                                        if let Some(rec) = &recorder {
                                            rec.record_resize(
                                                current_eff.stream_width,
                                                current_eff.stream_height,
                                            );
                                        }
                                        let new_params = media.set_viewport(
                                            current_eff.stream_width,
                                            current_eff.stream_height,
                                        );
                                        if !viewer_h264_active
                                            && screencast_started
                                            && driver.primary_page_session_id().await.is_some()
                                        {
                                            driver.start_screencast(new_params).await?;
                                        }
                                        session
                                            .push(RbiServerMessage::ResizeAck {
                                                width: current_eff.css_width,
                                                height: current_eff.css_height,
                                                stream_width: current_eff.stream_width,
                                                stream_height: current_eff.stream_height,
                                                effective_dpr: current_eff.effective_dpr,
                                            })
                                            .await;
                                    }
                                } else {
                                    // 1-slot latest-wins coalescing (`O(1)`).
                                    pending_resize = Some(eff);
                                    if in_flight_resize.is_none()
                                        && !resize_cooldown_armed
                                        && let Some(prev) = last_resize_started_at
                                    {
                                        resize_cooldown_sleep
                                            .as_mut()
                                            .reset(prev + MIN_SERVER_RESIZE_INTERVAL);
                                        resize_cooldown_armed = true;
                                    }
                                }
                            }
                            other => {
                                if let Some(rec) = &recorder {
                                    match &other {
                                        RbiClientMessage::MouseButton {
                                            x,
                                            y,
                                            button,
                                            pressed,
                                            ..
                                        } => {
                                            let bit = mouse_button_bit(*button);
                                            if *pressed {
                                                pointer_buttons_mask |= bit;
                                            } else {
                                                pointer_buttons_mask &= !bit;
                                            }
                                            rec.record_pointer_input(
                                                scale_pointer_coord_for_recording(
                                                    *x,
                                                    current_eff.css_width,
                                                    current_eff.stream_width,
                                                ),
                                                scale_pointer_coord_for_recording(
                                                    *y,
                                                    current_eff.css_height,
                                                    current_eff.stream_height,
                                                ),
                                                pointer_buttons_mask,
                                                *pressed,
                                            );
                                        }
                                        RbiClientMessage::Key { event_type, .. } => {
                                            if matches!(
                                                event_type,
                                                KeyEventType::KeyDown | KeyEventType::RawKeyDown
                                            ) {
                                                rec.record_input_tick();
                                            }
                                        }
                                        RbiClientMessage::Wheel { .. } => {
                                            rec.record_input_tick();
                                        }
                                        // ClipboardPaste plaintext is strictly never recorded.
                                        _ => {}
                                    }
                                }
                                match driver
                                    .dispatch_input(
                                        &other,
                                        &options.transfer_policy,
                                        &options.session_limits,
                                        &metadata,
                                    )
                                    .await?
                                {
                                    InputDispatchOutcome::Resized { .. } => {}
                                    InputDispatchOutcome::TransferBlocked(channel) => {
                                        if let Some(rec) = &recorder {
                                            rec.record_policy_event(
                                                "transfer_blocked",
                                                channel.as_str(),
                                            );
                                        }
                                        session
                                            .push(RbiServerMessage::TransferBlocked { channel })
                                            .await;
                                    }
                                    InputDispatchOutcome::Dispatched
                                    | InputDispatchOutcome::Ignored => {}
                                }
                            }
                        }
                    }
                }

                () = &mut screencast_grace_sleep, if screencast_grace_armed => {
                    screencast_grace_armed = false;
                    if !viewer_h264_active
                        && !screencast_started
                        && driver.primary_page_session_id().await.is_some()
                    {
                        driver.start_screencast(media.current_params()).await?;
                        screencast_started = true;
                    }
                }

                () = &mut target_poll_sleep, if !page_navigated && target_poll_armed => {
                    target_poll_attempts += 1;
                    if let Err(err) = driver.request_targets().await {
                        warn!(
                            session_id = %target_session_id,
                            attempt = target_poll_attempts,
                            error = %err,
                            "Failed to send CDP Target.getTargets poll"
                        );
                    }
                    if target_poll_attempts >= TARGET_POLL_MAX_ATTEMPTS {
                        warn!(
                            session_id = %target_session_id,
                            attempts = target_poll_attempts,
                            "Exhausted CDP Target.getTargets poll budget without primary page attachment"
                        );
                        target_poll_armed = false;
                    } else {
                        target_poll_sleep
                            .as_mut()
                            .reset(tokio::time::Instant::now() + target_poll_delay(target_poll_attempts));
                    }
                }

                _ = media_stats_interval.tick() => {
                    let stats = media.stats();
                    let params = media.current_params();
                    let (au_dt_p50_ms, au_dt_p95_ms, au_dt_max_ms) = au_dt_stats.take_quantiles();
                    info!(
                        session_id = %target_session_id,
                        frames_sent = stats.frames_sent,
                        bytes_sent = stats.bytes_sent,
                        outbox_drops = stats.outbox_drops,
                        h264_active = viewer_h264_active,
                        gop_shed_frames = gop_shedder.shed_frames(),
                        au_dt_p50_ms,
                        au_dt_p95_ms,
                        au_dt_max_ms,
                        quality = params.quality,
                        every_nth_frame = params.every_nth_frame,
                        "RBI steady-state media stats"
                    );
                }

                raw_frame = driver.recv_raw_frame() => {
                    let Some(raw) = raw_frame? else {
                        break;
                    };
                    let Some(cdp_event) = driver
                        .process_raw_frame(&raw, &options.transfer_policy, &metadata, &mut media)
                        .await?
                    else {
                        continue;
                    };
                    match cdp_event {
                        CdpDriverEvent::Frame(frame) => {
                            if let Some(rec) = &recorder
                                && !recorder_h264_active
                                && let RbiServerMessage::Frame {
                                    data,
                                    width,
                                    height,
                                    ..
                                } = &frame
                            {
                                rec.record_image_frame_base64(data, *width, *height);
                            }
                            if viewer_h264_active {
                                continue;
                            }
                            let frame_bytes = frame.payload_bytes();
                            let dropped_delta = session.push_frame(frame).await;
                            if first_frame_ms.is_none() {
                                let ttff_ms = duration_ms(started_at.elapsed());
                                first_frame_ms = Some(ttff_ms);
                                info!(
                                    session_id = %target_session_id,
                                    spawn_ms = launch_timings.spawn_ms,
                                    handshake_ms = launch_timings.handshake_ms,
                                    target_attach_ms = target_attach_ms.unwrap_or(0),
                                    first_frame_ms = ttff_ms,
                                    "RBI first frame delivered"
                                );
                            }
                            if let Some(updated_params) =
                                media.record_frame_delivery(frame_bytes, dropped_delta)
                                && driver.primary_page_session_id().await.is_some()
                            {
                                driver.start_screencast(updated_params).await?;
                            }
                        }
                        CdpDriverEvent::TransferBlocked(channel) => {
                            if let Some(rec) = &recorder {
                                rec.record_policy_event("transfer_blocked", channel.as_str());
                            }
                            session.push(RbiServerMessage::TransferBlocked { channel }).await;
                        }
                        CdpDriverEvent::NavigationState {
                            url,
                            can_go_back,
                            can_go_forward,
                        } => {
                            if let Some(rec) = &recorder {
                                rec.record_navigation(&url);
                            }
                            session
                                .set_latest_navigation_state(
                                    url.clone(),
                                    can_go_back,
                                    can_go_forward,
                                )
                                .await;
                            let now = tokio::time::Instant::now();
                            let can_emit_now = last_nav_pushed_at.is_none_or(|prev| {
                                now.saturating_duration_since(prev) >= NAVIGATION_STATE_MIN_INTERVAL
                            });
                            if can_emit_now {
                                session
                                    .push(RbiServerMessage::NavigationState {
                                        url,
                                        can_go_back,
                                        can_go_forward,
                                    })
                                    .await;
                                last_nav_pushed_at = Some(now);
                                pending_nav_state = None;
                                nav_flush_armed = false;
                            } else {
                                pending_nav_state = Some((url, can_go_back, can_go_forward));
                                if !nav_flush_armed && let Some(prev) = last_nav_pushed_at {
                                    nav_flush_sleep
                                        .as_mut()
                                        .reset(prev + NAVIGATION_STATE_MIN_INTERVAL);
                                    nav_flush_armed = true;
                                }
                            }
                        }
                        CdpDriverEvent::CursorChanged { cursor } => {
                            if last_sent_cursor.as_deref() == Some(cursor.as_str()) {
                                pending_cursor = None;
                            } else if session
                                .try_push_without_eviction(RbiServerMessage::CursorChanged {
                                    cursor: cursor.clone(),
                                })
                                .await
                            {
                                last_sent_cursor = Some(cursor);
                                pending_cursor = None;
                            } else {
                                pending_cursor = Some(cursor);
                            }
                        }
                        CdpDriverEvent::ChildTargetAttached { is_primary_page: true, .. } => {
                            if target_attach_ms.is_none() {
                                let attach_ms = duration_ms(attach_started.elapsed());
                                target_attach_ms = Some(attach_ms);
                                info!(
                                    session_id = %target_session_id,
                                    target_attach_ms = attach_ms,
                                    poll_attempts = target_poll_attempts,
                                    "RBI primary page target attached"
                                );
                            }
                            driver.set_effective_viewport(current_eff).await?;
                            if !page_navigated {
                                driver.navigate(&options.url).await?;
                                page_navigated = true;
                                target_poll_armed = false;
                            }
                            if !viewer_h264_active && !screencast_started {
                                if !h264_transport_available || client_h264_disabled {
                                    driver.start_screencast(media.current_params()).await?;
                                    screencast_started = true;
                                    screencast_grace_armed = false;
                                } else if !screencast_grace_armed {
                                    let grace = if client_h264_webcodecs {
                                        SCREENCAST_H264_NEGOTIATED_GRACE
                                    } else {
                                        SCREENCAST_FALLBACK_GRACE
                                    };
                                    screencast_grace_sleep
                                        .as_mut()
                                        .reset(tokio::time::Instant::now() + grace);
                                    screencast_grace_armed = true;
                                }
                            }
                        }
                        CdpDriverEvent::ChildTargetAttached { is_primary_page: false, .. } => {}
                        CdpDriverEvent::FileChooserOpened {
                            cdp_session_id,
                            backend_node_id,
                            multiple,
                        } => {
                            if let Some(ft) = &file_transfer_handle {
                                ft.register_file_chooser(cdp_session_id, backend_node_id, multiple)
                                    .await;
                            }
                        }
                        CdpDriverEvent::DownloadWillBegin {
                            guid,
                            suggested_filename,
                        } => {
                            if let Some(ft) = &file_transfer_handle {
                                ft.record_download_begin(guid, suggested_filename).await;
                            }
                        }
                        CdpDriverEvent::DownloadProgress {
                            guid,
                            state,
                            total_bytes,
                            received_bytes,
                        } => {
                            if let Some(ft) = &file_transfer_handle
                                && let Some(filename) = ft
                                    .handle_download_progress(
                                        &guid,
                                        &state,
                                        total_bytes,
                                        received_bytes,
                                    )
                                    .await
                            {
                                let ft_clone = Arc::clone(ft);
                                tokio::spawn(async move {
                                    ft_clone.pull_and_inspect_download(guid, filename).await;
                                });
                            }
                        }
                    }
                }

                maybe_au = async {
                    match media_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match maybe_au {
                        Some(au) => {
                            au_dt_stats.record(Instant::now());
                            let is_keyframe = is_h264_keyframe_au(&au.annex_b);
                            let (w, h) = if au.width > 0 && au.height > 0 {
                                (au.width, au.height)
                            } else {
                                (current_eff.stream_width, current_eff.stream_height)
                            };

                            // Pre-outbox media tap: record every H.264 AU independent of viewer
                            // capabilities or WebSocket outbox backpressure.
                            if let Some(rec) = &recorder {
                                if !recorder_h264_active && is_keyframe {
                                    recorder_h264_active = true;
                                }
                                if recorder_h264_active {
                                    rec.record_h264_frame(
                                        Bytes::copy_from_slice(&au.annex_b),
                                        w,
                                        h,
                                        au.timestamp_ms,
                                    );
                                }
                            }

                            if !client_h264_webcodecs {
                                if !viewer_h264_active {
                                    initial_gop_cache.push(CachedGopFrame {
                                        width: w,
                                        height: h,
                                        timestamp_ms: au.timestamp_ms,
                                        annex_b: au.annex_b,
                                        is_keyframe,
                                    });
                                }
                                continue;
                            }
                            if !viewer_h264_active {
                                if !is_keyframe {
                                    initial_gop_cache.push(CachedGopFrame {
                                        width: w,
                                        height: h,
                                        timestamp_ms: au.timestamp_ms,
                                        annex_b: au.annex_b,
                                        is_keyframe,
                                    });
                                    continue;
                                }
                                initial_gop_cache.clear();
                                viewer_h264_active = true;
                                gop_shedder = GopShedder::new();
                                screencast_grace_armed = false;
                                if screencast_started {
                                    let _ = driver.stop_screencast().await;
                                    screencast_started = false;
                                }
                                info!(
                                    session_id = %target_session_id,
                                    width = w,
                                    height = h,
                                    "Activated WRBI v2 H.264 media transport"
                                );
                            }
                            if !gop_shedder.should_forward(is_keyframe) {
                                continue;
                            }
                            let annex_b = au.annex_b;
                            let frame_bytes = annex_b.len();
                            let max_buffered_frames = config.max_buffered_frames.max(1);
                            let max_buffered_frame_bytes = config.max_buffered_frame_bytes.max(1);
                            if !is_keyframe {
                                let stats = session.outbox_stats().await;
                                if stats.queued_droppable >= max_buffered_frames
                                    || stats.queued_droppable_bytes.saturating_add(frame_bytes)
                                        > max_buffered_frame_bytes
                                {
                                    gop_shedder.on_frame_dropped(false);
                                    let _ = media.on_frame_delivery(1);
                                    continue;
                                }
                            }
                            let seq = media.next_seq();
                            let frame = RbiServerMessage::H264Frame {
                                data: annex_b,
                                width: w,
                                height: h,
                                seq,
                                timestamp_ms: au.timestamp_ms,
                                is_keyframe,
                            };
                            let oversized = frame_bytes > max_buffered_frame_bytes;
                            let dropped_delta = session.push_frame(frame).await;
                            gop_shedder.on_outbox_push(is_keyframe, dropped_delta, oversized);
                            if first_frame_ms.is_none() {
                                let ttff_ms = duration_ms(started_at.elapsed());
                                first_frame_ms = Some(ttff_ms);
                                info!(
                                    session_id = %target_session_id,
                                    spawn_ms = launch_timings.spawn_ms,
                                    handshake_ms = launch_timings.handshake_ms,
                                    target_attach_ms = target_attach_ms.unwrap_or(0),
                                    first_frame_ms = ttff_ms,
                                    transport = "wrbi_v2_h264",
                                    "RBI first frame delivered"
                                );
                            }
                            let _ = media.record_frame_delivery(frame_bytes, dropped_delta);
                        }
                        None => {
                            // Guest H.264 media stream unavailable or closed; automatically fall
                            // back to WRBI v1 CDP Page.startScreencast.
                            media_rx = None;
                            media_reader_task.abort();
                            recorder_h264_active = false;
                            initial_gop_cache.clear();
                            let viewer_h264_was_active = viewer_h264_active;
                            viewer_h264_active = false;
                            screencast_grace_armed = false;
                            warn!(
                                session_id = %target_session_id,
                                viewer_h264_was_active,
                                "WRBI v2 guest H.264 media stream closed; falling back to WRBI v1 CDP screencast"
                            );
                            if !screencast_started
                                && driver.primary_page_session_id().await.is_some()
                            {
                                driver.start_screencast(media.current_params()).await?;
                                screencast_started = true;
                            }
                        }
                    }
                }
            }
        }
        media_reader_task.abort();
        Ok(())
    }
    .await;

    timer_handle.abort();
    let _ = driver.stop_screencast().await;
    session.clear_file_transfer().await;
    sandbox.shutdown().await;

    let close_reason = if let Some(revoke_reason) = session.revoke_reason().await {
        emit_session_revoked(&metadata, revoke_reason);
        if let Some(rec) = &recorder {
            rec.record_policy_event("session_revoked", revoke_reason.as_str());
        }
        match revoke_reason {
            SessionRevokeReason::MaxDurationExceeded => SessionCloseReason::MaxDurationExceeded,
            SessionRevokeReason::IdleTimeoutExceeded => SessionCloseReason::IdleTimeoutExceeded,
            SessionRevokeReason::AdminRevoked | SessionRevokeReason::TargetChangedOrDeleted => {
                SessionCloseReason::Revoked
            }
        }
    } else if session.is_user_closed() || session.is_disconnect_grace_expired() {
        SessionCloseReason::UserDisconnected
    } else if session.cancellation().is_cancelled() {
        emit_session_revoked(&metadata, SessionRevokeReason::AdminRevoked);
        if let Some(rec) = &recorder {
            rec.record_policy_event(
                "session_revoked",
                SessionRevokeReason::AdminRevoked.as_str(),
            );
        }
        SessionCloseReason::Revoked
    } else if run_result.is_err() {
        SessionCloseReason::Error
    } else {
        SessionCloseReason::BackendClosed
    };

    if let Some(rec) = &recorder {
        rec.finalize().await;
    }

    let stats = media.stats();
    info!(
        session_id = %target_session_id,
        reason = close_reason.as_str(),
        duration_ms = duration_ms(started_at.elapsed()),
        spawn_ms = launch_timings.spawn_ms,
        handshake_ms = launch_timings.handshake_ms,
        target_attach_ms,
        first_frame_ms,
        frames_sent = stats.frames_sent,
        bytes_sent = stats.bytes_sent,
        outbox_drops = stats.outbox_drops,
        "RBI session summary"
    );

    emit_session_closed(&metadata, close_reason, started_at.elapsed().as_secs());
    run_result
}

/// Validates a client-requested navigation URL against `egress_policy`.
///
/// Requires `http` or `https`, rejects embedded username/password credentials, normalizes the
/// origin with [`NormalizedOrigin::from_url`], and enforces `egress_policy.is_origin_allowed`.
///
/// Returns `Err((reason, audit_host))` when blocked so callers can emit a secret-free audit event.
fn validate_navigation_url(
    raw_url: &str,
    egress_policy: &EgressPolicy,
) -> Result<String, (EgressBlockReason, String)> {
    let trimmed = raw_url.trim();
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return Err((EgressBlockReason::InvalidRequest, String::new()));
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err((EgressBlockReason::InvalidRequest, String::new()));
    }
    let audit_host = parsed.host_str().unwrap_or_default().to_owned();
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err((EgressBlockReason::InvalidRequest, audit_host));
    }
    let Ok(origin) = NormalizedOrigin::from_url(&parsed, trimmed) else {
        return Err((EgressBlockReason::InvalidRequest, audit_host));
    };
    if !egress_policy.is_origin_allowed(&origin) {
        return Err((EgressBlockReason::OriginNotAllowed, audit_host));
    }
    Ok(parsed.into())
}

/// Spawns a cancel-safe background reader that connects to the broker's `media_uds_path`
/// (`vsock:3130` bridge) and forwards framed H.264 Annex-B Access Units over `tx`.
///
/// If connecting or reading fails (for example, when the guest image lacks `Xvfb`/`ffmpeg`
/// and runs headless CDP screencast only), the task exits cleanly and closes `tx`, allowing
/// the session loop to stay on or automatically fall back to `WRBI v1`.
#[cfg(unix)]
fn spawn_guest_media_reader(
    media_uds_path: PathBuf,
    tx: mpsc::Sender<GuestMediaAuFrame>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut stream = match tokio::time::timeout(
            Duration::from_secs(5),
            UnixStream::connect(&media_uds_path),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                debug!(
                    path = %media_uds_path.display(),
                    error = %err,
                    "Guest H.264 media UDS unavailable; keeping WRBI v1 CDP screencast"
                );
                return;
            }
            Err(_) => {
                debug!(
                    path = %media_uds_path.display(),
                    "Timed out connecting to guest H.264 media UDS; keeping WRBI v1 CDP screencast"
                );
                return;
            }
        };

        loop {
            match read_media_au_frame(&mut stream).await {
                Ok(Some(au)) => {
                    if tx.send(au).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    debug!(
                        path = %media_uds_path.display(),
                        error = %err,
                        "Guest H.264 media stream read failed; falling back to WRBI v1"
                    );
                    break;
                }
            }
        }
    })
}

#[cfg(not(unix))]
fn spawn_guest_media_reader(
    media_uds_path: PathBuf,
    _tx: mpsc::Sender<GuestMediaAuFrame>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        debug!(
            path = %media_uds_path.display(),
            "Local UDS media reader is unavailable on non-Unix hosts; keeping WRBI v1 CDP screencast"
        );
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_poll_delay_uses_bounded_fast_backoff() {
        assert_eq!(target_poll_delay(0), Duration::from_millis(50));
        assert_eq!(target_poll_delay(1), Duration::from_millis(100));
        assert_eq!(target_poll_delay(2), Duration::from_millis(150));
        assert_eq!(target_poll_delay(3), Duration::from_millis(250));
        assert_eq!(target_poll_delay(4), Duration::from_millis(250));
        assert_eq!(target_poll_delay(100), Duration::from_millis(250));
    }

    #[test]
    fn coalesce_input_batch_merges_moves_and_same_modifier_wheels_across_barriers() {
        let batch = vec![
            RbiClientMessage::MouseMove {
                x: 10.0,
                y: 20.0,
                modifiers: 0,
            },
            RbiClientMessage::MouseMove {
                x: 30.0,
                y: 40.0,
                modifiers: 1,
            },
            RbiClientMessage::MouseButton {
                x: 30.0,
                y: 40.0,
                button: MouseButtonKind::Left,
                pressed: true,
                click_count: 1,
                modifiers: 1,
            },
            RbiClientMessage::MouseMove {
                x: 50.0,
                y: 60.0,
                modifiers: 1,
            },
            RbiClientMessage::Wheel {
                x: 50.0,
                y: 60.0,
                delta_x: 0.0,
                delta_y: 100.0,
                modifiers: 0,
            },
            RbiClientMessage::Wheel {
                x: 55.0,
                y: 65.0,
                delta_x: -5.0,
                delta_y: 120.0,
                modifiers: 0,
            },
            RbiClientMessage::Wheel {
                x: 55.0,
                y: 65.0,
                delta_x: 0.0,
                delta_y: 30.0,
                modifiers: 2,
            },
            RbiClientMessage::RequestKeyframe,
            RbiClientMessage::Wheel {
                x: 55.0,
                y: 65.0,
                delta_x: 0.0,
                delta_y: 10.0,
                modifiers: 2,
            },
        ];

        let coalesced = coalesce_input_batch(batch);
        assert_eq!(
            coalesced,
            vec![
                RbiClientMessage::MouseMove {
                    x: 30.0,
                    y: 40.0,
                    modifiers: 1,
                },
                RbiClientMessage::MouseButton {
                    x: 30.0,
                    y: 40.0,
                    button: MouseButtonKind::Left,
                    pressed: true,
                    click_count: 1,
                    modifiers: 1,
                },
                RbiClientMessage::MouseMove {
                    x: 50.0,
                    y: 60.0,
                    modifiers: 1,
                },
                RbiClientMessage::Wheel {
                    x: 55.0,
                    y: 65.0,
                    delta_x: -5.0,
                    delta_y: 220.0,
                    modifiers: 0,
                },
                RbiClientMessage::Wheel {
                    x: 55.0,
                    y: 65.0,
                    delta_x: 0.0,
                    delta_y: 30.0,
                    modifiers: 2,
                },
                RbiClientMessage::RequestKeyframe,
                RbiClientMessage::Wheel {
                    x: 55.0,
                    y: 65.0,
                    delta_x: 0.0,
                    delta_y: 10.0,
                    modifiers: 2,
                },
            ]
        );
    }

    #[test]
    fn au_inter_arrival_stats_computes_quantiles_and_resets() {
        let mut stats = AuInterArrivalStats::default();
        assert_eq!(stats.take_quantiles(), (0, 0, 0));

        let t0 = Instant::now();
        stats.record(t0);
        stats.record(t0 + Duration::from_millis(30));
        stats.record(t0 + Duration::from_millis(63));
        stats.record(t0 + Duration::from_millis(100));
        let (p50, p95, max) = stats.take_quantiles();
        assert_eq!((p50, p95, max), (33, 33, 37));
        assert_eq!(stats.take_quantiles(), (0, 0, 0));
    }

    #[test]
    fn try_from_server_config_applies_defaults_overrides_and_additive_management_ips() {
        let base_dir = Path::new("/srv/warpgate-data");

        // Omitting `rbi:` derives deterministic defaults with `<base_dir>/rbi-sas`.
        let default_cfg = RbiManagerConfig::try_from_server_config(None, base_dir).unwrap();
        assert_eq!(
            default_cfg.broker_socket_path,
            PathBuf::from(DEFAULT_BROKER_SOCKET_PATH)
        );
        assert_eq!(
            default_cfg.egress_socket_dir,
            PathBuf::from(DEFAULT_EGRESS_SOCKET_DIR)
        );
        assert_eq!(default_cfg.sas_root_dir, base_dir.join("rbi-sas"));
        assert!(default_cfg.enable_h264_capture);
        assert_eq!(default_cfg.profile, SessionProfile::Standard);
        assert_eq!(
            default_cfg.max_sessions_per_user,
            DEFAULT_MAX_SESSIONS_PER_USER
        );
        assert_eq!(default_cfg.max_total_sessions, DEFAULT_MAX_TOTAL_SESSIONS);
        assert_eq!(default_cfg.max_buffered_frames, DEFAULT_MAX_BUFFERED_FRAMES);
        assert_eq!(
            default_cfg.max_buffered_frame_bytes,
            DEFAULT_MAX_BUFFERED_FRAME_BYTES
        );
        assert!(default_cfg.broker_transports.is_empty());

        // Custom YAML overrides resolve relative paths against `base_dir` and merge
        // `host_management_ips` additively with auto-detected local NIC IPs.
        let extra_ip: IpAddr = "198.51.100.10".parse().unwrap();
        let mut icap_scanners = BTreeMap::new();
        icap_scanners.insert(
            "corp-av".to_owned(),
            IcapScannerConfig {
                url: "icaps://icap.corp.internal:11344/avscan".into(),
                tls: Default::default(),
                connect_timeout_seconds: 3,
                scan_timeout_seconds: 30,
                preview_bytes: 4096,
                fail_mode: Default::default(),
            },
        );
        let server_cfg = RbiServerConfig {
            broker_socket_path: PathBuf::from("sockets/broker.sock"),
            egress_socket_dir: PathBuf::from("sockets/egress"),
            sas_root_dir: Some(PathBuf::from("custom-sas")),
            host_management_ips: vec![extra_ip],
            enable_h264_capture: false,
            profile: RbiSessionProfileConfig::HighMemory,
            max_sessions_per_user: 6,
            max_total_sessions: 48,
            max_buffered_frames: 24,
            max_buffered_frame_bytes: 8 * 1024 * 1024,
            broker_transports: vec![RbiBrokerTransportConfig::LocalUds {
                socket_path: Some(PathBuf::from("sockets/worker-1.sock")),
                egress_socket_dir: None,
            }],
            icap_scanners,
        };

        let resolved =
            RbiManagerConfig::try_from_server_config(Some(&server_cfg), base_dir).unwrap();
        assert_eq!(
            resolved.broker_socket_path,
            base_dir.join("sockets/broker.sock")
        );
        assert_eq!(resolved.egress_socket_dir, base_dir.join("sockets/egress"));
        assert_eq!(resolved.sas_root_dir, base_dir.join("custom-sas"));
        assert!(!resolved.enable_h264_capture);
        assert_eq!(resolved.profile, SessionProfile::HighMemory);
        assert_eq!(resolved.max_sessions_per_user, 6);
        assert_eq!(resolved.max_total_sessions, 48);
        assert_eq!(resolved.max_buffered_frames, 24);
        assert_eq!(resolved.max_buffered_frame_bytes, 8 * 1024 * 1024);
        assert!(resolved.icap_scanners.contains_key("corp-av"));
        assert!(resolved.host_management_ips.contains(&extra_ip));
        for local_ip in collect_local_host_management_ips() {
            assert!(
                resolved.host_management_ips.contains(&local_ip),
                "expected local management IP {local_ip} to be preserved additively"
            );
        }
        assert_eq!(resolved.broker_transports.len(), 1);
        match &resolved.broker_transports[0] {
            BrokerTransport::LocalUds {
                socket_path,
                egress_socket_dir,
            } => {
                assert_eq!(socket_path, &base_dir.join("sockets/worker-1.sock"));
                assert_eq!(egress_socket_dir, &base_dir.join("sockets/egress"));
            }
            other => panic!("expected LocalUds transport, got {other:?}"),
        }
    }

    #[test]
    fn try_from_server_config_rejects_invalid_config_and_missing_remote_pems() {
        let base_dir = Path::new("/srv/warpgate-data");

        // Invalid ICAP scanner rejected fail-fast
        let mut bad_icap = RbiServerConfig::default();
        bad_icap.icap_scanners.insert(
            "bad".to_owned(),
            IcapScannerConfig {
                url: "http://not-icap/av".into(),
                tls: Default::default(),
                connect_timeout_seconds: 3,
                scan_timeout_seconds: 30,
                preview_bytes: 4096,
                fail_mode: Default::default(),
            },
        );
        assert!(matches!(
            RbiManagerConfig::try_from_server_config(Some(&bad_icap), base_dir),
            Err(RbiError::Config(_))
        ));

        // Unreadable remote_quic_mtls PEM files rejected fail-fast
        let bad_remote = RbiServerConfig {
            broker_transports: vec![RbiBrokerTransportConfig::RemoteQuicMtls {
                name: "worker-1".to_owned(),
                address: "10.0.0.10:4433".parse().unwrap(),
                server_name: "worker-1.internal".to_owned(),
                ca_certificate: PathBuf::from("nonexistent-ca.pem"),
                client_certificate: PathBuf::from("nonexistent-client.pem"),
                client_key: PathBuf::from("nonexistent-client.key"),
                management_ips: Vec::new(),
            }],
            ..Default::default()
        };
        assert!(matches!(
            RbiManagerConfig::try_from_server_config(Some(&bad_remote), base_dir),
            Err(RbiError::Broker(_))
        ));
    }

    #[tokio::test]
    async fn unsupported_platform_error_is_fail_closed_and_user_facing() {
        use warpgate_common::UserFacingReason;

        let err = RbiError::UnsupportedPlatform(
            "Remote Browser Isolation local microVM broker requires a Linux host".to_owned(),
        );
        assert!(err.to_string().contains("Linux host"));
        assert!(
            err.user_facing_reason()
                .contains("not supported on this host operating system")
        );

        #[cfg(not(target_os = "linux"))]
        {
            use warpgate_common::{TargetId, TargetSessionId, UserId};

            let pool = BrokerPool::single_local(
                "/run/warpgate-rbi/broker.sock",
                "/run/warpgate-rbi/egress",
            );
            let launcher = BrokerSandboxLauncher::from_pool(pool, SessionProfile::Standard);
            let options = TargetRemoteBrowserOptions {
                url: "https://example.com".to_owned(),
                ..Default::default()
            };
            let session_id = Uuid::new_v4();
            let metadata = SessionMetadata {
                session_id: TargetSessionId(session_id),
                user_id: UserId(Uuid::new_v4()),
                target_id: TargetId(Uuid::new_v4()),
                target_name: "app".to_owned(),
            };
            let res = launcher
                .launch(
                    session_id,
                    &options,
                    &metadata,
                    (1280, 720),
                    ResolvedEgressAuth::default(),
                )
                .await;
            assert!(
                matches!(res, Err(RbiError::UnsupportedPlatform(_))),
                "expected RbiError::UnsupportedPlatform on non-Linux host"
            );
        }
    }
}
