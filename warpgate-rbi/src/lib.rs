//! Host-side Remote Browser Isolation (RBI) engine for Warpgate.
//!
//! Provides:
//! - Host-side Rust HTTP/CONNECT egress proxy enforcing per-session origin allowlists, DNS
//!   resolution with anti-DNS-rebinding IP filtering, TLS ClientHello SNI verification, and
//!   selective TLS termination for `tls.verify == false` on `target_origin`.
//! - RBI session manager (`RbiClientManager`), bounded drop-oldest frame queue, adaptive JPEG/WebP
//!   screencast media pacing, strictly-typed CDP JSON-RPC driver with transfer policy enforcement,
//!   `max_duration` / `idle_timeout` enforcement, WebSocket stream handler, and secret-free audit
//!   logging.

pub mod api;
pub mod audit;
pub mod cdp;
pub mod dns;
pub mod error;
pub mod file_transfer;
pub mod icap;
pub mod ip_filter;
pub mod manager;
pub mod media;
pub mod origin;
pub mod policy;
pub mod protocol;
pub mod proxy;
pub mod remote_broker;
pub mod session;
pub mod tls_ca;
pub mod tls_sni;

pub use api::{encode_server_ws_message, ws_handler};
pub use audit::{
    EgressAuthFailureReason, EgressBlockReason, FileTransferAuditDetails, FileTransferBlockReason,
    FileTransferDirection, IcapAuditStatus, SessionCloseReason, SessionRevokeReason,
    emit_egress_auth_configured, emit_egress_auth_failed, emit_egress_blocked,
    emit_file_transfer_allowed, emit_file_transfer_blocked, emit_session_admitted,
    emit_session_closed, emit_session_revoked, emit_transfer_blocked, sanitize_destination_host,
    sanitize_filename_for_audit, sanitize_icap_threat,
};
pub use cdp::{
    CURSOR_BINDING_NAME, CURSOR_EXECUTION_WORLD_NAME, CdpDriver, CdpDriverEvent, CdpTransport,
    ChannelCdpPeer, ChannelCdpTransport, InputDispatchOutcome, MAX_CDP_FRAME_BYTES,
    NulDelimitedCdpTransport, sanitize_css_cursor, strip_url_credentials,
};
pub use dns::{DEFAULT_DNS_TIMEOUT, DnsResolver, TokioDnsResolver, resolve_and_pin};
pub use error::{EgressProxyError, RbiError};
pub use file_transfer::{
    ConsumedDownload, DEFAULT_SAS_ROOT_DIR, FileTransferRejection, SessionFileSas, StagedDownload,
    VerifiedTransfer, detect_mime_from_file, rfc6266_content_disposition,
    sanitize_transfer_filename, sweep_orphan_sas_dirs,
};
pub use icap::{IcapScanner, IcapVerdict, Rfc3507IcapClient};
pub use ip_filter::{
    IpBlockReason, PRIVATE_NETS, UNCONDITIONALLY_FORBIDDEN_NETS, check_ip,
    merge_host_management_ips, validate_all_ips,
};
pub use manager::{
    BrokerSandboxLauncher, DEFAULT_BROKER_SOCKET_PATH, DEFAULT_EGRESS_SOCKET_DIR,
    DEFAULT_MAX_SESSIONS_PER_USER, DEFAULT_MAX_TOTAL_SESSIONS, GUEST_RESIZE_RPC_TIMEOUT,
    MIN_SERVER_RESIZE_INTERVAL, RbiClientManager, RbiManagerConfig, RbiSandboxInstance,
    RbiSandboxLauncher, SandboxLaunchTimings, TARGET_POLL_BACKOFF_SCHEDULE, TARGET_POLL_INTERVAL,
    TARGET_POLL_MAX_ATTEMPTS, build_guest_session_config, coalesce_input_batch,
    perform_guest_handshake_on_stream, scale_pointer_coord_for_recording, target_poll_delay,
};
pub use media::{
    AdaptiveMediaConfig, AdaptiveMediaController, BoundedFrameQueue, CachedGopFrame,
    DEFAULT_INITIAL_QUALITY, DEFAULT_MAX_BUFFERED_FRAME_BYTES, DEFAULT_MAX_BUFFERED_FRAMES,
    DEFAULT_MAX_EVERY_NTH_FRAME, DEFAULT_MAX_QUALITY, DEFAULT_MIN_QUALITY, EffectiveViewport,
    EnqueueOutcome, GopShedder, InitialGopCache, MAX_CACHED_GOP_BYTES, MAX_CACHED_GOP_FRAMES,
    MAX_DEVICE_PIXEL_RATIO, MIN_DEVICE_PIXEL_RATIO, MIN_VIEWPORT_HEIGHT, MIN_VIEWPORT_WIDTH,
    MediaStats, ScreencastParams, clamp_viewport, compute_effective_viewport,
    effective_viewport_ceiling,
};
pub use origin::{NormalizedOrigin, OriginAllowlist, OriginScheme, WildcardOrigin};
pub use policy::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_HEADER_READ_TIMEOUT, DEFAULT_HTTP_BODY_TIMEOUT,
    DEFAULT_MAX_HEADER_BYTES, DEFAULT_TLS_HANDSHAKE_TIMEOUT, EgressPolicy, PolicyEventSink,
    ResolvedEgressAuth, ResolvedHttpAuthMode, SessionMetadata,
};
pub use protocol::{
    FrameFormat, KeyEventType, MouseButtonKind, RbiClientMessage, RbiServerMessage,
    TransferChannel, WRBI_MAGIC, WRBI_V2_FLAG_KEYFRAME, WRBI_V2_FORMAT_H264_ANNEX_B,
    WRBI_V2_HEADER_LEN, WRBI_V2_VERSION, WrbiV2Header, decode_wrbi_v2_header,
    encode_wrbi_v2_h264_frame, is_h264_keyframe_au,
};
pub use proxy::{
    DEFAULT_MAX_CONCURRENT_CONNECTIONS, EgressProxy, TcpUpstreamConnector, UpstreamConnector,
};
#[cfg(unix)]
pub use proxy::{UdsEgressHandle, UdsEgressListener};
pub use remote_broker::{
    BrokerPool, BrokerPoolWorker, BrokerTransport, DEFAULT_HEARTBEAT_INTERVAL,
    RemoteBrokerEndpointConfig, RemoteHeartbeatGuard, RemoteQuicBrokerClient, WorkerCandidate,
    select_least_loaded_worker,
};
#[cfg(unix)]
pub use session::LocalUdsFileTransferConnector;
pub use session::{
    FileUploadError, FileUploadSuccess, GUEST_UPLOAD_CLEANUP_DELAY, GuestFileTransferConnector,
    INPUT_CHANNEL_CAPACITY, MAX_IN_FLIGHT_DOWNLOADS, PENDING_FILE_CHOOSER_TTL, PendingFileChooser,
    RbiFileTransferHandle, RbiSession, RbiSessionTimers, RemoteQuicFileTransferConnector,
    run_limit_timers,
};
pub use tls_ca::{SessionTlsCa, build_upstream_client_config};
pub use tls_sni::{
    DEFAULT_MAX_CLIENT_HELLO_BYTES, DEFAULT_TLS_PEEK_TIMEOUT, PeekedClientHello, TlsPeekError,
    parse_client_hello_sni, peek_client_hello,
};
