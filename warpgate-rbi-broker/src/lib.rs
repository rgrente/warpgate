#![cfg_attr(target_os = "linux", feature(setgroups))]

//! Privilege-separated runtime broker (`warpgate-rbi-broker`) and guest supervisor
//! (`warpgate-rbi-guest`) for Warpgate Remote Browser Isolation (RBI).
//!
//! Security boundary:
//! - Warpgate communicates over a `SO_PEERCRED`-verified Unix domain socket using a strictly
//!   declarative protocol (`SpawnSession { session_id, profile }`, `DestroySession`, `ListSessions`).
//! - The broker exclusively owns image references, Kata configuration, seccomp profiles,
//!   host cgroup v2 resource limits, and orphan reconciliation.
//! - Inside the Kata microVM, `warpgate-rbi-guest` runs a single-shot control handshake writing
//!   read-only managed Chromium policy + trust store onto UID-0-only tmpfs, forwards loopback
//!   `127.0.0.1:3128` HTTP/CONNECT streams to the host egress channel, and launches Chromium
//!   dropped to UID 1000 with `--remote-debugging-pipe` and `--disable-features=EncryptedClientHello`.

pub mod audit;
#[cfg(target_os = "linux")]
pub mod broker;
#[cfg(target_os = "linux")]
pub mod cgroup;
pub mod error;
#[cfg(target_os = "linux")]
pub mod guest;
#[cfg(target_os = "linux")]
pub mod peer_cred;
pub mod protocol;
#[cfg(target_os = "linux")]
pub mod remote;
#[cfg(target_os = "linux")]
pub mod runtime;
#[cfg(target_os = "linux")]
pub mod vsock;

pub use audit::{
    OrphanReapReason, OrphanReapSource, emit_orphan_reaped, emit_peer_denied,
    emit_remote_peer_denied,
};
#[cfg(target_os = "linux")]
pub use broker::{
    BrokerClient, BrokerConfig, BrokerServerHandle, BrokerService, DEFAULT_HEARTBEAT_TTL,
    DEFAULT_MAX_LEASE_TTL, DEFAULT_MAX_SESSIONS, DEFAULT_MAX_VSOCK_EGRESS_CONNS_PER_CID,
    DEFAULT_RECONCILE_INTERVAL, DEFAULT_SOCKET_MODE, GuestControlTarget, KernelEgressRejectReason,
    KernelEgressRouter, ReapedOrphan,
};
#[cfg(target_os = "linux")]
pub use cgroup::{CgroupKillMethod, CgroupManager, SESSION_CGROUP_PREFIX};
pub use error::BrokerError;
#[cfg(target_os = "linux")]
pub use guest::{
    AnnexBAccessUnitSplitter, CHROMIUM_CDP_READ_FD, CHROMIUM_CDP_WRITE_FD,
    CHROMIUM_SECCOMP_BPF_LEN, CdpBridgeOutcome, ChromiumLaunchConfig, ChromiumLaunchSpec,
    DEFAULT_CA_CERT_PATH, DEFAULT_CDP_BRIDGE_DRAIN_TIMEOUT, DEFAULT_CHROMIUM_GID,
    DEFAULT_CHROMIUM_UID, DEFAULT_GUEST_PROXY_ADDR, DEFAULT_H264_BITRATE_KBPS,
    DEFAULT_H264_FRAMERATE, DEFAULT_LOOPBACK_PROXY_MAX_CONNS, DEFAULT_POLICY_DIR,
    DEFAULT_XVFB_DISPLAY, DisplayResizeCommand, DisplayResizeOutcome, EgressDialer,
    FlvH264AuReader, GUEST_DEFAULT_MAX_FILE_SIZE_BYTES, GUEST_FFMPEG_TERMINATE_GRACE,
    GUEST_FILE_TRANSFER_MAX_CONNS, GUEST_FIRST_AU_TIMEOUT, GUEST_RESIZE_MIN_INTERVAL,
    GUEST_SAS_IN_DIR_MODE, GUEST_SAS_OUT_DIR_MODE, GUEST_SAS_UPLOAD_FILE_MODE,
    GUEST_XRANDR_TIMEOUT, GuestDisplayResizeHandle, GuestFileTransferConfig, GuestFsPaths,
    H264CaptureConfig, LoopbackProxyForwarder, LoopbackProxyHandle, MANAGED_POLICY_FILENAME,
    MAX_GUEST_VIEWPORT_HEIGHT, MAX_GUEST_VIEWPORT_WIDTH, MIN_GUEST_VIEWPORT_HEIGHT,
    MIN_GUEST_VIEWPORT_WIDTH, SpawnedCdpChild, TMPFS_DIR_MODE, TMPFS_FILE_MODE, TcpEgressDialer,
    UdsEgressDialer, VsockEgressDialer, accept_host_media_vsock, accept_single_shot_handshake_uds,
    accept_single_shot_handshake_uds_with_stream, accept_single_shot_handshake_vsock_with_stream,
    align_even_dimension, apply_guest_session_files, bridge_stream_to_cdp_pipe,
    bridge_stream_to_cdp_pipe_with_drain_timeout, build_chromium_launch_spec,
    build_chromium_managed_policy, build_chromium_seccomp_bpf, build_ffmpeg_command,
    build_ffmpeg_x11grab_args, build_xrandr_command, build_xvfb_command, cleanup_guest_sas_dirs,
    find_binary_in_path, handle_file_transfer_stream, handle_single_shot_handshake_stream,
    install_chromium_seccomp_filter, is_h264_capture_available, prepare_guest_sas_dirs,
    resolve_guest_viewport_bounds, run_live_flv_media_loop, run_live_flv_media_loop_with_spawners,
    run_xrandr_best_effort, run_xrandr_best_effort_with_builder, sanitize_guest_upload_filename,
    serve_file_transfer_uds, serve_file_transfer_vsock, serve_flv_h264_stream, serve_h264_stream,
    spawn_command_with_cdp_pipe, terminate_child_gracefully, validate_custom_ca_pem,
    validate_guest_download_guid, validate_loopback_proxy_addr, validate_target_url,
    validate_x11_display,
};
#[cfg(target_os = "linux")]
pub use peer_cred::{PeerAuthPolicy, PeerIdentity, verify_peer_cred};
pub use protocol::{
    AsyncByteStream, BrokerCapacity, BrokerRequest, BrokerResponse, CgroupLimits,
    DEFAULT_CONTROL_VSOCK_PORT, DEFAULT_EGRESS_SOCKET_DIR, DEFAULT_EGRESS_VSOCK_PORT,
    DEFAULT_FILE_TRANSFER_VSOCK_PORT, DEFAULT_GUEST_SAS_DIR, DEFAULT_MEDIA_VSOCK_PORT, ErrorCode,
    GUEST_SAS_IN_SUBDIR, GUEST_SAS_OUT_SUBDIR, GuestClipboardMode, GuestFileTransferErrorCode,
    GuestFileTransferRequest, GuestFileTransferResponse, GuestHandshakeAck, GuestMediaAuFrame,
    GuestSessionConfig, GuestTransferPolicy, MAX_FRAME_BYTES, MAX_MEDIA_AU_BYTES, QuicBiStream,
    REMOTE_BROKER_ALPN, REMOTE_CONTROL_READ_TIMEOUT, RemoteStreamKind, STREAM_KIND_CDP_PIPE,
    STREAM_KIND_CONTROL, STREAM_KIND_EGRESS_TUNNEL, STREAM_KIND_FILE_TRANSFER_TUNNEL,
    STREAM_KIND_MEDIA_TUNNEL, SessionInfo, SessionProfile, SessionState, open_remote_tunnel_stream,
    read_frame, read_media_au_frame, write_frame, write_media_au_frame,
};
#[cfg(target_os = "linux")]
pub use remote::{RemoteQuicBrokerListener, RemoteQuicServerHandle, RemoteQuicTlsConfig};
#[cfg(target_os = "linux")]
pub use runtime::{
    CONTAINER_ID_PREFIX, ContainerRuntime, CtrKataConfig, CtrKataRuntime,
    DEFAULT_IMAGE_REF_PLACEHOLDER, KATA_VM_RUN_ROOT, MockContainerRuntime, RuntimeSpawnSpec,
    RuntimeTaskInfo, VSOCK_POLL_INTERVAL, VSOCK_POLL_MAX_ATTEMPTS, container_id_for_session,
    find_qemu_guest_cid, find_qemu_guest_cid_in_proc, kata_hvsock_path,
    parse_session_from_container_id,
};
#[cfg(target_os = "linux")]
pub use vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockListener, VsockStream};
