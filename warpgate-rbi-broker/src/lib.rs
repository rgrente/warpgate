#![feature(setgroups)]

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
pub mod broker;
pub mod cgroup;
pub mod error;
pub mod guest;
pub mod peer_cred;
pub mod protocol;
pub mod runtime;

pub use audit::{OrphanReapReason, OrphanReapSource, emit_orphan_reaped, emit_peer_denied};
pub use broker::{
    BrokerClient, BrokerConfig, BrokerServerHandle, BrokerService, DEFAULT_MAX_LEASE_TTL,
    DEFAULT_MAX_SESSIONS, DEFAULT_RECONCILE_INTERVAL, DEFAULT_SOCKET_MODE, ReapedOrphan,
};
pub use cgroup::{CgroupKillMethod, CgroupLimits, CgroupManager, SESSION_CGROUP_PREFIX};
pub use error::BrokerError;
pub use guest::{
    AsyncByteStream, ChromiumLaunchConfig, ChromiumLaunchSpec, DEFAULT_CA_CERT_PATH,
    DEFAULT_CHROMIUM_GID, DEFAULT_CHROMIUM_UID, DEFAULT_GUEST_PROXY_ADDR, DEFAULT_POLICY_DIR,
    EgressDialer, GuestClipboardMode, GuestFsPaths, GuestHandshakeAck, GuestSessionConfig,
    GuestTransferPolicy, LoopbackProxyForwarder, LoopbackProxyHandle, MANAGED_POLICY_FILENAME,
    TMPFS_DIR_MODE, TMPFS_FILE_MODE, TcpEgressDialer, UdsEgressDialer,
    accept_single_shot_handshake_uds, apply_guest_session_files, build_chromium_launch_spec,
    build_chromium_managed_policy, handle_single_shot_handshake_stream, validate_custom_ca_pem,
    validate_loopback_proxy_addr, validate_target_url,
};
pub use peer_cred::{PeerAuthPolicy, PeerIdentity, verify_peer_cred};
pub use protocol::{
    BrokerRequest, BrokerResponse, ErrorCode, MAX_FRAME_BYTES, SessionInfo, SessionProfile,
    SessionState, read_frame, write_frame,
};
pub use runtime::{
    CONTAINER_ID_PREFIX, ContainerRuntime, CtrKataConfig, CtrKataRuntime,
    DEFAULT_IMAGE_REF_PLACEHOLDER, KATA_VM_RUN_ROOT, MockContainerRuntime, RuntimeSpawnSpec,
    RuntimeTaskInfo, container_id_for_session, kata_hvsock_path, parse_session_from_container_id,
};
