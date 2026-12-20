use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::audit::{OrphanReapReason, OrphanReapSource, emit_orphan_reaped, emit_peer_denied};
use crate::cgroup::CgroupManager;
use crate::error::BrokerError;
use crate::peer_cred::{PeerAuthPolicy, verify_peer_cred};
use crate::protocol::{
    BrokerCapacity, BrokerRequest, BrokerResponse, ErrorCode, RemoteStreamKind, SessionInfo,
    SessionProfile, SessionState, read_frame, write_frame,
};
use crate::remote::{connect_kata_hvsock_port, open_remote_tunnel_stream};
use crate::runtime::{ContainerRuntime, RuntimeSpawnSpec, container_id_for_session};
use crate::vsock::{
    DEFAULT_CONTROL_VSOCK_PORT, DEFAULT_EGRESS_VSOCK_PORT, DEFAULT_FILE_TRANSFER_VSOCK_PORT,
    DEFAULT_MEDIA_VSOCK_PORT,
};

/// Default maximum lease TTL for an RBI sandbox session (4 hours).
pub const DEFAULT_MAX_LEASE_TTL: Duration = Duration::from_secs(4 * 60 * 60);

/// Default remote session lease heartbeat TTL before `reap_orphans()` tears down the sandbox (90 seconds).
pub const DEFAULT_HEARTBEAT_TTL: Duration = Duration::from_secs(90);

/// Default periodic orphan reconciliation interval (30 seconds).
pub const DEFAULT_RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

/// Default maximum concurrent RBI sessions managed by a single broker instance.
pub const DEFAULT_MAX_SESSIONS: usize = 64;

/// Default broker UDS permissions (`rw-rw----`, owner + group only).
pub const DEFAULT_SOCKET_MODE: u32 = 0o660;

pub use crate::protocol::DEFAULT_EGRESS_SOCKET_DIR;

/// Default maximum concurrent `AF_VSOCK` / hybrid-vsock egress connections per guest CID (session).
pub const DEFAULT_MAX_VSOCK_EGRESS_CONNS_PER_CID: usize = 128;

/// Reason an inbound `AF_VSOCK` egress connection was rejected by [`KernelEgressRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelEgressRejectReason {
    /// No active session route is registered for the peer CID.
    UnknownCid,
    /// The peer CID has exhausted its per-session concurrency quota.
    QuotaExceeded,
}

fn read_shared_quic_conn(conn: &std::sync::RwLock<quinn::Connection>) -> quinn::Connection {
    match conn.read() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

fn write_shared_quic_conn(conn: &std::sync::RwLock<quinn::Connection>, next: quinn::Connection) {
    match conn.write() {
        Ok(mut guard) => *guard = next,
        Err(poisoned) => *poisoned.into_inner() = next,
    }
}

#[derive(Debug, Clone)]
enum KernelEgressTarget {
    LocalUds(PathBuf),
    RemoteQuic {
        session_id: Uuid,
        conn: Arc<std::sync::RwLock<quinn::Connection>>,
    },
}

#[derive(Debug, Clone)]
struct KernelEgressRoute {
    target: KernelEgressTarget,
    semaphore: Arc<tokio::sync::Semaphore>,
}

/// Per-CID routing table and independent concurrency quota manager for the host `AF_VSOCK`
/// egress listener.
///
/// Each registered guest CID receives its own independent semaphore so a noisy or compromised
/// microVM can never exhaust permits and starve other concurrent sessions on the same node.
#[derive(Debug, Clone)]
pub struct KernelEgressRouter {
    routes: Arc<std::sync::Mutex<HashMap<u32, KernelEgressRoute>>>,
    max_conns_per_cid: usize,
}

impl KernelEgressRouter {
    /// Creates a new router enforcing `max_conns_per_cid` concurrent streams per guest CID
    /// (values less than 1 are clamped to 1).
    pub fn new(max_conns_per_cid: usize) -> Self {
        Self {
            routes: Arc::new(std::sync::Mutex::new(HashMap::new())),
            max_conns_per_cid: max_conns_per_cid.max(1),
        }
    }

    /// Returns the configured per-CID concurrency quota.
    pub const fn max_conns_per_cid(&self) -> usize {
        self.max_conns_per_cid
    }

    /// Registers an egress UDS route for `cid` with a fresh per-CID concurrency quota.
    pub fn register(&self, cid: u32, target_egress: PathBuf) {
        self.register_target(cid, KernelEgressTarget::LocalUds(target_egress));
    }

    /// Registers a remote QUIC `0x03` Egress Tunnel-Back route for `cid`, preserving the
    /// per-CID concurrency quota (`max_conns_per_cid`).
    ///
    /// Uses a shared `RwLock<quinn::Connection>` so reconnecting Warpgate over a fresh QUIC
    /// connection (`HeartbeatLease`) seamlessly restores `0x03` egress tunneling without
    /// re-registering the CID route.
    pub fn register_remote_quic(
        &self,
        cid: u32,
        session_id: Uuid,
        conn: Arc<std::sync::RwLock<quinn::Connection>>,
    ) {
        self.register_target(cid, KernelEgressTarget::RemoteQuic { session_id, conn });
    }

    fn register_target(&self, cid: u32, target: KernelEgressTarget) {
        if let Ok(mut routes) = self.routes.lock() {
            if let Some(prev) = routes.insert(
                cid,
                KernelEgressRoute {
                    target,
                    semaphore: Arc::new(tokio::sync::Semaphore::new(self.max_conns_per_cid)),
                },
            ) {
                prev.semaphore.close();
            }
        }
    }

    /// Removes the route for `cid` and closes its semaphore so no further permits can be acquired.
    pub fn unregister(&self, cid: u32) {
        if let Ok(mut routes) = self.routes.lock()
            && let Some(prev) = routes.remove(&cid)
        {
            prev.semaphore.close();
        }
    }

    fn try_acquire_target(
        &self,
        peer_cid: u32,
    ) -> Result<(KernelEgressTarget, tokio::sync::OwnedSemaphorePermit), KernelEgressRejectReason>
    {
        let route = self
            .routes
            .lock()
            .ok()
            .and_then(|map| map.get(&peer_cid).cloned())
            .ok_or(KernelEgressRejectReason::UnknownCid)?;
        let permit = route
            .semaphore
            .try_acquire_owned()
            .map_err(|_| KernelEgressRejectReason::QuotaExceeded)?;
        Ok((route.target, permit))
    }

    /// Resolves `peer_cid` and attempts to acquire one permit from that CID's independent quota
    /// for a local UDS egress route.
    pub fn try_acquire(
        &self,
        peer_cid: u32,
    ) -> Result<(PathBuf, tokio::sync::OwnedSemaphorePermit), KernelEgressRejectReason> {
        let (target, permit) = self.try_acquire_target(peer_cid)?;
        match target {
            KernelEgressTarget::LocalUds(path) => Ok((path, permit)),
            KernelEgressTarget::RemoteQuic { .. } => Err(KernelEgressRejectReason::UnknownCid),
        }
    }

    /// Dispatches an accepted guest egress stream for `peer_cid` to either its local session UDS
    /// or a broker-initiated `0x03` QUIC Egress Tunnel-Back stream to Warpgate, holding that
    /// CID's permit for the lifetime of the bidirectional proxy task.
    pub fn dispatch_stream<S>(
        &self,
        peer_cid: u32,
        mut stream: S,
    ) -> Result<JoinHandle<()>, KernelEgressRejectReason>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (target, permit) = self.try_acquire_target(peer_cid)?;
        Ok(tokio::spawn(async move {
            let _permit = permit;
            match target {
                KernelEgressTarget::LocalUds(target_path) => {
                    if let Ok(mut egress_stream) = UnixStream::connect(&target_path).await {
                        let _ =
                            tokio::io::copy_bidirectional(&mut stream, &mut egress_stream).await;
                    }
                }
                KernelEgressTarget::RemoteQuic { session_id, conn } => {
                    let active_conn = read_shared_quic_conn(&conn);
                    match open_remote_tunnel_stream(
                        &active_conn,
                        RemoteStreamKind::EgressTunnel,
                        session_id,
                    )
                    .await
                    {
                        Ok(mut quic_stream) => {
                            let _ =
                                tokio::io::copy_bidirectional(&mut stream, &mut quic_stream).await;
                        }
                        Err(err) => {
                            tracing::debug!(
                                session_id = %session_id,
                                peer_cid,
                                error = %err,
                                "Failed to open 0x03 QUIC egress tunnel-back stream"
                            );
                        }
                    }
                }
            }
        }))
    }
}

/// Configuration for `BrokerService`.
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    pub socket_path: PathBuf,
    pub socket_mode: u32,
    pub peer_auth: PeerAuthPolicy,
    pub vsock_dir: PathBuf,
    pub egress_dir: PathBuf,
    pub max_lease_ttl: Duration,
    /// Heartbeat TTL enforced on remote QUIC+mTLS leases (default: 90s).
    pub heartbeat_ttl: Duration,
    pub reconcile_interval: Duration,
    pub max_sessions: usize,
    pub warm_pool_size: usize,
}

/// Guest control-channel target (`vsock:3127`) bridged when Warpgate opens a remote `0x02` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestControlTarget {
    /// Direct host Unix domain socket (used by mock runtimes / dev setups).
    LocalUds(PathBuf),
    /// Kernel `vhost-vsock` guest CID (`AF_VSOCK` port `3127`).
    KernelVsock { cid: u32 },
    /// Kata hybrid-vsock UDS (`kata.hvsock` or `ch-vm.sock`, `CONNECT 3127\n`).
    KataHvsock { hvsock_path: PathBuf },
}

/// Pre-booted, secret-free standby sandbox waiting in the warm pool.
#[derive(Debug, Clone)]
struct WarmSlot {
    slot_id: Uuid,
    vsock_uds_path: PathBuf,
    guest_cid: Option<u32>,
}

/// Active lease tracked in-memory by `BrokerService`.
#[derive(Debug, Clone)]
struct SessionLease {
    session_id: Uuid,
    runtime_id: Uuid,
    vsock_uds_path: PathBuf,
    media_uds_path: Option<PathBuf>,
    file_transfer_uds_path: Option<PathBuf>,
    state: SessionState,
    cancel_requested: bool,
    expires_at: Instant,
    remote_heartbeat_deadline: Option<Instant>,
    guest_control_target: GuestControlTarget,
    cdp_claimed: bool,
    remote_conn: Option<Arc<std::sync::RwLock<quinn::Connection>>>,
    remote_egress_semaphore: Option<Arc<tokio::sync::Semaphore>>,
    cancel_tx: watch::Sender<bool>,
}

impl SessionLease {
    fn to_info(&self) -> SessionInfo {
        SessionInfo {
            session_id: self.session_id,
            vsock_uds_path: self.vsock_uds_path.clone(),
            media_uds_path: self.media_uds_path.clone(),
            file_transfer_uds_path: self.file_transfer_uds_path.clone(),
            state: self.state,
        }
    }
}

/// Record describing an orphaned session that was reaped during reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReapedOrphan {
    pub session_id: Uuid,
    pub reason: OrphanReapReason,
    pub source: OrphanReapSource,
}

/// Privilege-separated runtime broker managing Kata RBI sandboxes, host cgroups v2,
/// `SO_PEERCRED`-authenticated UDS control requests, and orphan reconciliation.
pub struct BrokerService {
    config: BrokerConfig,
    cgroup: CgroupManager,
    runtime: Arc<dyn ContainerRuntime>,
    leases: Mutex<HashMap<Uuid, SessionLease>>,
    egress_socket_dir: PathBuf,
    egress_bridges: Mutex<HashMap<Uuid, Vec<(PathBuf, JoinHandle<()>)>>>,
    session_cids: Mutex<HashMap<Uuid, u32>>,
    kernel_egress_router: KernelEgressRouter,
    kernel_egress_listener: Arc<Mutex<Option<JoinHandle<()>>>>,
    warm_pool: Mutex<VecDeque<WarmSlot>>,
    warm_inflight: Mutex<HashSet<Uuid>>,
    warm_notify: Arc<Notify>,
}

impl BrokerService {
    /// Creates a new `BrokerService`.
    pub fn new(
        config: BrokerConfig,
        cgroup: CgroupManager,
        runtime: Arc<dyn ContainerRuntime>,
    ) -> Self {
        let egress_socket_dir = if config.egress_dir.as_os_str().is_empty() {
            PathBuf::from(DEFAULT_EGRESS_SOCKET_DIR)
        } else {
            config.egress_dir.clone()
        };
        Self {
            config,
            cgroup,
            runtime,
            leases: Mutex::new(HashMap::new()),
            egress_socket_dir,
            egress_bridges: Mutex::new(HashMap::new()),
            session_cids: Mutex::new(HashMap::new()),
            kernel_egress_router: KernelEgressRouter::new(DEFAULT_MAX_VSOCK_EGRESS_CONNS_PER_CID),
            kernel_egress_listener: Arc::new(Mutex::new(None)),
            warm_pool: Mutex::new(VecDeque::new()),
            warm_inflight: Mutex::new(HashSet::new()),
            warm_notify: Arc::new(Notify::new()),
        }
    }

    /// Overrides the host directory where Warpgate binds `rbi-egress-<session_id>.sock`
    /// for Kata hybrid-vsock egress bridging.
    pub fn with_egress_socket_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        self.config.egress_dir = dir.clone();
        self.egress_socket_dir = dir;
        self
    }

    /// Returns the host directory used for per-session egress UDS sockets.
    pub fn egress_socket_dir(&self) -> &Path {
        &self.egress_socket_dir
    }

    /// Returns the broker's configuration.
    pub const fn config(&self) -> &BrokerConfig {
        &self.config
    }

    /// Returns a reference to the broker's cgroup v2 manager.
    pub const fn cgroup(&self) -> &CgroupManager {
        &self.cgroup
    }

    /// Returns a reference to the broker's per-CID kernel `AF_VSOCK` egress router.
    pub const fn kernel_egress_router(&self) -> &KernelEgressRouter {
        &self.kernel_egress_router
    }

    /// Computes the broker-controlled host vsock UDS path for `session_id`.
    pub fn vsock_uds_path(&self, session_id: Uuid) -> PathBuf {
        self.config
            .vsock_dir
            .join(format!("rbi-{session_id}.vsock"))
    }

    /// Computes the broker-controlled host media UDS path (`vsock:3130`) for `session_id`.
    pub fn media_uds_path(&self, session_id: Uuid) -> PathBuf {
        self.config
            .vsock_dir
            .join(format!("rbi-media-{session_id}.vsock"))
    }

    /// Computes the broker-controlled host file-transfer UDS path (`vsock:3131`) for `session_id`.
    pub fn file_transfer_uds_path(&self, session_id: Uuid) -> PathBuf {
        self.config
            .vsock_dir
            .join(format!("rbi-ft-{session_id}.vsock"))
    }

    /// Computes the broker-controlled host egress UDS path used in remote non-vsock (mock/dev)
    /// mode to tunnel guest egress streams back to Warpgate over `0x03` QUIC streams.
    pub fn remote_egress_uds_path(&self, session_id: Uuid) -> PathBuf {
        self.config
            .vsock_dir
            .join(format!("rbi-egress-{session_id}.vsock"))
    }

    /// Returns the broker's current worker capacity snapshot `(active_sessions, max_sessions, warm_ready)`.
    pub async fn capacity(&self) -> BrokerCapacity {
        let active_sessions = self.leases.lock().await.len();
        let warm_ready = self.warm_pool.lock().await.len();
        BrokerCapacity {
            active_sessions,
            max_sessions: self.config.max_sessions,
            warm_ready,
        }
    }

    /// Renews the heartbeat deadline for an active session lease, bounded by the hard
    /// `max_lease_ttl` upper limit, and returns updated worker capacity.
    pub async fn heartbeat_lease(&self, session_id: Uuid) -> Result<BrokerCapacity, BrokerError> {
        self.heartbeat_lease_with_conn(session_id, None).await
    }

    async fn heartbeat_lease_with_conn(
        &self,
        session_id: Uuid,
        conn: Option<&quinn::Connection>,
    ) -> Result<BrokerCapacity, BrokerError> {
        let now = Instant::now();
        let active_sessions = {
            let mut leases = self.leases.lock().await;
            let Some(lease) = leases.get_mut(&session_id) else {
                return Err(BrokerError::SessionNotFound(session_id));
            };
            if lease.state == SessionState::Destroying || lease.cancel_requested {
                return Err(BrokerError::SessionNotFound(session_id));
            }
            if now >= lease.expires_at {
                return Err(BrokerError::SessionNotFound(session_id));
            }
            let next_deadline = now
                .checked_add(self.config.heartbeat_ttl)
                .unwrap_or(now)
                .min(lease.expires_at);
            lease.remote_heartbeat_deadline = Some(next_deadline);
            if let Some(c) = conn {
                if let Some(shared) = &lease.remote_conn {
                    write_shared_quic_conn(shared, c.clone());
                } else {
                    lease.remote_conn = Some(Arc::new(std::sync::RwLock::new(c.clone())));
                }
            }
            leases.len()
        };
        let warm_ready = self.warm_pool.lock().await.len();
        Ok(BrokerCapacity {
            active_sessions,
            max_sessions: self.config.max_sessions,
            warm_ready,
        })
    }

    /// Verifies that `session_id` has an active `Running` lease and atomically claims its
    /// single-shot remote `0x02` CDP control channel target.
    pub async fn claim_remote_cdp_target(
        &self,
        session_id: Uuid,
    ) -> Result<GuestControlTarget, BrokerError> {
        self.claim_remote_cdp_target_with_cancel(session_id)
            .await
            .map(|(target, _)| target)
    }

    pub(crate) async fn claim_remote_cdp_target_with_cancel(
        &self,
        session_id: Uuid,
    ) -> Result<(GuestControlTarget, watch::Receiver<bool>), BrokerError> {
        let mut leases = self.leases.lock().await;
        let Some(lease) = leases.get_mut(&session_id) else {
            return Err(BrokerError::SessionNotFound(session_id));
        };
        if lease.state != SessionState::Running || lease.cancel_requested {
            return Err(BrokerError::Protocol(format!(
                "session {session_id} is not active (state={:?})",
                lease.state
            )));
        }
        if lease.cdp_claimed {
            return Err(BrokerError::Protocol(format!(
                "session {session_id} 0x02 CDP control pipe already claimed"
            )));
        }
        lease.cdp_claimed = true;
        Ok((
            lease.guest_control_target.clone(),
            lease.cancel_tx.subscribe(),
        ))
    }

    /// Resolves the guest control/vsock target and cancellation receiver for a host-initiated
    /// `0x05` `FileTransferTunnel` stream without consuming `cdp_claimed`.
    pub async fn lookup_remote_file_transfer_target(
        &self,
        session_id: Uuid,
    ) -> Result<(GuestControlTarget, watch::Receiver<bool>), BrokerError> {
        let leases = self.leases.lock().await;
        let Some(lease) = leases.get(&session_id) else {
            return Err(BrokerError::SessionNotFound(session_id));
        };
        if lease.state == SessionState::Destroying || lease.cancel_requested {
            return Err(BrokerError::SessionNotFound(session_id));
        }
        if lease.state != SessionState::Running {
            return Err(BrokerError::Protocol(format!(
                "session {session_id} is not running yet (state={:?})",
                lease.state
            )));
        }
        Ok((
            lease.guest_control_target.clone(),
            lease.cancel_tx.subscribe(),
        ))
    }

    /// Tunnels a guest egress stream (`vsock:3129`) back to Warpgate over a `0x03` QUIC stream
    /// for an active remote session, enforcing the per-session 128-permit concurrency quota.
    pub async fn tunnel_egress_stream<S>(
        &self,
        session_id: Uuid,
        mut stream: S,
    ) -> Result<JoinHandle<()>, BrokerError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (conn, sem) = {
            let leases = self.leases.lock().await;
            let Some(lease) = leases.get(&session_id) else {
                return Err(BrokerError::SessionNotFound(session_id));
            };
            if lease.state == SessionState::Destroying || lease.cancel_requested {
                return Err(BrokerError::SessionNotFound(session_id));
            }
            let conn = lease
                .remote_conn
                .as_ref()
                .map(|shared| read_shared_quic_conn(shared))
                .ok_or_else(|| {
                    BrokerError::Protocol(format!(
                        "session {session_id} is not a remote QUIC session"
                    ))
                })?;
            let sem = lease.remote_egress_semaphore.clone().ok_or_else(|| {
                BrokerError::Protocol(format!("session {session_id} missing egress quota"))
            })?;
            (conn, sem)
        };
        let permit = sem.try_acquire_owned().map_err(|_| {
            BrokerError::Protocol(format!(
                "session {session_id} reached per-session egress concurrency quota ({DEFAULT_MAX_VSOCK_EGRESS_CONNS_PER_CID})"
            ))
        })?;
        Ok(tokio::spawn(async move {
            let _permit = permit;
            match open_remote_tunnel_stream(&conn, RemoteStreamKind::EgressTunnel, session_id).await
            {
                Ok(mut quic_stream) => {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut quic_stream).await;
                }
                Err(err) => {
                    tracing::debug!(
                        session_id = %session_id,
                        error = %err,
                        "Failed to open 0x03 QUIC egress tunnel-back stream"
                    );
                }
            }
        }))
    }

    /// Tunnels a guest H.264 media stream (`vsock:3130`) back to Warpgate over a `0x04` QUIC stream
    /// for an active remote session.
    pub async fn tunnel_media_stream<S>(
        &self,
        session_id: Uuid,
        mut stream: S,
    ) -> Result<JoinHandle<()>, BrokerError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let conn = {
            let leases = self.leases.lock().await;
            let Some(lease) = leases.get(&session_id) else {
                return Err(BrokerError::SessionNotFound(session_id));
            };
            if lease.state == SessionState::Destroying || lease.cancel_requested {
                return Err(BrokerError::SessionNotFound(session_id));
            }
            lease
                .remote_conn
                .as_ref()
                .map(|shared| read_shared_quic_conn(shared))
                .ok_or_else(|| {
                    BrokerError::Protocol(format!(
                        "session {session_id} is not a remote QUIC session"
                    ))
                })?
        };
        Ok(tokio::spawn(async move {
            match open_remote_tunnel_stream(&conn, RemoteStreamKind::MediaTunnel, session_id).await
            {
                Ok(mut quic_stream) => {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut quic_stream).await;
                }
                Err(err) => {
                    tracing::debug!(
                        session_id = %session_id,
                        error = %err,
                        "Failed to open 0x04 QUIC media tunnel-back stream"
                    );
                }
            }
        }))
    }

    /// Spawns a new isolated sandbox session with a broker-enforced profile and host cgroup v2
    /// (local UDS mode).
    pub async fn spawn_session(
        &self,
        session_id: Uuid,
        profile: SessionProfile,
    ) -> Result<SessionInfo, BrokerError> {
        self.spawn_session_inner(session_id, profile, None).await
    }

    /// Spawns a new isolated sandbox session owned by a remote QUIC+mTLS Warpgate peer.
    ///
    /// Enforces `heartbeat_ttl` on the lease and routes guest egress (`vsock:3129`, preserving the
    /// per-CID 128-permit quota) over `0x03` QUIC streams and guest media (`vsock:3130`) over
    /// `0x04` QUIC streams back to Warpgate.
    pub async fn spawn_remote_session(
        &self,
        session_id: Uuid,
        profile: SessionProfile,
        conn: quinn::Connection,
    ) -> Result<SessionInfo, BrokerError> {
        self.spawn_session_inner(session_id, profile, Some(conn))
            .await
    }

    async fn spawn_session_inner(
        &self,
        session_id: Uuid,
        profile: SessionProfile,
        remote_conn: Option<quinn::Connection>,
    ) -> Result<SessionInfo, BrokerError> {
        let vsock_uds_path = self.vsock_uds_path(session_id);
        let media_uds_path = self.media_uds_path(session_id);
        let file_transfer_uds_path = self.file_transfer_uds_path(session_id);
        let now = Instant::now();
        let expires_at = now.checked_add(self.config.max_lease_ttl).unwrap_or(now);
        let remote_conn = remote_conn.map(|c| Arc::new(std::sync::RwLock::new(c)));
        let remote_heartbeat_deadline = remote_conn.as_ref().map(|_| {
            now.checked_add(self.config.heartbeat_ttl)
                .unwrap_or(now)
                .min(expires_at)
        });
        let remote_egress_semaphore = remote_conn.as_ref().map(|_| {
            Arc::new(tokio::sync::Semaphore::new(
                DEFAULT_MAX_VSOCK_EGRESS_CONNS_PER_CID,
            ))
        });
        let (cancel_tx, _cancel_rx) = watch::channel(false);

        let (warm_slot, runtime_id) = {
            let mut leases = self.leases.lock().await;
            if leases.contains_key(&session_id) {
                return Err(BrokerError::SessionAlreadyExists(session_id));
            }
            if leases.len() >= self.config.max_sessions {
                return Err(BrokerError::MaxSessionsReached(self.config.max_sessions));
            }
            let warm_slot = if profile == SessionProfile::Standard {
                self.warm_pool.lock().await.pop_front()
            } else {
                None
            };
            let runtime_id = warm_slot.as_ref().map_or(session_id, |s| s.slot_id);
            leases.insert(
                session_id,
                SessionLease {
                    session_id,
                    runtime_id,
                    vsock_uds_path: vsock_uds_path.clone(),
                    media_uds_path: None,
                    file_transfer_uds_path: None,
                    state: SessionState::Starting,
                    cancel_requested: false,
                    expires_at,
                    remote_heartbeat_deadline,
                    guest_control_target: GuestControlTarget::LocalUds(vsock_uds_path.clone()),
                    cdp_claimed: false,
                    remote_conn: remote_conn.clone(),
                    remote_egress_semaphore: remote_egress_semaphore.clone(),
                    cancel_tx,
                },
            );
            (warm_slot, runtime_id)
        };
        if warm_slot.is_some() {
            self.warm_notify.notify_one();
        }

        let task_info = if let Some(slot) = warm_slot {
            tracing::info!(
                session_id = %session_id,
                slot_id = %slot.slot_id,
                "Claimed pre-booted sandbox from warm pool"
            );
            crate::runtime::RuntimeTaskInfo {
                session_id: slot.slot_id,
                container_id: container_id_for_session(slot.slot_id),
                vsock_uds_path: slot.vsock_uds_path,
                guest_cid: slot.guest_cid,
            }
        } else {
            let limits = profile.default_cgroup_limits();
            if let Err(err) = self.cgroup.create_session_cgroup(session_id, &limits) {
                self.leases.lock().await.remove(&session_id);
                return Err(err);
            }

            // Short-circuit before booting a microVM if `destroy_session()` already requested
            // cancellation while setting up the cgroup.
            let cancelled_before_spawn = {
                let mut leases = self.leases.lock().await;
                match leases.get_mut(&session_id) {
                    Some(lease) if lease.cancel_requested => {
                        lease.state = SessionState::Destroying;
                        Some(true)
                    }
                    None => Some(false),
                    Some(_) => None,
                }
            };
            if let Some(was_cancelled) = cancelled_before_spawn {
                let _ = self.cgroup.destroy_session_cgroup(session_id);
                Self::remove_stale_file(&vsock_uds_path);
                self.leases.lock().await.remove(&session_id);
                self.warm_notify.notify_one();
                return Err(if was_cancelled {
                    BrokerError::Runtime(format!(
                        "session {session_id} was cancelled while starting"
                    ))
                } else {
                    BrokerError::SessionNotFound(session_id)
                });
            }

            let spec = RuntimeSpawnSpec {
                session_id,
                container_id: container_id_for_session(session_id),
                profile,
                cgroup_path: self.cgroup.ctr_cgroup_path(session_id),
                vsock_uds_path: vsock_uds_path.clone(),
            };

            match self.runtime.spawn(&spec).await {
                Ok(info) => info,
                Err(err) => {
                    // Roll back host cgroup and lease cleanly on runtime failure.
                    if let Err(cg_err) = self.cgroup.destroy_session_cgroup(session_id) {
                        tracing::warn!(
                            session_id = %session_id,
                            error = %cg_err,
                            "Failed to clean up cgroup after runtime spawn failure"
                        );
                    }
                    self.leases.lock().await.remove(&session_id);
                    self.warm_notify.notify_one();
                    return Err(err);
                }
            }
        };

        // Check whether `destroy_session()` requested cancellation (or the lease was reaped) while
        // `runtime.spawn()` was running; if so, immediately tear down the microVM, cgroup, routes,
        // and lease instead of transitioning to `Running`.
        let cancelled_after_spawn = {
            let mut leases = self.leases.lock().await;
            match leases.get_mut(&session_id) {
                Some(lease) if lease.cancel_requested => {
                    lease.state = SessionState::Destroying;
                    Some(true)
                }
                None => Some(false),
                Some(_) => None,
            }
        };
        if let Some(was_cancelled) = cancelled_after_spawn {
            tracing::info!(
                session_id = %session_id,
                runtime_id = %runtime_id,
                was_cancelled,
                "Tearing down newly spawned sandbox due to cancellation during Starting"
            );
            self.rollback_spawned_session(
                session_id,
                runtime_id,
                &vsock_uds_path,
                &task_info.vsock_uds_path,
            )
            .await;
            return Err(if was_cancelled {
                BrokerError::Runtime(format!("session {session_id} was cancelled while starting"))
            } else {
                BrokerError::SessionNotFound(session_id)
            });
        }

        let is_ch_hvsock = task_info
            .vsock_uds_path
            .file_name()
            .and_then(|n| n.to_str())
            == Some("ch-vm.sock");
        let effective_vsock_path = if is_ch_hvsock {
            vsock_uds_path.clone()
        } else {
            task_info.vsock_uds_path.clone()
        };
        let mut effective_media_path: Option<PathBuf> = None;
        let mut effective_file_transfer_path: Option<PathBuf> = None;
        let guest_control_target: GuestControlTarget;

        // Set up host egress/control/media bridges while the lease remains in `SessionState::Starting`
        // so any concurrent `destroy_session()` marks `cancel_requested` and we cleanly roll back.
        if let Some(ref conn) = remote_conn {
            if let Some(cid) = task_info.guest_cid {
                guest_control_target = GuestControlTarget::KernelVsock { cid };
                if let Err(err) = self
                    .register_remote_kernel_vsock_session(session_id, cid, Arc::clone(conn))
                    .await
                {
                    tracing::error!(
                        session_id = %session_id,
                        guest_cid = cid,
                        error = %err,
                        "Failed to set up remote kernel vhost-vsock routes; rolling back session"
                    );
                    self.rollback_spawned_session(
                        session_id,
                        runtime_id,
                        &vsock_uds_path,
                        &task_info.vsock_uds_path,
                    )
                    .await;
                    return Err(err);
                }
            } else if let Some(kata_hvsock) = resolve_kata_hvsock_target(&task_info.vsock_uds_path)
            {
                guest_control_target = GuestControlTarget::KataHvsock {
                    hvsock_path: kata_hvsock.clone(),
                };
                let bridge_path = PathBuf::from(format!(
                    "{}_{}",
                    kata_hvsock.display(),
                    DEFAULT_EGRESS_VSOCK_PORT
                ));
                match spawn_hvsock_remote_egress_bridge(&bridge_path, session_id, Arc::clone(conn))
                {
                    Ok(egress_handle) => {
                        let media_handle = spawn_remote_hvsock_media_tunnel_task(
                            session_id,
                            kata_hvsock,
                            Arc::clone(conn),
                        );
                        self.egress_bridges.lock().await.insert(
                            session_id,
                            vec![(bridge_path, egress_handle), (PathBuf::new(), media_handle)],
                        );
                    }
                    Err(err) => {
                        tracing::error!(
                            session_id = %session_id,
                            bridge_path = %bridge_path.display(),
                            error = %err,
                            "Failed to bind remote Kata hybrid-vsock egress bridge; rolling back session"
                        );
                        self.rollback_spawned_session(
                            session_id,
                            runtime_id,
                            &vsock_uds_path,
                            &task_info.vsock_uds_path,
                        )
                        .await;
                        return Err(err);
                    }
                }
            } else {
                guest_control_target =
                    GuestControlTarget::LocalUds(task_info.vsock_uds_path.clone());
                let remote_egress_uds = self.remote_egress_uds_path(session_id);
                let sem = remote_egress_semaphore.clone().unwrap_or_else(|| {
                    Arc::new(tokio::sync::Semaphore::new(
                        DEFAULT_MAX_VSOCK_EGRESS_CONNS_PER_CID,
                    ))
                });
                match spawn_remote_uds_egress_bridge(
                    &remote_egress_uds,
                    self.config.socket_mode,
                    session_id,
                    Arc::clone(conn),
                    sem,
                ) {
                    Ok(handle) => {
                        self.egress_bridges
                            .lock()
                            .await
                            .insert(session_id, vec![(remote_egress_uds, handle)]);
                    }
                    Err(err) => {
                        tracing::warn!(
                            session_id = %session_id,
                            error = %err,
                            "Failed to bind remote mock egress UDS bridge; continuing without UDS bridge"
                        );
                    }
                }
            }
        } else if let Some(cid) = task_info.guest_cid {
            guest_control_target = GuestControlTarget::KernelVsock { cid };
            let target_egress = self
                .egress_socket_dir
                .join(format!("rbi-egress-{session_id}.sock"));
            if let Err(err) = self
                .register_kernel_vsock_session(
                    session_id,
                    cid,
                    &task_info.vsock_uds_path,
                    &media_uds_path,
                    &file_transfer_uds_path,
                    &target_egress,
                )
                .await
            {
                tracing::error!(
                    session_id = %session_id,
                    guest_cid = cid,
                    error = %err,
                    "Failed to set up kernel vhost-vsock bridges; rolling back session"
                );
                self.rollback_spawned_session(
                    session_id,
                    runtime_id,
                    &vsock_uds_path,
                    &task_info.vsock_uds_path,
                )
                .await;
                return Err(err);
            }
            effective_media_path = Some(media_uds_path.clone());
            effective_file_transfer_path = Some(file_transfer_uds_path.clone());
        } else if let Some(kata_hvsock) = resolve_kata_hvsock_target(&task_info.vsock_uds_path) {
            guest_control_target = GuestControlTarget::KataHvsock {
                hvsock_path: kata_hvsock.clone(),
            };
            let bridge_path = PathBuf::from(format!(
                "{}_{}",
                kata_hvsock.display(),
                DEFAULT_EGRESS_VSOCK_PORT
            ));
            let target_egress = self
                .egress_socket_dir
                .join(format!("rbi-egress-{session_id}.sock"));
            match spawn_hvsock_egress_bridge(&bridge_path, &target_egress) {
                Ok(handle) => {
                    let mut bridges = vec![(bridge_path, handle)];
                    if is_ch_hvsock {
                        if let Err(err) = self
                            .spawn_hvsock_port_bridge(
                                session_id,
                                &vsock_uds_path,
                                &kata_hvsock,
                                DEFAULT_CONTROL_VSOCK_PORT,
                                &mut bridges,
                            )
                            .await
                        {
                            for (path, h) in bridges {
                                h.abort();
                                Self::remove_stale_file(&path);
                            }
                            self.rollback_spawned_session(
                                session_id,
                                runtime_id,
                                &vsock_uds_path,
                                &task_info.vsock_uds_path,
                            )
                            .await;
                            return Err(err);
                        }
                    }
                    if let Err(err) = self
                        .spawn_hvsock_port_bridge(
                            session_id,
                            &media_uds_path,
                            &kata_hvsock,
                            DEFAULT_MEDIA_VSOCK_PORT,
                            &mut bridges,
                        )
                        .await
                    {
                        for (path, h) in bridges {
                            h.abort();
                            Self::remove_stale_file(&path);
                        }
                        self.rollback_spawned_session(
                            session_id,
                            runtime_id,
                            &vsock_uds_path,
                            &task_info.vsock_uds_path,
                        )
                        .await;
                        return Err(err);
                    }
                    if let Err(err) = self
                        .spawn_hvsock_multi_port_bridge(
                            session_id,
                            &file_transfer_uds_path,
                            &kata_hvsock,
                            DEFAULT_FILE_TRANSFER_VSOCK_PORT,
                            &mut bridges,
                        )
                        .await
                    {
                        for (path, h) in bridges {
                            h.abort();
                            Self::remove_stale_file(&path);
                        }
                        self.rollback_spawned_session(
                            session_id,
                            runtime_id,
                            &vsock_uds_path,
                            &task_info.vsock_uds_path,
                        )
                        .await;
                        return Err(err);
                    }
                    effective_media_path = Some(media_uds_path.clone());
                    effective_file_transfer_path = Some(file_transfer_uds_path.clone());
                    self.egress_bridges.lock().await.insert(session_id, bridges);
                }
                Err(err) => {
                    tracing::error!(
                        session_id = %session_id,
                        bridge_path = %bridge_path.display(),
                        error = %err,
                        "Failed to bind Kata hybrid-vsock egress bridge; rolling back session"
                    );
                    self.rollback_spawned_session(
                        session_id,
                        runtime_id,
                        &vsock_uds_path,
                        &task_info.vsock_uds_path,
                    )
                    .await;
                    return Err(err);
                }
            }
        } else {
            guest_control_target = GuestControlTarget::LocalUds(task_info.vsock_uds_path.clone());
        }

        // Final check under lock before transitioning `Starting -> Running`: if cancellation
        // arrived while setting up bridges, roll back bridges, routes, VM, cgroup, and lease.
        let mut leases = self.leases.lock().await;
        match leases.get_mut(&session_id) {
            Some(lease) if lease.cancel_requested => {
                lease.state = SessionState::Destroying;
                drop(leases);
                tracing::info!(
                    session_id = %session_id,
                    runtime_id = %runtime_id,
                    "Tearing down sandbox cancelled during bridge setup"
                );
                self.rollback_spawned_session(
                    session_id,
                    runtime_id,
                    &vsock_uds_path,
                    &task_info.vsock_uds_path,
                )
                .await;
                Err(BrokerError::Runtime(format!(
                    "session {session_id} was cancelled while starting"
                )))
            }
            Some(lease) => {
                lease.state = SessionState::Running;
                lease.vsock_uds_path = effective_vsock_path;
                lease.media_uds_path = effective_media_path;
                lease.file_transfer_uds_path = effective_file_transfer_path;
                lease.guest_control_target = guest_control_target;
                Ok(lease.to_info())
            }
            None => {
                drop(leases);
                self.rollback_spawned_session(
                    session_id,
                    runtime_id,
                    &vsock_uds_path,
                    &task_info.vsock_uds_path,
                )
                .await;
                Err(BrokerError::SessionNotFound(session_id))
            }
        }
    }

    async fn rollback_spawned_session(
        &self,
        session_id: Uuid,
        runtime_id: Uuid,
        vsock_uds_path: &Path,
        task_vsock_path: &Path,
    ) {
        // Ensure the lease is marked `Destroying` on all rollback paths (including bridge setup
        // failures in `spawn_session()`) before awaiting teardown so `reap_orphans()` and
        // concurrent `destroy_session()` calls never race with rollback.
        if let Some(lease) = self.leases.lock().await.get_mut(&session_id) {
            lease.state = SessionState::Destroying;
            let _ = lease.cancel_tx.send(true);
        }
        self.cleanup_session_bridges(session_id).await;
        if let Err(err) = self.runtime.destroy(runtime_id).await {
            tracing::warn!(
                session_id = %session_id,
                runtime_id = %runtime_id,
                error = %err,
                "Failed to destroy runtime task during spawn rollback"
            );
        }
        if let Err(err) = self.cgroup.destroy_session_cgroup(runtime_id) {
            tracing::warn!(
                session_id = %session_id,
                runtime_id = %runtime_id,
                error = %err,
                "Failed to destroy session cgroup during spawn rollback"
            );
        }
        Self::remove_stale_file(task_vsock_path);
        Self::remove_stale_file(vsock_uds_path);
        Self::remove_stale_file(&self.media_uds_path(session_id));
        Self::remove_stale_file(&self.file_transfer_uds_path(session_id));
        Self::remove_stale_file(&self.remote_egress_uds_path(session_id));
        if runtime_id != session_id {
            Self::remove_stale_file(&self.vsock_uds_path(runtime_id));
            Self::remove_stale_file(&self.media_uds_path(runtime_id));
            Self::remove_stale_file(&self.file_transfer_uds_path(runtime_id));
        }
        self.leases.lock().await.remove(&session_id);
        self.warm_notify.notify_one();
    }

    /// Destroys a running session: stops/removes the container task, kills & deletes its host
    /// cgroup v2 directory, and removes any stale vsock UDS file.
    ///
    /// If the session is still in [`SessionState::Starting`], marks it for cancellation so
    /// [`Self::spawn_session`] immediately tears down the microVM, cgroup, routes, and lease as
    /// soon as `runtime.spawn()` completes instead of transitioning to `Running`.
    pub async fn destroy_session(&self, session_id: Uuid) -> Result<(), BrokerError> {
        let (runtime_id, vsock_path) = {
            let mut leases = self.leases.lock().await;
            let Some(lease) = leases.get_mut(&session_id) else {
                return Err(BrokerError::SessionNotFound(session_id));
            };
            if lease.state == SessionState::Starting {
                lease.cancel_requested = true;
                let _ = lease.cancel_tx.send(true);
                tracing::info!(
                    session_id = %session_id,
                    "Marked starting session for cancellation upon spawn completion"
                );
                return Ok(());
            }
            if lease.state == SessionState::Destroying {
                return Ok(());
            }
            lease.state = SessionState::Destroying;
            let _ = lease.cancel_tx.send(true);
            (lease.runtime_id, lease.vsock_uds_path.clone())
        };

        self.cleanup_session_bridges(session_id).await;

        let runtime_res = self.runtime.destroy(runtime_id).await;
        let cgroup_res = self.cgroup.destroy_session_cgroup(runtime_id);
        Self::remove_stale_file(&vsock_path);
        Self::remove_stale_file(&self.media_uds_path(session_id));
        Self::remove_stale_file(&self.file_transfer_uds_path(session_id));
        Self::remove_stale_file(&self.remote_egress_uds_path(session_id));
        if runtime_id != session_id {
            Self::remove_stale_file(&self.vsock_uds_path(runtime_id));
            Self::remove_stale_file(&self.media_uds_path(runtime_id));
            Self::remove_stale_file(&self.file_transfer_uds_path(runtime_id));
        }

        self.leases.lock().await.remove(&session_id);
        self.warm_notify.notify_one();

        runtime_res?;
        cgroup_res
    }

    /// Lists all active sessions currently leased by this broker.
    pub async fn list_sessions(&self) -> Vec<SessionInfo> {
        let leases = self.leases.lock().await;
        let mut sessions: Vec<SessionInfo> = leases.values().map(SessionLease::to_info).collect();
        sessions.sort_by_key(|info| info.session_id);
        sessions
    }

    /// Handles a single declarative `BrokerRequest` (local UDS mode) and returns a `BrokerResponse`.
    pub async fn handle_request(&self, request: BrokerRequest) -> BrokerResponse {
        match request {
            BrokerRequest::SpawnSession {
                session_id,
                profile,
            } => match self.spawn_session(session_id, profile).await {
                Ok(session) => BrokerResponse::SessionSpawned { session },
                Err(err) => Self::error_response(err),
            },
            BrokerRequest::DestroySession { session_id } => {
                match self.destroy_session(session_id).await {
                    Ok(()) => BrokerResponse::SessionDestroyed { session_id },
                    Err(err) => Self::error_response(err),
                }
            }
            BrokerRequest::ListSessions => BrokerResponse::SessionList {
                sessions: self.list_sessions().await,
                capacity: Some(self.capacity().await),
            },
            BrokerRequest::HeartbeatLease { session_id } => {
                match self.heartbeat_lease(session_id).await {
                    Ok(capacity) => BrokerResponse::HeartbeatAck {
                        session_id,
                        capacity,
                    },
                    Err(err) => Self::error_response(err),
                }
            }
        }
    }

    /// Handles a single declarative `BrokerRequest` received over a remote QUIC+mTLS connection.
    pub async fn handle_remote_request(
        &self,
        request: BrokerRequest,
        conn: &quinn::Connection,
    ) -> BrokerResponse {
        match request {
            BrokerRequest::SpawnSession {
                session_id,
                profile,
            } => match self
                .spawn_remote_session(session_id, profile, conn.clone())
                .await
            {
                Ok(session) => BrokerResponse::SessionSpawned { session },
                Err(err) => Self::error_response(err),
            },
            BrokerRequest::HeartbeatLease { session_id } => {
                match self.heartbeat_lease_with_conn(session_id, Some(conn)).await {
                    Ok(capacity) => BrokerResponse::HeartbeatAck {
                        session_id,
                        capacity,
                    },
                    Err(err) => Self::error_response(err),
                }
            }
            other => self.handle_request(other).await,
        }
    }

    /// Scans the host cgroup parent and container runtime task list, destroys any orphaned session
    /// not present in active leases OR past its maximum lease TTL / remote `heartbeat_ttl`, and
    /// emits secret-free `rbi_orphan_reaped` audit events.
    pub async fn reap_orphans(&self) -> Result<Vec<ReapedOrphan>, BrokerError> {
        let now = Instant::now();

        // Map of orphan runtime_id -> (audit_session_id, reason, source, from_lease)
        let mut to_reap: BTreeMap<Uuid, (Uuid, OrphanReapReason, OrphanReapSource, bool)> =
            BTreeMap::new();

        {
            // Hold `self.leases` across listing and classification so a concurrent
            // `destroy_session` cannot remove its lease between `list_*` and the lease check and
            // trigger a spurious `rbi_orphan_reaped` audit event.
            let mut leases = self.leases.lock().await;
            let warm_ids: HashSet<Uuid> = {
                let pool = self.warm_pool.lock().await;
                let inflight = self.warm_inflight.lock().await;
                pool.iter()
                    .map(|s| s.slot_id)
                    .chain(inflight.iter().copied())
                    .collect()
            };

            let cgroup_sessions: HashSet<Uuid> =
                self.cgroup.list_session_cgroups()?.into_iter().collect();
            let runtime_sessions: HashSet<Uuid> =
                self.runtime.list_tasks().await?.into_iter().collect();

            // 1. Identify expired leases (max_lease_ttl OR remote heartbeat_ttl), skipping any
            //    currently tearing down via `destroy_session`, and mark them `Destroying` BEFORE
            //    releasing the lock so no concurrent heartbeat or `0x02` pipe can use them.
            let expired: Vec<(Uuid, Uuid, OrphanReapReason, bool)> = leases
                .iter()
                .filter_map(|(id, lease)| {
                    if lease.state == SessionState::Destroying {
                        return None;
                    }
                    let reason = if now >= lease.expires_at {
                        Some(OrphanReapReason::LeaseExpired)
                    } else if lease
                        .remote_heartbeat_deadline
                        .is_some_and(|deadline| now >= deadline)
                    {
                        Some(OrphanReapReason::HeartbeatExpired)
                    } else {
                        None
                    }?;
                    Some((
                        *id,
                        lease.runtime_id,
                        reason,
                        lease.state == SessionState::Starting,
                    ))
                })
                .collect();

            for (session_id, runtime_id, reason, was_starting) in expired {
                if let Some(lease) = leases.get_mut(&session_id) {
                    lease.state = SessionState::Destroying;
                    let _ = lease.cancel_tx.send(true);
                    if was_starting {
                        lease.cancel_requested = true;
                        continue;
                    }
                }
                let source = match (
                    cgroup_sessions.contains(&runtime_id),
                    runtime_sessions.contains(&runtime_id),
                ) {
                    (true, true) => OrphanReapSource::Both,
                    (true, false) => OrphanReapSource::Cgroup,
                    (false, true | false) => OrphanReapSource::Runtime,
                };
                to_reap.insert(runtime_id, (session_id, reason, source, true));
            }

            let active_runtime_ids: HashSet<Uuid> = leases
                .values()
                .map(|l| l.runtime_id)
                .chain(warm_ids.into_iter())
                .collect();

            // 2. Identify any cgroup or runtime tasks that have no active lease or warm slot.
            for &id in cgroup_sessions.union(&runtime_sessions) {
                if active_runtime_ids.contains(&id) || to_reap.contains_key(&id) {
                    continue;
                }
                let source = match (
                    cgroup_sessions.contains(&id),
                    runtime_sessions.contains(&id),
                ) {
                    (true, true) => OrphanReapSource::Both,
                    (true, false) => OrphanReapSource::Cgroup,
                    (false, true) => OrphanReapSource::Runtime,
                    (false, false) => continue,
                };
                to_reap.insert(id, (id, OrphanReapReason::NotInActiveLeases, source, false));
            }
        }

        let mut reaped = Vec::with_capacity(to_reap.len());
        let mut freed_any_lease = false;
        for (runtime_id, (session_id, reason, source, from_lease)) in to_reap {
            self.cleanup_session_bridges(session_id).await;
            let runtime_res = self.runtime.destroy(runtime_id).await;
            if let Err(ref err) = runtime_res {
                tracing::warn!(
                    session_id = %session_id,
                    runtime_id = %runtime_id,
                    error = %err,
                    "Failed to destroy orphaned runtime task; continuing cgroup kill"
                );
            }
            let cgroup_res = self.cgroup.destroy_session_cgroup(runtime_id);
            if let Err(ref err) = cgroup_res {
                tracing::warn!(
                    session_id = %session_id,
                    runtime_id = %runtime_id,
                    error = %err,
                    "Failed to destroy orphaned session cgroup"
                );
            }
            Self::remove_stale_file(&self.vsock_uds_path(session_id));
            Self::remove_stale_file(&self.media_uds_path(session_id));
            Self::remove_stale_file(&self.remote_egress_uds_path(session_id));
            if runtime_id != session_id {
                Self::remove_stale_file(&self.vsock_uds_path(runtime_id));
                Self::remove_stale_file(&self.media_uds_path(runtime_id));
            }

            if from_lease {
                self.leases.lock().await.remove(&session_id);
                freed_any_lease = true;
            }

            if runtime_res.is_ok() && cgroup_res.is_ok() {
                emit_orphan_reaped(session_id, reason, source);
                reaped.push(ReapedOrphan {
                    session_id,
                    reason,
                    source,
                });
            } else {
                tracing::error!(
                    session_id = %session_id,
                    reason = reason.as_str(),
                    source = source.as_str(),
                    runtime_ok = runtime_res.is_ok(),
                    cgroup_ok = cgroup_res.is_ok(),
                    "Orphaned RBI session teardown incomplete; omitting rbi_orphan_reaped audit event until cleanup succeeds"
                );
            }
        }

        if freed_any_lease {
            self.warm_notify.notify_one();
        }

        Ok(reaped)
    }

    /// Runs startup orphan reconciliation, binds the broker UDS, and starts background accept
    /// and periodic reconciliation tasks.
    pub async fn start_background(self: Arc<Self>) -> Result<BrokerServerHandle, BrokerError> {
        // Reap any leftover orphaned sandboxes from a prior crash before accepting new requests.
        let _ = self.reap_orphans().await?;

        if let Some(parent) = self.config.socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
            }
        }
        Self::remove_stale_socket_only(&self.config.socket_path)?;

        let listener = UnixListener::bind(&self.config.socket_path)?;
        fs::set_permissions(
            &self.config.socket_path,
            fs::Permissions::from_mode(self.config.socket_mode),
        )?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let reconcile_service = Arc::clone(&self);
        let mut reconcile_shutdown = shutdown_rx.clone();
        let reconcile_interval = self.config.reconcile_interval;
        let reconcile_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(reconcile_interval);
            // Skip immediate first tick because startup reconciliation just ran.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Err(err) = reconcile_service.reap_orphans().await {
                            tracing::warn!(error = %err, "Periodic orphan reconciliation failed");
                        }
                    }
                    changed = reconcile_shutdown.changed() => {
                        if changed.is_err() || *reconcile_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let warm_service = Arc::clone(&self);
        let mut warm_shutdown = shutdown_rx.clone();
        let warm_pool_task = tokio::spawn(async move {
            let max_warm = warm_service.config.warm_pool_size.min(8);
            if max_warm == 0 {
                return;
            }
            loop {
                if *warm_shutdown.borrow() {
                    break;
                }
                let active_leases = warm_service.leases.lock().await.len();
                let headroom = warm_service
                    .config
                    .max_sessions
                    .saturating_sub(active_leases);
                let target = max_warm.min(headroom);
                let current = warm_service.warm_pool.lock().await.len();
                let inflight = warm_service.warm_inflight.lock().await.len();
                if current + inflight < target {
                    if let Err(err) = warm_service.spawn_warm_slot().await {
                        tracing::warn!(error = %err, "Failed to pre-warm RBI sandbox slot");
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                            _ = warm_shutdown.changed() => break,
                        }
                    }
                    continue;
                }
                tokio::select! {
                    _ = warm_service.warm_notify.notified() => {}
                    changed = warm_shutdown.changed() => {
                        if changed.is_err() || *warm_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let accept_service = Arc::clone(&self);
        let mut accept_shutdown = shutdown_rx;
        let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(64));
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _addr)) => {
                                let permit = match Arc::clone(&conn_semaphore).try_acquire_owned() {
                                    Ok(permit) => permit,
                                    Err(_) => {
                                        tracing::warn!("Broker UDS concurrency limit reached; rejecting connection");
                                        drop(stream);
                                        continue;
                                    }
                                };
                                let svc = Arc::clone(&accept_service);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    svc.handle_connection(stream).await;
                                });
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "Broker UDS accept error");
                            }
                        }
                    }
                    changed = accept_shutdown.changed() => {
                        if changed.is_err() || *accept_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(BrokerServerHandle {
            socket_path: self.config.socket_path.clone(),
            shutdown_tx,
            accept_task,
            reconcile_task,
            warm_pool_task,
            kernel_egress_listener: Arc::clone(&self.kernel_egress_listener),
            service: Arc::clone(&self),
        })
    }

    async fn handle_connection(&self, mut stream: UnixStream) {
        match verify_peer_cred(&stream, &self.config.peer_auth) {
            Ok(_peer) => {}
            Err(BrokerError::UnauthorizedPeer { uid, gid }) => {
                let pid = stream.peer_cred().ok().and_then(|c| c.pid());
                emit_peer_denied(uid, gid, pid);
                return;
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to verify UDS peer credentials; closing");
                return;
            }
        }

        loop {
            let read_res = match tokio::time::timeout(
                Duration::from_secs(30),
                read_frame::<_, BrokerRequest>(&mut stream),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => {
                    tracing::debug!("Broker UDS read_frame timed out; closing connection");
                    break;
                }
            };
            match read_res {
                Ok(Some(request)) => {
                    let response = self.handle_request(request).await;
                    if let Err(err) = write_frame(&mut stream, &response).await {
                        tracing::debug!(error = %err, "Failed to write broker response frame");
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let response = BrokerResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: err.to_string(),
                    };
                    let _ = write_frame(&mut stream, &response).await;
                    break;
                }
            }
        }
    }

    fn error_response(err: BrokerError) -> BrokerResponse {
        let code = match &err {
            BrokerError::UnauthorizedPeer { .. } | BrokerError::PeerCredUnavailable(_) => {
                ErrorCode::Unauthorized
            }
            BrokerError::Serialization(_) | BrokerError::Protocol(_) => ErrorCode::InvalidRequest,
            BrokerError::SessionAlreadyExists(_) => ErrorCode::AlreadyExists,
            BrokerError::SessionNotFound(_) => ErrorCode::NotFound,
            BrokerError::MaxSessionsReached(_) => ErrorCode::LimitReached,
            BrokerError::Runtime(_)
            | BrokerError::Cgroup(_)
            | BrokerError::UnsupportedPlatform(_) => ErrorCode::RuntimeError,
            BrokerError::Io(_) | BrokerError::GuestConfig(_) | BrokerError::Transport(_) => {
                ErrorCode::InternalError
            }
        };
        BrokerResponse::Error {
            code,
            message: err.to_string(),
        }
    }

    fn remove_stale_socket_only(path: &Path) -> Result<(), BrokerError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::FileTypeExt;
                    if !meta.file_type().is_socket() {
                        return Err(BrokerError::Io(std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            format!("refusing to unlink non-socket path at {}", path.display()),
                        )));
                    }
                }
                Self::remove_stale_file(path);
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(BrokerError::Io(err)),
        }
    }

    fn remove_stale_file(path: &Path) {
        if path.as_os_str().is_empty() {
            return;
        }
        if let Err(err) = fs::remove_file(path)
            && err.kind() != ErrorKind::NotFound
        {
            tracing::debug!(
                path = %path.display(),
                error = %err,
                "Failed to remove stale socket file"
            );
        }
    }
}

fn resolve_kata_hvsock_target(path: &Path) -> Option<PathBuf> {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    match canonical.file_name().and_then(|n| n.to_str()) {
        Some("kata.hvsock" | "ch-vm.sock") => Some(canonical),
        _ => None,
    }
}

fn spawn_hvsock_egress_bridge(
    bridge_path: &Path,
    target_egress: &Path,
) -> Result<JoinHandle<()>, BrokerError> {
    BrokerService::remove_stale_socket_only(bridge_path)?;
    let listener = UnixListener::bind(bridge_path)?;
    if let Err(err) = fs::set_permissions(bridge_path, fs::Permissions::from_mode(0o660)) {
        drop(listener);
        BrokerService::remove_stale_file(bridge_path);
        return Err(err.into());
    }
    let broker_uid = nix::unistd::geteuid().as_raw();
    let egress_peer_policy = PeerAuthPolicy::allow_uids(if broker_uid == 0 {
        vec![0]
    } else {
        vec![0, broker_uid]
    });
    let target = target_egress.to_path_buf();
    let sem = Arc::new(tokio::sync::Semaphore::new(
        DEFAULT_MAX_VSOCK_EGRESS_CONNS_PER_CID,
    ));
    Ok(tokio::spawn(async move {
        while let Ok((mut hvsock_stream, _)) = listener.accept().await {
            if let Err(err) = verify_peer_cred(&hvsock_stream, &egress_peer_policy) {
                if let BrokerError::UnauthorizedPeer { uid, gid } = err {
                    let pid = hvsock_stream.peer_cred().ok().and_then(|c| c.pid());
                    emit_peer_denied(uid, gid, pid);
                }
                drop(hvsock_stream);
                continue;
            }
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                tracing::warn!(
                    "Kata hybrid-vsock egress bridge concurrency limit reached; dropping stream"
                );
                drop(hvsock_stream);
                continue;
            };
            let target_path = target.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(mut egress_stream) = UnixStream::connect(&target_path).await {
                    let _ =
                        tokio::io::copy_bidirectional(&mut hvsock_stream, &mut egress_stream).await;
                }
            });
        }
    }))
}

fn spawn_hvsock_remote_egress_bridge(
    bridge_path: &Path,
    session_id: Uuid,
    conn: Arc<std::sync::RwLock<quinn::Connection>>,
) -> Result<JoinHandle<()>, BrokerError> {
    BrokerService::remove_stale_socket_only(bridge_path)?;
    let listener = UnixListener::bind(bridge_path)?;
    if let Err(err) = fs::set_permissions(bridge_path, fs::Permissions::from_mode(0o660)) {
        drop(listener);
        BrokerService::remove_stale_file(bridge_path);
        return Err(err.into());
    }
    let broker_uid = nix::unistd::Uid::effective().as_raw();
    let egress_peer_policy = PeerAuthPolicy::allow_uids(if broker_uid == 0 {
        vec![0]
    } else {
        vec![0, broker_uid]
    });
    let sem = Arc::new(tokio::sync::Semaphore::new(
        DEFAULT_MAX_VSOCK_EGRESS_CONNS_PER_CID,
    ));
    Ok(tokio::spawn(async move {
        while let Ok((mut hvsock_stream, _)) = listener.accept().await {
            if let Err(err) = verify_peer_cred(&hvsock_stream, &egress_peer_policy) {
                if let BrokerError::UnauthorizedPeer { uid, gid } = err {
                    let pid = hvsock_stream.peer_cred().ok().and_then(|c| c.pid());
                    emit_peer_denied(uid, gid, pid);
                }
                drop(hvsock_stream);
                continue;
            }
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                tracing::warn!(
                    session_id = %session_id,
                    "Remote Kata hybrid-vsock egress bridge concurrency limit reached; dropping stream"
                );
                drop(hvsock_stream);
                continue;
            };
            let conn_clone = read_shared_quic_conn(&conn);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(mut quic_stream) = open_remote_tunnel_stream(
                    &conn_clone,
                    RemoteStreamKind::EgressTunnel,
                    session_id,
                )
                .await
                {
                    let _ =
                        tokio::io::copy_bidirectional(&mut hvsock_stream, &mut quic_stream).await;
                }
            });
        }
    }))
}

fn spawn_remote_uds_egress_bridge(
    bridge_path: &Path,
    socket_mode: u32,
    session_id: Uuid,
    conn: Arc<std::sync::RwLock<quinn::Connection>>,
    sem: Arc<tokio::sync::Semaphore>,
) -> Result<JoinHandle<()>, BrokerError> {
    if let Some(parent) = bridge_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
    }
    BrokerService::remove_stale_socket_only(bridge_path)?;
    let listener = UnixListener::bind(bridge_path)?;
    if let Err(err) = fs::set_permissions(bridge_path, fs::Permissions::from_mode(socket_mode)) {
        drop(listener);
        BrokerService::remove_stale_file(bridge_path);
        return Err(err.into());
    }
    let broker_uid = nix::unistd::Uid::effective().as_raw();
    let egress_peer_policy = PeerAuthPolicy::allow_uids(if broker_uid == 0 {
        vec![0]
    } else {
        vec![0, broker_uid]
    });
    Ok(tokio::spawn(async move {
        while let Ok((mut uds_stream, _)) = listener.accept().await {
            if let Err(err) = verify_peer_cred(&uds_stream, &egress_peer_policy) {
                if let BrokerError::UnauthorizedPeer { uid, gid } = err {
                    let pid = uds_stream.peer_cred().ok().and_then(|c| c.pid());
                    emit_peer_denied(uid, gid, pid);
                }
                drop(uds_stream);
                continue;
            }
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                tracing::warn!(
                    session_id = %session_id,
                    "Remote egress UDS bridge concurrency limit reached; dropping stream"
                );
                drop(uds_stream);
                continue;
            };
            let conn_clone = read_shared_quic_conn(&conn);
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(mut quic_stream) = open_remote_tunnel_stream(
                    &conn_clone,
                    RemoteStreamKind::EgressTunnel,
                    session_id,
                )
                .await
                {
                    let _ = tokio::io::copy_bidirectional(&mut uds_stream, &mut quic_stream).await;
                }
            });
        }
    }))
}

fn spawn_remote_hvsock_media_tunnel_task(
    session_id: Uuid,
    hvsock_path: PathBuf,
    conn: Arc<std::sync::RwLock<quinn::Connection>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(mut guest_media) =
            connect_kata_hvsock_port(&hvsock_path, DEFAULT_MEDIA_VSOCK_PORT).await
        else {
            tracing::debug!(
                session_id = %session_id,
                hvsock = %hvsock_path.display(),
                "Guest hybrid-vsock media listener unavailable for remote 0x04 tunnel"
            );
            return;
        };
        let active_conn = read_shared_quic_conn(&conn);
        match open_remote_tunnel_stream(&active_conn, RemoteStreamKind::MediaTunnel, session_id)
            .await
        {
            Ok(mut quic_stream) => {
                let _ = tokio::io::copy_bidirectional(&mut guest_media, &mut quic_stream).await;
            }
            Err(err) => {
                tracing::debug!(
                    session_id = %session_id,
                    error = %err,
                    "Failed to open remote 0x04 media tunnel-back stream"
                );
            }
        }
    })
}

fn spawn_remote_vsock_media_tunnel_task(
    session_id: Uuid,
    guest_cid: u32,
    conn: Arc<std::sync::RwLock<quinn::Connection>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut guest_media = None;
        for _ in 0..300 {
            match crate::vsock::VsockStream::connect(guest_cid, DEFAULT_MEDIA_VSOCK_PORT).await {
                Ok(s) => {
                    guest_media = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        let Some(mut guest_media) = guest_media else {
            tracing::debug!(
                session_id = %session_id,
                guest_cid,
                "Guest AF_VSOCK media listener unavailable for remote 0x04 tunnel"
            );
            return;
        };
        let active_conn = read_shared_quic_conn(&conn);
        match open_remote_tunnel_stream(&active_conn, RemoteStreamKind::MediaTunnel, session_id)
            .await
        {
            Ok(mut quic_stream) => {
                let _ = tokio::io::copy_bidirectional(&mut guest_media, &mut quic_stream).await;
            }
            Err(err) => {
                tracing::debug!(
                    session_id = %session_id,
                    guest_cid,
                    error = %err,
                    "Failed to open remote 0x04 media tunnel-back stream"
                );
            }
        }
    })
}

fn spawn_kernel_vsock_port_bridge_task(
    session_id: Uuid,
    guest_cid: u32,
    vsock_port: u32,
    listener: UnixListener,
    uds_path_owned: PathBuf,
    peer_auth: PeerAuthPolicy,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Single-shot: accept until one SO_PEERCRED-authorized peer connects, then drop the
        // listener and unlink the socket path so no second connection can ever occur.
        let mut uds_stream = loop {
            match listener.accept().await {
                Ok((stream, _)) => match verify_peer_cred(&stream, &peer_auth) {
                    Ok(_peer) => break stream,
                    Err(BrokerError::UnauthorizedPeer { uid, gid }) => {
                        let pid = stream.peer_cred().ok().and_then(|c| c.pid());
                        emit_peer_denied(uid, gid, pid);
                        drop(stream);
                    }
                    Err(err) => {
                        tracing::warn!(
                            session_id = %session_id,
                            vsock_port,
                            error = %err,
                            "Failed to verify kernel vsock UDS peer credentials; closing"
                        );
                        drop(stream);
                    }
                },
                Err(err) => {
                    tracing::warn!(
                        session_id = %session_id,
                        vsock_port,
                        error = %err,
                        "Kernel vsock UDS accept error"
                    );
                    return;
                }
            }
        };
        drop(listener);
        BrokerService::remove_stale_file(&uds_path_owned);

        // Retry brief guest boot window while warpgate-rbi-guest starts listening.
        // Running inline inside the bridge handle ensures aborting the handle in
        // `destroy_session` or `reap_orphans` cancels any in-flight retry loop immediately.
        let mut vsock_stream = None;
        for _ in 0..200 {
            match crate::vsock::VsockStream::connect(guest_cid, vsock_port).await {
                Ok(s) => {
                    vsock_stream = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        let Some(mut vsock_stream) = vsock_stream else {
            tracing::warn!(
                session_id = %session_id,
                guest_cid,
                port = vsock_port,
                "Timed out connecting to guest AF_VSOCK listener"
            );
            return;
        };
        let _ = tokio::io::copy_bidirectional(&mut uds_stream, &mut vsock_stream).await;
    })
}

fn spawn_kernel_vsock_multi_port_bridge_task(
    session_id: Uuid,
    guest_cid: u32,
    vsock_port: u32,
    listener: UnixListener,
    peer_auth: PeerAuthPolicy,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        loop {
            let Ok((mut uds_stream, _)) = listener.accept().await else {
                return;
            };
            if let Err(err) = verify_peer_cred(&uds_stream, &peer_auth) {
                if let BrokerError::UnauthorizedPeer { uid, gid } = err {
                    let pid = uds_stream.peer_cred().ok().and_then(|c| c.pid());
                    emit_peer_denied(uid, gid, pid);
                }
                drop(uds_stream);
                continue;
            }
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                tracing::warn!(
                    session_id = %session_id,
                    vsock_port,
                    "File-transfer kernel vsock bridge concurrency limit reached; dropping stream"
                );
                drop(uds_stream);
                continue;
            };
            tokio::spawn(async move {
                let _permit = permit;
                let mut vsock_stream = None;
                for _ in 0..100 {
                    match crate::vsock::VsockStream::connect(guest_cid, vsock_port).await {
                        Ok(s) => {
                            vsock_stream = Some(s);
                            break;
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                    }
                }
                if let Some(mut vsock_stream) = vsock_stream {
                    let _ = tokio::io::copy_bidirectional(&mut uds_stream, &mut vsock_stream).await;
                }
            });
        }
    })
}

impl BrokerService {
    async fn cleanup_session_bridges(&self, session_id: Uuid) {
        if let Some(bridges) = self.egress_bridges.lock().await.remove(&session_id) {
            for (bridge_path, handle) in bridges {
                handle.abort();
                Self::remove_stale_file(&bridge_path);
            }
        }
        if let Some(cid) = self.session_cids.lock().await.remove(&session_id) {
            self.kernel_egress_router.unregister(cid);
        }
    }

    async fn register_remote_kernel_vsock_session(
        &self,
        session_id: Uuid,
        guest_cid: u32,
        conn: Arc<std::sync::RwLock<quinn::Connection>>,
    ) -> Result<(), BrokerError> {
        {
            let mut guard = self.kernel_egress_listener.lock().await;
            if guard.is_none() {
                let listener = crate::vsock::VsockListener::bind(
                    crate::vsock::VMADDR_CID_ANY,
                    DEFAULT_EGRESS_VSOCK_PORT,
                )
                .map_err(|err| {
                    BrokerError::Runtime(format!(
                        "failed to bind kernel AF_VSOCK egress listener on port {DEFAULT_EGRESS_VSOCK_PORT}: {err}"
                    ))
                })?;
                let router = self.kernel_egress_router.clone();
                let handle = tokio::spawn(async move {
                    loop {
                        let Ok((vsock_stream, peer_cid)) = listener.accept().await else {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        };
                        match router.dispatch_stream(peer_cid, vsock_stream) {
                            Ok(_task) => {}
                            Err(KernelEgressRejectReason::UnknownCid) => {
                                tracing::warn!(
                                    peer_cid,
                                    "Rejecting AF_VSOCK egress connection from unknown guest CID"
                                );
                            }
                            Err(KernelEgressRejectReason::QuotaExceeded) => {
                                tracing::warn!(
                                    peer_cid,
                                    max_conns = router.max_conns_per_cid(),
                                    "Per-CID AF_VSOCK egress concurrency limit reached; dropping stream"
                                );
                            }
                        }
                    }
                });
                *guard = Some(handle);
            }
        }

        self.kernel_egress_router
            .register_remote_quic(guest_cid, session_id, Arc::clone(&conn));
        self.session_cids.lock().await.insert(session_id, guest_cid);
        let media_handle = spawn_remote_vsock_media_tunnel_task(session_id, guest_cid, conn);
        self.egress_bridges
            .lock()
            .await
            .entry(session_id)
            .or_default()
            .push((PathBuf::new(), media_handle));
        Ok(())
    }

    async fn register_kernel_vsock_session(
        &self,
        session_id: Uuid,
        guest_cid: u32,
        control_uds_path: &Path,
        media_uds_path: &Path,
        file_transfer_uds_path: &Path,
        target_egress: &Path,
    ) -> Result<(), BrokerError> {
        // Ensure the vsock directory exists with restricted permissions (0o750) and bind + chmod
        // the per-session control & media UDS listeners FIRST so any failure leaves zero routes/CIDs registered.
        if let Some(parent) = control_uds_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
        }
        Self::remove_stale_socket_only(control_uds_path)?;
        let control_listener = UnixListener::bind(control_uds_path).map_err(|err| {
            BrokerError::Runtime(format!(
                "failed to bind kernel vsock control UDS {}: {err}",
                control_uds_path.display()
            ))
        })?;
        if let Err(err) = fs::set_permissions(
            control_uds_path,
            fs::Permissions::from_mode(self.config.socket_mode),
        ) {
            drop(control_listener);
            Self::remove_stale_file(control_uds_path);
            return Err(BrokerError::Io(err));
        }

        if let Some(parent) = media_uds_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
        }
        Self::remove_stale_socket_only(media_uds_path)?;
        let media_listener = match UnixListener::bind(media_uds_path) {
            Ok(listener) => listener,
            Err(err) => {
                drop(control_listener);
                Self::remove_stale_file(control_uds_path);
                return Err(BrokerError::Runtime(format!(
                    "failed to bind kernel vsock media UDS {}: {err}",
                    media_uds_path.display()
                )));
            }
        };
        if let Err(err) = fs::set_permissions(
            media_uds_path,
            fs::Permissions::from_mode(self.config.socket_mode),
        ) {
            drop(media_listener);
            Self::remove_stale_file(media_uds_path);
            drop(control_listener);
            Self::remove_stale_file(control_uds_path);
            return Err(BrokerError::Io(err));
        }

        if let Some(parent) = file_transfer_uds_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
        }
        Self::remove_stale_socket_only(file_transfer_uds_path)?;
        let file_transfer_listener = match UnixListener::bind(file_transfer_uds_path) {
            Ok(listener) => listener,
            Err(err) => {
                drop(media_listener);
                Self::remove_stale_file(media_uds_path);
                drop(control_listener);
                Self::remove_stale_file(control_uds_path);
                return Err(BrokerError::Runtime(format!(
                    "failed to bind kernel vsock file-transfer UDS {}: {err}",
                    file_transfer_uds_path.display()
                )));
            }
        };
        if let Err(err) = fs::set_permissions(
            file_transfer_uds_path,
            fs::Permissions::from_mode(self.config.socket_mode),
        ) {
            drop(file_transfer_listener);
            Self::remove_stale_file(file_transfer_uds_path);
            drop(media_listener);
            Self::remove_stale_file(media_uds_path);
            drop(control_listener);
            Self::remove_stale_file(control_uds_path);
            return Err(BrokerError::Io(err));
        }

        {
            let mut guard = self.kernel_egress_listener.lock().await;
            if guard.is_none() {
                let listener = match crate::vsock::VsockListener::bind(
                    crate::vsock::VMADDR_CID_ANY,
                    DEFAULT_EGRESS_VSOCK_PORT,
                ) {
                    Ok(listener) => listener,
                    Err(err) => {
                        drop(file_transfer_listener);
                        Self::remove_stale_file(file_transfer_uds_path);
                        drop(media_listener);
                        Self::remove_stale_file(media_uds_path);
                        drop(control_listener);
                        Self::remove_stale_file(control_uds_path);
                        return Err(BrokerError::Runtime(format!(
                            "failed to bind kernel AF_VSOCK egress listener on port {DEFAULT_EGRESS_VSOCK_PORT}: {err}"
                        )));
                    }
                };
                let router = self.kernel_egress_router.clone();
                let handle = tokio::spawn(async move {
                    loop {
                        let Ok((vsock_stream, peer_cid)) = listener.accept().await else {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        };
                        match router.dispatch_stream(peer_cid, vsock_stream) {
                            Ok(_task) => {}
                            Err(KernelEgressRejectReason::UnknownCid) => {
                                tracing::warn!(
                                    peer_cid,
                                    "Rejecting AF_VSOCK egress connection from unknown guest CID"
                                );
                            }
                            Err(KernelEgressRejectReason::QuotaExceeded) => {
                                tracing::warn!(
                                    peer_cid,
                                    max_conns = router.max_conns_per_cid(),
                                    "Per-CID AF_VSOCK egress concurrency limit reached; dropping stream"
                                );
                            }
                        }
                    }
                });
                *guard = Some(handle);
            }
        }

        self.kernel_egress_router
            .register(guest_cid, target_egress.to_path_buf());
        self.session_cids.lock().await.insert(session_id, guest_cid);

        let control_handle = spawn_kernel_vsock_port_bridge_task(
            session_id,
            guest_cid,
            DEFAULT_CONTROL_VSOCK_PORT,
            control_listener,
            control_uds_path.to_path_buf(),
            self.config.peer_auth.clone(),
        );
        let media_handle = spawn_kernel_vsock_port_bridge_task(
            session_id,
            guest_cid,
            DEFAULT_MEDIA_VSOCK_PORT,
            media_listener,
            media_uds_path.to_path_buf(),
            self.config.peer_auth.clone(),
        );
        let file_transfer_handle = spawn_kernel_vsock_multi_port_bridge_task(
            session_id,
            guest_cid,
            DEFAULT_FILE_TRANSFER_VSOCK_PORT,
            file_transfer_listener,
            self.config.peer_auth.clone(),
        );
        let mut guard = self.egress_bridges.lock().await;
        let entry = guard.entry(session_id).or_default();
        entry.push((control_uds_path.to_path_buf(), control_handle));
        entry.push((media_uds_path.to_path_buf(), media_handle));
        entry.push((file_transfer_uds_path.to_path_buf(), file_transfer_handle));
        Ok(())
    }

    async fn spawn_hvsock_port_bridge(
        &self,
        session_id: Uuid,
        uds_path: &Path,
        hvsock_path: &Path,
        vsock_port: u32,
        bridges: &mut Vec<(PathBuf, JoinHandle<()>)>,
    ) -> Result<(), BrokerError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        if let Some(parent) = uds_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
        }
        Self::remove_stale_socket_only(uds_path)?;
        let listener = UnixListener::bind(uds_path)?;
        if let Err(err) = fs::set_permissions(
            uds_path,
            fs::Permissions::from_mode(self.config.socket_mode),
        ) {
            drop(listener);
            Self::remove_stale_file(uds_path);
            return Err(err.into());
        }

        let peer_auth = self.config.peer_auth.clone();
        let uds_path_owned = uds_path.to_path_buf();
        let hvsock_owned = hvsock_path.to_path_buf();
        let bridge_handle = tokio::spawn(async move {
            let mut uds_stream = loop {
                match listener.accept().await {
                    Ok((stream, _)) => match verify_peer_cred(&stream, &peer_auth) {
                        Ok(_) => break stream,
                        Err(BrokerError::UnauthorizedPeer { uid, gid }) => {
                            let pid = stream.peer_cred().ok().and_then(|c| c.pid());
                            emit_peer_denied(uid, gid, pid);
                            drop(stream);
                        }
                        Err(err) => {
                            tracing::warn!(
                                session_id = %session_id,
                                vsock_port,
                                error = %err,
                                "Failed to verify hvsock UDS peer credentials; closing"
                            );
                            drop(stream);
                        }
                    },
                    Err(err) => {
                        tracing::warn!(
                            session_id = %session_id,
                            vsock_port,
                            error = %err,
                            "hvsock UDS accept error"
                        );
                        return;
                    }
                }
            };
            drop(listener);
            Self::remove_stale_file(&uds_path_owned);

            let mut target_stream = None;
            for _ in 0..200 {
                let attempt_res = tokio::time::timeout(Duration::from_secs(2), async {
                    let mut s = UnixStream::connect(&hvsock_owned).await.ok()?;
                    let cmd = format!("CONNECT {vsock_port}\n");
                    s.write_all(cmd.as_bytes()).await.ok()?;
                    let mut line = Vec::with_capacity(64);
                    let mut b = [0u8; 1];
                    while line.len() < 128 {
                        s.read_exact(&mut b).await.ok()?;
                        if b[0] == b'\n' {
                            if let Ok(text) = std::str::from_utf8(&line)
                                && text.starts_with("OK ")
                            {
                                return Some(s);
                            }
                            return None;
                        }
                        line.push(b[0]);
                    }
                    None
                })
                .await;
                if let Ok(Some(s)) = attempt_res {
                    target_stream = Some(s);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let Some(mut target_stream) = target_stream else {
                tracing::warn!(
                    session_id = %session_id,
                    hvsock = %hvsock_owned.display(),
                    port = vsock_port,
                    "Timed out connecting to guest hybrid-vsock listener"
                );
                return;
            };
            let _ = tokio::io::copy_bidirectional(&mut uds_stream, &mut target_stream).await;
        });
        bridges.push((uds_path.to_path_buf(), bridge_handle));
        Ok(())
    }

    async fn spawn_hvsock_multi_port_bridge(
        &self,
        session_id: Uuid,
        uds_path: &Path,
        hvsock_path: &Path,
        vsock_port: u32,
        bridges: &mut Vec<(PathBuf, JoinHandle<()>)>,
    ) -> Result<(), BrokerError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        if let Some(parent) = uds_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o750))?;
        }
        Self::remove_stale_socket_only(uds_path)?;
        let listener = UnixListener::bind(uds_path)?;
        if let Err(err) = fs::set_permissions(
            uds_path,
            fs::Permissions::from_mode(self.config.socket_mode),
        ) {
            drop(listener);
            Self::remove_stale_file(uds_path);
            return Err(err.into());
        }

        let peer_auth = self.config.peer_auth.clone();
        let hvsock_owned = hvsock_path.to_path_buf();
        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let bridge_handle = tokio::spawn(async move {
            loop {
                let Ok((mut uds_stream, _)) = listener.accept().await else {
                    return;
                };
                if let Err(err) = verify_peer_cred(&uds_stream, &peer_auth) {
                    if let BrokerError::UnauthorizedPeer { uid, gid } = err {
                        let pid = uds_stream.peer_cred().ok().and_then(|c| c.pid());
                        emit_peer_denied(uid, gid, pid);
                    }
                    drop(uds_stream);
                    continue;
                }
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    tracing::warn!(
                        session_id = %session_id,
                        vsock_port,
                        "File-transfer hvsock bridge concurrency limit reached; dropping stream"
                    );
                    drop(uds_stream);
                    continue;
                };
                let hvsock_conn = hvsock_owned.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut target_stream = None;
                    for _ in 0..100 {
                        let attempt_res = tokio::time::timeout(Duration::from_secs(2), async {
                            let mut s = UnixStream::connect(&hvsock_conn).await.ok()?;
                            let cmd = format!("CONNECT {vsock_port}\n");
                            s.write_all(cmd.as_bytes()).await.ok()?;
                            let mut line = Vec::with_capacity(64);
                            let mut b = [0u8; 1];
                            while line.len() < 128 {
                                s.read_exact(&mut b).await.ok()?;
                                if b[0] == b'\n' {
                                    if let Ok(text) = std::str::from_utf8(&line)
                                        && text.starts_with("OK ")
                                    {
                                        return Some(s);
                                    }
                                    return None;
                                }
                                line.push(b[0]);
                            }
                            None
                        })
                        .await;
                        if let Ok(Some(s)) = attempt_res {
                            target_stream = Some(s);
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    if let Some(mut target_stream) = target_stream {
                        let _ = tokio::io::copy_bidirectional(&mut uds_stream, &mut target_stream)
                            .await;
                    }
                });
            }
        });
        bridges.push((uds_path.to_path_buf(), bridge_handle));
        Ok(())
    }

    async fn spawn_warm_slot(&self) -> Result<(), BrokerError> {
        let slot_id = Uuid::new_v4();
        let vsock_uds_path = self.vsock_uds_path(slot_id);
        self.warm_inflight.lock().await.insert(slot_id);

        let limits = SessionProfile::Standard.default_cgroup_limits();
        if let Err(err) = self.cgroup.create_session_cgroup(slot_id, &limits) {
            self.warm_inflight.lock().await.remove(&slot_id);
            return Err(err);
        }

        let spec = RuntimeSpawnSpec {
            session_id: slot_id,
            container_id: container_id_for_session(slot_id),
            profile: SessionProfile::Standard,
            cgroup_path: self.cgroup.ctr_cgroup_path(slot_id),
            vsock_uds_path: vsock_uds_path.clone(),
        };

        let task_info = match self.runtime.spawn(&spec).await {
            Ok(info) => info,
            Err(err) => {
                let _ = self.cgroup.destroy_session_cgroup(slot_id);
                self.warm_inflight.lock().await.remove(&slot_id);
                return Err(err);
            }
        };

        self.warm_pool.lock().await.push_back(WarmSlot {
            slot_id,
            vsock_uds_path: task_info.vsock_uds_path,
            guest_cid: task_info.guest_cid,
        });
        self.warm_inflight.lock().await.remove(&slot_id);
        tracing::info!(slot_id = %slot_id, "Pre-warmed standby RBI sandbox ready");
        Ok(())
    }

    async fn drain_warm_pool(&self) {
        let slots: Vec<WarmSlot> = {
            let mut pool = self.warm_pool.lock().await;
            pool.drain(..).collect()
        };
        for slot in slots {
            let _ = self.runtime.destroy(slot.slot_id).await;
            let _ = self.cgroup.destroy_session_cgroup(slot.slot_id);
            Self::remove_stale_file(&slot.vsock_uds_path);
            Self::remove_stale_file(&self.vsock_uds_path(slot.slot_id));
        }
    }
}

/// Handle to a running background `BrokerService` UDS server.
pub struct BrokerServerHandle {
    socket_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
    reconcile_task: JoinHandle<()>,
    warm_pool_task: JoinHandle<()>,
    kernel_egress_listener: Arc<Mutex<Option<JoinHandle<()>>>>,
    service: Arc<BrokerService>,
}

impl BrokerServerHandle {
    /// Returns the bound UDS socket path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Gracefully stops the UDS accept loop, periodic orphan reconciler, and any kernel
    /// `AF_VSOCK` egress listener, drains the warm pool, and removes the socket.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.accept_task.await;
        let _ = self.reconcile_task.await;
        let _ = self.warm_pool_task.await;
        self.service.drain_warm_pool().await;
        if let Some(handle) = self.kernel_egress_listener.lock().await.take() {
            handle.abort();
            let _ = handle.await;
        }
        BrokerService::remove_stale_file(&self.socket_path);
    }
}

/// Client used by Warpgate to issue declarative lifecycle commands to `warpgate-rbi-broker`
/// over the broker's Unix domain socket.
#[derive(Debug, Clone)]
pub struct BrokerClient {
    socket_path: PathBuf,
}

impl BrokerClient {
    /// Creates a new `BrokerClient` targeting the broker UDS at `socket_path`.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// Returns the broker UDS path configured on this client.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Sends a `SpawnSession` request for `session_id` and declarative `profile`.
    pub async fn spawn_session(
        &self,
        session_id: Uuid,
        profile: SessionProfile,
    ) -> Result<SessionInfo, BrokerError> {
        let response = self
            .send_request(&BrokerRequest::SpawnSession {
                session_id,
                profile,
            })
            .await?;
        match response {
            BrokerResponse::SessionSpawned { session } => Ok(session),
            BrokerResponse::Error { code, message } => {
                Err(Self::map_error_response(code, message, Some(session_id)))
            }
            other => Err(BrokerError::Protocol(format!(
                "unexpected response to SpawnSession: {other:?}"
            ))),
        }
    }

    /// Sends a `DestroySession` request for `session_id`.
    pub async fn destroy_session(&self, session_id: Uuid) -> Result<(), BrokerError> {
        let response = self
            .send_request(&BrokerRequest::DestroySession { session_id })
            .await?;
        match response {
            BrokerResponse::SessionDestroyed { .. } => Ok(()),
            BrokerResponse::Error { code, message } => {
                Err(Self::map_error_response(code, message, Some(session_id)))
            }
            other => Err(BrokerError::Protocol(format!(
                "unexpected response to DestroySession: {other:?}"
            ))),
        }
    }

    /// Sends a `ListSessions` request and returns all active sessions.
    pub async fn list_sessions(&self) -> Result<Vec<SessionInfo>, BrokerError> {
        let (sessions, _capacity) = self.list_sessions_with_capacity().await?;
        Ok(sessions)
    }

    /// Sends a `ListSessions` request and returns `(sessions, capacity)`.
    pub async fn list_sessions_with_capacity(
        &self,
    ) -> Result<(Vec<SessionInfo>, Option<BrokerCapacity>), BrokerError> {
        let response = self.send_request(&BrokerRequest::ListSessions).await?;
        match response {
            BrokerResponse::SessionList { sessions, capacity } => Ok((sessions, capacity)),
            BrokerResponse::Error { code, message } => {
                Err(Self::map_error_response(code, message, None))
            }
            other => Err(BrokerError::Protocol(format!(
                "unexpected response to ListSessions: {other:?}"
            ))),
        }
    }

    /// Sends a `HeartbeatLease` request for `session_id` and returns updated worker capacity.
    pub async fn heartbeat_lease(&self, session_id: Uuid) -> Result<BrokerCapacity, BrokerError> {
        let response = self
            .send_request(&BrokerRequest::HeartbeatLease { session_id })
            .await?;
        match response {
            BrokerResponse::HeartbeatAck { capacity, .. } => Ok(capacity),
            BrokerResponse::BrokerCapacity {
                active_sessions,
                max_sessions,
                warm_ready,
            } => Ok(BrokerCapacity {
                active_sessions,
                max_sessions,
                warm_ready,
            }),
            BrokerResponse::Error { code, message } => {
                Err(Self::map_error_response(code, message, Some(session_id)))
            }
            other => Err(BrokerError::Protocol(format!(
                "unexpected response to HeartbeatLease: {other:?}"
            ))),
        }
    }

    async fn send_request(&self, request: &BrokerRequest) -> Result<BrokerResponse, BrokerError> {
        let mut stream = UnixStream::connect(&self.socket_path).await?;
        write_frame(&mut stream, request).await?;
        match read_frame::<_, BrokerResponse>(&mut stream).await? {
            Some(response) => Ok(response),
            None => Err(BrokerError::Protocol(
                "broker closed connection before sending response (peer unauthorized or shut down)"
                    .to_owned(),
            )),
        }
    }

    fn map_error_response(
        code: ErrorCode,
        message: String,
        session_id: Option<Uuid>,
    ) -> BrokerError {
        match (code, session_id) {
            (ErrorCode::AlreadyExists, Some(id)) => BrokerError::SessionAlreadyExists(id),
            (ErrorCode::NotFound, Some(id)) => BrokerError::SessionNotFound(id),
            (ErrorCode::RuntimeError, _) => BrokerError::Runtime(message),
            (ErrorCode::Unauthorized, _) => {
                BrokerError::PeerCredUnavailable(format!("broker denied peer: {message}"))
            }
            _ => BrokerError::Protocol(format!("{code:?}: {message}")),
        }
    }
}
