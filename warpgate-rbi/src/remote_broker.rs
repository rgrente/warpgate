use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use uuid::Uuid;
#[cfg(target_os = "linux")]
use warpgate_rbi_broker::BrokerClient;
use warpgate_rbi_broker::{
    BrokerCapacity, BrokerError, BrokerRequest, BrokerResponse, ErrorCode, GuestMediaAuFrame,
    QuicBiStream, REMOTE_BROKER_ALPN, REMOTE_CONTROL_READ_TIMEOUT, RemoteStreamKind,
    STREAM_KIND_CDP_PIPE, STREAM_KIND_CONTROL, STREAM_KIND_FILE_TRANSFER_TUNNEL, SessionInfo,
    SessionProfile, read_frame, read_media_au_frame, write_frame,
};

use crate::ip_filter::merge_host_management_ips;
use crate::proxy::{DEFAULT_MAX_CONCURRENT_CONNECTIONS, EgressProxy};

/// Default interval between Warpgate `HeartbeatLease` renewals for active remote sessions (30s).
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// Timeout for reading `[stream_kind(1) || session_id(16)]` on broker-initiated tunnel streams.
const INCOMING_TUNNEL_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout for probing worker health and capacity during [`BrokerPool`] scheduling.
const WORKER_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Guard that aborts the remote lease heartbeat background task immediately when dropped.
pub struct RemoteHeartbeatGuard {
    handle: Option<JoinHandle<()>>,
}

impl RemoteHeartbeatGuard {
    pub const fn new(handle: JoinHandle<()>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    /// Explicitly aborts the background heartbeat task.
    pub fn abort(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

impl Drop for RemoteHeartbeatGuard {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Configuration for connecting to a remote `warpgate-rbi-broker` worker over QUIC+mTLS.
#[derive(Debug, Clone)]
pub struct RemoteBrokerEndpointConfig {
    /// Human-readable label for logs and diagnostics (e.g. `"worker-1"`).
    pub name: String,
    /// UDP socket address of the remote broker's QUIC+mTLS listener.
    pub addr: SocketAddr,
    /// TLS SNI / DNS name verified against the remote broker's X.509 server certificate.
    pub server_name: String,
    /// PEM-encoded CA certificate(s) trusted to verify the remote broker's server certificate.
    pub ca_cert_pem: Vec<u8>,
    /// PEM-encoded client certificate chain presented by Warpgate for mTLS.
    pub client_cert_pem: Vec<u8>,
    /// PEM-encoded client private key matching `client_cert_pem`.
    pub client_key_pem: Vec<u8>,
    /// Additional management/control-plane IPs for this worker to block in `ip_filter`.
    /// Note: `addr.ip()` is ALWAYS included automatically by [`Self::all_management_ips`].
    pub management_ips: Vec<IpAddr>,
}

impl RemoteBrokerEndpointConfig {
    /// Loads CA, client certificate, and client private key from PEM files.
    pub fn from_pem_files(
        name: impl Into<String>,
        addr: SocketAddr,
        server_name: impl Into<String>,
        ca_cert_path: &Path,
        client_cert_path: &Path,
        client_key_path: &Path,
    ) -> Result<Self, BrokerError> {
        let ca_cert_pem = fs::read(ca_cert_path).map_err(|err| {
            BrokerError::Transport(format!(
                "failed to read remote broker CA '{}': {err}",
                ca_cert_path.display()
            ))
        })?;
        let client_cert_pem = fs::read(client_cert_path).map_err(|err| {
            BrokerError::Transport(format!(
                "failed to read remote broker client cert '{}': {err}",
                client_cert_path.display()
            ))
        })?;
        let client_key_pem = fs::read(client_key_path).map_err(|err| {
            BrokerError::Transport(format!(
                "failed to read remote broker client key '{}': {err}",
                client_key_path.display()
            ))
        })?;
        Ok(Self {
            name: name.into(),
            addr,
            server_name: server_name.into(),
            ca_cert_pem,
            client_cert_pem,
            client_key_pem,
            management_ips: Vec::new(),
        })
    }

    /// Returns all canonical management IPs for this worker (`addr.ip()` plus any extra
    /// `management_ips`), suitable for merging into `EgressPolicy::host_management_ips`.
    pub fn all_management_ips(&self) -> Vec<IpAddr> {
        merge_host_management_ips(&[self.addr.ip()], &self.management_ips)
    }

    /// Builds a strict TLS 1.3 mTLS `quinn::ClientConfig`.
    pub fn build_client_config(&self) -> Result<quinn::ClientConfig, BrokerError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

        let mut root_store = RootCertStore::empty();
        for cert_res in CertificateDer::pem_slice_iter(&self.ca_cert_pem) {
            let cert = cert_res.map_err(|err| {
                BrokerError::Transport(format!("invalid remote broker CA PEM: {err}"))
            })?;
            root_store.add(cert).map_err(|err| {
                BrokerError::Transport(format!("failed to add remote broker CA cert: {err}"))
            })?;
        }
        if root_store.is_empty() {
            return Err(BrokerError::Transport(
                "remote broker CA PEM contained no trusted certificates".to_owned(),
            ));
        }

        let client_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&self.client_cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| {
                    BrokerError::Transport(format!("invalid client certificate PEM: {err}"))
                })?;
        if client_certs.is_empty() {
            return Err(BrokerError::Transport(
                "client certificate PEM contained no certificates".to_owned(),
            ));
        }

        let client_key = PrivateKeyDer::from_pem_slice(&self.client_key_pem).map_err(|err| {
            BrokerError::Transport(format!("invalid client private key PEM: {err}"))
        })?;

        let mut tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| BrokerError::Transport(format!("TLS 1.3 client setup failed: {err}")))?
            .with_root_certificates(root_store)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|err| {
                BrokerError::Transport(format!("failed to configure mTLS client identity: {err}"))
            })?;
        tls_config.alpn_protocols = vec![REMOTE_BROKER_ALPN.to_vec()];

        let quic_crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).map_err(|err| {
                BrokerError::Transport(format!("failed to initialize QUIC client crypto: {err}"))
            })?;

        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        if let Ok(idle) = Duration::from_secs(60).try_into() {
            transport.max_idle_timeout(Some(idle));
        }
        transport.max_concurrent_bidi_streams(1024u32.into());

        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_config.transport_config(Arc::new(transport));
        Ok(client_config)
    }
}

/// Transport abstraction supporting both co-located `SO_PEERCRED` UDS brokers and remote
/// QUIC+mTLS KVM worker brokers.
#[derive(Debug, Clone)]
pub enum BrokerTransport {
    /// Local co-located `warpgate-rbi-broker` over Unix domain sockets.
    LocalUds {
        socket_path: PathBuf,
        egress_socket_dir: PathBuf,
    },
    /// Remote KVM worker `warpgate-rbi-broker` over multiplexed QUIC+mTLS.
    RemoteQuicMtls(RemoteBrokerEndpointConfig),
}

impl BrokerTransport {
    /// Returns a human-readable identifier for this broker transport.
    pub fn label(&self) -> String {
        match self {
            Self::LocalUds { socket_path, .. } => format!("uds://{}", socket_path.display()),
            Self::RemoteQuicMtls(cfg) => format!("quic://{}({})", cfg.addr, cfg.name),
        }
    }

    /// Returns management IPs associated with this transport that must be blocked in `ip_filter`.
    pub fn management_ips(&self) -> Vec<IpAddr> {
        match self {
            Self::LocalUds { .. } => Vec::new(),
            Self::RemoteQuicMtls(cfg) => cfg.all_management_ips(),
        }
    }
}

struct SessionEgressSlot {
    proxy: Arc<EgressProxy>,
    semaphore: Arc<Semaphore>,
}

struct ActiveQuicConnection {
    conn: quinn::Connection,
    acceptor_task: JoinHandle<()>,
}

impl Drop for ActiveQuicConnection {
    fn drop(&mut self) {
        self.acceptor_task.abort();
        if self.conn.close_reason().is_none() {
            self.conn.close(0u32.into(), b"client dropped");
        }
    }
}

struct RemoteClientShared {
    connection: Mutex<Option<ActiveQuicConnection>>,
    egress_proxies: std::sync::Mutex<HashMap<Uuid, SessionEgressSlot>>,
    media_senders: std::sync::Mutex<HashMap<Uuid, mpsc::Sender<GuestMediaAuFrame>>>,
}

/// Warpgate-side QUIC+mTLS client for a single remote `warpgate-rbi-broker` worker.
///
/// Multiplexes:
/// - `0x01` Control & Heartbeat streams (Warpgate -> Broker)
/// - `0x02` Guest Handshake & CDP Pipe streams (Warpgate -> Broker)
/// - `0x03` Egress Tunnel-Back streams (Broker -> Warpgate `EgressProxy::handle_stream`)
/// - `0x04` Media Tunnel-Back streams (Broker -> Warpgate H.264 `GuestMediaAuFrame` receiver)
pub struct RemoteQuicBrokerClient {
    config: RemoteBrokerEndpointConfig,
    endpoint: quinn::Endpoint,
    shared: Arc<RemoteClientShared>,
}

impl Drop for RemoteQuicBrokerClient {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"client dropped");
    }
}

impl std::fmt::Debug for RemoteQuicBrokerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteQuicBrokerClient")
            .field("name", &self.config.name)
            .field("addr", &self.config.addr)
            .field("server_name", &self.config.server_name)
            .finish_non_exhaustive()
    }
}

impl RemoteQuicBrokerClient {
    /// Creates a new [`RemoteQuicBrokerClient`] with strict mTLS configuration.
    pub fn new(config: RemoteBrokerEndpointConfig) -> Result<Self, BrokerError> {
        let client_config = config.build_client_config()?;
        let bind_addr = match config.addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr).map_err(|err| {
            BrokerError::Transport(format!("failed to bind QUIC client UDP socket: {err}"))
        })?;
        endpoint.set_default_client_config(client_config);

        Ok(Self {
            config,
            endpoint,
            shared: Arc::new(RemoteClientShared {
                connection: Mutex::new(None),
                egress_proxies: std::sync::Mutex::new(HashMap::new()),
                media_senders: std::sync::Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Returns this remote worker's endpoint configuration.
    pub const fn config(&self) -> &RemoteBrokerEndpointConfig {
        &self.config
    }

    /// Returns all canonical management IPs for this worker (for `ip_filter`).
    pub fn management_ips(&self) -> Vec<IpAddr> {
        self.config.all_management_ips()
    }

    /// Ensures a live QUIC+mTLS connection is established, spawning the incoming `0x03`/`0x04`
    /// tunnel-back acceptor loop if establishing a new connection.
    pub async fn connect(&self) -> Result<quinn::Connection, BrokerError> {
        let mut guard = self.shared.connection.lock().await;
        if let Some(active) = guard.as_ref()
            && active.conn.close_reason().is_none()
        {
            return Ok(active.conn.clone());
        }
        if let Some(stale) = guard.take() {
            drop(stale);
        }

        let connecting = self
            .endpoint
            .connect(self.config.addr, &self.config.server_name)
            .map_err(|err| {
                BrokerError::Transport(format!(
                    "failed to initiate QUIC connection to {}: {err}",
                    self.config.addr
                ))
            })?;
        let conn = connecting.await.map_err(|err| {
            BrokerError::Transport(format!(
                "QUIC+mTLS handshake to {} failed: {err}",
                self.config.addr
            ))
        })?;

        let shared_for_task = Arc::downgrade(&self.shared);
        let conn_for_task = conn.clone();
        let worker_name = self.config.name.clone();
        let acceptor_task = tokio::spawn(async move {
            run_incoming_tunnel_acceptor(conn_for_task, shared_for_task, worker_name).await;
        });

        *guard = Some(ActiveQuicConnection {
            conn: conn.clone(),
            acceptor_task,
        });
        Ok(conn)
    }

    /// Registers a Warpgate-resident [`EgressProxy`] to serve incoming `0x03` Egress Tunnel-Back
    /// streams for `session_id`.
    pub fn register_session_egress(&self, session_id: Uuid, proxy: Arc<EgressProxy>) {
        if let Ok(mut map) = self.shared.egress_proxies.lock() {
            if let Some(prev) = map.insert(
                session_id,
                SessionEgressSlot {
                    proxy,
                    semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_CONNECTIONS)),
                },
            ) {
                prev.semaphore.close();
            }
        }
    }

    /// Unregisters the [`EgressProxy`] for `session_id` and closes its concurrency semaphore.
    pub fn unregister_session_egress(&self, session_id: Uuid) {
        if let Ok(mut map) = self.shared.egress_proxies.lock()
            && let Some(prev) = map.remove(&session_id)
        {
            prev.semaphore.close();
        }
    }

    /// Registers a bounded H.264 [`GuestMediaAuFrame`] channel for incoming `0x04` Media
    /// Tunnel-Back streams belonging to `session_id`.
    pub fn register_session_media(&self, session_id: Uuid) -> mpsc::Receiver<GuestMediaAuFrame> {
        let (tx, rx) = mpsc::channel(8);
        if let Ok(mut map) = self.shared.media_senders.lock() {
            map.insert(session_id, tx);
        }
        rx
    }

    /// Unregisters the H.264 media channel for `session_id`.
    pub fn unregister_session_media(&self, session_id: Uuid) {
        if let Ok(mut map) = self.shared.media_senders.lock() {
            map.remove(&session_id);
        }
    }

    /// Sends a `SpawnSession` request over a `0x01` Control stream.
    pub async fn spawn_session(
        &self,
        session_id: Uuid,
        profile: SessionProfile,
    ) -> Result<SessionInfo, BrokerError> {
        let response = self
            .send_control_request(&BrokerRequest::SpawnSession {
                session_id,
                profile,
            })
            .await?;
        match response {
            BrokerResponse::SessionSpawned { session } => Ok(session),
            BrokerResponse::Error { code, message } => {
                Err(map_error_response(code, message, Some(session_id)))
            }
            other => Err(BrokerError::Protocol(format!(
                "unexpected response to SpawnSession: {other:?}"
            ))),
        }
    }

    /// Sends a `DestroySession` request over a `0x01` Control stream.
    pub async fn destroy_session(&self, session_id: Uuid) -> Result<(), BrokerError> {
        let response = self
            .send_control_request(&BrokerRequest::DestroySession { session_id })
            .await?;
        match response {
            BrokerResponse::SessionDestroyed { .. } => Ok(()),
            BrokerResponse::Error { code, message } => {
                Err(map_error_response(code, message, Some(session_id)))
            }
            other => Err(BrokerError::Protocol(format!(
                "unexpected response to DestroySession: {other:?}"
            ))),
        }
    }

    /// Sends a `ListSessions` request over a `0x01` Control stream and returns `(sessions, capacity)`.
    pub async fn list_sessions_with_capacity(
        &self,
    ) -> Result<(Vec<SessionInfo>, Option<BrokerCapacity>), BrokerError> {
        let response = self
            .send_control_request(&BrokerRequest::ListSessions)
            .await?;
        match response {
            BrokerResponse::SessionList { sessions, capacity } => Ok((sessions, capacity)),
            BrokerResponse::Error { code, message } => Err(map_error_response(code, message, None)),
            other => Err(BrokerError::Protocol(format!(
                "unexpected response to ListSessions: {other:?}"
            ))),
        }
    }

    /// Sends a `HeartbeatLease` request for `session_id` over a `0x01` Control stream and returns
    /// updated worker capacity.
    pub async fn heartbeat_lease(&self, session_id: Uuid) -> Result<BrokerCapacity, BrokerError> {
        let response = self
            .send_control_request(&BrokerRequest::HeartbeatLease { session_id })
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
                Err(map_error_response(code, message, Some(session_id)))
            }
            other => Err(BrokerError::Protocol(format!(
                "unexpected response to HeartbeatLease: {other:?}"
            ))),
        }
    }

    /// Opens a `0x02` Guest Handshake & CDP Pipe bidirectional stream for `session_id`.
    pub async fn open_cdp_stream(&self, session_id: Uuid) -> Result<QuicBiStream, BrokerError> {
        let conn = self.connect().await?;
        let (mut send, recv) = conn.open_bi().await.map_err(|err| {
            BrokerError::Transport(format!("failed to open 0x02 CDP QUIC stream: {err}"))
        })?;
        let mut header = [0u8; 17];
        if let Some((first, rest)) = header.split_first_mut() {
            *first = STREAM_KIND_CDP_PIPE;
            rest.copy_from_slice(session_id.as_bytes());
        }
        send.write_all(&header).await.map_err(|err| {
            BrokerError::Transport(format!("failed to write 0x02 CDP stream header: {err}"))
        })?;
        Ok(QuicBiStream::new(send, recv))
    }

    /// Opens a host-initiated `0x05` File Transfer RPC bidirectional stream for `session_id`.
    pub async fn open_file_transfer_stream(
        &self,
        session_id: Uuid,
    ) -> Result<QuicBiStream, BrokerError> {
        let conn = self.connect().await?;
        let (mut send, recv) = conn.open_bi().await.map_err(|err| {
            BrokerError::Transport(format!(
                "failed to open 0x05 file-transfer QUIC stream: {err}"
            ))
        })?;
        let mut header = [0u8; 17];
        if let Some((first, rest)) = header.split_first_mut() {
            *first = STREAM_KIND_FILE_TRANSFER_TUNNEL;
            rest.copy_from_slice(session_id.as_bytes());
        }
        send.write_all(&header).await.map_err(|err| {
            BrokerError::Transport(format!(
                "failed to write 0x05 file-transfer stream header: {err}"
            ))
        })?;
        Ok(QuicBiStream::new(send, recv))
    }

    /// Spawns a periodic `HeartbeatLease` renewal task (default 30s) wrapped in an `AbortOnDrop`
    /// [`RemoteHeartbeatGuard`].
    pub fn spawn_heartbeat_task(
        self: &Arc<Self>,
        session_id: Uuid,
        interval: Duration,
    ) -> RemoteHeartbeatGuard {
        let client = Arc::clone(self);
        let period = interval.max(Duration::from_millis(50));
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                match client.heartbeat_lease(session_id).await {
                    Ok(cap) => {
                        debug!(
                            worker = %client.config.name,
                            session_id = %session_id,
                            active_sessions = cap.active_sessions,
                            max_sessions = cap.max_sessions,
                            warm_ready = cap.warm_ready,
                            "Renewed remote RBI session lease heartbeat"
                        );
                    }
                    Err(BrokerError::SessionNotFound(_)) => {
                        debug!(
                            worker = %client.config.name,
                            session_id = %session_id,
                            "Remote RBI session lease no longer exists; stopping heartbeat task"
                        );
                        break;
                    }
                    Err(err) => {
                        warn!(
                            worker = %client.config.name,
                            session_id = %session_id,
                            error = %err,
                            "Failed to send remote RBI session lease heartbeat"
                        );
                    }
                }
            }
        });
        RemoteHeartbeatGuard::new(handle)
    }

    /// Sends a single `BrokerRequest` on a `0x01` Control stream and reads one `BrokerResponse`.
    pub async fn send_control_request(
        &self,
        request: &BrokerRequest,
    ) -> Result<BrokerResponse, BrokerError> {
        let conn = self.connect().await?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(|err| {
            BrokerError::Transport(format!("failed to open 0x01 control QUIC stream: {err}"))
        })?;
        send.write_all(&[STREAM_KIND_CONTROL])
            .await
            .map_err(|err| {
                BrokerError::Transport(format!("failed to write 0x01 stream prefix: {err}"))
            })?;
        write_frame(&mut send, request).await?;
        let _ = send.finish();

        let response = tokio::time::timeout(
            REMOTE_CONTROL_READ_TIMEOUT,
            read_frame::<_, BrokerResponse>(&mut recv),
        )
        .await
        .map_err(|_| {
            BrokerError::Transport(
                "timed out waiting for remote broker control response".to_owned(),
            )
        })??;

        response.ok_or_else(|| {
            BrokerError::Protocol(
                "remote broker closed 0x01 control stream before sending response".to_owned(),
            )
        })
    }

    /// Gracefully closes the active QUIC connection and client endpoint.
    pub async fn shutdown(&self) {
        if let Some(active) = self.shared.connection.lock().await.take() {
            active.conn.close(0u32.into(), b"client shutdown");
            active.acceptor_task.abort();
        }
        self.endpoint.close(0u32.into(), b"client shutdown");
    }
}

async fn run_incoming_tunnel_acceptor(
    conn: quinn::Connection,
    shared: Weak<RemoteClientShared>,
    worker_name: String,
) {
    loop {
        let (send, recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(quinn::ConnectionError::ApplicationClosed(_))
            | Err(quinn::ConnectionError::LocallyClosed) => {
                debug!(worker = %worker_name, "Remote broker QUIC connection closed");
                break;
            }
            Err(err) => {
                debug!(worker = %worker_name, error = %err, "Remote broker QUIC accept_bi ended");
                break;
            }
        };

        let Some(shared_clone) = shared.upgrade() else {
            debug!(worker = %worker_name, "Remote broker client dropped; stopping tunnel acceptor");
            break;
        };
        let worker_clone = worker_name.clone();
        tokio::spawn(async move {
            handle_incoming_tunnel_stream(send, recv, shared_clone, worker_clone).await;
        });
    }
}

async fn handle_incoming_tunnel_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    shared: Arc<RemoteClientShared>,
    worker_name: String,
) {
    let mut header = [0u8; 17];
    let read_res =
        tokio::time::timeout(INCOMING_TUNNEL_HEADER_TIMEOUT, recv.read_exact(&mut header)).await;
    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            debug!(worker = %worker_name, error = %err, "Failed to read incoming QUIC tunnel header");
            return;
        }
        Err(_) => {
            debug!(worker = %worker_name, "Timed out reading incoming QUIC tunnel header");
            return;
        }
    }

    let Some((&kind_byte, id_slice)) = header.split_first() else {
        return;
    };
    let Ok(id_bytes) = <[u8; 16]>::try_from(id_slice) else {
        return;
    };
    let session_id = Uuid::from_bytes(id_bytes);

    let Ok(kind) = RemoteStreamKind::try_from(kind_byte) else {
        warn!(
            worker = %worker_name,
            session_id = %session_id,
            stream_kind = kind_byte,
            "Rejected unknown incoming QUIC stream kind from remote broker"
        );
        let _ = send.reset(1u32.into());
        return;
    };

    match kind {
        RemoteStreamKind::EgressTunnel => {
            let slot = shared.egress_proxies.lock().ok().and_then(|map| {
                map.get(&session_id)
                    .map(|s| (Arc::clone(&s.proxy), Arc::clone(&s.semaphore)))
            });
            // Release strong reference to `RemoteClientShared` before long-lived streaming so
            // dropping `RemoteQuicBrokerClient` can immediately tear down the connection.
            drop(shared);
            let Some((proxy, sem)) = slot else {
                warn!(
                    worker = %worker_name,
                    session_id = %session_id,
                    "Rejected 0x03 egress tunnel-back stream for unknown or inactive session"
                );
                let _ = send.reset(2u32.into());
                return;
            };
            let Ok(permit) = sem.try_acquire_owned() else {
                warn!(
                    worker = %worker_name,
                    session_id = %session_id,
                    max_conns = DEFAULT_MAX_CONCURRENT_CONNECTIONS,
                    "Per-session egress proxy concurrency limit reached on 0x03 tunnel; dropping stream"
                );
                let _ = send.reset(3u32.into());
                return;
            };
            let _permit = permit;
            let stream = QuicBiStream::new(send, recv);
            if let Err(err) = proxy.handle_stream(stream).await {
                debug!(
                    worker = %worker_name,
                    session_id = %session_id,
                    error = %err,
                    "EgressProxy::handle_stream completed with error on 0x03 QUIC tunnel"
                );
            }
        }
        RemoteStreamKind::MediaTunnel => {
            // Single-shot claim: remove the sole `mpsc::Sender` so duplicate `0x04` streams are
            // rejected and closing this stream drops the channel, triggering WRBI v1 fallback.
            let tx = shared
                .media_senders
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&session_id));
            drop(shared);
            let Some(tx) = tx else {
                debug!(
                    worker = %worker_name,
                    session_id = %session_id,
                    "Dropping 0x04 media tunnel-back stream for unregistered or already-claimed session"
                );
                let _ = send.reset(2u32.into());
                return;
            };
            loop {
                match read_media_au_frame(&mut recv).await {
                    Ok(Some(au)) => {
                        if tx.send(au).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        debug!(
                            worker = %worker_name,
                            session_id = %session_id,
                            error = %err,
                            "0x04 media tunnel read failed"
                        );
                        break;
                    }
                }
            }
        }
        RemoteStreamKind::Control
        | RemoteStreamKind::CdpPipe
        | RemoteStreamKind::FileTransferTunnel => {
            warn!(
                worker = %worker_name,
                ?kind,
                "Rejected unexpected broker-initiated stream kind"
            );
            let _ = send.reset(4u32.into());
        }
    }
}

fn map_error_response(code: ErrorCode, message: String, session_id: Option<Uuid>) -> BrokerError {
    match (code, session_id) {
        (ErrorCode::AlreadyExists, Some(id)) => BrokerError::SessionAlreadyExists(id),
        (ErrorCode::NotFound, Some(id)) => BrokerError::SessionNotFound(id),
        (ErrorCode::LimitReached, _) => BrokerError::Runtime(format!("limit reached: {message}")),
        (ErrorCode::RuntimeError, _) => BrokerError::Runtime(message),
        (ErrorCode::Unauthorized, _) => {
            BrokerError::PeerCredUnavailable(format!("broker denied peer: {message}"))
        }
        _ => BrokerError::Protocol(format!("{code:?}: {message}")),
    }
}

/// Candidate worker capacity/health entry evaluated by [`select_least_loaded_worker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerCandidate {
    pub index: usize,
    pub healthy: bool,
    pub capacity: BrokerCapacity,
}

/// Selects the least-loaded healthy worker with available session capacity and warm headroom.
///
/// Selection rules:
/// 1. Excludes unhealthy workers (`!healthy`) and saturated workers (`active_sessions >= max_sessions`).
/// 2. Among remaining workers, maximizes `(max_sessions - active_sessions) + warm_ready`, breaking
///    ties by higher `max_sessions - active_sessions`, then higher `warm_ready`.
pub fn select_least_loaded_worker(candidates: &[WorkerCandidate]) -> Option<usize> {
    candidates
        .iter()
        .filter(|c| c.healthy && c.capacity.available_sessions() > 0)
        .max_by_key(|c| {
            let avail = c.capacity.available_sessions();
            let score = avail.saturating_add(c.capacity.warm_ready);
            (score, avail, c.capacity.warm_ready)
        })
        .map(|c| c.index)
}

/// Active worker member held by [`BrokerPool`].
#[derive(Debug, Clone)]
pub enum BrokerPoolWorker {
    LocalUds {
        label: String,
        #[cfg(target_os = "linux")]
        client: BrokerClient,
        #[cfg(not(target_os = "linux"))]
        socket_path: PathBuf,
        egress_socket_dir: PathBuf,
    },
    RemoteQuic {
        label: String,
        client: Arc<RemoteQuicBrokerClient>,
    },
}

/// Diagnostic message returned when a local microVM broker operation is attempted on a non-Linux host.
pub const UNSUPPORTED_LOCAL_BROKER_PLATFORM_MSG: &str = "Remote Browser Isolation local microVM broker requires a Linux host (Kata Containers / KVM / AF_VSOCK)";

impl BrokerPoolWorker {
    pub fn label(&self) -> &str {
        match self {
            Self::LocalUds { label, .. } | Self::RemoteQuic { label, .. } => label,
        }
    }

    pub fn management_ips(&self) -> Vec<IpAddr> {
        match self {
            Self::LocalUds { .. } => Vec::new(),
            Self::RemoteQuic { client, .. } => client.management_ips(),
        }
    }

    /// Probes this worker's health and [`BrokerCapacity`] via `ListSessions`.
    pub async fn probe_capacity(&self) -> Result<BrokerCapacity, BrokerError> {
        let (_, cap) = match self {
            #[cfg(target_os = "linux")]
            Self::LocalUds { client, .. } => client.list_sessions_with_capacity().await?,
            #[cfg(not(target_os = "linux"))]
            Self::LocalUds { .. } => {
                return Err(BrokerError::UnsupportedPlatform(
                    UNSUPPORTED_LOCAL_BROKER_PLATFORM_MSG.to_owned(),
                ));
            }
            Self::RemoteQuic { client, .. } => client.list_sessions_with_capacity().await?,
        };
        Ok(cap.unwrap_or(BrokerCapacity {
            active_sessions: 0,
            max_sessions: 1,
            warm_ready: 0,
        }))
    }
}

/// Multi-worker scheduler selecting the least-loaded healthy broker (local UDS and/or remote
/// QUIC+mTLS KVM workers) based on `(max_sessions - active_sessions) + warm_ready`.
#[derive(Debug, Clone)]
pub struct BrokerPool {
    workers: Vec<BrokerPoolWorker>,
}

impl BrokerPool {
    /// Constructs a [`BrokerPool`] from a list of [`BrokerTransport`] endpoints.
    pub fn from_transports(transports: Vec<BrokerTransport>) -> Result<Self, BrokerError> {
        if transports.is_empty() {
            return Err(BrokerError::Protocol(
                "BrokerPool requires at least one broker transport".to_owned(),
            ));
        }
        let mut workers = Vec::with_capacity(transports.len());
        for transport in transports {
            let label = transport.label();
            match transport {
                BrokerTransport::LocalUds {
                    socket_path,
                    egress_socket_dir,
                } => {
                    #[cfg(target_os = "linux")]
                    workers.push(BrokerPoolWorker::LocalUds {
                        label,
                        client: BrokerClient::new(socket_path),
                        egress_socket_dir,
                    });
                    #[cfg(not(target_os = "linux"))]
                    workers.push(BrokerPoolWorker::LocalUds {
                        label,
                        socket_path,
                        egress_socket_dir,
                    });
                }
                BrokerTransport::RemoteQuicMtls(cfg) => {
                    let client = Arc::new(RemoteQuicBrokerClient::new(cfg)?);
                    workers.push(BrokerPoolWorker::RemoteQuic { label, client });
                }
            }
        }
        Ok(Self { workers })
    }

    /// Convenience constructor for a single local UDS broker.
    pub fn single_local(
        socket_path: impl Into<PathBuf>,
        egress_socket_dir: impl Into<PathBuf>,
    ) -> Self {
        let socket_path = socket_path.into();
        let egress_socket_dir = egress_socket_dir.into();
        let label = format!("uds://{}", socket_path.display());
        #[cfg(target_os = "linux")]
        let worker = BrokerPoolWorker::LocalUds {
            label,
            client: BrokerClient::new(socket_path),
            egress_socket_dir,
        };
        #[cfg(not(target_os = "linux"))]
        let worker = BrokerPoolWorker::LocalUds {
            label,
            socket_path,
            egress_socket_dir,
        };
        Self {
            workers: vec![worker],
        }
    }

    /// Convenience constructor for a single remote QUIC+mTLS broker.
    pub fn single_remote(config: RemoteBrokerEndpointConfig) -> Result<Self, BrokerError> {
        Self::from_transports(vec![BrokerTransport::RemoteQuicMtls(config)])
    }

    /// Returns the number of configured broker workers.
    pub const fn len(&self) -> usize {
        self.workers.len()
    }

    /// Returns `true` if no workers are configured.
    pub const fn is_empty(&self) -> bool {
        self.workers.is_empty()
    }

    /// Returns the slice of configured workers.
    pub fn workers(&self) -> &[BrokerPoolWorker] {
        &self.workers
    }

    /// Returns all deduplicated canonical management IPs across all remote workers in this pool
    /// so `EgressPolicy` blocks SSRF toward every worker's control plane.
    pub fn all_management_ips(&self) -> Vec<IpAddr> {
        let mut all = Vec::new();
        for worker in &self.workers {
            let extra = worker.management_ips();
            all = merge_host_management_ips(&all, &extra);
        }
        all
    }

    /// Probes all workers concurrently (bounded by [`WORKER_PROBE_TIMEOUT`]) and returns their
    /// health/capacity snapshots.
    pub async fn probe_workers(&self) -> Vec<WorkerCandidate> {
        let futs = self
            .workers
            .iter()
            .enumerate()
            .map(|(index, worker)| async move {
                match tokio::time::timeout(WORKER_PROBE_TIMEOUT, worker.probe_capacity()).await {
                    Ok(Ok(capacity)) => WorkerCandidate {
                        index,
                        healthy: true,
                        capacity,
                    },
                    Ok(Err(err)) => {
                        warn!(
                            worker = worker.label(),
                            error = %err,
                            "RBI broker worker health probe failed"
                        );
                        WorkerCandidate {
                            index,
                            healthy: false,
                            capacity: BrokerCapacity::default(),
                        }
                    }
                    Err(_) => {
                        warn!(
                            worker = worker.label(),
                            "RBI broker worker health probe timed out"
                        );
                        WorkerCandidate {
                            index,
                            healthy: false,
                            capacity: BrokerCapacity::default(),
                        }
                    }
                }
            });
        futures::future::join_all(futs).await
    }

    /// Probes all workers and returns the least-loaded healthy worker with available capacity.
    pub async fn select_healthy_worker(&self) -> Result<&BrokerPoolWorker, BrokerError> {
        let candidates = self.probe_workers().await;
        let idx = select_least_loaded_worker(&candidates).ok_or_else(|| {
            BrokerError::Runtime("no healthy RBI broker worker with available capacity".to_owned())
        })?;
        self.workers
            .get(idx)
            .ok_or_else(|| BrokerError::Runtime("selected worker index out of range".to_owned()))
    }

    /// Selects a worker for launching a new session.
    ///
    /// Fast-paths a single-worker pool without an extra `ListSessions` roundtrip; for multi-worker
    /// pools, probes all workers concurrently and picks the least-loaded healthy worker.
    pub async fn select_worker_for_launch(&self) -> Result<&BrokerPoolWorker, BrokerError> {
        if self.workers.len() == 1
            && let Some(only) = self.workers.first()
        {
            return Ok(only);
        }
        self.select_healthy_worker().await
    }

    /// Shuts down all remote QUIC+mTLS worker client connections cleanly.
    pub async fn shutdown(&self) {
        for worker in &self.workers {
            if let BrokerPoolWorker::RemoteQuic { client, .. } = worker {
                client.shutdown().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_least_loaded_worker_prefers_headroom_and_warm_pool_and_skips_unhealthy_or_full() {
        let candidates = vec![
            // Unhealthy despite high capacity -> skipped
            WorkerCandidate {
                index: 0,
                healthy: false,
                capacity: BrokerCapacity {
                    active_sessions: 0,
                    max_sessions: 64,
                    warm_ready: 8,
                },
            },
            // Saturated (active == max) even with warm_ready > 0 -> skipped
            WorkerCandidate {
                index: 1,
                healthy: true,
                capacity: BrokerCapacity {
                    active_sessions: 16,
                    max_sessions: 16,
                    warm_ready: 2,
                },
            },
            // Moderately loaded: avail = 10, warm = 0 -> score 10
            WorkerCandidate {
                index: 2,
                healthy: true,
                capacity: BrokerCapacity {
                    active_sessions: 6,
                    max_sessions: 16,
                    warm_ready: 0,
                },
            },
            // Least loaded + warm headroom: avail = 14, warm = 2 -> score 16
            WorkerCandidate {
                index: 3,
                healthy: true,
                capacity: BrokerCapacity {
                    active_sessions: 2,
                    max_sessions: 16,
                    warm_ready: 2,
                },
            },
            // Same free slots without warm headroom: avail = 14, warm = 0 -> score 14
            WorkerCandidate {
                index: 4,
                healthy: true,
                capacity: BrokerCapacity {
                    active_sessions: 2,
                    max_sessions: 16,
                    warm_ready: 0,
                },
            },
        ];

        assert_eq!(select_least_loaded_worker(&candidates), Some(3));
    }

    #[test]
    fn select_least_loaded_worker_returns_none_when_all_unhealthy_or_full() {
        let candidates = vec![
            WorkerCandidate {
                index: 0,
                healthy: false,
                capacity: BrokerCapacity {
                    active_sessions: 0,
                    max_sessions: 10,
                    warm_ready: 1,
                },
            },
            WorkerCandidate {
                index: 1,
                healthy: true,
                capacity: BrokerCapacity {
                    active_sessions: 10,
                    max_sessions: 10,
                    warm_ready: 0,
                },
            },
        ];
        assert_eq!(select_least_loaded_worker(&candidates), None);
    }
}
