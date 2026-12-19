use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UnixStream;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::audit::emit_remote_peer_denied;
use crate::broker::{BrokerService, GuestControlTarget};
use crate::error::BrokerError;
use crate::protocol::{
    BrokerRequest, BrokerResponse, ErrorCode, REMOTE_BROKER_ALPN, RemoteStreamKind, read_frame,
    write_frame,
};
use crate::vsock::{DEFAULT_CONTROL_VSOCK_PORT, DEFAULT_FILE_TRANSFER_VSOCK_PORT};

/// Read timeout for length-prefixed JSON frames on `0x01` Control/Heartbeat streams.
pub const REMOTE_CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for reading the initial 1-byte stream kind (and 16-byte `session_id` header).
const STREAM_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum concurrent QUIC connections accepted by a single remote broker listener.
const MAX_REMOTE_CONNECTIONS: usize = 64;

/// Maximum concurrent client-initiated QUIC streams served per connection.
const MAX_CLIENT_STREAMS_PER_CONNECTION: usize = 256;

/// Maximum total wall-clock duration spent retrying guest control/media connections.
const GUEST_CONNECT_RETRY_TIMEOUT: Duration = Duration::from_secs(20);

/// Combined `AsyncRead + AsyncWrite` wrapper around a QUIC bidirectional stream pair
/// (`quinn::SendStream` + `quinn::RecvStream`).
pub struct QuicBiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    send_finished: bool,
}

impl QuicBiStream {
    pub const fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            send_finished: false,
        }
    }

    pub fn into_split(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.send_finished {
            return Poll::Ready(Ok(()));
        }
        let res = AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx);
        if matches!(res, Poll::Ready(Ok(()))) {
            self.send_finished = true;
        }
        res
    }
}

/// Opens a broker-initiated bidirectional QUIC stream carrying `[kind_byte || session_id(16)]`.
pub async fn open_remote_tunnel_stream(
    conn: &quinn::Connection,
    kind: RemoteStreamKind,
    session_id: Uuid,
) -> Result<QuicBiStream, BrokerError> {
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|err| BrokerError::Transport(format!("failed to open QUIC tunnel stream: {err}")))?;
    let mut header = [0u8; 17];
    if let Some((first, rest)) = header.split_first_mut() {
        *first = kind.as_byte();
        rest.copy_from_slice(session_id.as_bytes());
    }
    send.write_all(&header).await.map_err(|err| {
        BrokerError::Transport(format!("failed to write QUIC tunnel header: {err}"))
    })?;
    Ok(QuicBiStream::new(send, recv))
}

/// Mutual-TLS certificate & CA bundle for [`RemoteQuicBrokerListener`].
#[derive(Debug, Clone)]
pub struct RemoteQuicTlsConfig {
    /// PEM-encoded server certificate chain presented by the remote broker.
    pub server_cert_pem: Vec<u8>,
    /// PEM-encoded private key matching `server_cert_pem`.
    pub server_key_pem: Vec<u8>,
    /// PEM-encoded CA certificate(s) trusted to verify Warpgate client certificates.
    pub client_ca_pem: Vec<u8>,
}

impl RemoteQuicTlsConfig {
    /// Creates a [`RemoteQuicTlsConfig`] from in-memory PEM byte slices.
    pub fn from_pem_bytes(
        server_cert_pem: impl Into<Vec<u8>>,
        server_key_pem: impl Into<Vec<u8>>,
        client_ca_pem: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            server_cert_pem: server_cert_pem.into(),
            server_key_pem: server_key_pem.into(),
            client_ca_pem: client_ca_pem.into(),
        }
    }

    /// Loads server certificate, private key, and client CA bundle from PEM files.
    pub fn from_pem_files(
        cert_path: &Path,
        key_path: &Path,
        client_ca_path: &Path,
    ) -> Result<Self, BrokerError> {
        let server_cert_pem = fs::read(cert_path).map_err(|err| {
            BrokerError::Transport(format!(
                "failed to read --tls-cert '{}': {err}",
                cert_path.display()
            ))
        })?;
        let server_key_pem = fs::read(key_path).map_err(|err| {
            BrokerError::Transport(format!(
                "failed to read --tls-key '{}': {err}",
                key_path.display()
            ))
        })?;
        let client_ca_pem = fs::read(client_ca_path).map_err(|err| {
            BrokerError::Transport(format!(
                "failed to read --tls-client-ca '{}': {err}",
                client_ca_path.display()
            ))
        })?;
        Ok(Self {
            server_cert_pem,
            server_key_pem,
            client_ca_pem,
        })
    }

    /// Builds a strict mTLS `quinn::ServerConfig` (TLS 1.3 only, `WebPkiClientVerifier` required).
    pub fn build_server_config(&self) -> Result<quinn::ServerConfig, BrokerError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

        let cert_chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&self.server_cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| {
                    BrokerError::Transport(format!("invalid server certificate PEM: {err}"))
                })?;
        if cert_chain.is_empty() {
            return Err(BrokerError::Transport(
                "server certificate PEM contained no certificates".to_owned(),
            ));
        }

        let private_key =
            PrivateKeyDer::from_pem_slice(&self.server_key_pem).map_err(|err| {
                BrokerError::Transport(format!("invalid server private key PEM: {err}"))
            })?;

        let mut client_roots = RootCertStore::empty();
        for cert_res in CertificateDer::pem_slice_iter(&self.client_ca_pem) {
            let cert = cert_res.map_err(|err| {
                BrokerError::Transport(format!("invalid client CA certificate PEM: {err}"))
            })?;
            client_roots.add(cert).map_err(|err| {
                BrokerError::Transport(format!("failed to add client CA certificate: {err}"))
            })?;
        }
        if client_roots.is_empty() {
            return Err(BrokerError::Transport(
                "client CA PEM contained no trusted certificates (refusing to start fail-open)"
                    .to_owned(),
            ));
        }

        // Strict mTLS: do NOT allow unauthenticated clients.
        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
                .build()
                .map_err(|err| {
                    BrokerError::Transport(format!("failed to build WebPkiClientVerifier: {err}"))
                })?;

        let mut tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|err| BrokerError::Transport(format!("TLS 1.3 setup failed: {err}")))?
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(cert_chain, private_key)
            .map_err(|err| {
                BrokerError::Transport(format!("failed to configure server TLS identity: {err}"))
            })?;
        tls_config.alpn_protocols = vec![REMOTE_BROKER_ALPN.to_vec()];
        tls_config.max_early_data_size = 0;

        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
            .map_err(|err| {
                BrokerError::Transport(format!("failed to initialize QUIC server crypto: {err}"))
            })?;

        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        if let Ok(idle) = Duration::from_secs(60).try_into() {
            transport.max_idle_timeout(Some(idle));
        }
        transport.max_concurrent_bidi_streams(1024u32.into());

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_config.transport_config(Arc::new(transport));
        Ok(server_config)
    }
}

/// Strict QUIC+mTLS listener serving multiplexed control (`0x01`) and CDP pipe (`0x02`) streams
/// while tunneling guest egress (`0x03`) and media (`0x04`) streams back to Warpgate.
pub struct RemoteQuicBrokerListener {
    endpoint: quinn::Endpoint,
    local_addr: SocketAddr,
    service: Arc<BrokerService>,
}

impl RemoteQuicBrokerListener {
    /// Binds a QUIC+mTLS listener on `bind_addr` using strict `WebPkiClientVerifier` mTLS.
    pub fn bind(
        bind_addr: SocketAddr,
        tls_config: &RemoteQuicTlsConfig,
        service: Arc<BrokerService>,
    ) -> Result<Self, BrokerError> {
        let server_config = tls_config.build_server_config()?;
        let endpoint = quinn::Endpoint::server(server_config, bind_addr).map_err(|err| {
            BrokerError::Transport(format!(
                "failed to bind QUIC+mTLS broker listener on {bind_addr}: {err}"
            ))
        })?;
        let local_addr = endpoint.local_addr().map_err(|err| {
            BrokerError::Transport(format!("failed to read bound QUIC address: {err}"))
        })?;
        Ok(Self {
            endpoint,
            local_addr,
            service,
        })
    }

    /// Returns the actual bound UDP socket address.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Starts accepting remote QUIC+mTLS Warpgate connections in a background task.
    pub fn start_background(self) -> RemoteQuicServerHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let endpoint = self.endpoint;
        let local_addr = self.local_addr;
        let service = self.service;
        let conn_sem = Arc::new(Semaphore::new(MAX_REMOTE_CONNECTIONS));

        let endpoint_for_task = endpoint.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    incoming_opt = endpoint_for_task.accept() => {
                        let Some(incoming) = incoming_opt else {
                            break;
                        };
                        let remote_addr = incoming.remote_address();
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            tracing::warn!(
                                %remote_addr,
                                "Remote QUIC broker connection limit reached; refusing peer"
                            );
                            incoming.refuse();
                            continue;
                        };
                        let svc = Arc::clone(&service);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_incoming_quic_connection(incoming, remote_addr, svc).await;
                        });
                    }
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        RemoteQuicServerHandle {
            local_addr,
            endpoint,
            shutdown_tx,
            accept_task,
        }
    }
}

/// Handle to a running background [`RemoteQuicBrokerListener`].
pub struct RemoteQuicServerHandle {
    local_addr: SocketAddr,
    endpoint: quinn::Endpoint,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl RemoteQuicServerHandle {
    /// Returns the bound UDP socket address of the QUIC+mTLS listener.
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting new connections and closes the QUIC endpoint gracefully.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        self.endpoint.close(0u32.into(), b"broker shutdown");
        let _ = self.accept_task.await;
    }
}

async fn handle_incoming_quic_connection(
    incoming: quinn::Incoming,
    remote_addr: SocketAddr,
    service: Arc<BrokerService>,
) {
    let conn = match incoming.await {
        Ok(conn) => conn,
        Err(err) => {
            emit_remote_peer_denied(remote_addr, &err.to_string());
            return;
        }
    };

    tracing::info!(%remote_addr, "Accepted authenticated remote Warpgate QUIC+mTLS peer");
    let stream_sem = Arc::new(Semaphore::new(MAX_CLIENT_STREAMS_PER_CONNECTION));

    loop {
        let (send, recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(quinn::ConnectionError::ApplicationClosed(_))
            | Err(quinn::ConnectionError::LocallyClosed) => {
                tracing::debug!(%remote_addr, "Remote Warpgate QUIC connection closed cleanly");
                break;
            }
            Err(err) => {
                tracing::debug!(%remote_addr, error = %err, "Remote Warpgate QUIC connection ended");
                break;
            }
        };

        let Ok(permit) = Arc::clone(&stream_sem).try_acquire_owned() else {
            tracing::warn!(%remote_addr, "Per-connection QUIC stream limit reached; dropping stream");
            drop((send, recv));
            continue;
        };

        let svc = Arc::clone(&service);
        let conn_clone = conn.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_remote_bi_stream(send, recv, conn_clone, svc).await;
        });
    }
}

async fn handle_remote_bi_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    conn: quinn::Connection,
    service: Arc<BrokerService>,
) {
    let mut kind_buf = [0u8; 1];
    let read_kind = tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, recv.read_exact(&mut kind_buf))
        .await;
    match read_kind {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "Failed to read QUIC stream-kind prefix");
            return;
        }
        Err(_) => {
            tracing::debug!("Timed out waiting for QUIC stream-kind prefix");
            return;
        }
    }

    let [kind_byte] = kind_buf;
    let Ok(kind) = RemoteStreamKind::try_from(kind_byte) else {
        tracing::warn!(stream_kind = kind_byte, "Rejected unknown QUIC stream kind");
        let _ = send.reset(1u32.into());
        return;
    };

    match kind {
        RemoteStreamKind::Control => {
            serve_control_stream(send, recv, conn, service).await;
        }
        RemoteStreamKind::CdpPipe => {
            serve_cdp_pipe_stream(send, recv, service).await;
        }
        RemoteStreamKind::FileTransferTunnel => {
            serve_file_transfer_stream(send, recv, service).await;
        }
        RemoteStreamKind::EgressTunnel | RemoteStreamKind::MediaTunnel => {
            tracing::warn!(
                ?kind,
                "Rejected client-initiated tunnel-back stream kind on remote broker"
            );
            let _ = send.reset(2u32.into());
        }
    }
}

async fn serve_control_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    conn: quinn::Connection,
    service: Arc<BrokerService>,
) {
    loop {
        let read_res = match tokio::time::timeout(
            REMOTE_CONTROL_READ_TIMEOUT,
            read_frame::<_, BrokerRequest>(&mut recv),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                tracing::debug!("Remote QUIC control read_frame timed out; closing stream");
                break;
            }
        };

        match read_res {
            Ok(Some(request)) => {
                let response = service.handle_remote_request(request, &conn).await;
                if let Err(err) = write_frame(&mut send, &response).await {
                    tracing::debug!(error = %err, "Failed to write remote broker response frame");
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                let response = BrokerResponse::Error {
                    code: ErrorCode::InvalidRequest,
                    message: err.to_string(),
                };
                let _ = write_frame(&mut send, &response).await;
                break;
            }
        }
    }
    let _ = send.finish();
}

async fn wait_session_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn serve_cdp_pipe_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    service: Arc<BrokerService>,
) {
    let mut id_buf = [0u8; 16];
    let read_id =
        tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, recv.read_exact(&mut id_buf)).await;
    match read_id {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "Failed to read session_id on 0x02 CDP stream");
            let _ = send.reset(3u32.into());
            return;
        }
        Err(_) => {
            tracing::debug!("Timed out waiting for session_id on 0x02 CDP stream");
            let _ = send.reset(3u32.into());
            return;
        }
    }

    let session_id = Uuid::from_bytes(id_buf);
    let (target, mut cancel_rx) = match service.claim_remote_cdp_target_with_cancel(session_id).await
    {
        Ok(claimed) => claimed,
        Err(err) => {
            tracing::warn!(
                session_id = %session_id,
                error = %err,
                "Rejected 0x02 CDP pipe stream for inactive or already-claimed session"
            );
            let _ = send.reset(4u32.into());
            return;
        }
    };

    match target {
        GuestControlTarget::KernelVsock { cid } => {
            let guest_stream = tokio::select! {
                biased;
                _ = send.stopped() => {
                    tracing::debug!(
                        session_id = %session_id,
                        guest_cid = cid,
                        "Remote peer stopped 0x02 stream while connecting to guest AF_VSOCK"
                    );
                    return;
                }
                () = wait_session_cancelled(&mut cancel_rx) => {
                    tracing::debug!(
                        session_id = %session_id,
                        guest_cid = cid,
                        "Session cancelled while connecting 0x02 stream to guest AF_VSOCK"
                    );
                    let _ = send.reset(4u32.into());
                    return;
                }
                stream = connect_kernel_vsock_port(
                    cid,
                    DEFAULT_CONTROL_VSOCK_PORT,
                    GUEST_CONNECT_RETRY_TIMEOUT,
                ) => stream,
            };
            let Some(mut guest_stream) = guest_stream else {
                tracing::warn!(
                    session_id = %session_id,
                    guest_cid = cid,
                    "Timed out connecting to guest AF_VSOCK control listener for 0x02 stream"
                );
                let _ = send.reset(5u32.into());
                return;
            };
            let mut quic_stream = QuicBiStream::new(send, recv);
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut quic_stream, &mut guest_stream) => {}
                () = wait_session_cancelled(&mut cancel_rx) => {}
            }
        }
        GuestControlTarget::KataHvsock { hvsock_path } => {
            let guest_stream = tokio::select! {
                biased;
                _ = send.stopped() => {
                    tracing::debug!(
                        session_id = %session_id,
                        hvsock = %hvsock_path.display(),
                        "Remote peer stopped 0x02 stream while connecting to guest hybrid-vsock"
                    );
                    return;
                }
                () = wait_session_cancelled(&mut cancel_rx) => {
                    tracing::debug!(
                        session_id = %session_id,
                        hvsock = %hvsock_path.display(),
                        "Session cancelled while connecting 0x02 stream to guest hybrid-vsock"
                    );
                    let _ = send.reset(4u32.into());
                    return;
                }
                stream = connect_kata_hvsock_port(&hvsock_path, DEFAULT_CONTROL_VSOCK_PORT) => stream,
            };
            let Some(mut guest_stream) = guest_stream else {
                tracing::warn!(
                    session_id = %session_id,
                    hvsock = %hvsock_path.display(),
                    "Timed out connecting to guest hybrid-vsock control listener for 0x02 stream"
                );
                let _ = send.reset(5u32.into());
                return;
            };
            let mut quic_stream = QuicBiStream::new(send, recv);
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut quic_stream, &mut guest_stream) => {}
                () = wait_session_cancelled(&mut cancel_rx) => {}
            }
        }
        GuestControlTarget::LocalUds(uds_path) => {
            let connect_res = tokio::select! {
                biased;
                _ = send.stopped() => {
                    tracing::debug!(
                        session_id = %session_id,
                        path = %uds_path.display(),
                        "Remote peer stopped 0x02 stream while connecting to guest control UDS"
                    );
                    return;
                }
                () = wait_session_cancelled(&mut cancel_rx) => {
                    tracing::debug!(
                        session_id = %session_id,
                        path = %uds_path.display(),
                        "Session cancelled while connecting 0x02 stream to guest control UDS"
                    );
                    let _ = send.reset(4u32.into());
                    return;
                }
                res = connect_local_uds_bounded(&uds_path, GUEST_CONNECT_RETRY_TIMEOUT) => res,
            };
            let mut guest_stream = match connect_res {
                Ok(Some(stream)) => stream,
                Ok(None) => {
                    tracing::warn!(
                        session_id = %session_id,
                        path = %uds_path.display(),
                        "Timed out connecting to guest control UDS for 0x02 stream"
                    );
                    let _ = send.reset(5u32.into());
                    return;
                }
                Err(err) => {
                    tracing::warn!(
                        session_id = %session_id,
                        path = %uds_path.display(),
                        error = %err,
                        "Failed to connect to guest control UDS for 0x02 stream"
                    );
                    let _ = send.reset(5u32.into());
                    return;
                }
            };
            let mut quic_stream = QuicBiStream::new(send, recv);
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut quic_stream, &mut guest_stream) => {}
                () = wait_session_cancelled(&mut cancel_rx) => {}
            }
        }
    }
}

async fn serve_file_transfer_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    service: Arc<BrokerService>,
) {
    let mut id_buf = [0u8; 16];
    let read_id =
        tokio::time::timeout(STREAM_HEADER_READ_TIMEOUT, recv.read_exact(&mut id_buf)).await;
    match read_id {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "Failed to read session_id on 0x05 file-transfer stream");
            let _ = send.reset(3u32.into());
            return;
        }
        Err(_) => {
            tracing::debug!("Timed out waiting for session_id on 0x05 file-transfer stream");
            let _ = send.reset(3u32.into());
            return;
        }
    }

    let session_id = Uuid::from_bytes(id_buf);
    let (target, mut cancel_rx) =
        match service.lookup_remote_file_transfer_target(session_id).await {
            Ok(found) => found,
            Err(err) => {
                tracing::warn!(
                    session_id = %session_id,
                    error = %err,
                    "Rejected 0x05 file-transfer stream for inactive or unknown session"
                );
                let _ = send.reset(4u32.into());
                return;
            }
        };

    match target {
        GuestControlTarget::KernelVsock { cid } => {
            let guest_stream = tokio::select! {
                biased;
                _ = send.stopped() => return,
                () = wait_session_cancelled(&mut cancel_rx) => {
                    let _ = send.reset(4u32.into());
                    return;
                }
                stream = connect_kernel_vsock_port(
                    cid,
                    DEFAULT_FILE_TRANSFER_VSOCK_PORT,
                    GUEST_CONNECT_RETRY_TIMEOUT,
                ) => stream,
            };
            let Some(mut guest_stream) = guest_stream else {
                tracing::warn!(
                    session_id = %session_id,
                    guest_cid = cid,
                    "Timed out connecting to guest AF_VSOCK file-transfer listener for 0x05 stream"
                );
                let _ = send.reset(5u32.into());
                return;
            };
            let mut quic_stream = QuicBiStream::new(send, recv);
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut quic_stream, &mut guest_stream) => {}
                () = wait_session_cancelled(&mut cancel_rx) => {}
            }
        }
        GuestControlTarget::KataHvsock { hvsock_path } => {
            let guest_stream = tokio::select! {
                biased;
                _ = send.stopped() => return,
                () = wait_session_cancelled(&mut cancel_rx) => {
                    let _ = send.reset(4u32.into());
                    return;
                }
                stream = connect_kata_hvsock_port(&hvsock_path, DEFAULT_FILE_TRANSFER_VSOCK_PORT) => stream,
            };
            let Some(mut guest_stream) = guest_stream else {
                tracing::warn!(
                    session_id = %session_id,
                    hvsock = %hvsock_path.display(),
                    "Timed out connecting to guest hybrid-vsock file-transfer listener for 0x05 stream"
                );
                let _ = send.reset(5u32.into());
                return;
            };
            let mut quic_stream = QuicBiStream::new(send, recv);
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut quic_stream, &mut guest_stream) => {}
                () = wait_session_cancelled(&mut cancel_rx) => {}
            }
        }
        GuestControlTarget::LocalUds(_) => {
            let uds_path = service.file_transfer_uds_path(session_id);
            let connect_res = tokio::select! {
                biased;
                _ = send.stopped() => return,
                () = wait_session_cancelled(&mut cancel_rx) => {
                    let _ = send.reset(4u32.into());
                    return;
                }
                res = connect_local_uds_bounded(&uds_path, GUEST_CONNECT_RETRY_TIMEOUT) => res,
            };
            let mut guest_stream = match connect_res {
                Ok(Some(stream)) => stream,
                Ok(None) | Err(_) => {
                    tracing::warn!(
                        session_id = %session_id,
                        path = %uds_path.display(),
                        "Failed connecting to guest file-transfer UDS for 0x05 stream"
                    );
                    let _ = send.reset(5u32.into());
                    return;
                }
            };
            let mut quic_stream = QuicBiStream::new(send, recv);
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut quic_stream, &mut guest_stream) => {}
                () = wait_session_cancelled(&mut cancel_rx) => {}
            }
        }
    }
}

async fn connect_kernel_vsock_port(
    cid: u32,
    vsock_port: u32,
    total_timeout: Duration,
) -> Option<crate::vsock::VsockStream> {
    let deadline = tokio::time::Instant::now() + total_timeout;
    loop {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return None;
        };
        if remaining.is_zero() {
            return None;
        }
        match tokio::time::timeout(
            remaining,
            crate::vsock::VsockStream::connect(cid, vsock_port),
        )
        .await
        {
            Ok(Ok(s)) => return Some(s),
            Ok(Err(_)) => {}
            Err(_) => return None,
        }
        let Some(sleep_budget) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return None;
        };
        if sleep_budget.is_zero() {
            return None;
        }
        tokio::time::sleep(sleep_budget.min(Duration::from_millis(50))).await;
    }
}

async fn connect_local_uds_bounded(
    uds_path: &Path,
    total_timeout: Duration,
) -> Result<Option<UnixStream>, io::Error> {
    let deadline = tokio::time::Instant::now() + total_timeout;
    loop {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return Ok(None);
        };
        if remaining.is_zero() {
            return Ok(None);
        }
        match tokio::time::timeout(remaining, UnixStream::connect(uds_path)).await {
            Ok(Ok(s)) => return Ok(Some(s)),
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) => {}
            Ok(Err(err)) => return Err(err),
            Err(_) => return Ok(None),
        }
        let Some(sleep_budget) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return Ok(None);
        };
        if sleep_budget.is_zero() {
            return Ok(None);
        }
        tokio::time::sleep(sleep_budget.min(Duration::from_millis(20))).await;
    }
}

/// Connects to a Kata hybrid-vsock UDS (`kata.hvsock` or `ch-vm.sock`) and performs the
/// `CONNECT <port>\n` -> `OK <host_port>\n` handshake within a bounded ~20s wall-clock budget.
pub(crate) async fn connect_kata_hvsock_port(
    hvsock_path: &Path,
    vsock_port: u32,
) -> Option<UnixStream> {
    let deadline = tokio::time::Instant::now() + GUEST_CONNECT_RETRY_TIMEOUT;
    loop {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return None;
        };
        if remaining.is_zero() {
            return None;
        }
        let attempt_timeout = remaining.min(Duration::from_secs(2));
        let attempt_res = tokio::time::timeout(attempt_timeout, async {
            let mut s = UnixStream::connect(hvsock_path).await.ok()?;
            let cmd = format!("CONNECT {vsock_port}\n");
            s.write_all(cmd.as_bytes()).await.ok()?;
            let mut line = Vec::with_capacity(64);
            let mut b = [0u8; 1];
            while line.len() < 128 {
                s.read_exact(&mut b).await.ok()?;
                let [ch] = b;
                if ch == b'\n' {
                    if let Ok(text) = std::str::from_utf8(&line)
                        && text.starts_with("OK ")
                    {
                        return Some(s);
                    }
                    return None;
                }
                line.push(ch);
            }
            None
        })
        .await;
        if let Ok(Some(s)) = attempt_res {
            return Some(s);
        }
        let Some(sleep_budget) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return None;
        };
        if sleep_budget.is_zero() {
            return None;
        }
        tokio::time::sleep(sleep_budget.min(Duration::from_millis(50))).await;
    }
}
