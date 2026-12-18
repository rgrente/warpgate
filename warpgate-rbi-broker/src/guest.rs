use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, BorrowedFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, ExitStatus};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, FdFlag, fcntl};
use nix::sys::signal::{Signal, kill};
use nix::unistd::{Pid, dup2_raw};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy, copy_bidirectional};
use tokio::net::unix::pipe;
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::BrokerError;
use crate::protocol::{read_frame, write_frame};
use crate::vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockListener, VsockStream};

/// Default managed Chromium policy directory on UID-0-only tmpfs.
pub const DEFAULT_POLICY_DIR: &str = "/etc/chromium/policies/managed";

/// Managed policy filename written inside the Chromium managed policies directory.
pub const MANAGED_POLICY_FILENAME: &str = "rbi.json";

/// Default custom CA certificate copy path on UID-0-only tmpfs.
///
/// Chromium consumes custom CAs directly via the `CACertificates` enterprise policy in
/// `/etc/chromium/policies/managed/rbi.json`, leaving `/etc/ssl/certs` untouched on the
/// read-only rootfs so system root CAs remain intact.
pub const DEFAULT_CA_CERT_PATH: &str = "/run/warpgate-rbi-guest/ca/warpgate-rbi-ca.pem";

/// Default loopback HTTP/CONNECT proxy listen address inside the Kata guest.
pub const DEFAULT_GUEST_PROXY_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3128);

/// Default maximum concurrent connections forwarded by [`LoopbackProxyForwarder`].
pub const DEFAULT_LOOPBACK_PROXY_MAX_CONNS: usize = 128;

/// Default non-privileged UID/GID that Chromium drops privileges to.
pub const DEFAULT_CHROMIUM_UID: u32 = 1000;
pub const DEFAULT_CHROMIUM_GID: u32 = 1000;

/// Directory permission mode on UID-0-only tmpfs (`rwxr-xr-x`, writable only by UID 0).
pub const TMPFS_DIR_MODE: u32 = 0o755;

/// File permission mode on UID-0-only tmpfs (`rw-r--r--`, readable by UID 1000, writable only by UID 0).
pub const TMPFS_FILE_MODE: u32 = 0o644;

/// File descriptor Chromium `--remote-debugging-pipe` reads inbound CDP commands from.
pub const CHROMIUM_CDP_READ_FD: RawFd = 3;

/// File descriptor Chromium `--remote-debugging-pipe` writes outbound CDP events/responses to.
pub const CHROMIUM_CDP_WRITE_FD: RawFd = 4;

/// Default drain window for flushing trailing FD 4 bytes after host EOF on the control stream.
pub const DEFAULT_CDP_BRIDGE_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// Clipboard policy mode mirrored from `TargetRemoteBrowserOptions::transfer_policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestClipboardMode {
    #[default]
    Disabled,
    CopyOnly,
    PasteOnly,
    Bidirectional,
}

/// Transfer policy delivered to the guest supervisor during the single-shot handshake.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuestTransferPolicy {
    pub clipboard: GuestClipboardMode,
    pub upload: bool,
    pub download: bool,
    pub print: bool,
}

/// Per-session configuration received once over the guest control-plane channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestSessionConfig {
    pub session_id: Uuid,
    pub target_url: String,
    #[serde(default)]
    pub transfer_policy: GuestTransferPolicy,
    #[serde(default)]
    pub custom_ca_pem: Option<String>,
    #[serde(default)]
    pub viewport_width: Option<u16>,
    #[serde(default)]
    pub viewport_height: Option<u16>,
}

/// Acknowledgement returned to the host after writing policy and trust store files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestHandshakeAck {
    pub session_id: Uuid,
    pub policy_path: PathBuf,
    pub ca_cert_path: Option<PathBuf>,
}

/// Filesystem paths where the guest supervisor writes managed Chromium policy and trust store
/// files (UID-0-only tmpfs in production, tempdir in tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFsPaths {
    pub policy_dir: PathBuf,
    pub ca_cert_path: PathBuf,
}

impl Default for GuestFsPaths {
    fn default() -> Self {
        Self {
            policy_dir: PathBuf::from(DEFAULT_POLICY_DIR),
            ca_cert_path: PathBuf::from(DEFAULT_CA_CERT_PATH),
        }
    }
}

impl GuestFsPaths {
    /// Returns the full path to the managed Chromium policy file (`rbi.json`).
    pub fn policy_file_path(&self) -> PathBuf {
        self.policy_dir.join(MANAGED_POLICY_FILENAME)
    }
}

/// Validates a target URL before persisting policy or launching Chromium.
pub fn validate_target_url(target_url: &str) -> Result<(), BrokerError> {
    let trimmed = target_url.trim();
    if trimmed.is_empty() || trimmed != target_url {
        return Err(BrokerError::GuestConfig(
            "target_url must not be empty or have leading/trailing whitespace".to_owned(),
        ));
    }
    if target_url.chars().any(char::is_control) {
        return Err(BrokerError::GuestConfig(
            "target_url must not contain control characters".to_owned(),
        ));
    }
    let rest = target_url
        .strip_prefix("https://")
        .or_else(|| target_url.strip_prefix("http://"))
        .ok_or_else(|| {
            BrokerError::GuestConfig("target_url must use http:// or https:// scheme".to_owned())
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return Err(BrokerError::GuestConfig(
            "target_url must contain a non-empty host".to_owned(),
        ));
    }
    Ok(())
}

const PEM_BEGIN_CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END_CERTIFICATE: &str = "-----END CERTIFICATE-----";

/// Parses and validates one or more PEM-encoded X.509 certificates, ensuring every
/// `BEGIN CERTIFICATE` precedes its matching `END CERTIFICATE` with a non-empty base64 body.
fn parse_pem_certificates(pem: &str) -> Result<Vec<String>, BrokerError> {
    let mut certs = Vec::new();
    let mut rest = pem;

    loop {
        let trimmed = rest.trim();
        if trimmed.is_empty() {
            break;
        }
        let Some(begin_idx) = trimmed.find(PEM_BEGIN_CERTIFICATE) else {
            return Err(BrokerError::GuestConfig(
                "custom_ca_pem must contain only PEM-encoded X.509 certificate blocks".to_owned(),
            ));
        };
        if begin_idx != 0 {
            return Err(BrokerError::GuestConfig(
                "custom_ca_pem contains unexpected data before BEGIN CERTIFICATE".to_owned(),
            ));
        }

        let after_begin = &trimmed[PEM_BEGIN_CERTIFICATE.len()..];
        let Some(end_rel_idx) = after_begin.find(PEM_END_CERTIFICATE) else {
            return Err(BrokerError::GuestConfig(
                "custom_ca_pem has BEGIN CERTIFICATE without matching END CERTIFICATE".to_owned(),
            ));
        };

        let body = &after_begin[..end_rel_idx];
        if body.contains(PEM_BEGIN_CERTIFICATE) {
            return Err(BrokerError::GuestConfig(
                "custom_ca_pem has nested BEGIN CERTIFICATE before END CERTIFICATE".to_owned(),
            ));
        }
        let body_non_ws: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        if body_non_ws.is_empty()
            || !body_non_ws
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            return Err(BrokerError::GuestConfig(
                "custom_ca_pem certificate body must be non-empty base64".to_owned(),
            ));
        }

        let block_end = PEM_BEGIN_CERTIFICATE.len() + end_rel_idx + PEM_END_CERTIFICATE.len();
        certs.push(trimmed[..block_end].to_owned());
        rest = &trimmed[block_end..];
    }

    if certs.is_empty() {
        return Err(BrokerError::GuestConfig(
            "custom_ca_pem must contain at least one PEM-encoded X.509 certificate".to_owned(),
        ));
    }

    Ok(certs)
}

/// Validates an optional custom CA PEM bundle before installing into Chromium policy / tmpfs.
pub fn validate_custom_ca_pem(pem: &str) -> Result<(), BrokerError> {
    let _ = parse_pem_certificates(pem)?;
    Ok(())
}

/// Builds the Chromium Enterprise managed policy JSON written to
/// `/etc/chromium/policies/managed/rbi.json`.
pub fn build_chromium_managed_policy(
    config: &GuestSessionConfig,
    proxy_addr: SocketAddr,
) -> serde_json::Value {
    let download_restrictions: u8 = if config.transfer_policy.download {
        0
    } else {
        3 // Block all downloads
    };

    let clipboard_setting: u8 = match config.transfer_policy.clipboard {
        GuestClipboardMode::Disabled => 2, // Block clipboard access
        GuestClipboardMode::CopyOnly
        | GuestClipboardMode::PasteOnly
        | GuestClipboardMode::Bidirectional => 1,
    };

    let mut policy = json!({
        "AllowFileSelectionDialogs": config.transfer_policy.upload,
        "AutofillAddressEnabled": false,
        "AutofillCreditCardEnabled": false,
        "BrowserSignin": 0,
        "DefaultClipboardSetting": clipboard_setting,
        // Chromium 143 blocks Target.attachToTarget (-32000 "Not allowed") even over
        // --remote-debugging-pipe when DeveloperToolsAvailability is 2 (disallowed).
        "DeveloperToolsAvailability": 1,
        "DnsOverHttpsMode": "off",
        "DownloadRestrictions": download_restrictions,
        // Chromium 135+/156 emits TLS 1.3 ECH GREASE (extension 0xfe0d) even when
        // `--disable-features=EncryptedClientHello` is passed. Disabling the managed
        // enterprise policy suppresses both real ECH and ECH GREASE so the host egress
        // proxy can retain strict fail-closed rejection of all 0xfe0d extensions.
        "EncryptedClientHelloEnabled": false,
        "ExtensionInstallBlocklist": ["*"],
        "FileSystemReadBlockedForUrls": ["*"],
        "FileSystemWriteBlockedForUrls": ["*"],
        "IncognitoModeAvailability": 1,
        "PasswordManagerEnabled": false,
        "PrintingEnabled": config.transfer_policy.print,
        "ProxyBypassList": "<-loopback>",
        "ProxyMode": "fixed_servers",
        "ProxyServer": format!("http://{proxy_addr}"),
        "SyncDisabled": true,
        "URLBlocklist": [
            "file://*",
            "chrome://*",
            "chrome-extension://*",
            "devtools://*",
            "mailto:*",
            "tel:*"
        ],
        "WebRtcIPHandlingPolicy": "disable_non_proxied_udp"
    });

    if let Some(ca_pem) = &config.custom_ca_pem {
        let certs = parse_pem_certificates(ca_pem)
            .unwrap_or_else(|_| vec![ca_pem.trim().to_owned()]);
        if let Some(obj) = policy.as_object_mut() {
            obj.insert("CACertificates".to_owned(), json!(certs));
        }
    }

    policy
}

/// Writes the managed Chromium policy file and optional custom CA certificate onto UID-0-only
/// tmpfs with `0755` directory mode and `0644` file mode.
pub fn apply_guest_session_files(
    config: &GuestSessionConfig,
    paths: &GuestFsPaths,
    proxy_addr: SocketAddr,
) -> Result<GuestHandshakeAck, BrokerError> {
    validate_target_url(&config.target_url)?;
    validate_loopback_proxy_addr(proxy_addr)?;

    if config.viewport_width == Some(0) || config.viewport_height == Some(0) {
        return Err(BrokerError::GuestConfig(
            "viewport dimensions must be non-zero".to_owned(),
        ));
    }

    if let Some(ca_pem) = &config.custom_ca_pem {
        validate_custom_ca_pem(ca_pem)?;
    }

    ensure_dir_mode(&paths.policy_dir, TMPFS_DIR_MODE)?;
    let policy_path = paths.policy_file_path();
    let policy_json = build_chromium_managed_policy(config, proxy_addr);
    let rendered = serde_json::to_vec_pretty(&policy_json)?;
    write_file_mode(&policy_path, &rendered, TMPFS_FILE_MODE)?;

    let installed_ca_path = if let Some(ca_pem) = &config.custom_ca_pem {
        if let Some(parent) = paths.ca_cert_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_dir_mode(parent, TMPFS_DIR_MODE)?;
        }
        write_file_mode(&paths.ca_cert_path, ca_pem.as_bytes(), TMPFS_FILE_MODE)?;
        Some(paths.ca_cert_path.clone())
    } else {
        None
    };

    Ok(GuestHandshakeAck {
        session_id: config.session_id,
        policy_path,
        ca_cert_path: installed_ca_path,
    })
}

/// Performs the single-shot control-plane handshake on an already-connected stream:
/// reads ONE `GuestSessionConfig`, applies policy/CA files, sends `GuestHandshakeAck`, and returns.
pub async fn handle_single_shot_handshake_stream<S>(
    stream: &mut S,
    paths: &GuestFsPaths,
    proxy_addr: SocketAddr,
) -> Result<(GuestSessionConfig, GuestHandshakeAck), BrokerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let config: GuestSessionConfig = read_frame(stream)
        .await?
        .ok_or_else(|| BrokerError::Protocol("control stream closed before handshake".to_owned()))?;

    let ack = apply_guest_session_files(&config, paths, proxy_addr)?;
    write_frame(stream, &ack).await?;
    Ok((config, ack))
}

/// Accepts EXACTLY ONE control-plane handshake over a Unix domain socket (representing the
/// host-to-guest vsock control channel), writes policy/trust files, sends `GuestHandshakeAck`,
/// closes the listener and unlinks the control socket so no second handshake can ever occur,
/// and returns the accepted `UnixStream` still open so the supervisor can bridge it directly to
/// Chromium's `--remote-debugging-pipe` FDs 3 and 4.
pub async fn accept_single_shot_handshake_uds_with_stream(
    control_socket_path: &Path,
    paths: &GuestFsPaths,
    proxy_addr: SocketAddr,
) -> Result<(GuestSessionConfig, GuestHandshakeAck, UnixStream), BrokerError> {
    if let Some(parent) = control_socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(control_socket_path);

    let listener = UnixListener::bind(control_socket_path)?;
    let result = async {
        let (mut stream, _addr) = listener.accept().await?;
        let (config, ack) = handle_single_shot_handshake_stream(&mut stream, paths, proxy_addr).await?;
        Ok((config, ack, stream))
    }
    .await;

    // Close listener and remove socket unconditionally so the control plane is strictly one-shot.
    drop(listener);
    let _ = fs::remove_file(control_socket_path);
    result
}

/// Accepts EXACTLY ONE control-plane handshake over a Unix domain socket (representing the
/// host-to-guest vsock control channel), writes policy/trust files, acknowledges, and immediately
/// closes and removes the control socket so no second handshake can ever occur.
pub async fn accept_single_shot_handshake_uds(
    control_socket_path: &Path,
    paths: &GuestFsPaths,
    proxy_addr: SocketAddr,
) -> Result<(GuestSessionConfig, GuestHandshakeAck), BrokerError> {
    let (config, ack, stream) =
        accept_single_shot_handshake_uds_with_stream(control_socket_path, paths, proxy_addr)
            .await?;
    drop(stream);
    Ok((config, ack))
}

/// Accepts EXACTLY ONE control-plane handshake over `AF_VSOCK` (`VMADDR_CID_ANY`, `port`),
/// rejecting any peer whose CID is not `VMADDR_CID_HOST` (`2`), writes policy/trust files,
/// sends `GuestHandshakeAck`, closes the listener so no second handshake can ever occur, and
/// returns the accepted `VsockStream` still open for the `--remote-debugging-pipe` bridge.
pub async fn accept_single_shot_handshake_vsock_with_stream(
    port: u32,
    paths: &GuestFsPaths,
    proxy_addr: SocketAddr,
) -> Result<(GuestSessionConfig, GuestHandshakeAck, VsockStream), BrokerError> {
    let listener = VsockListener::bind(VMADDR_CID_ANY, port)?;
    let mut stream = accept_host_vsock_connection(|| listener.accept()).await?;
    let (config, ack) = handle_single_shot_handshake_stream(&mut stream, paths, proxy_addr).await?;
    drop(listener);
    Ok((config, ack, stream))
}

async fn accept_host_vsock_connection<S, F, Fut>(mut accept_fn: F) -> Result<S, BrokerError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::io::Result<(S, u32)>>,
{
    loop {
        let (stream, peer_cid) = accept_fn().await?;
        if peer_cid != VMADDR_CID_HOST {
            tracing::warn!(
                peer_cid,
                expected_cid = VMADDR_CID_HOST,
                "Rejecting non-host AF_VSOCK control connection"
            );
            drop(stream);
            continue;
        }
        return Ok(stream);
    }
}

/// Validates that `addr` is exclusively IPv4 loopback (`127.0.0.1`).
pub fn validate_loopback_proxy_addr(addr: SocketAddr) -> Result<(), BrokerError> {
    if addr.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
        return Err(BrokerError::GuestConfig(format!(
            "guest proxy must bind exclusively to 127.0.0.1, refusing {addr}"
        )));
    }
    Ok(())
}

/// Boxed bidirectional async byte stream used by `EgressDialer`.
pub trait AsyncByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncByteStream for T {}

/// Abstraction for opening a host egress stream (vsock or UDS in production, TCP/duplex in tests).
#[async_trait]
pub trait EgressDialer: Send + Sync {
    async fn connect(&self) -> Result<Box<dyn AsyncByteStream>, BrokerError>;
}

/// `EgressDialer` implementation connecting to a host egress Unix domain socket / vsock proxy path.
#[derive(Debug, Clone)]
pub struct UdsEgressDialer {
    path: PathBuf,
}

impl UdsEgressDialer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

#[async_trait]
impl EgressDialer for UdsEgressDialer {
    async fn connect(&self) -> Result<Box<dyn AsyncByteStream>, BrokerError> {
        let stream = UnixStream::connect(&self.path).await?;
        Ok(Box::new(stream))
    }
}

/// `EgressDialer` implementation connecting to the host over `AF_VSOCK` (`VMADDR_CID_HOST`).
#[derive(Debug, Clone, Copy)]
pub struct VsockEgressDialer {
    cid: u32,
    port: u32,
}

impl VsockEgressDialer {
    pub const fn new(port: u32) -> Self {
        Self {
            cid: VMADDR_CID_HOST,
            port,
        }
    }
}

#[async_trait]
impl EgressDialer for VsockEgressDialer {
    async fn connect(&self) -> Result<Box<dyn AsyncByteStream>, BrokerError> {
        let stream = VsockStream::connect(self.cid, self.port).await?;
        Ok(Box::new(stream))
    }
}

/// `EgressDialer` implementation connecting to a TCP endpoint (useful for testing/forwarding).
#[derive(Debug, Clone, Copy)]
pub struct TcpEgressDialer {
    addr: SocketAddr,
}

impl TcpEgressDialer {
    pub const fn new(addr: SocketAddr) -> Self {
        Self { addr }
    }
}

#[async_trait]
impl EgressDialer for TcpEgressDialer {
    async fn connect(&self) -> Result<Box<dyn AsyncByteStream>, BrokerError> {
        let stream = TcpStream::connect(self.addr).await?;
        Ok(Box::new(stream))
    }
}

/// Handle to a running guest loopback HTTP/CONNECT proxy forwarder.
pub struct LoopbackProxyHandle {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl LoopbackProxyHandle {
    /// Returns the actual bound loopback socket address (guaranteed `127.0.0.1:<port>`).
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Shuts down the loopback proxy listener.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// Loopback TCP proxy listener bound exclusively to `127.0.0.1:<port>` (default `3128`)
/// that forwards every accepted Chromium HTTP/CONNECT stream to the host egress dialer with
/// bounded concurrency.
pub struct LoopbackProxyForwarder {
    bind_addr: SocketAddr,
    dialer: Arc<dyn EgressDialer>,
    max_concurrent_connections: usize,
}

impl LoopbackProxyForwarder {
    /// Creates a forwarder that refuses any non-`127.0.0.1` bind address.
    pub fn new(
        bind_addr: SocketAddr,
        dialer: Arc<dyn EgressDialer>,
    ) -> Result<Self, BrokerError> {
        validate_loopback_proxy_addr(bind_addr)?;
        Ok(Self {
            bind_addr,
            dialer,
            max_concurrent_connections: DEFAULT_LOOPBACK_PROXY_MAX_CONNS,
        })
    }

    /// Configures the maximum number of concurrent forwarded connections (values < 1 clamp to 1).
    #[must_use]
    pub fn with_max_concurrent_connections(mut self, max: usize) -> Self {
        self.max_concurrent_connections = max.max(1);
        self
    }

    /// Binds `127.0.0.1:<port>` and starts forwarding connections in the background.
    pub async fn start(self) -> Result<LoopbackProxyHandle, BrokerError> {
        validate_loopback_proxy_addr(self.bind_addr)?;
        let listener = TcpListener::bind(self.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        validate_loopback_proxy_addr(local_addr)?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let dialer = self.dialer;
        let max_conns = self.max_concurrent_connections;
        let semaphore = Arc::new(tokio::sync::Semaphore::new(max_conns));

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((mut inbound, _peer)) => {
                                let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                                    tracing::warn!(
                                        max_conns,
                                        "Guest loopback proxy concurrency limit reached; dropping connection"
                                    );
                                    drop(inbound);
                                    continue;
                                };
                                let dialer = Arc::clone(&dialer);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    match dialer.connect().await {
                                        Ok(mut upstream) => {
                                            if let Err(err) = copy_bidirectional(&mut inbound, &mut upstream).await {
                                                tracing::debug!(error = %err, "Guest loopback proxy stream ended with error");
                                            }
                                        }
                                        Err(err) => {
                                            tracing::warn!(error = %err, "Guest loopback proxy failed to connect to host egress");
                                        }
                                    }
                                });
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "Guest loopback proxy accept error");
                            }
                        }
                    }
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(LoopbackProxyHandle {
            local_addr,
            shutdown_tx,
            task,
        })
    }
}

/// Configuration for launching Chromium under the guest supervisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChromiumLaunchConfig {
    pub chromium_binary: PathBuf,
    pub user_data_dir: PathBuf,
    pub target_url: String,
    pub proxy_addr: SocketAddr,
    pub uid: u32,
    pub gid: u32,
    pub viewport_width: u16,
    pub viewport_height: u16,
}

impl ChromiumLaunchConfig {
    /// Creates a hardened default launch configuration targeting `target_url`.
    pub fn hardened(target_url: impl Into<String>) -> Self {
        Self {
            chromium_binary: PathBuf::from("/usr/bin/chromium"),
            user_data_dir: PathBuf::from("/tmp/chromium-profile"),
            target_url: target_url.into(),
            proxy_addr: DEFAULT_GUEST_PROXY_ADDR,
            uid: DEFAULT_CHROMIUM_UID,
            gid: DEFAULT_CHROMIUM_GID,
            viewport_width: 1920,
            viewport_height: 1080,
        }
    }
}

/// Validated, immutable launch specification for the isolated Chromium process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChromiumLaunchSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub uid: u32,
    pub gid: u32,
    /// Child `HOME` directory (set to the ephemeral writable `user_data_dir` on `/tmp` tmpfs
    /// so Chromium never inherits `/root` and never writes to the `--read-only` rootfs).
    pub home_dir: PathBuf,
}

impl ChromiumLaunchSpec {
    /// Converts this validated specification into a `std::process::Command` configured to
    /// drop privileges to `self.uid` / `self.gid`, clear all supplementary groups
    /// (`groups(&[])`), and set `HOME` to `self.home_dir` before `exec`.
    pub fn to_std_command(&self) -> StdCommand {
        let mut cmd = StdCommand::new(&self.program);
        cmd.args(&self.args);
        cmd.uid(self.uid);
        cmd.gid(self.gid);
        cmd.groups(&[]);
        cmd.env("HOME", &self.home_dir);
        cmd
    }

    /// Spawns Chromium with its `--remote-debugging-pipe` FDs 3 (read) and 4 (write) wired to
    /// async Tokio pipes owned by the guest supervisor, and installs a seccomp-BPF filter
    /// denying `socket(AF_VSOCK, ...)`, `io_uring_*`, `ptrace`, and `process_vm_*` on the child.
    pub fn spawn_with_cdp_pipe(&self) -> Result<SpawnedCdpChild, BrokerError> {
        spawn_command_with_cdp_pipe_inner(self.to_std_command(), true)
    }
}

/// Spawned child process paired with the parent ends of Chromium's `--remote-debugging-pipe`
/// (FD 3 inbound to Chromium, FD 4 outbound from Chromium).
pub struct SpawnedCdpChild {
    pub child: tokio::process::Child,
    pub to_chromium: pipe::Sender,
    pub from_chromium: pipe::Receiver,
}

/// Reason why [`bridge_stream_to_cdp_pipe`] exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdpBridgeOutcome {
    /// Chromium closed its outbound CDP pipe (FD 4) or exited.
    ChildPipeClosed,
    /// Host control stream closed (EOF or I/O reset).
    ControlStreamClosed,
}

/// Spawns `cmd` with two newly created OS pipes inherited by the child strictly on FD 3
/// (child read end, receiving host CDP commands) and FD 4 (child write end, emitting Chromium CDP
/// responses/events).
///
/// The parent's ends are immediately wrapped in non-blocking Tokio Unix pipes via safe
/// `OwnedFd` conversions, and the child's ends are closed in the parent immediately after spawn.
pub fn spawn_command_with_cdp_pipe(cmd: StdCommand) -> Result<SpawnedCdpChild, BrokerError> {
    spawn_command_with_cdp_pipe_inner(cmd, false)
}

fn spawn_command_with_cdp_pipe_inner(
    mut cmd: StdCommand,
    apply_chromium_seccomp: bool,
) -> Result<SpawnedCdpChild, BrokerError> {
    let (to_child_rx, to_child_tx) = std::io::pipe()?;
    let (from_child_rx, from_child_tx) = std::io::pipe()?;

    let to_child_rx: OwnedFd = to_child_rx.into();
    let to_child_tx: OwnedFd = to_child_tx.into();
    let from_child_rx: OwnedFd = from_child_rx.into();
    let from_child_tx: OwnedFd = from_child_tx.into();

    let raw_child_read: RawFd = to_child_rx.as_raw_fd();
    let raw_child_write: RawFd = from_child_tx.as_raw_fd();

    // Wire `raw_child_read` -> FD 3 and `raw_child_write` -> FD 4 in the forked child before exec,
    // and optionally install the Chromium seccomp-BPF filter denying AF_VSOCK.
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(move || {
            wire_child_cdp_fds(raw_child_read, raw_child_write)?;
            if apply_chromium_seccomp {
                install_chromium_seccomp_filter()?;
            }
            Ok(())
        });
    }

    let child = tokio::process::Command::from(cmd).spawn()?;

    // Close the child ends in the parent immediately so child exit delivers clean EOF on FD 4 and
    // parent drop delivers clean EOF on FD 3.
    drop(to_child_rx);
    drop(from_child_tx);

    let to_chromium = pipe::Sender::from_owned_fd(to_child_tx)?;
    let from_chromium = pipe::Receiver::from_owned_fd(from_child_rx)?;

    Ok(SpawnedCdpChild {
        child,
        to_chromium,
        from_chromium,
    })
}

/// Async-signal-safe helper run inside `CommandExt::pre_exec` to bind `src_read` to FD 3 and
/// `src_write` to FD 4 (clearing `FD_CLOEXEC` on FDs 3 & 4 while keeping all temporary/source FDs
/// `FD_CLOEXEC` so only FDs 3 and 4 survive `exec`).
#[allow(unsafe_code)]
fn wire_child_cdp_fds(mut src_read: RawFd, mut src_write: RawFd) -> std::io::Result<()> {
    const SAFE_TEMP_FD_MIN: RawFd = 5;

    let errno_to_io = |err: Errno| std::io::Error::from_raw_os_error(err as i32);

    // Avoid clobbering either source FD if they happen to sit on target slots 3 or 4.
    if src_write == CHROMIUM_CDP_READ_FD {
        // SAFETY: `src_write` is a live inherited pipe FD owned by the parent until after spawn.
        let borrowed = unsafe { BorrowedFd::borrow_raw(src_write) };
        src_write = fcntl(borrowed, FcntlArg::F_DUPFD_CLOEXEC(SAFE_TEMP_FD_MIN))
            .map_err(errno_to_io)?;
    }
    if src_read == CHROMIUM_CDP_WRITE_FD {
        // SAFETY: `src_read` is a live inherited pipe FD owned by the parent until after spawn.
        let borrowed = unsafe { BorrowedFd::borrow_raw(src_read) };
        src_read = fcntl(borrowed, FcntlArg::F_DUPFD_CLOEXEC(SAFE_TEMP_FD_MIN))
            .map_err(errno_to_io)?;
    }

    install_inherited_fd(src_read, CHROMIUM_CDP_READ_FD)?;
    install_inherited_fd(src_write, CHROMIUM_CDP_WRITE_FD)?;
    Ok(())
}

#[allow(unsafe_code)]
fn install_inherited_fd(src: RawFd, dst: RawFd) -> std::io::Result<()> {
    let errno_to_io = |err: Errno| std::io::Error::from_raw_os_error(err as i32);
    // SAFETY: `src` is an open pipe FD in the child process after `fork`.
    let borrowed = unsafe { BorrowedFd::borrow_raw(src) };
    if src == dst {
        fcntl(borrowed, FcntlArg::F_SETFD(FdFlag::empty())).map_err(errno_to_io)?;
        return Ok(());
    }
    loop {
        // SAFETY: `dst` is target FD 3 or 4 inside the forked child before `execve`; we convert
        // the returned `OwnedFd` back into a raw FD so it is NOT closed on drop before `exec`.
        match unsafe { dup2_raw(borrowed, dst) } {
            Ok(owned) => {
                let _ = owned.into_raw_fd();
                return Ok(());
            }
            Err(Errno::EINTR) => continue,
            Err(err) => return Err(errno_to_io(err)),
        }
    }
}

/// Number of classic BPF instructions in [`build_chromium_seccomp_bpf`].
#[cfg(target_arch = "x86_64")]
pub const CHROMIUM_SECCOMP_BPF_LEN: usize = 17;
/// Number of classic BPF instructions in [`build_chromium_seccomp_bpf`].
#[cfg(not(target_arch = "x86_64"))]
pub const CHROMIUM_SECCOMP_BPF_LEN: usize = 16;

/// Builds a classic BPF filter (`[libc::sock_filter; CHROMIUM_SECCOMP_BPF_LEN]`, stack-allocated
/// for async-signal-safe `pre_exec`) for Chromium's child process that denies `socket(AF_VSOCK, ...)`,
/// `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `ptrace`, `process_vm_readv`,
/// `process_vm_writev`, and (on `x86_64`) x32 ABI syscalls (`nr >= 0x4000_0000`) with
/// `SECCOMP_RET_ERRNO | EPERM`.
pub fn build_chromium_seccomp_bpf() -> [libc::sock_filter; CHROMIUM_SECCOMP_BPF_LEN] {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    #[cfg(target_arch = "x86_64")]
    const BPF_JGE: u16 = 0x30;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    #[cfg(target_arch = "x86_64")]
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;

    let insn = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };

    let sys_socket = libc::SYS_socket as u32;
    let sys_ptrace = libc::SYS_ptrace as u32;
    let sys_process_vm_readv = libc::SYS_process_vm_readv as u32;
    let sys_process_vm_writev = libc::SYS_process_vm_writev as u32;
    let sys_io_uring_setup = libc::SYS_io_uring_setup as u32;
    let sys_io_uring_enter = libc::SYS_io_uring_enter as u32;
    let sys_io_uring_register = libc::SYS_io_uring_register as u32;
    let af_vsock = libc::AF_VSOCK as u32;

    #[cfg(target_arch = "x86_64")]
    {
        [
            // 0: load seccomp_data.arch (offset 4)
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),
            // 1: verify expected arch; if match -> 3 (+1), else -> 2 (+0)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH),
            // 2: deny mismatched arch
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO_EPERM),
            // 3: load seccomp_data.nr (offset 0)
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
            // 4: reject x32 ABI syscalls (nr >= 0x4000_0000) -> 15 (4 + 1 + 10 = 15)
            insn(BPF_JMP | BPF_JGE | BPF_K, 10, 0, X32_SYSCALL_BIT),
            // 5: if nr == SYS_socket -> 13 (5 + 1 + 7 = 13)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 7, 0, sys_socket),
            // 6: if nr == SYS_ptrace -> 15 (6 + 1 + 8 = 15)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 8, 0, sys_ptrace),
            // 7: if nr == SYS_process_vm_readv -> 15 (7 + 1 + 7 = 15)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 7, 0, sys_process_vm_readv),
            // 8: if nr == SYS_process_vm_writev -> 15 (8 + 1 + 6 = 15)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 6, 0, sys_process_vm_writev),
            // 9: if nr == SYS_io_uring_setup -> 15 (9 + 1 + 5 = 15)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 5, 0, sys_io_uring_setup),
            // 10: if nr == SYS_io_uring_enter -> 15 (10 + 1 + 4 = 15)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 4, 0, sys_io_uring_enter),
            // 11: if nr == SYS_io_uring_register -> 15 (11 + 1 + 3 = 15)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 3, 0, sys_io_uring_register),
            // 12: allow all other syscalls
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
            // 13: socket() check — load args[0] low 32 bits (offset 16 = domain)
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16),
            // 14: if domain == AF_VSOCK -> 15 (+0), else -> 16 (+1)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, af_vsock),
            // 15: deny
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO_EPERM),
            // 16: allow
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        ]
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        [
            // 0: load seccomp_data.arch (offset 4)
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),
            // 1: verify expected arch; if match -> 3 (+1), else -> 2 (+0)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH),
            // 2: deny mismatched arch
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO_EPERM),
            // 3: load seccomp_data.nr (offset 0)
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
            // 4: if nr == SYS_socket -> 12 (4 + 1 + 7 = 12)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 7, 0, sys_socket),
            // 5: if nr == SYS_ptrace -> 14 (5 + 1 + 8 = 14)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 8, 0, sys_ptrace),
            // 6: if nr == SYS_process_vm_readv -> 14 (6 + 1 + 7 = 14)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 7, 0, sys_process_vm_readv),
            // 7: if nr == SYS_process_vm_writev -> 14 (7 + 1 + 6 = 14)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 6, 0, sys_process_vm_writev),
            // 8: if nr == SYS_io_uring_setup -> 14 (8 + 1 + 5 = 14)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 5, 0, sys_io_uring_setup),
            // 9: if nr == SYS_io_uring_enter -> 14 (9 + 1 + 4 = 14)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 4, 0, sys_io_uring_enter),
            // 10: if nr == SYS_io_uring_register -> 14 (10 + 1 + 3 = 14)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 3, 0, sys_io_uring_register),
            // 11: allow all other syscalls
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
            // 12: socket() check — load args[0] low 32 bits (offset 16 = domain)
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16),
            // 13: if domain == AF_VSOCK -> 14 (+0), else -> 15 (+1)
            insn(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, af_vsock),
            // 14: deny
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO_EPERM),
            // 15: allow
            insn(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        ]
    }
}

#[allow(unsafe_code)]
pub fn install_chromium_seccomp_filter() -> std::io::Result<()> {
    let mut filter = build_chromium_seccomp_bpf();
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const prog,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Bridges an open host control/vsock stream bidirectionally to Chromium's `--remote-debugging-pipe`
/// FDs 3 (`to_chromium`) and 4 (`from_chromium`).
pub async fn bridge_stream_to_cdp_pipe<S>(
    stream: S,
    to_chromium: pipe::Sender,
    from_chromium: pipe::Receiver,
) -> Result<CdpBridgeOutcome, BrokerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    bridge_stream_to_cdp_pipe_with_drain_timeout(
        stream,
        to_chromium,
        from_chromium,
        DEFAULT_CDP_BRIDGE_DRAIN_TIMEOUT,
    )
    .await
}

/// Same as [`bridge_stream_to_cdp_pipe`], with an explicit drain timeout after host-to-child EOF
/// to flush any trailing bytes emitted by Chromium on FD 4.
pub async fn bridge_stream_to_cdp_pipe_with_drain_timeout<S>(
    stream: S,
    mut to_chromium: pipe::Sender,
    mut from_chromium: pipe::Receiver,
    drain_timeout: Duration,
) -> Result<CdpBridgeOutcome, BrokerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut stream_read, mut stream_write) = tokio::io::split(stream);

    let mut host_to_child = std::pin::pin!(async {
        let res = copy(&mut stream_read, &mut to_chromium).await;
        drop(to_chromium);
        res
    });

    let mut child_to_host = std::pin::pin!(async {
        let res = copy(&mut from_chromium, &mut stream_write).await;
        let _ = stream_write.shutdown().await;
        res
    });

    tokio::select! {
        res = &mut child_to_host => {
            match res {
                Ok(_) => Ok(CdpBridgeOutcome::ChildPipeClosed),
                Err(err) if is_benign_close(&err) => Ok(CdpBridgeOutcome::ControlStreamClosed),
                Err(err) => Err(BrokerError::Io(err)),
            }
        }
        res = &mut host_to_child => {
            let outcome = match res {
                Ok(_) => CdpBridgeOutcome::ControlStreamClosed,
                Err(err) if err.kind() == ErrorKind::BrokenPipe => CdpBridgeOutcome::ChildPipeClosed,
                Err(err) if is_benign_close(&err) => CdpBridgeOutcome::ControlStreamClosed,
                Err(err) => return Err(BrokerError::Io(err)),
            };
            // Allow Chromium to emit any final response on FD 4 after seeing EOF on FD 3.
            let _ = tokio::time::timeout(drain_timeout, &mut child_to_host).await;
            Ok(outcome)
        }
    }
}

fn is_benign_close(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::UnexpectedEof
    )
}

/// Sends `SIGTERM` to a running child process, waits up to `grace` for clean exit, and falls back
/// to `SIGKILL` + reaping so no zombie Chromium processes remain.
pub async fn terminate_child_gracefully(
    child: &mut tokio::process::Child,
    grace: Duration,
) -> std::io::Result<ExitStatus> {
    if let Some(status) = child.try_wait()? {
        return Ok(status);
    }

    if let Some(raw_pid) = child.id()
        && let Ok(pid) = i32::try_from(raw_pid)
    {
        let _ = kill(Pid::from_raw(pid), Signal::SIGTERM);
    }

    match tokio::time::timeout(grace, child.wait()).await {
        Ok(res) => res,
        Err(_) => {
            let _ = child.kill().await;
            child.wait().await
        }
    }
}

/// Builds a hardened `ChromiumLaunchSpec` enforcing:
/// - Non-root UID/GID privilege drop (defaults to UID 1000 / GID 1000)
/// - `--remote-debugging-pipe` (inherited FDs, zero loopback CDP listeners)
/// - `--proxy-server=http://127.0.0.1:<port>` (loopback only)
/// - `--disable-features=EncryptedClientHello`
/// - Strictly NO `--ignore-certificate-errors` or `--remote-debugging-port`
///
/// # `--no-sandbox` security tradeoff
/// Chromium is launched with `--no-sandbox` because the Kata microVM container runs with a
/// `--read-only` rootfs, `PR_SET_NO_NEW_PRIVS`, and the pre-exec seccomp-BPF filter, where
/// Chromium's SUID/user-namespace renderer sandbox helper cannot initialize. This disables
/// Chromium's internal namespace sandbox; containment relies instead on the outer Kata microVM
/// hardware virtualization boundary (zero guest NICs, vsock-only egress), non-root UID/GID 1000
/// privilege drop with cleared supplementary groups, read-only rootfs, and the Chromium
/// seccomp-BPF filter denying `AF_VSOCK`, `io_uring_*`, `ptrace`, and `process_vm_*`.
pub fn build_chromium_launch_spec(
    cfg: &ChromiumLaunchConfig,
) -> Result<ChromiumLaunchSpec, BrokerError> {
    if cfg.uid == 0 || cfg.gid == 0 {
        return Err(BrokerError::GuestConfig(
            "Chromium MUST drop privileges to a non-root UID and GID (refusing uid=0 or gid=0)"
                .to_owned(),
        ));
    }
    validate_loopback_proxy_addr(cfg.proxy_addr)?;
    validate_target_url(&cfg.target_url)?;

    if cfg.viewport_width == 0 || cfg.viewport_height == 0 {
        return Err(BrokerError::GuestConfig(
            "viewport dimensions must be non-zero".to_owned(),
        ));
    }

    let args = vec![
        "--remote-debugging-pipe".to_owned(),
        format!("--proxy-server=http://{}", cfg.proxy_addr),
        "--proxy-bypass-list=<-loopback>".to_owned(),
        "--disable-features=EncryptedClientHello".to_owned(),
        "--headless=new".to_owned(),
        // Tradeoff: required inside the Kata microVM (read-only rootfs + PR_SET_NO_NEW_PRIVS);
        // isolation relies on the Kata VM boundary, UID/GID 1000 drop, and Chromium seccomp-BPF.
        "--no-sandbox".to_owned(),
        "--disable-gpu".to_owned(),
        "--no-first-run".to_owned(),
        "--no-default-browser-check".to_owned(),
        "--disable-background-networking".to_owned(),
        "--disable-sync".to_owned(),
        "--disable-extensions".to_owned(),
        "--disable-component-update".to_owned(),
        "--disable-dev-shm-usage".to_owned(),
        format!("--user-data-dir={}", cfg.user_data_dir.display()),
        format!("--window-size={},{}", cfg.viewport_width, cfg.viewport_height),
        cfg.target_url.clone(),
    ];

    Ok(ChromiumLaunchSpec {
        program: cfg.chromium_binary.clone(),
        args,
        uid: cfg.uid,
        gid: cfg.gid,
        home_dir: cfg.user_data_dir.clone(),
    })
}

fn ensure_dir_mode(dir: &Path, mode: u32) -> Result<(), BrokerError> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn write_file_mode(path: &Path, contents: &[u8], mode: u32) -> Result<(), BrokerError> {
    fs::write(path, contents)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_ARCH: u32 = 0xc000_00b7;

    /// Minimal classic-BPF interpreter over `seccomp_data` (`nr`, `arch`, `arg0`).
    fn eval_seccomp_bpf(prog: &[libc::sock_filter], arch: u32, nr: u32, arg0: u32) -> u32 {
        const BPF_LD_W_ABS: u16 = 0x00 | 0x00 | 0x20;
        const BPF_JMP_JEQ_K: u16 = 0x05 | 0x10 | 0x00;
        const BPF_JMP_JGE_K: u16 = 0x05 | 0x30 | 0x00;
        const BPF_RET_K: u16 = 0x06 | 0x00;

        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        let mut steps: usize = 0;

        while pc < prog.len() {
            steps += 1;
            assert!(steps <= prog.len(), "BPF program looped or exceeded bounds");
            let insn = prog[pc];
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = match insn.k {
                        0 => nr,
                        4 => arch,
                        16 => arg0,
                        other => panic!("unexpected seccomp_data offset {other}"),
                    };
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    let offset = if acc == insn.k { insn.jt } else { insn.jf };
                    pc = pc + 1 + usize::from(offset);
                }
                BPF_JMP_JGE_K => {
                    let offset = if acc >= insn.k { insn.jt } else { insn.jf };
                    pc = pc + 1 + usize::from(offset);
                }
                BPF_RET_K => return insn.k,
                other => panic!("unexpected BPF opcode {other:#x} at pc={pc}"),
            }
        }
        panic!("BPF program fell off the end at pc={pc}");
    }

    #[test]
    fn chromium_seccomp_bpf_jump_offsets_and_x32_rejection() {
        let bpf = build_chromium_seccomp_bpf();
        assert_eq!(bpf.len(), CHROMIUM_SECCOMP_BPF_LEN);

        // Mismatched architecture must be rejected with EPERM.
        assert_eq!(
            eval_seccomp_bpf(&bpf, 0x4000_0003, libc::SYS_read as u32, 0),
            SECCOMP_RET_ERRNO_EPERM
        );

        // Native denied syscalls must jump cleanly to SECCOMP_RET_ERRNO_EPERM.
        for denied_nr in [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ] {
            assert_eq!(
                eval_seccomp_bpf(&bpf, EXPECTED_ARCH, denied_nr as u32, 0),
                SECCOMP_RET_ERRNO_EPERM,
                "expected native syscall {denied_nr} to be denied"
            );
        }

        // socket(AF_VSOCK, ...) denied; socket(AF_INET/AF_UNIX, ...) allowed.
        assert_eq!(
            eval_seccomp_bpf(
                &bpf,
                EXPECTED_ARCH,
                libc::SYS_socket as u32,
                libc::AF_VSOCK as u32
            ),
            SECCOMP_RET_ERRNO_EPERM
        );
        assert_eq!(
            eval_seccomp_bpf(
                &bpf,
                EXPECTED_ARCH,
                libc::SYS_socket as u32,
                libc::AF_INET as u32
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_seccomp_bpf(
                &bpf,
                EXPECTED_ARCH,
                libc::SYS_socket as u32,
                libc::AF_UNIX as u32
            ),
            SECCOMP_RET_ALLOW
        );

        // Ordinary native syscalls are allowed.
        assert_eq!(
            eval_seccomp_bpf(&bpf, EXPECTED_ARCH, libc::SYS_read as u32, 0),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_seccomp_bpf(&bpf, EXPECTED_ARCH, libc::SYS_getpid as u32, 0),
            SECCOMP_RET_ALLOW
        );

        // On x86_64, every x32 ABI syscall (nr >= 0x4000_0000) must be rejected with EPERM.
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(
                eval_seccomp_bpf(&bpf, EXPECTED_ARCH, 0x3fff_ffff, 0),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                eval_seccomp_bpf(&bpf, EXPECTED_ARCH, 0x4000_0000, 0),
                SECCOMP_RET_ERRNO_EPERM
            );
            assert_eq!(
                eval_seccomp_bpf(&bpf, EXPECTED_ARCH, 0x4000_0000 | (libc::SYS_read as u32), 0),
                SECCOMP_RET_ERRNO_EPERM
            );
            assert_eq!(
                eval_seccomp_bpf(
                    &bpf,
                    EXPECTED_ARCH,
                    0x4000_0000 | (libc::SYS_socket as u32),
                    libc::AF_INET as u32
                ),
                SECCOMP_RET_ERRNO_EPERM
            );
        }
    }

    #[tokio::test]
    async fn accept_host_vsock_connection_drops_non_host_cids_and_waits_for_host() {
        struct TrackedStream {
            cid: u32,
            dropped: Arc<AtomicUsize>,
        }

        impl Drop for TrackedStream {
            fn drop(&mut self) {
                self.dropped.fetch_add(1, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicUsize::new(0));
        let mut incoming: VecDeque<u32> = VecDeque::from([0, 1, 3, VMADDR_CID_ANY, VMADDR_CID_HOST]);

        let accepted = accept_host_vsock_connection(|| {
            let cid = incoming.pop_front().expect("unexpected extra accept call");
            let dropped = Arc::clone(&dropped);
            async move { Ok((TrackedStream { cid, dropped }, cid)) }
        })
        .await
        .expect("should accept host CID connection");

        assert_eq!(accepted.cid, VMADDR_CID_HOST);
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            4,
            "all four non-host connections must be dropped before accepting VMADDR_CID_HOST"
        );
        assert!(incoming.is_empty());
    }
}
