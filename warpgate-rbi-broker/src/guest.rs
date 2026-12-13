use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::BrokerError;
use crate::protocol::{read_frame, write_frame};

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

/// Default non-privileged UID/GID that Chromium drops privileges to.
pub const DEFAULT_CHROMIUM_UID: u32 = 1000;
pub const DEFAULT_CHROMIUM_GID: u32 = 1000;

/// Directory permission mode on UID-0-only tmpfs (`rwxr-xr-x`, writable only by UID 0).
pub const TMPFS_DIR_MODE: u32 = 0o755;

/// File permission mode on UID-0-only tmpfs (`rw-r--r--`, readable by UID 1000, writable only by UID 0).
pub const TMPFS_FILE_MODE: u32 = 0o644;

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
        "DeveloperToolsAvailability": 2,
        "DnsOverHttpsMode": "off",
        "DownloadRestrictions": download_restrictions,
        "ExtensionInstallBlocklist": ["*"],
        "IncognitoModeAvailability": 1,
        "PasswordManagerEnabled": false,
        "PrintingEnabled": config.transfer_policy.print,
        "ProxyBypassList": "<-loopback>",
        "ProxyMode": "fixed_servers",
        "ProxyServer": format!("http://{proxy_addr}"),
        "SyncDisabled": true,
        "URLBlocklist": [
            "file://*",
            "chrome://settings*",
            "chrome://flags*",
            "chrome-extension://*"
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
/// host-to-guest vsock control channel), writes policy/trust files, acknowledges, and immediately
/// closes and removes the control socket so no second handshake can ever occur.
pub async fn accept_single_shot_handshake_uds(
    control_socket_path: &Path,
    paths: &GuestFsPaths,
    proxy_addr: SocketAddr,
) -> Result<(GuestSessionConfig, GuestHandshakeAck), BrokerError> {
    if let Some(parent) = control_socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(control_socket_path);

    let listener = UnixListener::bind(control_socket_path)?;
    let result = async {
        let (mut stream, _addr) = listener.accept().await?;
        handle_single_shot_handshake_stream(&mut stream, paths, proxy_addr).await
    }
    .await;

    // Close listener and remove socket unconditionally so the control plane is strictly one-shot.
    drop(listener);
    let _ = fs::remove_file(control_socket_path);
    result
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
/// that forwards every accepted Chromium HTTP/CONNECT stream to the host egress dialer.
pub struct LoopbackProxyForwarder {
    bind_addr: SocketAddr,
    dialer: Arc<dyn EgressDialer>,
}

impl LoopbackProxyForwarder {
    /// Creates a forwarder that refuses any non-`127.0.0.1` bind address.
    pub fn new(
        bind_addr: SocketAddr,
        dialer: Arc<dyn EgressDialer>,
    ) -> Result<Self, BrokerError> {
        validate_loopback_proxy_addr(bind_addr)?;
        Ok(Self { bind_addr, dialer })
    }

    /// Binds `127.0.0.1:<port>` and starts forwarding connections in the background.
    pub async fn start(self) -> Result<LoopbackProxyHandle, BrokerError> {
        validate_loopback_proxy_addr(self.bind_addr)?;
        let listener = TcpListener::bind(self.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        validate_loopback_proxy_addr(local_addr)?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let dialer = self.dialer;

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((mut inbound, _peer)) => {
                                let dialer = Arc::clone(&dialer);
                                tokio::spawn(async move {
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
}

/// Builds a hardened `ChromiumLaunchSpec` enforcing:
/// - Non-root UID/GID privilege drop (defaults to UID 1000 / GID 1000)
/// - `--remote-debugging-pipe` (inherited FDs, zero loopback CDP listeners)
/// - `--proxy-server=http://127.0.0.1:<port>` (loopback only)
/// - `--disable-features=EncryptedClientHello`
/// - Strictly NO `--ignore-certificate-errors` or `--remote-debugging-port`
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
