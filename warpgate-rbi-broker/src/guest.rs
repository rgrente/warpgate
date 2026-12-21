use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, BorrowedFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, FdFlag, fcntl};
use nix::sys::signal::{Signal, kill};
use nix::unistd::{Pid, dup2_raw};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy, copy_bidirectional};
use tokio::net::unix::pipe;
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::error::BrokerError;
pub use crate::protocol::{
    AsyncByteStream, DEFAULT_GUEST_SAS_DIR, GUEST_SAS_IN_SUBDIR, GUEST_SAS_OUT_SUBDIR,
    GuestClipboardMode, GuestHandshakeAck, GuestMediaAuFrame, GuestSessionConfig,
    GuestTransferPolicy, MAX_MEDIA_AU_BYTES, read_media_au_frame, write_media_au_frame,
};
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

/// Default X11 display identifier used by `Xvfb` when H.264 capture is enabled.
pub const DEFAULT_XVFB_DISPLAY: &str = ":99";

/// Default capture framerate for `ffmpeg -f x11grab` (`60 fps` = `1:1` VSync 60 Hz / `1:2` 120 Hz).
pub const DEFAULT_H264_FRAMERATE: u8 = 60;

/// Minimum even viewport width supported by guest H.264 (`yuv420p`) capture.
pub const MIN_GUEST_VIEWPORT_WIDTH: u16 = 320;
/// Minimum even viewport height supported by guest H.264 (`yuv420p`) capture.
pub const MIN_GUEST_VIEWPORT_HEIGHT: u16 = 240;
/// Maximum even physical viewport width supported by guest `Xvfb` / H.264 capture (`HighMemory` QHD).
pub const MAX_GUEST_VIEWPORT_WIDTH: u16 = 2560;
/// Maximum even physical viewport height supported by guest `Xvfb` / H.264 capture (`HighMemory` QHD).
pub const MAX_GUEST_VIEWPORT_HEIGHT: u16 = 1440;
/// Default `60 fps` H.264 VBV bitrate budget in kbps (`-maxrate` / `-bufsize`).
pub const DEFAULT_H264_BITRATE_KBPS: u32 = 4000;
/// Minimum interval enforced guest-side between display/encoder reconfigurations (anti-DoS floor).
pub const GUEST_RESIZE_MIN_INTERVAL: Duration = Duration::from_millis(400);
/// Graceful termination window (`SIGTERM` -> `SIGKILL` + `wait()`) for `ffmpeg` / `xrandr` children.
pub const GUEST_FFMPEG_TERMINATE_GRACE: Duration = Duration::from_millis(500);
/// Strict timeout enforced on best-effort `xrandr --fb` invocations before reaping.
pub const GUEST_XRANDR_TIMEOUT: Duration = Duration::from_secs(2);
/// Maximum time to wait for a newly spawned `ffmpeg` process to emit its first H.264 Access Unit.
pub const GUEST_FIRST_AU_TIMEOUT: Duration = Duration::from_millis(1500);

/// Maximum extra FLV header bytes beyond the standard 9-byte header.
const MAX_FLV_EXTRA_HEADER_BYTES: usize = 1024;
/// Maximum bytes captured from `ffmpeg` `stderr` for diagnostics on unexpected exit.
const FFMPEG_STDERR_MAX_BYTES: u64 = 4096;

/// Aligns a pixel dimension down to an even integer (`& !1`), clamped to at least `min_even`
/// (aligned to an even integer), so `Xvfb`, Chromium, and `ffmpeg -pix_fmt yuv420p` always agree
/// on valid even dimensions.
pub const fn align_even_dimension(dim: u16, min_even: u16) -> u16 {
    let floor = min_even & !1;
    let aligned = dim & !1;
    if aligned < floor { floor } else { aligned }
}

/// Computes initial `(viewport_w, viewport_h)` and pre-allocated Xvfb ceiling `(max_w, max_h)`
/// safely without ever calling `Ord::clamp(min, max)` with `min > max` (`G-SEC-02`).
///
/// Both pairs are even-aligned (`& !1`) and bounded within
/// `[MIN_GUEST_VIEWPORT_WIDTH x MIN_GUEST_VIEWPORT_HEIGHT, MAX_GUEST_VIEWPORT_WIDTH x MAX_GUEST_VIEWPORT_HEIGHT]`,
/// with `max_w >= viewport_w` and `max_h >= viewport_h`.
pub const fn resolve_guest_viewport_bounds(
    viewport_width: Option<u16>,
    viewport_height: Option<u16>,
    max_viewport_width: Option<u16>,
    max_viewport_height: Option<u16>,
) -> ((u16, u16), (u16, u16)) {
    let raw_w = match viewport_width {
        Some(w) => w,
        None => 1920,
    };
    let raw_h = match viewport_height {
        Some(h) => h,
        None => 1080,
    };
    let vp_w = if raw_w < MIN_GUEST_VIEWPORT_WIDTH {
        MIN_GUEST_VIEWPORT_WIDTH
    } else if raw_w > MAX_GUEST_VIEWPORT_WIDTH {
        MAX_GUEST_VIEWPORT_WIDTH
    } else {
        raw_w
    } & !1;
    let vp_h = if raw_h < MIN_GUEST_VIEWPORT_HEIGHT {
        MIN_GUEST_VIEWPORT_HEIGHT
    } else if raw_h > MAX_GUEST_VIEWPORT_HEIGHT {
        MAX_GUEST_VIEWPORT_HEIGHT
    } else {
        raw_h
    } & !1;

    let raw_max_w = match max_viewport_width {
        Some(w) => w,
        None => vp_w,
    };
    let max_w_floor = if raw_max_w < vp_w { vp_w } else { raw_max_w };
    let max_w = if max_w_floor > MAX_GUEST_VIEWPORT_WIDTH {
        MAX_GUEST_VIEWPORT_WIDTH
    } else {
        max_w_floor
    } & !1;

    let raw_max_h = match max_viewport_height {
        Some(h) => h,
        None => vp_h,
    };
    let max_h_floor = if raw_max_h < vp_h { vp_h } else { raw_max_h };
    let max_h = if max_h_floor > MAX_GUEST_VIEWPORT_HEIGHT {
        MAX_GUEST_VIEWPORT_HEIGHT
    } else {
        max_h_floor
    } & !1;

    ((vp_w, vp_h), (max_w, max_h))
}

/// Permission mode for `sas/in` directory.
pub const GUEST_SAS_IN_DIR_MODE: u32 = 0o755;
/// Permission mode for `sas/out` directory (`root:chromium`).
pub const GUEST_SAS_OUT_DIR_MODE: u32 = 0o770;
/// Read-only permission mode for staged upload files inside `sas/in/<transfer_id>/<name>`.
pub const GUEST_SAS_UPLOAD_FILE_MODE: u32 = 0o444;
/// Hard upper cap enforced by the guest supervisor when no explicit `max_file_size_bytes` is set (256 MiB).
pub const GUEST_DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum concurrent host-initiated RPC connections (`vsock:3131`) handled by `warpgate-rbi-guest`
/// (aligned with `broker.rs` `Semaphore::new(8)`, `G-SEC-03`).
pub const GUEST_FILE_TRANSFER_MAX_CONNS: usize = 8;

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

    if config.transfer_policy.download {
        if let Some(obj) = policy.as_object_mut() {
            obj.insert("PromptForDownloadLocation".to_owned(), json!(false));
            obj.insert(
                "DownloadDirectory".to_owned(),
                json!(format!("{DEFAULT_GUEST_SAS_DIR}/{GUEST_SAS_OUT_SUBDIR}")),
            );
        }
    }

    if let Some(ca_pem) = &config.custom_ca_pem {
        let certs =
            parse_pem_certificates(ca_pem).unwrap_or_else(|_| vec![ca_pem.trim().to_owned()]);
        if let Some(obj) = policy.as_object_mut() {
            obj.insert("CACertificates".to_owned(), json!(certs));
        }
    }

    if config.transfer_policy.download {
        if let Some(obj) = policy.as_object_mut() {
            obj.insert("PromptForDownloadLocation".to_owned(), json!(false));
            obj.insert(
                "DownloadDirectory".to_owned(),
                json!(format!("{DEFAULT_GUEST_SAS_DIR}/{GUEST_SAS_OUT_SUBDIR}")),
            );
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
    let config: GuestSessionConfig = read_frame(stream).await?.ok_or_else(|| {
        BrokerError::Protocol("control stream closed before handshake".to_owned())
    })?;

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
        let (config, ack) =
            handle_single_shot_handshake_stream(&mut stream, paths, proxy_addr).await?;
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
    pub fn new(bind_addr: SocketAddr, dialer: Arc<dyn EgressDialer>) -> Result<Self, BrokerError> {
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
    /// Optional X11 `DISPLAY` (e.g. `":99"`) when running under `Xvfb` for H.264 capture.
    /// When `None`, Chromium launches with `--headless=new` for WRBI v1 CDP screencast.
    pub x11_display: Option<String>,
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
            x11_display: None,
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
    /// Optional `DISPLAY` environment variable when running Chromium on `Xvfb`.
    pub x11_display: Option<String>,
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
        if let Some(display) = &self.x11_display {
            cmd.env("DISPLAY", display);
        }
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
        src_write =
            fcntl(borrowed, FcntlArg::F_DUPFD_CLOEXEC(SAFE_TEMP_FD_MIN)).map_err(errno_to_io)?;
    }
    if src_read == CHROMIUM_CDP_WRITE_FD {
        // SAFETY: `src_read` is a live inherited pipe FD owned by the parent until after spawn.
        let borrowed = unsafe { BorrowedFd::borrow_raw(src_read) };
        src_read =
            fcntl(borrowed, FcntlArg::F_DUPFD_CLOEXEC(SAFE_TEMP_FD_MIN)).map_err(errno_to_io)?;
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
    // `GuestSessionConfig.target_url` is strictly validated as `http://`/`https://` by
    // `validate_target_url` during the handshake. Only Chromium's initial CLI startup URL
    // permits the exact sentinel `"about:blank"` so CDP attaches before the first navigation.
    if cfg.target_url != "about:blank" {
        validate_target_url(&cfg.target_url)?;
    }

    if cfg.viewport_width == 0 || cfg.viewport_height == 0 {
        return Err(BrokerError::GuestConfig(
            "viewport dimensions must be non-zero".to_owned(),
        ));
    }

    if let Some(display) = &cfg.x11_display {
        validate_x11_display(display)?;
    }

    let mut args = vec![
        "--remote-debugging-pipe".to_owned(),
        format!("--proxy-server=http://{}", cfg.proxy_addr),
        "--proxy-bypass-list=<-loopback>".to_owned(),
        "--disable-features=EncryptedClientHello".to_owned(),
    ];
    if cfg.x11_display.is_some() {
        args.extend([
            "--ozone-platform=x11".to_owned(),
            "--kiosk".to_owned(),
            // Suppresses the ShowBadFlagsPrompt UI infobar for `--no-sandbox` inside the
            // Kata microVM without relaxing TLS, SOP/CORS/CSP, or managed enterprise policies.
            "--test-type".to_owned(),
            "--noerrdialogs".to_owned(),
            "--disable-infobars".to_owned(),
            "--disable-session-crashed-bubble".to_owned(),
            "--window-position=0,0".to_owned(),
        ]);
    } else {
        args.push("--headless=new".to_owned());
    }
    args.extend([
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
        format!(
            "--window-size={},{}",
            cfg.viewport_width, cfg.viewport_height
        ),
        cfg.target_url.clone(),
    ]);

    Ok(ChromiumLaunchSpec {
        program: cfg.chromium_binary.clone(),
        args,
        uid: cfg.uid,
        gid: cfg.gid,
        home_dir: cfg.user_data_dir.clone(),
        x11_display: cfg.x11_display.clone(),
    })
}

/// Validates an X11 display identifier such as `":99"` (strictly `:` followed by ASCII digits).
pub fn validate_x11_display(display: &str) -> Result<(), BrokerError> {
    let Some(num) = display.strip_prefix(':') else {
        return Err(BrokerError::GuestConfig(format!(
            "invalid X11 display '{display}': must start with ':'"
        )));
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BrokerError::GuestConfig(format!(
            "invalid X11 display '{display}': display number must be ASCII digits"
        )));
    }
    Ok(())
}

/// Incremental H.264 Annex-B byte-stream splitter that groups NAL units into complete Access Units
/// (e.g., `[AUD][SPS][PPS][IDR]` as one keyframe AU, each non-IDR coded slice as a delta AU).
#[derive(Debug, Clone)]
pub struct AnnexBAccessUnitSplitter {
    buf: Vec<u8>,
    current_au: Vec<u8>,
    has_vcl: bool,
    max_buffer_bytes: usize,
}

impl Default for AnnexBAccessUnitSplitter {
    fn default() -> Self {
        Self::new()
    }
}

impl AnnexBAccessUnitSplitter {
    pub fn new() -> Self {
        Self::with_max_buffer_bytes(MAX_MEDIA_AU_BYTES)
    }

    pub fn with_max_buffer_bytes(max_buffer_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(64 * 1024),
            current_au: Vec::with_capacity(64 * 1024),
            has_vcl: false,
            max_buffer_bytes: max_buffer_bytes.max(1024),
        }
    }

    /// Appends raw Annex-B bytes from `ffmpeg` stdout and returns every complete Access Unit
    /// delimited so far.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut emitted = Vec::new();
        if self.buf.len().saturating_add(chunk.len()) > self.max_buffer_bytes {
            self.buf.clear();
            self.current_au.clear();
            self.has_vcl = false;
            if chunk.len() > self.max_buffer_bytes {
                return emitted;
            }
        }
        self.buf.extend_from_slice(chunk);

        // Discard any leading non-start-code bytes before the first Annex-B start code.
        let Some((first_pos, first_sc_len)) = find_annex_b_start_code(&self.buf, 0) else {
            // Keep at most the last 3 bytes in case a start code is split across chunks.
            if self.buf.len() > 3 {
                let keep_from = self.buf.len() - 3;
                self.buf.drain(..keep_from);
            }
            return emitted;
        };

        let mut offset = first_pos;
        let mut cur_sc_len = first_sc_len;
        loop {
            let search_from = offset + cur_sc_len;
            let Some((next_pos, next_sc_len)) = find_annex_b_start_code(&self.buf, search_from)
            else {
                break;
            };

            // Wait until the NAL header byte following the next start code is also available
            // so we immediately know whether the next NALU starts a new Access Unit.
            let next_nal_header_pos = next_pos + next_sc_len;
            if next_nal_header_pos >= self.buf.len() {
                break;
            }

            // Complete current NALU: `self.buf[offset..next_pos]`.
            if let Some(nalu) = self.buf.get(offset..next_pos) {
                Self::append_nalu_into(
                    &mut self.current_au,
                    &mut self.has_vcl,
                    self.max_buffer_bytes,
                    nalu,
                    &mut emitted,
                );
            }

            // Peek at the next NALU header at `next_nal_header_pos`.
            if let Some(&next_nal_byte) = self.buf.get(next_nal_header_pos)
                && self.has_vcl
                && is_au_boundary_nal(next_nal_byte)
            {
                Self::flush_au_into(&mut self.current_au, &mut self.has_vcl, &mut emitted);
            }

            offset = next_pos;
            cur_sc_len = next_sc_len;
        }

        if offset > 0 {
            self.buf.drain(..offset);
        }

        // Prevent unbounded memory growth on corrupt streams lacking start codes.
        if self.buf.len() > self.max_buffer_bytes {
            self.buf.clear();
            self.current_au.clear();
            self.has_vcl = false;
        }

        emitted
    }

    /// Flushes any final buffered NALU / Access Unit at EOF.
    pub fn finish(&mut self) -> Option<Vec<u8>> {
        let mut emitted = Vec::new();
        if let Some((first_pos, first_sc_len)) = find_annex_b_start_code(&self.buf, 0)
            && first_pos + first_sc_len < self.buf.len()
            && let Some(tail) = self.buf.get(first_pos..)
        {
            Self::append_nalu_into(
                &mut self.current_au,
                &mut self.has_vcl,
                self.max_buffer_bytes,
                tail,
                &mut emitted,
            );
        }
        self.buf.clear();
        Self::flush_au_into(&mut self.current_au, &mut self.has_vcl, &mut emitted);
        emitted.into_iter().last()
    }

    fn append_nalu_into(
        current_au: &mut Vec<u8>,
        has_vcl: &mut bool,
        max_buffer_bytes: usize,
        nalu: &[u8],
        emitted: &mut Vec<Vec<u8>>,
    ) {
        let Some((pos, sc_len)) = find_annex_b_start_code(nalu, 0) else {
            return;
        };
        let Some(&nal_header) = nalu.get(pos + sc_len) else {
            return;
        };
        if (nal_header & 0x80) != 0 {
            return;
        }
        let nal_type = nal_header & 0x1F;

        if *has_vcl && is_au_boundary_nal(nal_header) {
            Self::flush_au_into(current_au, has_vcl, emitted);
        }

        if current_au.len().saturating_add(nalu.len()) > max_buffer_bytes {
            current_au.clear();
            *has_vcl = false;
            return;
        }

        current_au.extend_from_slice(nalu);
        if matches!(nal_type, 1..=5) {
            *has_vcl = true;
        }
    }

    fn flush_au_into(current_au: &mut Vec<u8>, has_vcl: &mut bool, emitted: &mut Vec<Vec<u8>>) {
        if !current_au.is_empty() && *has_vcl {
            emitted.push(std::mem::take(current_au));
        } else {
            current_au.clear();
        }
        *has_vcl = false;
    }
}

/// Finds the earliest 4-byte (`00 00 00 01`) or 3-byte (`00 00 01`) Annex-B start code at or
/// after `start`, returning `(offset, start_code_len)`.
fn find_annex_b_start_code(data: &[u8], start: usize) -> Option<(usize, usize)> {
    let mut i = start;
    while let Some(rest) = data.get(i..) {
        match rest {
            [0, 0, 0, 1, ..] => return Some((i, 4)),
            [0, 0, 1, ..] => return Some((i, 3)),
            [_, _, _, ..] => i += 1,
            _ => break,
        }
    }
    None
}

/// Returns `true` if a NALU with header `nal_header` begins a new Access Unit when a VCL slice
/// has already been accumulated in the current Access Unit.
const fn is_au_boundary_nal(nal_header: u8) -> bool {
    if (nal_header & 0x80) != 0 {
        return false;
    }
    let nal_type = nal_header & 0x1F;
    // AUD (9), SPS (7), PPS (8), SEI (6), Prefix (14), Subset SPS (15),
    // and primary coded VCL slices: non-IDR (1) or IDR (5).
    matches!(nal_type, 1 | 5 | 6 | 7 | 8 | 9 | 14 | 15)
}

/// Configuration for optional in-guest `Xvfb + ffmpeg libx264` capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H264CaptureConfig {
    pub xvfb_binary: PathBuf,
    pub ffmpeg_binary: PathBuf,
    pub xrandr_binary: PathBuf,
    pub display: String,
    pub width: u16,
    pub height: u16,
    /// Pre-allocated `Xvfb` backing framebuffer ceiling width (`>= width`, even-aligned).
    pub max_width: u16,
    /// Pre-allocated `Xvfb` backing framebuffer ceiling height (`>= height`, even-aligned).
    pub max_height: u16,
    /// `60 fps` H.264 VBV bitrate budget in kbps (`-maxrate` / `-bufsize`, default `4000`).
    pub bitrate_kbps: u32,
    pub framerate: u8,
    pub uid: u32,
    pub gid: u32,
}

impl H264CaptureConfig {
    pub fn new(width: u16, height: u16) -> Self {
        let aligned_w = align_even_dimension(width, MIN_GUEST_VIEWPORT_WIDTH);
        let aligned_h = align_even_dimension(height, MIN_GUEST_VIEWPORT_HEIGHT);
        Self {
            xvfb_binary: PathBuf::from("Xvfb"),
            ffmpeg_binary: PathBuf::from("ffmpeg"),
            xrandr_binary: PathBuf::from("xrandr"),
            display: DEFAULT_XVFB_DISPLAY.to_owned(),
            width: aligned_w,
            height: aligned_h,
            max_width: aligned_w,
            max_height: aligned_h,
            bitrate_kbps: DEFAULT_H264_BITRATE_KBPS,
            framerate: DEFAULT_H264_FRAMERATE,
            uid: DEFAULT_CHROMIUM_UID,
            gid: DEFAULT_CHROMIUM_GID,
        }
    }
}

/// Locates an executable binary either at an explicit path or by scanning `$PATH`.
pub fn find_binary_in_path(binary: &Path) -> Option<PathBuf> {
    let is_exec_file = |p: &Path| {
        fs::metadata(p)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    };
    if binary.components().count() > 1 {
        return is_exec_file(binary).then(|| binary.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_exec_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Returns `true` iff both `Xvfb` and `ffmpeg` executables are present and runnable.
pub fn is_h264_capture_available(xvfb_binary: &Path, ffmpeg_binary: &Path) -> bool {
    find_binary_in_path(xvfb_binary).is_some() && find_binary_in_path(ffmpeg_binary).is_some()
}

/// Builds a privilege-dropped, seccomp-hardened `Xvfb` command (UID/GID 1000, `AF_VSOCK` blocked)
/// sized to the pre-allocated maximum screen `<max_w>x<max_h>x24` with `+extension RANDR`.
pub fn build_xvfb_command(cfg: &H264CaptureConfig) -> Result<StdCommand, BrokerError> {
    if cfg.uid == 0 || cfg.gid == 0 {
        return Err(BrokerError::GuestConfig(
            "Xvfb MUST drop privileges to a non-root UID and GID".to_owned(),
        ));
    }
    let screen_w = cfg.max_width.max(cfg.width);
    let screen_h = cfg.max_height.max(cfg.height);
    if screen_w == 0 || screen_h == 0 {
        return Err(BrokerError::GuestConfig(
            "Xvfb viewport dimensions must be non-zero".to_owned(),
        ));
    }
    validate_x11_display(&cfg.display)?;

    let mut cmd = StdCommand::new(&cfg.xvfb_binary);
    cmd.args([
        cfg.display.as_str(),
        "-screen",
        "0",
        &format!("{screen_w}x{screen_h}x24"),
        "+extension",
        "RANDR",
        "-nolisten",
        "tcp",
        "-noreset",
    ]);
    cmd.uid(cfg.uid);
    cmd.gid(cfg.gid);
    cmd.groups(&[]);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(install_chromium_seccomp_filter);
    }
    Ok(cmd)
}

/// Builds a privilege-dropped, seccomp-hardened `xrandr -display <display> --fb <w>x<h>` command
/// (UID/GID 1000, `groups(&[])`, `AF_VSOCK` blocked, `Stdio::null()`).
pub fn build_xrandr_command(
    cfg: &H264CaptureConfig,
    width: u16,
    height: u16,
) -> Result<StdCommand, BrokerError> {
    if cfg.uid == 0 || cfg.gid == 0 {
        return Err(BrokerError::GuestConfig(
            "xrandr MUST drop privileges to a non-root UID and GID".to_owned(),
        ));
    }
    if width == 0 || height == 0 {
        return Err(BrokerError::GuestConfig(
            "xrandr framebuffer dimensions must be non-zero".to_owned(),
        ));
    }
    if width % 2 != 0 || height % 2 != 0 {
        return Err(BrokerError::GuestConfig(format!(
            "xrandr framebuffer dimensions must be even, got {width}x{height}"
        )));
    }
    validate_x11_display(&cfg.display)?;

    let mut cmd = StdCommand::new(&cfg.xrandr_binary);
    cmd.args([
        "-display",
        cfg.display.as_str(),
        "--fb",
        &format!("{width}x{height}"),
    ]);
    cmd.uid(cfg.uid);
    cmd.gid(cfg.gid);
    cmd.groups(&[]);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(install_chromium_seccomp_filter);
    }
    Ok(cmd)
}

/// Builds the `ffmpeg` libx264 x11grab argument list for zero-latency WRBI v2 H.264 streaming.
pub fn build_ffmpeg_x11grab_args(cfg: &H264CaptureConfig) -> Result<Vec<String>, BrokerError> {
    if cfg.width == 0 || cfg.height == 0 {
        return Err(BrokerError::GuestConfig(
            "ffmpeg capture dimensions must be non-zero".to_owned(),
        ));
    }
    if cfg.width % 2 != 0 || cfg.height % 2 != 0 {
        return Err(BrokerError::GuestConfig(format!(
            "ffmpeg yuv420p capture dimensions must be even, got {}x{}",
            cfg.width, cfg.height
        )));
    }
    validate_x11_display(&cfg.display)?;
    let fps = cfg.framerate.max(1);
    let gop = if fps >= 60 {
        u16::from(fps)
    } else {
        u16::from(fps).saturating_mul(2)
    };
    let bitrate_kbps = if cfg.bitrate_kbps == 0 {
        DEFAULT_H264_BITRATE_KBPS
    } else {
        cfg.bitrate_kbps
    };
    let vbv_rate = format!("{bitrate_kbps}k");
    Ok(vec![
        "-hide_banner".to_owned(),
        "-loglevel".to_owned(),
        "error".to_owned(),
        "-fflags".to_owned(),
        "+nobuffer".to_owned(),
        "-flags".to_owned(),
        "+low_delay".to_owned(),
        "-f".to_owned(),
        "x11grab".to_owned(),
        "-draw_mouse".to_owned(),
        "0".to_owned(),
        "-framerate".to_owned(),
        fps.to_string(),
        "-video_size".to_owned(),
        format!("{}x{}", cfg.width, cfg.height),
        "-i".to_owned(),
        format!("{}+0,0", cfg.display),
        "-c:v".to_owned(),
        "libx264".to_owned(),
        "-profile:v".to_owned(),
        "baseline".to_owned(),
        "-preset".to_owned(),
        "ultrafast".to_owned(),
        "-tune".to_owned(),
        "zerolatency".to_owned(),
        "-threads".to_owned(),
        "2".to_owned(),
        "-pix_fmt".to_owned(),
        "yuv420p".to_owned(),
        "-crf".to_owned(),
        "25".to_owned(),
        "-maxrate".to_owned(),
        vbv_rate.clone(),
        "-bufsize".to_owned(),
        vbv_rate,
        "-g".to_owned(),
        gop.to_string(),
        "-flush_packets".to_owned(),
        "1".to_owned(),
        "-f".to_owned(),
        "flv".to_owned(),
        "pipe:1".to_owned(),
    ])
}

/// Builds a privilege-dropped, seccomp-hardened `ffmpeg` command (UID/GID 1000, `AF_VSOCK` blocked)
/// streaming self-delimited FLV/AVC H.264 to `stdout` with piped `stderr` for bounded diagnostics.
pub fn build_ffmpeg_command(cfg: &H264CaptureConfig) -> Result<StdCommand, BrokerError> {
    if cfg.uid == 0 || cfg.gid == 0 {
        return Err(BrokerError::GuestConfig(
            "ffmpeg MUST drop privileges to a non-root UID and GID".to_owned(),
        ));
    }
    let args = build_ffmpeg_x11grab_args(cfg)?;
    let mut cmd = StdCommand::new(&cfg.ffmpeg_binary);
    cmd.args(args);
    cmd.uid(cfg.uid);
    cmd.gid(cfg.gid);
    cmd.groups(&[]);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    #[allow(unsafe_code)]
    unsafe {
        cmd.pre_exec(install_chromium_seccomp_filter);
    }
    Ok(cmd)
}

/// Zero-lookahead FLV/AVC tag reader that emits each H.264 Access Unit in Annex-B format as soon
/// as its self-delimited FLV tag completes (zero waiting for frame `N+1`), injecting cached
/// `[SPS][PPS]` from `AVCDecoderConfigurationRecord` onto every keyframe/IDR AU that lacks
/// in-band parameter sets.
#[derive(Debug)]
pub struct FlvH264AuReader<R> {
    reader: R,
    header_parsed: bool,
    nal_length_size: usize,
    sps_pps_annex_b: Vec<u8>,
    max_tag_bytes: usize,
}

impl<R: AsyncRead + Unpin> FlvH264AuReader<R> {
    /// Creates a new FLV/AVC Access Unit reader enforcing [`MAX_MEDIA_AU_BYTES`] per tag.
    pub const fn new(reader: R) -> Self {
        Self::with_max_tag_bytes(reader, MAX_MEDIA_AU_BYTES)
    }

    /// Creates a new FLV/AVC Access Unit reader with an explicit per-tag memory cap.
    pub const fn with_max_tag_bytes(reader: R, max_tag_bytes: usize) -> Self {
        Self {
            reader,
            header_parsed: false,
            nal_length_size: 4,
            sps_pps_annex_b: Vec::new(),
            max_tag_bytes,
        }
    }

    /// Reads and returns the next complete H.264 Annex-B Access Unit, or `Ok(None)` on clean EOF.
    pub async fn next_au(&mut self) -> Result<Option<Vec<u8>>, BrokerError> {
        if !self.header_parsed {
            if !self.read_flv_header().await? {
                return Ok(None);
            }
            self.header_parsed = true;
        }

        loop {
            let Some(tag_hdr) = self.read_tag_header().await? else {
                return Ok(None);
            };
            let [flags_type, s0, s1, s2, ..] = tag_hdr;
            let tag_type = flags_type & 0x1F;
            let data_size = (usize::from(s0) << 16) | (usize::from(s1) << 8) | usize::from(s2);

            if data_size > self.max_tag_bytes {
                return Err(BrokerError::Protocol(format!(
                    "FLV tag data size {data_size} exceeds MAX_MEDIA_AU_BYTES ({})",
                    self.max_tag_bytes
                )));
            }

            let mut payload = vec![0u8; data_size];
            if data_size > 0 {
                self.reader.read_exact(&mut payload).await?;
            }
            let mut prev_tag_size = [0u8; 4];
            self.reader.read_exact(&mut prev_tag_size).await?;

            // Skip non-video tags (e.g. script metadata tag 18, audio tag 8).
            if tag_type != 9 {
                continue;
            }
            let Some(video_hdr) = payload.get(..5) else {
                continue;
            };
            let [first_byte, avc_packet_type, _, _, _] = *video_hdr else {
                continue;
            };
            let codec_id = first_byte & 0x0F;
            if codec_id != 7 {
                // Not AVC / H.264
                continue;
            }
            let frame_type = first_byte >> 4;
            let body = payload.get(5..).unwrap_or(&[]);

            match avc_packet_type {
                0 => {
                    self.parse_avc_decoder_config(body)?;
                }
                1 => {
                    if let Some(annex_b) =
                        self.convert_avc_nalus_to_annex_b(body, frame_type == 1)?
                    {
                        return Ok(Some(annex_b));
                    }
                }
                _ => {}
            }
        }
    }

    async fn read_flv_header(&mut self) -> Result<bool, BrokerError> {
        let mut hdr = [0u8; 9];
        let mut read = 0usize;
        while read < hdr.len() {
            let Some(slice) = hdr.get_mut(read..) else {
                return Err(BrokerError::Protocol(
                    "internal FLV header buffer error".to_owned(),
                ));
            };
            let n = self.reader.read(slice).await?;
            if n == 0 {
                if read == 0 {
                    return Ok(false);
                }
                return Err(BrokerError::Protocol(
                    "unexpected EOF while reading FLV header".to_owned(),
                ));
            }
            read += n;
        }

        let [b0, b1, b2, version, _flags, o0, o1, o2, o3] = hdr;
        if [b0, b1, b2] != *b"FLV" || version != 1 {
            return Err(BrokerError::Protocol(
                "invalid FLV stream header signature or version".to_owned(),
            ));
        }
        let data_offset = u32::from_be_bytes([o0, o1, o2, o3]) as usize;
        if !(9..=9 + MAX_FLV_EXTRA_HEADER_BYTES).contains(&data_offset) {
            return Err(BrokerError::Protocol(format!(
                "invalid FLV header data offset {data_offset}"
            )));
        }
        let extra = data_offset - 9;
        if extra > 0 {
            let mut skip = vec![0u8; extra];
            self.reader.read_exact(&mut skip).await?;
        }
        let mut prev_tag_size_0 = [0u8; 4];
        self.reader.read_exact(&mut prev_tag_size_0).await?;
        Ok(true)
    }

    async fn read_tag_header(&mut self) -> Result<Option<[u8; 11]>, BrokerError> {
        let mut hdr = [0u8; 11];
        let mut read = 0usize;
        while read < hdr.len() {
            let Some(slice) = hdr.get_mut(read..) else {
                return Err(BrokerError::Protocol(
                    "internal FLV tag header buffer error".to_owned(),
                ));
            };
            let n = self.reader.read(slice).await?;
            if n == 0 {
                if read == 0 {
                    return Ok(None);
                }
                return Err(BrokerError::Protocol(
                    "unexpected EOF while reading FLV tag header".to_owned(),
                ));
            }
            read += n;
        }
        Ok(Some(hdr))
    }

    fn parse_avc_decoder_config(&mut self, cfg: &[u8]) -> Result<(), BrokerError> {
        let Some(fixed) = cfg.get(..6) else {
            return Err(BrokerError::Protocol(
                "truncated AVCDecoderConfigurationRecord".to_owned(),
            ));
        };
        let [_, _, _, _, len_size_minus_one, num_sps_byte] = *fixed else {
            return Err(BrokerError::Protocol(
                "truncated AVCDecoderConfigurationRecord".to_owned(),
            ));
        };
        let nal_length_size = usize::from((len_size_minus_one & 0x03) + 1);
        if !matches!(nal_length_size, 1 | 2 | 4) {
            return Err(BrokerError::Protocol(format!(
                "unsupported AVC NAL length size {nal_length_size}"
            )));
        }
        let num_sps = usize::from(num_sps_byte & 0x1F);
        let mut pos = 6usize;
        let mut sps_pps = Vec::new();

        for _ in 0..num_sps {
            let Some(len_bytes) = cfg.get(pos..pos.saturating_add(2)) else {
                return Err(BrokerError::Protocol(
                    "truncated SPS length in AVCDecoderConfigurationRecord".to_owned(),
                ));
            };
            let [hi, lo] = *len_bytes else {
                return Err(BrokerError::Protocol(
                    "truncated SPS length in AVCDecoderConfigurationRecord".to_owned(),
                ));
            };
            let sps_len = usize::from(u16::from_be_bytes([hi, lo]));
            pos = pos.saturating_add(2);
            let Some(sps) = cfg.get(pos..pos.saturating_add(sps_len)) else {
                return Err(BrokerError::Protocol(
                    "truncated SPS payload in AVCDecoderConfigurationRecord".to_owned(),
                ));
            };
            pos = pos.saturating_add(sps_len);
            if !sps.is_empty() {
                sps_pps.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                sps_pps.extend_from_slice(sps);
            }
        }

        let Some(&num_pps_byte) = cfg.get(pos) else {
            return Err(BrokerError::Protocol(
                "missing PPS count in AVCDecoderConfigurationRecord".to_owned(),
            ));
        };
        pos = pos.saturating_add(1);
        let num_pps = usize::from(num_pps_byte);

        for _ in 0..num_pps {
            let Some(len_bytes) = cfg.get(pos..pos.saturating_add(2)) else {
                return Err(BrokerError::Protocol(
                    "truncated PPS length in AVCDecoderConfigurationRecord".to_owned(),
                ));
            };
            let [hi, lo] = *len_bytes else {
                return Err(BrokerError::Protocol(
                    "truncated PPS length in AVCDecoderConfigurationRecord".to_owned(),
                ));
            };
            let pps_len = usize::from(u16::from_be_bytes([hi, lo]));
            pos = pos.saturating_add(2);
            let Some(pps) = cfg.get(pos..pos.saturating_add(pps_len)) else {
                return Err(BrokerError::Protocol(
                    "truncated PPS payload in AVCDecoderConfigurationRecord".to_owned(),
                ));
            };
            pos = pos.saturating_add(pps_len);
            if !pps.is_empty() {
                sps_pps.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                sps_pps.extend_from_slice(pps);
            }
        }

        self.nal_length_size = nal_length_size;
        self.sps_pps_annex_b = sps_pps;
        Ok(())
    }

    fn convert_avc_nalus_to_annex_b(
        &self,
        body: &[u8],
        is_flv_keyframe: bool,
    ) -> Result<Option<Vec<u8>>, BrokerError> {
        let len_size = self.nal_length_size;
        let mut pos = 0usize;
        let mut nalus: Vec<&[u8]> = Vec::new();
        let mut has_sps = false;
        let mut has_pps = false;
        let mut has_idr = false;
        let mut converted_bytes = 0usize;

        while pos < body.len() {
            let Some(len_slice) = body.get(pos..pos.saturating_add(len_size)) else {
                return Err(BrokerError::Protocol(
                    "truncated AVC NALU length prefix in FLV video tag".to_owned(),
                ));
            };
            let nalu_len = match len_slice {
                [b0] => usize::from(*b0),
                [b0, b1] => usize::from(u16::from_be_bytes([*b0, *b1])),
                [b0, b1, b2, b3] => u32::from_be_bytes([*b0, *b1, *b2, *b3]) as usize,
                _ => {
                    return Err(BrokerError::Protocol(format!(
                        "unsupported AVC NAL length size {len_size}"
                    )));
                }
            };
            pos = pos.saturating_add(len_size);
            let Some(nalu) = body.get(pos..pos.saturating_add(nalu_len)) else {
                return Err(BrokerError::Protocol(
                    "truncated AVC NALU payload in FLV video tag".to_owned(),
                ));
            };
            pos = pos.saturating_add(nalu_len);
            if let Some(&nal_header) = nalu.first() {
                let nal_type = nal_header & 0x1F;
                if nal_type == 7 {
                    has_sps = true;
                } else if nal_type == 8 {
                    has_pps = true;
                } else if nal_type == 5 {
                    has_idr = true;
                }
                converted_bytes = converted_bytes.saturating_add(4).saturating_add(nalu.len());
                nalus.push(nalu);
            }
        }

        if nalus.is_empty() {
            return Ok(None);
        }

        let need_sps_pps = (is_flv_keyframe || has_idr)
            && (!has_sps || !has_pps)
            && !self.sps_pps_annex_b.is_empty();
        let total_bytes = converted_bytes.saturating_add(if need_sps_pps {
            self.sps_pps_annex_b.len()
        } else {
            0
        });
        if total_bytes > self.max_tag_bytes {
            return Err(BrokerError::Protocol(format!(
                "converted Annex-B AU length {total_bytes} exceeds MAX_MEDIA_AU_BYTES ({})",
                self.max_tag_bytes
            )));
        }

        let mut annex_b = Vec::with_capacity(total_bytes);
        if need_sps_pps {
            annex_b.extend_from_slice(&self.sps_pps_annex_b);
        }
        for nalu in nalus {
            annex_b.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            annex_b.extend_from_slice(nalu);
        }
        Ok(Some(annex_b))
    }
}

/// Reads a self-delimited FLV/AVC byte stream (from `ffmpeg -flush_packets 1 -f flv pipe:1`) via
/// [`FlvH264AuReader`] and writes each Annex-B Access Unit immediately as a single coalesced
/// [`GuestMediaAuFrame`] write onto `sink` with zero lookahead retention.
pub async fn serve_flv_h264_stream<R, W>(
    flv_reader: R,
    mut sink: W,
    width: u16,
    height: u16,
) -> Result<u64, BrokerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let started = Instant::now();
    let mut reader = FlvH264AuReader::new(flv_reader);
    let mut frames_written = 0u64;

    while let Some(annex_b) = reader.next_au().await? {
        let ts = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        let frame = GuestMediaAuFrame {
            width,
            height,
            timestamp_ms: ts,
            annex_b,
        };
        if let Err(err) = write_media_au_frame(&mut sink, &frame).await {
            if let BrokerError::Io(ref io_err) = err
                && is_benign_close(io_err)
            {
                return Ok(frames_written);
            }
            return Err(err);
        }
        frames_written = frames_written.saturating_add(1);
    }
    let _ = sink.flush().await;
    Ok(frames_written)
}

/// Accepts one host media connection on `AF_VSOCK` (`VMADDR_CID_ANY`, `port`, default `3130`),
/// rejecting and dropping any peer whose CID is not `VMADDR_CID_HOST` (`2`).
pub async fn accept_host_media_vsock(port: u32) -> Result<VsockStream, BrokerError> {
    let listener = VsockListener::bind(VMADDR_CID_ANY, port)?;
    let stream = accept_host_vsock_connection(|| listener.accept()).await?;
    drop(listener);
    Ok(stream)
}

/// Reads a raw H.264 Annex-B byte stream (e.g. from `ffmpeg` stdout), splits it into complete
/// Access Units via [`AnnexBAccessUnitSplitter`], and writes framed [`GuestMediaAuFrame`] packets
/// to `sink` until EOF or sink disconnect.
pub async fn serve_h264_stream<R, W>(
    mut h264_reader: R,
    mut sink: W,
    width: u16,
    height: u16,
) -> Result<u64, BrokerError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let started = Instant::now();
    let mut splitter = AnnexBAccessUnitSplitter::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut frames_written = 0u64;

    loop {
        let n = h264_reader.read(&mut buf).await?;
        if n == 0 {
            if let Some(final_au) = splitter.finish() {
                let ts = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
                let frame = GuestMediaAuFrame {
                    width,
                    height,
                    timestamp_ms: ts,
                    annex_b: final_au,
                };
                write_media_au_frame(&mut sink, &frame).await?;
                frames_written = frames_written.saturating_add(1);
            }
            let _ = sink.flush().await;
            break;
        }
        let Some(chunk) = buf.get(..n) else {
            continue;
        };
        for au in splitter.push(chunk) {
            let ts = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
            let frame = GuestMediaAuFrame {
                width,
                height,
                timestamp_ms: ts,
                annex_b: au,
            };
            if let Err(err) = write_media_au_frame(&mut sink, &frame).await {
                if let BrokerError::Io(ref io_err) = err
                    && is_benign_close(io_err)
                {
                    return Ok(frames_written);
                }
                return Err(err);
            }
            frames_written = frames_written.saturating_add(1);
        }
    }
    Ok(frames_written)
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
                eval_seccomp_bpf(
                    &bpf,
                    EXPECTED_ARCH,
                    0x4000_0000 | (libc::SYS_read as u32),
                    0
                ),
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
        let mut incoming: VecDeque<u32> =
            VecDeque::from([0, 1, 3, VMADDR_CID_ANY, VMADDR_CID_HOST]);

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

    #[test]
    fn annex_b_splitter_groups_sps_pps_idr_and_splits_non_idr_slices() {
        let sps = [0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1F];
        let pps = [0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80];
        let idr = [0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21];
        let p1 = [0x00, 0x00, 0x01, 0x41, 0x9A, 0x22, 0x33];
        let p2 = [0x00, 0x00, 0x00, 0x01, 0x41, 0x9B, 0x44];
        let aud = [0x00, 0x00, 0x00, 0x01, 0x09, 0x10];
        let sei = [0x00, 0x00, 0x01, 0x06, 0x05, 0x01, 0xAA];
        let idr2 = [0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0xFF];

        let mut expected_au0 = Vec::new();
        expected_au0.extend_from_slice(&sps);
        expected_au0.extend_from_slice(&pps);
        expected_au0.extend_from_slice(&idr);

        let mut expected_au3 = Vec::new();
        expected_au3.extend_from_slice(&aud);
        expected_au3.extend_from_slice(&sei);
        expected_au3.extend_from_slice(&sps);
        expected_au3.extend_from_slice(&pps);
        expected_au3.extend_from_slice(&idr2);

        let mut full_stream = vec![0xDE, 0xAD]; // leading garbage before first start code
        full_stream.extend_from_slice(&expected_au0);
        full_stream.extend_from_slice(&p1);
        full_stream.extend_from_slice(&p2);
        full_stream.extend_from_slice(&expected_au3);

        // Single-shot feed
        let mut splitter = AnnexBAccessUnitSplitter::new();
        let mut aus = splitter.push(&full_stream);
        if let Some(last) = splitter.finish() {
            aus.push(last);
        }
        assert_eq!(aus.len(), 4);
        assert_eq!(aus[0], expected_au0);
        assert_eq!(aus[1], p1);
        assert_eq!(aus[2], p2);
        assert_eq!(aus[3], expected_au3);

        // Byte-by-byte streaming must yield the exact same Access Units
        let mut byte_splitter = AnnexBAccessUnitSplitter::new();
        let mut byte_aus = Vec::new();
        for b in &full_stream {
            byte_aus.extend(byte_splitter.push(&[*b]));
        }
        if let Some(last) = byte_splitter.finish() {
            byte_aus.push(last);
        }
        assert_eq!(byte_aus, aus);
    }

    #[test]
    fn annex_b_splitter_enforces_buffer_cap_and_ignores_non_vcl_only_eof() {
        let mut splitter = AnnexBAccessUnitSplitter::with_max_buffer_bytes(1024);
        // Only SPS + PPS with no VCL slice must not emit an incomplete AU on finish()
        assert!(
            splitter
                .push(&[0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68, 0xCE])
                .is_empty()
        );
        assert!(splitter.finish().is_none());

        // Oversized garbage with a start code gets reset instead of growing unboundedly
        let mut big = vec![0, 0, 0, 1, 0x65];
        big.resize(2048, 0xAA);
        assert!(splitter.push(&big).is_empty());
        assert!(splitter.finish().is_none());
    }

    #[tokio::test]
    async fn media_au_frame_roundtrip_and_serve_h264_stream() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0, 0, 0, 1, 0x67, 0x42, 0xE0, 0x1F]);
        raw.extend_from_slice(&[0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80]);
        raw.extend_from_slice(&[0, 0, 0, 1, 0x65, 0x88, 0x84]);
        raw.extend_from_slice(&[0, 0, 0, 1, 0x41, 0x9A, 0x01]);

        let (mut tx, mut rx) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            let count = serve_h264_stream(std::io::Cursor::new(raw), &mut tx, 1280, 720)
                .await
                .unwrap();
            assert_eq!(count, 2);
        });

        let f1 = read_media_au_frame(&mut rx).await.unwrap().unwrap();
        assert_eq!(f1.width, 1280);
        assert_eq!(f1.height, 720);
        assert_eq!(
            f1.annex_b,
            vec![
                0, 0, 0, 1, 0x67, 0x42, 0xE0, 0x1F, 0, 0, 0, 1, 0x68, 0xCE, 0x3C, 0x80, 0, 0, 0, 1,
                0x65, 0x88, 0x84,
            ]
        );

        let f2 = read_media_au_frame(&mut rx).await.unwrap().unwrap();
        assert_eq!(f2.annex_b, vec![0, 0, 0, 1, 0x41, 0x9A, 0x01]);
        assert!(read_media_au_frame(&mut rx).await.unwrap().is_none());
        writer.await.unwrap();

        // Reject zero-length and oversized frames
        let mut bad_zero = std::io::Cursor::new([0u8; 12]);
        assert!(read_media_au_frame(&mut bad_zero).await.is_err());

        let mut bad_big = [0u8; 12];
        bad_big[0..4].copy_from_slice(&((MAX_MEDIA_AU_BYTES as u32) + 1).to_be_bytes());
        assert!(
            read_media_au_frame(&mut std::io::Cursor::new(bad_big))
                .await
                .is_err()
        );
    }

    #[test]
    fn h264_capture_command_builders_enforce_flags_and_non_root_uid() {
        let cfg = H264CaptureConfig::new(1280, 720);
        assert_eq!(cfg.framerate, 60);
        let args = build_ffmpeg_x11grab_args(&cfg).unwrap();
        for required in [
            "-fflags",
            "+nobuffer",
            "-flags",
            "+low_delay",
            "-f",
            "x11grab",
            "-draw_mouse",
            "0",
            "-framerate",
            "60",
            "libx264",
            "-preset",
            "ultrafast",
            "-tune",
            "zerolatency",
            "-threads",
            "2",
            "-pix_fmt",
            "yuv420p",
            "-crf",
            "25",
            "-maxrate",
            "4000k",
            "-bufsize",
            "4000k",
            "-g",
            "60",
            "-flush_packets",
            "1",
            "flv",
            "pipe:1",
        ] {
            assert!(
                args.iter().any(|a| a == required),
                "missing expected ffmpeg arg {required} in {args:?}"
            );
        }
        assert!(
            !args.iter().any(|a| a.contains("sliced-threads=0")),
            "sliced-threads=0 must be absent so -tune zerolatency preserves sliced_threads=1"
        );
        assert!(build_xvfb_command(&cfg).is_ok());
        assert!(build_ffmpeg_command(&cfg).is_ok());

        // Odd dimensions passed to H264CaptureConfig::new are aligned down to even >= 320x240.
        let odd_aligned = H264CaptureConfig::new(597, 938);
        assert_eq!((odd_aligned.width, odd_aligned.height), (596, 938));
        assert!(build_ffmpeg_x11grab_args(&odd_aligned).is_ok());

        let tiny_aligned = H264CaptureConfig::new(101, 99);
        assert_eq!((tiny_aligned.width, tiny_aligned.height), (320, 240));

        // Manually constructed odd dimensions are rejected fail-fast by build_ffmpeg_x11grab_args.
        let mut manual_odd = cfg.clone();
        manual_odd.width = 597;
        assert!(build_ffmpeg_x11grab_args(&manual_odd).is_err());

        let mut root_cfg = cfg.clone();
        root_cfg.uid = 0;
        assert!(build_xvfb_command(&root_cfg).is_err());
        assert!(build_ffmpeg_command(&root_cfg).is_err());

        let mut bad_display = cfg;
        bad_display.display = "tcp/evil:99".to_owned();
        assert!(build_xvfb_command(&bad_display).is_err());
        assert!(build_ffmpeg_x11grab_args(&bad_display).is_err());

        let mut ch_cfg = ChromiumLaunchConfig::hardened("https://app.internal/");
        ch_cfg.x11_display = Some(":99".to_owned());
        let spec = build_chromium_launch_spec(&ch_cfg).unwrap();
        assert_eq!(spec.x11_display.as_deref(), Some(":99"));
        assert!(!spec.args.iter().any(|a| a == "--headless=new"));
        assert!(spec.args.iter().any(|a| a == "--remote-debugging-pipe"));
        for required in [
            "--ozone-platform=x11",
            "--kiosk",
            "--test-type",
            "--noerrdialogs",
            "--disable-infobars",
            "--disable-session-crashed-bubble",
            "--window-position=0,0",
            "--window-size=1920,1080",
        ] {
            assert!(
                spec.args.iter().any(|a| a == required),
                "missing expected X11 kiosk arg {required} in {:?}",
                spec.args
            );
        }

        // Headless mode (`x11_display: None`) keeps `--headless=new` without X11 kiosk flags.
        let headless_cfg = ChromiumLaunchConfig::hardened("https://app.internal/");
        let headless_spec = build_chromium_launch_spec(&headless_cfg).unwrap();
        assert!(headless_spec.args.iter().any(|a| a == "--headless=new"));
        for x11_only in [
            "--ozone-platform=x11",
            "--kiosk",
            "--test-type",
            "--noerrdialogs",
            "--disable-infobars",
            "--disable-session-crashed-bubble",
            "--window-position=0,0",
        ] {
            assert!(
                !headless_spec.args.iter().any(|a| a == x11_only),
                "unexpected X11-only arg {x11_only} in headless spec {:?}",
                headless_spec.args
            );
        }
    }

    fn make_flv_header() -> Vec<u8> {
        // "FLV", version 1, flags=0x01 (video), data_offset=9, PreviousTagSize0=0
        vec![
            b'F', b'L', b'V', 0x01, 0x01, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00,
        ]
    }

    fn make_flv_tag(tag_type: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut out = Vec::with_capacity(11 + len + 4);
        out.push(tag_type);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
        out.extend_from_slice(&[0u8; 7]); // timestamp + stream_id
        out.extend_from_slice(payload);
        let prev_size = (11 + len) as u32;
        out.extend_from_slice(&prev_size.to_be_bytes());
        out
    }

    fn make_avc_seq_header_tag(sps: &[u8], pps: &[u8]) -> Vec<u8> {
        let mut payload = vec![
            0x17, // keyframe (1) + AVC (7)
            0x00, // AVC sequence header
            0x00, 0x00, 0x00, // composition time
            0x01, // configurationVersion
            0x42, 0xC0, 0x1F, // profile/compat/level
            0xFF, // lengthSizeMinusOne = 3 (4-byte NAL length)
            0xE1, // numOfSequenceParameterSets = 1
        ];
        payload.extend_from_slice(&(sps.len() as u16).to_be_bytes());
        payload.extend_from_slice(sps);
        payload.push(0x01); // numOfPictureParameterSets = 1
        payload.extend_from_slice(&(pps.len() as u16).to_be_bytes());
        payload.extend_from_slice(pps);
        make_flv_tag(9, &payload)
    }

    fn make_avc_nalu_tag(keyframe: bool, nalus: &[&[u8]]) -> Vec<u8> {
        let mut payload = vec![
            if keyframe { 0x17 } else { 0x27 },
            0x01, // AVC NALU
            0x00,
            0x00,
            0x00,
        ];
        for nalu in nalus {
            payload.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
            payload.extend_from_slice(nalu);
        }
        make_flv_tag(9, &payload)
    }

    #[tokio::test]
    async fn flv_h264_reader_emits_immediately_without_next_tag_and_injects_sps_pps_on_idr() {
        let sps = [0x67, 0x42, 0xC0, 0x1F];
        let pps = [0x68, 0xCE, 0x3C, 0x80];
        let idr1 = [0x65, 0x88, 0x84, 0x21];
        let p1 = [0x41, 0x9A, 0x22, 0x33];
        let idr2 = [0x65, 0x88, 0xFF, 0x01];

        let (mut flv_tx, flv_rx) = tokio::io::duplex(8192);
        let (mut media_tx, mut media_rx) = tokio::io::duplex(8192);

        let server = tokio::spawn(async move {
            serve_flv_h264_stream(flv_rx, &mut media_tx, 1280, 720)
                .await
                .unwrap()
        });

        // Write header + onMetaData (skipped) + AVC sequence header + ONLY 1 IDR tag, keeping
        // the pipe open (NO subsequent tag and NO EOF). Frame 1 must arrive immediately (0-lookahead).
        flv_tx.write_all(&make_flv_header()).await.unwrap();
        flv_tx
            .write_all(&make_flv_tag(18, b"metadata"))
            .await
            .unwrap();
        flv_tx
            .write_all(&make_avc_seq_header_tag(&sps, &pps))
            .await
            .unwrap();
        flv_tx
            .write_all(&make_avc_nalu_tag(true, &[&idr1]))
            .await
            .unwrap();
        flv_tx.flush().await.unwrap();

        let f1 = tokio::time::timeout(Duration::from_secs(2), read_media_au_frame(&mut media_rx))
            .await
            .expect("first FLV frame must emit immediately without waiting for frame N+1")
            .unwrap()
            .unwrap();
        assert_eq!((f1.width, f1.height), (1280, 720));
        let mut expected_idr1 = Vec::new();
        expected_idr1.extend_from_slice(&[0, 0, 0, 1]);
        expected_idr1.extend_from_slice(&sps);
        expected_idr1.extend_from_slice(&[0, 0, 0, 1]);
        expected_idr1.extend_from_slice(&pps);
        expected_idr1.extend_from_slice(&[0, 0, 0, 1]);
        expected_idr1.extend_from_slice(&idr1);
        assert_eq!(f1.annex_b, expected_idr1);

        // Delta frame must NOT duplicate SPS/PPS and must also emit immediately.
        flv_tx
            .write_all(&make_avc_nalu_tag(false, &[&p1]))
            .await
            .unwrap();
        flv_tx.flush().await.unwrap();

        let f2 = tokio::time::timeout(Duration::from_secs(2), read_media_au_frame(&mut media_rx))
            .await
            .expect("delta FLV frame must emit immediately without waiting for frame N+1")
            .unwrap()
            .unwrap();
        assert_eq!(f2.annex_b, vec![0, 0, 0, 1, 0x41, 0x9A, 0x22, 0x33]);

        // Periodic IDR (e.g. -g 60) lacking in-band SPS/PPS must have cached [SPS][PPS] prepended.
        flv_tx
            .write_all(&make_avc_nalu_tag(true, &[&idr2]))
            .await
            .unwrap();
        flv_tx.flush().await.unwrap();

        let f3 = tokio::time::timeout(Duration::from_secs(2), read_media_au_frame(&mut media_rx))
            .await
            .expect("periodic IDR must emit immediately")
            .unwrap()
            .unwrap();
        let mut expected_idr2 = Vec::new();
        expected_idr2.extend_from_slice(&[0, 0, 0, 1]);
        expected_idr2.extend_from_slice(&sps);
        expected_idr2.extend_from_slice(&[0, 0, 0, 1]);
        expected_idr2.extend_from_slice(&pps);
        expected_idr2.extend_from_slice(&[0, 0, 0, 1]);
        expected_idr2.extend_from_slice(&idr2);
        assert_eq!(f3.annex_b, expected_idr2);

        drop(flv_tx);
        assert!(read_media_au_frame(&mut media_rx).await.unwrap().is_none());
        assert_eq!(server.await.unwrap(), 3);
    }

    #[tokio::test]
    async fn flv_h264_reader_rejects_tag_exceeding_max_media_au_bytes() {
        let mut stream = make_flv_header();
        let oversized = (MAX_MEDIA_AU_BYTES as u32) + 1;
        stream.push(9); // video tag
        stream.push(((oversized >> 16) & 0xFF) as u8);
        stream.push(((oversized >> 8) & 0xFF) as u8);
        stream.push((oversized & 0xFF) as u8);
        stream.extend_from_slice(&[0u8; 7]);

        let mut reader = FlvH264AuReader::new(std::io::Cursor::new(stream));
        let err = reader.next_au().await.unwrap_err();
        assert!(
            err.to_string().contains("MAX_MEDIA_AU_BYTES"),
            "unexpected error: {err}"
        );
    }

    /// NT-RES-05 + G-SEC-01 + G-SEC-03: With upload=false & download=false, SAS directories remain
    /// absent and StageUpload / PullDownload / CleanupUpload ALL fail closed with PolicyDisabled,
    /// while ResizeDisplay is accepted on the always-on vsock:3131 RPC handler.
    #[tokio::test]
    async fn nt_res_05_sas_disabled_fails_closed_while_resize_display_succeeds() {
        use crate::protocol::{
            GuestFileTransferErrorCode as ErrCode, GuestFileTransferRequest as Req,
            GuestFileTransferResponse as Resp,
        };

        assert_eq!(GUEST_FILE_TRANSFER_MAX_CONNS, 8);

        let tmp = tempfile::tempdir().unwrap();
        let sas_dir = tmp.path().join("sas-must-not-exist");
        let (resize_handle, mut resize_rx) =
            GuestDisplayResizeHandle::with_min_interval(1920, 1080, Duration::ZERO);

        let responder = tokio::spawn(async move {
            if let Some(cmd) = resize_rx.recv().await {
                let _ = cmd.reply.send(Ok(DisplayResizeOutcome {
                    width: cmd.width,
                    height: cmd.height,
                    reconfigured: true,
                }));
            }
        });

        let policy = GuestTransferPolicy {
            upload: false,
            download: false,
            ..Default::default()
        };
        let ft_cfg = GuestFileTransferConfig::from_session(sas_dir.clone(), &policy, 1000)
            .with_resize_controller(Some(resize_handle));

        let send_rpc = |req: Req, cfg: GuestFileTransferConfig| async move {
            let (mut client, server) = tokio::io::duplex(4096);
            let srv = tokio::spawn(async move {
                handle_file_transfer_stream(server, &cfg).await.unwrap();
            });
            write_frame(&mut client, &req).await.unwrap();
            let resp: Resp = read_frame(&mut client).await.unwrap().unwrap();
            srv.await.unwrap();
            resp
        };

        // StageUpload -> PolicyDisabled
        let stage_resp = send_rpc(
            Req::StageUpload {
                transfer_id: uuid::Uuid::new_v4(),
                filename: "report.pdf".to_owned(),
                size_bytes: 128,
            },
            ft_cfg.clone(),
        )
        .await;
        assert!(matches!(
            stage_resp,
            Resp::Error {
                code: ErrCode::PolicyDisabled,
                ..
            }
        ));

        // PullDownload -> PolicyDisabled
        let pull_resp = send_rpc(
            Req::PullDownload {
                guid: "dl-1234".to_owned(),
                max_bytes: 1024,
            },
            ft_cfg.clone(),
        )
        .await;
        assert!(matches!(
            pull_resp,
            Resp::Error {
                code: ErrCode::PolicyDisabled,
                ..
            }
        ));

        // CleanupUpload -> PolicyDisabled (G-SEC-01)
        let cleanup_resp = send_rpc(
            Req::CleanupUpload {
                transfer_id: uuid::Uuid::new_v4(),
            },
            ft_cfg.clone(),
        )
        .await;
        assert!(matches!(
            cleanup_resp,
            Resp::Error {
                code: ErrCode::PolicyDisabled,
                ..
            }
        ));

        // SAS directories must NOT have been created.
        assert!(!sas_dir.join(GUEST_SAS_IN_SUBDIR).exists());
        assert!(!sas_dir.join(GUEST_SAS_OUT_SUBDIR).exists());

        // ResizeDisplay -> DisplayResized
        let resize_resp = send_rpc(
            Req::ResizeDisplay {
                width: 1600,
                height: 900,
            },
            ft_cfg,
        )
        .await;
        assert_eq!(
            resize_resp,
            Resp::DisplayResized {
                width: 1600,
                height: 900,
            }
        );

        responder.await.unwrap();
    }

    /// NT-RES-06 + G-SEC-02 + G-SEC-04: Reject odd / out-of-range dimensions without touching
    /// ffmpeg, enforce safe non-panicking viewport clamping, and enforce 400ms / try_lock rate limit.
    #[tokio::test]
    async fn nt_res_06_bounds_clamping_invalid_resize_and_rate_limiting() {
        use crate::protocol::{
            GuestFileTransferErrorCode as ErrCode, GuestFileTransferRequest as Req,
            GuestFileTransferResponse as Resp,
        };

        // G-SEC-02: Oversized viewport_width=7680 with smaller max_viewport_width=1280 must never panic.
        assert_eq!(
            resolve_guest_viewport_bounds(Some(7680), Some(4320), Some(1280), Some(720)),
            ((2560, 1440), (2560, 1440))
        );
        // Undersized viewport clamps up to 320x240 while preserving larger max ceiling.
        assert_eq!(
            resolve_guest_viewport_bounds(Some(100), Some(100), Some(1920), Some(1080)),
            ((320, 240), (1920, 1080))
        );
        // Odd dimensions align down to even.
        assert_eq!(
            resolve_guest_viewport_bounds(Some(1365), Some(767), Some(1921), Some(1081)),
            ((1364, 766), (1920, 1080))
        );
        // Defaults when None.
        assert_eq!(
            resolve_guest_viewport_bounds(None, None, None, None),
            ((1920, 1080), (1920, 1080))
        );

        let tmp = tempfile::tempdir().unwrap();
        let (resize_handle, mut resize_rx) =
            GuestDisplayResizeHandle::with_min_interval(1920, 1080, Duration::from_millis(400));
        let ft_cfg = GuestFileTransferConfig::from_session(
            tmp.path().to_path_buf(),
            &GuestTransferPolicy::default(),
            1000,
        )
        .with_resize_controller(Some(resize_handle.clone()));

        // Invalid requests: odd, below 320x240, above max_viewport.
        for (w, h) in [
            (0, 0),
            (318, 240),
            (320, 238),
            (1365, 768),
            (1280, 767),
            (1922, 1080),
            (1920, 1082),
        ] {
            let (mut client, server) = tokio::io::duplex(4096);
            let cfg_clone = ft_cfg.clone();
            let srv = tokio::spawn(async move {
                handle_file_transfer_stream(server, &cfg_clone)
                    .await
                    .unwrap();
            });
            write_frame(
                &mut client,
                &Req::ResizeDisplay {
                    width: w,
                    height: h,
                },
            )
            .await
            .unwrap();
            let resp: Resp = read_frame(&mut client).await.unwrap().unwrap();
            srv.await.unwrap();
            assert!(
                matches!(
                    resp,
                    Resp::Error {
                        code: ErrCode::InvalidRequest,
                        ..
                    }
                ),
                "expected InvalidRequest for {w}x{h}, got {resp:?}"
            );
        }
        // None of the invalid requests should have reached the media loop.
        assert!(resize_rx.try_recv().is_err());

        // G-SEC-04: Concurrent request while one hot-swap is in flight -> immediate RateLimited via try_lock.
        let h1 = resize_handle.clone();
        let in_flight = tokio::spawn(async move { h1.request_resize(1280, 720).await });
        let first_cmd = tokio::time::timeout(Duration::from_secs(2), resize_rx.recv())
            .await
            .unwrap()
            .unwrap();

        let concurrent_err = resize_handle.request_resize(1600, 900).await.unwrap_err();
        assert_eq!(concurrent_err.0, ErrCode::RateLimited);

        let _ = first_cmd.reply.send(Ok(DisplayResizeOutcome {
            width: 1280,
            height: 720,
            reconfigured: true,
        }));
        assert_eq!(in_flight.await.unwrap().unwrap(), (1280, 720));

        // Immediate follow-up within 400ms -> RateLimited.
        let burst_err = resize_handle.request_resize(1600, 900).await.unwrap_err();
        assert_eq!(burst_err.0, ErrCode::RateLimited);
    }

    /// NT-RES-07: Persistent `vsock:3130` FLV hot-swap across resolutions with monotonic
    /// `timestamp_ms`, zero-zombie child termination, idempotent no-op, and automatic rollback
    /// to `(prev_w, prev_h)` when the new `ffmpeg` fails to emit an AU.
    #[tokio::test]
    async fn nt_res_07_live_flv_hotswap_monotonic_timestamp_and_rollback() {
        use crate::protocol::GuestFileTransferErrorCode as ErrCode;

        let tmp = tempfile::tempdir().unwrap();
        let flv_fixture_path = tmp.path().join("sample.flv");
        let sps = [0x67, 0x42, 0xC0, 0x1F];
        let pps = [0x68, 0xCE, 0x3C, 0x80];
        let idr = [0x65, 0x88, 0x84, 0x21];
        let mut flv_bytes = make_flv_header();
        flv_bytes.extend_from_slice(&make_avc_seq_header_tag(&sps, &pps));
        flv_bytes.extend_from_slice(&make_avc_nalu_tag(true, &[&idr]));
        fs::write(&flv_fixture_path, &flv_bytes).unwrap();

        // Mock ffmpeg script:
        // - Fails immediately (exit 1) when asked for 1600x900 (simulating encoder failure).
        // - Otherwise writes the valid FLV fixture to stdout and sleeps until SIGTERM.
        let mock_ffmpeg = tmp.path().join("mock-ffmpeg.sh");
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"1600x900\" ]; then\n\
               echo 'simulated ffmpeg failure' >&2\n\
               exit 1\n\
             fi\n\
             cat '{}'\n\
             exec sleep 30\n",
            flv_fixture_path.display()
        );
        fs::write(&mock_ffmpeg, script).unwrap();
        fs::set_permissions(&mock_ffmpeg, fs::Permissions::from_mode(0o755)).unwrap();

        let (media_tx, mut media_rx) = tokio::io::duplex(64 * 1024);
        let (resize_handle, resize_rx) =
            GuestDisplayResizeHandle::with_min_interval(1920, 1080, Duration::ZERO);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut cap_cfg = H264CaptureConfig::new(960, 600);
        cap_cfg.max_width = 1920;
        cap_cfg.max_height = 1080;
        cap_cfg.ffmpeg_binary = mock_ffmpeg.clone();
        cap_cfg.xrandr_binary = tmp.path().join("nonexistent-xrandr");

        let media_task = tokio::spawn(async move {
            run_live_flv_media_loop_with_spawners(
                media_tx,
                cap_cfg,
                resize_rx,
                shutdown_rx,
                Duration::from_millis(200),
                Duration::from_millis(1500),
                |cfg| {
                    let mut cmd = StdCommand::new(&cfg.ffmpeg_binary);
                    cmd.arg(format!("{}x{}", cfg.width, cfg.height));
                    cmd.stdin(Stdio::null());
                    cmd.stdout(Stdio::piped());
                    cmd.stderr(Stdio::piped());
                    Ok(cmd)
                },
                build_xrandr_command,
            )
            .await
        });

        // 1. Initial AU at 960x600.
        let f1 = tokio::time::timeout(Duration::from_secs(3), read_media_au_frame(&mut media_rx))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!((f1.width, f1.height), (960, 600));
        assert!(f1.annex_b.starts_with(&[0, 0, 0, 1, 0x67]));

        // 2. Idempotent no-op resize to 960x600 succeeds immediately.
        assert_eq!(
            resize_handle.request_resize(960, 600).await.unwrap(),
            (960, 600)
        );

        // Sleep briefly so monotonic timestamp strictly advances.
        tokio::time::sleep(Duration::from_millis(15)).await;

        // 3. Hot-swap to 1280x720 on the SAME open media_stream.
        assert_eq!(
            resize_handle.request_resize(1280, 720).await.unwrap(),
            (1280, 720)
        );
        let f2 = tokio::time::timeout(Duration::from_secs(3), read_media_au_frame(&mut media_rx))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!((f2.width, f2.height), (1280, 720));
        assert!(
            f2.timestamp_ms >= f1.timestamp_ms && f2.timestamp_ms > 0,
            "timestamp_ms must remain monotonic across hot-swap: f1={} f2={}",
            f1.timestamp_ms,
            f2.timestamp_ms
        );

        tokio::time::sleep(Duration::from_millis(15)).await;

        // 4. Failing hot-swap to 1600x900 returns EncoderReconfigureFailed AND rolls back to 1280x720.
        let err = resize_handle.request_resize(1600, 900).await.unwrap_err();
        assert_eq!(err.0, ErrCode::EncoderReconfigureFailed);

        let f3 = tokio::time::timeout(Duration::from_secs(3), read_media_au_frame(&mut media_rx))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!((f3.width, f3.height), (1280, 720));
        assert!(
            f3.timestamp_ms >= f2.timestamp_ms,
            "timestamp_ms must remain monotonic after rollback: f2={} f3={}",
            f2.timestamp_ms,
            f3.timestamp_ms
        );

        let _ = shutdown_tx.send(true);
        let frames_written = media_task.await.unwrap().unwrap();
        assert!(frames_written >= 3);
    }

    /// NT-RES-08 + G-SEC-04: Xvfb/ffmpeg/xrandr command builders enforce non-root UID/GID, valid
    /// DISPLAY, `+extension RANDR`, `:99+0,0`, custom VBV bitrate, and xrandr timeout reaping (0 zombies).
    #[tokio::test]
    async fn nt_res_08_command_hardening_and_xrandr_timeout_zero_zombie() {
        let mut cfg = H264CaptureConfig::new(960, 600);
        cfg.max_width = 2560;
        cfg.max_height = 1440;
        cfg.bitrate_kbps = 6000;

        // Xvfb uses max_width x max_height + RANDR extension.
        let xvfb_cmd = build_xvfb_command(&cfg).unwrap();
        let xvfb_args: Vec<String> = xvfb_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(xvfb_args.iter().any(|a| a == "2560x1440x24"));
        assert!(xvfb_args.windows(2).any(|w| w == ["+extension", "RANDR"]));
        assert!(xvfb_args.windows(2).any(|w| w == ["-nolisten", "tcp"]));

        // ffmpeg uses `:99+0,0` and configurable VBV bitrate.
        let ff_args = build_ffmpeg_x11grab_args(&cfg).unwrap();
        assert!(ff_args.windows(2).any(|w| w == ["-i", ":99+0,0"]));
        assert!(ff_args.windows(2).any(|w| w == ["-maxrate", "6000k"]));
        assert!(ff_args.windows(2).any(|w| w == ["-bufsize", "6000k"]));

        // xrandr builder checks args and rejects uid=0, gid=0, odd dims, and bad DISPLAY.
        let xr_cmd = build_xrandr_command(&cfg, 1600, 900).unwrap();
        let xr_args: Vec<String> = xr_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(xr_args, vec!["-display", ":99", "--fb", "1600x900"]);

        assert!(build_xrandr_command(&cfg, 1601, 900).is_err());
        assert!(build_xrandr_command(&cfg, 0, 900).is_err());

        let mut root_uid = cfg.clone();
        root_uid.uid = 0;
        assert!(build_xrandr_command(&root_uid, 1600, 900).is_err());
        assert!(build_ffmpeg_command(&root_uid).is_err());

        let mut root_gid = cfg.clone();
        root_gid.gid = 0;
        assert!(build_xrandr_command(&root_gid, 1600, 900).is_err());
        assert!(build_ffmpeg_command(&root_gid).is_err());

        let mut bad_display = cfg.clone();
        bad_display.display = "tcp/evil:99".to_owned();
        assert!(build_xrandr_command(&bad_display, 1600, 900).is_err());
        assert!(build_ffmpeg_command(&bad_display).is_err());

        // G-SEC-04: Hanging xrandr is explicitly reaped on timeout (0 zombies).
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("xrandr.pid");
        let hang_xrandr = tmp.path().join("hang-xrandr.sh");
        fs::write(
            &hang_xrandr,
            format!("#!/bin/sh\necho $$ > '{}'\nexec sleep 30\n", pid_file.display()),
        )
        .unwrap();
        fs::set_permissions(&hang_xrandr, fs::Permissions::from_mode(0o755)).unwrap();

        let mut xr_cfg = cfg;
        xr_cfg.xrandr_binary = hang_xrandr.clone();
        run_xrandr_best_effort_with_builder(
            &xr_cfg,
            1280,
            720,
            Duration::from_millis(120),
            |c, _, _| {
                let mut cmd = StdCommand::new(&c.xrandr_binary);
                cmd.stdin(Stdio::null());
                cmd.stdout(Stdio::null());
                cmd.stderr(Stdio::null());
                Ok(cmd)
            },
        )
        .await;

        if let Ok(pid_str) = fs::read_to_string(&pid_file)
            && let Ok(pid) = pid_str.trim().parse::<u32>()
        {
            let proc_stat = PathBuf::from(format!("/proc/{pid}/stat"));
            assert!(
                !proc_stat.exists(),
                "timed-out xrandr PID {pid} must be terminated and reaped (0 zombies)"
            );
        }
    }

    /// NT-RES-11: `"about:blank"` URL boundary — `validate_target_url` / `apply_guest_session_files`
    /// reject `"about:blank"` and non-http(s) schemes fail-closed, while `build_chromium_launch_spec`
    /// allows exact `"about:blank"` (and valid http/https) and rejects all other schemes/variants.
    #[test]
    fn nt_res_11_about_blank_url_validation_boundary() {
        // Handshake `validate_target_url` rejects about:blank and all dangerous schemes.
        for rejected in [
            "about:blank",
            "about:blank#x",
            "about:srcdoc",
            "file:///etc/passwd",
            "chrome://version",
            "javascript:alert(1)",
        ] {
            assert!(
                validate_target_url(rejected).is_err(),
                "validate_target_url must reject {rejected:?}"
            );
        }

        // `apply_guest_session_files` must also reject `"about:blank"` in GuestSessionConfig.
        let tmp = tempfile::tempdir().unwrap();
        let paths = GuestFsPaths {
            policy_dir: tmp.path().join("policy"),
            ca_cert_path: tmp.path().join("ca.pem"),
        };
        let bad_session = GuestSessionConfig {
            session_id: uuid::Uuid::new_v4(),
            target_url: "about:blank".to_owned(),
            transfer_policy: GuestTransferPolicy::default(),
            custom_ca_pem: None,
            viewport_width: Some(1280),
            viewport_height: Some(720),
            h264_capture: true,
            max_viewport_width: Some(1920),
            max_viewport_height: Some(1080),
            h264_bitrate_kbps: Some(4000),
        };
        assert!(apply_guest_session_files(&bad_session, &paths, DEFAULT_GUEST_PROXY_ADDR).is_err());

        // `build_chromium_launch_spec` accepts exact `"about:blank"` and valid https://.
        let blank_cfg = ChromiumLaunchConfig::hardened("about:blank");
        let blank_spec = build_chromium_launch_spec(&blank_cfg).unwrap();
        assert_eq!(blank_spec.args.last().map(String::as_str), Some("about:blank"));

        let https_cfg = ChromiumLaunchConfig::hardened("https://app.internal/");
        assert!(build_chromium_launch_spec(&https_cfg).is_ok());

        // `build_chromium_launch_spec` rejects all non-exact about:* and dangerous schemes.
        for rejected in [
            "about:blank#x",
            "about:srcdoc",
            " about:blank",
            "about:blank ",
            "file:///etc/passwd",
            "chrome://version",
            "javascript:alert(1)",
        ] {
            let cfg = ChromiumLaunchConfig::hardened(rejected);
            assert!(
                build_chromium_launch_spec(&cfg).is_err(),
                "build_chromium_launch_spec must reject {rejected:?}"
            );
        }
    }
}

/// Outcome returned by the live guest media controller after handling a `ResizeDisplay` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayResizeOutcome {
    pub width: u16,
    pub height: u16,
    /// `true` when an actual `ffmpeg` hot-swap was executed; `false` on an idempotent no-op.
    pub reconfigured: bool,
}

/// Command sent from a `vsock:3131` `ResizeDisplay` RPC handler to the live guest media loop.
#[derive(Debug)]
pub struct DisplayResizeCommand {
    pub width: u16,
    pub height: u16,
    pub reply: tokio::sync::oneshot::Sender<
        Result<DisplayResizeOutcome, (crate::protocol::GuestFileTransferErrorCode, String)>,
    >,
}

/// Cloneable handle shared with `vsock:3131` RPC workers to validate, rate-limit, serialize
/// (`try_lock`, `G-SEC-04`), and forward `ResizeDisplay` requests to the live `ffmpeg` media loop.
#[derive(Debug, Clone)]
pub struct GuestDisplayResizeHandle {
    max_width: u16,
    max_height: u16,
    min_interval: Duration,
    resize_lock: Arc<tokio::sync::Mutex<Option<Instant>>>,
    cmd_tx: tokio::sync::mpsc::Sender<DisplayResizeCommand>,
}

impl GuestDisplayResizeHandle {
    /// Creates a `(handle, receiver)` pair bounded to `[MIN_GUEST_VIEWPORT_WIDTH x MIN_GUEST_VIEWPORT_HEIGHT, max_w x max_h]`
    /// with the default `400 ms` guest anti-DoS floor.
    pub fn new(
        max_width: u16,
        max_height: u16,
    ) -> (Self, tokio::sync::mpsc::Receiver<DisplayResizeCommand>) {
        Self::with_min_interval(max_width, max_height, GUEST_RESIZE_MIN_INTERVAL)
    }

    /// Creates a `(handle, receiver)` pair with a custom minimum interval (useful in tests).
    pub fn with_min_interval(
        max_width: u16,
        max_height: u16,
        min_interval: Duration,
    ) -> (Self, tokio::sync::mpsc::Receiver<DisplayResizeCommand>) {
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(4);
        (
            Self {
                max_width,
                max_height,
                min_interval,
                resize_lock: Arc::new(tokio::sync::Mutex::new(None)),
                cmd_tx,
            },
            cmd_rx,
        )
    }

    /// Validates dimensions, enforces the non-blocking `try_lock` concurrency guard and
    /// `min_interval` anti-DoS floor, and awaits the live media loop's hot-swap result.
    pub async fn request_resize(
        &self,
        width: u16,
        height: u16,
    ) -> Result<(u16, u16), (crate::protocol::GuestFileTransferErrorCode, String)> {
        use crate::protocol::GuestFileTransferErrorCode as ErrCode;

        if width < MIN_GUEST_VIEWPORT_WIDTH || height < MIN_GUEST_VIEWPORT_HEIGHT {
            return Err((
                ErrCode::InvalidRequest,
                format!(
                    "resize dimensions {width}x{height} below minimum {MIN_GUEST_VIEWPORT_WIDTH}x{MIN_GUEST_VIEWPORT_HEIGHT}"
                ),
            ));
        }
        if width % 2 != 0 || height % 2 != 0 {
            return Err((
                ErrCode::InvalidRequest,
                format!("resize dimensions {width}x{height} must be even for yuv420p"),
            ));
        }
        if width > self.max_width || height > self.max_height {
            return Err((
                ErrCode::InvalidRequest,
                format!(
                    "resize dimensions {width}x{height} exceed pre-allocated Xvfb ceiling {}x{}",
                    self.max_width, self.max_height
                ),
            ));
        }

        let Ok(mut last_resize_guard) = self.resize_lock.try_lock() else {
            return Err((
                ErrCode::RateLimited,
                "display resize already in progress".to_owned(),
            ));
        };

        if let Some(last) = *last_resize_guard
            && last.elapsed() < self.min_interval
        {
            return Err((
                ErrCode::RateLimited,
                "display resize rate limit exceeded".to_owned(),
            ));
        }

        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if self
            .cmd_tx
            .send(DisplayResizeCommand {
                width,
                height,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return Err((
                ErrCode::EncoderReconfigureFailed,
                "live media pipeline is not active".to_owned(),
            ));
        }

        let outcome = match reply_rx.await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => {
                *last_resize_guard = Some(Instant::now());
                return Err(err);
            }
            Err(_) => {
                *last_resize_guard = Some(Instant::now());
                return Err((
                    ErrCode::EncoderReconfigureFailed,
                    "live media pipeline closed during reconfigure".to_owned(),
                ));
            }
        };

        if outcome.reconfigured {
            *last_resize_guard = Some(Instant::now());
        }
        Ok((outcome.width, outcome.height))
    }
}

/// Runs best-effort `xrandr -display <display> --fb <width>x<height>` with privilege drop,
/// seccomp-BPF, and strict timeout + explicit reaping (`G-SEC-04`, `0` zombie processes).
/// Any missing binary, non-zero exit, or timeout is logged and non-fatal on pre-allocated `Xvfb`.
pub async fn run_xrandr_best_effort(
    cfg: &H264CaptureConfig,
    width: u16,
    height: u16,
    timeout: Duration,
) {
    run_xrandr_best_effort_with_builder(cfg, width, height, timeout, build_xrandr_command).await;
}

/// Testable variant of [`run_xrandr_best_effort`] accepting a custom command builder.
pub async fn run_xrandr_best_effort_with_builder<F>(
    cfg: &H264CaptureConfig,
    width: u16,
    height: u16,
    timeout: Duration,
    build_cmd: F,
) where
    F: FnOnce(&H264CaptureConfig, u16, u16) -> Result<StdCommand, BrokerError>,
{
    if find_binary_in_path(&cfg.xrandr_binary).is_none() {
        tracing::debug!(
            binary = %cfg.xrandr_binary.display(),
            "xrandr not found in PATH; skipping best-effort RANDR framebuffer resize"
        );
        return;
    }
    let cmd = match build_cmd(cfg, width, height) {
        Ok(cmd) => cmd,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "Failed to build xrandr command; continuing without RANDR resize"
            );
            return;
        }
    };
    let mut child = match tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            tracing::debug!(
                error = %err,
                "Failed to spawn xrandr; continuing without RANDR resize"
            );
            return;
        }
    };

    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            if !status.success() {
                tracing::debug!(
                    status = %status,
                    width,
                    height,
                    "xrandr exited non-zero (non-fatal on pre-allocated Xvfb)"
                );
            }
        }
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "Error waiting for xrandr; reaping child");
            let _ = terminate_child_gracefully(&mut child, GUEST_FFMPEG_TERMINATE_GRACE).await;
        }
        Err(_) => {
            tracing::warn!(
                timeout_ms = timeout.as_millis(),
                width,
                height,
                "xrandr timed out; terminating and reaping child"
            );
            let _ = terminate_child_gracefully(&mut child, GUEST_FFMPEG_TERMINATE_GRACE).await;
        }
    }
}

struct ActiveFfmpeg {
    child: tokio::process::Child,
    au_rx: tokio::sync::mpsc::Receiver<Result<Option<Vec<u8>>, BrokerError>>,
    reader_task: JoinHandle<()>,
    stderr_task: Option<JoinHandle<Vec<u8>>>,
    width: u16,
    height: u16,
}

struct SpawnedRawFfmpeg {
    child: tokio::process::Child,
    reader: FlvH264AuReader<tokio::process::ChildStdout>,
    stderr_task: Option<JoinHandle<Vec<u8>>>,
    width: u16,
    height: u16,
}

impl SpawnedRawFfmpeg {
    fn into_active(self) -> ActiveFfmpeg {
        let (au_tx, au_rx) = tokio::sync::mpsc::channel(4);
        let mut reader = self.reader;
        let reader_task = tokio::spawn(async move {
            loop {
                match reader.next_au().await {
                    Ok(Some(au)) => {
                        if au_tx.send(Ok(Some(au))).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        let _ = au_tx.send(Ok(None)).await;
                        break;
                    }
                    Err(err) => {
                        let _ = au_tx.send(Err(err)).await;
                        break;
                    }
                }
            }
        });
        ActiveFfmpeg {
            child: self.child,
            au_rx,
            reader_task,
            stderr_task: self.stderr_task,
            width: self.width,
            height: self.height,
        }
    }

    async fn stop(mut self, grace: Duration) -> (std::io::Result<ExitStatus>, Vec<u8>) {
        drop(self.reader);
        let status = terminate_child_gracefully(&mut self.child, grace).await;
        let stderr_bytes = collect_stderr_task(self.stderr_task).await;
        (status, stderr_bytes)
    }
}

impl ActiveFfmpeg {
    async fn stop(mut self, grace: Duration) -> (std::io::Result<ExitStatus>, Vec<u8>) {
        self.reader_task.abort();
        let _ = self.reader_task.await;
        drop(self.au_rx);
        let status = terminate_child_gracefully(&mut self.child, grace).await;
        let stderr_bytes = collect_stderr_task(self.stderr_task).await;
        (status, stderr_bytes)
    }
}

async fn collect_stderr_task(stderr_task: Option<JoinHandle<Vec<u8>>>) -> Vec<u8> {
    if let Some(mut handle) = stderr_task {
        if let Ok(Ok(bytes)) = tokio::time::timeout(Duration::from_millis(500), &mut handle).await {
            bytes
        } else {
            handle.abort();
            Vec::new()
        }
    } else {
        Vec::new()
    }
}

fn spawn_raw_ffmpeg<F>(
    base_cfg: &H264CaptureConfig,
    width: u16,
    height: u16,
    ffmpeg_builder: &mut F,
) -> Result<SpawnedRawFfmpeg, BrokerError>
where
    F: FnMut(&H264CaptureConfig) -> Result<StdCommand, BrokerError>,
{
    let mut cfg = base_cfg.clone();
    cfg.width = width;
    cfg.height = height;
    let cmd = ffmpeg_builder(&cfg)?;
    let mut child = tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .spawn()?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.start_kill();
        return Err(BrokerError::GuestConfig(
            "spawned ffmpeg child missing piped stdout".to_owned(),
        ));
    };
    let stderr_task = child.stderr.take().map(|stderr| {
        tokio::spawn(async move {
            let mut captured = Vec::new();
            let _ = stderr
                .take(FFMPEG_STDERR_MAX_BYTES)
                .read_to_end(&mut captured)
                .await;
            captured
        })
    });
    Ok(SpawnedRawFfmpeg {
        child,
        reader: FlvH264AuReader::new(stdout),
        stderr_task,
        width,
        height,
    })
}

fn next_monotonic_timestamp_ms(session_started: Instant, last_ts_ms: &mut u32) -> u32 {
    let elapsed_ms = u32::try_from(session_started.elapsed().as_millis()).unwrap_or(u32::MAX);
    let ts = elapsed_ms.max(*last_ts_ms);
    *last_ts_ms = ts;
    ts
}

/// Runs the persistent `vsock:3130` live FLV H.264 media loop supporting hot-swap `ResizeDisplay`
/// reconfigurations without closing `media_stream`, with session-monotonic `timestamp_ms`,
/// best-effort hardened `xrandr`, zero-zombie `ffmpeg` lifecycle, and automatic rollback to
/// `(prev_w, prev_h)` on reconfiguration failure (`NT-RES-07`).
pub async fn run_live_flv_media_loop<W>(
    media_stream: W,
    initial_cfg: H264CaptureConfig,
    resize_rx: tokio::sync::mpsc::Receiver<DisplayResizeCommand>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<u64, BrokerError>
where
    W: AsyncWrite + Unpin,
{
    run_live_flv_media_loop_with_spawners(
        media_stream,
        initial_cfg,
        resize_rx,
        shutdown_rx,
        GUEST_XRANDR_TIMEOUT,
        GUEST_FIRST_AU_TIMEOUT,
        build_ffmpeg_command,
        build_xrandr_command,
    )
    .await
}

/// Testable variant of [`run_live_flv_media_loop`] with injectable `ffmpeg`/`xrandr` command
/// builders and timeouts.
#[allow(clippy::too_many_arguments)]
pub async fn run_live_flv_media_loop_with_spawners<W, Ff, Xr>(
    mut media_stream: W,
    initial_cfg: H264CaptureConfig,
    mut resize_rx: tokio::sync::mpsc::Receiver<DisplayResizeCommand>,
    mut shutdown_rx: watch::Receiver<bool>,
    xrandr_timeout: Duration,
    first_au_timeout: Duration,
    mut ffmpeg_builder: Ff,
    mut xrandr_builder: Xr,
) -> Result<u64, BrokerError>
where
    W: AsyncWrite + Unpin,
    Ff: FnMut(&H264CaptureConfig) -> Result<StdCommand, BrokerError>,
    Xr: FnMut(&H264CaptureConfig, u16, u16) -> Result<StdCommand, BrokerError>,
{
    use crate::protocol::GuestFileTransferErrorCode as ErrCode;

    let session_started = Instant::now();
    let mut last_ts_ms: u32 = 0;
    let mut frames_written: u64 = 0;

    let mut active = spawn_raw_ffmpeg(
        &initial_cfg,
        initial_cfg.width,
        initial_cfg.height,
        &mut ffmpeg_builder,
    )?
    .into_active();

    let mut resize_rx_open = true;
    let mut ended_before_shutdown = false;
    let mut stream_err: Option<BrokerError> = None;

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            maybe_cmd = resize_rx.recv(), if resize_rx_open => {
                let Some(cmd) = maybe_cmd else {
                    resize_rx_open = false;
                    continue;
                };

                // 1. Idempotent no-op when dimensions are unchanged and ffmpeg is alive.
                if cmd.width == active.width
                    && cmd.height == active.height
                    && matches!(active.child.try_wait(), Ok(None))
                {
                    let _ = cmd.reply.send(Ok(DisplayResizeOutcome {
                        width: active.width,
                        height: active.height,
                        reconfigured: false,
                    }));
                    continue;
                }

                let (prev_w, prev_h) = (active.width, active.height);

                // 2. Gracefully terminate & reap old ffmpeg (0 zombies, <= 1 live ffmpeg).
                let _ = active.stop(GUEST_FFMPEG_TERMINATE_GRACE).await;

                // 3. Best-effort hardened xrandr --fb (non-fatal on pre-allocated Xvfb).
                run_xrandr_best_effort_with_builder(
                    &initial_cfg,
                    cmd.width,
                    cmd.height,
                    xrandr_timeout,
                    &mut xrandr_builder,
                )
                .await;

                // 4. Spawn new ffmpeg and wait for its first [SPS][PPS][IDR] AU within timeout.
                let attempt: Result<(SpawnedRawFfmpeg, Vec<u8>), String> = async {
                    let mut next = spawn_raw_ffmpeg(
                        &initial_cfg,
                        cmd.width,
                        cmd.height,
                        &mut ffmpeg_builder,
                    )
                    .map_err(|err| {
                        format!(
                            "failed to spawn ffmpeg at {}x{}: {err}",
                            cmd.width, cmd.height
                        )
                    })?;
                    match tokio::time::timeout(first_au_timeout, next.reader.next_au()).await {
                        Ok(Ok(Some(first_au))) => Ok((next, first_au)),
                        Ok(Ok(None)) => {
                            let _ = next.stop(GUEST_FFMPEG_TERMINATE_GRACE).await;
                            Err(format!(
                                "ffmpeg exited before emitting first AU at {}x{}",
                                cmd.width, cmd.height
                            ))
                        }
                        Ok(Err(err)) => {
                            let _ = next.stop(GUEST_FFMPEG_TERMINATE_GRACE).await;
                            Err(format!(
                                "ffmpeg FLV read error at {}x{}: {err}",
                                cmd.width, cmd.height
                            ))
                        }
                        Err(_) => {
                            let _ = next.stop(GUEST_FFMPEG_TERMINATE_GRACE).await;
                            Err(format!(
                                "timed out waiting for first AU at {}x{}",
                                cmd.width, cmd.height
                            ))
                        }
                    }
                }
                .await;

                match attempt {
                    Ok((next_raw, first_au)) => {
                        let ts = next_monotonic_timestamp_ms(session_started, &mut last_ts_ms);
                        let frame = GuestMediaAuFrame {
                            width: cmd.width,
                            height: cmd.height,
                            timestamp_ms: ts,
                            annex_b: first_au,
                        };
                        if let Err(err) = write_media_au_frame(&mut media_stream, &frame).await {
                            let _ = next_raw.stop(GUEST_FFMPEG_TERMINATE_GRACE).await;
                            let _ = cmd.reply.send(Err((
                                ErrCode::EncoderReconfigureFailed,
                                format!("failed writing first AU after resize: {err}"),
                            )));
                            if let BrokerError::Io(ref io_err) = err
                                && is_benign_close(io_err)
                            {
                                return Ok(frames_written);
                            }
                            return Err(err);
                        }
                        let _ = media_stream.flush().await;
                        frames_written = frames_written.saturating_add(1);
                        active = next_raw.into_active();
                        let _ = cmd.reply.send(Ok(DisplayResizeOutcome {
                            width: cmd.width,
                            height: cmd.height,
                            reconfigured: true,
                        }));
                    }
                    Err(err_msg) => {
                        // 5. Automatic fail-safe rollback to (prev_w, prev_h).
                        tracing::warn!(
                            error = %err_msg,
                            requested_w = cmd.width,
                            requested_h = cmd.height,
                            prev_w,
                            prev_h,
                            "Guest ffmpeg reconfigure failed; rolling back to previous dimensions"
                        );
                        run_xrandr_best_effort_with_builder(
                            &initial_cfg,
                            prev_w,
                            prev_h,
                            xrandr_timeout,
                            &mut xrandr_builder,
                        )
                        .await;

                        match spawn_raw_ffmpeg(&initial_cfg, prev_w, prev_h, &mut ffmpeg_builder) {
                            Ok(rolled_back) => {
                                active = rolled_back.into_active();
                                let _ = cmd
                                    .reply
                                    .send(Err((ErrCode::EncoderReconfigureFailed, err_msg)));
                            }
                            Err(rb_err) => {
                                let _ = cmd.reply.send(Err((
                                    ErrCode::EncoderReconfigureFailed,
                                    format!("{err_msg}; rollback also failed: {rb_err}"),
                                )));
                                return Err(rb_err);
                            }
                        }
                    }
                }
            }
            maybe_au = active.au_rx.recv() => {
                match maybe_au {
                    Some(Ok(Some(annex_b))) => {
                        let ts = next_monotonic_timestamp_ms(session_started, &mut last_ts_ms);
                        let frame = GuestMediaAuFrame {
                            width: active.width,
                            height: active.height,
                            timestamp_ms: ts,
                            annex_b,
                        };
                        if let Err(err) = write_media_au_frame(&mut media_stream, &frame).await {
                            let _ = active.stop(GUEST_FFMPEG_TERMINATE_GRACE).await;
                            if let BrokerError::Io(ref io_err) = err
                                && is_benign_close(io_err)
                            {
                                return Ok(frames_written);
                            }
                            return Err(err);
                        }
                        frames_written = frames_written.saturating_add(1);
                    }
                    Some(Ok(None)) | None => {
                        ended_before_shutdown = true;
                        break;
                    }
                    Some(Err(err)) => {
                        ended_before_shutdown = true;
                        stream_err = Some(err);
                        break;
                    }
                }
            }
        }
    }

    let (exit_status, stderr_bytes) = active.stop(GUEST_FFMPEG_TERMINATE_GRACE).await;
    let _ = media_stream.flush().await;

    if ended_before_shutdown {
        let exit_failed = match &exit_status {
            Ok(status) => !status.success(),
            Err(_) => true,
        };
        if exit_failed || stream_err.is_some() || !stderr_bytes.is_empty() {
            let stderr_text = String::from_utf8_lossy(&stderr_bytes);
            tracing::warn!(
                status = ?exit_status.ok(),
                error = ?stream_err,
                stderr = %stderr_text.trim(),
                "Guest ffmpeg capture exited unexpectedly"
            );
        }
    }

    if let Some(err) = stream_err {
        return Err(err);
    }
    Ok(frames_written)
}

/// Runtime parameters governing the guest-side `vsock:3131` RPC handler (SAS file transfers +
/// optional live display resize controller).
#[derive(Debug, Clone)]
pub struct GuestFileTransferConfig {
    pub sas_dir: PathBuf,
    pub allow_upload: bool,
    pub allow_download: bool,
    pub max_file_size_bytes: u64,
    pub chromium_gid: u32,
    /// Optional live display resize controller (present when H.264 capture is active).
    pub resize_controller: Option<GuestDisplayResizeHandle>,
}

impl GuestFileTransferConfig {
    pub fn from_session(sas_dir: PathBuf, policy: &GuestTransferPolicy, chromium_gid: u32) -> Self {
        Self {
            sas_dir,
            allow_upload: policy.upload,
            allow_download: policy.download,
            max_file_size_bytes: policy
                .max_file_size_bytes
                .unwrap_or(GUEST_DEFAULT_MAX_FILE_SIZE_BYTES)
                .clamp(1, GUEST_DEFAULT_MAX_FILE_SIZE_BYTES),
            chromium_gid,
            resize_controller: None,
        }
    }

    /// Attaches a live display resize controller for handling `Req::ResizeDisplay`.
    #[must_use]
    pub fn with_resize_controller(mut self, controller: Option<GuestDisplayResizeHandle>) -> Self {
        self.resize_controller = controller;
        self
    }
}

/// Prepares `<sas_dir>`, `<sas_dir>/in` (`0755`), and `<sas_dir>/out` (`0770`, `root:chromium_gid`
/// when running as UID 0). Rejects symlinks at any level.
pub fn prepare_guest_sas_dirs(sas_dir: &Path, chromium_gid: u32) -> Result<(), BrokerError> {
    let in_dir = sas_dir.join(GUEST_SAS_IN_SUBDIR);
    let out_dir = sas_dir.join(GUEST_SAS_OUT_SUBDIR);

    for (dir, mode) in [
        (sas_dir, GUEST_SAS_IN_DIR_MODE),
        (&in_dir, GUEST_SAS_IN_DIR_MODE),
        (&out_dir, GUEST_SAS_OUT_DIR_MODE),
    ] {
        match fs::symlink_metadata(dir) {
            Ok(meta) => {
                if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
                    return Err(BrokerError::GuestConfig(format!(
                        "guest sas path {} must be a real directory (not a symlink)",
                        dir.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                fs::create_dir_all(dir)?;
            }
            Err(err) => return Err(err.into()),
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(mode))?;
    }

    // Set group ownership on `sas/out` to `chromium_gid` (1000) when running as UID 0 so Chromium
    // can write completed downloads while UID 1000 still cannot alter `sas/in`.
    if nix::unistd::Uid::effective().is_root() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_out = CString::new(out_dir.as_os_str().as_bytes())
            .map_err(|_| BrokerError::GuestConfig("invalid NUL byte in sas/out path".to_owned()))?;
        #[allow(unsafe_code)]
        let fd = unsafe {
            libc::open(
                c_out.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(BrokerError::Io(std::io::Error::last_os_error()));
        }
        #[allow(unsafe_code)]
        let chown_rc = unsafe { libc::fchown(fd, 0, chromium_gid) };
        #[allow(unsafe_code)]
        let chmod_rc = unsafe { libc::fchmod(fd, GUEST_SAS_OUT_DIR_MODE) };
        #[allow(unsafe_code)]
        unsafe {
            libc::close(fd);
        }
        if chown_rc != 0 {
            return Err(BrokerError::Io(std::io::Error::last_os_error()));
        }
        if chmod_rc != 0 {
            return Err(BrokerError::Io(std::io::Error::last_os_error()));
        }
    }

    Ok(())
}

/// Removes all contents under `<sas_dir>/in` and `<sas_dir>/out` safely without following symlinks.
pub fn cleanup_guest_sas_dirs(sas_dir: &Path) {
    for sub in [GUEST_SAS_IN_SUBDIR, GUEST_SAS_OUT_SUBDIR] {
        let dir = sas_dir.join(sub);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

/// Sanitizes an uploaded filename inside the guest to a flat safe basename (max 128 bytes).
pub fn sanitize_guest_upload_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base
        .trim()
        .chars()
        .filter(|c| {
            c.is_ascii()
                && !c.is_control()
                && (c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ' | '(' | ')'))
        })
        .take(128)
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').to_owned();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "upload.bin".to_owned()
    } else {
        cleaned
    }
}

/// Strictly validates a Chromium download `guid` filename inside `sas/out/`.
/// Rejects path separators, `..`, leading dots, whitespace, and non-`[A-Za-z0-9._-]` characters.
pub fn validate_guest_download_guid(guid: &str) -> Result<&str, BrokerError> {
    if guid.is_empty() || guid.len() > 128 {
        return Err(BrokerError::GuestConfig(
            "download guid must be 1..=128 characters".to_owned(),
        ));
    }
    if guid.starts_with('.')
        || guid.contains("..")
        || !guid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(BrokerError::GuestConfig(format!(
            "invalid download guid {guid:?}"
        )));
    }
    Ok(guid)
}

async fn send_ft_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    code: crate::protocol::GuestFileTransferErrorCode,
    message: impl Into<String>,
) -> Result<(), BrokerError> {
    write_frame(
        writer,
        &crate::protocol::GuestFileTransferResponse::Error {
            code,
            message: message.into(),
        },
    )
    .await
}

fn open_dir_nofollow(path: &Path) -> std::io::Result<OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "NUL in directory path"))?;
    #[allow(unsafe_code)]
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(unsafe_code)]
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Serves one host-initiated file-transfer RPC (`StageUpload`, `PullDownload`, or `CleanupUpload`)
/// over `stream` (representing `vsock:3131` or QUIC `0x05`).
pub async fn handle_file_transfer_stream<S>(
    mut stream: S,
    cfg: &GuestFileTransferConfig,
) -> Result<(), BrokerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use std::ffi::CString;
    use std::os::fd::FromRawFd;

    use crate::protocol::{
        GuestFileTransferErrorCode as ErrCode, GuestFileTransferRequest as Req,
        GuestFileTransferResponse as Resp,
    };

    let Some(request) = read_frame::<_, Req>(&mut stream).await? else {
        return Ok(());
    };

    match request {
        Req::StageUpload {
            transfer_id,
            filename,
            size_bytes,
        } => {
            if !cfg.allow_upload {
                send_ft_error(&mut stream, ErrCode::PolicyDisabled, "upload disabled").await?;
                return Ok(());
            }
            if size_bytes == 0 || size_bytes > cfg.max_file_size_bytes {
                send_ft_error(
                    &mut stream,
                    ErrCode::SizeLimitExceeded,
                    "upload size outside allowed bounds",
                )
                .await?;
                return Ok(());
            }

            let safe_name = sanitize_guest_upload_filename(&filename);
            let in_root = cfg.sas_dir.join(GUEST_SAS_IN_SUBDIR);
            let dir_path = in_root.join(transfer_id.to_string());
            let file_path = dir_path.join(&safe_name);

            if let Err(err) = fs::create_dir(&dir_path) {
                send_ft_error(
                    &mut stream,
                    ErrCode::IoError,
                    format!("mkdir failed: {err}"),
                )
                .await?;
                return Ok(());
            }
            let _ =
                fs::set_permissions(&dir_path, fs::Permissions::from_mode(GUEST_SAS_IN_DIR_MODE));

            let dir_fd = match open_dir_nofollow(&dir_path) {
                Ok(fd) => fd,
                Err(err) => {
                    let _ = fs::remove_dir_all(&dir_path);
                    send_ft_error(&mut stream, ErrCode::SymlinkRejected, err.to_string()).await?;
                    return Ok(());
                }
            };
            let Ok(c_name) = CString::new(safe_name.as_bytes()) else {
                let _ = fs::remove_dir_all(&dir_path);
                send_ft_error(&mut stream, ErrCode::InvalidRequest, "invalid filename").await?;
                return Ok(());
            };
            #[allow(unsafe_code)]
            let raw_fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if raw_fd < 0 {
                let err = std::io::Error::last_os_error();
                let _ = fs::remove_dir_all(&dir_path);
                send_ft_error(
                    &mut stream,
                    ErrCode::IoError,
                    format!("openat failed: {err}"),
                )
                .await?;
                return Ok(());
            }
            #[allow(unsafe_code)]
            let std_file = unsafe { fs::File::from_raw_fd(raw_fd) };
            let mut file = tokio::fs::File::from_std(std_file);

            let mut remaining = size_bytes;
            let mut buf = vec![0u8; 64 * 1024];
            let write_res: Result<(), std::io::Error> = async {
                while remaining > 0 {
                    let to_read =
                        usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                    let read_slice = buf.get_mut(..to_read).ok_or_else(|| {
                        std::io::Error::other("upload read length exceeded buffer")
                    })?;
                    let n = stream.read(read_slice).await?;
                    if n == 0 {
                        return Err(std::io::Error::new(
                            ErrorKind::UnexpectedEof,
                            "upload stream truncated",
                        ));
                    }
                    let written = buf.get(..n).ok_or_else(|| {
                        std::io::Error::other("upload read count exceeded buffer length")
                    })?;
                    file.write_all(written).await?;
                    remaining -= n as u64;
                }
                file.flush().await?;
                Ok(())
            }
            .await;

            if let Err(err) = write_res {
                drop(file);
                let _ = fs::remove_dir_all(&dir_path);
                send_ft_error(&mut stream, ErrCode::IoError, err.to_string()).await?;
                return Ok(());
            }

            #[allow(unsafe_code)]
            let chmod_rc = unsafe { libc::fchmod(file.as_raw_fd(), GUEST_SAS_UPLOAD_FILE_MODE) };
            drop(file);
            if chmod_rc != 0 {
                let err = std::io::Error::last_os_error();
                let _ = fs::remove_dir_all(&dir_path);
                send_ft_error(
                    &mut stream,
                    ErrCode::IoError,
                    format!("fchmod failed: {err}"),
                )
                .await?;
                return Ok(());
            }

            write_frame(
                &mut stream,
                &Resp::UploadStaged {
                    guest_path: file_path,
                },
            )
            .await?;
        }
        Req::PullDownload { guid, max_bytes } => {
            if !cfg.allow_download {
                send_ft_error(&mut stream, ErrCode::PolicyDisabled, "download disabled").await?;
                return Ok(());
            }
            if validate_guest_download_guid(&guid).is_err() {
                send_ft_error(
                    &mut stream,
                    ErrCode::InvalidRequest,
                    "invalid download guid",
                )
                .await?;
                return Ok(());
            }
            let effective_max = max_bytes.min(cfg.max_file_size_bytes);
            let out_root = cfg.sas_dir.join(GUEST_SAS_OUT_SUBDIR);
            let dir_fd = match open_dir_nofollow(&out_root) {
                Ok(fd) => fd,
                Err(err) => {
                    send_ft_error(&mut stream, ErrCode::SymlinkRejected, err.to_string()).await?;
                    return Ok(());
                }
            };
            let Ok(c_guid) = CString::new(guid.as_bytes()) else {
                send_ft_error(
                    &mut stream,
                    ErrCode::InvalidRequest,
                    "invalid download guid",
                )
                .await?;
                return Ok(());
            };
            #[allow(unsafe_code)]
            let raw_fd = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    c_guid.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            if raw_fd < 0 {
                let err = std::io::Error::last_os_error();
                let code = match err.raw_os_error() {
                    Some(libc::ELOOP) => ErrCode::SymlinkRejected,
                    Some(libc::ENOENT) => ErrCode::NotFound,
                    _ => ErrCode::IoError,
                };
                send_ft_error(&mut stream, code, err.to_string()).await?;
                return Ok(());
            }
            // SAFETY: `raw_fd` is a newly opened, uniquely owned file descriptor from `openat`.
            #[allow(unsafe_code)]
            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            // SAFETY: `libc::stat` is a C POD struct where all-zeros is valid before `fstat` populates it.
            #[allow(unsafe_code)]
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            #[allow(unsafe_code)]
            let stat_rc = unsafe { libc::fstat(owned.as_raw_fd(), &raw mut st) };
            if stat_rc != 0 {
                let err = std::io::Error::last_os_error();
                send_ft_error(&mut stream, ErrCode::IoError, err.to_string()).await?;
                return Ok(());
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                #[allow(unsafe_code)]
                unsafe {
                    libc::unlinkat(dir_fd.as_raw_fd(), c_guid.as_ptr(), 0);
                }
                send_ft_error(
                    &mut stream,
                    ErrCode::SymlinkRejected,
                    "download target is not a regular file",
                )
                .await?;
                return Ok(());
            }
            let size_bytes = u64::try_from(st.st_size).unwrap_or(u64::MAX);
            // Immediately unlink the guest tmpfs entry BEFORE streaming bytes to host so no
            // residual download artifact remains in the guest even if the transfer aborts.
            #[allow(unsafe_code)]
            unsafe {
                libc::unlinkat(dir_fd.as_raw_fd(), c_guid.as_ptr(), 0);
            }
            if size_bytes > effective_max {
                send_ft_error(
                    &mut stream,
                    ErrCode::SizeLimitExceeded,
                    "download file exceeds max_bytes",
                )
                .await?;
                return Ok(());
            }

            write_frame(&mut stream, &Resp::DownloadReady { guid, size_bytes }).await?;

            // Clear O_NONBLOCK so tokio reads regular file normally (note: regular files never
            // block on O_NONBLOCK, and `fs::File` handles reading safely).
            let mut file = tokio::fs::File::from_std(fs::File::from(owned));
            let mut buf = vec![0u8; 64 * 1024];
            let mut sent = 0u64;
            while sent < size_bytes {
                let to_read =
                    usize::try_from((size_bytes - sent).min(buf.len() as u64)).unwrap_or(buf.len());
                let read_slice = buf
                    .get_mut(..to_read)
                    .ok_or_else(|| std::io::Error::other("download read length exceeded buffer"))?;
                let n = file.read(read_slice).await?;
                if n == 0 {
                    break;
                }
                let chunk = buf.get(..n).ok_or_else(|| {
                    std::io::Error::other("download read count exceeded buffer length")
                })?;
                stream.write_all(chunk).await?;
                sent += n as u64;
            }
            stream.flush().await?;
        }
        Req::CleanupUpload { transfer_id } => {
            if !cfg.allow_upload {
                send_ft_error(&mut stream, ErrCode::PolicyDisabled, "upload disabled").await?;
                return Ok(());
            }
            let dir_path = cfg
                .sas_dir
                .join(GUEST_SAS_IN_SUBDIR)
                .join(transfer_id.to_string());
            if let Ok(meta) = fs::symlink_metadata(&dir_path) {
                if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                    let _ = fs::remove_dir_all(&dir_path);
                } else {
                    let _ = fs::remove_file(&dir_path);
                }
            }
            write_frame(&mut stream, &Resp::UploadCleaned { transfer_id }).await?;
        }
        Req::ResizeDisplay { width, height } => {
            let Some(ref controller) = cfg.resize_controller else {
                send_ft_error(
                    &mut stream,
                    ErrCode::InvalidRequest,
                    "display resize not enabled on this handler",
                )
                .await?;
                return Ok(());
            };
            match controller.request_resize(width, height).await {
                Ok((applied_w, applied_h)) => {
                    write_frame(
                        &mut stream,
                        &Resp::DisplayResized {
                            width: applied_w,
                            height: applied_h,
                        },
                    )
                    .await?;
                }
                Err((code, message)) => {
                    send_ft_error(&mut stream, code, message).await?;
                }
            }
        }
    }

    Ok(())
}

/// Runs the guest `AF_VSOCK` file-transfer RPC server on `port`, verifying
/// `peer_cid == VMADDR_CID_HOST` on EVERY accepted connection.
pub async fn serve_file_transfer_vsock(
    port: u32,
    cfg: GuestFileTransferConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), BrokerError> {
    let listener = VsockListener::bind(VMADDR_CID_ANY, port)?;
    let sem = Arc::new(tokio::sync::Semaphore::new(GUEST_FILE_TRANSFER_MAX_CONNS));
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let Ok((stream, peer_cid)) = res else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                if peer_cid != VMADDR_CID_HOST {
                    tracing::warn!(peer_cid, "Rejected non-host AF_VSOCK peer on file-transfer port");
                    drop(stream);
                    continue;
                }
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    tracing::warn!("Guest file-transfer concurrency limit reached; dropping stream");
                    drop(stream);
                    continue;
                };
                let cfg_clone = cfg.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_file_transfer_stream(stream, &cfg_clone).await {
                        tracing::debug!(error = %err, "Guest file-transfer RPC stream ended with error");
                    }
                });
            }
        }
    }
    Ok(())
}

/// Runs the guest UDS file-transfer RPC server (used in tests and non-vsock dev mode).
pub async fn serve_file_transfer_uds(
    socket_path: &Path,
    cfg: GuestFileTransferConfig,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), BrokerError> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)?;
    let sem = Arc::new(tokio::sync::Semaphore::new(GUEST_FILE_TRANSFER_MAX_CONNS));
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                let Ok((stream, _)) = res else {
                    break;
                };
                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let cfg_clone = cfg.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_file_transfer_stream(stream, &cfg_clone).await {
                        tracing::debug!(error = %err, "Guest file-transfer UDS RPC stream ended with error");
                    }
                });
            }
        }
    }
    drop(listener);
    let _ = fs::remove_file(socket_path);
    Ok(())
}
