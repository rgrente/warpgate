use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use crate::error::BrokerError;

/// Maximum serialized JSON frame size accepted over the broker UDS/QUIC or guest handshake stream.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// Maximum size of a single framed H.264 Annex-B Access Unit transmitted over `vsock:3130` (4 MiB).
pub const MAX_MEDIA_AU_BYTES: usize = 4 * 1024 * 1024;

/// Default host directory where Warpgate binds per-session egress UDS sockets.
pub const DEFAULT_EGRESS_SOCKET_DIR: &str = "/run/warpgate-rbi/egress";

/// Default guest `AF_VSOCK` port for the single-shot control handshake + CDP pipe.
pub const DEFAULT_CONTROL_VSOCK_PORT: u32 = 3127;
/// Default host `AF_VSOCK` port for guest-to-host egress proxy connections.
pub const DEFAULT_EGRESS_VSOCK_PORT: u32 = 3129;
/// Default guest `AF_VSOCK` port for WRBI v2 framed H.264 Access Unit streaming.
pub const DEFAULT_MEDIA_VSOCK_PORT: u32 = 3130;
/// Default guest `AF_VSOCK` port for host-initiated controlled file-transfer RPCs.
pub const DEFAULT_FILE_TRANSFER_VSOCK_PORT: u32 = 3131;

/// Default guest tmpfs directory for controlled bidirectional file-transfer staging.
pub const DEFAULT_GUEST_SAS_DIR: &str = "/run/warpgate-rbi-guest/sas";
/// Guest subdirectory for host-to-guest uploads (`0755`, files `0444`).
pub const GUEST_SAS_IN_SUBDIR: &str = "in";
/// Guest subdirectory for guest-to-host downloads (`0770`, owned `0:1000`).
pub const GUEST_SAS_OUT_SUBDIR: &str = "out";

/// ALPN protocol identifier negotiated over the remote QUIC+mTLS broker transport.
pub const REMOTE_BROKER_ALPN: &[u8] = b"warpgate-rbi-broker/1";

/// Read timeout for length-prefixed JSON frames on `0x01` Control/Heartbeat streams.
pub const REMOTE_CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Resource limits enforced on a per-session host cgroup v2 directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupLimits {
    /// CPU quota in microseconds per `cpu_period_us` (written as first token of `cpu.max`).
    pub cpu_quota_us: u64,
    /// CPU period in microseconds (written as second token of `cpu.max`).
    pub cpu_period_us: u64,
    /// Hard memory limit in bytes (written to `memory.max`).
    pub memory_max_bytes: u64,
    /// Maximum number of processes/threads in the cgroup (written to `pids.max`).
    pub pids_max: u64,
}

impl CgroupLimits {
    /// Formats the cgroup v2 `cpu.max` value (`"<quota> <period>"`).
    pub fn cpu_max_value(&self) -> String {
        format!("{} {}", self.cpu_quota_us, self.cpu_period_us)
    }
}

/// Object-safe async bidirectional byte stream abstraction shared across UDS, vsock, and QUIC.
pub trait AsyncByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncByteStream for T {}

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

/// Opens a bidirectional QUIC tunnel stream carrying `[kind_byte || session_id(16)]`.
pub async fn open_remote_tunnel_stream(
    conn: &quinn::Connection,
    kind: RemoteStreamKind,
    session_id: Uuid,
) -> Result<QuicBiStream, BrokerError> {
    let (mut send, recv) = conn.open_bi().await.map_err(|err| {
        BrokerError::Transport(format!("failed to open QUIC tunnel stream: {err}"))
    })?;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_file_size_bytes: Option<u64>,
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
    /// Requests optional Xvfb + ffmpeg libx264 capture over `vsock:3130` when binaries are
    /// installed in the guest image; falls back cleanly to headless CDP screencast otherwise.
    #[serde(default)]
    pub h264_capture: bool,
    /// Hard physical framebuffer maximum width pre-allocated on `Xvfb` (clamped by `SessionProfile`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_viewport_width: Option<u16>,
    /// Hard physical framebuffer maximum height pre-allocated on `Xvfb` (clamped by `SessionProfile`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_viewport_height: Option<u16>,
    /// Optional `60 fps` H.264 VBV bitrate budget in kbps (`-maxrate` / `-bufsize`, `1.0 s` VBV).
    /// Defaults to `4000` kbps guest-side when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h264_bitrate_kbps: Option<u32>,
}

/// Acknowledgement returned to the host after writing policy and trust store files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestHandshakeAck {
    pub session_id: Uuid,
    pub policy_path: PathBuf,
    pub ca_cert_path: Option<PathBuf>,
}

/// Framed H.264 Annex-B Access Unit sent from `warpgate-rbi-guest` to the host over `vsock:3130`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestMediaAuFrame {
    pub width: u16,
    pub height: u16,
    pub timestamp_ms: u32,
    pub annex_b: Vec<u8>,
}

/// Writes one length-prefixed H.264 Access Unit frame onto the guest-to-host media stream:
/// `[len: u32 BE][width: u16 BE][height: u16 BE][timestamp_ms: u32 BE][annex_b: len bytes]`.
pub async fn write_media_au_frame<W>(
    writer: &mut W,
    frame: &GuestMediaAuFrame,
) -> Result<(), BrokerError>
where
    W: AsyncWrite + Unpin,
{
    if frame.annex_b.is_empty() || frame.annex_b.len() > MAX_MEDIA_AU_BYTES {
        return Err(BrokerError::Protocol(format!(
            "media AU payload length {} out of bounds (1..={MAX_MEDIA_AU_BYTES})",
            frame.annex_b.len()
        )));
    }
    let len = u32::try_from(frame.annex_b.len())
        .map_err(|_| BrokerError::Protocol("media AU length overflow".to_owned()))?;
    let mut packet = Vec::with_capacity(12 + frame.annex_b.len());
    packet.extend_from_slice(&len.to_be_bytes());
    packet.extend_from_slice(&frame.width.to_be_bytes());
    packet.extend_from_slice(&frame.height.to_be_bytes());
    packet.extend_from_slice(&frame.timestamp_ms.to_be_bytes());
    packet.extend_from_slice(&frame.annex_b);
    writer.write_all(&packet).await?;
    Ok(())
}

/// Reads one length-prefixed H.264 Access Unit frame from the guest-to-host media stream.
///
/// Returns `Ok(None)` on clean EOF before any header bytes were read.
pub async fn read_media_au_frame<R>(
    reader: &mut R,
) -> Result<Option<GuestMediaAuFrame>, BrokerError>
where
    R: AsyncRead + Unpin,
{
    let mut hdr = [0u8; 12];
    let mut read = 0usize;
    while read < hdr.len() {
        let Some(slice) = hdr.get_mut(read..) else {
            return Err(BrokerError::Protocol(
                "internal media frame header buffer error".to_owned(),
            ));
        };
        let n = reader.read(slice).await?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(BrokerError::Protocol(
                "unexpected EOF while reading media AU header".to_owned(),
            ));
        }
        read += n;
    }

    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    if len == 0 || len > MAX_MEDIA_AU_BYTES {
        return Err(BrokerError::Protocol(format!(
            "inbound media AU length {len} out of bounds (1..={MAX_MEDIA_AU_BYTES})"
        )));
    }
    let width = u16::from_be_bytes([hdr[4], hdr[5]]);
    let height = u16::from_be_bytes([hdr[6], hdr[7]]);
    let timestamp_ms = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

    let mut annex_b = vec![0u8; len];
    reader.read_exact(&mut annex_b).await?;
    Ok(Some(GuestMediaAuFrame {
        width,
        height,
        timestamp_ms,
        annex_b,
    }))
}

/// Stream-kind prefix byte for Control & Lease Heartbeat streams (`0x01`).
pub const STREAM_KIND_CONTROL: u8 = 0x01;
/// Stream-kind prefix byte for Guest Handshake & CDP Pipe streams (`0x02`).
pub const STREAM_KIND_CDP_PIPE: u8 = 0x02;
/// Stream-kind prefix byte for broker-initiated Egress Tunnel-Back streams (`0x03`).
pub const STREAM_KIND_EGRESS_TUNNEL: u8 = 0x03;
/// Stream-kind prefix byte for broker-initiated Media Tunnel-Back streams (`0x04`).
pub const STREAM_KIND_MEDIA_TUNNEL: u8 = 0x04;
/// Stream-kind prefix byte for host-initiated File Transfer Tunnel streams (`0x05`).
pub const STREAM_KIND_FILE_TRANSFER_TUNNEL: u8 = 0x05;

/// Typed 1-byte stream-kind header carried at the start of every multiplexed QUIC stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RemoteStreamKind {
    /// Length-prefixed JSON `BrokerRequest` / `BrokerResponse` control & heartbeat stream.
    Control = STREAM_KIND_CONTROL,
    /// Bidirectional `session_id` + single-shot `GuestSessionConfig` handshake + NUL-delimited CDP pipe.
    CdpPipe = STREAM_KIND_CDP_PIPE,
    /// Broker-initiated guest egress stream (`vsock:3129`) tunneled back to Warpgate `EgressProxy`.
    EgressTunnel = STREAM_KIND_EGRESS_TUNNEL,
    /// Broker-initiated guest H.264 media stream (`vsock:3130`) tunneled back to Warpgate.
    MediaTunnel = STREAM_KIND_MEDIA_TUNNEL,
    /// Host-initiated controlled file-transfer RPC stream (`vsock:3131`).
    FileTransferTunnel = STREAM_KIND_FILE_TRANSFER_TUNNEL,
}

impl RemoteStreamKind {
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for RemoteStreamKind {
    type Error = BrokerError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            STREAM_KIND_CONTROL => Ok(Self::Control),
            STREAM_KIND_CDP_PIPE => Ok(Self::CdpPipe),
            STREAM_KIND_EGRESS_TUNNEL => Ok(Self::EgressTunnel),
            STREAM_KIND_MEDIA_TUNNEL => Ok(Self::MediaTunnel),
            STREAM_KIND_FILE_TRANSFER_TUNNEL => Ok(Self::FileTransferTunnel),
            other => Err(BrokerError::Protocol(format!(
                "unknown remote broker stream kind: 0x{other:02x}"
            ))),
        }
    }
}

/// Closed set of broker-approved session resource profiles.
///
/// The Warpgate daemon can ONLY pick one of these declarative profiles; it can never supply
/// raw OCI specs, image references, host bind mounts, or arbitrary environment variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionProfile {
    /// Standard isolated Chromium sandbox (3 vCPU, 1536 MiB RAM, 512 PIDs).
    #[default]
    Standard,
    /// Higher-memory profile for heavy web applications (3 vCPU, 3072 MiB RAM, 768 PIDs).
    HighMemory,
    /// Minimal resource profile for lightweight targets (1 vCPU, 1024 MiB RAM, 256 PIDs).
    Compact,
}

impl SessionProfile {
    /// Returns the broker-enforced cgroup v2 resource limits for this declarative profile.
    pub const fn default_cgroup_limits(self) -> CgroupLimits {
        match self {
            Self::Standard => CgroupLimits {
                cpu_quota_us: 300_000,
                cpu_period_us: 100_000,
                memory_max_bytes: 1536 * 1024 * 1024,
                pids_max: 512,
            },
            Self::HighMemory => CgroupLimits {
                cpu_quota_us: 300_000,
                cpu_period_us: 100_000,
                memory_max_bytes: 3072 * 1024 * 1024,
                pids_max: 768,
            },
            Self::Compact => CgroupLimits {
                cpu_quota_us: 100_000,
                cpu_period_us: 100_000,
                memory_max_bytes: 1024 * 1024 * 1024,
                pids_max: 256,
            },
        }
    }

    /// Returns the hard physical framebuffer / H.264 stream resolution ceiling `(max_w, max_h)`
    /// enforced for this Kata microVM resource profile.
    pub const fn max_physical_viewport(self) -> (u16, u16) {
        match self {
            Self::Compact => (1280, 720),
            Self::Standard => (1920, 1080),
            Self::HighMemory => (2560, 1440),
        }
    }

    /// Returns the `60 fps` `libx264` VBV bitrate budget in kbps (`-maxrate` / `-bufsize`, `1.0 s`
    /// VBV) matched to this profile's CPU/memory envelope.
    pub const fn h264_bitrate_kbps(self) -> u32 {
        match self {
            Self::Compact => 2000,
            Self::Standard => 4000,
            Self::HighMemory => 6000,
        }
    }
}

/// Strictly declarative request sent from Warpgate to `warpgate-rbi-broker` over UDS.
///
/// `#[serde(deny_unknown_fields)]` guarantees that any extraneous fields (such as raw OCI specs,
/// image references, host mounts, command overrides, or arbitrary environment variables) are
/// rejected at deserialization time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[serde(from = "RawBrokerRequest")]
pub enum BrokerRequest {
    SpawnSession {
        session_id: Uuid,
        profile: SessionProfile,
    },
    DestroySession {
        session_id: Uuid,
    },
    ListSessions,
    HeartbeatLease {
        session_id: Uuid,
    },
}

/// Internal wire representation using a struct variant for `ListSessions {}` so
/// `#[serde(deny_unknown_fields)]` rejects extraneous fields even on tag-only requests.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RawBrokerRequest {
    SpawnSession {
        session_id: Uuid,
        profile: SessionProfile,
    },
    DestroySession {
        session_id: Uuid,
    },
    ListSessions {},
    HeartbeatLease {
        session_id: Uuid,
    },
}

impl From<RawBrokerRequest> for BrokerRequest {
    fn from(raw: RawBrokerRequest) -> Self {
        match raw {
            RawBrokerRequest::SpawnSession {
                session_id,
                profile,
            } => Self::SpawnSession {
                session_id,
                profile,
            },
            RawBrokerRequest::DestroySession { session_id } => Self::DestroySession { session_id },
            RawBrokerRequest::ListSessions {} => Self::ListSessions,
            RawBrokerRequest::HeartbeatLease { session_id } => Self::HeartbeatLease { session_id },
        }
    }
}

/// Lifecycle state of an active broker-managed RBI sandbox session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Starting,
    Running,
    Destroying,
}

/// Metadata describing a broker-managed RBI session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionInfo {
    pub session_id: Uuid,
    pub vsock_uds_path: PathBuf,
    /// Optional host UDS bridged to guest `vsock:3130` for WRBI v2 H.264 media transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_uds_path: Option<PathBuf>,
    /// Optional host UDS bridged to guest `vsock:3131` for host-initiated file transfer RPCs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_transfer_uds_path: Option<PathBuf>,
    pub state: SessionState,
}

/// Strictly host-initiated RPC request sent over `vsock:3131` (or QUIC `0x05`) to
/// `warpgate-rbi-guest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestFileTransferRequest {
    StageUpload {
        transfer_id: Uuid,
        filename: String,
        size_bytes: u64,
    },
    PullDownload {
        guid: String,
        max_bytes: u64,
    },
    CleanupUpload {
        transfer_id: Uuid,
    },
    ResizeDisplay {
        width: u16,
        height: u16,
    },
}

/// Machine-readable error code returned by `warpgate-rbi-guest` for file-transfer RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestFileTransferErrorCode {
    PolicyDisabled,
    InvalidRequest,
    SizeLimitExceeded,
    NotFound,
    SymlinkRejected,
    IoError,
    EncoderReconfigureFailed,
    RateLimited,
}

/// Response returned by `warpgate-rbi-guest` over `vsock:3131` (or QUIC `0x05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestFileTransferResponse {
    UploadStaged {
        guest_path: PathBuf,
    },
    DownloadReady {
        guid: String,
        size_bytes: u64,
    },
    UploadCleaned {
        transfer_id: Uuid,
    },
    DisplayResized {
        width: u16,
        height: u16,
    },
    Error {
        code: GuestFileTransferErrorCode,
        message: String,
    },
}

/// Machine-readable error code returned inside `BrokerResponse::Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unauthorized,
    InvalidRequest,
    AlreadyExists,
    NotFound,
    LimitReached,
    RuntimeError,
    InternalError,
}

/// Worker capacity snapshot reported by `ListSessions` and `HeartbeatAck` for least-loaded
/// multi-worker scheduling (`BrokerPool`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerCapacity {
    pub active_sessions: usize,
    pub max_sessions: usize,
    pub warm_ready: usize,
}

impl BrokerCapacity {
    /// Returns the number of additional sessions this broker can currently accept.
    pub const fn available_sessions(self) -> usize {
        self.max_sessions.saturating_sub(self.active_sessions)
    }
}

/// Response returned from `warpgate-rbi-broker` to Warpgate over UDS or remote QUIC+mTLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrokerResponse {
    SessionSpawned {
        session: SessionInfo,
    },
    SessionDestroyed {
        session_id: Uuid,
    },
    SessionList {
        sessions: Vec<SessionInfo>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capacity: Option<BrokerCapacity>,
    },
    HeartbeatAck {
        session_id: Uuid,
        capacity: BrokerCapacity,
    },
    BrokerCapacity {
        active_sessions: usize,
        max_sessions: usize,
        warm_ready: usize,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// Writes a length-prefixed JSON frame (`u32` big-endian length + JSON bytes).
pub async fn write_frame<W, T>(writer: &mut W, message: &T) -> Result<(), BrokerError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(message)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(BrokerError::Protocol(format!(
            "outbound frame size {} exceeds maximum {}",
            payload.len(),
            MAX_FRAME_BYTES
        )));
    }

    let len = u32::try_from(payload.len())
        .map_err(|_| BrokerError::Protocol("frame length overflow".to_owned()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a single length-prefixed JSON frame (`u32` big-endian length + JSON bytes).
///
/// Returns `Ok(None)` on clean EOF before any length bytes were read.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, BrokerError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    let mut read = 0usize;
    while read < len_buf.len() {
        let Some(slice) = len_buf.get_mut(read..) else {
            return Err(BrokerError::Protocol(
                "internal frame buffer error".to_owned(),
            ));
        };
        let n = reader.read(slice).await?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(BrokerError::Protocol(
                "unexpected EOF while reading frame header".to_owned(),
            ));
        }
        read += n;
    }

    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 {
        return Err(BrokerError::Protocol("empty frame".to_owned()));
    }
    if frame_len > MAX_FRAME_BYTES {
        return Err(BrokerError::Protocol(format!(
            "inbound frame size {frame_len} exceeds maximum {MAX_FRAME_BYTES}"
        )));
    }

    let mut payload = vec![0u8; frame_len];
    reader.read_exact(&mut payload).await?;
    let parsed = serde_json::from_slice(&payload)?;
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_profile_viewport_and_bitrate_caps_match_spec() {
        assert_eq!(SessionProfile::Compact.max_physical_viewport(), (1280, 720));
        assert_eq!(
            SessionProfile::Standard.max_physical_viewport(),
            (1920, 1080)
        );
        assert_eq!(
            SessionProfile::HighMemory.max_physical_viewport(),
            (2560, 1440)
        );

        assert_eq!(SessionProfile::Compact.h264_bitrate_kbps(), 2000);
        assert_eq!(SessionProfile::Standard.h264_bitrate_kbps(), 4000);
        assert_eq!(SessionProfile::HighMemory.h264_bitrate_kbps(), 6000);
    }

    #[test]
    fn guest_session_config_optional_viewport_and_bitrate_fields_roundtrip() {
        let session_id = Uuid::new_v4();
        // Legacy payload without max_viewport_* or h264_bitrate_kbps parses cleanly.
        let legacy_json = format!(
            r#"{{"session_id":"{session_id}","target_url":"https://example.com","viewport_width":1280,"viewport_height":720,"h264_capture":true}}"#
        );
        let parsed: Result<GuestSessionConfig, _> = serde_json::from_str(&legacy_json);
        assert!(parsed.is_ok());
        if let Ok(cfg) = parsed {
            assert_eq!(cfg.max_viewport_width, None);
            assert_eq!(cfg.max_viewport_height, None);
            assert_eq!(cfg.h264_bitrate_kbps, None);
            let encoded = serde_json::to_string(&cfg).unwrap_or_default();
            assert!(!encoded.contains("max_viewport_width"));
            assert!(!encoded.contains("max_viewport_height"));
            assert!(!encoded.contains("h264_bitrate_kbps"));
        }

        // Populated payload round-trips cleanly.
        let full_json = format!(
            r#"{{"session_id":"{session_id}","target_url":"https://example.com","viewport_width":1280,"viewport_height":720,"h264_capture":true,"max_viewport_width":1920,"max_viewport_height":1080,"h264_bitrate_kbps":4000}}"#
        );
        let parsed_full: Result<GuestSessionConfig, _> = serde_json::from_str(&full_json);
        assert!(parsed_full.is_ok());
        if let Ok(cfg) = parsed_full {
            assert_eq!(cfg.max_viewport_width, Some(1920));
            assert_eq!(cfg.max_viewport_height, Some(1080));
            assert_eq!(cfg.h264_bitrate_kbps, Some(4000));
        }
    }

    #[test]
    fn guest_file_transfer_resize_rpc_types_roundtrip_and_deny_unknown_fields() {
        let req = GuestFileTransferRequest::ResizeDisplay {
            width: 1920,
            height: 1080,
        };
        let req_json = serde_json::to_string(&req).unwrap_or_default();
        assert_eq!(
            req_json,
            r#"{"type":"resize_display","width":1920,"height":1080}"#
        );
        assert_eq!(
            serde_json::from_str::<GuestFileTransferRequest>(&req_json).ok(),
            Some(req)
        );
        assert!(
            serde_json::from_str::<GuestFileTransferRequest>(
                r#"{"type":"resize_display","width":1920,"height":1080,"extra":true}"#
            )
            .is_err()
        );

        let resp = GuestFileTransferResponse::DisplayResized {
            width: 1920,
            height: 1080,
        };
        let resp_json = serde_json::to_string(&resp).unwrap_or_default();
        assert_eq!(
            resp_json,
            r#"{"type":"display_resized","width":1920,"height":1080}"#
        );
        assert_eq!(
            serde_json::from_str::<GuestFileTransferResponse>(&resp_json).ok(),
            Some(resp)
        );
        assert!(
            serde_json::from_str::<GuestFileTransferResponse>(
                r#"{"type":"display_resized","width":1920,"height":1080,"extra":1}"#
            )
            .is_err()
        );

        let err_reconf = GuestFileTransferResponse::Error {
            code: GuestFileTransferErrorCode::EncoderReconfigureFailed,
            message: "ffmpeg failed".to_owned(),
        };
        let err_reconf_json = serde_json::to_string(&err_reconf).unwrap_or_default();
        assert_eq!(
            err_reconf_json,
            r#"{"type":"error","code":"encoder_reconfigure_failed","message":"ffmpeg failed"}"#
        );
        assert_eq!(
            serde_json::from_str::<GuestFileTransferResponse>(&err_reconf_json).ok(),
            Some(err_reconf)
        );

        let err_rate = GuestFileTransferResponse::Error {
            code: GuestFileTransferErrorCode::RateLimited,
            message: "cooldown active".to_owned(),
        };
        let err_rate_json = serde_json::to_string(&err_rate).unwrap_or_default();
        assert_eq!(
            err_rate_json,
            r#"{"type":"error","code":"rate_limited","message":"cooldown active"}"#
        );
        assert_eq!(
            serde_json::from_str::<GuestFileTransferResponse>(&err_rate_json).ok(),
            Some(err_rate)
        );
    }
}
