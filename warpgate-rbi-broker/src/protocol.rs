use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use crate::cgroup::CgroupLimits;
use crate::error::BrokerError;

/// Maximum serialized JSON frame size accepted over the broker UDS or guest handshake stream.
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

/// Closed set of broker-approved session resource profiles.
///
/// The Warpgate daemon can ONLY pick one of these declarative profiles; it can never supply
/// raw OCI specs, image references, host bind mounts, or arbitrary environment variables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionProfile {
    /// Standard isolated Chromium sandbox (2 vCPU, 1536 MiB RAM, 512 PIDs).
    #[default]
    Standard,
    /// Higher-memory profile for heavy web applications (2 vCPU, 3072 MiB RAM, 768 PIDs).
    HighMemory,
    /// Minimal resource profile for lightweight targets (1 vCPU, 1024 MiB RAM, 256 PIDs).
    Compact,
}

impl SessionProfile {
    /// Returns the broker-enforced cgroup v2 resource limits for this declarative profile.
    pub const fn default_cgroup_limits(self) -> CgroupLimits {
        match self {
            Self::Standard => CgroupLimits {
                cpu_quota_us: 200_000,
                cpu_period_us: 100_000,
                memory_max_bytes: 1536 * 1024 * 1024,
                pids_max: 512,
            },
            Self::HighMemory => CgroupLimits {
                cpu_quota_us: 200_000,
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
    pub state: SessionState,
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

/// Response returned from `warpgate-rbi-broker` to Warpgate over UDS.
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
            return Err(BrokerError::Protocol("internal frame buffer error".to_owned()));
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
