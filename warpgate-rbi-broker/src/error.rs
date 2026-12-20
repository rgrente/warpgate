use thiserror::Error;
use uuid::Uuid;

/// Errors produced by the RBI runtime broker, client, cgroup manager, runtime adapter,
/// and guest supervisor.
#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("unauthorized UDS peer: uid={uid}, gid={gid}")]
    UnauthorizedPeer { uid: u32, gid: u32 },

    #[error("failed to verify UDS peer credentials: {0}")]
    PeerCredUnavailable(String),

    #[error("session already exists: {0}")]
    SessionAlreadyExists(Uuid),

    #[error("session not found: {0}")]
    SessionNotFound(Uuid),

    #[error("maximum active session limit ({0}) reached")]
    MaxSessionsReached(usize),

    #[error("cgroup error: {0}")]
    Cgroup(String),

    #[error("container runtime error: {0}")]
    Runtime(String),

    #[error("guest configuration error: {0}")]
    GuestConfig(String),

    #[error("remote TLS/QUIC transport error: {0}")]
    Transport(String),

    #[error("unsupported platform: {0}")]
    UnsupportedPlatform(String),
}
