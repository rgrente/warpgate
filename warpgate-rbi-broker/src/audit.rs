use uuid::Uuid;

/// Machine-readable reason why an orphaned RBI session was reaped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrphanReapReason {
    /// Session existed in host cgroups or container runtime tasks without an active broker lease.
    NotInActiveLeases,
    /// Session lease exceeded its maximum configured TTL.
    LeaseExpired,
    /// Remote session lease heartbeat was not renewed within `heartbeat_ttl`.
    HeartbeatExpired,
}

impl OrphanReapReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotInActiveLeases => "not_in_active_leases",
            Self::LeaseExpired => "lease_expired",
            Self::HeartbeatExpired => "heartbeat_expired",
        }
    }
}

/// Where an orphaned RBI session artifact was discovered during reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrphanReapSource {
    /// Found only in the host cgroup v2 hierarchy.
    Cgroup,
    /// Found only in the container runtime task/container list.
    Runtime,
    /// Found in both the host cgroup v2 hierarchy and the container runtime.
    Both,
}

impl OrphanReapSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cgroup => "cgroup",
            Self::Runtime => "runtime",
            Self::Both => "both",
        }
    }
}

/// Emits a secret-free structured audit event when an orphaned RBI session is reaped.
pub fn emit_orphan_reaped(
    session_id: Uuid,
    reason: OrphanReapReason,
    source: OrphanReapSource,
) {
    tracing::info!(
        target: "audit",
        _type = "rbi_orphan_reaped",
        event = "rbi_orphan_reaped",
        session_id = %session_id,
        reason = reason.as_str(),
        source = source.as_str(),
        "Reaped orphaned RBI session"
    );
}

/// Emits a secret-free structured audit event when an unauthorized UDS peer is rejected.
pub fn emit_peer_denied(uid: u32, gid: u32, pid: Option<i32>) {
    tracing::warn!(
        target: "audit",
        _type = "rbi_broker_peer_denied",
        event = "rbi_broker_peer_denied",
        peer_uid = uid,
        peer_gid = gid,
        peer_pid = pid,
        "Rejected unauthorized RBI broker UDS peer"
    );
}

/// Emits a secret-free structured audit event when a remote QUIC+mTLS peer fails authentication.
pub fn emit_remote_peer_denied(remote_addr: std::net::SocketAddr, reason: &str) {
    tracing::warn!(
        target: "audit",
        _type = "rbi_broker_remote_peer_denied",
        event = "rbi_broker_remote_peer_denied",
        remote_addr = %remote_addr,
        reason = reason,
        "Rejected unauthenticated or unauthorized remote RBI broker QUIC+mTLS peer"
    );
}
