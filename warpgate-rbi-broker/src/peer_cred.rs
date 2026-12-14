use tokio::net::UnixStream;

use crate::error::BrokerError;

/// Authenticated kernel-verified Unix domain socket peer identity (`SO_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
}

/// Fail-closed allowlist policy for `SO_PEERCRED` verification on the broker UDS.
///
/// - If `allowed_uids` is empty, EVERY peer is denied (fail closed).
/// - If `allowed_gids` is `Some(gids)`, the peer's GID must ALSO match an entry in `gids`
///   (an empty `Some(vec![])` denies every peer).
/// - If `allowed_gids` is `None`, only `allowed_uids` is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAuthPolicy {
    pub allowed_uids: Vec<u32>,
    pub allowed_gids: Option<Vec<u32>>,
}

impl PeerAuthPolicy {
    /// Allows only the specified UIDs. Empty list fails closed (denies all).
    pub const fn allow_uids(allowed_uids: Vec<u32>) -> Self {
        Self {
            allowed_uids,
            allowed_gids: None,
        }
    }

    /// Requires the peer UID to be in `allowed_uids` AND the peer GID to be in `allowed_gids`.
    pub const fn allow_uids_and_gids(allowed_uids: Vec<u32>, allowed_gids: Vec<u32>) -> Self {
        Self {
            allowed_uids,
            allowed_gids: Some(allowed_gids),
        }
    }

    /// Checks whether a `(uid, gid)` pair is authorized under this policy.
    pub fn is_allowed(&self, uid: u32, gid: u32) -> bool {
        if self.allowed_uids.is_empty() || !self.allowed_uids.contains(&uid) {
            return false;
        }
        if let Some(allowed_gids) = &self.allowed_gids
            && (allowed_gids.is_empty() || !allowed_gids.contains(&gid))
        {
            return false;
        }
        true
    }
}

/// Verifies the connecting peer's kernel-provided `SO_PEERCRED` credentials against `policy`.
///
/// Always fails closed if `SO_PEERCRED` retrieval fails or if UID/GID is not allowed.
pub fn verify_peer_cred(
    stream: &UnixStream,
    policy: &PeerAuthPolicy,
) -> Result<PeerIdentity, BrokerError> {
    let cred = stream
        .peer_cred()
        .map_err(|err| BrokerError::PeerCredUnavailable(err.to_string()))?;

    let identity = PeerIdentity {
        uid: cred.uid(),
        gid: cred.gid(),
        pid: cred.pid(),
    };

    if !policy.is_allowed(identity.uid, identity.gid) {
        return Err(BrokerError::UnauthorizedPeer {
            uid: identity.uid,
            gid: identity.gid,
        });
    }

    Ok(identity)
}
