use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use sea_orm::DatabaseConnection;
use time::OffsetDateTime;
use warpgate_common::authzen::{AuthzenSubject, filter_forwarded_claims};
use warpgate_common::{AuthzenForwardClaim, Protocol, UserId, UserSessionId};
use warpgate_sso::VerifiedOidcClaims;

use crate::approvals::fresh_protocol_authzen_subject_with_ttl;

/// Failure mode when extracting a verified OIDC subject from a live session
/// or consumed native web-approval proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectLookupError {
    Missing,
    Expired,
}

/// Abstraction allowing `warpgate-protocol-http` to supply live verified OIDC
/// claims from a Poem `Session` without `warpgate-core` depending on `poem`.
/// Held behind `Arc<dyn HttpOidcClaimsProvider>` so [`AuthorizationProofSource`]
/// is `'static + Clone + Send + Sync` across `tokio::spawn` boundaries (`M2`).
pub trait HttpOidcClaimsProvider: Send + Sync + 'static {
    /// Reads the current verified OIDC claims bound to `(user_id, session_id)`
    /// at the exact call instant (called both before and after PDP I/O).
    fn verified_claims(
        &self,
        user_id: UserId,
        session_id: UserSessionId,
    ) -> Result<VerifiedOidcClaims, SubjectLookupError>;
}

/// Typed, owned `'static + Clone + Send + Sync` proof source presented by
/// protocol callers to [`crate::authorization::TargetAuthorizer`].
#[derive(Clone)]
pub enum AuthorizationProofSource {
    /// Browser-authenticated paths: HTTP proxy, Web-SSH, Web-Desktop, Web-RBI,
    /// and `GET /@warpgate/api/targets`.
    /// Rejects API tokens (`RequestAuthorization::UserToken`) fail-closed (`D2`).
    HttpSession {
        session_id: UserSessionId,
        claims: Arc<dyn HttpOidcClaimsProvider>,
    },
    /// Native target-bound paths: SSH named target, MySQL, PostgreSQL, RDP, VNC, Kubernetes.
    /// Reads and re-reads consumed `SessionApprovalRequest` rows bound to
    /// `(session_id, user_id, target_name, protocol)` within `native_approval_ttl`.
    NativeTargetApproval { session_id: UserSessionId },
    /// Native SSH untargeted menu discovery and menu-selected target dial.
    /// Reads and re-reads consumed `SessionApprovalRequest` rows with `target == ""`
    /// within `native_approval_ttl`, preserving strict separation between
    /// named-target and untargeted-menu proofs.
    NativeMenuApproval { session_id: UserSessionId },
}

impl fmt::Debug for AuthorizationProofSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpSession { session_id, .. } => f
                .debug_struct("HttpSession")
                .field("session_id", session_id)
                .finish_non_exhaustive(),
            Self::NativeTargetApproval { session_id } => f
                .debug_struct("NativeTargetApproval")
                .field("session_id", session_id)
                .finish(),
            Self::NativeMenuApproval { session_id } => f
                .debug_struct("NativeMenuApproval")
                .field("session_id", session_id)
                .finish(),
        }
    }
}

impl AuthorizationProofSource {
    pub const fn session_id(&self) -> UserSessionId {
        match self {
            Self::HttpSession { session_id, .. }
            | Self::NativeTargetApproval { session_id }
            | Self::NativeMenuApproval { session_id } => *session_id,
        }
    }

    pub(crate) async fn extract_target_subject(
        &self,
        db: &DatabaseConnection,
        user_id: UserId,
        target_name: &str,
        protocol: Protocol,
        native_approval_ttl: Duration,
        forward_claims: &[AuthzenForwardClaim],
    ) -> Result<AuthzenSubject, SubjectLookupError> {
        match self {
            Self::HttpSession { session_id, claims } => {
                let verified = claims.verified_claims(user_id, *session_id)?;
                subject_from_verified_claims(&verified, forward_claims)
            }
            Self::NativeTargetApproval { session_id } => fresh_protocol_authzen_subject_with_ttl(
                db,
                *session_id,
                target_name,
                protocol,
                user_id,
                Some(native_approval_ttl),
                forward_claims,
            )
            .await
            .map_err(|_| SubjectLookupError::Missing)?
            .ok_or(SubjectLookupError::Missing),
            Self::NativeMenuApproval { session_id } => {
                if protocol != Protocol::Ssh {
                    return Err(SubjectLookupError::Missing);
                }
                fresh_protocol_authzen_subject_with_ttl(
                    db,
                    *session_id,
                    "",
                    Protocol::Ssh,
                    user_id,
                    Some(native_approval_ttl),
                    forward_claims,
                )
                .await
                .map_err(|_| SubjectLookupError::Missing)?
                .ok_or(SubjectLookupError::Missing)
            }
        }
    }

    pub(crate) async fn extract_listing_subject(
        &self,
        db: &DatabaseConnection,
        user_id: UserId,
        native_approval_ttl: Duration,
        forward_claims: &[AuthzenForwardClaim],
    ) -> Result<AuthzenSubject, SubjectLookupError> {
        match self {
            Self::HttpSession { session_id, claims } => {
                let verified = claims.verified_claims(user_id, *session_id)?;
                subject_from_verified_claims(&verified, forward_claims)
            }
            Self::NativeMenuApproval { session_id } => fresh_protocol_authzen_subject_with_ttl(
                db,
                *session_id,
                "",
                Protocol::Ssh,
                user_id,
                Some(native_approval_ttl),
                forward_claims,
            )
            .await
            .map_err(|_| SubjectLookupError::Missing)?
            .ok_or(SubjectLookupError::Missing),
            Self::NativeTargetApproval { .. } => Err(SubjectLookupError::Missing),
        }
    }
}

pub(crate) fn subject_from_verified_claims(
    claims: &VerifiedOidcClaims,
    forward_claims: &[AuthzenForwardClaim],
) -> Result<AuthzenSubject, SubjectLookupError> {
    if claims.expires_at() <= OffsetDateTime::now_utc().unix_timestamp() {
        return Err(SubjectLookupError::Expired);
    }
    // An absent/malformed configured authorization claim is not equivalent to
    // a verified empty group set and therefore cannot authorize a request.
    let groups = claims
        .groups()
        .ok_or(SubjectLookupError::Missing)?
        .to_vec();
    let extra_claims = filter_forwarded_claims(claims.extra_claims(), forward_claims);
    Ok(AuthzenSubject {
        issuer: claims.issuer().to_owned(),
        sub: claims.subject().to_owned(),
        groups,
        extra_claims,
    })
}
