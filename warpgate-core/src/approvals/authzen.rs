//! Shared AuthZEN admission helpers for native protocols (SSH, Postgres,
//! MySQL, Kubernetes, RDP, VNC) backed by `Services::authzen`.

use std::collections::HashSet;

use sea_orm::DatabaseConnection;
use tracing::{info, warn};
use warpgate_common::authzen::{
    AuthzenClientError, AuthzenService, AuthzenSubject, AuthzenTargetResource,
};
use warpgate_common::{Protocol, TargetId, UserId, UserSessionId};

use super::{
    OidcSubjectSnapshot, fresh_protocol_authzen_subject_with_ttl,
    fresh_untargeted_ssh_session_subject_with_ttl,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolAuthzenOutcome {
    Disabled,
    Allowed,
    Denied,
}

#[derive(Debug, thiserror::Error)]
pub enum NativeAuthzenSearchError {
    #[error("native AuthZEN target filtering requires verified OIDC approval claims")]
    MissingVerifiedClaims,
    #[error("native AuthZEN target filtering failed: {0}")]
    Client(#[from] AuthzenClientError),
}

/// Evaluates AuthZEN target admission for any native protocol (`Ssh`, `MySql`,
/// `Postgres`, `Kubernetes`, `Rdp`, `Vnc`) using a fresh, consumed, target-bound
/// web-approval OIDC projection within `authzen.native_approval_ttl()`.
pub async fn evaluate_protocol_authzen(
    db: &DatabaseConnection,
    authzen: &AuthzenService,
    session_id: UserSessionId,
    target_name: &str,
    target_id: TargetId,
    protocol: Protocol,
    user_id: UserId,
) -> ProtocolAuthzenOutcome {
    if !authzen.is_active() {
        return ProtocolAuthzenOutcome::Disabled;
    }

    let ttl = Some(authzen.native_approval_ttl());
    let snapshot = match fresh_protocol_authzen_subject_with_ttl(
        db,
        session_id,
        target_name,
        protocol,
        user_id,
        ttl,
    )
    .await
    {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => {
            warn!(
                %protocol,
                target = %target_name,
                %user_id,
                "AuthZEN denied: missing or expired web-approval OIDC projection"
            );
            audit_protocol_decision(
                session_id,
                protocol,
                user_id,
                target_id,
                target_name,
                false,
                "missing_verified_oidc_claims",
            );
            return ProtocolAuthzenOutcome::Denied;
        }
        Err(error) => {
            warn!(%error, %protocol, target = %target_name, "AuthZEN DB lookup failed; failing closed");
            audit_protocol_decision(
                session_id,
                protocol,
                user_id,
                target_id,
                target_name,
                false,
                "db_lookup_error",
            );
            return ProtocolAuthzenOutcome::Denied;
        }
    };

    let subject = subject_from_snapshot(&snapshot, authzen);
    match authzen
        .evaluate_target(subject, target_id.0, protocol)
        .await
    {
        Ok(true) => {
            // Re-verify the snapshot did not expire or change in flight.
            let recheck = fresh_protocol_authzen_subject_with_ttl(
                db,
                session_id,
                target_name,
                protocol,
                user_id,
                ttl,
            )
            .await;
            if recheck.ok().flatten().as_ref() != Some(&snapshot) {
                warn!(
                    %protocol,
                    target = %target_name,
                    %user_id,
                    "AuthZEN denied: web-approval OIDC projection expired or changed in flight"
                );
                audit_protocol_decision(
                    session_id,
                    protocol,
                    user_id,
                    target_id,
                    target_name,
                    false,
                    "claims_changed_in_flight",
                );
                return ProtocolAuthzenOutcome::Denied;
            }
            audit_protocol_decision(
                session_id,
                protocol,
                user_id,
                target_id,
                target_name,
                true,
                "allowed",
            );
            ProtocolAuthzenOutcome::Allowed
        }
        Ok(false) => {
            audit_protocol_decision(
                session_id,
                protocol,
                user_id,
                target_id,
                target_name,
                false,
                "pdp_denied",
            );
            ProtocolAuthzenOutcome::Denied
        }
        Err(error) => {
            warn!(%error, %protocol, target = %target_name, "AuthZEN evaluation error; failing closed");
            audit_protocol_decision(
                session_id,
                protocol,
                user_id,
                target_id,
                target_name,
                false,
                "pdp_error",
            );
            ProtocolAuthzenOutcome::Denied
        }
    }
}

/// Evaluates AuthZEN admission for a target selected from the interactive SSH
/// target menu (backed by an untargeted SSH web-approval OIDC projection).
pub async fn evaluate_untargeted_ssh_authzen(
    db: &DatabaseConnection,
    authzen: &AuthzenService,
    session_id: UserSessionId,
    target_name: &str,
    target_id: TargetId,
    user_id: UserId,
) -> ProtocolAuthzenOutcome {
    if !authzen.is_active() {
        return ProtocolAuthzenOutcome::Disabled;
    }

    let ttl = Some(authzen.native_approval_ttl());
    let snapshot = match fresh_untargeted_ssh_session_subject_with_ttl(db, session_id, user_id, ttl)
        .await
    {
        Ok(Some(snapshot)) => snapshot,
        Ok(None) => {
            audit_protocol_decision(
                session_id,
                Protocol::Ssh,
                user_id,
                target_id,
                target_name,
                false,
                "missing_verified_oidc_claims",
            );
            return ProtocolAuthzenOutcome::Denied;
        }
        Err(error) => {
            warn!(%error, target = %target_name, "SSH AuthZEN DB lookup failed; failing closed");
            audit_protocol_decision(
                session_id,
                Protocol::Ssh,
                user_id,
                target_id,
                target_name,
                false,
                "db_lookup_error",
            );
            return ProtocolAuthzenOutcome::Denied;
        }
    };

    let subject = subject_from_snapshot(&snapshot, authzen);
    match authzen
        .evaluate_target(subject, target_id.0, Protocol::Ssh)
        .await
    {
        Ok(true) => {
            let recheck =
                fresh_untargeted_ssh_session_subject_with_ttl(db, session_id, user_id, ttl).await;
            if recheck.ok().flatten().as_ref() != Some(&snapshot) {
                audit_protocol_decision(
                    session_id,
                    Protocol::Ssh,
                    user_id,
                    target_id,
                    target_name,
                    false,
                    "claims_changed_in_flight",
                );
                return ProtocolAuthzenOutcome::Denied;
            }
            audit_protocol_decision(
                session_id,
                Protocol::Ssh,
                user_id,
                target_id,
                target_name,
                true,
                "allowed",
            );
            ProtocolAuthzenOutcome::Allowed
        }
        Ok(false) => {
            audit_protocol_decision(
                session_id,
                Protocol::Ssh,
                user_id,
                target_id,
                target_name,
                false,
                "pdp_denied",
            );
            ProtocolAuthzenOutcome::Denied
        }
        Err(error) => {
            warn!(%error, target = %target_name, "SSH AuthZEN evaluation error; failing closed");
            audit_protocol_decision(
                session_id,
                Protocol::Ssh,
                user_id,
                target_id,
                target_name,
                false,
                "pdp_error",
            );
            ProtocolAuthzenOutcome::Denied
        }
    }
}

/// Filters candidate SSH targets for the interactive SSH target menu via
/// AuthZEN Resource Search or Batch Evaluations.
pub async fn filter_untargeted_ssh_targets(
    db: &DatabaseConnection,
    authzen: &AuthzenService,
    session_id: UserSessionId,
    user_id: UserId,
    candidates: &[AuthzenTargetResource],
) -> Result<Option<HashSet<TargetId>>, NativeAuthzenSearchError> {
    if !authzen.is_active() {
        return Ok(None);
    }

    let ttl = Some(authzen.native_approval_ttl());
    let Some(snapshot) =
        fresh_untargeted_ssh_session_subject_with_ttl(db, session_id, user_id, ttl)
            .await
            .ok()
            .flatten()
    else {
        return Err(NativeAuthzenSearchError::MissingVerifiedClaims);
    };

    let subject = subject_from_snapshot(&snapshot, authzen);
    let Some(allowed) = authzen.filter_targets(subject, candidates).await? else {
        return Ok(None);
    };

    let recheck = fresh_untargeted_ssh_session_subject_with_ttl(db, session_id, user_id, ttl)
        .await
        .ok()
        .flatten();
    if recheck.as_ref() != Some(&snapshot) {
        return Err(NativeAuthzenSearchError::MissingVerifiedClaims);
    }

    Ok(Some(allowed.into_iter().map(TargetId).collect()))
}

fn subject_from_snapshot(
    snapshot: &OidcSubjectSnapshot,
    authzen: &AuthzenService,
) -> AuthzenSubject {
    AuthzenSubject {
        issuer: snapshot.issuer.clone(),
        sub: snapshot.sub.clone(),
        groups: snapshot.groups.clone(),
        extra_claims: authzen.project_claims(&snapshot.extra_claims),
    }
}

fn audit_protocol_decision(
    session_id: UserSessionId,
    protocol: Protocol,
    user_id: UserId,
    target_id: TargetId,
    target_name: &str,
    allowed: bool,
    reason: &'static str,
) {
    info!(
        target: "audit",
        _type = "ProtocolAuthzenDecision1",
        %session_id,
        %protocol,
        %user_id,
        %target_id,
        target_name = %target_name,
        allowed,
        reason,
        "Native protocol AuthZEN decision"
    );
}
