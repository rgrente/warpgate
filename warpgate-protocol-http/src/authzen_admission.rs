//! HTTP and browser web-client AuthZEN admission backed by `Services::authzen`.

use std::collections::HashSet;

use poem::session::Session;
use thiserror::Error;
use tracing::{info, warn};
use warpgate_common::authzen::{AuthzenClientError, AuthzenSubject, AuthzenTargetResource};
use warpgate_common::{Protocol, Target, TargetId};
use warpgate_common_http::{AuthenticatedRequestContext, RequestAuthorization};
use warpgate_sso::VerifiedOidcClaims;

use crate::common::SessionExt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebClientAuthzenOutcome {
    Disabled,
    Allowed,
    Denied,
}

#[derive(Debug, Error)]
pub enum HttpAuthzenSearchError {
    #[error("HTTP AuthZEN resource search requires verified browser OIDC claims")]
    MissingVerifiedClaims,
    #[error("HTTP AuthZEN resource search failed: {0}")]
    Client(#[from] AuthzenClientError),
}

/// Evaluates AuthZEN admission for an HTTP target proxy or WebSocket upgrade.
/// Returns `true` immediately when `authorization.mode == local`.
pub async fn allows(session: &Session, ctx: &AuthenticatedRequestContext, target: &Target) -> bool {
    let authzen = &ctx.services().authzen;
    if !authzen.is_active() {
        return true;
    }
    evaluate_browser_target(session, ctx, target, Protocol::Http).await
}

/// Evaluates AuthZEN admission for a browser web client (SSH, RDP, VNC).
pub async fn allows_web_client(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    target: &Target,
    protocol: Protocol,
) -> WebClientAuthzenOutcome {
    let authzen = &ctx.services().authzen;
    if !authzen.is_active() {
        return WebClientAuthzenOutcome::Disabled;
    }
    if evaluate_browser_target(session, ctx, target, protocol).await {
        WebClientAuthzenOutcome::Allowed
    } else {
        WebClientAuthzenOutcome::Denied
    }
}

/// Filters locally-authorized targets via AuthZEN Resource Search (or Batch
/// Evaluations). Returns `Ok(None)` when `authorization.mode == local`.
pub async fn authorized_target_ids(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    candidates: &[AuthzenTargetResource],
) -> Result<Option<HashSet<TargetId>>, HttpAuthzenSearchError> {
    let authzen = &ctx.services().authzen;
    if !authzen.is_active() {
        return Ok(None);
    }

    let Some(subject) = verified_browser_subject(session, ctx) else {
        warn!(
            user_id = %ctx.auth.user_id(),
            "HTTP AuthZEN target search denied: missing or expired verified browser OIDC claims"
        );
        return Err(HttpAuthzenSearchError::MissingVerifiedClaims);
    };

    let Some(allowed) = authzen.filter_targets(subject.clone(), candidates).await? else {
        return Ok(None);
    };

    // Re-check that the browser OIDC projection did not change or expire while
    // the PDP call was in flight.
    if verified_browser_subject(session, ctx).as_ref() != Some(&subject) {
        warn!(
            user_id = %ctx.auth.user_id(),
            "HTTP AuthZEN target search denied: verified browser OIDC claims changed in flight"
        );
        return Err(HttpAuthzenSearchError::MissingVerifiedClaims);
    }

    Ok(Some(allowed.into_iter().map(TargetId).collect()))
}

async fn evaluate_browser_target(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
    target: &Target,
    protocol: Protocol,
) -> bool {
    let authzen = &ctx.services().authzen;

    let Some(subject) = verified_browser_subject(session, ctx) else {
        warn!(
            target = %target.name,
            %protocol,
            user_id = %ctx.auth.user_id(),
            "HTTP AuthZEN denied: missing or expired verified browser OIDC claims"
        );
        audit_decision(ctx, target, protocol, false, "missing_verified_oidc_claims");
        return false;
    };

    match authzen
        .evaluate_target(subject.clone(), target.id.0, protocol)
        .await
    {
        Ok(true) => {
            if verified_browser_subject(session, ctx).as_ref() != Some(&subject) {
                warn!(
                    target = %target.name,
                    %protocol,
                    user_id = %ctx.auth.user_id(),
                    "HTTP AuthZEN denied: verified browser OIDC claims changed in flight"
                );
                audit_decision(ctx, target, protocol, false, "claims_changed_in_flight");
                return false;
            }
            audit_decision(ctx, target, protocol, true, "allowed");
            true
        }
        Ok(false) => {
            audit_decision(ctx, target, protocol, false, "pdp_denied");
            false
        }
        Err(error) => {
            warn!(
                %error,
                target = %target.name,
                %protocol,
                user_id = %ctx.auth.user_id(),
                "HTTP AuthZEN evaluation error; failing closed"
            );
            audit_decision(ctx, target, protocol, false, "pdp_error");
            false
        }
    }
}

fn verified_browser_subject(
    session: &Session,
    ctx: &AuthenticatedRequestContext,
) -> Option<AuthzenSubject> {
    let RequestAuthorization::Session(auth) = &ctx.auth else {
        return None;
    };
    let user_id = auth.user_id();
    let auth_session_id = session.get_session_id()?;
    let sso_state = session.get_sso_login_state()?;
    let claims = sso_state.claims_for(user_id, auth_session_id)?;
    verified_subject_from_claims(claims, &ctx.services().authzen)
}

fn verified_subject_from_claims(
    claims: &VerifiedOidcClaims,
    authzen: &warpgate_common::authzen::AuthzenService,
) -> Option<AuthzenSubject> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if claims.expires_at() <= now {
        return None;
    }
    let groups = claims.groups()?.to_vec();
    let extra_claims = authzen.project_claims(claims.extra_claims());
    Some(AuthzenSubject {
        issuer: claims.issuer().to_owned(),
        sub: claims.subject().to_owned(),
        groups,
        extra_claims,
    })
}

fn audit_decision(
    ctx: &AuthenticatedRequestContext,
    target: &Target,
    protocol: Protocol,
    allowed: bool,
    reason: &'static str,
) {
    info!(
        target: "audit",
        _type = "HttpAuthzenDecision1",
        user_id = %ctx.auth.user_id(),
        target_id = %target.id,
        target_name = %target.name,
        protocol = %protocol,
        allowed,
        reason,
        "HTTP AuthZEN decision"
    );
}
