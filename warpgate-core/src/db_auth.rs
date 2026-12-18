//! The authorization flow shared by the database protocols (MySQL, PostgreSQL).
//!
//! Both speak the same sequence — IP block, user lockout, credential policy,
//! brute-force accounting, target authorization — and differ only in how they
//! word a handful of messages. That difference is [`DbAuthTransport`];
//! everything else is [`run_db_authorization`], so the two protocols cannot
//! drift apart on any of the security-relevant steps.

use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing::{error, info, warn};
use url::Url;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthSelector, CredentialKind, RememberApprovalBy,
};
use warpgate_common::{Protocol, Secret, UserSessionId, WarpgateError};

use crate::approvals::{
    GateOutcome, GatedConnection, ProtocolAuthzenOutcome, evaluate_protocol_authzen,
    protocol_authzen_active,
};
use crate::auth::submit_credential;
use crate::login_protection::FailedAttemptInfo;
use crate::{
    ApprovedTarget, AuthorizedIdentity, Services, TargetAuthorization, TargetAuthorizationDecision,
    authorize_and_spend_ticket, authorize_for_target_by_name, wait_for_auth_completion,
};

/// Credential kinds the database protocols can collect. In-browser approval
/// is only offered where the protocol can show the prompt.
const fn supported_credential_kinds(web_approval: bool) -> &'static [CredentialKind] {
    if web_approval {
        &[CredentialKind::Password, CredentialKind::WebUserApproval]
    } else {
        &[CredentialKind::Password]
    }
}

/// Proof that the success message has not been sent yet. Exactly one is minted
/// per login and consumed by [`DbAuthTransport::send_auth_ok`], so a second send
/// doesn't compile — both protocols' clients treat a repeat as a protocol error.
#[non_exhaustive]
pub struct AuthOkPermit;

#[allow(async_fn_in_trait)]
pub trait DbAuthTransport {
    /// The owning protocol's error type. Core failures must convert into it so
    /// the flow can propagate rather than fail open.
    type Error: From<WarpgateError>;

    const PROTOCOL: Protocol;

    /// Whether this protocol can present a web-approval prompt mid-authentication.
    /// When false, a policy requiring web approval denies before the success
    /// message is sent, so the client sees a clean denial rather than an OK packet
    /// immediately followed by an error.
    const SUPPORTS_WEB_APPROVAL: bool;

    /// Ask the client for a password. `Ok(None)` means this protocol has no way
    /// to ask again — MySQL sends its password once, inside the handshake — and
    /// the login is denied.
    async fn prompt_password(&mut self) -> Result<Option<Secret<String>>, Self::Error>;

    /// Report a successful authentication. Consumes the login's only
    /// [`AuthOkPermit`], which is what limits it to one call.
    async fn send_auth_ok(&mut self, permit: AuthOkPermit) -> Result<(), Self::Error>;

    /// The gateway's externally reachable URL. Supplied by the protocol because
    /// deriving it lives in a crate above this one.
    async fn external_url(&mut self) -> Result<Url, Self::Error>;

    /// Show the user the web-approval link. `Ok(false)` if this protocol has no
    /// way to display one mid-authentication, which denies the login.
    async fn send_web_approval_prompt(
        &mut self,
        url: &Url,
        identification_string: &str,
    ) -> Result<bool, Self::Error>;

    /// Tell the client the login was denied.
    async fn send_denied(&mut self) -> Result<(), Self::Error>;

    /// Announce to the client that session is waiting for admin approval.
    /// The impl may take and consume the auth_ok permit at this point.
    async fn notify_awaiting_admin_approval(
        &mut self,
        _auth_ok: &mut Option<AuthOkPermit>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

async fn hold_for_admin_approval<T: DbAuthTransport>(
    transport: &mut T,
    services: &Services,
    authorization: TargetAuthorization,
    session_id: UserSessionId,
    connection: GatedConnection,
    auth_ok: &mut Option<AuthOkPermit>,
) -> Result<(GateOutcome, bool), T::Error> {
    let waited = AtomicBool::new(false);
    let outcome = services
        .require_admin_approval(authorization, session_id, connection, || async {
            waited.store(true, Ordering::Relaxed);
            transport.notify_awaiting_admin_approval(auth_ok).await
        })
        .await?;
    Ok((outcome, waited.load(Ordering::Relaxed)))
}

enum DbAuthzenGateOutcome<A> {
    Approved(A),
    NotApproved,
    DeniedByAuthzen,
}

async fn run_db_authzen_gate<A, E, Eval, EvalFut, Hold, HoldFut>(
    decision: TargetAuthorizationDecision,
    mut eval_authzen: Eval,
    hold_approval: Hold,
) -> Result<DbAuthzenGateOutcome<A>, E>
where
    E: From<WarpgateError>,
    Eval: FnMut() -> EvalFut,
    EvalFut: Future<Output = ProtocolAuthzenOutcome>,
    Hold: FnOnce(TargetAuthorization) -> HoldFut,
    HoldFut: Future<Output = Result<(Option<A>, bool), E>>,
{
    // Evaluate AuthZEN BEFORE holding for admin approval so PDP-denied users
    // cannot trigger admin-approval spam.
    let proof = match eval_authzen().await {
        ProtocolAuthzenOutcome::Disabled => None,
        ProtocolAuthzenOutcome::Allowed(proof) => Some(proof),
        ProtocolAuthzenOutcome::Denied => return Ok(DbAuthzenGateOutcome::DeniedByAuthzen),
    };

    let Some(authorization) = decision.into_authorized_with_proof(proof)? else {
        return Ok(DbAuthzenGateOutcome::DeniedByAuthzen);
    };

    let (approved, waited_for_approval) = hold_approval(authorization).await?;
    let Some(approved) = approved else {
        return Ok(DbAuthzenGateOutcome::NotApproved);
    };

    // Re-evaluate AuthZEN after a delayed admin approval in case permissions
    // were revoked or OIDC claims expired while waiting.
    if waited_for_approval && matches!(eval_authzen().await, ProtocolAuthzenOutcome::Denied) {
        return Ok(DbAuthzenGateOutcome::DeniedByAuthzen);
    }

    Ok(DbAuthzenGateOutcome::Approved(approved))
}

/// Authorizes a database-protocol login end to end.
///
/// `Ok(None)` means the login was denied and the client has already been told;
/// the caller only has to stop. A returned [`ApprovedTarget`] is proof the user
/// may open the target it names *and* that any administrator gate on it let this
/// connection through.
pub async fn run_db_authorization<T: DbAuthTransport>(
    transport: &mut T,
    services: &Services,
    session_id: UserSessionId,
    selector: AuthSelector,
    remote_ip: IpAddr,
) -> Result<Option<ApprovedTarget>, T::Error> {
    if warpgate_common::authzen::deny_uncovered_protocols() && !protocol_authzen_active() {
        warn!(
            protocol = %T::PROTOCOL,
            "Database target denied: AuthZEN uncovered-protocol guard is active"
        );
        transport.send_denied().await?;
        return Ok(None);
    }

    // A lookup error must fail closed: propagate it rather than letting a
    // possibly-blocked IP through.
    if let Some(block_info) = services
        .login_protection
        .check_ip_blocked(&remote_ip)
        .await?
    {
        warn!(
            ip = %remote_ip,
            expires_at = %block_info.expires_at,
            protocol = %T::PROTOCOL,
            "Auth from blocked IP"
        );
        transport.send_denied().await?;
        return Ok(None);
    }

    match selector {
        AuthSelector::User {
            username,
            target_name,
        } => {
            authorize_user(
                transport,
                services,
                session_id,
                &username,
                &target_name,
                remote_ip,
                AuthOkPermit,
            )
            .await
        }
        AuthSelector::Ticket { secret } => {
            if protocol_authzen_active() {
                warn!(
                    protocol = %T::PROTOCOL,
                    "Database ticket denied before spending: AuthZEN requires browser OIDC claims"
                );
                transport.send_denied().await?;
                return Ok(None);
            }
            let Some(authorization) = authorize_and_spend_ticket(
                &services.db,
                &services.login_protection,
                &secret,
                Some(remote_ip),
                T::PROTOCOL,
            )
            .await?
            else {
                transport.send_denied().await?;
                return Ok(None);
            };

            info!(
                "Authorized for {} with a ticket",
                authorization.target().name
            );
            let mut auth_ok = Some(AuthOkPermit);

            let (outcome, waited) = hold_for_admin_approval(
                transport,
                services,
                authorization,
                session_id,
                GatedConnection {
                    remote_ip: Some(remote_ip),
                    // tickets aren't stable credential fingerprints
                    credentials: RememberApprovalBy::Nothing,
                },
                &mut auth_ok,
            )
            .await?;

            let Some(approved) = outcome.approved() else {
                warn!("Session was not approved by an administrator");
                transport.send_denied().await?;
                return Ok(None);
            };

            if waited && !services.revalidate_target_authorization(&approved).await? {
                warn!(
                    target_id = %approved.target().id,
                    protocol = %T::PROTOCOL,
                    "Database ticket session denied by post-approval target/ticket revalidation"
                );
                services
                    .invalidate_remembered_admin_approval(session_id, &approved.target().name)
                    .await;
                transport.send_denied().await?;
                return Ok(None);
            }

            if let Some(permit) = auth_ok.take() {
                transport.send_auth_ok(permit).await?;
            }
            Ok(Some(approved))
        }
    }
}

async fn authorize_user<T: DbAuthTransport>(
    transport: &mut T,
    services: &Services,
    session_id: UserSessionId,
    username: &str,
    target_name: &str,
    remote_ip: IpAddr,
    auth_ok: AuthOkPermit,
) -> Result<Option<ApprovedTarget>, T::Error> {
    // As with the IP check above, a lookup error fails closed.
    if services
        .login_protection
        .check_user_locked(username)
        .await?
        .is_some()
    {
        warn!(%username, protocol = %T::PROTOCOL, "Auth for locked user");
        transport.send_denied().await?;
        return Ok(None);
    }

    let state_arc = services
        .create_auth_state(
            &session_id,
            username,
            T::PROTOCOL,
            target_name,
            supported_credential_kinds(T::SUPPORTS_WEB_APPROVAL),
            Some(remote_ip),
            Some("password"),
            true,
        )
        .await?;

    // Sent before the approval prompt because some clients discard anything that
    // arrives ahead of it, which spends the permit early.
    let mut auth_ok = Some(auth_ok);

    loop {
        let verification = state_arc.lock().await.verify();

        match verification {
            AuthResult::Accepted { user_info } => {
                let identity = {
                    let state = state_arc.lock().await;
                    AuthorizedIdentity::from_auth_state(&state)
                };
                // Verified `Accepted` a moment ago; a state that no longer is
                // means the login was concurrently rejected — deny.
                let Some(identity) = identity else {
                    transport.send_denied().await?;
                    return Ok(None);
                };

                let decision = authorize_for_target_by_name(
                    services.config_provider.as_ref(),
                    &identity,
                    target_name,
                )
                .await?;
                let Some(target_id) = decision.target().map(|t| t.id) else {
                    warn!("Target {target_name} not authorized for user {username}");
                    record_password_failure(services, username, remote_ip, T::PROTOCOL).await;
                    transport.send_denied().await?;
                    return Ok(None);
                };

                let credentials = state_arc.lock().await.remembered_by();
                let approved = match run_db_authzen_gate(
                    decision,
                    || {
                        evaluate_protocol_authzen(
                            &services.db,
                            session_id,
                            target_name,
                            target_id,
                            T::PROTOCOL,
                            user_info.id,
                        )
                    },
                    |authorization| async {
                        let (outcome, waited) = hold_for_admin_approval(
                            transport,
                            services,
                            authorization,
                            session_id,
                            GatedConnection {
                                remote_ip: Some(remote_ip),
                                credentials,
                            },
                            &mut auth_ok,
                        )
                        .await?;
                        let Some(approved) = outcome.approved() else {
                            return Ok::<_, T::Error>((None, waited));
                        };
                        if waited && !services.revalidate_target_authorization(&approved).await? {
                            warn!(
                                target = %target_name,
                                protocol = %T::PROTOCOL,
                                "Database target denied by post-approval target/identity/RBAC revalidation"
                            );
                            services
                                .invalidate_remembered_admin_approval(
                                    session_id,
                                    &approved.target().name,
                                )
                                .await;
                            return Ok::<_, T::Error>((None, waited));
                        }
                        Ok::<_, T::Error>((Some(approved), waited))
                    },
                )
                .await?
                {
                    DbAuthzenGateOutcome::Approved(approved) => approved,
                    DbAuthzenGateOutcome::NotApproved => {
                        warn!("Session was not approved by an administrator");
                        transport.send_denied().await?;
                        return Ok(None);
                    }
                    DbAuthzenGateOutcome::DeniedByAuthzen => {
                        services
                            .invalidate_remembered_admin_approval(session_id, target_name)
                            .await;
                        warn!(
                            target = %target_name,
                            protocol = %T::PROTOCOL,
                            "Database target denied by AuthZEN"
                        );
                        transport.send_denied().await?;
                        return Ok(None);
                    }
                };

                if let Some(permit) = auth_ok.take() {
                    transport.send_auth_ok(permit).await?;
                }

                let _ = services
                    .login_protection
                    .clear_failed_attempts(&remote_ip, &user_info.username)
                    .await;

                return Ok(Some(approved));
            }

            AuthResult::Need(kinds) if kinds.contains(&CredentialKind::Password) => {
                let Some(password) = transport.prompt_password().await? else {
                    transport.send_denied().await?;
                    return Ok(None);
                };

                let outcome = submit_credential(
                    &mut *state_arc.lock().await,
                    AuthCredential::Password(password),
                    services.config_provider.as_ref(),
                    &services.login_protection,
                )
                .await?;

                // Only an invalid password counts toward brute-force protection;
                // a valid one that needs a further factor does not.
                if !outcome.is_valid() {
                    record_password_failure(services, username, remote_ip, T::PROTOCOL).await;
                    transport.send_denied().await?;
                    return Ok(None);
                }
            }

            AuthResult::Need(kinds) if kinds.contains(&CredentialKind::WebUserApproval) => {
                if services.try_web_approval_bypass(&state_arc).await? {
                    continue;
                }

                // Deny before the success message is sent: a protocol that can't
                // show the prompt would otherwise reach `send_denied` having
                // already spent the permit, sending the client OK then error.
                if !T::SUPPORTS_WEB_APPROVAL {
                    warn!(
                        protocol = %T::PROTOCOL,
                        "Web user approval is required but not supported by this protocol"
                    );
                    transport.send_denied().await?;
                    return Ok(None);
                }

                let identification_string =
                    state_arc.lock().await.identification_string().to_owned();

                let external_url = match transport.external_url().await {
                    Ok(url) => url,
                    Err(error) => {
                        error!("Failed to construct external URL");
                        transport.send_denied().await?;
                        return Err(error);
                    }
                };
                let login_url = state_arc
                    .lock()
                    .await
                    .construct_web_approval_url(external_url);

                if let Some(permit) = auth_ok.take() {
                    transport.send_auth_ok(permit).await?;
                }

                if !transport
                    .send_web_approval_prompt(&login_url, &identification_string)
                    .await?
                {
                    transport.send_denied().await?;
                    return Ok(None);
                }

                if !matches!(
                    wait_for_auth_completion(&state_arc).await,
                    AuthResult::Accepted { .. }
                ) {
                    warn!("Web user approval failed");
                    transport.send_denied().await?;
                    return Ok(None);
                }
            }

            // A factor this protocol can't collect.
            AuthResult::Need(_) => {
                transport.send_denied().await?;
                return Ok(None);
            }

            AuthResult::Rejected => {
                record_password_failure(services, username, remote_ip, T::PROTOCOL).await;
                transport.send_denied().await?;
                return Ok(None);
            }
        }
    }
}

async fn record_password_failure(
    services: &Services,
    username: &str,
    remote_ip: IpAddr,
    protocol: Protocol,
) {
    let _ = services
        .login_protection
        .record_failed_attempt(FailedAttemptInfo {
            username: username.to_owned(),
            remote_ip,
            protocol,
            credential_type: "password".to_owned(),
        })
        .await;
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;

    use uuid::Uuid;
    use warpgate_common::auth::AuthStateUserInfo;
    use warpgate_common::{Target, TargetId, TargetOptions, UserId};

    use super::*;
    use crate::ExternalAuthorizationProof;

    fn pg_decision() -> (TargetAuthorizationDecision, UserId, TargetId) {
        let user_id = UserId(Uuid::new_v4());
        let target_id = TargetId(Uuid::new_v4());
        let target = Target {
            id: target_id,
            name: "pg-prod".into(),
            description: String::new(),
            allow_roles: vec![],
            options: serde_json::from_value::<TargetOptions>(serde_json::json!({
                "postgres": { "host": "127.0.0.1" }
            }))
            .unwrap(),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: true,
            ticket_max_uses: None,
            provider: None,
        };
        let auth = TargetAuthorization::for_test(
            AuthStateUserInfo {
                id: user_id,
                username: "alice".into(),
            },
            target,
            Protocol::Postgres,
        );
        (TargetAuthorizationDecision::Authorized(auth), user_id, target_id)
    }

    #[tokio::test]
    async fn pre_approval_authzen_deny_skips_admin_approval_hold() {
        let (decision, _, _) = pg_decision();
        let hold_called = AtomicBool::new(false);
        let eval_calls = AtomicUsize::new(0);

        let outcome = run_db_authzen_gate::<(), WarpgateError, _, _, _, _>(
            decision,
            || {
                eval_calls.fetch_add(1, Ordering::SeqCst);
                async { ProtocolAuthzenOutcome::Denied }
            },
            |_auth| {
                hold_called.store(true, Ordering::SeqCst);
                async { Ok((Some(()), true)) }
            },
        )
        .await
        .unwrap();

        assert!(matches!(outcome, DbAuthzenGateOutcome::DeniedByAuthzen));
        assert_eq!(eval_calls.load(Ordering::SeqCst), 1);
        assert!(
            !hold_called.load(Ordering::SeqCst),
            "PDP-denied database user must not trigger admin approval"
        );
    }

    #[tokio::test]
    async fn post_approval_authzen_reevaluation_denies_after_revocation() {
        let (decision, user_id, target_id) = pg_decision();
        let outcomes = std::sync::Mutex::new(VecDeque::from([
            ProtocolAuthzenOutcome::Allowed(ExternalAuthorizationProof::from_verified_decision(
                user_id,
                target_id,
                Protocol::Postgres,
            )),
            ProtocolAuthzenOutcome::Denied,
        ]));
        let eval_calls = AtomicUsize::new(0);

        let outcome = run_db_authzen_gate::<(), WarpgateError, _, _, _, _>(
            decision,
            || {
                eval_calls.fetch_add(1, Ordering::SeqCst);
                let next = outcomes.lock().unwrap().pop_front().unwrap();
                async move { next }
            },
            |_auth| async { Ok((Some(()), true)) },
        )
        .await
        .unwrap();

        assert!(matches!(outcome, DbAuthzenGateOutcome::DeniedByAuthzen));
        assert_eq!(eval_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn post_approval_authzen_reevaluation_allows_when_still_authorized() {
        let (decision, user_id, target_id) = pg_decision();
        let eval_calls = AtomicUsize::new(0);

        let outcome = run_db_authzen_gate::<usize, WarpgateError, _, _, _, _>(
            decision,
            || {
                eval_calls.fetch_add(1, Ordering::SeqCst);
                let proof = ExternalAuthorizationProof::from_verified_decision(
                    user_id,
                    target_id,
                    Protocol::Postgres,
                );
                async move { ProtocolAuthzenOutcome::Allowed(proof) }
            },
            |_auth| async { Ok((Some(7), true)) },
        )
        .await
        .unwrap();

        assert!(matches!(outcome, DbAuthzenGateOutcome::Approved(7)));
        assert_eq!(eval_calls.load(Ordering::SeqCst), 2);
    }
}
