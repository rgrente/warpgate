//! Shared viewer authentication for the native desktop protocols (RDP, VNC).
//!
//! Both collect a username + password up front and then, when the credential policy needs
//! more, gather an interactive second factor (TOTP / web approval) on a per-protocol holding
//! screen. The up-front evaluation, target resolution, brute-force wiring, and web-approval
//! URL are identical between them and live here once; each protocol supplies only its
//! options-variant type (`TargetVncOptions` / `TargetRdpOptions`), which carries the
//! protocol name and narrows the target.

mod hold_screen;
mod otp;

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, bail};
pub use hold_screen::{
    Deadline, HoldEvent, HoldFrame, HoldInputSource, HoldPainter, hold_while, run_hold_screen,
};
pub use otp::{MAX_OTP_ATTEMPTS, OtpAction, OtpActionApplyOutcome, OtpEntry};
use tokio::sync::Mutex;
use tracing::warn;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthSelector, AuthState, CredentialKind, RememberApprovalBy,
};
use warpgate_common::{
    Secret, TargetOptionsVariant, TargetSessionId, UserSessionId, WarpgateError,
};
use warpgate_common_http::ext::construct_external_url;
use warpgate_core::approvals::{
    Admission, GatedConnection, ProtocolAuthzenOutcome, admit_target_session_with_revalidation,
    evaluate_protocol_authzen, protocol_authzen_active,
};
use warpgate_core::auth::submit_credential;
use warpgate_core::login_protection::FailedAttemptInfo;
use warpgate_core::recordings::{DesktopRecorder, DesktopRecordingMetadata};
use warpgate_core::{
    AdmittedTarget, AuthorizedIdentity, Services, TargetAuthorization, TargetAuthorizationDecision,
    WarpgateServerHandle, authorize_and_spend_ticket, authorize_for_target_by_name,
};
use warpgate_desktop_ui::AuthPrompt;

/// A session awaiting its interactive second factor after a valid password.
pub struct InteractiveAuth {
    pub state_id: UserSessionId,
    pub username: String,
    pub target_name: String,
    pub remote_ip: IpAddr,
}

/// Result of evaluating the viewer's up-front (password / ticket) credentials.
#[allow(clippy::large_enum_variant)]
pub enum DesktopAuthOutcome<O> {
    /// Fully authenticated (password-only policy, or ticket auth). The target
    /// and its protocol-specific options travel inside the authorization decision.
    Authorized {
        authorization: TargetAuthorizationDecision<O>,
    },
    /// Password accepted, but the policy needs an interactive second factor — collected on
    /// the per-protocol holding screen.
    NeedsInteractive(InteractiveAuth),
    /// Rejected, invalid, blocked, or a required factor that can't be collected over the
    /// desktop protocol.
    Failed,
}

/// Evaluate the viewer's submitted credentials for the protocol whose options
/// variant is `O`.
///
/// A password-only policy (or a ticket) authorises immediately; a policy that additionally
/// needs a factor the holding screen can collect (TOTP / web approval) — and *only* such
/// factors — returns [`DesktopAuthOutcome::NeedsInteractive`]. Anything else fails.
pub async fn authenticate<O: TargetOptionsVariant>(
    services: &Services,
    server_handle: &Arc<Mutex<WarpgateServerHandle>>,
    selector: &str,
    password: String,
    remote_address: SocketAddr,
) -> Result<DesktopAuthOutcome<O>> {
    if warpgate_common::authzen::deny_uncovered_protocols() && !protocol_authzen_active() {
        warn!(
            protocol = %O::PROTOCOL,
            "Desktop target denied: AuthZEN uncovered-protocol guard is active"
        );
        return Ok(DesktopAuthOutcome::Failed);
    }

    let selector: AuthSelector = selector.into();

    match selector {
        AuthSelector::User {
            username,
            target_name,
        } => {
            let remote_ip = remote_address.ip();

            // Brute-force protection: reject blocked IPs / locked users before evaluating
            // credentials. Fail closed (propagate lookup errors).
            if services
                .login_protection
                .check_ip_blocked(&remote_ip)
                .await?
                .is_some()
            {
                warn!(ip = %remote_ip, protocol = %O::PROTOCOL, "Desktop auth attempt from blocked IP");
                return Ok(DesktopAuthOutcome::Failed);
            }
            if services
                .login_protection
                .check_user_locked(&username)
                .await?
                .is_some()
            {
                warn!(username = %username, protocol = %O::PROTOCOL, "Desktop auth attempt for locked user");
                return Ok(DesktopAuthOutcome::Failed);
            }

            let session_id = server_handle.lock().await.user_session_id();

            let state_arc = services
                .create_auth_state(
                    &session_id,
                    &username,
                    O::PROTOCOL,
                    &target_name,
                    &[
                        CredentialKind::Password,
                        CredentialKind::Totp,
                        CredentialKind::WebUserApproval,
                    ],
                    Some(remote_address.ip()),
                    Some("password"),
                    true,
                )
                .await?;

            // Validate password when the user's credential policy requires it.
            // Pure web-approval OIDC policies (`["web"]`) skip local password
            // verification and proceed directly to browser approval / bypass.
            let needs_password = matches!(
                state_arc.lock().await.verify(),
                AuthResult::Need(ref kinds) if kinds.contains(&CredentialKind::Password)
            );
            if needs_password {
                let mut state = state_arc.lock().await;
                let outcome = submit_credential(
                    &mut state,
                    AuthCredential::Password(Secret::new(password)),
                    services.config_provider.as_ref(),
                    &services.login_protection,
                )
                .await?;
                if !outcome.is_valid() {
                    let _ = services
                        .login_protection
                        .record_failed_attempt(FailedAttemptInfo {
                            username: username.clone(),
                            remote_ip,
                            protocol: O::PROTOCOL,
                            credential_type: "password".to_string(),
                        })
                        .await;
                    return Ok(DesktopAuthOutcome::Failed);
                }
            }

            // Bypass the web-approval step when a matching approval is still
            // within the grace period.
            let needs_web_approval = matches!(
                state_arc.lock().await.verify(),
                AuthResult::Need(ref kinds) if kinds.contains(&CredentialKind::WebUserApproval)
            );
            if needs_web_approval {
                services.try_web_approval_bypass(&state_arc).await?;
            }

            let verification = state_arc.lock().await.verify();
            match verification {
                AuthResult::Accepted { user_info } => {
                    let _ = services
                        .login_protection
                        .clear_failed_attempts(&remote_ip, &user_info.username)
                        .await;
                    // Verified `Accepted` a moment ago; a state that no longer
                    // is means the login was concurrently rejected — deny.
                    let Some(identity) =
                        AuthorizedIdentity::from_auth_state(&*state_arc.lock().await)
                    else {
                        return Ok(DesktopAuthOutcome::Failed);
                    };
                    let authorization =
                        finalize_user_auth::<O>(services, &identity, &target_name).await?;
                    Ok(DesktopAuthOutcome::Authorized { authorization })
                }
                // Go interactive only when *every* still-needed factor is one the holding
                // screen can collect; otherwise the session could never complete.
                AuthResult::Need(kinds)
                    if kinds.iter().all(|k| {
                        matches!(k, CredentialKind::Totp | CredentialKind::WebUserApproval)
                    }) =>
                {
                    Ok(DesktopAuthOutcome::NeedsInteractive(InteractiveAuth {
                        state_id: session_id,
                        username,
                        target_name,
                        remote_ip,
                    }))
                }
                AuthResult::Need(_) | AuthResult::Rejected => Ok(DesktopAuthOutcome::Failed),
            }
        }
        AuthSelector::Ticket { secret } => {
            if protocol_authzen_active() {
                warn!(
                    protocol = %O::PROTOCOL,
                    "Desktop ticket denied before spending: AuthZEN requires browser OIDC claims"
                );
                return Ok(DesktopAuthOutcome::Failed);
            }
            match authorize_and_spend_ticket(
                &services.db,
                &services.login_protection,
                &secret,
                Some(remote_address.ip()),
                O::PROTOCOL,
            )
            .await?
            {
                Some(authorization) => {
                    let target_name = authorization.target().name.clone();
                    let Ok(authorization) = authorization.narrow::<O>() else {
                        bail!("Target {target_name} is not a {} target", O::PROTOCOL);
                    };
                    Ok(DesktopAuthOutcome::Authorized {
                        authorization: TargetAuthorizationDecision::Authorized(authorization),
                    })
                }
                None => Ok(DesktopAuthOutcome::Failed),
            }
        }
    }
}

/// Authorise an authenticated identity against a target and narrow it to the
/// protocol's options variant. Used after the holding screen completes the
/// interactive factor; taking the sealed [`AuthorizedIdentity`] means the
/// authentication behind it happened by construction.
pub async fn finalize_user_auth<O: TargetOptionsVariant>(
    services: &Services,
    identity: &AuthorizedIdentity,
    target_name: &str,
) -> Result<TargetAuthorizationDecision<O>> {
    if warpgate_common::authzen::deny_uncovered_protocols() && !protocol_authzen_active() {
        bail!(
            "Target {target_name} denied: {} is not covered by AuthZEN",
            O::PROTOCOL
        );
    }

    let decision =
        authorize_for_target_by_name(services.config_provider.as_ref(), identity, target_name)
            .await?;
    if decision.target().is_none() {
        bail!(
            "Target {target_name} not authorized for {}",
            identity.username
        );
    }
    let Ok(decision) = decision.narrow::<O>() else {
        bail!("Target {target_name} is not a {} target", O::PROTOCOL);
    };
    Ok(decision)
}

/// Hold state (either waiting for admin approval or connecting)
#[derive(Default)]
pub struct AdmissionHold {
    awaiting_approval: AtomicBool,
}

impl AdmissionHold {
    pub fn frame(&self) -> HoldFrame<'static> {
        if self.awaiting_approval.load(Ordering::Relaxed) {
            HoldFrame::AwaitingApproval
        } else {
            HoldFrame::Connecting
        }
    }
}

/// Start a target session, evaluating AuthZEN before holding for approval or
/// registering a target session, and re-evaluating after delayed admin approval.
pub async fn admit_desktop_session<O: Send + Sync>(
    services: &Services,
    server_handle: &Arc<Mutex<WarpgateServerHandle>>,
    authorization: TargetAuthorizationDecision<O>,
    remote_ip: Option<IpAddr>,
    hold: &AdmissionHold,
) -> Result<AdmittedTarget<O>, WarpgateError> {
    let session_id = server_handle.lock().await.user_session_id();
    let state = services.auth_state_store.lock().await.get(&session_id);
    let credentials = match state {
        Some(state) => state.lock().await.remembered_by(),
        None => RememberApprovalBy::Nothing,
    };

    let Some(target) = authorization.target() else {
        return Err(WarpgateError::InvalidTarget);
    };
    let Some(user_info) = authorization.user_info() else {
        return Err(WarpgateError::InvalidTarget);
    };
    let target_name = target.name.clone();
    let target_id = target.id;
    let user_id = user_info.id;
    let protocol = target.options.protocol();

    run_desktop_authzen_gate(
        authorization,
        &target_name,
        || {
            evaluate_protocol_authzen(
                &services.db,
                session_id,
                &target_name,
                target_id,
                protocol,
                user_id,
            )
        },
        |authorization| async {
            let denied = || {
                WarpgateError::Other(
                    anyhow::anyhow!("Target {target_name} denied by AuthZEN").into(),
                )
            };
            let admission = admit_target_session_with_revalidation(
                services,
                server_handle,
                authorization,
                GatedConnection {
                    remote_ip,
                    credentials,
                },
                || async {
                    hold.awaiting_approval.store(true, Ordering::Relaxed);
                    Ok(())
                },
                |_approved, waited| {
                    let target_name = target_name.clone();
                    async move {
                        if !waited {
                            return Ok(true);
                        }
                        Ok(!matches!(
                            evaluate_protocol_authzen(
                                &services.db,
                                session_id,
                                &target_name,
                                target_id,
                                protocol,
                                user_id,
                            )
                            .await,
                            ProtocolAuthzenOutcome::Denied
                        ))
                    }
                },
            )
            .await?;
            match admission {
                Admission::Admitted(admitted) => Ok((admitted, false)),
                Admission::Denied => {
                    server_handle.lock().await.discard_if_provisional().await;
                    Err(denied())
                }
                Admission::Refused | Admission::Expired => {
                    server_handle.lock().await.discard_if_provisional().await;
                    Err(WarpgateError::SessionNotApproved)
                }
            }
        },
    )
    .await
}

async fn run_desktop_authzen_gate<O, A, Eval, EvalFut, Admit, AdmitFut>(
    authorization: TargetAuthorizationDecision<O>,
    target_name: &str,
    mut eval_authzen: Eval,
    admit: Admit,
) -> Result<A, WarpgateError>
where
    Eval: FnMut() -> EvalFut,
    EvalFut: Future<Output = ProtocolAuthzenOutcome>,
    Admit: FnOnce(TargetAuthorization<O>) -> AdmitFut,
    AdmitFut: Future<Output = Result<(A, bool), WarpgateError>>,
{
    let denied = || {
        WarpgateError::Other(anyhow::anyhow!("Target {target_name} denied by AuthZEN").into())
    };

    // Evaluate AuthZEN BEFORE admit_target_session so PDP-denied users cannot
    // trigger admin approval spam or create TargetSession rows.
    let proof = match eval_authzen().await {
        ProtocolAuthzenOutcome::Disabled => None,
        ProtocolAuthzenOutcome::Allowed(proof) => Some(proof),
        ProtocolAuthzenOutcome::Denied => return Err(denied()),
    };

    let Some(authorization) = authorization.into_authorized_with_proof(proof)? else {
        return Err(denied());
    };

    let (admitted, waited_for_approval) = admit(authorization).await?;

    // Re-evaluate AuthZEN after a delayed admin approval in case permissions
    // were revoked or OIDC claims expired during the wait.
    if waited_for_approval && matches!(eval_authzen().await, ProtocolAuthzenOutcome::Denied) {
        return Err(denied());
    }

    Ok(admitted)
}

/// Build the browser web-approval URL for the current auth state, or `None` if the external
/// URL can't be constructed.
async fn web_approval_url(services: &Services, state: &Arc<Mutex<AuthState>>) -> Option<String> {
    let external_url = {
        let config = services.config.lock().await;
        construct_external_url(None, &config, None)
            .await
            .inspect_err(|error| warn!(%error, "Failed to construct external URL"))
            .ok()?
    };
    let url = state.lock().await.construct_web_approval_url(external_url);
    Some(url.to_string())
}

/// Start a Desktop recording for a native desktop session (RDP / VNC). Returns `None` when
/// recording is disabled, or fails to start (logged against `protocol_label`).
pub async fn start_recording(
    services: &Services,
    target_session_id: &TargetSessionId,
    protocol_label: &str,
) -> Option<DesktopRecorder> {
    match services
        .recordings
        .start::<DesktopRecorder, _>(target_session_id, DesktopRecordingMetadata::Desktop)
        .await
    {
        Ok(recorder) => recorder,
        Err(error) => {
            warn!(%error, protocol = protocol_label, "Failed to start desktop session recording");
            None
        }
    }
}

/// Pick the holding-screen prompt for the still-needed credentials: TOTP takes precedence
/// over web approval when the policy allows either. `None` when neither is collectable on the
/// holding screen. `entered_otp` is echoed back into the OTP prompt.
pub async fn auth_prompt(
    services: &Services,
    state: &Arc<Mutex<AuthState>>,
    needed: &HashSet<CredentialKind>,
    entered_otp: &str,
) -> Option<AuthPrompt> {
    if needed.contains(&CredentialKind::Totp) {
        Some(AuthPrompt::Otp {
            entered: entered_otp.to_owned(),
        })
    } else if needed.contains(&CredentialKind::WebUserApproval) {
        Some(AuthPrompt::WebApproval {
            url: web_approval_url(services, state).await,
            security_key: state.lock().await.identification_string().to_owned(),
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;

    use uuid::Uuid;
    use warpgate_common::auth::AuthStateUserInfo;
    use warpgate_common::{Protocol, Target, TargetId, TargetOptions, TargetRdpOptions, UserId};
    use warpgate_core::ExternalAuthorizationProof;

    use super::*;

    fn rdp_decision() -> (TargetAuthorizationDecision<TargetRdpOptions>, UserId, TargetId) {
        let user_id = UserId(Uuid::new_v4());
        let target_id = TargetId(Uuid::new_v4());
        let target = Target {
            id: target_id,
            name: "rdp-prod".into(),
            description: String::new(),
            allow_roles: vec![],
            options: TargetOptions::Rdp(TargetRdpOptions {
                host: "127.0.0.1".into(),
                port: 3389,
                username: "admin".into(),
                domain: None,
                kdc_url: None,
                auth: Default::default(),
                verify_tls: false,
                compression: Default::default(),
                interactive_logon: false,
                tls_security: Default::default(),
            }),
            rate_limit_bytes_per_second: None,
            group_id: None,
            ticket_max_duration_seconds: None,
            ticket_requests_disabled: false,
            ticket_require_approval: false,
            require_approval: true,
            ticket_max_uses: None,
            provider: None,
        };
        let auth = TargetAuthorization::for_ticket_session(
            AuthStateUserInfo {
                id: user_id,
                username: "alice".into(),
            },
            target,
            None,
            Protocol::Rdp,
        )
        .unwrap()
        .narrow::<TargetRdpOptions>()
        .unwrap();
        (TargetAuthorizationDecision::Authorized(auth), user_id, target_id)
    }

    #[tokio::test]
    async fn pre_approval_authzen_deny_skips_admit_target_session() {
        let (decision, _, _) = rdp_decision();
        let admit_called = AtomicBool::new(false);
        let eval_calls = AtomicUsize::new(0);

        let result = run_desktop_authzen_gate(
            decision,
            "rdp-prod",
            || {
                eval_calls.fetch_add(1, Ordering::SeqCst);
                async { ProtocolAuthzenOutcome::Denied }
            },
            |_auth| {
                admit_called.store(true, Ordering::SeqCst);
                async { Ok::<_, WarpgateError>(((), true)) }
            },
        )
        .await;

        assert!(result.is_err());
        assert_eq!(eval_calls.load(Ordering::SeqCst), 1);
        assert!(
            !admit_called.load(Ordering::SeqCst),
            "PDP-denied user must not trigger admin approval or TargetSession creation"
        );
    }

    #[tokio::test]
    async fn post_approval_authzen_reevaluation_runs_when_admin_approval_waited() {
        let (decision, user_id, target_id) = rdp_decision();
        let outcomes = std::sync::Mutex::new(VecDeque::from([
            ProtocolAuthzenOutcome::Allowed(ExternalAuthorizationProof::from_verified_decision(
                user_id,
                target_id,
                Protocol::Rdp,
            )),
            ProtocolAuthzenOutcome::Denied,
        ]));
        let eval_calls = AtomicUsize::new(0);

        let result = run_desktop_authzen_gate(
            decision,
            "rdp-prod",
            || {
                eval_calls.fetch_add(1, Ordering::SeqCst);
                let next = outcomes.lock().unwrap().pop_front().unwrap();
                async move { next }
            },
            |_auth| async { Ok::<_, WarpgateError>(((), true)) },
        )
        .await;

        assert!(result.is_err(), "revocation during admin approval wait must deny");
        assert_eq!(eval_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn allowed_without_admin_wait_evaluates_once_and_admits() {
        let (decision, user_id, target_id) = rdp_decision();
        let eval_calls = AtomicUsize::new(0);

        let result = run_desktop_authzen_gate(
            decision,
            "rdp-prod",
            || {
                eval_calls.fetch_add(1, Ordering::SeqCst);
                let proof = ExternalAuthorizationProof::from_verified_decision(
                    user_id,
                    target_id,
                    Protocol::Rdp,
                );
                async move { ProtocolAuthzenOutcome::Allowed(proof) }
            },
            |_auth| async { Ok::<_, WarpgateError>((42usize, false)) },
        )
        .await
        .unwrap();

        assert_eq!(result, 42);
        assert_eq!(eval_calls.load(Ordering::SeqCst), 1);
    }
}
