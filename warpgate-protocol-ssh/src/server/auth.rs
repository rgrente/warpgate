//! Authenticates an SSH client. Every auth request goes through
//! [`Authenticator::offer_public_key`] or [`Authenticator::attempt`], which
//! start with the same checks. Only `attempt` returns a [`Login`], and only
//! this module can build one, so the session can record an identity and a
//! target only for a request that was accepted here

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Result;
use bytes::Bytes;
use russh::keys::{PublicKey, PublicKeyBase64};
use russh::server::Auth;
use russh::{MethodKind, MethodSet};
use tokio::sync::Mutex;
use tracing::*;
use url::Url;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthSelector, AuthState, AuthStateUserInfo, CredentialKind,
    RememberApprovalBy,
};
use warpgate_common::helpers::net::PreAuth;
use warpgate_common::helpers::username::username_eq_ci;
use warpgate_common::{Secret, UserSessionId, WarpgateError};
use warpgate_common_http::ext::construct_external_url;
use warpgate_core::auth::{rate_limited_credential_type, submit_credential, unless_refused};
use warpgate_core::authorization::AuthorizationProofSource;
use warpgate_core::{AuthorizedIdentity, ConfigProvider, Services, TIMEOUT, TargetAuthorization};

use super::get_allowed_auth_methods;

const MAX_WEB_APPROVAL_RETRIES: u8 = 3;

pub enum AuthAttempt {
    PublicKey(PublicKey),
    Password(Secret<String>),
    KeyboardInteractive(Vec<Secret<String>>),
}

impl AuthAttempt {
    const fn method(&self) -> Method {
        match self {
            Self::PublicKey(_) => Method::PublicKey,
            Self::Password(_) => Method::Password,
            Self::KeyboardInteractive(_) => Method::KeyboardInteractive,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method {
    PublicKey,
    Password,
    KeyboardInteractive,
}

impl Method {
    const fn kind(self) -> MethodKind {
        match self {
            Self::PublicKey => MethodKind::PublicKey,
            Self::Password => MethodKind::Password,
            Self::KeyboardInteractive => MethodKind::KeyboardInteractive,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::PublicKey => "public key",
            Self::Password => "password",
            Self::KeyboardInteractive => "keyboard-interactive",
        }
    }

    /// The credential type a failed login attempt is recorded with
    const fn credential_type(self) -> &'static str {
        match self {
            Self::PublicKey => "public_key",
            Self::Password => "password",
            Self::KeyboardInteractive => "keyboard_interactive",
        }
    }
}

/// A login that passed every check and is not applied to the session yet
pub struct Login {
    pub user_info: AuthStateUserInfo,
    pub destination: LoginDestination,
    /// An administrator's approval of this login is remembered for these
    /// credentials
    pub remember_approval_by: RememberApprovalBy,
    _sealed: (),
}

#[allow(clippy::large_enum_variant)]
pub enum LoginDestination {
    Menu(AuthorizedIdentity),
    Target(TargetAuthorization),
}

#[allow(clippy::large_enum_variant)]
pub enum AuthVerdict {
    /// Tell russh `Accept` only after the session has applied the login
    Accepted(Login),
    /// A rejection or a keyboard-interactive prompt
    Refused(Auth),
}

#[allow(clippy::large_enum_variant)]
enum Evaluation {
    Accepted(Login),
    Need {
        kinds: HashSet<CredentialKind>,
        credential_accepted: bool,
    },
    Rejected,
}

struct PendingKeyboardInteractiveAuth {
    otp_prompt_sent: bool,
    web_approval_retry_count: Option<u8>,
}

enum ProbeState {
    /// New session
    NoAttempt,
    /// Charged with suspicious probing
    Probe {
        username: String,
        method: &'static str,
    },
    /// Vindicated by a successful auth or guilty as charged with a failed login
    Settled,
}

pub struct Authenticator {
    session_id: UserSessionId,
    remote_ip: IpAddr,
    services: Services,
    allowed_methods: MethodSet,
    /// Cached auth state together with the target name it was created for. The
    /// state's `target_name` is fixed at construction and scopes web approvals,
    /// so it can only be reused for that same target.
    auth_state: Option<(Arc<Mutex<AuthState>>, String)>,
    keyboard_interactive: Option<PendingKeyboardInteractiveAuth>,
    /// Track the state of a client snooping around pre-auth
    probe: ProbeState,
    pre_auth: PreAuth,
}

fn format_web_auth_instructions(login_url: Option<Url>, identification_string: &str) -> String {
    let spaced_key = identification_string
        .chars()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    let url_line = login_url.map_or_default(|u| format!("{u}\n"));
    format!(
        "-----------------------------------------------------------------------\n\
         Please verify the SSH authentication request in your browser.\n\
         {url_line}\n\
         Make sure you're seeing this security key: {spaced_key}\n\
         -----------------------------------------------------------------------\n"
    )
}

fn public_key_credential(key: &PublicKey) -> AuthCredential {
    AuthCredential::PublicKey {
        kind: key.algorithm(),
        public_key_bytes: Bytes::from(key.public_key_bytes()),
    }
}

const fn reject_with_allowed_auth_methods(allowed_auth_methods: MethodSet) -> Auth {
    Auth::Reject {
        proceed_with_methods: Some(allowed_auth_methods),
        partial_success: false,
    }
}

fn remaining_auth_methods(allowed: &MethodSet, kinds: HashSet<CredentialKind>) -> MethodSet {
    let mut m = MethodSet::empty();

    for cred_kind in kinds {
        let method_kind = match cred_kind {
            CredentialKind::Password => MethodKind::Password,
            CredentialKind::Totp | CredentialKind::WebUserApproval | CredentialKind::Sso => {
                MethodKind::KeyboardInteractive
            }
            CredentialKind::PublicKey => MethodKind::PublicKey,
            CredentialKind::Certificate => {
                // Certificate authentication is not supported for SSH protocol
                // This credential type is primarily for Kubernetes
                continue;
            }
        };
        if allowed.contains(&method_kind) {
            m.push(method_kind);
        }
    }

    if m.contains(&MethodKind::KeyboardInteractive) {
        // Ensure keyboard-interactive is always the last method
        m.push(MethodKind::KeyboardInteractive);
    }

    m
}

/// The reply to a credential when the policy needs `kinds` more
fn need_more(
    allowed: &MethodSet,
    kinds: HashSet<CredentialKind>,
    credential_accepted: bool,
) -> Auth {
    Auth::Reject {
        // Clients that only continue on partial success give up without it
        // (RFC 4252 §5.1)
        partial_success: credential_accepted,
        proceed_with_methods: Some(remaining_auth_methods(allowed, kinds)),
    }
}

impl Authenticator {
    pub async fn new(
        session_id: UserSessionId,
        remote_ip: IpAddr,
        services: &Services,
        pre_auth: PreAuth,
    ) -> Result<Self> {
        Ok(Self {
            session_id,
            remote_ip,
            services: services.clone(),
            allowed_methods: get_allowed_auth_methods(services).await?,
            auth_state: None,
            keyboard_interactive: None,
            probe: ProbeState::NoAttempt,
            pre_auth,
        })
    }

    /// Answer whether a signed request with `key` could log in. An offer
    /// never logs in
    pub async fn offer_public_key(&mut self, username: &Secret<String>, key: &PublicKey) -> Auth {
        let selector: AuthSelector = username.expose_secret().into();
        info!(
            "Client offers public key auth as {selector:?} with key {}",
            key.public_key_base64()
        );
        if !self.method_allowed(&selector, Method::PublicKey).await {
            return Auth::reject();
        }

        let AuthSelector::User { username, .. } = &selector else {
            // Evaluating a ticket spends one of its uses, so only the signed
            // request does it (#1053)
            return Auth::Accept;
        };

        // Blocked IPs, locked users and IPs outside the user's ranges are
        // rejected here, before the key lookup can tell them anything
        let evaluation = match self.evaluate(&selector, None).await {
            Ok(Evaluation::Rejected) | Err(_) => return Auth::reject(),
            Ok(evaluation) => evaluation,
        };

        // Adds nothing to the auth state, and a miss is not a failed login
        let known = self
            .services
            .config_provider
            .validate_public_key_offer(username, &key.algorithm(), &key.public_key_bytes())
            .await;
        if matches!(known, Ok(true)) {
            return Auth::Accept;
        }

        match evaluation {
            Evaluation::Need { kinds, .. } => need_more(&self.allowed_methods, kinds, false),
            _ => Auth::reject(),
        }
    }

    pub async fn attempt(
        &mut self,
        username: &Secret<String>,
        attempt: AuthAttempt,
    ) -> AuthVerdict {
        let selector: AuthSelector = username.expose_secret().into();
        let method = attempt.method();
        match &attempt {
            AuthAttempt::PublicKey(key) => info!(
                "Public key auth as {selector:?} with key {}",
                key.public_key_base64()
            ),
            AuthAttempt::Password(_) => info!("Password auth as {selector:?}"),
            AuthAttempt::KeyboardInteractive(_) => {
                info!("Keyboard-interactive auth as {selector:?}");
            }
        }
        if !self.method_allowed(&selector, method).await {
            return AuthVerdict::Refused(Auth::reject());
        }

        let mut web_approval_retries = None;
        let credential = match attempt {
            AuthAttempt::PublicKey(key) => Some(public_key_credential(&key)),
            AuthAttempt::Password(password) => Some(AuthCredential::Password(password)),
            AuthAttempt::KeyboardInteractive(responses) => {
                let pending = self.keyboard_interactive.take();
                web_approval_retries = pending.as_ref().and_then(|p| p.web_approval_retry_count);
                pending
                    .filter(|p| p.otp_prompt_sent)
                    .and_then(|_| responses.into_iter().next())
                    .map(AuthCredential::Otp)
            }
        };

        let auth = match self.evaluate(&selector, credential.clone()).await {
            Ok(Evaluation::Accepted(login)) => {
                self.probe = ProbeState::Settled;
                if method == Method::PublicKey
                    && let Err(err) = self
                        .services
                        .config_provider
                        .update_public_key_last_used(credential)
                        .await
                {
                    warn!(?err, "Failed to update last_used for public key");
                }
                return AuthVerdict::Accepted(login);
            }
            // Without a method list russh stops offering password after a
            // rejected password, and leaves the list unchanged after the
            // other two methods
            Ok(Evaluation::Rejected) => match method {
                Method::PublicKey => reject_with_allowed_auth_methods(self.allowed_methods.clone()),
                Method::Password | Method::KeyboardInteractive => Auth::reject(),
            },
            Ok(Evaluation::Need {
                kinds,
                credential_accepted,
            }) => match method {
                Method::PublicKey | Method::Password => {
                    need_more(&self.allowed_methods, kinds, credential_accepted)
                }
                Method::KeyboardInteractive => {
                    self.keyboard_interactive_prompt(&kinds, web_approval_retries)
                        .await
                }
            },
            Err(error) => {
                error!(?error, "Failed to verify credentials");
                Auth::reject()
            }
        };
        AuthVerdict::Refused(auth)
    }

    async fn method_allowed(&mut self, selector: &AuthSelector, method: Method) -> bool {
        self.note_probe(selector, method.credential_type());
        if self.allowed_methods.contains(&method.kind()) {
            return true;
        }
        warn!(
            "Client attempted {} auth even though it was not advertised",
            method.label()
        );
        // Only a password request contains a guess
        if method == Method::Password
            && let AuthSelector::User { username, .. } = selector
        {
            self.record_failed_login_attempt(username, method.credential_type())
                .await;
        }
        false
    }

    async fn evaluate(
        &mut self,
        selector: &AuthSelector,
        credential: Option<AuthCredential>,
    ) -> Result<Evaluation> {
        match selector {
            AuthSelector::User {
                username,
                target_name,
            } => self.evaluate_user(username, target_name, credential).await,
            AuthSelector::Ticket { secret } => self.spend_ticket(secret).await,
        }
    }

    async fn evaluate_user(
        &mut self,
        username: &str,
        target_name: &str,
        credential: Option<AuthCredential>,
    ) -> Result<Evaluation> {
        let credential_type = credential.as_ref().and_then(rate_limited_credential_type);
        let state_arc = self
            .get_auth_state(username, target_name, credential_type)
            .await;
        let Some(state_arc) = unless_refused(state_arc)? else {
            self.probe = ProbeState::Settled;
            return Ok(Evaluation::Rejected);
        };
        let mut state = state_arc.lock().await;

        let mut credential_accepted = false;
        if let Some(credential) = credential {
            let outcome = submit_credential(
                &mut state,
                credential,
                self.services.config_provider.as_ref(),
                &self.services.login_protection,
            )
            .await;
            let Some(outcome) = unless_refused(outcome)? else {
                self.probe = ProbeState::Settled;
                return Ok(Evaluation::Rejected);
            };

            credential_accepted = outcome.is_valid();
            // A wrong key is not a login attempt. Clients try each of their keys
            if credential_accepted || credential_type.is_some() {
                self.probe = ProbeState::Settled;
            }
        }

        if matches!(state.verify(), AuthResult::Need(ref kinds) if kinds.contains(&CredentialKind::WebUserApproval))
        {
            drop(state);
            // An explicit decision recorded for this session wins over
            // a remembered grant, so it is pulled first.
            self.services
                .apply_recorded_user_decision(&self.session_id)
                .await?;
            self.services.try_web_approval_bypass(&state_arc).await?;
            state = state_arc.lock().await;
        }

        match state.verify() {
            AuthResult::Accepted { user_info } => {
                if target_name.is_empty() && !self.services.authorizer.allows_untargeted_ssh_login()
                {
                    warn!(
                        username = %username,
                        "Untargeted SSH login denied while external authorization is enabled"
                    );
                    return Ok(Evaluation::Rejected);
                }
                // Successful auth clears the failed-attempt counters.
                let _ = self
                    .services
                    .login_protection
                    .clear_failed_attempts(&self.remote_ip, &user_info.username)
                    .await;
                // The state is `Accepted` here, so this yields the sealed proof.
                let Some(identity) = AuthorizedIdentity::from_auth_state(&state) else {
                    return Ok(Evaluation::Rejected);
                };
                let destination = if target_name.is_empty() {
                    LoginDestination::Menu(identity)
                } else {
                    let proof = AuthorizationProofSource::NativeTargetApproval {
                        session_id: self.session_id,
                    };
                    let Some(authorization) = self
                        .services
                        .authorizer
                        .authorize_target_by_name(
                            &self.services.db,
                            self.services.config_provider.as_ref(),
                            &identity,
                            target_name,
                            &proof,
                        )
                        .await?
                    else {
                        warn!(
                            "Target {} not authorized for user {}",
                            target_name, username
                        );
                        return Ok(Evaluation::Rejected);
                    };
                    LoginDestination::Target(authorization)
                };
                Ok(Evaluation::Accepted(Login {
                    user_info,
                    destination,
                    remember_approval_by: state.remembered_by(),
                    _sealed: (),
                }))
            }
            AuthResult::Need(kinds) => Ok(Evaluation::Need {
                kinds,
                credential_accepted,
            }),
            AuthResult::Rejected => Ok(Evaluation::Rejected),
        }
    }

    async fn spend_ticket(&self, secret: &Secret<String>) -> Result<Evaluation> {
        // External authorization requires a fresh target-bound OIDC proof,
        // which a ticket cannot provide. Reject before spending one of the
        // ticket's uses (`D2`, `M1.1`).
        if !self.services.authorizer.allows_ticket_access() {
            warn!("SSH ticket login denied: external authorization mode is active");
            return Ok(Evaluation::Rejected);
        }
        let Some(authorization) = self
            .services
            .authorize_and_spend_ticket(secret, Some(self.remote_ip), crate::PROTOCOL_NAME)
            .await?
        else {
            return Ok(Evaluation::Rejected);
        };
        info!(
            "Authorized for {} with a ticket",
            authorization.target().name
        );
        Ok(Evaluation::Accepted(Login {
            user_info: authorization.user_info().clone(),
            destination: LoginDestination::Target(authorization),
            // A ticket login has no auth state to key an approval on
            remember_approval_by: RememberApprovalBy::Nothing,
            _sealed: (),
        }))
    }

    async fn keyboard_interactive_prompt(
        &mut self,
        kinds: &HashSet<CredentialKind>,
        web_approval_retries: Option<u8>,
    ) -> Auth {
        let Some((auth_state, _)) = self.auth_state.as_ref() else {
            return Auth::reject();
        };

        let mut auth_name = "Warpgate authentication".to_string();
        let mut auth_instructions = String::new();
        let mut auth_prompts = vec![];
        let mut next_pending = PendingKeyboardInteractiveAuth {
            otp_prompt_sent: false,
            web_approval_retry_count: None,
        };

        if kinds.contains(&CredentialKind::Totp) {
            next_pending.otp_prompt_sent = true;
            auth_name = "Two-factor authentication".into();
            auth_prompts.push(("One-time password: ".into(), true));
        }

        if kinds.contains(&CredentialKind::WebUserApproval) {
            let identification_string = {
                let auth_state = auth_state.lock().await;
                auth_state.awaiting_web_approval(*TIMEOUT);
                auth_state.identification_string().to_owned()
            };

            let ext_url = construct_external_url(None, &*self.services.config.lock().await, None)
                .await
                .inspect_err(|error| {
                    warn!(?error, "Failed to construct external URL");
                })
                .ok();

            let auth_state = auth_state.lock().await;
            let login_url = ext_url.map(|ext_url| auth_state.construct_web_approval_url(ext_url));

            auth_instructions.push_str(&format_web_auth_instructions(
                login_url,
                &identification_string,
            ));
            auth_prompts.push(("Press Enter when done: ".into(), true));

            if let Some(retries) = web_approval_retries {
                if retries >= MAX_WEB_APPROVAL_RETRIES {
                    drop(auth_state);
                    self.auth_state = None;
                    return Auth::reject();
                }

                auth_instructions.push_str(
                    "\n[!] Browser authentication was not confirmed, please try again.\n",
                );
                next_pending.web_approval_retry_count = Some(retries + 1);
            } else {
                next_pending.web_approval_retry_count = Some(0);
            }
        }

        if auth_prompts.is_empty() {
            return Auth::reject();
        }
        self.keyboard_interactive = Some(next_pending);
        Auth::Partial {
            name: auth_name.into(),
            instructions: auth_instructions.into(),
            prompts: auth_prompts.into(),
        }
    }

    /// Based on the global params (#1957)
    fn supported_credential_kinds(&self) -> Vec<CredentialKind> {
        let mut kinds = vec![];
        if self.allowed_methods.contains(&MethodKind::Password) {
            kinds.push(CredentialKind::Password);
        }
        if self.allowed_methods.contains(&MethodKind::PublicKey) {
            kinds.push(CredentialKind::PublicKey);
        }
        if self
            .allowed_methods
            .contains(&MethodKind::KeyboardInteractive)
        {
            kinds.push(CredentialKind::Totp);
            kinds.push(CredentialKind::WebUserApproval);
        }
        kinds
    }

    /// `rate_limit_credential_type` is forwarded to `Services::create_auth_state`
    /// so an unknown username is recorded as a failed attempt for IP blocking —
    /// `None` for benign contexts (public-key offers) that must not be counted.
    async fn get_auth_state(
        &mut self,
        username: &str,
        target_name: &str,
        rate_limit_credential_type: Option<&str>,
    ) -> Result<Arc<Mutex<AuthState>>, WarpgateError> {
        // The cached state may only be reused for the same username *and* the
        // same target: its `target_name` scopes web approvals, so switching
        // targets on one connection must not carry over the previous target's
        // approval.
        if let Some((state, cached_target)) = &self.auth_state
            && cached_target == target_name
            && username_eq_ci(&state.lock().await.user_info().username, username)
        {
            // A new state is vetted at creation. A reused state is vetted again,
            // because the block or lock may be newer than the state
            self.services
                .login_protection
                .ensure_login_allowed(Some(self.remote_ip), username)
                .await?;
            return Ok(state.clone());
        }

        let state = self
            .services
            .create_auth_state(
                &self.session_id,
                username,
                crate::PROTOCOL_NAME,
                target_name,
                &self.supported_credential_kinds(),
                Some(self.remote_ip),
                rate_limit_credential_type,
            )
            .await?;
        self.auth_state = Some((state.clone(), target_name.to_string()));
        Ok(state)
    }

    async fn record_failed_login_attempt(&mut self, username: &str, credential_type: &str) {
        self.probe = ProbeState::Settled;
        self.services
            .login_protection
            .note_failed_login(
                self.remote_ip,
                username,
                crate::PROTOCOL_NAME,
                credential_type,
            )
            .await;
    }

    fn note_probe(&mut self, selector: &AuthSelector, method: &'static str) {
        if let AuthSelector::User { username, .. } = selector
            && !matches!(self.probe, ProbeState::Settled)
        {
            self.probe = ProbeState::Probe {
                username: username.clone(),
                method,
            };
        }
    }
}

impl Drop for Authenticator {
    fn drop(&mut self) {
        // A session that only probed counts as one failed login. Recorded
        // here because the listener ends an unauthenticated session by
        // dropping it. Not when it was evicted: a flood from other sources
        // would charge the victim's address and username
        if self.pre_auth.evicted() {
            return;
        }
        if let ProbeState::Probe { username, method } =
            std::mem::replace(&mut self.probe, ProbeState::Settled)
        {
            let login_protection = self.services.login_protection.clone();
            let remote_ip = self.remote_ip;
            tokio::spawn(async move {
                login_protection
                    .note_failed_login(remote_ip, &username, crate::PROTOCOL_NAME, method)
                    .await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn methods(kinds: &[MethodKind]) -> MethodSet {
        MethodSet::from(kinds)
    }

    #[test]
    fn partial_success_tells_an_accepted_credential_from_a_refused_one() {
        let allowed = methods(&[
            MethodKind::Password,
            MethodKind::PublicKey,
            MethodKind::KeyboardInteractive,
        ]);
        let reply = |kinds: &[CredentialKind], credential_accepted| {
            let Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success,
            } = need_more(
                &allowed,
                kinds.iter().copied().collect(),
                credential_accepted,
            )
            else {
                panic!("expected a rejection that lists the remaining methods");
            };
            (partial_success, methods)
        };

        let (partial_success, remaining) = reply(&[CredentialKind::Totp], true);
        assert!(partial_success);
        assert_eq!(remaining, methods(&[MethodKind::KeyboardInteractive]));

        // A wrong password under a policy that does not ask for one
        let (partial_success, remaining) = reply(&[CredentialKind::Totp], false);
        assert!(!partial_success);
        assert_eq!(remaining, methods(&[MethodKind::KeyboardInteractive]));
    }

    #[tokio::test]
    async fn named_target_authorization_enforces_local_and_external_modes() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use sea_orm::ActiveValue::Set;
        use sea_orm::{Database, EntityTrait};
        use time::OffsetDateTime;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::broadcast;
        use uuid::Uuid;
        use warpgate_common::auth::{
            ApprovalKind, ApprovalScope, CredentialPolicy, CredentialPolicyResponse,
        };
        use warpgate_common::{
            AuthorizationConfig, AuthorizationMode, AuthzenYamlConfig, PostQuantumPolicy, Protocol,
            RoleId, Secret, TargetId, TargetOptions, UserId,
        };
        use warpgate_core::authorization::TargetAuthorizer;
        use warpgate_core::{CachedParameter, DatabaseConfigProvider};
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };
        use warpgate_db_entities::{
            Role, SessionApprovalRequest, Target as TargetEntity, TargetRoleAssignment, User,
            UserRoleAssignment,
        };
        use warpgate_db_migrations::migrate_database;

        struct AlwaysAllowPolicy;
        impl CredentialPolicy for AlwaysAllowPolicy {
            fn is_sufficient(
                &self,
                _protocol: Protocol,
                _valid_credentials: &HashSet<CredentialKind>,
            ) -> CredentialPolicyResponse {
                CredentialPolicyResponse::Ok
            }
        }

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let user_id = UserId(Uuid::new_v4());
        let role_id = RoleId(Uuid::new_v4());
        let target_id = TargetId(Uuid::new_v4());
        let session_id = UserSessionId(Uuid::new_v4());

        User::Entity::insert(User::ActiveModel {
            id: Set(user_id),
            username: Set("alice".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        })
        .exec(&db)
        .await
        .unwrap();
        Role::Entity::insert(Role::ActiveModel {
            id: Set(role_id),
            name: Set("ssh-users".into()),
            description: Set(String::new()),
            is_default: Set(false),
            provider: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        let ssh_options: TargetOptions = serde_json::from_value(serde_json::json!({
            "ssh": { "host": "prod.example", "username": "alice" }
        }))
        .unwrap();
        TargetEntity::Entity::insert(TargetEntity::ActiveModel {
            id: Set(target_id),
            name: Set("prod-ssh".into()),
            description: Set(String::new()),
            kind: Set(TargetEntity::TargetKind::Ssh),
            options: Set(serde_json::to_value(&ssh_options).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            require_approval: Set(true),
            ticket_max_uses: Set(None),
            provider: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        UserRoleAssignment::Entity::insert(UserRoleAssignment::ActiveModel {
            user_id: Set(user_id),
            role_id: Set(role_id),
            granted_at: Set(None),
            expires_at: Set(None),
            revoked_at: Set(None),
        })
        .exec(&db)
        .await
        .unwrap();
        TargetRoleAssignment::Entity::insert(TargetRoleAssignment::ActiveModel {
            target_id: Set(target_id),
            role_id: Set(role_id),
        })
        .exec(&db)
        .await
        .unwrap();

        let (tx, _rx) = broadcast::channel(1);
        let auth_state = AuthState::new(
            session_id,
            None,
            AuthStateUserInfo {
                id: user_id,
                username: "alice".into(),
            },
            Protocol::Ssh,
            "prod-ssh".into(),
            Box::new(AlwaysAllowPolicy),
            tx,
            None,
        );
        let identity = AuthorizedIdentity::from_auth_state(&auth_state).unwrap();
        let pq_cache = Arc::new(CachedParameter::new(db.clone(), |_| {
            Box::pin(async { Ok(PostQuantumPolicy::default()) })
        }));
        let provider = DatabaseConfigProvider::new(&db, pq_cache);
        let proof = AuthorizationProofSource::NativeTargetApproval { session_id };

        // 1. Local mode: authorizes assigned target, denies unknown target.
        let local_authorizer = TargetAuthorizer::local();
        let authorized = local_authorizer
            .authorize_target_by_name(&db, &provider, &identity, "prod-ssh", &proof)
            .await
            .unwrap()
            .expect("local mode should authorize assigned target");
        assert_eq!(authorized.target().id, target_id);
        assert!(authorized.target().require_approval);
        assert!(
            local_authorizer
                .authorize_target_by_name(&db, &provider, &identity, "nonexistent", &proof)
                .await
                .unwrap()
                .is_none()
        );

        // 2. External mode: fails closed without OIDC approval proof, then follows PDP decision.
        let allow_flag = Arc::new(AtomicBool::new(false));
        let allow_flag_server = allow_flag.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let decision = allow_flag_server.load(Ordering::SeqCst);
                let body = format!(r#"{{"decision":{decision}}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let ext_authorizer = TargetAuthorizer::from_config(Some(&AuthorizationConfig {
            mode: AuthorizationMode::External,
            authzen: Some(AuthzenYamlConfig {
                evaluation_endpoint: format!("http://{addr}/access/v1/evaluation"),
                resource_search_endpoint: Some(format!("http://{addr}/access/v1/search/resource")),
                evaluations_endpoint: None,
                auth_scheme: Default::default(),
                bearer_token: Some(Secret::new("secret".into())),
                allow_insecure_http: true,
                action: "connect".into(),
                resource_type: "target".into(),
                native_approval_ttl_seconds: 600,
                headers: Default::default(),
                forward_claims: Vec::new(),
            }),
        }))
        .unwrap();

        // Missing consumed web-approval OIDC proof -> fails closed without contacting PDP.
        assert!(
            ext_authorizer
                .authorize_target_by_name(&db, &provider, &identity, "prod-ssh", &proof)
                .await
                .unwrap()
                .is_none()
        );

        // Seed a fresh consumed user web-approval row with unexpired OIDC claims.
        let now = OffsetDateTime::now_utc();
        SessionApprovalRequest::Entity::insert(SessionApprovalRequest::ActiveModel {
            session_id: Set(session_id),
            kind: Set(ApprovalKind::User),
            node_id: Set(warpgate_common::NodeId(Uuid::new_v4())),
            protocol: Set(Protocol::Ssh.to_string()),
            username: Set("alice".into()),
            user_id: Set(user_id),
            target: Set("prod-ssh".into()),
            target_id: Set(Some(target_id)),
            remote_address: Set(None),
            identification_string: Set(Some("test".into())),
            match_digest: Set(None),
            ticket_id: Set(None),
            started: Set(now),
            status: Set(SessionApprovalRequest::ApprovalRequestStatus::Approved),
            scope: Set(Some(ApprovalScope::Once)),
            resolved_by_username: Set(None),
            resolved_by_user_id: Set(None),
            resolved_at: Set(Some(now)),
            consumed_at: Set(Some(now)),
            oidc_issuer: Set(Some("https://issuer.example".into())),
            oidc_subject: Set(Some("sub-alice".into())),
            oidc_groups: Set(Some(serde_json::json!(["ops"]))),
            oidc_expires_at: Set(Some(now + time::Duration::minutes(5))),
        })
        .exec(&db)
        .await
        .unwrap();

        // PDP denies -> rejected.
        allow_flag.store(false, Ordering::SeqCst);
        assert!(
            ext_authorizer
                .authorize_target_by_name(&db, &provider, &identity, "prod-ssh", &proof)
                .await
                .unwrap()
                .is_none()
        );

        // PDP allows -> authorized.
        allow_flag.store(true, Ordering::SeqCst);
        let authorized = ext_authorizer
            .authorize_target_by_name(&db, &provider, &identity, "prod-ssh", &proof)
            .await
            .unwrap()
            .expect("external mode should authorize when PDP allows");
        assert_eq!(authorized.target().id, target_id);

        server.await.unwrap();
    }
}
