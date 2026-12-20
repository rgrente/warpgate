//! Centralized target-authorization boundary (`TargetAuthorizer`) for all
//! Warpgate protocols and target-discovery entrypoints.
//!
//! Constructed once at startup inside [`crate::Services::new`] from
//! `warpgate.yaml` (`AuthorizationConfig`) with zero process-global state and
//! zero AuthZEN environment variables.

mod audit;
mod list;
mod proof;

#[cfg(all(test, feature = "sqlite"))]
mod tests;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

pub use list::TargetListError;
pub use proof::{AuthorizationProofSource, HttpOidcClaimsProvider, SubjectLookupError};
use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter};
use time::OffsetDateTime;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::auth::{ApprovalKind, AuthStateUserInfo};
pub use warpgate_common::authzen::{AuthorizationConfigError, AuthzenListingEndpoints};
use warpgate_common::authzen::{
    AuthzenClient, AuthzenDecisionRequest, AuthzenSettings, AuthzenTargetVocabulary, protocol_name,
};
use warpgate_common::{
    AuthorizationConfig, AuthorizationMode, AuthzenForwardClaim, FromTargetOptions, Protocol,
    Target, TargetId, UserId, WarpgateError,
};
use warpgate_db_entities::{SessionApprovalRequest, Ticket, User};

use crate::approvals::extract_unexpired_subject;
use crate::config_providers::{
    AuthorizedIdentity, ConfigProvider, ExternalAuthorizationProof, PendingExternalAuthorization,
    TargetAuthorization, TargetAuthorizationDecision,
};
use crate::services::Services;

/// Immutable, startup-validated target authorizer held on [`Services`].
pub struct TargetAuthorizer {
    backend: AuthorizationBackend,
}

/// Outcome of [`TargetAuthorizer::authorize_target_outcome`].
///
/// Distinguishes an expired external OIDC proof (`ExpiredIdentity`, allowing
/// HTTP web-client endpoints to return `401 Unauthorized` and trigger SSO
/// re-authentication) from any other authorization denial (`Denied`, fail-closed
/// `403 Forbidden`).
#[allow(clippy::large_enum_variant)]
pub enum TargetAuthorizationOutcome {
    Authorized(TargetAuthorization),
    ExpiredIdentity,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExternalEvalOutcome {
    Allowed,
    Expired,
    Denied,
}

enum AuthorizationBackend {
    Local,
    External(ExternalAuthorizer),
}

pub(crate) struct ExternalAuthorizer {
    pub(crate) client: Arc<AuthzenClient>,
    pub(crate) vocabulary: AuthzenTargetVocabulary,
    pub(crate) listing: AuthzenListingEndpoints,
    pub(crate) native_approval_ttl: Duration,
    pub(crate) forward_claims: Vec<AuthzenForwardClaim>,
}

impl std::fmt::Debug for TargetAuthorizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.backend {
            AuthorizationBackend::Local => f.debug_struct("TargetAuthorizer::Local").finish(),
            AuthorizationBackend::External(ext) => f
                .debug_struct("TargetAuthorizer::External")
                .field("client", &ext.client)
                .field("vocabulary", &ext.vocabulary)
                .field("listing", &ext.listing)
                .field("native_approval_ttl", &ext.native_approval_ttl)
                .field("forward_claims", &ext.forward_claims)
                .finish(),
        }
    }
}

impl TargetAuthorizer {
    /// Build the immutable authorizer once at startup from `warpgate.yaml`.
    /// Fails closed on any invalid external authorization configuration.
    pub fn from_config(
        config: Option<&AuthorizationConfig>,
    ) -> Result<Self, AuthorizationConfigError> {
        let Some(config) = config else {
            return Ok(Self::local());
        };
        match AuthzenSettings::from_authorization_config(config)? {
            None => Ok(Self::local()),
            Some(settings) => {
                let client = Arc::new(settings.build_client()?);
                Ok(Self {
                    backend: AuthorizationBackend::External(ExternalAuthorizer {
                        client,
                        vocabulary: settings.vocabulary,
                        listing: settings.listing,
                        native_approval_ttl: settings.native_approval_ttl,
                        forward_claims: settings.forward_claims,
                    }),
                })
            }
        }
    }

    /// Construct a pure local-RBAC authorizer (zero external PDP state).
    pub const fn local() -> Self {
        Self {
            backend: AuthorizationBackend::Local,
        }
    }

    pub const fn mode(&self) -> AuthorizationMode {
        match &self.backend {
            AuthorizationBackend::Local => AuthorizationMode::Local,
            AuthorizationBackend::External(_) => AuthorizationMode::External,
        }
    }

    pub const fn is_external(&self) -> bool {
        matches!(&self.backend, AuthorizationBackend::External(_))
    }

    /// Configured `forward_claims` allowlist (empty in `mode: local`).
    pub fn forward_claims(&self) -> &[AuthzenForwardClaim] {
        match &self.backend {
            AuthorizationBackend::Local => &[],
            AuthorizationBackend::External(ext) => &ext.forward_claims,
        }
    }

    /// Configured native web-approval TTL (`None` in `mode: local`).
    pub fn native_approval_ttl(&self) -> Option<Duration> {
        match &self.backend {
            AuthorizationBackend::Local => None,
            AuthorizationBackend::External(ext) => Some(ext.native_approval_ttl),
        }
    }

    /// Tickets and self-service ticket flows are allowed only in `mode: local` (`D2`).
    pub const fn allows_ticket_access(&self) -> bool {
        !self.is_external()
    }

    /// Untargeted SSH menu login is always supported because startup validation
    /// guarantees a listing endpoint in `mode: external` (`D6`).
    pub const fn allows_untargeted_ssh_login(&self) -> bool {
        true
    }

    /// Single admission entrypoint for a resolved [`Target`].
    ///
    /// - In `Local`: checks `config_provider.authorize_target_by_id`.
    /// - In `External`: extracts a fresh [`warpgate_common::authzen::AuthzenSubject`]
    ///   from `proof`, evaluates the PDP, re-reads `proof` to verify zero expiry or
    ///   identity drift during the PDP RTT, emits canonical audit (`D7`), and mints
    ///   [`TargetAuthorization`] only on explicit allow.
    ///
    /// Fails closed to `Ok(None)` on any denial, error, or expired OIDC proof.
    /// HTTP web-client endpoints use [`Self::authorize_target_outcome`] to map
    /// expired OIDC claims to `401 Unauthorized`.
    pub async fn authorize_target<C: ConfigProvider + ?Sized>(
        &self,
        db: &DatabaseConnection,
        config_provider: &C,
        identity: &AuthorizedIdentity,
        target: Target,
        proof: &AuthorizationProofSource,
    ) -> Result<Option<TargetAuthorization>, WarpgateError> {
        match self
            .authorize_target_outcome(db, config_provider, identity, target, proof)
            .await?
        {
            TargetAuthorizationOutcome::Authorized(auth) => Ok(Some(auth)),
            TargetAuthorizationOutcome::ExpiredIdentity | TargetAuthorizationOutcome::Denied => {
                Ok(None)
            }
        }
    }

    /// Single admission entrypoint returning a typed [`TargetAuthorizationOutcome`]
    /// so web-client HTTP endpoints can distinguish `ExpiredIdentity` (`401`)
    /// from any other denial (`403`).
    pub async fn authorize_target_outcome<C: ConfigProvider + ?Sized>(
        &self,
        db: &DatabaseConnection,
        config_provider: &C,
        identity: &AuthorizedIdentity,
        target: Target,
        proof: &AuthorizationProofSource,
    ) -> Result<TargetAuthorizationOutcome, WarpgateError> {
        let user_id = identity.user_info().id;
        let protocol = identity.protocol();
        match &self.backend {
            AuthorizationBackend::Local => {
                let allowed = config_provider
                    .authorize_target_by_id(user_id, target.id)
                    .await?;
                audit::emit_decision(
                    AuthorizationMode::Local,
                    protocol,
                    Some(proof.session_id()),
                    user_id,
                    target.id,
                    &target.name,
                    allowed,
                );
                if allowed {
                    Ok(TargetAuthorizationOutcome::Authorized(
                        TargetAuthorization::new(
                            identity.user_info().clone(),
                            target,
                            protocol,
                            None,
                        ),
                    ))
                } else {
                    Ok(TargetAuthorizationOutcome::Denied)
                }
            }
            AuthorizationBackend::External(ext) => {
                match self
                    .evaluate_external(ext, db, user_id, &target, protocol, proof)
                    .await
                {
                    ExternalEvalOutcome::Allowed => Ok(TargetAuthorizationOutcome::Authorized(
                        TargetAuthorization::new(
                            identity.user_info().clone(),
                            target,
                            protocol,
                            None,
                        ),
                    )),
                    ExternalEvalOutcome::Expired => Ok(TargetAuthorizationOutcome::ExpiredIdentity),
                    ExternalEvalOutcome::Denied => Ok(TargetAuthorizationOutcome::Denied),
                }
            }
        }
    }

    /// Resolve a target by name and authorize it without leaking target existence.
    pub async fn authorize_target_by_name<C: ConfigProvider + ?Sized>(
        &self,
        db: &DatabaseConnection,
        config_provider: &C,
        identity: &AuthorizedIdentity,
        target_name: &str,
        proof: &AuthorizationProofSource,
    ) -> Result<Option<TargetAuthorization>, WarpgateError> {
        let Some(target) = config_provider.get_target_by_name(target_name).await? else {
            return Ok(None);
        };
        self.authorize_target(db, config_provider, identity, target, proof)
            .await
    }

    /// Central entrypoint for HTTP cookie sessions established via ticket (`M1.2`).
    ///
    /// - In `External`: unconditionally returns `Ok(None)` fail-closed so residual
    ///   ticket cookies surviving a restart from `local` to `external` cannot bypass
    ///   external authorization.
    /// - In `Local`: resolves `target_id` via `config_provider`, verifies protocol
    ///   and options conversion, and mints [`TargetAuthorization<O>`] inside
    ///   `warpgate-core`.
    pub async fn authorize_ticket_session<O, C>(
        &self,
        config_provider: &C,
        user_info: AuthStateUserInfo,
        target_id: TargetId,
        ticket_id: Option<Uuid>,
        protocol: Protocol,
    ) -> Result<Option<TargetAuthorization<O>>, WarpgateError>
    where
        O: FromTargetOptions,
        C: ConfigProvider + ?Sized,
    {
        if !self.allows_ticket_access() {
            warn!(
                %target_id,
                ?ticket_id,
                %protocol,
                "Refusing ticket cookie session in external authorization mode"
            );
            return Ok(None);
        }
        let Some(target) = config_provider.get_target_by_id(target_id).await? else {
            return Ok(None);
        };
        if target.options.protocol() != protocol {
            return Ok(None);
        }
        let auth =
            TargetAuthorization::<O>::try_new_specific(user_info, target, protocol, ticket_id).ok();
        Ok(auth)
    }

    /// Two-phase helper for protocols that resolve the target before holding/dialing
    /// (e.g. Desktop holding screen or SSH menu selection).
    pub async fn prepare_target_authorization<C: ConfigProvider + ?Sized>(
        &self,
        config_provider: &C,
        identity: &AuthorizedIdentity,
        target: Target,
    ) -> Result<TargetAuthorizationDecision, WarpgateError> {
        match &self.backend {
            AuthorizationBackend::Local => {
                let allowed = config_provider
                    .authorize_target_by_id(identity.user_info().id, target.id)
                    .await?;
                Ok(if allowed {
                    TargetAuthorizationDecision::Authorized(TargetAuthorization::new(
                        identity.user_info().clone(),
                        target,
                        identity.protocol(),
                        None,
                    ))
                } else {
                    TargetAuthorizationDecision::Denied
                })
            }
            AuthorizationBackend::External(_) => Ok(TargetAuthorizationDecision::PendingExternal(
                PendingExternalAuthorization::new(
                    identity.user_info().clone(),
                    target,
                    identity.protocol(),
                ),
            )),
        }
    }

    /// Two-phase helper resolving a target by name before external completion.
    pub async fn prepare_target_authorization_by_name<C: ConfigProvider + ?Sized>(
        &self,
        config_provider: &C,
        identity: &AuthorizedIdentity,
        target_name: &str,
    ) -> Result<TargetAuthorizationDecision, WarpgateError> {
        let Some(target) = config_provider.get_target_by_name(target_name).await? else {
            return Ok(TargetAuthorizationDecision::Denied);
        };
        self.prepare_target_authorization(config_provider, identity, target)
            .await
    }

    /// Promote a [`TargetAuthorizationDecision<O>`] to [`TargetAuthorization<O>`]
    /// after verifying external PDP access in `mode: external`.
    pub async fn complete_external_authorization<O>(
        &self,
        db: &DatabaseConnection,
        decision: TargetAuthorizationDecision<O>,
        proof: &AuthorizationProofSource,
    ) -> Result<Option<TargetAuthorization<O>>, WarpgateError> {
        match (decision, &self.backend) {
            (TargetAuthorizationDecision::Denied, _) => Ok(None),
            (TargetAuthorizationDecision::Authorized(auth), AuthorizationBackend::Local) => {
                Ok(Some(auth))
            }
            (TargetAuthorizationDecision::Authorized(_), AuthorizationBackend::External(_)) => {
                // Fail closed: local authorization must never bypass external mode.
                Ok(None)
            }
            (
                TargetAuthorizationDecision::PendingExternal(pending),
                AuthorizationBackend::External(ext),
            ) => {
                let user_id = pending.user_info().id;
                let target_id = pending.target().id;
                let protocol = pending.protocol();
                if self
                    .evaluate_external(ext, db, user_id, pending.target(), protocol, proof)
                    .await
                    == ExternalEvalOutcome::Allowed
                {
                    let ext_proof = ExternalAuthorizationProof::from_verified_decision(
                        user_id, target_id, protocol,
                    );
                    pending.authorize_with_proof(ext_proof).map(Some)
                } else {
                    Ok(None)
                }
            }
            (TargetAuthorizationDecision::PendingExternal(_), AuthorizationBackend::Local) => {
                Ok(None)
            }
        }
    }

    /// Checks whether a consumed **user** web-approval row (`ApprovalKind::User`)
    /// for `(user_id, target_name, protocol)` within `max_age` already carries a
    /// valid, unexpired `VerifiedOidcClaims` snapshot (`M3`).
    pub async fn has_fresh_native_oidc_proof(
        &self,
        db: &DatabaseConnection,
        user_id: UserId,
        target_name: &str,
        protocol: Protocol,
        max_age: Duration,
    ) -> Result<bool, WarpgateError> {
        let AuthorizationBackend::External(ext) = &self.backend else {
            return Ok(true);
        };
        if max_age.is_zero() {
            return Ok(false);
        }

        use SessionApprovalRequest::{ApprovalRequestStatus, Column};
        let now = OffsetDateTime::now_utc();
        #[allow(clippy::cast_possible_wrap)]
        let cutoff = now - time::Duration::seconds(max_age.as_secs() as i64);

        let rows = SessionApprovalRequest::Entity::find()
            .filter(Column::UserId.eq(user_id))
            // Explicitly restrict to user approvals so an admin approval row
            // can never satisfy the native OIDC user-proof requirement.
            .filter(Column::Kind.eq(ApprovalKind::User))
            .filter(Column::Target.eq(target_name))
            .filter(Column::Protocol.eq(protocol.to_string()))
            .filter(Column::TicketId.is_null())
            .filter(Column::Status.eq(ApprovalRequestStatus::Approved))
            .filter(Column::ConsumedAt.is_not_null())
            .filter(Column::ConsumedAt.gte(cutoff))
            .filter(Column::OidcIssuer.is_not_null())
            .filter(Column::OidcSubject.is_not_null())
            .filter(Column::OidcGroups.is_not_null())
            .filter(Column::OidcExpiresAt.gt(now))
            .all(db)
            .await?;

        Ok(rows
            .into_iter()
            .any(|row| extract_unexpired_subject(row, &ext.forward_claims).is_some()))
    }

    /// Re-evaluate an active session's external authorization (used by Kubernetes
    /// per-request correlated re-checks and post-approval revalidation).
    pub async fn recheck_active_session(
        &self,
        db: &DatabaseConnection,
        user_info: &AuthStateUserInfo,
        target: &Target,
        protocol: Protocol,
        proof: &AuthorizationProofSource,
    ) -> Result<bool, WarpgateError> {
        match &self.backend {
            AuthorizationBackend::Local => Ok(true),
            AuthorizationBackend::External(ext) => Ok(self
                .evaluate_external(ext, db, user_info.id, target, protocol, proof)
                .await
                == ExternalEvalOutcome::Allowed),
        }
    }

    /// Unified post-approval revalidation (`MEA-38` Invariants `I1`–`I5` + `M2`):
    /// 1. User exists and is not locked (`login_protection.check_user_locked`).
    /// 2. Target exists by ID and `&current_target == snapshot_target`.
    /// 3. If ticket-backed: fails closed in `External`; in `Local`, verifies ticket
    ///    still exists, matches `(user_id, target_id)`, is unexpired, and still
    ///    satisfies role access for `TicketOrigin::RoleAccess`.
    /// 4. In `Local`: local RBAC still grants `(user_id, target.id)`.
    /// 5. In `External`: fails closed (`Ok(false)`) if `proof` is `None`; otherwise
    ///    validates fresh OIDC claims + fresh PDP `evaluate` + post-RTT re-check +
    ///    unified audit (`D7`).
    pub async fn revalidate_target_authorization(
        &self,
        services: &Services,
        user_info: &AuthStateUserInfo,
        snapshot_target: &Target,
        protocol: Protocol,
        ticket_id: Option<Uuid>,
        proof: Option<&AuthorizationProofSource>,
    ) -> Result<bool, WarpgateError> {
        let Some(user) = User::Entity::find_by_id(user_info.id)
            .one(&services.db)
            .await?
        else {
            return Ok(false);
        };

        if services
            .login_protection
            .check_user_locked(&user.username)
            .await?
            .is_some()
        {
            return Ok(false);
        }

        let Some(current_target) = services
            .config_provider
            .get_target_by_id(snapshot_target.id)
            .await?
        else {
            return Ok(false);
        };

        // Full equality is intentionally conservative: URL, allowed_origins,
        // transfer_policy, allow_private_egress, tls, name, approval policy,
        // rate limit, and all other capability-bearing attributes must still
        // match exactly what was authorized and approved.
        if &current_target != snapshot_target {
            return Ok(false);
        }

        if let Some(ticket_id) = ticket_id {
            if !self.allows_ticket_access() {
                return Ok(false);
            }
            let Some(ticket) = Ticket::Entity::find_by_id(ticket_id)
                .one(&services.db)
                .await?
            else {
                return Ok(false);
            };
            if ticket.target_id != snapshot_target.id || ticket.user_id != user_info.id {
                return Ok(false);
            }
            if ticket
                .expiry
                .is_some_and(|expiry| expiry <= OffsetDateTime::now_utc())
            {
                return Ok(false);
            }
            if ticket.origin == Ticket::TicketOrigin::RoleAccess
                && !services
                    .config_provider
                    .authorize_target_by_id(user_info.id, snapshot_target.id)
                    .await?
            {
                return Ok(false);
            }
            return Ok(true);
        }

        match &self.backend {
            AuthorizationBackend::Local => {
                services
                    .config_provider
                    .authorize_target_by_id(user_info.id, snapshot_target.id)
                    .await
            }
            AuthorizationBackend::External(ext) => {
                let Some(proof) = proof else {
                    warn!(
                        user_id = %user_info.id,
                        target_id = %snapshot_target.id,
                        %protocol,
                        "Post-approval revalidation missing proof in external mode; failing closed"
                    );
                    return Ok(false);
                };
                Ok(self
                    .evaluate_external(
                        ext,
                        &services.db,
                        user_info.id,
                        &current_target,
                        protocol,
                        proof,
                    )
                    .await
                    == ExternalEvalOutcome::Allowed)
            }
        }
    }

    /// Unified target discovery for both `GET /@warpgate/api/targets` and the
    /// SSH interactive target menu.
    pub async fn list_authorized_target_ids<C: ConfigProvider + ?Sized>(
        &self,
        db: &DatabaseConnection,
        config_provider: &C,
        user_id: UserId,
        candidates: &[Target],
        proof: &AuthorizationProofSource,
    ) -> Result<HashSet<TargetId>, TargetListError> {
        match &self.backend {
            AuthorizationBackend::Local => config_provider
                .authorized_target_ids(user_id)
                .await
                .map_err(TargetListError::Internal),
            AuthorizationBackend::External(ext) => {
                list::list_external_target_ids(ext, db, user_id, candidates, proof).await
            }
        }
    }

    async fn evaluate_external(
        &self,
        ext: &ExternalAuthorizer,
        db: &DatabaseConnection,
        user_id: UserId,
        target: &Target,
        protocol: Protocol,
        proof: &AuthorizationProofSource,
    ) -> ExternalEvalOutcome {
        let session_id = Some(proof.session_id());
        let subject = match proof
            .extract_target_subject(
                db,
                user_id,
                &target.name,
                protocol,
                ext.native_approval_ttl,
                &ext.forward_claims,
            )
            .await
        {
            Ok(subject) => subject,
            Err(SubjectLookupError::Expired) => {
                audit::emit_operational_failure(
                    AuthorizationMode::External,
                    protocol_name(protocol),
                    session_id,
                    user_id,
                    Some(target.id),
                    Some(&target.name),
                    "verified OIDC session expired",
                );
                return ExternalEvalOutcome::Expired;
            }
            Err(SubjectLookupError::Missing) => {
                audit::emit_decision(
                    AuthorizationMode::External,
                    protocol,
                    session_id,
                    user_id,
                    target.id,
                    &target.name,
                    false,
                );
                return ExternalEvalOutcome::Denied;
            }
        };

        let request = AuthzenDecisionRequest::target_with_vocabulary(
            subject.clone(),
            target.id.0,
            protocol,
            ext.vocabulary.clone(),
        );
        let allowed = match ext.client.evaluate(&request).await {
            Ok(allowed) => allowed,
            Err(error) => {
                warn!(
                    %error,
                    %protocol,
                    target = %target.name,
                    "External AuthZEN evaluation failed; failing closed"
                );
                audit::emit_operational_failure(
                    AuthorizationMode::External,
                    protocol_name(protocol),
                    session_id,
                    user_id,
                    Some(target.id),
                    Some(&target.name),
                    "policy evaluation failed",
                );
                return ExternalEvalOutcome::Denied;
            }
        };

        if !allowed {
            audit::emit_decision(
                AuthorizationMode::External,
                protocol,
                session_id,
                user_id,
                target.id,
                &target.name,
                false,
            );
            return ExternalEvalOutcome::Denied;
        }

        // Re-check identity freshness and binding after the PDP round trip to
        // reject mid-flight expiry, logout, or claim drift.
        match proof
            .extract_target_subject(
                db,
                user_id,
                &target.name,
                protocol,
                ext.native_approval_ttl,
                &ext.forward_claims,
            )
            .await
        {
            Ok(fresh) if fresh == subject => {
                audit::emit_decision(
                    AuthorizationMode::External,
                    protocol,
                    session_id,
                    user_id,
                    target.id,
                    &target.name,
                    true,
                );
                ExternalEvalOutcome::Allowed
            }
            Err(SubjectLookupError::Expired) => {
                audit::emit_operational_failure(
                    AuthorizationMode::External,
                    protocol_name(protocol),
                    session_id,
                    user_id,
                    Some(target.id),
                    Some(&target.name),
                    "verified OIDC session expired",
                );
                ExternalEvalOutcome::Expired
            }
            Ok(_) | Err(SubjectLookupError::Missing) => {
                audit::emit_decision(
                    AuthorizationMode::External,
                    protocol,
                    session_id,
                    user_id,
                    target.id,
                    &target.name,
                    false,
                );
                ExternalEvalOutcome::Denied
            }
        }
    }
}
