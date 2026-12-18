use std::net::IpAddr;
use std::sync::Arc;

use sea_orm::EntityTrait;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tracing::warn;
use uuid::Uuid;
use warpgate_common::auth::{ApprovalKind, AuthStateUserInfo, RememberApprovalBy};
use warpgate_common::{FromTargetOptions, Protocol, Target, UserSessionId, WarpgateError};
use warpgate_db_entities::SessionApprovalRequest::{Advertised, mark_consumed};
use warpgate_db_entities::{SessionApprovalRequest, Ticket, User};

use super::*;
use crate::cluster::ClusterNotification;
use crate::config_providers::{
    ApprovedTarget, AuthorizedIdentity, ConfigProvider, TargetAuthorization,
    TargetAuthorizationDecision, authorize_for_target,
};
use crate::protocols::AdmittedTarget;
use crate::services::Services;
use crate::WarpgateServerHandle;

#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum GateOutcome<O = warpgate_common::TargetOptions> {
    Approved(ApprovedTarget<O>),
    Refused,
    // timeout / disconnected / gone from the DB (may ask again)
    Expired,
}

impl<O> GateOutcome<O> {
    pub fn approved(self) -> Option<ApprovedTarget<O>> {
        match self {
            Self::Approved(target) => Some(target),
            Self::Refused | Self::Expired => None,
        }
    }
}

/// Current state of an approval gate
#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum PolledGate<O = warpgate_common::TargetOptions> {
    Approved(ApprovedTarget<O>),
    Refused,
    /// no response (yet or ever)
    Pending,
}

/// User session derived gate context
pub struct GatedConnection {
    pub remote_ip: Option<IpAddr>,
    pub credentials: RememberApprovalBy,
}

impl GatedConnection {
    /// Combine this user session context with the target session authorization context
    fn subject_for<O>(
        self,
        session_id: UserSessionId,
        authorization: &TargetAuthorization<O>,
    ) -> ApprovalSubject {
        ApprovalSubject {
            kind: ApprovalKind::Admin,
            session_id,
            user_info: authorization.user_info().clone(),
            protocol: authorization.protocol(),
            target_name: authorization.target().name.clone(),
            target_id: Some(authorization.target().id),
            remote_ip: self.remote_ip,
            remember_by: self.credentials,
            ticket_id: authorization.ticket_id(),
        }
    }
}

#[must_use]
#[allow(clippy::large_enum_variant)]
pub enum Admission<O = warpgate_common::TargetOptions> {
    Admitted(AdmittedTarget<O>),
    Refused,
    Expired,
    /// Post-approval revalidation denied the session before registering a
    /// `TargetSession` or confirming the provisional `UserSession`.
    Denied,
}

impl<O> Admission<O> {
    pub fn admitted(self) -> Result<AdmittedTarget<O>, WarpgateError> {
        match self {
            Self::Admitted(admitted) => Ok(admitted),
            Self::Refused | Self::Expired | Self::Denied => Err(WarpgateError::SessionNotApproved),
        }
    }
}

/// Start a target session, waiting for approval if needed, and revalidate
/// identity, target snapshot, and local authorization before registering the
/// `TargetSession` row or confirming a provisional `UserSession`.
pub async fn admit_target_session<O, F, Fut>(
    services: &Services,
    handle: &Arc<Mutex<WarpgateServerHandle>>,
    authorization: TargetAuthorization<O>,
    connection: GatedConnection,
    notify_waiting: F,
) -> Result<Admission<O>, WarpgateError>
where
    O: FromTargetOptions + Send + Sync,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), WarpgateError>>,
{
    admit_target_session_with_revalidation(
        services,
        handle,
        authorization,
        connection,
        notify_waiting,
        |_, _| async { Ok(true) },
    )
    .await
}

/// Like [`admit_target_session`], plus a protocol-specific post-approval
/// revalidation callback (`revalidate(&approved, waited_for_approval)`).
///
/// Strict ordering invariant (Revalidate-Before-Register):
/// 1. Stamp session identity and check whether admin approval is required
///    without inserting a `TargetSession` row or confirming the handle.
/// 2. Wait for admin approval if needed.
/// 3. Revalidate current user existence/lockout, reloaded target equality, and
///    local RBAC (`local`/`hybrid`) or ticket validity, followed by `revalidate`.
/// 4. On any denial, invalidate any remembered approval so it cannot be reused
///    via grace period, leave the handle provisional (no `TargetSession` row,
///    no `TargetSessionStarted` audit event), and return `Admission::Denied`.
/// 5. Only after all checks succeed, register the `TargetSession` row and
///    confirm the handle.
pub async fn admit_target_session_with_revalidation<O, F, Fut, R, RFut>(
    services: &Services,
    handle: &Arc<Mutex<WarpgateServerHandle>>,
    authorization: TargetAuthorization<O>,
    connection: GatedConnection,
    notify_waiting: F,
    revalidate: R,
) -> Result<Admission<O>, WarpgateError>
where
    O: FromTargetOptions + Send + Sync,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<(), WarpgateError>>,
    R: FnOnce(&ApprovedTarget<O>, bool) -> RFut,
    RFut: Future<Output = Result<bool, WarpgateError>>,
{
    let (session_id, needs_approval) = {
        let handle_guard = handle.lock().await;
        handle_guard
            .stamp_target_session_identity(&authorization)
            .await?;
        let needs_approval = handle_guard
            .needs_target_approval(authorization.target())
            .await?;
        (handle_guard.user_session_id(), needs_approval)
    };

    let (approved, waited_for_approval) = if needs_approval {
        let waited = std::sync::atomic::AtomicBool::new(false);
        let outcome: GateOutcome<O> = Box::pin(services.require_admin_approval(
            authorization,
            session_id,
            connection,
            || {
                waited.store(true, std::sync::atomic::Ordering::SeqCst);
                notify_waiting()
            },
        ))
        .await?;

        let approved = match outcome {
            GateOutcome::Approved(approved) => approved,
            GateOutcome::Refused => {
                warn!(%session_id, "Session was refused by an administrator");
                return Ok(Admission::Refused);
            }
            GateOutcome::Expired => {
                warn!(%session_id, "Session approval expired without a decision");
                return Ok(Admission::Expired);
            }
        };
        (
            approved,
            waited.load(std::sync::atomic::Ordering::SeqCst),
        )
    } else {
        (ApprovedTarget::new(authorization), false)
    };

    if needs_approval {
        let core_allowed = services.revalidate_target_authorization(&approved).await?;
        if !core_allowed {
            warn!(
                %session_id,
                target_id = %approved.target().id,
                "Session denied by post-approval target/identity/RBAC revalidation"
            );
            services
                .invalidate_remembered_admin_approval(session_id, &approved.target().name)
                .await;
            return Ok(Admission::Denied);
        }
    }

    let custom_allowed = match revalidate(&approved, waited_for_approval).await {
        Ok(allowed) => allowed,
        Err(error) => {
            warn!(
                %session_id,
                %error,
                "Post-approval revalidation callback failed; failing closed"
            );
            if needs_approval {
                services
                    .invalidate_remembered_admin_approval(session_id, &approved.target().name)
                    .await;
            }
            return Err(error);
        }
    };
    if !custom_allowed {
        warn!(
            %session_id,
            target_id = %approved.target().id,
            "Session denied by post-approval policy revalidation"
        );
        if needs_approval {
            services
                .invalidate_remembered_admin_approval(session_id, &approved.target().name)
                .await;
        }
        return Ok(Admission::Denied);
    }

    let mut handle = handle.lock().await;
    let admitted = handle.register_approved_target_session(approved).await?;
    handle.confirm();
    Ok(Admission::Admitted(admitted))
}

impl Services {
    /// Wait for an admin approval. Dropping the future cancels the appoval requet
    pub async fn require_admin_approval<E, F, Fut, O>(
        &self,
        authorization: TargetAuthorization<O>,
        session_id: UserSessionId,
        connection: GatedConnection,
        notify_waiting: F,
    ) -> Result<GateOutcome<O>, E>
    where
        E: From<WarpgateError>,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), E>>,
    {
        let subject = connection.subject_for(session_id, &authorization);
        if !authorization.target().require_approval {
            return Ok(GateOutcome::Approved(ApprovedTarget::new(authorization)));
        }

        let session_id = subject.session_id;

        // A target authorization means the user has authenticated, but a login
        // without an auth state (a ticket) is still in its unauthenticated
        // phase, whose deadline is shorter than the wait
        if let Some(pre_auth) = self.pre_auth(&session_id).await {
            pre_auth.credential_accepted();
        }

        if self.admin_approval_is_remembered(&subject).await? {
            subject.emit_bypassed_event();
            return Ok(GateOutcome::Approved(ApprovedTarget::new(authorization)));
        }

        let mut guard = PendingApproval::guarding(self.db.clone(), &subject);
        if matches!(
            self.announce_admin_request(&subject).await?,
            Advertised::TicketExhausted
        ) {
            return Ok(GateOutcome::Refused);
        }

        notify_waiting().await?;

        let timeout = self.admin_approval_timeout().await?;
        // audite event has already been emitted by the resolving code
        let decision = match await_row_decision(
            &self.db,
            session_id,
            ApprovalKind::Admin,
            &subject.target_name,
            timeout,
        )
        .await?
        {
            DecisionWaitOutcome::Decided(decision) => {
                guard.decided();
                decision
            }
            DecisionWaitOutcome::TimedOut => {
                // `Expired` ends the session, so the question is closed before
                // returning rather than by the guard's drop task: a row left
                // pending past this point could still be approved with nobody
                // waiting on it.
                guard.timed_out();
                if close_timed_out(&self.db, &subject).await? {
                    return Ok(GateOutcome::Expired);
                }
                // A decision landed between the last poll and the close
                match row_decision(
                    &self.db,
                    session_id,
                    ApprovalKind::Admin,
                    &subject.target_name,
                )
                .await?
                {
                    Some(decision) => {
                        guard.decided();
                        decision
                    }
                    None => return Ok(GateOutcome::Expired),
                }
            }
            DecisionWaitOutcome::Ended => return Ok(GateOutcome::Expired),
        };

        match decision {
            ApprovalDecision::Approved(_) => {
                Ok(GateOutcome::Approved(ApprovedTarget::new(authorization)))
            }
            ApprovalDecision::Rejected => Ok(GateOutcome::Refused),
        }
    }

    async fn announce_admin_request(
        &self,
        subject: &ApprovalSubject,
    ) -> Result<Advertised, WarpgateError> {
        let advertised = advertise_admin_request(&self.db, self.cluster.node_id, subject).await?;
        // idempotent
        if matches!(advertised, Advertised::Asked) {
            subject.emit_requested_event();
            self.cluster
                .notify_global(ClusterNotification::SessionApprovalsChanged);
        }
        Ok(advertised)
    }

    /// Non-blocking `require_admin_approval`
    pub async fn poll_admin_approval<O>(
        &self,
        authorization: TargetAuthorization<O>,
        session_id: UserSessionId,
        connection: GatedConnection,
    ) -> Result<PolledGate<O>, WarpgateError> {
        if !authorization.target().require_approval {
            return Ok(PolledGate::Approved(ApprovedTarget::new(authorization)));
        }

        let subject = connection.subject_for(session_id, &authorization);

        if self.admin_approval_is_remembered(&subject).await? {
            subject.emit_bypassed_event();
            return Ok(PolledGate::Approved(ApprovedTarget::new(authorization)));
        }

        let key = SessionApprovalRequest::Key::new(
            subject.session_id,
            ApprovalKind::Admin,
            &subject.target_name,
        );
        let Some(row) = find_row(
            &self.db,
            subject.session_id,
            ApprovalKind::Admin,
            &subject.target_name,
        )
        .await?
        else {
            // A fresh question is paid for by the use taken at authentication,
            // so this cannot come back exhausted; matched anyway so the enum
            // stays honest.
            return Ok(match self.announce_admin_request(&subject).await? {
                Advertised::TicketExhausted => PolledGate::Refused,
                _ => PolledGate::Pending,
            });
        };

        match row_state(&row) {
            RowState::Ended => {
                // request again, spending the ticket if needed
                Ok(match self.announce_admin_request(&subject).await? {
                    Advertised::TicketExhausted => PolledGate::Refused,
                    _ => PolledGate::Pending,
                })
            }
            RowState::Pending => {
                let timeout = self.admin_approval_timeout().await?;
                #[allow(clippy::cast_possible_wrap)]
                let window = time::Duration::seconds(timeout.as_secs() as i64);
                if time::OffsetDateTime::now_utc() - row.started >= window {
                    close_timed_out(&self.db, &subject).await?;
                    if matches!(
                        self.announce_admin_request(&subject).await?,
                        Advertised::TicketExhausted
                    ) {
                        return Ok(PolledGate::Refused);
                    }
                }
                Ok(PolledGate::Pending)
            }
            RowState::Decided(decision) => {
                mark_consumed(&self.db, key).await?;
                match decision {
                    ApprovalDecision::Approved(_) => {
                        Ok(PolledGate::Approved(ApprovedTarget::new(authorization)))
                    }
                    ApprovalDecision::Rejected => Ok(PolledGate::Refused),
                }
            }
        }
    }

    async fn admin_approval_is_remembered(
        &self,
        subject: &ApprovalSubject,
    ) -> Result<bool, WarpgateError> {
        let Some(key) = subject.match_key() else {
            return Ok(false);
        };
        let Some(grace) = self.admin_approval_grace_period().await? else {
            return Ok(false);
        };
        approval_is_remembered(&self.db, &key, subject.target_id, grace).await
    }

    /// Invalidates a remembered admin approval on the given session/target row
    /// when post-approval revalidation fails so it cannot bypass future gates.
    pub async fn invalidate_remembered_admin_approval(
        &self,
        session_id: UserSessionId,
        target_name: &str,
    ) {
        if let Err(error) = SessionApprovalRequest::invalidate_remembered_approval(
            &self.db,
            session_id,
            ApprovalKind::Admin,
            target_name,
        )
        .await
        {
            warn!(%error, %session_id, target = %target_name, "Failed to invalidate remembered admin approval after post-approval denial");
        }
    }

    /// Revalidates a pre-wait [`TargetAuthorization`] snapshot against current
    /// database state: user existence & lockout, reloaded target existence &
    /// strict equality with the approved snapshot, and current local RBAC
    /// (`local`/`hybrid`) or ticket validity.
    ///
    /// In `external` mode, local `target_roles` are not authoritative and this
    /// returns `Ok(true)` once user and target snapshot equality pass; callers
    /// must pair this with a fresh AuthZEN PDP evaluation.
    pub async fn revalidate_target_authorization<O>(
        &self,
        authorization: &TargetAuthorization<O>,
    ) -> Result<bool, WarpgateError> {
        self.revalidate_target_authorization_snapshot(
            authorization.user_info(),
            authorization.target(),
            authorization.protocol(),
            authorization.ticket_id(),
        )
        .await
    }

    /// Snapshot-based form of [`Self::revalidate_target_authorization`] for
    /// callers holding the captured user info and target snapshot separately.
    pub async fn revalidate_target_authorization_snapshot(
        &self,
        user_info: &AuthStateUserInfo,
        snapshot_target: &Target,
        protocol: Protocol,
        ticket_id: Option<Uuid>,
    ) -> Result<bool, WarpgateError> {
        let Some(user) = User::Entity::find_by_id(user_info.id)
            .one(&self.db)
            .await?
        else {
            return Ok(false);
        };

        if self
            .login_protection
            .check_user_locked(&user.username)
            .await?
            .is_some()
        {
            return Ok(false);
        }

        let Some(current_target) = self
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
            let Some(ticket) = Ticket::Entity::find_by_id(ticket_id)
                .one(&self.db)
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
                && !warpgate_common::authzen::is_external_only_mode()
                && !self
                    .config_provider
                    .authorize_target_by_id(user_info.id, snapshot_target.id)
                    .await?
            {
                return Ok(false);
            }
            return Ok(true);
        }

        let identity = AuthorizedIdentity::for_authenticated_session(user_info.clone(), protocol);
        match authorize_for_target(self.config_provider.as_ref(), &identity, current_target).await?
        {
            TargetAuthorizationDecision::Authorized(_)
            | TargetAuthorizationDecision::PendingExternal(_) => Ok(true),
            TargetAuthorizationDecision::Denied => Ok(false),
        }
    }
}
