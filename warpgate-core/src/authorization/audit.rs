use tracing::info;
use warpgate_common::authzen::protocol_name;
use warpgate_common::helpers::logging::format_related_ids;
use warpgate_common::{AuthorizationMode, Protocol, TargetId, UserId, UserSessionId};

const fn mode_str(mode: AuthorizationMode) -> &'static str {
    match mode {
        AuthorizationMode::Local => "local",
        AuthorizationMode::External => "external",
    }
}

/// Emit the unified canonical target-authorization decision audit event (`D7`).
pub(crate) fn emit_decision(
    mode: AuthorizationMode,
    protocol: Protocol,
    session_id: Option<UserSessionId>,
    user_id: UserId,
    target_id: TargetId,
    target_name: &str,
    allowed: bool,
) {
    let related = [user_id];
    info!(
        target: "audit",
        _type = "TargetAuthorizationDecision1",
        mode = mode_str(mode),
        protocol = protocol_name(protocol),
        ?session_id,
        %user_id,
        target_id = %target_id,
        %target_name,
        related_users = %format_related_ids(&related),
        decision = if allowed { "allowed" } else { "denied" },
        "Target authorization decision"
    );
}

/// Emit the unified canonical target-authorization operational failure audit event (`D7`).
pub(crate) fn emit_operational_failure(
    mode: AuthorizationMode,
    protocol: &str,
    session_id: Option<UserSessionId>,
    user_id: UserId,
    target_id: Option<TargetId>,
    target_name: Option<&str>,
    reason: &str,
) {
    let related = [user_id];
    info!(
        target: "audit",
        _type = "TargetAuthorizationOperationalFailure1",
        mode = mode_str(mode),
        %protocol,
        ?session_id,
        %user_id,
        ?target_id,
        ?target_name,
        %reason,
        related_users = %format_related_ids(&related),
        "Target authorization operational failure; access denied"
    );
}
