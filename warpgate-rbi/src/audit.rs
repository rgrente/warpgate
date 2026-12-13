use crate::policy::SessionMetadata;

const MAX_LOGGED_HOST_LEN: usize = 255;

/// Machine-readable reason why an RBI egress request was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressBlockReason {
    OriginNotAllowed,
    InvalidRequest,
    DnsResolutionFailed,
    ForbiddenIpLoopback,
    ForbiddenIpLinkLocal,
    ForbiddenIpUnspecified,
    ForbiddenIpNat64,
    ForbiddenIpMulticast,
    ForbiddenIpHostManagement,
    PrivateEgressDisabled,
    TlsNotDetected,
    TlsSniMissing,
    TlsSniMismatch,
    TlsPeekTimeout,
    TlsClientHelloTooLarge,
}

impl EgressBlockReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OriginNotAllowed => "origin_not_allowed",
            Self::InvalidRequest => "invalid_request",
            Self::DnsResolutionFailed => "dns_resolution_failed",
            Self::ForbiddenIpLoopback => "forbidden_ip_loopback",
            Self::ForbiddenIpLinkLocal => "forbidden_ip_link_local",
            Self::ForbiddenIpUnspecified => "forbidden_ip_unspecified",
            Self::ForbiddenIpNat64 => "forbidden_ip_nat64",
            Self::ForbiddenIpMulticast => "forbidden_ip_multicast",
            Self::ForbiddenIpHostManagement => "forbidden_ip_host_management",
            Self::PrivateEgressDisabled => "private_egress_disabled",
            Self::TlsNotDetected => "tls_not_detected",
            Self::TlsSniMissing => "tls_sni_missing",
            Self::TlsSniMismatch => "tls_sni_mismatch",
            Self::TlsPeekTimeout => "tls_peek_timeout",
            Self::TlsClientHelloTooLarge => "tls_client_hello_too_large",
        }
    }
}

/// Sanitizes an arbitrary host/URL-like string into a secret-free destination host label.
///
/// Strips scheme, userinfo (`user:pass@`), path, query string, fragment, and control/whitespace
/// characters so credentials, tokens, cookies, and URL parameters are never written to audit logs.
pub fn sanitize_destination_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "<unknown>".to_owned();
    }

    // Strip any scheme prefix.
    let without_scheme = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest);

    // Strip path, query, and fragment first.
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();

    // Strip any userinfo (`user:pass@`).
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, after)| after);

    // Strip port while preserving bracketed IPv6 literals.
    let host_only = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else if host_port.matches(':').count() == 1 {
        host_port.split(':').next().unwrap_or_default()
    } else {
        host_port
    };

    let sanitized: String = host_only
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '@' | '/' | '?' | '#' | '\\'))
        .take(MAX_LOGGED_HOST_LEN)
        .collect();

    if sanitized.is_empty() {
        "<invalid>".to_owned()
    } else {
        sanitized.to_ascii_lowercase()
    }
}

/// Emits a secret-free structured audit event when an RBI egress connection/request is blocked.
///
/// Strictly excludes URL paths, query strings, credentials, cookies, and payloads.
pub fn emit_egress_blocked(
    session: &SessionMetadata,
    destination_host: &str,
    reason: EgressBlockReason,
) {
    let safe_host = sanitize_destination_host(destination_host);
    tracing::info!(
        target: "audit",
        _type = "rbi_egress_blocked",
        event = "rbi_egress_blocked",
        session_id = %session.session_id,
        user_id = %session.user_id,
        target_id = %session.target_id,
        target_name = %session.target_name,
        destination_host = %safe_host,
        reason = reason.as_str(),
        "RBI egress request blocked"
    );
}
