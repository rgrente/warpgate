use crate::policy::SessionMetadata;
use crate::protocol::TransferChannel;

const MAX_LOGGED_HOST_LEN: usize = 255;

/// Machine-readable reason why an active RBI session was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRevokeReason {
    AdminRevoked,
    TargetChangedOrDeleted,
    MaxDurationExceeded,
    IdleTimeoutExceeded,
}

impl SessionRevokeReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AdminRevoked => "admin_revoked",
            Self::TargetChangedOrDeleted => "target_changed_or_deleted",
            Self::MaxDurationExceeded => "max_duration_exceeded",
            Self::IdleTimeoutExceeded => "idle_timeout_exceeded",
        }
    }
}

/// Machine-readable reason why an RBI session closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCloseReason {
    UserDisconnected,
    Revoked,
    MaxDurationExceeded,
    IdleTimeoutExceeded,
    BackendClosed,
    Error,
}

impl SessionCloseReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserDisconnected => "user_disconnected",
            Self::Revoked => "revoked",
            Self::MaxDurationExceeded => "max_duration_exceeded",
            Self::IdleTimeoutExceeded => "idle_timeout_exceeded",
            Self::BackendClosed => "backend_closed",
            Self::Error => "error",
        }
    }
}

/// Machine-readable reason why RBI egress authentication initialization or upstream mTLS failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressAuthFailureReason {
    SecretResolutionFailed,
    InvalidCredentialFormat,
    InvalidClientCertificate,
    InsecureTargetScheme,
    UpstreamMtlsHandshakeFailed,
}

impl EgressAuthFailureReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecretResolutionFailed => "secret_resolution_failed",
            Self::InvalidCredentialFormat => "invalid_credential_format",
            Self::InvalidClientCertificate => "invalid_client_certificate",
            Self::InsecureTargetScheme => "insecure_target_scheme",
            Self::UpstreamMtlsHandshakeFailed => "upstream_mtls_handshake_failed",
        }
    }
}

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
    TlsEncryptedClientHelloForbidden,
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
            Self::TlsEncryptedClientHelloForbidden => "tls_ech_forbidden",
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

/// Emits a secret-free structured audit event when an RBI data transfer attempt is blocked.
///
/// Strictly excludes filenames, file contents, clipboard text, URLs, queries, and cookies.
pub fn emit_transfer_blocked(
    session: &SessionMetadata,
    channel: TransferChannel,
    reason: &'static str,
) {
    tracing::info!(
        target: "audit",
        _type = "rbi_transfer_blocked",
        event = "rbi_transfer_blocked",
        session_id = %session.session_id,
        user_id = %session.user_id,
        target_id = %session.target_id,
        target_name = %session.target_name,
        channel = channel.as_str(),
        reason = reason,
        "RBI transfer blocked by policy"
    );
}

/// Emits a secret-free structured audit event when an RBI session is admitted.
///
/// Sanitizes `target_url` down to a destination host label only (stripping credentials, paths,
/// query strings, and fragments).
pub fn emit_session_admitted(session: &SessionMetadata, target_url: &str) {
    let safe_host = sanitize_destination_host(target_url);
    tracing::info!(
        target: "audit",
        _type = "rbi_session_admitted",
        event = "rbi_session_admitted",
        session_id = %session.session_id,
        user_id = %session.user_id,
        target_id = %session.target_id,
        target_name = %session.target_name,
        destination_host = %safe_host,
        "RBI session admitted"
    );
}

/// Emits a secret-free structured audit event when an active RBI session is revoked or expires.
pub fn emit_session_revoked(session: &SessionMetadata, reason: SessionRevokeReason) {
    tracing::info!(
        target: "audit",
        _type = "rbi_session_revoked",
        event = "rbi_session_revoked",
        session_id = %session.session_id,
        user_id = %session.user_id,
        target_id = %session.target_id,
        target_name = %session.target_name,
        reason = reason.as_str(),
        "RBI session revoked"
    );
}

/// Emits a secret-free structured audit event when an RBI session closes.
pub fn emit_session_closed(
    session: &SessionMetadata,
    reason: SessionCloseReason,
    duration_seconds: u64,
) {
    tracing::info!(
        target: "audit",
        _type = "rbi_session_closed",
        event = "rbi_session_closed",
        session_id = %session.session_id,
        user_id = %session.user_id,
        target_id = %session.target_id,
        target_name = %session.target_name,
        reason = reason.as_str(),
        duration_seconds = duration_seconds,
        "RBI session closed"
    );
}

/// Emits a secret-free structured audit event when RBI egress authentication is configured and
/// resolved for an admitted session.
///
/// Strictly excludes passwords, bearer tokens, header values, private keys, PEM blobs, cookies,
/// and URL paths/queries.
pub fn emit_egress_auth_configured(
    session: &SessionMetadata,
    target_url: &str,
    http_auth_mode: &'static str,
    injected_header_names: &[String],
    mtls_enabled: bool,
    mtls_cert_sha256: Option<&str>,
) {
    let safe_host = sanitize_destination_host(target_url);
    tracing::info!(
        target: "audit",
        _type = "rbi_egress_auth_configured",
        event = "rbi_egress_auth_configured",
        session_id = %session.session_id,
        user_id = %session.user_id,
        target_id = %session.target_id,
        target_name = %session.target_name,
        destination_host = %safe_host,
        http_auth_mode = http_auth_mode,
        injected_header_names = ?injected_header_names,
        mtls_enabled = mtls_enabled,
        mtls_cert_sha256 = mtls_cert_sha256,
        "RBI egress authentication configured"
    );
}

/// Direction of a controlled RBI file transfer through the staging sas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileTransferDirection {
    Upload,
    Download,
}

impl FileTransferDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }
}

/// Machine-readable ICAP scan outcome emitted in file-transfer audit events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcapAuditStatus {
    Skipped,
    Clean,
    Infected,
    Unavailable,
}

impl IcapAuditStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Skipped => "skipped",
            Self::Clean => "clean",
            Self::Infected => "infected",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Machine-readable reason why a controlled RBI file transfer was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileTransferBlockReason {
    PolicyDisabled,
    EmptyAllowlist,
    SizeLimitExceeded,
    SessionQuotaExceeded,
    FileCountExceeded,
    EmptyFile,
    MimeNotAllowed,
    MimeMismatch,
    IcapInfected,
    IcapUnavailable,
    InvalidRequest,
    GuestTransferFailed,
    SessionRevoked,
}

impl FileTransferBlockReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyDisabled => "policy_disabled",
            Self::EmptyAllowlist => "empty_allowlist",
            Self::SizeLimitExceeded => "size_limit_exceeded",
            Self::SessionQuotaExceeded => "session_quota_exceeded",
            Self::FileCountExceeded => "file_count_exceeded",
            Self::EmptyFile => "empty_file",
            Self::MimeNotAllowed => "mime_not_allowed",
            Self::MimeMismatch => "mime_mismatch",
            Self::IcapInfected => "icap_infected",
            Self::IcapUnavailable => "icap_unavailable",
            Self::InvalidRequest => "invalid_request",
            Self::GuestTransferFailed => "guest_transfer_failed",
            Self::SessionRevoked => "session_revoked",
        }
    }
}

const MAX_LOGGED_FILENAME_LEN: usize = 128;
const MAX_LOGGED_THREAT_LEN: usize = 128;

/// Sanitizes a filename for audit logging (basename only, printable ASCII, max 128 chars).
pub fn sanitize_filename_for_audit(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '\\' | '/' | ';'))
        .take(MAX_LOGGED_FILENAME_LEN)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "file".to_owned()
    } else {
        cleaned
    }
}

/// Sanitizes an ICAP threat identifier to printable ASCII (max 128 chars).
pub fn sanitize_icap_threat(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_LOGGED_THREAT_LEN));
    let mut pending_space = false;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if !ch.is_ascii_graphic() {
            continue;
        }
        if pending_space {
            if out.len() + 1 >= MAX_LOGGED_THREAT_LEN {
                break;
            }
            out.push(' ');
            pending_space = false;
        }
        if out.len() >= MAX_LOGGED_THREAT_LEN {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        "unknown".to_owned()
    } else {
        out
    }
}

/// Metadata shared by `rbi_file_transfer_allowed` and `rbi_file_transfer_blocked` audit events.
#[derive(Debug, Clone)]
pub struct FileTransferAuditDetails<'a> {
    pub direction: FileTransferDirection,
    pub transfer_id: uuid::Uuid,
    pub sha256: &'a str,
    pub size_bytes: u64,
    pub detected_mime: &'a str,
    pub filename: &'a str,
    pub icap_status: IcapAuditStatus,
    pub icap_profile: Option<&'a str>,
}

/// Emits a secret-free structured audit event when a controlled RBI file transfer passes the sas.
///
/// Strictly excludes file contents, raw guest paths, and full URLs/queries.
pub fn emit_file_transfer_allowed(session: &SessionMetadata, details: &FileTransferAuditDetails<'_>) {
    let sanitized_filename = sanitize_filename_for_audit(details.filename);
    tracing::info!(
        target: "audit",
        _type = "rbi_file_transfer_allowed",
        event = "rbi_file_transfer_allowed",
        session_id = %session.session_id,
        user_id = %session.user_id,
        target_id = %session.target_id,
        target_name = %session.target_name,
        direction = details.direction.as_str(),
        transfer_id = %details.transfer_id,
        sha256 = %details.sha256,
        size_bytes = details.size_bytes,
        detected_mime = %details.detected_mime,
        sanitized_filename = %sanitized_filename,
        icap_status = details.icap_status.as_str(),
        icap_profile = details.icap_profile.unwrap_or(""),
        "RBI file transfer allowed"
    );
}

/// Emits a secret-free structured audit event when a controlled RBI file transfer is blocked.
///
/// Strictly excludes file contents, raw guest paths, and full URLs/queries.
pub fn emit_file_transfer_blocked(
    session: &SessionMetadata,
    details: &FileTransferAuditDetails<'_>,
    reason: FileTransferBlockReason,
    icap_threat: Option<&str>,
) {
    let sanitized_filename = sanitize_filename_for_audit(details.filename);
    let sanitized_threat = icap_threat.map(sanitize_icap_threat);
    tracing::info!(
        target: "audit",
        _type = "rbi_file_transfer_blocked",
        event = "rbi_file_transfer_blocked",
        session_id = %session.session_id,
        user_id = %session.user_id,
        target_id = %session.target_id,
        target_name = %session.target_name,
        direction = details.direction.as_str(),
        transfer_id = %details.transfer_id,
        sha256 = %details.sha256,
        size_bytes = details.size_bytes,
        detected_mime = %details.detected_mime,
        sanitized_filename = %sanitized_filename,
        icap_status = details.icap_status.as_str(),
        icap_profile = details.icap_profile.unwrap_or(""),
        reason = reason.as_str(),
        icap_threat = sanitized_threat.as_deref().unwrap_or(""),
        "RBI file transfer blocked"
    );
}

/// Emits a secret-free structured audit event when RBI egress authentication fails during
/// admission validation/resolution or upstream mTLS handshake.
pub fn emit_egress_auth_failed(
    session: &SessionMetadata,
    target_url: &str,
    reason: EgressAuthFailureReason,
) {
    let safe_host = sanitize_destination_host(target_url);
    tracing::info!(
        target: "audit",
        _type = "rbi_egress_auth_failed",
        event = "rbi_egress_auth_failed",
        session_id = %session.session_id,
        user_id = %session.user_id,
        target_id = %session.target_id,
        target_name = %session.target_name,
        destination_host = %safe_host,
        reason = reason.as_str(),
        "RBI egress authentication failed"
    );
}
