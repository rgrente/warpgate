use std::net::IpAddr;

use thiserror::Error;

use crate::ip_filter::IpBlockReason;
use crate::tls_sni::TlsPeekError;

/// Errors returned by the RBI egress proxy.
#[derive(Debug, Error)]
pub enum EgressProxyError {
    #[error("invalid origin '{origin}': {reason}")]
    InvalidOrigin { origin: String, reason: String },

    #[error("origin not allowed: {0}")]
    OriginNotAllowed(String),

    #[error("invalid HTTP proxy request: {0}")]
    InvalidRequest(String),

    #[error("DNS resolution failed for host '{host}': {message}")]
    DnsResolutionFailed { host: String, message: String },

    #[error("DNS resolution returned no IP addresses for host '{0}'")]
    DnsResolutionEmpty(String),

    #[error("destination IP {ip} for host '{host}' blocked: {reason:?}")]
    IpBlocked {
        host: String,
        ip: IpAddr,
        reason: IpBlockReason,
    },

    #[error("TLS ClientHello inspection failed: {0}")]
    TlsPeek(#[from] TlsPeekError),

    #[error("TLS SNI mismatch: expected '{expected}', got '{actual}'")]
    SniMismatch { expected: String, actual: String },

    #[error("ephemeral CA error: {0}")]
    Ca(String),

    #[error("TLS configuration error: {0}")]
    TlsSetup(#[from] warpgate_tls::RustlsSetupError),

    #[error("TLS error: {0}")]
    Rustls(#[from] rustls::Error),

    #[error("upstream connection failed: {0}")]
    UpstreamConnect(std::io::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
