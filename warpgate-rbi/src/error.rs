use std::net::IpAddr;

use thiserror::Error;
use warpgate_common::{RbiConfigError, UserFacingReason};
use warpgate_rbi_broker::BrokerError;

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

/// Errors returned by the RBI session manager, broker integration, and CDP driver.
#[derive(Debug, Error)]
pub enum RbiError {
    #[error("RBI broker error: {0}")]
    Broker(#[from] BrokerError),

    #[error("RBI egress proxy error: {0}")]
    Egress(#[from] EgressProxyError),

    #[error("CDP protocol error: {0}")]
    Cdp(String),

    #[error("CDP transport closed")]
    TransportClosed,

    #[error("guest handshake failed: {0}")]
    Handshake(String),

    #[error("invalid remote browser target configuration: {0}")]
    InvalidTarget(String),

    #[error("RBI egress authentication failed: {0}")]
    EgressAuth(String),

    #[error("invalid RBI configuration: {0}")]
    Config(#[from] RbiConfigError),

    #[error("RBI runtime unsupported on this platform: {0}")]
    UnsupportedPlatform(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl UserFacingReason for RbiError {
    fn user_facing_reason(&self) -> String {
        match self {
            Self::Broker(_) => "Failed to start isolated browser sandbox.".to_owned(),
            Self::Egress(_) => "Failed to initialize session egress proxy.".to_owned(),
            Self::Cdp(_) | Self::TransportClosed => {
                "Remote browser connection terminated unexpectedly.".to_owned()
            }
            Self::Handshake(_) => "Failed to configure isolated browser session.".to_owned(),
            Self::InvalidTarget(_) => "Invalid remote browser target configuration.".to_owned(),
            Self::EgressAuth(_) => "Failed to initialize target egress authentication.".to_owned(),
            Self::Config(_) => "Invalid remote browser server configuration.".to_owned(),
            Self::UnsupportedPlatform(_) => {
                "Remote Browser Isolation local broker is not supported on this host operating system."
                    .to_owned()
            }
            Self::Io(_) => "Internal I/O error in remote browser session.".to_owned(),
        }
    }
}
