//! Host-side Rust egress proxy for Remote Browser Isolation (RBI).
//!
//! Enforces per-session origin allowlists, host-side DNS resolution with anti-DNS-rebinding
//! IP filtering, TLS ClientHello SNI verification, selective TLS termination for
//! `tls.verify == false` on `target_origin`, and secret-free audit logging.

pub mod audit;
pub mod dns;
pub mod error;
pub mod ip_filter;
pub mod origin;
pub mod policy;
pub mod proxy;
pub mod tls_ca;
pub mod tls_sni;

pub use audit::{EgressBlockReason, emit_egress_blocked, sanitize_destination_host};
pub use dns::{DEFAULT_DNS_TIMEOUT, DnsResolver, TokioDnsResolver, resolve_and_pin};
pub use error::EgressProxyError;
pub use ip_filter::{
    IpBlockReason, PRIVATE_NETS, UNCONDITIONALLY_FORBIDDEN_NETS, check_ip, validate_all_ips,
};
pub use origin::{NormalizedOrigin, OriginAllowlist, OriginScheme};
pub use policy::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_HEADER_READ_TIMEOUT, DEFAULT_HTTP_BODY_TIMEOUT,
    DEFAULT_MAX_HEADER_BYTES, DEFAULT_TLS_HANDSHAKE_TIMEOUT, EgressPolicy, SessionMetadata,
};
pub use proxy::{EgressProxy, TcpUpstreamConnector, UpstreamConnector};
#[cfg(unix)]
pub use proxy::{DEFAULT_MAX_CONCURRENT_CONNECTIONS, UdsEgressHandle, UdsEgressListener};
pub use tls_ca::{SessionTlsCa, build_insecure_upstream_client_config};
pub use tls_sni::{
    DEFAULT_MAX_CLIENT_HELLO_BYTES, DEFAULT_TLS_PEEK_TIMEOUT, PeekedClientHello, TlsPeekError,
    parse_client_hello_sni, peek_client_hello,
};
