use std::collections::HashSet;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(unix)]
use tokio::sync::Semaphore;
#[cfg(unix)]
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
#[cfg(unix)]
use tokio_util::sync::CancellationToken;
#[cfg(unix)]
use tokio_util::task::TaskTracker;
use url::Url;
use warpgate_tls::PrefixedStream;

use crate::audit::{
    EgressAuthFailureReason, EgressBlockReason, emit_egress_auth_failed, emit_egress_blocked,
};
use crate::dns::{DnsResolver, TokioDnsResolver, resolve_and_pin};
use crate::error::EgressProxyError;
use crate::origin::{NormalizedOrigin, OriginScheme};
use crate::policy::EgressPolicy;
use crate::tls_ca::{SessionTlsCa, build_upstream_client_config};

const MAX_HTTP_HEADERS: usize = 128;
const MAX_CHUNK_LINE_BYTES: usize = 4096;
/// Default maximum number of concurrent connections accepted by a per-session [`UdsEgressListener`].
#[cfg(unix)]
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 128;

/// Abstraction for establishing the upstream TCP connection to a pinned, already-validated
/// [`SocketAddr`].
///
/// Production code uses [`TcpUpstreamConnector`], which connects directly to the `SocketAddr`
/// without ever re-resolving DNS. Tests can substitute a redirecting connector to verify pinned
/// addresses and route traffic to local mock servers without weakening `FORBIDDEN_NETS`.
#[async_trait]
pub trait UpstreamConnector: Send + Sync {
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream>;
}

/// Default upstream connector that dials the pinned [`SocketAddr`] directly via TCP.
#[derive(Debug, Clone, Copy)]
pub struct TcpUpstreamConnector {
    timeout: Duration,
}

impl TcpUpstreamConnector {
    pub const fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

#[async_trait]
impl UpstreamConnector for TcpUpstreamConnector {
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream> {
        tokio::time::timeout(self.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out connecting to upstream",
                )
            })?
    }
}

/// Host-side RBI egress proxy enforcing origin allowlists, host-side DNS resolution with
/// anti-DNS-rebinding IP filtering, TLS ClientHello SNI verification, selective TLS
/// termination for `tls.verify == false` on `target_origin`, and secret-free audit logging.
pub struct EgressProxy {
    policy: Arc<EgressPolicy>,
    dns_resolver: Arc<dyn DnsResolver>,
    connector: Arc<dyn UpstreamConnector>,
    session_ca: Option<Arc<SessionTlsCa>>,
}

impl EgressProxy {
    /// Creates an [`EgressProxy`] using the default host-side [`TokioDnsResolver`] and
    /// [`TcpUpstreamConnector`].
    pub fn new(policy: EgressPolicy) -> Result<Self, EgressProxyError> {
        let dns_timeout = policy.dns_timeout;
        let connect_timeout = policy.connect_timeout;
        Self::with_resolver_and_connector(
            policy,
            Arc::new(TokioDnsResolver::new(dns_timeout)),
            Arc::new(TcpUpstreamConnector::new(connect_timeout)),
        )
    }

    /// Creates an [`EgressProxy`] with custom DNS resolver and upstream connector
    /// implementations (primarily for deterministic testing).
    pub fn with_resolver_and_connector(
        policy: EgressPolicy,
        dns_resolver: Arc<dyn DnsResolver>,
        connector: Arc<dyn UpstreamConnector>,
    ) -> Result<Self, EgressProxyError> {
        let session_ca = if policy.should_terminate_tls(&policy.target_origin) {
            Some(Arc::new(SessionTlsCa::generate()?))
        } else {
            None
        };

        Ok(Self {
            policy: Arc::new(policy),
            dns_resolver,
            connector,
            session_ca,
        })
    }

    /// Returns the active [`EgressPolicy`].
    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Returns the ephemeral per-session CA when selective TLS termination is enabled
    /// (`tls.verify == false`).
    pub fn session_ca(&self) -> Option<&Arc<SessionTlsCa>> {
        self.session_ca.as_ref()
    }

    /// Returns the PEM-encoded ephemeral session CA certificate when `tls.verify == false`.
    pub fn ca_cert_pem(&self) -> Option<&str> {
        self.session_ca.as_deref().map(SessionTlsCa::ca_cert_pem)
    }

    /// Serves a single client proxy stream (HTTP forward request or HTTPS `CONNECT` tunnel).
    pub async fn handle_stream<S>(&self, mut client: S) -> Result<(), EgressProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some((head_bytes, leftover)) = read_http_head(
            &mut client,
            self.policy.max_header_bytes,
            self.policy.header_read_timeout,
        )
        .await?
        else {
            // Client closed cleanly before sending any bytes.
            return Ok(());
        };

        let parsed = match parse_http_request(&head_bytes) {
            Ok(req) => req,
            Err(err) => {
                emit_egress_blocked(
                    &self.policy.session,
                    "<invalid>",
                    EgressBlockReason::InvalidRequest,
                );
                let _ = write_simple_response(&mut client, 400, "Bad Request").await;
                return Err(err);
            }
        };

        if parsed.method.eq_ignore_ascii_case("CONNECT") {
            self.handle_connect(client, parsed, leftover).await
        } else {
            self.handle_http(client, parsed, leftover).await
        }
    }

    async fn handle_connect<S>(
        &self,
        mut client: S,
        req: ParsedRequest,
        leftover: BytesMut,
    ) -> Result<(), EgressProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let origin = match NormalizedOrigin::from_connect_authority(&req.target) {
            Ok(origin) => origin,
            Err(err) => {
                emit_egress_blocked(
                    &self.policy.session,
                    &req.target,
                    EgressBlockReason::InvalidRequest,
                );
                let _ = write_simple_response(&mut client, 400, "Bad Request").await;
                return Err(err);
            }
        };

        // If a Host header is present on CONNECT, verify there is at most one and it matches.
        if let Err(err) = validate_connect_host_headers(&req.headers, &origin) {
            emit_egress_blocked(
                &self.policy.session,
                &origin.host,
                EgressBlockReason::InvalidRequest,
            );
            let _ = write_simple_response(&mut client, 400, "Bad Request").await;
            return Err(err);
        }

        // Enforce allowed_origins BEFORE DNS resolution or upstream connect.
        if !self.policy.is_origin_allowed(&origin) {
            emit_egress_blocked(
                &self.policy.session,
                &origin.host,
                EgressBlockReason::OriginNotAllowed,
            );
            let _ = write_simple_response(&mut client, 403, "Forbidden").await;
            return Err(EgressProxyError::OriginNotAllowed(origin.to_string()));
        }

        // Host-side DNS resolution + anti-DNS-rebinding validation (fail closed if ANY IP hits
        // FORBIDDEN_NETS or blocked PRIVATE_NETS).
        let pinned_addrs = match self.resolve_pinned(&origin).await {
            Ok(addrs) => addrs,
            Err(err) => {
                let status = status_for_dns_or_ip_error(&err);
                let _ = write_simple_response(&mut client, status.0, status.1).await;
                return Err(err);
            }
        };

        // Acknowledge tunnel establishment, then peek & verify TLS ClientHello SNI BEFORE
        // connecting upstream.
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;

        let is_ip_literal = origin.host_ip().is_some();
        let peeked = match crate::tls_sni::peek_client_hello_with_sni_policy(
            &mut client,
            leftover.to_vec(),
            self.policy.max_client_hello_bytes,
            self.policy.tls_peek_timeout,
            !is_ip_literal,
        )
        .await
        {
            Ok(peeked) => peeked,
            Err(err) => {
                emit_egress_blocked(&self.policy.session, &origin.host, err.to_block_reason());
                let _ = client.shutdown().await;
                return Err(EgressProxyError::TlsPeek(err));
            }
        };

        let sni_ok = if is_ip_literal {
            peeked.server_name.is_empty()
        } else {
            peeked.server_name.eq_ignore_ascii_case(&origin.host)
        };
        if !sni_ok {
            emit_egress_blocked(
                &self.policy.session,
                &origin.host,
                EgressBlockReason::TlsSniMismatch,
            );
            let _ = client.shutdown().await;
            return Err(EgressProxyError::SniMismatch {
                expected: if is_ip_literal {
                    String::new()
                } else {
                    origin.host
                },
                actual: peeked.server_name,
            });
        }

        // Connect directly to the pinned validated SocketAddr (never re-resolving DNS).
        let mut upstream_tcp = connect_pinned(self.connector.as_ref(), &pinned_addrs).await?;

        if self.policy.should_terminate_tls(&origin) {
            let ca = self.session_ca.as_ref().ok_or_else(|| {
                EgressProxyError::Ca(
                    "selective TLS termination requested without session CA".to_owned(),
                )
            })?;

            let force_http1 = self.policy.resolved_auth.has_http_auth();
            let upstream_tls_config = match self.policy.resolved_auth.upstream_tls_config() {
                Some(cfg) => Arc::clone(cfg),
                None => build_upstream_client_config(&self.policy.tls, None, force_http1)?,
            };
            let server_name = ServerName::try_from(origin.host.clone()).map_err(|_| {
                EgressProxyError::InvalidOrigin {
                    origin: origin.host.clone(),
                    reason: "invalid TLS server name".to_owned(),
                }
            })?;
            let upstream_tls = match tokio::time::timeout(
                self.policy.tls_handshake_timeout,
                TlsConnector::from(upstream_tls_config).connect(server_name, upstream_tcp),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    if self.policy.resolved_auth.has_mtls() {
                        emit_egress_auth_failed(
                            &self.policy.session,
                            &origin.host,
                            EgressAuthFailureReason::UpstreamMtlsHandshakeFailed,
                        );
                    }
                    let _ = client.shutdown().await;
                    return Err(EgressProxyError::Io(err));
                }
                Err(_) => {
                    if self.policy.resolved_auth.has_mtls() {
                        emit_egress_auth_failed(
                            &self.policy.session,
                            &origin.host,
                            EgressAuthFailureReason::UpstreamMtlsHandshakeFailed,
                        );
                    }
                    let _ = client.shutdown().await;
                    return Err(EgressProxyError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out during upstream TLS handshake",
                    )));
                }
            };

            // Terminate downstream TLS with an ephemeral leaf cert issued by the session CA.
            // Lock ALPN to `http/1.1` symmetrically when HTTP credential injection is active.
            let server_config = ca.server_config_for_host(
                &origin.host,
                self.policy.tls.crypto_level,
                force_http1,
            )?;
            let prefixed_client = PrefixedStream::new(client, Bytes::from(peeked.raw_bytes));
            let client_tls = tokio::time::timeout(
                self.policy.tls_handshake_timeout,
                TlsAcceptor::from(server_config).accept(prefixed_client),
            )
            .await
            .map_err(|_| {
                EgressProxyError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out during downstream TLS handshake",
                ))
            })??;

            if force_http1 {
                self.handle_terminated_http_tunnel(client_tls, upstream_tls, &origin)
                    .await?;
            } else {
                let mut client_tls = client_tls;
                let mut upstream_tls = upstream_tls;
                let _ = tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_tls).await;
                let _ = client_tls.shutdown().await;
                let _ = upstream_tls.shutdown().await;
            }
        } else {
            // Pass-through TLS tunnel: replay the exact peeked ClientHello bytes to upstream.
            upstream_tcp.write_all(&peeked.raw_bytes).await?;
            upstream_tcp.flush().await?;

            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream_tcp).await;
            let _ = client.shutdown().await;
            let _ = upstream_tcp.shutdown().await;
        }

        Ok(())
    }

    async fn handle_terminated_http_tunnel<C, U>(
        &self,
        mut client_tls: C,
        mut upstream_tls: U,
        origin: &NormalizedOrigin,
    ) -> Result<(), EgressProxyError>
    where
        C: AsyncRead + AsyncWrite + Unpin,
        U: AsyncRead + AsyncWrite + Unpin,
    {
        let Some((head_bytes, mut leftover)) = read_http_head(
            &mut client_tls,
            self.policy.max_header_bytes,
            self.policy.header_read_timeout,
        )
        .await?
        else {
            let _ = client_tls.shutdown().await;
            let _ = upstream_tls.shutdown().await;
            return Ok(());
        };

        let parsed = match parse_http_request(&head_bytes) {
            Ok(req) => req,
            Err(err) => {
                emit_egress_blocked(
                    &self.policy.session,
                    &origin.host,
                    EgressBlockReason::InvalidRequest,
                );
                let _ = write_simple_response(&mut client_tls, 400, "Bad Request").await;
                let _ = upstream_tls.shutdown().await;
                return Err(err);
            }
        };

        // Reject nested CONNECT inside a terminated TLS tunnel.
        if parsed.method.eq_ignore_ascii_case("CONNECT") {
            emit_egress_blocked(
                &self.policy.session,
                &origin.host,
                EgressBlockReason::InvalidRequest,
            );
            let _ = write_simple_response(&mut client_tls, 403, "Forbidden").await;
            let _ = upstream_tls.shutdown().await;
            return Err(EgressProxyError::InvalidRequest(
                "nested CONNECT is forbidden inside terminated TLS tunnel".to_owned(),
            ));
        }

        let origin_form_path = match validate_terminated_https_request(
            &parsed,
            &self.policy.target_origin,
        ) {
            Ok(path) => path,
            Err((err, raw_host, status, reason)) => {
                emit_egress_blocked(&self.policy.session, &raw_host, reason);
                let text = if status == 403 {
                    "Forbidden"
                } else {
                    "Bad Request"
                };
                let _ = write_simple_response(&mut client_tls, status, text).await;
                let _ = upstream_tls.shutdown().await;
                return Err(err);
            }
        };

        let framing = match determine_request_framing(&parsed.headers) {
            Ok(framing) => framing,
            Err(err) => {
                emit_egress_blocked(
                    &self.policy.session,
                    &origin.host,
                    EgressBlockReason::InvalidRequest,
                );
                let _ = write_simple_response(&mut client_tls, 400, "Bad Request").await;
                let _ = upstream_tls.shutdown().await;
                return Err(err);
            }
        };

        let upgrade_mode = match classify_upgrade_request(&parsed, &framing) {
            Ok(mode) => mode,
            Err(err) => {
                emit_egress_blocked(
                    &self.policy.session,
                    &origin.host,
                    EgressBlockReason::InvalidRequest,
                );
                let _ = write_simple_response(&mut client_tls, 400, "Bad Request").await;
                let _ = upstream_tls.shutdown().await;
                return Err(err);
            }
        };

        let upstream_head = serialize_terminated_https_request(
            &parsed,
            &self.policy.target_origin,
            &origin_form_path,
            self.policy.resolved_auth.injected_headers(),
            upgrade_mode,
        );
        upstream_tls.write_all(&upstream_head).await?;

        let req_body_res = tokio::time::timeout(self.policy.http_body_timeout, async {
            match framing {
                BodyFraming::None => {}
                BodyFraming::ContentLength(len) => {
                    forward_fixed_body(&mut client_tls, &leftover, &mut upstream_tls, len).await?;
                }
                BodyFraming::Chunked => {
                    forward_chunked_body_with_trailer_policy(
                        &mut client_tls,
                        std::mem::take(&mut leftover),
                        &mut upstream_tls,
                        true,
                    )
                    .await?;
                }
            }
            upstream_tls.flush().await?;
            Ok::<(), EgressProxyError>(())
        })
        .await;

        match req_body_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if matches!(err, EgressProxyError::InvalidRequest(_)) {
                    let _ = write_simple_response(&mut client_tls, 400, "Bad Request").await;
                }
                let _ = upstream_tls.shutdown().await;
                return Err(err);
            }
            Err(_) => {
                let _ = write_simple_response(&mut client_tls, 408, "Request Timeout").await;
                let _ = upstream_tls.shutdown().await;
                return Err(EgressProxyError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out forwarding HTTPS request body",
                )));
            }
        }

        // Read upstream response head(s), gracefully skipping unexpected non-101 interim 1xx
        // responses while preserving buffered bytes.
        let mut upstream_buf = BytesMut::new();
        let (resp_head_bytes, parsed_resp) = {
            let mut attempts = 0usize;
            loop {
                attempts += 1;
                if attempts > 8 {
                    let _ = write_simple_response(&mut client_tls, 502, "Bad Gateway").await;
                    let _ = upstream_tls.shutdown().await;
                    return Err(EgressProxyError::InvalidRequest(
                        "too many interim 1xx responses from upstream".to_owned(),
                    ));
                }
                let Some(head_bytes) = read_http_head_with_buf(
                    &mut upstream_tls,
                    &mut upstream_buf,
                    self.policy.max_header_bytes,
                    self.policy.header_read_timeout,
                )
                .await?
                else {
                    let _ = write_simple_response(&mut client_tls, 502, "Bad Gateway").await;
                    let _ = upstream_tls.shutdown().await;
                    return Err(EgressProxyError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "upstream closed before sending HTTPS response headers",
                    )));
                };
                let parsed_resp = parse_upstream_http_response(&head_bytes)?;
                if parsed_resp.code == 101 || parsed_resp.code >= 200 {
                    break (head_bytes, parsed_resp);
                }
                if !(100..200).contains(&parsed_resp.code) {
                    let _ = write_simple_response(&mut client_tls, 502, "Bad Gateway").await;
                    let _ = upstream_tls.shutdown().await;
                    return Err(EgressProxyError::InvalidRequest(
                        "invalid upstream HTTP status code".to_owned(),
                    ));
                }
            }
        };

        if upgrade_mode == UpgradeMode::WebSocket
            && parsed_resp.code == 101
            && parsed_resp.has_websocket_upgrade()
        {
            client_tls.write_all(&resp_head_bytes).await?;
            if !upstream_buf.is_empty() {
                client_tls.write_all(&upstream_buf).await?;
            }
            client_tls.flush().await?;

            // Forward any leftover bytes sent by the guest immediately after the WS upgrade head.
            if !leftover.is_empty() {
                upstream_tls.write_all(&leftover).await?;
                upstream_tls.flush().await?;
            }

            let _ = tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_tls).await;
            let _ = client_tls.shutdown().await;
            let _ = upstream_tls.shutdown().await;
            return Ok(());
        }

        if parsed_resp.code == 101 {
            let _ = write_simple_response(&mut client_tls, 502, "Bad Gateway").await;
            let _ = upstream_tls.shutdown().await;
            return Err(EgressProxyError::InvalidRequest(
                "unexpected 101 Switching Protocols response from upstream".to_owned(),
            ));
        }

        let rewritten_resp_head = serialize_downstream_http_response(&parsed_resp);
        client_tls.write_all(&rewritten_resp_head).await?;
        client_tls.flush().await?;

        if parsed.method.eq_ignore_ascii_case("HEAD")
            || parsed_resp.code == 204
            || parsed_resp.code == 304
        {
            let _ = client_tls.shutdown().await;
            let _ = upstream_tls.shutdown().await;
            return Ok(());
        }

        let resp_body_res = tokio::time::timeout(self.policy.http_body_timeout, async {
            if !upstream_buf.is_empty() {
                client_tls.write_all(&upstream_buf).await?;
            }
            let _ = tokio::io::copy(&mut upstream_tls, &mut client_tls).await;
            let _ = client_tls.flush().await;
            Ok::<(), std::io::Error>(())
        })
        .await;
        let _ = client_tls.shutdown().await;
        let _ = upstream_tls.shutdown().await;

        match resp_body_res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(EgressProxyError::Io(err)),
            Err(_) => Err(EgressProxyError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out forwarding HTTPS response body",
            ))),
        }
    }

    async fn handle_http<S>(
        &self,
        mut client: S,
        req: ParsedRequest,
        leftover: BytesMut,
    ) -> Result<(), EgressProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (origin, origin_form_path) = match extract_http_origin_and_path(&req) {
            Ok(parsed) => parsed,
            Err((err, raw_host, reason)) => {
                emit_egress_blocked(&self.policy.session, &raw_host, reason);
                let (code, text) = if reason == EgressBlockReason::OriginNotAllowed {
                    (403, "Forbidden")
                } else {
                    (400, "Bad Request")
                };
                let _ = write_simple_response(&mut client, code, text).await;
                return Err(err);
            }
        };

        let framing = match determine_request_framing(&req.headers) {
            Ok(framing) => framing,
            Err(err) => {
                emit_egress_blocked(
                    &self.policy.session,
                    &origin.host,
                    EgressBlockReason::InvalidRequest,
                );
                let _ = write_simple_response(&mut client, 400, "Bad Request").await;
                return Err(err);
            }
        };

        // Enforce allowed_origins against request URL/Host BEFORE DNS or upstream connect.
        if !self.policy.is_origin_allowed(&origin) {
            emit_egress_blocked(
                &self.policy.session,
                &origin.host,
                EgressBlockReason::OriginNotAllowed,
            );
            let _ = write_simple_response(&mut client, 403, "Forbidden").await;
            return Err(EgressProxyError::OriginNotAllowed(origin.to_string()));
        }

        if self.policy.tls.mode == warpgate_tls::TlsMode::Required {
            emit_egress_blocked(
                &self.policy.session,
                &origin.host,
                EgressBlockReason::TlsNotDetected,
            );
            let _ = write_simple_response(&mut client, 403, "Forbidden").await;
            return Err(EgressProxyError::InvalidRequest(
                "plaintext HTTP rejected when tls.mode is Required".to_owned(),
            ));
        }

        // Resolve DNS on host and validate all returned IPs.
        let pinned_addrs = match self.resolve_pinned(&origin).await {
            Ok(addrs) => addrs,
            Err(err) => {
                let status = status_for_dns_or_ip_error(&err);
                let _ = write_simple_response(&mut client, status.0, status.1).await;
                return Err(err);
            }
        };

        // Connect fresh to the pinned validated SocketAddr (never reusing connections or
        // re-resolving DNS).
        let mut upstream = match connect_pinned(self.connector.as_ref(), &pinned_addrs).await {
            Ok(stream) => stream,
            Err(err) => {
                let _ = write_simple_response(&mut client, 502, "Bad Gateway").await;
                return Err(err);
            }
        };

        // Force `Connection: close` upstream and rewrite request-target to origin-form.
        let upstream_head = serialize_upstream_http_request(&req, &origin, &origin_form_path);
        upstream.write_all(&upstream_head).await?;

        let req_body_res = tokio::time::timeout(self.policy.http_body_timeout, async {
            match framing {
                BodyFraming::None => {}
                BodyFraming::ContentLength(len) => {
                    forward_fixed_body(&mut client, &leftover, &mut upstream, len).await?;
                }
                BodyFraming::Chunked => {
                    forward_chunked_body(&mut client, leftover, &mut upstream).await?;
                }
            }
            upstream.flush().await?;
            Ok::<(), EgressProxyError>(())
        })
        .await;

        match req_body_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                if matches!(err, EgressProxyError::InvalidRequest(_)) {
                    let _ = write_simple_response(&mut client, 400, "Bad Request").await;
                }
                return Err(err);
            }
            Err(_) => {
                let _ = write_simple_response(&mut client, 408, "Request Timeout").await;
                return Err(EgressProxyError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out forwarding HTTP request body",
                )));
            }
        }

        // Read upstream response head, force `Connection: close` downstream, and stream body.
        let Some((resp_head_bytes, resp_leftover)) = read_http_head(
            &mut upstream,
            self.policy.max_header_bytes,
            self.policy.header_read_timeout,
        )
        .await?
        else {
            let _ = write_simple_response(&mut client, 502, "Bad Gateway").await;
            return Err(EgressProxyError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "upstream closed before sending HTTP response headers",
            )));
        };

        let rewritten_resp_head = rewrite_downstream_http_response(&resp_head_bytes)?;
        client.write_all(&rewritten_resp_head).await?;
        let resp_body_res = tokio::time::timeout(self.policy.http_body_timeout, async {
            if !resp_leftover.is_empty() {
                client.write_all(&resp_leftover).await?;
            }
            let _ = tokio::io::copy(&mut upstream, &mut client).await;
            let _ = client.flush().await;
            Ok::<(), std::io::Error>(())
        })
        .await;
        let _ = client.shutdown().await;
        let _ = upstream.shutdown().await;

        match resp_body_res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(EgressProxyError::Io(err)),
            Err(_) => Err(EgressProxyError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out forwarding HTTP response body",
            ))),
        }
    }

    async fn resolve_pinned(
        &self,
        origin: &NormalizedOrigin,
    ) -> Result<Vec<SocketAddr>, EgressProxyError> {
        match resolve_and_pin(
            self.dns_resolver.as_ref(),
            &origin.host,
            origin.port,
            self.policy.allow_private_egress,
            &self.policy.host_management_ips,
        )
        .await
        {
            Ok(addrs) => Ok(addrs),
            Err(EgressProxyError::IpBlocked { host, ip, reason }) => {
                emit_egress_blocked(&self.policy.session, &host, reason.into());
                Err(EgressProxyError::IpBlocked { host, ip, reason })
            }
            Err(err) => {
                emit_egress_blocked(
                    &self.policy.session,
                    &origin.host,
                    EgressBlockReason::DnsResolutionFailed,
                );
                Err(err)
            }
        }
    }
}

/// Per-session Unix Domain Socket listener binding `vsock_uds_path` for guest forwarder traffic.
#[cfg(unix)]
pub struct UdsEgressListener {
    listener: UnixListener,
    socket_path: PathBuf,
    proxy: Arc<EgressProxy>,
    shutdown: CancellationToken,
    max_concurrent_connections: usize,
}

#[cfg(unix)]
impl UdsEgressListener {
    /// Binds a per-session Unix domain socket at `vsock_uds_path` with `0o600` permissions.
    ///
    /// # Security
    ///
    /// Callers MUST ensure the parent directory of `vsock_uds_path` already exists with
    /// `0o700` permissions and is owned exclusively by the Warpgate service user (never a
    /// world-writable directory such as `/tmp`). Because `UnixListener::bind` creates the
    /// socket before `set_permissions(0o600)` runs, a private `0o700` parent directory is
    /// required to prevent local peers from connecting during the bind-to-chmod window or
    /// racing the path with symlinks.
    pub fn bind(
        vsock_uds_path: impl AsRef<Path>,
        proxy: Arc<EgressProxy>,
    ) -> Result<Self, EgressProxyError> {
        let socket_path = vsock_uds_path.as_ref().to_path_buf();

        // Remove stale socket file if present (refusing to unlink non-socket files).
        if let Ok(meta) = std::fs::symlink_metadata(&socket_path) {
            if meta.file_type().is_socket() {
                std::fs::remove_file(&socket_path)?;
            } else {
                return Err(EgressProxyError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "refusing to overwrite non-socket path for egress proxy UDS listener",
                )));
            }
        }

        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

        Ok(Self {
            listener,
            socket_path,
            proxy,
            shutdown: CancellationToken::new(),
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        })
    }

    /// Configures the maximum number of concurrent connections accepted for this session.
    /// Values less than 1 are clamped to 1.
    #[must_use]
    pub fn with_max_concurrent_connections(mut self, max: usize) -> Self {
        self.max_concurrent_connections = max.max(1);
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Runs the accept loop until the shutdown token is cancelled, bounding concurrent
    /// connections and tearing down all active tunnels immediately upon shutdown.
    pub async fn serve(self) -> Result<(), EgressProxyError> {
        let socket_path = self.socket_path;
        let shutdown = self.shutdown;
        let proxy = self.proxy;
        let listener = self.listener;
        let semaphore = Arc::new(Semaphore::new(self.max_concurrent_connections));
        let tracker = TaskTracker::new();

        loop {
            let permit = tokio::select! {
                () = shutdown.cancelled() => {
                    break;
                }
                permit = Arc::clone(&semaphore).acquire_owned() => {
                    match permit {
                        Ok(permit) => permit,
                        Err(_) => break,
                    }
                }
            };

            let stream = tokio::select! {
                () = shutdown.cancelled() => {
                    drop(permit);
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => stream,
                        Err(err) => {
                            drop(permit);
                            tracing::warn!(error = %err, "RBI egress UDS listener accept error");
                            continue;
                        }
                    }
                }
            };

            let proxy = Arc::clone(&proxy);
            let task_shutdown = shutdown.clone();
            tracker.spawn(async move {
                let _permit = permit;
                tokio::select! {
                    () = task_shutdown.cancelled() => {
                        tracing::debug!("RBI egress proxy stream torn down on session shutdown");
                    }
                    res = proxy.handle_stream(stream) => {
                        if let Err(err) = res {
                            tracing::debug!(error = %err, "RBI egress proxy stream ended with error");
                        }
                    }
                }
            });
        }

        drop(listener);
        cleanup_socket_file(&socket_path);
        tracker.close();
        tracker.wait().await;
        Ok(())
    }

    /// Spawns the UDS listener accept loop on the Tokio runtime and returns a handle
    /// that stops the listener and cleans up the socket file on [`UdsEgressHandle::shutdown`]
    /// or drop.
    pub fn spawn(self) -> UdsEgressHandle {
        let socket_path = self.socket_path.clone();
        let shutdown = self.shutdown.clone();
        let task = tokio::spawn(async move {
            let _ = self.serve().await;
        });

        UdsEgressHandle {
            socket_path,
            shutdown,
            task: Some(task),
        }
    }
}

/// Handle to a running per-session [`UdsEgressListener`].
#[cfg(unix)]
pub struct UdsEgressHandle {
    socket_path: PathBuf,
    shutdown: CancellationToken,
    task: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl UdsEgressHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    /// Gracefully stops the listener task and removes the UDS socket file.
    pub async fn shutdown(mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        cleanup_socket_file(&self.socket_path);
    }
}

#[cfg(unix)]
impl Drop for UdsEgressHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
        cleanup_socket_file(&self.socket_path);
    }
}

#[cfg(unix)]
fn cleanup_socket_file(path: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_socket()
    {
        let _ = std::fs::remove_file(path);
    }
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

enum BodyFraming {
    None,
    ContentLength(u64),
    Chunked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeMode {
    None,
    WebSocket,
}

struct ParsedResponse {
    code: u16,
    reason: String,
    headers: Vec<(String, Vec<u8>)>,
}

impl ParsedResponse {
    fn has_websocket_upgrade(&self) -> bool {
        let mut saw_ws_upgrade = false;
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case("upgrade") {
                if let Ok(s) = std::str::from_utf8(value) {
                    if s.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
                    {
                        saw_ws_upgrade = true;
                    }
                }
            }
        }
        saw_ws_upgrade
    }
}

async fn connect_pinned(
    connector: &dyn UpstreamConnector,
    pinned_addrs: &[SocketAddr],
) -> Result<TcpStream, EgressProxyError> {
    let mut last_err = None;
    for &addr in pinned_addrs {
        match connector.connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(EgressProxyError::UpstreamConnect(last_err.unwrap_or_else(
        || std::io::Error::new(std::io::ErrorKind::NotConnected, "no upstream addresses"),
    )))
}

const fn status_for_dns_or_ip_error(err: &EgressProxyError) -> (u16, &'static str) {
    match err {
        EgressProxyError::IpBlocked { .. } => (403, "Forbidden"),
        _ => (502, "Bad Gateway"),
    }
}

async fn write_simple_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
) -> std::io::Result<()> {
    let resp = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    writer.write_all(resp.as_bytes()).await?;
    writer.flush().await?;
    let _ = writer.shutdown().await;
    Ok(())
}

/// Reads an HTTP/1.x header block terminated by `\r\n\r\n`, returning `(head, leftover)`.
/// Returns `Ok(None)` if the peer closed cleanly with 0 bytes.
async fn read_http_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<(BytesMut, BytesMut)>, EgressProxyError> {
    let mut buf = BytesMut::with_capacity(1024);
    let head = read_http_head_with_buf(reader, &mut buf, max_bytes, timeout).await?;
    Ok(head.map(|h| (h, buf)))
}

async fn read_http_head_with_buf<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<BytesMut>, EgressProxyError> {
    tokio::time::timeout(timeout, read_http_head_inner(reader, buf, max_bytes))
        .await
        .map_err(|_| {
            EgressProxyError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out reading HTTP headers",
            ))
        })?
}

async fn read_http_head_inner<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    max_bytes: usize,
) -> Result<Option<BytesMut>, EgressProxyError> {
    let mut tmp = [0u8; 4096];

    loop {
        if let Some(end_idx) = find_header_end(buf) {
            let head = buf.split_to(end_idx);
            return Ok(Some(head));
        }

        if buf.len() >= max_bytes {
            return Err(EgressProxyError::InvalidRequest(
                "HTTP header block exceeded maximum allowed size".to_owned(),
            ));
        }

        let remaining = max_bytes.saturating_sub(buf.len());
        let to_read = tmp.len().min(remaining);
        let slice = tmp
            .get_mut(..to_read)
            .ok_or_else(|| EgressProxyError::InvalidRequest("buffer slice error".to_owned()))?;
        let n = reader.read(slice).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(EgressProxyError::InvalidRequest(
                "connection closed before complete HTTP headers".to_owned(),
            ));
        }
        if let Some(bytes) = tmp.get(..n) {
            buf.extend_from_slice(bytes);
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn parse_http_request(head_bytes: &[u8]) -> Result<ParsedRequest, EgressProxyError> {
    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
    let mut req = httparse::Request::new(&mut raw_headers);

    match req.parse(head_bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => {
            return Err(EgressProxyError::InvalidRequest(
                "incomplete HTTP request headers".to_owned(),
            ));
        }
        Err(err) => {
            return Err(EgressProxyError::InvalidRequest(format!(
                "malformed HTTP request: {err}"
            )));
        }
    }

    let method = req
        .method
        .ok_or_else(|| EgressProxyError::InvalidRequest("missing HTTP method".to_owned()))?
        .to_owned();
    let target = req
        .path
        .ok_or_else(|| EgressProxyError::InvalidRequest("missing request target".to_owned()))?
        .to_owned();
    if method.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'\0')
        || target.bytes().any(|b| b == b'\r' || b == b'\n' || b == b'\0')
    {
        return Err(EgressProxyError::InvalidRequest(
            "control byte detected in request line".to_owned(),
        ));
    }

    let mut headers = Vec::with_capacity(req.headers.len());
    for h in req.headers {
        let value = std::str::from_utf8(h.value)
            .map_err(|_| EgressProxyError::InvalidRequest("non-UTF-8 header value".to_owned()))?
            .trim()
            .to_owned();
        if h.name
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
            || value
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
        {
            return Err(EgressProxyError::InvalidRequest(
                "CRLF or NUL injection detected in header".to_owned(),
            ));
        }
        headers.push((h.name.to_owned(), value));
    }

    Ok(ParsedRequest {
        method,
        target,
        headers,
    })
}

fn validate_connect_host_headers(
    headers: &[(String, String)],
    connect_origin: &NormalizedOrigin,
) -> Result<(), EgressProxyError> {
    let mut host_values = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str());

    let Some(first_host) = host_values.next() else {
        return Ok(());
    };
    if host_values.next().is_some() {
        return Err(EgressProxyError::InvalidRequest(
            "multiple Host headers in CONNECT request".to_owned(),
        ));
    }

    // Host header on CONNECT may omit `:443` when connecting to port 443, or include `:port`.
    let parsed_host = if first_host.contains(':')
        && (!first_host.starts_with('[') || first_host.contains("]:"))
    {
        NormalizedOrigin::from_connect_authority(first_host)?
    } else {
        NormalizedOrigin::parse_origin(&format!("https://{first_host}"))?
    };

    if parsed_host != *connect_origin {
        return Err(EgressProxyError::InvalidRequest(
            "CONNECT Host header does not match authority".to_owned(),
        ));
    }
    Ok(())
}

fn extract_http_origin_and_path(
    req: &ParsedRequest,
) -> Result<(NormalizedOrigin, String), (EgressProxyError, String, EgressBlockReason)> {
    let mut host_headers = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str());

    let first_host = host_headers.next();
    if host_headers.next().is_some() {
        return Err((
            EgressProxyError::InvalidRequest("multiple Host headers".to_owned()),
            first_host.unwrap_or("<invalid>").to_owned(),
            EgressBlockReason::InvalidRequest,
        ));
    }

    if req.target.starts_with('/') {
        let Some(host_val) = first_host else {
            return Err((
                EgressProxyError::InvalidRequest("missing Host header".to_owned()),
                "<missing>".to_owned(),
                EgressBlockReason::InvalidRequest,
            ));
        };
        let origin = NormalizedOrigin::from_http_host_header(host_val).map_err(|e| {
            (e, host_val.to_owned(), EgressBlockReason::InvalidRequest)
        })?;
        Ok((origin, req.target.clone()))
    } else if req.target.contains("://") {
        let url = Url::parse(&req.target).map_err(|e| {
            (
                EgressProxyError::InvalidRequest(format!("invalid request URL: {e}")),
                req.target.clone(),
                EgressBlockReason::InvalidRequest,
            )
        })?;

        let origin = NormalizedOrigin::from_url(&url, &req.target).map_err(|e| {
            (
                e,
                req.target.clone(),
                EgressBlockReason::OriginNotAllowed,
            )
        })?;

        // Plain HTTP proxy requests must use http:// (https:// requires CONNECT).
        if origin.scheme != OriginScheme::Http {
            return Err((
                EgressProxyError::OriginNotAllowed(origin.to_string()),
                origin.host,
                EgressBlockReason::OriginNotAllowed,
            ));
        }

        // Verify Host header (if present) matches the absolute-form URL origin.
        if let Some(host_val) = first_host {
            let host_origin = NormalizedOrigin::from_http_host_header(host_val).map_err(|e| {
                (e, origin.host.clone(), EgressBlockReason::InvalidRequest)
            })?;
            if host_origin != origin {
                return Err((
                    EgressProxyError::InvalidRequest(
                        "Host header does not match request URL origin".to_owned(),
                    ),
                    origin.host,
                    EgressBlockReason::InvalidRequest,
                ));
            }
        }

        let mut origin_form = url.path().to_owned();
        if origin_form.is_empty() {
            origin_form.push('/');
        }
        if let Some(query) = url.query() {
            origin_form.push('?');
            origin_form.push_str(query);
        }

        Ok((origin, origin_form))
    } else {
        Err((
            EgressProxyError::InvalidRequest("unsupported HTTP request target form".to_owned()),
            first_host.unwrap_or(&req.target).to_owned(),
            EgressBlockReason::InvalidRequest,
        ))
    }
}

fn validate_terminated_https_request(
    req: &ParsedRequest,
    target_origin: &NormalizedOrigin,
) -> Result<String, (EgressProxyError, String, u16, EgressBlockReason)> {
    let mut host_headers = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str());

    let Some(first_host) = host_headers.next() else {
        return Err((
            EgressProxyError::InvalidRequest("missing Host header".to_owned()),
            "<missing>".to_owned(),
            400,
            EgressBlockReason::InvalidRequest,
        ));
    };
    if host_headers.next().is_some() {
        return Err((
            EgressProxyError::InvalidRequest("multiple Host headers".to_owned()),
            first_host.to_owned(),
            400,
            EgressBlockReason::InvalidRequest,
        ));
    }

    let host_origin = NormalizedOrigin::from_https_host_header(first_host).map_err(|e| {
        (
            e,
            first_host.to_owned(),
            400,
            EgressBlockReason::InvalidRequest,
        )
    })?;
    if host_origin != *target_origin {
        return Err((
            EgressProxyError::OriginNotAllowed(host_origin.to_string()),
            host_origin.host,
            403,
            EgressBlockReason::OriginNotAllowed,
        ));
    }

    if req.target.starts_with('/') {
        if req
            .target
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
        {
            return Err((
                EgressProxyError::InvalidRequest("invalid byte in request target".to_owned()),
                target_origin.host.clone(),
                400,
                EgressBlockReason::InvalidRequest,
            ));
        }
        Ok(req.target.clone())
    } else if req.target.contains("://") {
        let url = Url::parse(&req.target).map_err(|e| {
            (
                EgressProxyError::InvalidRequest(format!("invalid absolute request URI: {e}")),
                target_origin.host.clone(),
                400,
                EgressBlockReason::InvalidRequest,
            )
        })?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err((
                EgressProxyError::InvalidRequest(
                    "absolute request URI must not contain userinfo".to_owned(),
                ),
                target_origin.host.clone(),
                400,
                EgressBlockReason::InvalidRequest,
            ));
        }
        let parsed_origin = NormalizedOrigin::from_url(&url, &req.target).map_err(|e| {
            (
                e,
                target_origin.host.clone(),
                403,
                EgressBlockReason::OriginNotAllowed,
            )
        })?;
        if parsed_origin != *target_origin {
            return Err((
                EgressProxyError::OriginNotAllowed(parsed_origin.to_string()),
                parsed_origin.host,
                403,
                EgressBlockReason::OriginNotAllowed,
            ));
        }
        let mut origin_form = url.path().to_owned();
        if origin_form.is_empty() {
            origin_form.push('/');
        }
        if let Some(query) = url.query() {
            origin_form.push('?');
            origin_form.push_str(query);
        }
        Ok(origin_form)
    } else {
        Err((
            EgressProxyError::InvalidRequest("unsupported HTTPS request target form".to_owned()),
            target_origin.host.clone(),
            400,
            EgressBlockReason::InvalidRequest,
        ))
    }
}

fn classify_upgrade_request(
    req: &ParsedRequest,
    framing: &BodyFraming,
) -> Result<UpgradeMode, EgressProxyError> {
    let upgrade_values: Vec<&str> = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("upgrade"))
        .map(|(_, v)| v.as_str())
        .collect();

    if upgrade_values.is_empty() {
        return Ok(UpgradeMode::None);
    }

    if req.method != "GET" {
        return Err(EgressProxyError::InvalidRequest(
            "Upgrade is only permitted on GET WebSocket handshakes".to_owned(),
        ));
    }
    if !matches!(framing, BodyFraming::None) {
        return Err(EgressProxyError::InvalidRequest(
            "WebSocket Upgrade request must not carry a request body".to_owned(),
        ));
    }

    let mut saw_token = false;
    for raw in upgrade_values {
        for tok in raw.split(',') {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                continue;
            }
            saw_token = true;
            if !trimmed.eq_ignore_ascii_case("websocket") {
                return Err(EgressProxyError::InvalidRequest(format!(
                    "unsupported Upgrade protocol '{trimmed}'"
                )));
            }
        }
    }
    if !saw_token {
        return Err(EgressProxyError::InvalidRequest(
            "empty Upgrade header".to_owned(),
        ));
    }

    let has_connection_upgrade = req.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("connection")
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
    });
    if !has_connection_upgrade {
        return Err(EgressProxyError::InvalidRequest(
            "WebSocket Upgrade missing Connection: upgrade token".to_owned(),
        ));
    }

    let has_ws_key = req
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("sec-websocket-key") && !v.is_empty());
    let has_ws_version = req
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("sec-websocket-version") && !v.is_empty());
    if !has_ws_key || !has_ws_version {
        return Err(EgressProxyError::InvalidRequest(
            "WebSocket Upgrade missing Sec-WebSocket-Key or Sec-WebSocket-Version".to_owned(),
        ));
    }

    Ok(UpgradeMode::WebSocket)
}

fn serialize_terminated_https_request(
    req: &ParsedRequest,
    target_origin: &NormalizedOrigin,
    origin_form_path: &str,
    injected_headers: &[(http::HeaderName, zeroize::Zeroizing<String>)],
    upgrade_mode: UpgradeMode,
) -> Vec<u8> {
    let nominated = collect_connection_nominated_headers(&req.headers);
    let injected_names: HashSet<&str> = injected_headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(req.method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(origin_form_path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");

    out.extend_from_slice(b"Host: ");
    out.extend_from_slice(target_origin.host_header_value().as_bytes());
    out.extend_from_slice(b"\r\n");

    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host" || lower == "expect" || injected_names.contains(lower.as_str()) {
            continue;
        }
        let keep_ws_header =
            upgrade_mode == UpgradeMode::WebSocket && lower.starts_with("sec-websocket-");
        if !keep_ws_header && is_hop_by_hop_header(name, &nominated) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    // Append Warpgate-managed credentials AFTER stripping hop-by-hop, Connection-nominated,
    // and colliding guest headers so a guest cannot suppress or shadow injected credentials.
    for (name, value) in injected_headers {
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    match upgrade_mode {
        UpgradeMode::WebSocket => {
            out.extend_from_slice(b"Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");
        }
        UpgradeMode::None => {
            out.extend_from_slice(b"Connection: close\r\n\r\n");
        }
    }
    out
}

fn determine_request_framing(headers: &[(String, String)]) -> Result<BodyFraming, EgressProxyError> {
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;

    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(EgressProxyError::InvalidRequest(
                    "invalid Content-Length header".to_owned(),
                ));
            }
            let parsed: u64 = value.parse().map_err(|_| {
                EgressProxyError::InvalidRequest("invalid Content-Length header".to_owned())
            })?;
            if content_length.is_some() {
                return Err(EgressProxyError::InvalidRequest(
                    "duplicate Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") || is_chunked {
                return Err(EgressProxyError::InvalidRequest(
                    "unsupported Transfer-Encoding header".to_owned(),
                ));
            }
            is_chunked = true;
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(EgressProxyError::InvalidRequest(
            "conflicting Transfer-Encoding and Content-Length headers".to_owned(),
        ));
    }

    if is_chunked {
        Ok(BodyFraming::Chunked)
    } else if let Some(len) = content_length {
        if len == 0 {
            Ok(BodyFraming::None)
        } else {
            Ok(BodyFraming::ContentLength(len))
        }
    } else {
        Ok(BodyFraming::None)
    }
}

fn collect_connection_nominated_headers(headers: &[(String, String)]) -> HashSet<String> {
    let mut nominated = HashSet::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let lower = token.trim().to_ascii_lowercase();
                if !lower.is_empty()
                    && lower != "content-length"
                    && lower != "transfer-encoding"
                    && lower != "host"
                {
                    nominated.insert(lower);
                }
            }
        }
    }
    nominated
}

fn is_hop_by_hop_header(name: &str, nominated: &HashSet<String>) -> bool {
    // Never strip framing headers even if nominated via `Connection`.
    if name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
    {
        return false;
    }
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailers")
        || name.eq_ignore_ascii_case("upgrade")
        || nominated.contains(&name.to_ascii_lowercase())
}

fn serialize_upstream_http_request(
    req: &ParsedRequest,
    origin: &NormalizedOrigin,
    origin_form_path: &str,
) -> Vec<u8> {
    let nominated = collect_connection_nominated_headers(&req.headers);
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(req.method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(origin_form_path.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");

    out.extend_from_slice(b"Host: ");
    out.extend_from_slice(origin.host_header_value().as_bytes());
    out.extend_from_slice(b"\r\n");

    for (name, value) in &req.headers {
        if name.eq_ignore_ascii_case("host") || is_hop_by_hop_header(name, &nominated) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    // Always force `Connection: close` upstream so keep-alive cannot be reused/smuggled.
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

fn parse_upstream_http_response(resp_head_bytes: &[u8]) -> Result<ParsedResponse, EgressProxyError> {
    let mut raw_headers = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
    let mut resp = httparse::Response::new(&mut raw_headers);

    match resp.parse(resp_head_bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) | Err(_) => {
            return Err(EgressProxyError::InvalidRequest(
                "malformed upstream HTTP response headers".to_owned(),
            ));
        }
    }

    let code = resp.code.ok_or_else(|| {
        EgressProxyError::InvalidRequest("missing upstream HTTP status code".to_owned())
    })?;
    let reason = resp.reason.unwrap_or("");
    if reason
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
    {
        return Err(EgressProxyError::InvalidRequest(
            "control byte in upstream HTTP status reason".to_owned(),
        ));
    }

    let mut headers = Vec::with_capacity(resp.headers.len());
    for h in resp.headers {
        if h.name
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
            || h.value
                .iter()
                .any(|&b| b == b'\r' || b == b'\n' || b == b'\0')
        {
            return Err(EgressProxyError::InvalidRequest(
                "CRLF or NUL detected in upstream response header".to_owned(),
            ));
        }
        // Trim leading/trailing HTTP OWS (SP/HTAB) without rejecting legacy Latin-1 bytes.
        let trimmed = trim_http_ows(h.value);
        headers.push((h.name.to_owned(), trimmed.to_vec()));
    }

    Ok(ParsedResponse {
        code,
        reason: reason.to_owned(),
        headers,
    })
}

fn trim_http_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map_or(start, |idx| idx + 1);
    bytes.get(start..end).unwrap_or_default()
}

fn collect_connection_nominated_headers_bytes(headers: &[(String, Vec<u8>)]) -> HashSet<String> {
    let mut nominated = HashSet::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            if let Ok(s) = std::str::from_utf8(value) {
                for token in s.split(',') {
                    let lower = token.trim().to_ascii_lowercase();
                    if !lower.is_empty()
                        && lower != "content-length"
                        && lower != "transfer-encoding"
                        && lower != "host"
                    {
                        nominated.insert(lower);
                    }
                }
            }
        }
    }
    nominated
}

fn serialize_downstream_http_response(resp: &ParsedResponse) -> Vec<u8> {
    let nominated = collect_connection_nominated_headers_bytes(&resp.headers);
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", resp.code, resp.reason).as_bytes());

    for (name, value) in &resp.headers {
        if is_hop_by_hop_header(name, &nominated) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }

    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

fn rewrite_downstream_http_response(resp_head_bytes: &[u8]) -> Result<Vec<u8>, EgressProxyError> {
    let parsed = parse_upstream_http_response(resp_head_bytes)?;
    Ok(serialize_downstream_http_response(&parsed))
}

async fn forward_fixed_body<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    leftover: &[u8],
    writer: &mut W,
    total_len: u64,
) -> Result<(), EgressProxyError> {
    let from_leftover = usize::try_from(total_len).map_or(leftover.len(), |n| n.min(leftover.len()));
    if let Some(prefix) = leftover.get(..from_leftover)
        && !prefix.is_empty()
    {
        writer.write_all(prefix).await?;
    }

    let remaining = total_len.saturating_sub(from_leftover as u64);
    if remaining > 0 {
        let mut limited = reader.take(remaining);
        let copied = tokio::io::copy(&mut limited, writer).await?;
        if copied < remaining {
            return Err(EgressProxyError::InvalidRequest(
                "truncated HTTP request body".to_owned(),
            ));
        }
    }
    Ok(())
}

async fn forward_chunked_body<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    buf: BytesMut,
    writer: &mut W,
) -> Result<(), EgressProxyError> {
    forward_chunked_body_with_trailer_policy(reader, buf, writer, false).await
}

async fn forward_chunked_body_with_trailer_policy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    mut buf: BytesMut,
    writer: &mut W,
    drop_trailers: bool,
) -> Result<(), EgressProxyError> {
    loop {
        let line = read_crlf_line(reader, &mut buf, MAX_CHUNK_LINE_BYTES).await?;

        let line_str = std::str::from_utf8(&line)
            .map_err(|_| EgressProxyError::InvalidRequest("non-UTF-8 chunk size line".to_owned()))?;
        let trimmed = line_str.strip_suffix("\r\n").ok_or_else(|| {
            EgressProxyError::InvalidRequest("chunk size line missing CRLF".to_owned())
        })?;
        if trimmed.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(EgressProxyError::InvalidRequest(
                "bare CR or LF inside chunk size or extension line".to_owned(),
            ));
        }
        let hex_size = trimmed
            .split(';')
            .next()
            .unwrap_or_default()
            .trim_end_matches([' ', '\t']);
        if hex_size.is_empty() || !hex_size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EgressProxyError::InvalidRequest(
                "invalid hex chunk size".to_owned(),
            ));
        }
        let chunk_size = usize::from_str_radix(hex_size, 16).map_err(|_| {
            EgressProxyError::InvalidRequest("invalid hex chunk size".to_owned())
        })?;

        // Canonically re-serialize the validated chunk size (dropping any chunk extensions) so
        // downstream chunk-extension quirks can never desynchronize upstream parsers.
        let canonical_line = format!("{chunk_size:x}\r\n");
        writer.write_all(canonical_line.as_bytes()).await?;

        if chunk_size == 0 {
            // Validate optional trailer headers until empty CRLF line; when `drop_trailers` is
            // true (authenticated HTTPS tunnel), discard trailer lines so a compromised guest
            // cannot override Warpgate-injected headers via HTTP trailers.
            loop {
                let trailer = read_crlf_line(reader, &mut buf, MAX_CHUNK_LINE_BYTES).await?;
                let trailer_body = trailer.strip_suffix(b"\r\n").ok_or_else(|| {
                    EgressProxyError::InvalidRequest("chunk trailer line missing CRLF".to_owned())
                })?;
                if trailer_body.iter().any(|&b| b == b'\r' || b == b'\n') {
                    return Err(EgressProxyError::InvalidRequest(
                        "bare CR or LF inside chunk trailer line".to_owned(),
                    ));
                }
                if trailer.as_ref() == b"\r\n" {
                    writer.write_all(b"\r\n").await?;
                    return Ok(());
                }
                if !drop_trailers {
                    writer.write_all(&trailer).await?;
                }
            }
        }

        // Forward chunk_size payload bytes, then verify and forward the trailing CRLF.
        forward_buffered_exact(reader, &mut buf, writer, chunk_size).await?;
        let mut crlf = [0u8; 2];
        read_buffered_exact(reader, &mut buf, &mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(EgressProxyError::InvalidRequest(
                "missing CRLF after chunk payload".to_owned(),
            ));
        }
        writer.write_all(&crlf).await?;
    }
}

async fn read_buffered_exact<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    dest: &mut [u8],
) -> Result<(), EgressProxyError> {
    let mut filled = if buf.is_empty() {
        0
    } else {
        let take = buf.len().min(dest.len());
        let chunk = buf.split_to(take);
        if let Some(slot) = dest.get_mut(..take) {
            slot.copy_from_slice(&chunk);
        }
        take
    };

    while filled < dest.len() {
        let Some(slot) = dest.get_mut(filled..) else {
            return Err(EgressProxyError::InvalidRequest(
                "chunk delimiter slice error".to_owned(),
            ));
        };
        let n = reader.read(slot).await?;
        if n == 0 {
            return Err(EgressProxyError::InvalidRequest(
                "unexpected EOF waiting for chunk CRLF".to_owned(),
            ));
        }
        filled = filled.saturating_add(n);
    }

    Ok(())
}

async fn read_crlf_line<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    max_len: usize,
) -> Result<BytesMut, EgressProxyError> {
    let mut tmp = [0u8; 512];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            return Ok(buf.split_to(pos + 2));
        }
        if buf.len() >= max_len {
            return Err(EgressProxyError::InvalidRequest(
                "chunk header line too long".to_owned(),
            ));
        }
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            return Err(EgressProxyError::InvalidRequest(
                "unexpected EOF in chunked body".to_owned(),
            ));
        }
        if let Some(slice) = tmp.get(..n) {
            buf.extend_from_slice(slice);
        }
    }
}

async fn forward_buffered_exact<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    writer: &mut W,
    mut remaining: usize,
) -> Result<(), EgressProxyError> {
    if !buf.is_empty() {
        let take = buf.len().min(remaining);
        let chunk = buf.split_to(take);
        writer.write_all(&chunk).await?;
        remaining = remaining.saturating_sub(take);
    }

    let mut tmp = [0u8; 8192];
    while remaining > 0 {
        let to_read = tmp.len().min(remaining);
        let slice = tmp
            .get_mut(..to_read)
            .ok_or_else(|| EgressProxyError::InvalidRequest("chunk read slice error".to_owned()))?;
        let n = reader.read(slice).await?;
        if n == 0 {
            return Err(EgressProxyError::InvalidRequest(
                "unexpected EOF in chunk payload".to_owned(),
            ));
        }
        if let Some(bytes) = tmp.get(..n) {
            writer.write_all(bytes).await?;
        }
        remaining = remaining.saturating_sub(n);
    }
    Ok(())
}
