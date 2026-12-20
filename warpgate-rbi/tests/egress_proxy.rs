use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use uuid::Uuid;
use warpgate_common::{TargetId, TargetRemoteBrowserOptions, TargetSessionId, Tls, UserId};
#[cfg(unix)]
use warpgate_rbi::UdsEgressListener;
use warpgate_rbi::{
    DnsResolver, EgressBlockReason, EgressPolicy, EgressProxy, EgressProxyError, IpBlockReason,
    NormalizedOrigin, OriginAllowlist, OriginScheme, SessionMetadata, TlsPeekError,
    UpstreamConnector, check_ip, parse_client_hello_sni, peek_client_hello, resolve_and_pin,
    sanitize_destination_host, validate_all_ips,
};
use warpgate_tls::TlsCryptoLevel;

// ---------------------------------------------------------------------------
// Test harness utilities
// ---------------------------------------------------------------------------

fn test_session() -> SessionMetadata {
    SessionMetadata {
        session_id: TargetSessionId(Uuid::new_v4()),
        user_id: UserId(Uuid::new_v4()),
        target_id: TargetId(Uuid::new_v4()),
        target_name: "rbi-test-target".to_owned(),
    }
}

type DnsAnswerSequence = VecDeque<Result<Vec<IpAddr>, String>>;

/// Deterministic mock DNS resolver supporting static mappings and sequenced responses
/// (for testing DNS rebinding).
struct MockDnsResolver {
    sequences: Mutex<HashMap<String, DnsAnswerSequence>>,
    lookups: Mutex<Vec<String>>,
}

impl MockDnsResolver {
    fn new() -> Self {
        Self {
            sequences: Mutex::new(HashMap::new()),
            lookups: Mutex::new(Vec::new()),
        }
    }

    fn add_host(&self, host: &str, ips: Vec<IpAddr>) {
        self.sequences
            .lock()
            .unwrap()
            .entry(host.to_ascii_lowercase())
            .or_default()
            .push_back(Ok(ips));
    }

    fn add_sequence(&self, host: &str, seq: Vec<Vec<IpAddr>>) {
        let mut map = self.sequences.lock().unwrap();
        let queue = map.entry(host.to_ascii_lowercase()).or_default();
        for ips in seq {
            queue.push_back(Ok(ips));
        }
    }

    fn lookup_count(&self) -> usize {
        self.lookups.lock().unwrap().len()
    }
}

#[async_trait]
impl DnsResolver for MockDnsResolver {
    async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressProxyError> {
        let key = host.to_ascii_lowercase();
        self.lookups.lock().unwrap().push(key.clone());

        let mut map = self.sequences.lock().unwrap();
        let Some(queue) = map.get_mut(&key) else {
            return Err(EgressProxyError::DnsResolutionFailed {
                host: host.to_owned(),
                message: "no mock record".to_owned(),
            });
        };

        // Pop if more than one response remains, otherwise repeat the last response.
        let next = if queue.len() > 1 {
            queue.pop_front().unwrap()
        } else {
            queue.front().cloned().unwrap()
        };

        next.map_err(|message| EgressProxyError::DnsResolutionFailed {
            host: host.to_owned(),
            message,
        })
    }
}

/// Upstream connector that records the exact pinned `SocketAddr` requested by the proxy
/// and redirects the TCP dial to a local mock server listener.
///
/// This keeps `127.0.0.0/8` 100% unconditionally forbidden in production IP filtering while
/// enabling full end-to-end integration tests without internet access.
struct RedirectConnector {
    routes: Mutex<HashMap<SocketAddr, SocketAddr>>,
    connect_calls: Mutex<Vec<SocketAddr>>,
}

impl RedirectConnector {
    fn new() -> Self {
        Self {
            routes: Mutex::new(HashMap::new()),
            connect_calls: Mutex::new(Vec::new()),
        }
    }

    fn map_addr(&self, pinned_public_addr: SocketAddr, local_server_addr: SocketAddr) {
        self.routes
            .lock()
            .unwrap()
            .insert(pinned_public_addr, local_server_addr);
    }

    fn connect_calls(&self) -> Vec<SocketAddr> {
        self.connect_calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl UpstreamConnector for RedirectConnector {
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream> {
        self.connect_calls.lock().unwrap().push(addr);
        let target = *self.routes.lock().unwrap().get(&addr).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                format!("no test route mapped for {addr}"),
            )
        })?;
        TcpStream::connect(target).await
    }
}

/// Generates a CA + leaf certificate signed by that CA for `host`.
struct TestCertBundle {
    ca_der: CertificateDer<'static>,
    leaf_der: CertificateDer<'static>,
    leaf_key_der: Vec<u8>,
}

impl TestCertBundle {
    fn generate(ca_cn: &str, host: &str) -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, ca_cn);
        ca_params.distinguished_name = ca_dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().clone().into_owned();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::new(vec![host.to_owned()]).unwrap();
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, host);
        leaf_params.distinguished_name = leaf_dn;
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        Self {
            ca_der,
            leaf_der: leaf_cert.der().clone().into_owned(),
            leaf_key_der: leaf_key.serialize_der(),
        }
    }

    fn server_config(&self) -> Arc<ServerConfig> {
        let provider = TlsCryptoLevel::Normal.crypto_provider();
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(TlsCryptoLevel::Normal.protocol_versions())
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![self.leaf_der.clone(), self.ca_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_der.clone())),
            )
            .unwrap();
        Arc::new(cfg)
    }

    fn client_config_trusting_ca(ca_der: CertificateDer<'static>) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let provider = TlsCryptoLevel::Normal.crypto_provider();
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(TlsCryptoLevel::Normal.protocol_versions())
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(cfg)
    }
}

/// Constructs a raw TLS 1.2/1.3 ClientHello record, optionally without an SNI extension.
fn build_raw_client_hello_record(sni: Option<&str>) -> Vec<u8> {
    let mut body = Vec::new();
    // legacy_version TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random
    body.extend_from_slice(&[0x42; 32]);
    // session_id length = 0
    body.push(0x00);
    // cipher_suites: 1 suite (TLS_AES_128_GCM_SHA256 = 0x1301)
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    // compression_methods: 1 method (null = 0x00)
    body.extend_from_slice(&[0x01, 0x00]);

    if let Some(host) = sni {
        let host_bytes = host.as_bytes();
        let entry_len = 1 + 2 + host_bytes.len();
        let sni_ext_len = 2 + entry_len;
        let total_ext_len = 2 + 2 + sni_ext_len;

        body.extend_from_slice(&(total_ext_len as u16).to_be_bytes());
        // Extension type: server_name (0x0000)
        body.extend_from_slice(&0x0000u16.to_be_bytes());
        body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        // ServerNameList length
        body.extend_from_slice(&(entry_len as u16).to_be_bytes());
        // NameType: host_name (0x00)
        body.push(0x00);
        body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(host_bytes);
    }

    // Handshake message header
    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01); // client_hello
    let body_len = body.len();
    handshake.push(((body_len >> 16) & 0xff) as u8);
    handshake.push(((body_len >> 8) & 0xff) as u8);
    handshake.push((body_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    // TLS record header
    let mut record = Vec::with_capacity(5 + handshake.len());
    record.push(0x16); // Handshake
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Spawns a local mock HTTP server that records the raw request received and replies with
/// `200 OK` (deliberately including `Connection: keep-alive` so tests can prove the proxy
/// rewrites it to `Connection: close`).
async fn spawn_mock_http_server(
    response_body: &'static str,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_requests = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_requests);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    (addr, seen_requests)
}

/// Spawns a local mock HTTPS server using `server_config`, answering a single HTTP request per
/// TLS connection with `response_body`.
async fn spawn_mock_https_server(
    server_config: Arc<ServerConfig>,
    response_body: &'static str,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config);

    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = [0u8; 2048];
                let _ = tls.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    addr
}

/// Captures structured fields of every `tracing` event emitted with `target == "audit"`.
#[derive(Default, Clone)]
struct CapturedAuditEvents {
    events: Arc<Mutex<Vec<HashMap<String, String>>>>,
}

struct AuditCaptureLayer {
    events: Arc<Mutex<Vec<HashMap<String, String>>>>,
}

struct FieldCollector(HashMap<String, String>);

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }
}

impl<S: tracing::Subscriber> Layer<S> for AuditCaptureLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() != "audit" {
            return;
        }
        let mut collector = FieldCollector(HashMap::new());
        event.record(&mut collector);
        self.events.lock().unwrap().push(collector.0);
    }
}

// ---------------------------------------------------------------------------
// 1. Origin allowlist & port normalization tests
// ---------------------------------------------------------------------------

#[test]
fn origin_normalization_and_allowlist_matching() {
    let mut allowlist = OriginAllowlist::from_strings([
        "https://APP.Example.COM",
        "http://legacy.example.com:80/",
        "https://custom.example.com:8443",
        "https://[2001:db8::1]",
    ])
    .unwrap();

    // Default ports 80 and 443 normalize identically.
    assert!(
        allowlist
            .is_allowed(&NormalizedOrigin::parse_origin("https://app.example.com:443").unwrap())
    );
    assert!(
        allowlist.is_allowed(&NormalizedOrigin::parse_origin("https://app.example.com").unwrap())
    );
    assert!(
        allowlist
            .is_allowed(&NormalizedOrigin::from_connect_authority("APP.EXAMPLE.COM:443").unwrap())
    );
    assert!(
        allowlist.is_allowed(&NormalizedOrigin::parse_origin("http://legacy.example.com").unwrap())
    );
    assert!(
        allowlist
            .is_allowed(&NormalizedOrigin::from_http_host_header("legacy.example.com:80").unwrap())
    );
    assert!(
        allowlist.is_allowed(
            &NormalizedOrigin::from_connect_authority("custom.example.com:8443").unwrap()
        )
    );
    assert!(
        allowlist
            .is_allowed(&NormalizedOrigin::from_connect_authority("[2001:db8::1]:443").unwrap())
    );

    // Non-matching scheme, port, or host are denied.
    assert!(
        !allowlist
            .is_allowed(&NormalizedOrigin::parse_origin("http://app.example.com:443").unwrap())
    );
    assert!(
        !allowlist
            .is_allowed(&NormalizedOrigin::parse_origin("https://app.example.com:8443").unwrap())
    );
    assert!(
        !allowlist
            .is_allowed(&NormalizedOrigin::parse_origin("https://sub.app.example.com").unwrap())
    );
    assert!(
        !allowlist.is_allowed(&NormalizedOrigin::parse_origin("https://evil.example.com").unwrap())
    );

    // Credentials, queries, and non-root paths are rejected by strict parse_origin.
    assert!(NormalizedOrigin::parse_origin("https://user:pass@app.example.com").is_err());
    assert!(NormalizedOrigin::parse_origin("https://app.example.com/path").is_err());
    assert!(NormalizedOrigin::parse_origin("https://app.example.com?q=1").is_err());
    assert!(NormalizedOrigin::parse_origin("ftp://app.example.com").is_err());

    // parse_from_url extracts normalized origin from full URLs.
    let target =
        NormalizedOrigin::parse_from_url("https://user:pw@app.example.com/start?tab=1#top")
            .unwrap();
    assert_eq!(target.scheme, OriginScheme::Https);
    assert_eq!(target.host, "app.example.com");
    assert_eq!(target.port, 443);

    allowlist.insert(target);
    assert_eq!(allowlist.len(), 4);
}

#[tokio::test]
async fn http_proxy_enforces_allowlist_and_forces_connection_close() {
    let (mock_addr, seen_requests) = spawn_mock_http_server("hello-allowed").await;

    let dns = Arc::new(MockDnsResolver::new());
    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    dns.add_host("allowed.example.com", vec![public_ip]);
    dns.add_host("denied.example.com", vec![public_ip]);

    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(public_ip, 80), mock_addr);

    let options = TargetRemoteBrowserOptions {
        url: "http://allowed.example.com/index.html".to_owned(),
        allowed_origins: vec![],
        allow_private_egress: false,
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, test_session()).unwrap();
    let proxy = Arc::new(
        EgressProxy::with_resolver_and_connector(policy, dns.clone(), connector.clone()).unwrap(),
    );

    // 1. Allowed plain HTTP request with keep-alive headers -> allowed, Connection: close forced
    // on both upstream request and downstream response.
    let (mut client, server_side) = tokio::io::duplex(8192);
    let proxy_clone = Arc::clone(&proxy);
    let task = tokio::spawn(async move { proxy_clone.handle_stream(server_side).await });

    client
        .write_all(
            b"GET http://allowed.example.com:80/hello?x=1 HTTP/1.1\r\n\
              Host: allowed.example.com\r\n\
              Connection: keep-alive\r\n\
              Proxy-Connection: keep-alive\r\n\
              X-Test: ok\r\n\r\n",
        )
        .await
        .unwrap();

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    task.await.unwrap().unwrap();

    let resp_str = String::from_utf8(resp).unwrap();
    assert!(
        resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
        "resp: {resp_str}"
    );
    assert!(
        resp_str
            .to_ascii_lowercase()
            .contains("connection: close\r\n")
    );
    assert!(
        !resp_str
            .to_ascii_lowercase()
            .contains("connection: keep-alive")
    );
    assert!(resp_str.ends_with("hello-allowed"));

    // Verify upstream received origin-form path and Connection: close (not keep-alive).
    let upstream_reqs = seen_requests.lock().unwrap().clone();
    assert_eq!(upstream_reqs.len(), 1);
    assert!(upstream_reqs[0].starts_with("GET /hello?x=1 HTTP/1.1\r\n"));
    assert!(
        upstream_reqs[0]
            .to_ascii_lowercase()
            .contains("connection: close\r\n")
    );
    assert!(!upstream_reqs[0].to_ascii_lowercase().contains("keep-alive"));
    assert!(
        !upstream_reqs[0]
            .to_ascii_lowercase()
            .contains("proxy-connection")
    );
    assert_eq!(
        connector.connect_calls(),
        vec![SocketAddr::new(public_ip, 80)]
    );

    // 2. Denied plain HTTP request -> 403 Forbidden BEFORE DNS or upstream connect.
    let lookups_before = dns.lookup_count();
    let connects_before = connector.connect_calls().len();

    let (mut client2, server_side2) = tokio::io::duplex(4096);
    let proxy_clone = Arc::clone(&proxy);
    let task2 = tokio::spawn(async move { proxy_clone.handle_stream(server_side2).await });

    client2
        .write_all(
            b"GET http://denied.example.com/secret HTTP/1.1\r\n\
              Host: denied.example.com\r\n\r\n",
        )
        .await
        .unwrap();

    let mut resp2 = Vec::new();
    client2.read_to_end(&mut resp2).await.unwrap();
    assert!(matches!(
        task2.await.unwrap(),
        Err(EgressProxyError::OriginNotAllowed(_))
    ));
    let resp2_str = String::from_utf8(resp2).unwrap();
    assert!(resp2_str.starts_with("HTTP/1.1 403 Forbidden\r\n"));
    assert_eq!(
        dns.lookup_count(),
        lookups_before,
        "denied origin must not trigger DNS"
    );
    assert_eq!(
        connector.connect_calls().len(),
        connects_before,
        "denied origin must not connect"
    );

    // 3. Denied CONNECT request -> 403 Forbidden BEFORE DNS or upstream connect.
    let (mut client3, server_side3) = tokio::io::duplex(4096);
    let proxy_clone = Arc::clone(&proxy);
    let task3 = tokio::spawn(async move { proxy_clone.handle_stream(server_side3).await });

    client3
        .write_all(
            b"CONNECT denied.example.com:443 HTTP/1.1\r\nHost: denied.example.com:443\r\n\r\n",
        )
        .await
        .unwrap();

    let mut resp3 = Vec::new();
    client3.read_to_end(&mut resp3).await.unwrap();
    assert!(matches!(
        task3.await.unwrap(),
        Err(EgressProxyError::OriginNotAllowed(_))
    ));
    assert!(
        String::from_utf8(resp3)
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden\r\n")
    );
    assert_eq!(dns.lookup_count(), lookups_before);
    assert_eq!(connector.connect_calls().len(), connects_before);

    // 4. Host header mismatch against absolute-form URL -> 400 Bad Request (smuggling defense).
    let (mut client4, server_side4) = tokio::io::duplex(4096);
    let proxy_clone = Arc::clone(&proxy);
    let task4 = tokio::spawn(async move { proxy_clone.handle_stream(server_side4).await });

    client4
        .write_all(
            b"GET http://allowed.example.com/ok HTTP/1.1\r\n\
              Host: denied.example.com\r\n\r\n",
        )
        .await
        .unwrap();

    let mut resp4 = Vec::new();
    client4.read_to_end(&mut resp4).await.unwrap();
    assert!(matches!(
        task4.await.unwrap(),
        Err(EgressProxyError::InvalidRequest(_))
    ));
    assert!(
        String::from_utf8(resp4)
            .unwrap()
            .starts_with("HTTP/1.1 400 Bad Request\r\n")
    );
}

// ---------------------------------------------------------------------------
// 2. IP filtering tests (IPv4-mapped IPv6, NAT64, loopback, metadata, private)
// ---------------------------------------------------------------------------

#[test]
fn ip_filter_blocks_unconditionally_forbidden_ranges_and_ipv4_mapped_ipv6() {
    let mgmt_ips = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))];

    let unconditionally_blocked: &[(&str, IpBlockReason)] = &[
        // Loopback
        ("127.0.0.1", IpBlockReason::Loopback),
        ("127.255.255.254", IpBlockReason::Loopback),
        ("::1", IpBlockReason::Loopback),
        ("::ffff:127.0.0.1", IpBlockReason::Loopback),
        // Metadata & Link-local
        ("169.254.169.254", IpBlockReason::LinkLocalOrMetadata),
        ("169.254.0.1", IpBlockReason::LinkLocalOrMetadata),
        ("::ffff:169.254.169.254", IpBlockReason::LinkLocalOrMetadata),
        ("fe80::1", IpBlockReason::LinkLocalOrMetadata),
        ("fd00:ec2::254", IpBlockReason::LinkLocalOrMetadata),
        ("100.100.100.200", IpBlockReason::LinkLocalOrMetadata),
        ("::ffff:100.100.100.200", IpBlockReason::LinkLocalOrMetadata),
        // Unspecified
        ("0.0.0.0", IpBlockReason::Unspecified),
        ("0.1.2.3", IpBlockReason::Unspecified),
        ("::", IpBlockReason::Unspecified),
        ("::ffff:0.0.0.0", IpBlockReason::Unspecified),
        // NAT64 (64:ff9b::/96)
        ("64:ff9b::1", IpBlockReason::Nat64),
        ("64:ff9b::7f00:1", IpBlockReason::Nat64),
        ("64:ff9b::a9fe:a9fe", IpBlockReason::Nat64),
        // Multicast
        ("224.0.0.1", IpBlockReason::Multicast),
        ("239.255.255.250", IpBlockReason::Multicast),
        ("::ffff:224.0.0.1", IpBlockReason::Multicast),
        ("ff02::1", IpBlockReason::Multicast),
        // Host management IP (direct and IPv4-mapped)
        ("198.51.100.10", IpBlockReason::HostManagementIp),
        ("::ffff:198.51.100.10", IpBlockReason::HostManagementIp),
    ];

    // Must be blocked BOTH when allow_private_egress=false AND allow_private_egress=true.
    for &(ip_str, expected_reason) in unconditionally_blocked {
        let ip: IpAddr = ip_str.parse().unwrap();
        for allow_private in [false, true] {
            let res = check_ip(ip, allow_private, &mgmt_ips);
            assert_eq!(
                res.unwrap_err().1,
                expected_reason,
                "ip={ip_str} allow_private={allow_private}"
            );
        }
    }
}

#[test]
fn ip_filter_gates_private_ranges_on_allow_private_egress() {
    let private_ips = [
        // RFC 1918
        "10.0.0.1",
        "::ffff:10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "::ffff:172.16.5.5",
        "192.168.1.1",
        "::ffff:192.168.0.1",
        // IPv6 ULA
        "fc00::1",
        "fd12:3456:789a::1",
        // CGNAT
        "100.64.0.1",
        "100.127.255.254",
        "::ffff:100.64.1.1",
    ];

    for ip_str in private_ips {
        let ip: IpAddr = ip_str.parse().unwrap();
        // Blocked when allow_private_egress == false.
        let denied = check_ip(ip, false, &[]);
        assert_eq!(
            denied.unwrap_err().1,
            IpBlockReason::PrivateRange,
            "ip={ip_str}"
        );

        // Permitted when allow_private_egress == true (and canonicalized).
        let allowed = check_ip(ip, true, &[]);
        assert_eq!(allowed.unwrap(), ip.to_canonical(), "ip={ip_str}");
    }

    // Public IPs always allowed when not in host_management_ips.
    for public_str in [
        "93.184.216.34",
        "::ffff:93.184.216.34",
        "172.15.255.255",
        "172.32.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "2606:2800:220:1:248:1893:25c8:1946",
    ] {
        let ip: IpAddr = public_str.parse().unwrap();
        assert_eq!(check_ip(ip, false, &[]).unwrap(), ip.to_canonical());
    }

    // Multi-IP fail-closed: if ANY IP in a DNS answer is forbidden, the entire set is rejected.
    let mixed = vec![
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        "::ffff:169.254.169.254".parse::<IpAddr>().unwrap(),
    ];
    assert_eq!(
        validate_all_ips(&mixed, true, &[]).unwrap_err().1,
        IpBlockReason::LinkLocalOrMetadata
    );
}

// ---------------------------------------------------------------------------
// 3. DNS rebinding test with mock DnsResolver
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dns_rebinding_allows_first_public_ip_and_blocks_second_private_or_forbidden_ip() {
    let (mock_addr, _seen) = spawn_mock_http_server("rebind-ok").await;

    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let private_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42));
    let metadata_ip: IpAddr = "::ffff:169.254.169.254".parse().unwrap();

    let dns = Arc::new(MockDnsResolver::new());
    dns.add_sequence(
        "rebind.example.com",
        vec![vec![public_ip], vec![private_ip], vec![metadata_ip]],
    );

    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(public_ip, 80), mock_addr);

    let options = TargetRemoteBrowserOptions {
        url: "http://rebind.example.com".to_owned(),
        allow_private_egress: false,
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, test_session()).unwrap();
    let proxy = Arc::new(
        EgressProxy::with_resolver_and_connector(policy, dns.clone(), connector.clone()).unwrap(),
    );

    // 1st request: DNS resolves to public IP -> allowed and pinned.
    let (mut c1, s1) = tokio::io::duplex(4096);
    let p1 = Arc::clone(&proxy);
    let t1 = tokio::spawn(async move { p1.handle_stream(s1).await });
    c1.write_all(
        b"GET http://rebind.example.com/step1 HTTP/1.1\r\nHost: rebind.example.com\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).await.unwrap();
    t1.await.unwrap().unwrap();
    assert!(
        String::from_utf8(r1)
            .unwrap()
            .starts_with("HTTP/1.1 200 OK\r\n")
    );
    assert_eq!(
        connector.connect_calls(),
        vec![SocketAddr::new(public_ip, 80)]
    );

    // 2nd request: DNS rebinds to RFC1918 private IP -> blocked with 403, no upstream connect.
    let (mut c2, s2) = tokio::io::duplex(4096);
    let p2 = Arc::clone(&proxy);
    let t2 = tokio::spawn(async move { p2.handle_stream(s2).await });
    c2.write_all(
        b"GET http://rebind.example.com/step2 HTTP/1.1\r\nHost: rebind.example.com\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).await.unwrap();
    assert!(matches!(
        t2.await.unwrap(),
        Err(EgressProxyError::IpBlocked {
            reason: IpBlockReason::PrivateRange,
            ..
        })
    ));
    assert!(
        String::from_utf8(r2)
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden\r\n")
    );
    assert_eq!(connector.connect_calls().len(), 1);

    // 3rd request: DNS rebinds to IPv4-mapped metadata IP -> blocked with 403, no upstream connect.
    let (mut c3, s3) = tokio::io::duplex(4096);
    let p3 = Arc::clone(&proxy);
    let t3 = tokio::spawn(async move { p3.handle_stream(s3).await });
    c3.write_all(
        b"GET http://rebind.example.com/step3 HTTP/1.1\r\nHost: rebind.example.com\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r3 = Vec::new();
    c3.read_to_end(&mut r3).await.unwrap();
    assert!(matches!(
        t3.await.unwrap(),
        Err(EgressProxyError::IpBlocked {
            reason: IpBlockReason::LinkLocalOrMetadata,
            ..
        })
    ));
    assert!(
        String::from_utf8(r3)
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden\r\n")
    );
    assert_eq!(connector.connect_calls().len(), 1);

    // Verify resolve_and_pin also fails closed on empty resolution.
    let empty_dns = MockDnsResolver::new();
    empty_dns.add_host("empty.example.com", vec![]);
    assert!(matches!(
        resolve_and_pin(&empty_dns, "empty.example.com", 443, false, &[]).await,
        Err(EgressProxyError::DnsResolutionEmpty(_))
    ));
}

// ---------------------------------------------------------------------------
// 4. TLS ClientHello SNI peek unit & proxy tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tls_client_hello_peek_unit_cases() {
    // Valid ClientHello with SNI
    let record = build_raw_client_hello_record(Some("App.Example.Com"));
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    writer.write_all(&record).await.unwrap();
    let peeked = peek_client_hello(&mut reader, Vec::new(), 16_384, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(peeked.server_name, "App.Example.Com");
    assert_eq!(peeked.raw_bytes, record);

    // Fragmented ClientHello across 2 TLS handshake records
    let hs_payload = &record[5..];
    let split = hs_payload.len() / 2;
    let mut fragmented = Vec::new();
    for part in [&hs_payload[..split], &hs_payload[split..]] {
        fragmented.push(0x16);
        fragmented.extend_from_slice(&[0x03, 0x01]);
        fragmented.extend_from_slice(&(part.len() as u16).to_be_bytes());
        fragmented.extend_from_slice(part);
    }
    let (mut w_frag, mut r_frag) = tokio::io::duplex(4096);
    w_frag.write_all(&fragmented).await.unwrap();
    let peeked_frag = peek_client_hello(&mut r_frag, Vec::new(), 16_384, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(peeked_frag.server_name, "App.Example.Com");
    assert_eq!(peeked_frag.raw_bytes, fragmented);

    // Missing SNI extension
    let no_sni = build_raw_client_hello_record(None);
    assert!(matches!(
        parse_client_hello_sni(&no_sni[5..]),
        Err(TlsPeekError::MissingSni)
    ));

    // Non-TLS plaintext
    let (mut w_plain, mut r_plain) = tokio::io::duplex(1024);
    w_plain.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    assert!(matches!(
        peek_client_hello(&mut r_plain, Vec::new(), 16_384, Duration::from_secs(2)).await,
        Err(TlsPeekError::NotTls)
    ));

    // Size bound enforcement
    let (mut w_big, mut r_big) = tokio::io::duplex(4096);
    w_big.write_all(&record).await.unwrap();
    assert!(matches!(
        peek_client_hello(&mut r_big, Vec::new(), 20, Duration::from_secs(2)).await,
        Err(TlsPeekError::ClientHelloTooLarge { max_bytes: 20 })
    ));

    // Timeout enforcement
    let (_w_idle, mut r_idle) = tokio::io::duplex(1024);
    assert!(matches!(
        peek_client_hello(&mut r_idle, Vec::new(), 16_384, Duration::from_millis(50)).await,
        Err(TlsPeekError::Timeout)
    ));
}

#[tokio::test]
async fn connect_sni_matching_succeeds_and_bad_sni_or_non_tls_rejected_before_upstream_connect() {
    let app_bundle = TestCertBundle::generate("App Test CA", "app.example.com");
    let https_addr =
        spawn_mock_https_server(app_bundle.server_config(), "tls-passthrough-ok").await;

    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDnsResolver::new());
    dns.add_host("app.example.com", vec![public_ip]);

    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(public_ip, 443), https_addr);

    let options = TargetRemoteBrowserOptions {
        url: "https://app.example.com".to_owned(),
        tls: Tls {
            verify: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, test_session()).unwrap();
    let proxy =
        Arc::new(EgressProxy::with_resolver_and_connector(policy, dns, connector.clone()).unwrap());

    // 1. Mismatched SNI -> rejected BEFORE upstream connect.
    let (mut c_bad_sni, s_bad_sni) = tokio::io::duplex(8192);
    let p = Arc::clone(&proxy);
    let t = tokio::spawn(async move { p.handle_stream(s_bad_sni).await });
    c_bad_sni
        .write_all(b"CONNECT app.example.com:443 HTTP/1.1\r\nHost: app.example.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut established = [0u8; 39];
    c_bad_sni.read_exact(&mut established).await.unwrap();
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");

    let wrong_sni_hello = build_raw_client_hello_record(Some("evil.example.com"));
    c_bad_sni.write_all(&wrong_sni_hello).await.unwrap();
    assert!(matches!(
        t.await.unwrap(),
        Err(EgressProxyError::SniMismatch { .. })
    ));
    assert!(
        connector.connect_calls().is_empty(),
        "mismatched SNI must be rejected BEFORE upstream connect"
    );

    // 2. Missing SNI -> rejected BEFORE upstream connect.
    let (mut c_no_sni, s_no_sni) = tokio::io::duplex(8192);
    let p = Arc::clone(&proxy);
    let t = tokio::spawn(async move { p.handle_stream(s_no_sni).await });
    c_no_sni
        .write_all(b"CONNECT app.example.com:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    c_no_sni.read_exact(&mut established).await.unwrap();
    let no_sni_hello = build_raw_client_hello_record(None);
    c_no_sni.write_all(&no_sni_hello).await.unwrap();
    assert!(matches!(
        t.await.unwrap(),
        Err(EgressProxyError::TlsPeek(TlsPeekError::MissingSni))
    ));
    assert!(connector.connect_calls().is_empty());

    // 3. Non-TLS traffic on CONNECT tunnel -> rejected BEFORE upstream connect.
    let (mut c_plain, s_plain) = tokio::io::duplex(8192);
    let p = Arc::clone(&proxy);
    let t = tokio::spawn(async move { p.handle_stream(s_plain).await });
    c_plain
        .write_all(b"CONNECT app.example.com:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    c_plain.read_exact(&mut established).await.unwrap();
    c_plain.write_all(b"SSH-2.0-OpenSSH_9.0\r\n").await.unwrap();
    assert!(matches!(
        t.await.unwrap(),
        Err(EgressProxyError::TlsPeek(TlsPeekError::NotTls))
    ));
    assert!(connector.connect_calls().is_empty());

    // 4. Matching SNI (case-insensitive) -> succeeds end-to-end with real rustls handshake!
    let (mut c_ok, s_ok) = tokio::io::duplex(32_768);
    let p = Arc::clone(&proxy);
    let t = tokio::spawn(async move { p.handle_stream(s_ok).await });
    c_ok.write_all(b"CONNECT app.example.com:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    c_ok.read_exact(&mut established).await.unwrap();

    let tls_client_cfg = TestCertBundle::client_config_trusting_ca(app_bundle.ca_der.clone());
    let server_name = ServerName::try_from("APP.Example.COM".to_owned()).unwrap();
    let mut tls_stream = TlsConnector::from(tls_client_cfg)
        .connect(server_name, c_ok)
        .await
        .unwrap();

    tls_stream
        .write_all(b"GET /secure HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut body = Vec::new();
    tls_stream.read_to_end(&mut body).await.unwrap();
    drop(tls_stream);
    let _ = t.await.unwrap();

    let body_str = String::from_utf8(body).unwrap();
    assert!(body_str.ends_with("tls-passthrough-ok"), "body: {body_str}");
    assert_eq!(
        connector.connect_calls(),
        vec![SocketAddr::new(public_ip, 443)]
    );
}

// ---------------------------------------------------------------------------
// 5. Selective TLS termination (tls.verify=false on target_origin vs IdP pass-through)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn selective_tls_termination_only_on_target_origin_keeps_idp_passthrough() {
    // Target uses an UNTRUSTED self-signed cert (wrong hostname/CA that client does NOT trust).
    let untrusted_target_bundle =
        TestCertBundle::generate("Untrusted Self-Signed", "wrong-cn.local");
    let target_addr = spawn_mock_https_server(
        untrusted_target_bundle.server_config(),
        "target-terminated-ok",
    )
    .await;

    // IdP uses its own trusted CA (NOT the ephemeral session CA).
    let idp_bundle = TestCertBundle::generate("IdP Root CA", "idp.example.com");
    let idp_addr = spawn_mock_https_server(idp_bundle.server_config(), "idp-passthrough-ok").await;

    let target_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 40));
    let idp_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 41));

    let dns = Arc::new(MockDnsResolver::new());
    dns.add_host("app.internal.example", vec![target_ip]);
    dns.add_host("idp.example.com", vec![idp_ip]);

    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(target_ip, 8443), target_addr);
    connector.map_addr(SocketAddr::new(idp_ip, 443), idp_addr);

    let options = TargetRemoteBrowserOptions {
        url: "https://app.internal.example:8443/dashboard".to_owned(),
        allowed_origins: vec!["https://idp.example.com".to_owned()],
        allow_private_egress: false,
        tls: Tls {
            verify: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, test_session()).unwrap();
    assert!(policy.should_terminate_tls(
        &NormalizedOrigin::parse_origin("https://app.internal.example:8443").unwrap()
    ));
    assert!(!policy.should_terminate_tls(
        &NormalizedOrigin::parse_origin("https://idp.example.com:443").unwrap()
    ));

    let proxy = Arc::new(EgressProxy::with_resolver_and_connector(policy, dns, connector).unwrap());
    let session_ca = proxy
        .session_ca()
        .expect("session CA must be generated when tls.verify == false");
    assert!(proxy.ca_cert_pem().unwrap().contains("BEGIN CERTIFICATE"));

    // 1. CONNECT to target_origin: client trusts ONLY the ephemeral session CA.
    //    Proxy terminates TLS with ephemeral leaf cert and connects upstream with verify disabled.
    let (mut c_target, s_target) = tokio::io::duplex(32_768);
    let p1 = Arc::clone(&proxy);
    let t1 = tokio::spawn(async move { p1.handle_stream(s_target).await });

    c_target
        .write_all(b"CONNECT app.internal.example:8443 HTTP/1.1\r\nHost: app.internal.example:8443\r\n\r\n")
        .await
        .unwrap();
    let mut established = [0u8; 39];
    c_target.read_exact(&mut established).await.unwrap();
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");

    let target_client_cfg = TestCertBundle::client_config_trusting_ca(session_ca.ca_cert_der());
    let mut target_tls = TlsConnector::from(target_client_cfg)
        .connect(
            ServerName::try_from("app.internal.example".to_owned()).unwrap(),
            c_target,
        )
        .await
        .unwrap();

    // Verify the server cert presented to the guest was signed by the ephemeral session CA (not upstream).
    let peer_certs = target_tls.get_ref().1.peer_certificates().unwrap();
    assert!(peer_certs.len() >= 2);
    assert_eq!(peer_certs[1], session_ca.ca_cert_der());

    target_tls
        .write_all(b"GET /dashboard HTTP/1.1\r\nHost: app.internal.example:8443\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut target_resp = Vec::new();
    target_tls.read_to_end(&mut target_resp).await.unwrap();
    drop(target_tls);
    let _ = t1.await.unwrap();
    assert!(
        String::from_utf8(target_resp)
            .unwrap()
            .ends_with("target-terminated-ok")
    );

    // 2. CONNECT to IdP origin: client trusts ONLY the IdP's own CA (NOT the ephemeral session CA).
    //    Proxy MUST keep IdP as an end-to-end TLS pass-through tunnel!
    let (mut c_idp, s_idp) = tokio::io::duplex(32_768);
    let p2 = Arc::clone(&proxy);
    let t2 = tokio::spawn(async move { p2.handle_stream(s_idp).await });

    c_idp
        .write_all(b"CONNECT idp.example.com:443 HTTP/1.1\r\nHost: idp.example.com:443\r\n\r\n")
        .await
        .unwrap();
    c_idp.read_exact(&mut established).await.unwrap();
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");

    let idp_client_cfg = TestCertBundle::client_config_trusting_ca(idp_bundle.ca_der.clone());
    let mut idp_tls = TlsConnector::from(idp_client_cfg)
        .connect(
            ServerName::try_from("idp.example.com".to_owned()).unwrap(),
            c_idp,
        )
        .await
        .unwrap();

    // Verify peer certificate is the genuine IdP cert, NOT the ephemeral session CA cert.
    let idp_peer_certs = idp_tls.get_ref().1.peer_certificates().unwrap();
    assert_eq!(idp_peer_certs[0], idp_bundle.leaf_der);

    idp_tls
        .write_all(
            b"GET /oauth2/authorize HTTP/1.1\r\nHost: idp.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut idp_resp = Vec::new();
    idp_tls.read_to_end(&mut idp_resp).await.unwrap();
    drop(idp_tls);
    let _ = t2.await.unwrap();
    assert!(
        String::from_utf8(idp_resp)
            .unwrap()
            .ends_with("idp-passthrough-ok")
    );
}

// ---------------------------------------------------------------------------
// 6. Per-session UDS listener integration test
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn uds_listener_serves_http_and_connect_and_cleans_up_socket() {
    let (http_addr, _seen) = spawn_mock_http_server("uds-http-ok").await;
    let tls_bundle = TestCertBundle::generate("UDS Test CA", "uds-app.example.com");
    let https_addr = spawn_mock_https_server(tls_bundle.server_config(), "uds-https-ok").await;

    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 50));
    let dns = Arc::new(MockDnsResolver::new());
    dns.add_host("uds-app.example.com", vec![public_ip]);

    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(public_ip, 80), http_addr);
    connector.map_addr(SocketAddr::new(public_ip, 443), https_addr);

    let options = TargetRemoteBrowserOptions {
        url: "https://uds-app.example.com".to_owned(),
        allowed_origins: vec!["http://uds-app.example.com".to_owned()],
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, test_session()).unwrap();
    let proxy = Arc::new(EgressProxy::with_resolver_and_connector(policy, dns, connector).unwrap());

    let tmp_dir = tempfile::tempdir().unwrap();
    let uds_path = tmp_dir.path().join("vsock-egress.sock");

    let listener = UdsEgressListener::bind(&uds_path, proxy).unwrap();
    let mode = std::fs::metadata(&uds_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "UDS socket must have 0600 permissions");

    let handle = listener.spawn();

    // 1. Plain HTTP over UDS
    let mut u1 = UnixStream::connect(handle.socket_path()).await.unwrap();
    u1.write_all(
        b"GET http://uds-app.example.com/ping HTTP/1.1\r\nHost: uds-app.example.com\r\n\r\n",
    )
    .await
    .unwrap();
    let mut http_resp = Vec::new();
    u1.read_to_end(&mut http_resp).await.unwrap();
    let http_resp_str = String::from_utf8(http_resp).unwrap();
    assert!(http_resp_str.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(http_resp_str.ends_with("uds-http-ok"));

    // 2. HTTPS CONNECT over UDS
    let mut u2 = UnixStream::connect(handle.socket_path()).await.unwrap();
    u2.write_all(
        b"CONNECT uds-app.example.com:443 HTTP/1.1\r\nHost: uds-app.example.com:443\r\n\r\n",
    )
    .await
    .unwrap();
    let mut established = [0u8; 39];
    u2.read_exact(&mut established).await.unwrap();
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");

    let client_cfg = TestCertBundle::client_config_trusting_ca(tls_bundle.ca_der.clone());
    let mut tls = TlsConnector::from(client_cfg)
        .connect(
            ServerName::try_from("uds-app.example.com".to_owned()).unwrap(),
            u2,
        )
        .await
        .unwrap();
    tls.write_all(b"GET /tls HTTP/1.1\r\nHost: uds-app.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut https_resp = Vec::new();
    tls.read_to_end(&mut https_resp).await.unwrap();
    assert!(
        String::from_utf8(https_resp)
            .unwrap()
            .ends_with("uds-https-ok")
    );

    // 3. Shutdown cleans up socket file
    handle.shutdown().await;
    assert!(
        !uds_path.exists(),
        "socket file should be removed after shutdown"
    );
}

// ---------------------------------------------------------------------------
// 7. Secret-free audit log test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn audit_events_are_emitted_with_required_fields_and_strictly_exclude_secrets() {
    // Unit-check sanitizer directly first.
    assert_eq!(
        sanitize_destination_host(
            "https://alice:SuperSecret@Evil.Example.COM:8443/steal?token=XYZ#frag"
        ),
        "evil.example.com"
    );
    assert_eq!(
        sanitize_destination_host("[2001:db8::1]:443"),
        "2001:db8::1"
    );

    let captured = {
        static GLOBAL_AUDIT_EVENTS: std::sync::OnceLock<CapturedAuditEvents> =
            std::sync::OnceLock::new();
        GLOBAL_AUDIT_EVENTS.get_or_init(|| {
            let captured = CapturedAuditEvents::default();
            let subscriber = tracing_subscriber::registry().with(AuditCaptureLayer {
                events: Arc::clone(&captured.events),
            });
            let _ = tracing::subscriber::set_global_default(subscriber);
            captured
        })
    };

    let session = test_session();
    let options = TargetRemoteBrowserOptions {
        url: "https://allowed.example.com".to_owned(),
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, session.clone()).unwrap();
    let dns = Arc::new(MockDnsResolver::new());
    let connector = Arc::new(RedirectConnector::new());
    let proxy = EgressProxy::with_resolver_and_connector(policy, dns, connector).unwrap();

    // Send a blocked HTTP request laden with credentials, query params, cookies, auth header,
    // and body payload.
    let (mut client, server_side) = tokio::io::duplex(8192);
    let req_bytes = b"POST http://alice:S3CR3T_PASS@blocked.example.com/api/v1?api_key=TOP_SECRET_QUERY_999 HTTP/1.1\r\n\
        Host: blocked.example.com\r\n\
        Authorization: Bearer SECRET_BEARER_JWT\r\n\
        Cookie: session_id=SECRET_COOKIE_XYZ\r\n\
        Content-Length: 21\r\n\r\n\
        SECRET_PAYLOAD_BODY!!";
    client.write_all(req_bytes).await.unwrap();

    let res = proxy.handle_stream(server_side).await;
    assert!(matches!(res, Err(EgressProxyError::OriginNotAllowed(_))));

    let session_id_str = session.session_id.to_string();
    let events: Vec<_> = captured
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|ev| ev.get("session_id").map(String::as_str) == Some(session_id_str.as_str()))
        .cloned()
        .collect();
    assert_eq!(
        events.len(),
        1,
        "expected exactly 1 audit event, got {events:?}"
    );

    let ev = &events[0];
    assert_eq!(
        ev.get("_type").map(String::as_str),
        Some("rbi_egress_blocked")
    );
    assert_eq!(
        ev.get("session_id").map(String::as_str),
        Some(session.session_id.to_string().as_str())
    );
    assert_eq!(
        ev.get("user_id").map(String::as_str),
        Some(session.user_id.to_string().as_str())
    );
    assert_eq!(
        ev.get("target_id").map(String::as_str),
        Some(session.target_id.to_string().as_str())
    );
    assert_eq!(
        ev.get("destination_host").map(String::as_str),
        Some("blocked.example.com")
    );
    assert_eq!(
        ev.get("reason").map(String::as_str),
        Some(EgressBlockReason::OriginNotAllowed.as_str())
    );

    // Strictly verify NO secret, query parameter, credential, cookie, or payload leaked into
    // ANY field of the audit event.
    let serialized_event = format!("{ev:?}");
    for forbidden_secret in [
        "alice",
        "S3CR3T_PASS",
        "api_key",
        "TOP_SECRET_QUERY_999",
        "SECRET_BEARER_JWT",
        "SECRET_COOKIE_XYZ",
        "SECRET_PAYLOAD_BODY",
        "/api/v1",
    ] {
        assert!(
            !serialized_event.contains(forbidden_secret),
            "audit event leaked '{forbidden_secret}': {serialized_event}"
        );
    }

    // Also verify IPv6 literal host handling in check_ip/origin is clean.
    assert!(check_ip(IpAddr::V6(Ipv6Addr::LOCALHOST), true, &[]).is_err());

    // Verify parse_origin sanitizes URL parse failures so credentials/query never leak.
    let err = NormalizedOrigin::parse_origin(
        "https://alice:TOP_SECRET_PASS@bad host:99999/secret?token=LEAKED_QUERY",
    )
    .unwrap_err();
    let err_msg = err.to_string();
    assert!(
        !err_msg.contains("TOP_SECRET_PASS"),
        "parse_origin leaked password: {err_msg}"
    );
    assert!(
        !err_msg.contains("LEAKED_QUERY"),
        "parse_origin leaked query: {err_msg}"
    );
    assert!(
        !err_msg.contains("alice"),
        "parse_origin leaked username: {err_msg}"
    );
}

// ---------------------------------------------------------------------------
// 8. Origin-form requests with "://" in query/path & HTTP POST framing tests
// ---------------------------------------------------------------------------

/// Spawns a local mock HTTP server that reads full request headers + body (supporting
/// `Content-Length` and `Transfer-Encoding: chunked`) and records `(head, body)`.
async fn spawn_mock_http_body_server() -> (SocketAddr, Arc<Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                };

                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let mut body_buf = buf[head_end..].to_vec();

                let mut content_length: Option<usize> = None;
                let mut is_chunked = false;
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().ok();
                        } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                            && v.trim().eq_ignore_ascii_case("chunked")
                        {
                            is_chunked = true;
                        }
                    }
                }

                if let Some(len) = content_length {
                    while body_buf.len() < len {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        body_buf.extend_from_slice(&tmp[..n]);
                    }
                    body_buf.truncate(len);
                } else if is_chunked {
                    while !body_buf.windows(5).any(|w| w == b"0\r\n\r\n") {
                        let n = match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        body_buf.extend_from_slice(&tmp[..n]);
                    }
                }

                let body_str = String::from_utf8_lossy(&body_buf).into_owned();
                seen.lock().unwrap().push((head, body_str.clone()));

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    body_str.len(),
                    body_str
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    (addr, seen)
}

#[tokio::test]
async fn origin_form_http_request_with_scheme_in_query_string_succeeds() {
    let (mock_addr, seen_requests) = spawn_mock_http_server("oauth-callback-ok").await;

    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 60));
    let dns = Arc::new(MockDnsResolver::new());
    dns.add_host("allowed.example.com", vec![public_ip]);

    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(public_ip, 80), mock_addr);

    let options = TargetRemoteBrowserOptions {
        url: "http://allowed.example.com".to_owned(),
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, test_session()).unwrap();
    let proxy = Arc::new(EgressProxy::with_resolver_and_connector(policy, dns, connector).unwrap());

    let (mut client, server_side) = tokio::io::duplex(8192);
    let p = Arc::clone(&proxy);
    let task = tokio::spawn(async move { p.handle_stream(server_side).await });

    client
        .write_all(
            b"GET /oauth/callback?redirect_uri=https://app.example.com/done HTTP/1.1\r\n\
              Host: allowed.example.com\r\n\r\n",
        )
        .await
        .unwrap();

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    task.await.unwrap().unwrap();

    let resp_str = String::from_utf8(resp).unwrap();
    assert!(
        resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
        "resp: {resp_str}"
    );
    assert!(resp_str.ends_with("oauth-callback-ok"));

    let upstream_reqs = seen_requests.lock().unwrap().clone();
    assert_eq!(upstream_reqs.len(), 1);
    assert!(
        upstream_reqs[0].starts_with(
            "GET /oauth/callback?redirect_uri=https://app.example.com/done HTTP/1.1\r\n"
        ),
        "unexpected upstream request line: {}",
        upstream_reqs[0]
    );
}

#[tokio::test]
async fn http_post_content_length_and_chunked_framing_and_hardening() {
    let (mock_addr, seen) = spawn_mock_http_body_server().await;

    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 61));
    let dns = Arc::new(MockDnsResolver::new());
    dns.add_host("post.example.com", vec![public_ip]);

    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(public_ip, 80), mock_addr);

    let options = TargetRemoteBrowserOptions {
        url: "http://post.example.com".to_owned(),
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, test_session())
        .unwrap()
        .with_http_body_timeout(Duration::from_millis(200));
    let proxy = Arc::new(EgressProxy::with_resolver_and_connector(policy, dns, connector).unwrap());

    // 1. Valid POST with Content-Length AND `Connection: content-length, x-drop-me`.
    //    `x-drop-me` must be stripped, while `Content-Length` MUST be preserved.
    let (mut c1, s1) = tokio::io::duplex(8192);
    let p1 = Arc::clone(&proxy);
    let t1 = tokio::spawn(async move { p1.handle_stream(s1).await });

    c1.write_all(
        b"POST http://post.example.com/submit HTTP/1.1\r\n\
          Host: post.example.com\r\n\
          Connection: content-length, x-drop-me\r\n\
          X-Drop-Me: secret-hop\r\n\
          Content-Length: 11\r\n\r\n\
          hello-world",
    )
    .await
    .unwrap();

    let mut r1 = Vec::new();
    c1.read_to_end(&mut r1).await.unwrap();
    t1.await.unwrap().unwrap();
    let r1_str = String::from_utf8(r1).unwrap();
    assert!(r1_str.starts_with("HTTP/1.1 200 OK\r\n"), "r1: {r1_str}");
    assert!(r1_str.ends_with("hello-world"));

    {
        let recorded = seen.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let (ref head, ref body) = recorded[0];
        assert!(head.to_ascii_lowercase().contains("content-length: 11\r\n"));
        assert!(!head.to_ascii_lowercase().contains("x-drop-me"));
        assert_eq!(body, "hello-world");
    }

    // 2. Valid POST with Transfer-Encoding: chunked AND `Connection: transfer-encoding`.
    let (mut c2, s2) = tokio::io::duplex(8192);
    let p2 = Arc::clone(&proxy);
    let t2 = tokio::spawn(async move { p2.handle_stream(s2).await });

    c2.write_all(
        b"POST /upload HTTP/1.1\r\n\
          Host: post.example.com\r\n\
          Connection: transfer-encoding\r\n\
          Transfer-Encoding: chunked\r\n\r\n\
          5\r\nhello\r\n6\r\n-chunk\r\n0\r\n\r\n",
    )
    .await
    .unwrap();

    let mut r2 = Vec::new();
    c2.read_to_end(&mut r2).await.unwrap();
    t2.await.unwrap().unwrap();
    let r2_str = String::from_utf8(r2).unwrap();
    assert!(r2_str.starts_with("HTTP/1.1 200 OK\r\n"), "r2: {r2_str}");
    assert!(r2_str.ends_with("5\r\nhello\r\n6\r\n-chunk\r\n0\r\n\r\n"));

    {
        let recorded = seen.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let (ref head, ref body) = recorded[1];
        assert!(
            head.to_ascii_lowercase()
                .contains("transfer-encoding: chunked\r\n")
        );
        assert_eq!(body, "5\r\nhello\r\n6\r\n-chunk\r\n0\r\n\r\n");
    }

    // 3. Reject Content-Length with leading '+' -> 400 Bad Request.
    let (mut c3, s3) = tokio::io::duplex(4096);
    let p3 = Arc::clone(&proxy);
    let t3 = tokio::spawn(async move { p3.handle_stream(s3).await });
    c3.write_all(
        b"POST /bad-cl HTTP/1.1\r\n\
          Host: post.example.com\r\n\
          Content-Length: +5\r\n\r\n\
          hello",
    )
    .await
    .unwrap();
    let mut r3 = Vec::new();
    c3.read_to_end(&mut r3).await.unwrap();
    assert!(matches!(
        t3.await.unwrap(),
        Err(EgressProxyError::InvalidRequest(_))
    ));
    assert!(
        String::from_utf8(r3)
            .unwrap()
            .starts_with("HTTP/1.1 400 Bad Request\r\n")
    );

    // 4. Reject chunked size with leading '+' -> 400 Bad Request.
    let (mut c4, s4) = tokio::io::duplex(4096);
    let p4 = Arc::clone(&proxy);
    let t4 = tokio::spawn(async move { p4.handle_stream(s4).await });
    c4.write_all(
        b"POST /bad-chunk-sign HTTP/1.1\r\n\
          Host: post.example.com\r\n\
          Transfer-Encoding: chunked\r\n\r\n\
          +5\r\nhello\r\n0\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r4 = Vec::new();
    c4.read_to_end(&mut r4).await.unwrap();
    assert!(matches!(
        t4.await.unwrap(),
        Err(EgressProxyError::InvalidRequest(_))
    ));
    assert!(
        String::from_utf8(r4)
            .unwrap()
            .starts_with("HTTP/1.1 400 Bad Request\r\n")
    );

    // 5. Reject chunked payload missing trailing CRLF -> 400 Bad Request.
    let (mut c5, s5) = tokio::io::duplex(4096);
    let p5 = Arc::clone(&proxy);
    let t5 = tokio::spawn(async move { p5.handle_stream(s5).await });
    c5.write_all(
        b"POST /bad-chunk-crlf HTTP/1.1\r\n\
          Host: post.example.com\r\n\
          Transfer-Encoding: chunked\r\n\r\n\
          5\r\nhelloXX0\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r5 = Vec::new();
    c5.read_to_end(&mut r5).await.unwrap();
    assert!(matches!(
        t5.await.unwrap(),
        Err(EgressProxyError::InvalidRequest(_))
    ));
    assert!(
        String::from_utf8(r5)
            .unwrap()
            .starts_with("HTTP/1.1 400 Bad Request\r\n")
    );

    // 5b. Reject chunk extension containing bare LF or bare CR -> 400 Bad Request (smuggling defense).
    for (path, bad_chunk_body) in [
        (
            "/bad-chunk-ext-lf",
            b"5;ext=foo\nbar\r\nhello\r\n0\r\n\r\n".as_slice(),
        ),
        (
            "/bad-chunk-ext-cr",
            b"5;ext=foo\rbar\r\nhello\r\n0\r\n\r\n".as_slice(),
        ),
    ] {
        let (mut c_ext, s_ext) = tokio::io::duplex(4096);
        let p_ext = Arc::clone(&proxy);
        let t_ext = tokio::spawn(async move { p_ext.handle_stream(s_ext).await });
        let mut req_bytes = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: post.example.com\r\n\
             Transfer-Encoding: chunked\r\n\r\n"
        )
        .into_bytes();
        req_bytes.extend_from_slice(bad_chunk_body);
        c_ext.write_all(&req_bytes).await.unwrap();
        let mut r_ext = Vec::new();
        c_ext.read_to_end(&mut r_ext).await.unwrap();
        assert!(
            matches!(
                t_ext.await.unwrap(),
                Err(EgressProxyError::InvalidRequest(_))
            ),
            "expected InvalidRequest for {path}"
        );
        assert!(
            String::from_utf8(r_ext)
                .unwrap()
                .starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "expected 400 Bad Request for {path}"
        );
    }

    // 6. Stalled HTTP POST body times out with bounded http_body_timeout.
    let (mut c6, s6) = tokio::io::duplex(4096);
    let p6 = Arc::clone(&proxy);
    let t6 = tokio::spawn(async move { p6.handle_stream(s6).await });
    c6.write_all(
        b"POST /stalled HTTP/1.1\r\n\
          Host: post.example.com\r\n\
          Content-Length: 100\r\n\r\n\
          partial",
    )
    .await
    .unwrap();
    let mut r6 = Vec::new();
    c6.read_to_end(&mut r6).await.unwrap();
    assert!(matches!(
        t6.await.unwrap(),
        Err(EgressProxyError::Io(ref io_err)) if io_err.kind() == std::io::ErrorKind::TimedOut
    ));
    assert!(
        String::from_utf8(r6)
            .unwrap()
            .starts_with("HTTP/1.1 408 Request Timeout\r\n")
    );
}

// ---------------------------------------------------------------------------
// 9. Cloud metadata (AWS IPv6 IMDS / Alibaba) & host_management_ips via EgressProxy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cloud_metadata_and_host_management_ips_blocked_through_proxy_even_with_private_egress() {
    let (mock_addr, _seen) = spawn_mock_http_server("private-ok").await;

    let aws_v6_imds: IpAddr = "fd00:ec2::254".parse().unwrap();
    let alibaba_meta: IpAddr = "100.100.100.200".parse().unwrap();
    let mgmt_v4: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
    let mgmt_v4_mapped: IpAddr = "::ffff:10.0.0.99".parse().unwrap();
    let mgmt_v6: IpAddr = "fd12:3456:789a::99".parse().unwrap();
    let allowed_private: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 100));

    let dns = Arc::new(MockDnsResolver::new());
    dns.add_host("aws-imds.internal", vec![aws_v6_imds]);
    dns.add_host("alibaba-meta.internal", vec![alibaba_meta]);
    dns.add_host("mgmt-v4.internal", vec![mgmt_v4]);
    dns.add_host("mgmt-mapped.internal", vec![mgmt_v4_mapped]);
    dns.add_host("mgmt-v6.internal", vec![mgmt_v6]);
    dns.add_host("ok-private.internal", vec![allowed_private]);

    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(allowed_private, 80), mock_addr);

    let options = TargetRemoteBrowserOptions {
        url: "http://ok-private.internal".to_owned(),
        allowed_origins: vec![
            "http://aws-imds.internal".to_owned(),
            "http://alibaba-meta.internal".to_owned(),
            "http://mgmt-v4.internal".to_owned(),
            "https://mgmt-v4.internal".to_owned(),
            "http://mgmt-mapped.internal".to_owned(),
            "http://mgmt-v6.internal".to_owned(),
        ],
        allow_private_egress: true,
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, test_session())
        .unwrap()
        .with_host_management_ips([mgmt_v4, mgmt_v6]);
    let proxy =
        Arc::new(EgressProxy::with_resolver_and_connector(policy, dns, connector.clone()).unwrap());

    // 1. AWS IPv6 IMDS (fd00:ec2::254) and Alibaba metadata (100.100.100.200) must be blocked
    //    even with allow_private_egress == true.
    for (host, expected_reason) in [
        ("aws-imds.internal", IpBlockReason::LinkLocalOrMetadata),
        ("alibaba-meta.internal", IpBlockReason::LinkLocalOrMetadata),
        ("mgmt-v4.internal", IpBlockReason::HostManagementIp),
        ("mgmt-mapped.internal", IpBlockReason::HostManagementIp),
        ("mgmt-v6.internal", IpBlockReason::HostManagementIp),
    ] {
        let (mut client, server_side) = tokio::io::duplex(4096);
        let p = Arc::clone(&proxy);
        let t = tokio::spawn(async move { p.handle_stream(server_side).await });
        let req = format!("GET http://{host}/latest/meta-data/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert!(
            matches!(
                t.await.unwrap(),
                Err(EgressProxyError::IpBlocked { reason, .. }) if reason == expected_reason
            ),
            "host={host} expected {expected_reason:?}"
        );
        assert!(
            String::from_utf8(resp)
                .unwrap()
                .starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "host={host}"
        );
    }

    // 2. CONNECT to host management IP is also blocked before tunnel establishment.
    let (mut c_conn, s_conn) = tokio::io::duplex(4096);
    let p_conn = Arc::clone(&proxy);
    let t_conn = tokio::spawn(async move { p_conn.handle_stream(s_conn).await });
    c_conn
        .write_all(b"CONNECT mgmt-v4.internal:443 HTTP/1.1\r\nHost: mgmt-v4.internal:443\r\n\r\n")
        .await
        .unwrap();
    let mut r_conn = Vec::new();
    c_conn.read_to_end(&mut r_conn).await.unwrap();
    assert!(matches!(
        t_conn.await.unwrap(),
        Err(EgressProxyError::IpBlocked {
            reason: IpBlockReason::HostManagementIp,
            ..
        })
    ));
    assert!(
        String::from_utf8(r_conn)
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden\r\n")
    );
    assert!(connector.connect_calls().is_empty());

    // 3. Control check: non-management private IP succeeds when allow_private_egress == true.
    let (mut c_ok, s_ok) = tokio::io::duplex(4096);
    let p_ok = Arc::clone(&proxy);
    let t_ok = tokio::spawn(async move { p_ok.handle_stream(s_ok).await });
    c_ok.write_all(
        b"GET http://ok-private.internal/health HTTP/1.1\r\nHost: ok-private.internal\r\n\r\n",
    )
    .await
    .unwrap();
    let mut r_ok = Vec::new();
    c_ok.read_to_end(&mut r_ok).await.unwrap();
    t_ok.await.unwrap().unwrap();
    let r_ok_str = String::from_utf8(r_ok).unwrap();
    assert!(r_ok_str.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(r_ok_str.ends_with("private-ok"));
    assert_eq!(
        connector.connect_calls(),
        vec![SocketAddr::new(allowed_private, 80)]
    );
}

// ---------------------------------------------------------------------------
// 10. Active tunnel teardown on UdsEgressHandle::shutdown() & concurrency bound
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test]
async fn uds_shutdown_tears_down_active_connect_tunnel_and_enforces_concurrency_bound() {
    let tls_bundle = TestCertBundle::generate("Teardown Test CA", "tunnel.example.com");
    let acceptor = TlsAcceptor::from(tls_bundle.server_config());
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = tcp_listener.local_addr().unwrap();

    // Upstream HTTPS server holds the TLS tunnel open until peer closes it, signaling
    // when the tunnel is established and when EOF is observed.
    let (connected_tx, mut connected_rx) = tokio::sync::mpsc::channel::<()>(1);
    let (upstream_eof_tx, mut upstream_eof_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(async move {
        if let Ok((sock, _)) = tcp_listener.accept().await
            && let Ok(mut tls) = acceptor.accept(sock).await
        {
            let _ = connected_tx.send(()).await;
            let mut buf = [0u8; 64];
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = upstream_eof_tx.send(()).await;
        }
    });

    let (http_addr, _seen) = spawn_mock_http_server("concurrency-ok").await;

    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 70));
    let dns = Arc::new(MockDnsResolver::new());
    dns.add_host("tunnel.example.com", vec![public_ip]);

    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(public_ip, 443), https_addr);
    connector.map_addr(SocketAddr::new(public_ip, 80), http_addr);

    let options = TargetRemoteBrowserOptions {
        url: "https://tunnel.example.com".to_owned(),
        allowed_origins: vec!["http://tunnel.example.com".to_owned()],
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, test_session()).unwrap();
    let proxy = Arc::new(EgressProxy::with_resolver_and_connector(policy, dns, connector).unwrap());

    let tmp_dir = tempfile::tempdir().unwrap();
    let uds_path = tmp_dir.path().join("teardown.sock");

    // Bound listener to 2 concurrent connections to verify semaphore enforcement as well.
    let listener = UdsEgressListener::bind(&uds_path, proxy)
        .unwrap()
        .with_max_concurrent_connections(2);
    let handle = listener.spawn();

    // Connection 1: establish an active long-lived CONNECT TLS tunnel.
    let mut u_tunnel = UnixStream::connect(handle.socket_path()).await.unwrap();
    u_tunnel
        .write_all(
            b"CONNECT tunnel.example.com:443 HTTP/1.1\r\nHost: tunnel.example.com:443\r\n\r\n",
        )
        .await
        .unwrap();
    let mut established = [0u8; 39];
    u_tunnel.read_exact(&mut established).await.unwrap();
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");

    let client_cfg = TestCertBundle::client_config_trusting_ca(tls_bundle.ca_der.clone());
    let mut tls = TlsConnector::from(client_cfg)
        .connect(
            ServerName::try_from("tunnel.example.com".to_owned()).unwrap(),
            u_tunnel,
        )
        .await
        .unwrap();

    // Wait until upstream confirms the tunnel is live.
    tokio::time::timeout(Duration::from_secs(2), connected_rx.recv())
        .await
        .expect("upstream did not accept tunnel in time")
        .expect("upstream signal channel closed");

    // Connection 2: occupy the 2nd permit with an idle open connection (no headers sent yet).
    let idle_conn = UnixStream::connect(handle.socket_path()).await.unwrap();
    // Give the accept loop a moment to accept `idle_conn` and consume permit #2.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Connection 3: exceeds max_concurrent_connections(2) -> must wait until a permit frees.
    let mut u3 = UnixStream::connect(handle.socket_path()).await.unwrap();
    u3.write_all(b"GET http://tunnel.example.com/ok HTTP/1.1\r\nHost: tunnel.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut u3_probe = [0u8; 32];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), u3.read(&mut u3_probe))
            .await
            .is_err(),
        "3rd connection must wait while concurrency limit (2) is saturated"
    );

    // Release connection 2 -> connection 3 must immediately be accepted and served.
    drop(idle_conn);
    let mut u3_resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), u3.read_to_end(&mut u3_resp))
        .await
        .expect("3rd connection did not complete after permit was released")
        .unwrap();
    let u3_str = String::from_utf8(u3_resp).unwrap();
    assert!(
        u3_str.starts_with("HTTP/1.1 200 OK\r\n"),
        "u3_str: {u3_str}"
    );
    assert!(u3_str.ends_with("concurrency-ok"));

    // Now revoke/shutdown the session while the CONNECT TLS tunnel is STILL ACTIVE.
    tokio::time::timeout(Duration::from_secs(2), handle.shutdown())
        .await
        .expect("UdsEgressHandle::shutdown() hung with an active tunnel");

    // Both client and upstream sides of the active tunnel MUST observe immediate teardown.
    let mut client_buf = [0u8; 64];
    let client_read = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut client_buf))
        .await
        .expect("active client tunnel was not torn down on shutdown");
    assert!(
        matches!(client_read, Ok(0) | Err(_)),
        "expected EOF or closed error on torn-down client tunnel, got {client_read:?}"
    );

    tokio::time::timeout(Duration::from_secs(2), upstream_eof_rx.recv())
        .await
        .expect("upstream side of active tunnel did not observe EOF on shutdown")
        .expect("upstream EOF channel closed");

    assert!(
        !uds_path.exists(),
        "socket file must be removed after shutdown"
    );
}

#[tokio::test]
async fn ip_filter_blocks_additional_reserved_ranges_and_tls_mode_required_rejects_http() {
    // P2-2: RFC 8215 NAT64 (64:ff9b:1::/48), IPv4 reserved (240.0.0.0/4), IPv6 site-local (fec0::/10)
    assert_eq!(
        check_ip("64:ff9b:1::1".parse().unwrap(), true, &[])
            .unwrap_err()
            .1,
        IpBlockReason::Nat64
    );
    assert_eq!(
        check_ip("240.0.0.1".parse().unwrap(), true, &[])
            .unwrap_err()
            .1,
        IpBlockReason::Unspecified
    );
    assert_eq!(
        check_ip("fec0::1".parse().unwrap(), true, &[])
            .unwrap_err()
            .1,
        IpBlockReason::LinkLocalOrMetadata
    );

    // P1-3: TlsMode::Required rejects plaintext HTTP even for an allowlisted origin
    let mut opts = TargetRemoteBrowserOptions {
        url: "http://app.example.com/".to_owned(),
        allowed_origins: vec!["http://app.example.com".to_owned()],
        ..Default::default()
    };
    opts.tls.mode = warpgate_tls::TlsMode::Required;
    let policy = EgressPolicy::from_target_options(&opts, test_session()).unwrap();
    let proxy = Arc::new(EgressProxy::new(policy).unwrap());
    let (mut client, server) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let _ = proxy.handle_stream(server).await;
    });
    client
        .write_all(b"GET http://app.example.com/ HTTP/1.1\r\nHost: app.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 403 Forbidden"),
        "expected 403 when tls.mode is Required on HTTP, got {resp_str}"
    );
}

// ---------------------------------------------------------------------------
// Wildcard subdomain origin allowlist unit & end-to-end tests
// ---------------------------------------------------------------------------

#[test]
fn wildcard_origin_allowlist_matching_and_validation() {
    // 1. Exact non-wildcard origin preserves strict exact matching (no implicit subdomains).
    let exact_only = OriginAllowlist::from_strings(["https://orange.com"]).unwrap();
    assert_eq!(exact_only.len(), 1);
    assert!(!exact_only.is_empty());
    assert!(exact_only.is_allowed(&NormalizedOrigin::parse_origin("https://orange.com").unwrap()));
    assert!(
        !exact_only.is_allowed(&NormalizedOrigin::parse_origin("https://tutu.orange.com").unwrap())
    );
    assert!(
        !exact_only.is_allowed(&NormalizedOrigin::parse_origin("https://a.b.orange.com").unwrap())
    );

    // 2. Wildcard origin matches subdomains only (same scheme & port), not apex, suffix-spoofed,
    //    different scheme, or different port.
    let wildcard_only = OriginAllowlist::from_strings([
        "https://*.ORANGE.com",
        "https://*.s.woopic.com",
        "https://*.myorg.co.uk:8443",
    ])
    .unwrap();
    assert_eq!(wildcard_only.len(), 3);
    assert!(!wildcard_only.is_empty());

    assert!(
        wildcard_only
            .is_allowed(&NormalizedOrigin::parse_origin("https://tutu.orange.com").unwrap())
    );
    assert!(
        wildcard_only
            .is_allowed(&NormalizedOrigin::parse_origin("https://a.b.orange.com").unwrap())
    );
    assert!(
        wildcard_only
            .is_allowed(&NormalizedOrigin::parse_origin("https://cdn.s.woopic.com").unwrap())
    );
    assert!(
        wildcard_only
            .is_allowed(&NormalizedOrigin::parse_origin("https://app.myorg.co.uk:8443").unwrap())
    );

    assert!(
        !wildcard_only.is_allowed(&NormalizedOrigin::parse_origin("https://orange.com").unwrap())
    );
    assert!(
        !wildcard_only
            .is_allowed(&NormalizedOrigin::parse_origin("https://evilorange.com").unwrap())
    );
    assert!(
        !wildcard_only
            .is_allowed(&NormalizedOrigin::parse_origin("http://tutu.orange.com").unwrap())
    );
    assert!(
        !wildcard_only
            .is_allowed(&NormalizedOrigin::parse_origin("https://tutu.orange.com:8443").unwrap())
    );
    assert!(
        !wildcard_only.is_allowed(&NormalizedOrigin::parse_origin("https://s.woopic.com").unwrap())
    );
    assert!(
        !wildcard_only
            .is_allowed(&NormalizedOrigin::parse_origin("https://app.myorg.co.uk").unwrap())
    );

    // Combining exact apex + wildcard allows both apex and subdomains, and len() counts both.
    let combined =
        OriginAllowlist::from_strings(["https://orange.com", "https://*.orange.com"]).unwrap();
    assert_eq!(combined.len(), 2);
    assert!(combined.is_allowed(&NormalizedOrigin::parse_origin("https://orange.com").unwrap()));
    assert!(
        combined.is_allowed(&NormalizedOrigin::parse_origin("https://tutu.orange.com").unwrap())
    );

    // Empty allowlist check.
    let empty = OriginAllowlist::new();
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);

    // 3. Invalid wildcards, single-label TLDs, IP literals, and multi-tenant/public-suffix
    //    domains must all fail closed with EgressProxyError::InvalidOrigin.
    let rejected = [
        "https://*",
        "https://*.",
        "https://foo.*.com",
        "https://*foo.com",
        "https://a*b.com",
        "https://*.*.orange.com",
        "https://*.com",
        "https://*.localhost",
        "https://*.orange.com.",
        "https://*..orange.com",
        "https://*.orange..com",
        "https://*.1.2.3.4",
        "https://*.127.0.0.1",
        "https://*.[2001:db8::1]",
        "https://*.co.uk",
        "https://*.CO.UK",
        "https://*.com.au",
        "https://*.org.uk",
        "https://*.gov.uk",
        "https://*.ac.uk",
        "https://*.github.io",
        "https://*.gitlab.io",
        "https://*.herokuapp.com",
        "https://*.cloudfront.net",
        "https://*.s3.amazonaws.com",
        "https://*.amazonaws.com",
        "https://*.azurewebsites.net",
        "https://*.pages.dev",
        "https://*.workers.dev",
        "https://*.vercel.app",
        "https://*.netlify.app",
        "https://*.appspot.com",
        "https://*.blogspot.com",
        "https://*.firebaseapp.com",
        "https://*.web.app",
        "https://*.fly.dev",
        "https://*.onrender.com",
        "https://*.r2.dev",
        "https://*.ngrok.io",
        "https://*.ngrok-free.app",
        "https://*.co.jp",
        "https://*.com.br",
        "https://*.co.nz",
        "https://*.trycloudflare.com",
        "https://*.nip.io",
        "https://*.sslip.io",
        "https://*.duckdns.org",
        "https://*.storage.googleapis.com",
        "https://*.blob.core.windows.net",
        "https://user:pass@*.orange.com",
        "https://*.orange.com/path",
        "https://*.orange.com?q=1",
        "https://*.orange.com#frag",
        "https://*.orange.com:0",
        "ftp://*.orange.com",
    ];

    for bad in rejected {
        let res = OriginAllowlist::from_strings([bad]);
        assert!(
            matches!(res, Err(EgressProxyError::InvalidOrigin { .. })),
            "expected InvalidOrigin for {bad:?}, got {res:?}"
        );
    }

    // NormalizedOrigin::parse_origin itself must reject any '*' in host.
    assert!(matches!(
        NormalizedOrigin::parse_origin("https://*.orange.com"),
        Err(EgressProxyError::InvalidOrigin { .. })
    ));
}

#[tokio::test]
async fn egress_proxy_enforces_wildcard_origins_for_http_and_connect() {
    let (http_addr, _seen) = spawn_mock_http_server("wildcard-http-ok").await;

    let sub_bundle = TestCertBundle::generate("Wildcard Test CA", "tutu.orange.com");
    let https_addr =
        spawn_mock_https_server(sub_bundle.server_config(), "wildcard-connect-ok").await;

    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 55));
    let dns = Arc::new(MockDnsResolver::new());
    dns.add_host("portal.example.com", vec![public_ip]);
    dns.add_host("tutu.orange.com", vec![public_ip]);
    dns.add_host("a.b.orange.com", vec![public_ip]);
    dns.add_host("orange.com", vec![public_ip]);
    dns.add_host("evilorange.com", vec![public_ip]);

    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(public_ip, 80), http_addr);
    connector.map_addr(SocketAddr::new(public_ip, 443), https_addr);

    let options = TargetRemoteBrowserOptions {
        url: "https://portal.example.com/start".to_owned(),
        allowed_origins: vec![
            "http://*.orange.com".to_owned(),
            "https://*.orange.com".to_owned(),
        ],
        allow_private_egress: false,
        tls: Tls {
            verify: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let policy = EgressPolicy::from_target_options(&options, test_session()).unwrap();
    let proxy = Arc::new(
        EgressProxy::with_resolver_and_connector(policy, dns.clone(), connector.clone()).unwrap(),
    );

    // 1. HTTP GET to nested wildcard subdomain -> 200 OK.
    let (mut c_http, s_http) = tokio::io::duplex(8192);
    let p = Arc::clone(&proxy);
    let t = tokio::spawn(async move { p.handle_stream(s_http).await });
    c_http
        .write_all(b"GET http://a.b.orange.com/asset HTTP/1.1\r\nHost: a.b.orange.com\r\n\r\n")
        .await
        .unwrap();
    let mut http_resp = Vec::new();
    c_http.read_to_end(&mut http_resp).await.unwrap();
    t.await.unwrap().unwrap();
    let http_resp_str = String::from_utf8(http_resp).unwrap();
    assert!(
        http_resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
        "{http_resp_str}"
    );
    assert!(http_resp_str.ends_with("wildcard-http-ok"));

    // 2. HTTPS CONNECT to wildcard subdomain with matching SNI -> 200 OK end-to-end TLS tunnel.
    let (mut c_tls, s_tls) = tokio::io::duplex(32_768);
    let p = Arc::clone(&proxy);
    let t = tokio::spawn(async move { p.handle_stream(s_tls).await });
    c_tls
        .write_all(b"CONNECT tutu.orange.com:443 HTTP/1.1\r\nHost: tutu.orange.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut established = [0u8; 39];
    c_tls.read_exact(&mut established).await.unwrap();
    assert_eq!(&established, b"HTTP/1.1 200 Connection Established\r\n\r\n");

    let tls_client_cfg = TestCertBundle::client_config_trusting_ca(sub_bundle.ca_der.clone());
    let server_name = ServerName::try_from("tutu.orange.com".to_owned()).unwrap();
    let mut tls_stream = TlsConnector::from(tls_client_cfg)
        .connect(server_name, c_tls)
        .await
        .unwrap();
    tls_stream
        .write_all(b"GET /ok HTTP/1.1\r\nHost: tutu.orange.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut tls_body = Vec::new();
    tls_stream.read_to_end(&mut tls_body).await.unwrap();
    drop(tls_stream);
    let _ = t.await.unwrap();
    assert!(
        String::from_utf8(tls_body)
            .unwrap()
            .ends_with("wildcard-connect-ok")
    );

    // 3. Denied requests (apex domain, suffix-spoofed domain, wrong port) -> 403 BEFORE DNS/connect.
    let lookups_before = dns.lookup_count();
    let connects_before = connector.connect_calls().len();

    for raw_req in [
        "GET http://orange.com/ HTTP/1.1\r\nHost: orange.com\r\n\r\n",
        "GET http://evilorange.com/ HTTP/1.1\r\nHost: evilorange.com\r\n\r\n",
        "CONNECT orange.com:443 HTTP/1.1\r\nHost: orange.com:443\r\n\r\n",
        "CONNECT evilorange.com:443 HTTP/1.1\r\nHost: evilorange.com:443\r\n\r\n",
        "CONNECT tutu.orange.com:8443 HTTP/1.1\r\nHost: tutu.orange.com:8443\r\n\r\n",
    ] {
        let (mut c_deny, s_deny) = tokio::io::duplex(4096);
        let p = Arc::clone(&proxy);
        let t = tokio::spawn(async move { p.handle_stream(s_deny).await });
        c_deny.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        c_deny.read_to_end(&mut resp).await.unwrap();
        assert!(
            matches!(t.await.unwrap(), Err(EgressProxyError::OriginNotAllowed(_))),
            "expected OriginNotAllowed for {raw_req:?}"
        );
        assert!(
            String::from_utf8(resp)
                .unwrap()
                .starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "expected 403 for {raw_req:?}"
        );
    }

    assert_eq!(dns.lookup_count(), lookups_before);
    assert_eq!(connector.connect_calls().len(), connects_before);
}
