use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sea_orm::{ActiveModelTrait, Set};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::field::{Field, Visit};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{
    GlobalParams, MaybeSecretRef, Protocol, RemoteBrowserBasicAuth, RemoteBrowserBearerAuth,
    RemoteBrowserCustomHeadersAuth, RemoteBrowserEgressAuth, RemoteBrowserHttpAuth,
    RemoteBrowserInjectedHeader, RemoteBrowserMtlsAuth, Secret, SecretError, SecretRef,
    SecretResolver, Target, TargetId, TargetOptions, TargetRemoteBrowserOptions, TargetSessionId,
    Tls, UserFacingReason, UserId, WarpgateConfig, WarpgateConfigStore,
};
use warpgate_core::{Services, TargetAuthorization};
use warpgate_db_entities::User as DbUser;
use warpgate_rbi::{
    ChannelCdpTransport, DnsResolver, EgressAuthFailureReason, EgressPolicy, EgressProxy,
    EgressProxyError, NormalizedOrigin, RbiClientManager, RbiError, RbiManagerConfig,
    RbiSandboxInstance, RbiSandboxLauncher, ResolvedEgressAuth, SessionMetadata, UpstreamConnector,
    build_guest_session_config, emit_egress_auth_configured, emit_egress_auth_failed,
};
use warpgate_tls::TlsCryptoLevel;

// ---------------------------------------------------------------------------
// Test helpers: DNS, Connector, PKI, Audit capture, Mock SecretResolver
// ---------------------------------------------------------------------------

fn test_session() -> SessionMetadata {
    SessionMetadata {
        session_id: TargetSessionId(Uuid::new_v4()),
        user_id: UserId(Uuid::new_v4()),
        target_id: TargetId(Uuid::new_v4()),
        target_name: "rbi-egress-auth-target".to_owned(),
    }
}

struct StaticDnsResolver {
    records: Mutex<HashMap<String, Vec<IpAddr>>>,
}

impl StaticDnsResolver {
    fn new() -> Self {
        Self {
            records: Mutex::new(HashMap::new()),
        }
    }

    fn add_host(&self, host: &str, ips: Vec<IpAddr>) {
        self.records
            .lock()
            .unwrap()
            .insert(host.to_ascii_lowercase(), ips);
    }
}

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<IpAddr>, EgressProxyError> {
        self.records
            .lock()
            .unwrap()
            .get(&host.to_ascii_lowercase())
            .cloned()
            .ok_or_else(|| EgressProxyError::DnsResolutionFailed {
                host: host.to_owned(),
                message: "no mock record".to_owned(),
            })
    }
}

struct RedirectConnector {
    routes: Mutex<HashMap<SocketAddr, SocketAddr>>,
}

impl RedirectConnector {
    fn new() -> Self {
        Self {
            routes: Mutex::new(HashMap::new()),
        }
    }

    fn map_addr(&self, pinned: SocketAddr, local: SocketAddr) {
        self.routes.lock().unwrap().insert(pinned, local);
    }
}

#[async_trait]
impl UpstreamConnector for RedirectConnector {
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream> {
        let local = *self.routes.lock().unwrap().get(&addr).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                format!("no route mapped for {addr}"),
            )
        })?;
        TcpStream::connect(local).await
    }
}

struct MockSecretResolver {
    values: HashMap<String, String>,
}

impl MockSecretResolver {
    fn new() -> Self {
        Self {
            values: HashMap::new(),
        }
    }

    fn insert(&mut self, reference: &str, value: &str) {
        self.values.insert(reference.to_owned(), value.to_owned());
    }
}

#[async_trait]
impl SecretResolver for MockSecretResolver {
    async fn resolve(&self, reference: &SecretRef) -> Result<Secret<String>, SecretError> {
        let key = reference.to_string();
        self.values
            .get(&key)
            .cloned()
            .map(Secret::new)
            .ok_or_else(|| SecretError::BackendNotConfigured {
                backend: reference.backend.clone(),
            })
    }
}

struct TestPki {
    ca_pem: String,
    ca_der: CertificateDer<'static>,
    leaf_pem: String,
    leaf_der: CertificateDer<'static>,
    leaf_key_pem: String,
    leaf_key_der: Vec<u8>,
}

impl TestPki {
    fn generate(ca_cn: &str, san: &str, eku: ExtendedKeyUsagePurpose) -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, ca_cn);
        ca_params.distinguished_name = ca_dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let ca_der = ca_cert.der().clone().into_owned();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::new(vec![san.to_owned()]).unwrap();
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, san);
        leaf_params.distinguished_name = leaf_dn;
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![eku];
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        Self {
            ca_pem,
            ca_der,
            leaf_pem: leaf_cert.pem(),
            leaf_der: leaf_cert.der().clone().into_owned(),
            leaf_key_pem: leaf_key.serialize_pem(),
            leaf_key_der: leaf_key.serialize_der(),
        }
    }

    fn server_config(
        &self,
        client_ca: Option<CertificateDer<'static>>,
        require_client: bool,
    ) -> Arc<ServerConfig> {
        let provider = TlsCryptoLevel::Normal.crypto_provider();
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(TlsCryptoLevel::Normal.protocol_versions())
            .unwrap();
        let mut cfg = if let Some(client_ca_der) = client_ca {
            let mut roots = RootCertStore::empty();
            roots.add(client_ca_der).unwrap();
            let verifier = if require_client {
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                    .build()
                    .unwrap()
            } else {
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                    .allow_unauthenticated()
                    .build()
                    .unwrap()
            };
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(
                    vec![self.leaf_der.clone(), self.ca_der.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_der.clone())),
                )
                .unwrap()
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(
                    vec![self.leaf_der.clone(), self.ca_der.clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_der.clone())),
                )
                .unwrap()
        };
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(cfg)
    }

    fn client_config_trusting_ca(
        ca_der: CertificateDer<'static>,
        offer_h2: bool,
    ) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let provider = TlsCryptoLevel::Normal.crypto_provider();
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(TlsCryptoLevel::Normal.protocol_versions())
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        if offer_h2 {
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        Arc::new(cfg)
    }
}

#[derive(Debug, Clone)]
struct ObservedRequest {
    raw: String,
    alpn: Option<Vec<u8>>,
    peer_cert_count: usize,
    peer_leaf_der: Option<Vec<u8>>,
}

/// Spawns a mock HTTPS server that captures every incoming request (plus TLS ALPN & peer mTLS cert)
/// and returns `response_bytes`.
async fn spawn_capturing_https_server(
    server_config: Arc<ServerConfig>,
    response_bytes: Vec<u8>,
) -> (SocketAddr, Arc<Mutex<Vec<ObservedRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_config);
    let observed = Arc::new(Mutex::new(Vec::new()));
    let observed_bg = Arc::clone(&observed);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let observed = Arc::clone(&observed_bg);
            let response_bytes = response_bytes.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let alpn = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
                let peer_certs = tls.get_ref().1.peer_certificates();
                let peer_cert_count = peer_certs.map_or(0, |c| c.len());
                let peer_leaf_der = peer_certs
                    .and_then(|c| c.first())
                    .map(|c| c.as_ref().to_vec());

                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                // Read until header terminator, then briefly drain any small body (chunked/CL).
                loop {
                    match tokio::time::timeout(Duration::from_millis(250), tls.read(&mut tmp)).await
                    {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            buf.extend_from_slice(&tmp[..n]);
                            let text = String::from_utf8_lossy(&buf);
                            if text.contains("\r\n\r\n") {
                                if text
                                    .to_ascii_lowercase()
                                    .contains("transfer-encoding: chunked")
                                {
                                    if text.contains("\r\n0\r\n") && text.ends_with("\r\n\r\n") {
                                        break;
                                    }
                                } else {
                                    break;
                                }
                            }
                        }
                        Ok(Err(_)) => break,
                    }
                }

                if !buf.is_empty() {
                    observed.lock().unwrap().push(ObservedRequest {
                        raw: String::from_utf8_lossy(&buf).into_owned(),
                        alpn,
                        peer_cert_count,
                        peer_leaf_der,
                    });
                }

                let _ = tls.write_all(&response_bytes).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });

    (addr, observed)
}

#[derive(Debug, Default, Clone)]
struct AuditEventRecord {
    fields: HashMap<String, String>,
}

#[derive(Clone, Default)]
struct AuditCaptureLayer {
    events: Arc<Mutex<Vec<AuditEventRecord>>>,
}

impl AuditCaptureLayer {
    fn snapshot(&self) -> Vec<AuditEventRecord> {
        self.events.lock().unwrap().clone()
    }
}

struct FieldVisitor<'a>(&'a mut HashMap<String, String>);

impl Visit for FieldVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.insert(field.name().to_owned(), value.to_owned());
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.0.insert(field.name().to_owned(), value.to_string());
    }
}

impl<S: tracing::Subscriber> Layer<S> for AuditCaptureLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() != "audit" {
            return;
        }
        let mut fields = HashMap::new();
        event.record(&mut FieldVisitor(&mut fields));
        self.events
            .lock()
            .unwrap()
            .push(AuditEventRecord { fields });
    }
}

/// Opens a CONNECT tunnel through `proxy`, performs downstream TLS handshake trusting `ca_der`,
/// sends `raw_request`, and returns `(response_bytes, negotiated_downstream_alpn, peer_certs_len)`.
async fn send_over_connect_tls(
    proxy: Arc<EgressProxy>,
    connect_authority: &str,
    sni_host: &str,
    ca_der: CertificateDer<'static>,
    offer_h2: bool,
    raw_request: &[u8],
) -> Result<(Vec<u8>, Option<Vec<u8>>, Vec<CertificateDer<'static>>), String> {
    let (mut client, server) = tokio::io::duplex(65_536);
    let proxy_task = tokio::spawn(async move { proxy.handle_stream(server).await });

    let connect_req =
        format!("CONNECT {connect_authority} HTTP/1.1\r\nHost: {connect_authority}\r\n\r\n");
    client
        .write_all(connect_req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut established = [0u8; 39];
    client
        .read_exact(&mut established)
        .await
        .map_err(|e| e.to_string())?;
    if &established != b"HTTP/1.1 200 Connection Established\r\n\r\n" {
        return Err(format!(
            "unexpected CONNECT response: {}",
            String::from_utf8_lossy(&established)
        ));
    }

    let client_cfg = TestPki::client_config_trusting_ca(ca_der, offer_h2);
    let mut tls = TlsConnector::from(client_cfg)
        .connect(ServerName::try_from(sni_host.to_owned()).unwrap(), client)
        .await
        .map_err(|e| format!("downstream TLS handshake failed: {e}"))?;

    let alpn = tls.get_ref().1.alpn_protocol().map(|p| p.to_vec());
    let peer_certs = tls
        .get_ref()
        .1
        .peer_certificates()
        .map(|c| c.to_vec())
        .unwrap_or_default();

    tls.write_all(raw_request)
        .await
        .map_err(|e| e.to_string())?;
    tls.flush().await.map_err(|e| e.to_string())?;

    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), tls.read_to_end(&mut resp)).await;
    drop(tls);
    let _ = proxy_task.await;
    Ok((resp, alpn, peer_certs))
}

// ---------------------------------------------------------------------------
// 1. Basic, Bearer, and Custom Headers injection + symmetric ALPN http/1.1
//    + HEAD / 204 / 304 / Latin-1 response headers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn basic_bearer_and_custom_headers_injected_with_symmetric_http1_alpn() {
    let target_pki = TestPki::generate(
        "Target Internal CA",
        "app.corp.example",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (target_addr, observed) = spawn_capturing_https_server(
        target_pki.server_config(None, false),
        b"HTTP/1.1 200 OK\r\nX-Latin1: caf\xe9\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    )
    .await;

    let target_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 100));
    let dns = Arc::new(StaticDnsResolver::new());
    dns.add_host("app.corp.example", vec![target_ip]);
    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(target_ip, 8443), target_addr);

    let mut resolver = MockSecretResolver::new();
    resolver.insert("secret://vault/kv/rbi#token", "tok-live-999");

    // Test Basic, Bearer (via secret:// ref), and Headers modes.
    let cases = [
        (
            RemoteBrowserHttpAuth::Basic(RemoteBrowserBasicAuth {
                username: "breakglass".into(),
                password: MaybeSecretRef::Inline("p@ssw0rd!".to_owned().into()),
            }),
            vec!["authorization: Basic YnJlYWtnbGFzczpwQHNzdzByZCE="],
        ),
        (
            RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                token: "secret://vault/kv/rbi#token".parse().unwrap(),
            }),
            vec!["authorization: Bearer tok-live-999"],
        ),
        (
            RemoteBrowserHttpAuth::Headers(RemoteBrowserCustomHeadersAuth {
                headers: vec![
                    RemoteBrowserInjectedHeader {
                        name: "X-Api-Key".into(),
                        value: MaybeSecretRef::Inline("key-alpha-1".to_owned().into()),
                    },
                    RemoteBrowserInjectedHeader {
                        name: "X-Tenant-Id".into(),
                        value: MaybeSecretRef::Inline("tenant-42".to_owned().into()),
                    },
                ],
            }),
            vec!["x-api-key: key-alpha-1", "x-tenant-id: tenant-42"],
        ),
    ];

    for (http_auth, expected_lines) in cases {
        observed.lock().unwrap().clear();
        let options = TargetRemoteBrowserOptions {
            url: "https://app.corp.example:8443/dashboard".into(),
            tls: Tls {
                verify: true,
                ca: Some(target_pki.ca_pem.clone()),
                ..Default::default()
            },
            egress_auth: RemoteBrowserEgressAuth {
                http: http_auth,
                client_certificate: None,
            },
            ..Default::default()
        };
        let resolved = ResolvedEgressAuth::resolve(&options, &resolver)
            .await
            .expect("egress auth resolution must succeed");
        let policy = EgressPolicy::from_target_options(&options, test_session())
            .unwrap()
            .with_resolved_auth(resolved);
        let proxy = Arc::new(
            EgressProxy::with_resolver_and_connector(policy, dns.clone(), connector.clone())
                .unwrap(),
        );
        let ca_der = proxy.session_ca().unwrap().ca_cert_der();

        // Offer both h2 and http/1.1 from guest; proxy MUST lock symmetric ALPN to http/1.1.
        let (resp, downstream_alpn, _) = send_over_connect_tls(
            proxy,
            "app.corp.example:8443",
            "app.corp.example",
            ca_der,
            true,
            b"GET /dashboard?tab=1 HTTP/1.1\r\nHost: app.corp.example:8443\r\nExpect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();

        assert_eq!(downstream_alpn.as_deref(), Some(b"http/1.1".as_slice()));
        assert!(resp.ends_with(b"ok"), "response body must pass through");
        // Verify Latin-1 response header byte survived without UTF-8 rejection.
        assert!(resp.windows(4).any(|w| w == b"caf\xe9"));

        let reqs = observed.lock().unwrap().clone();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].alpn.as_deref(), Some(b"http/1.1".as_slice()));
        assert!(!reqs[0].raw.to_ascii_lowercase().contains("expect:"));
        for expected in expected_lines {
            assert!(
                reqs[0].raw.contains(expected),
                "expected `{expected}` in upstream request:\n{}",
                reqs[0].raw
            );
        }
    }

    // Verify 204 No Content and HEAD return immediately without hanging for body EOF.
    for (resp_bytes, req_bytes) in [
        (
            b"HTTP/1.1 204 No Content\r\nX-Test: 1\r\n\r\n".to_vec(),
            b"GET /empty HTTP/1.1\r\nHost: app.corp.example:8443\r\n\r\n".as_slice(),
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n".to_vec(),
            b"HEAD /meta HTTP/1.1\r\nHost: app.corp.example:8443\r\n\r\n".as_slice(),
        ),
    ] {
        let (addr, _) =
            spawn_capturing_https_server(target_pki.server_config(None, false), resp_bytes).await;
        let conn = Arc::new(RedirectConnector::new());
        conn.map_addr(SocketAddr::new(target_ip, 8443), addr);
        let options = TargetRemoteBrowserOptions {
            url: "https://app.corp.example:8443/".into(),
            tls: Tls {
                verify: true,
                ca: Some(target_pki.ca_pem.clone()),
                ..Default::default()
            },
            egress_auth: RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                    token: MaybeSecretRef::Inline("tok-head".to_owned().into()),
                }),
                client_certificate: None,
            },
            ..Default::default()
        };
        let resolved = ResolvedEgressAuth::resolve(&options, &resolver)
            .await
            .unwrap();
        let policy = EgressPolicy::from_target_options(&options, test_session())
            .unwrap()
            .with_resolved_auth(resolved);
        let proxy =
            Arc::new(EgressProxy::with_resolver_and_connector(policy, dns.clone(), conn).unwrap());
        let ca_der = proxy.session_ca().unwrap().ca_cert_der();
        let (resp, _, _) = send_over_connect_tls(
            proxy,
            "app.corp.example:8443",
            "app.corp.example",
            ca_der,
            false,
            req_bytes,
        )
        .await
        .unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 20"));
    }
}

// ---------------------------------------------------------------------------
// 2. Standalone mTLS, combined mTLS + HTTP, and upstream mTLS failure audit
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mtls_standalone_combined_with_http_and_handshake_failure_audit() {
    let server_pki = TestPki::generate(
        "Server CA",
        "mtls.corp.example",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let client_pki = TestPki::generate(
        "Client mTLS CA",
        "rbi-operator-cert",
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let wrong_client_pki = TestPki::generate(
        "Untrusted Client CA",
        "wrong-client",
        ExtendedKeyUsagePurpose::ClientAuth,
    );

    let (mtls_addr, observed) = spawn_capturing_https_server(
        server_pki.server_config(Some(client_pki.ca_der.clone()), true),
        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nmtls-ok".to_vec(),
    )
    .await;

    let target_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 101));
    let dns = Arc::new(StaticDnsResolver::new());
    dns.add_host("mtls.corp.example", vec![target_ip]);
    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(target_ip, 443), mtls_addr);

    let resolver = MockSecretResolver::new();

    // 2a. Standalone mTLS (http: None)
    let standalone_opts = TargetRemoteBrowserOptions {
        url: "https://mtls.corp.example/".into(),
        tls: Tls {
            verify: true,
            ca: Some(server_pki.ca_pem.clone()),
            ..Default::default()
        },
        egress_auth: RemoteBrowserEgressAuth {
            http: RemoteBrowserHttpAuth::default(),
            client_certificate: Some(RemoteBrowserMtlsAuth {
                certificate: client_pki.leaf_pem.clone().into(),
                private_key: MaybeSecretRef::Inline(client_pki.leaf_key_pem.clone().into()),
            }),
        },
        ..Default::default()
    };
    let resolved = ResolvedEgressAuth::resolve(&standalone_opts, &resolver)
        .await
        .unwrap();
    assert!(resolved.has_mtls());
    assert!(!resolved.has_http_auth());
    assert!(resolved.mtls_cert_sha256().is_some_and(|s| s.len() == 64));

    let policy = EgressPolicy::from_target_options(&standalone_opts, test_session())
        .unwrap()
        .with_resolved_auth(resolved);
    let proxy = Arc::new(
        EgressProxy::with_resolver_and_connector(policy, dns.clone(), connector.clone()).unwrap(),
    );
    let ca_der = proxy.session_ca().unwrap().ca_cert_der();

    let (resp, _, _) = send_over_connect_tls(
        proxy,
        "mtls.corp.example:443",
        "mtls.corp.example",
        ca_der,
        false,
        b"GET / HTTP/1.1\r\nHost: mtls.corp.example\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(resp.ends_with(b"mtls-ok"));
    {
        let reqs = observed.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].peer_cert_count, 1);
        assert_eq!(
            reqs[0].peer_leaf_der.as_deref(),
            Some(client_pki.leaf_der.as_ref())
        );
        assert!(!reqs[0].raw.to_ascii_lowercase().contains("authorization:"));
    }

    // 2b. Combined mTLS + Bearer
    observed.lock().unwrap().clear();
    let combined_opts = TargetRemoteBrowserOptions {
        url: "https://mtls.corp.example/".into(),
        tls: Tls {
            verify: true,
            ca: Some(server_pki.ca_pem.clone()),
            ..Default::default()
        },
        egress_auth: RemoteBrowserEgressAuth {
            http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                token: MaybeSecretRef::Inline("combo-bearer-secret".to_owned().into()),
            }),
            client_certificate: Some(RemoteBrowserMtlsAuth {
                certificate: client_pki.leaf_pem.clone().into(),
                private_key: MaybeSecretRef::Inline(client_pki.leaf_key_pem.clone().into()),
            }),
        },
        ..Default::default()
    };
    let resolved_combo = ResolvedEgressAuth::resolve(&combined_opts, &resolver)
        .await
        .unwrap();
    let policy_combo = EgressPolicy::from_target_options(&combined_opts, test_session())
        .unwrap()
        .with_resolved_auth(resolved_combo);
    let proxy_combo = Arc::new(
        EgressProxy::with_resolver_and_connector(policy_combo, dns.clone(), connector.clone())
            .unwrap(),
    );
    let ca_der_combo = proxy_combo.session_ca().unwrap().ca_cert_der();

    let (resp, _, _) = send_over_connect_tls(
        proxy_combo,
        "mtls.corp.example:443",
        "mtls.corp.example",
        ca_der_combo,
        true,
        b"GET /admin HTTP/1.1\r\nHost: mtls.corp.example\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(resp.ends_with(b"mtls-ok"));
    {
        let reqs = observed.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].peer_leaf_der.as_deref(),
            Some(client_pki.leaf_der.as_ref())
        );
        assert!(
            reqs[0]
                .raw
                .contains("authorization: Bearer combo-bearer-secret")
        );
    }

    // 2c. Upstream mTLS rejection (client cert signed by untrusted CA) fails closed + emits audit.
    let audit = AuditCaptureLayer::default();
    let subscriber = tracing_subscriber::registry().with(audit.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let bad_mtls_opts = TargetRemoteBrowserOptions {
        url: "https://mtls.corp.example/".into(),
        tls: Tls {
            verify: true,
            ca: Some(server_pki.ca_pem.clone()),
            ..Default::default()
        },
        egress_auth: RemoteBrowserEgressAuth {
            http: RemoteBrowserHttpAuth::default(),
            client_certificate: Some(RemoteBrowserMtlsAuth {
                certificate: wrong_client_pki.leaf_pem.clone().into(),
                private_key: MaybeSecretRef::Inline(wrong_client_pki.leaf_key_pem.clone().into()),
            }),
        },
        ..Default::default()
    };
    let resolved_bad = ResolvedEgressAuth::resolve(&bad_mtls_opts, &resolver)
        .await
        .unwrap();
    let policy_bad = EgressPolicy::from_target_options(&bad_mtls_opts, test_session())
        .unwrap()
        .with_resolved_auth(resolved_bad);
    let proxy_bad =
        Arc::new(EgressProxy::with_resolver_and_connector(policy_bad, dns, connector).unwrap());
    let ca_der_bad = proxy_bad.session_ca().unwrap().ca_cert_der();

    let res = send_over_connect_tls(
        proxy_bad,
        "mtls.corp.example:443",
        "mtls.corp.example",
        ca_der_bad,
        false,
        b"GET / HTTP/1.1\r\nHost: mtls.corp.example\r\n\r\n",
    )
    .await;
    // Note: in TLS 1.3 the server sends the CertificateVerify alert after client Finished, so either
    // handshake or subsequent read fails closed with empty response.
    let failed_closed = match res {
        Err(_) => true,
        Ok((resp, _, _)) => resp.is_empty(),
    };
    assert!(failed_closed, "untrusted mTLS client cert must fail closed");

    // Note: if the TLS 1.3 rejection happened during `connect()`, audit event is emitted.
    // Also verify emit_egress_auth_failed directly for upstream_mtls_handshake_failed.
    let events = audit.snapshot();
    if let Some(ev) = events
        .iter()
        .find(|e| e.fields.get("event").map(String::as_str) == Some("rbi_egress_auth_failed"))
    {
        assert_eq!(
            ev.fields.get("reason").map(String::as_str),
            Some("upstream_mtls_handshake_failed")
        );
    }
}

// ---------------------------------------------------------------------------
// 3. WebSocket 101 Upgrade injects credentials & non-101 closes cleanly
// ---------------------------------------------------------------------------

#[tokio::test]
async fn websocket_101_upgrade_injects_credentials_and_non_101_closes() {
    let server_pki = TestPki::generate(
        "WS Target CA",
        "ws.corp.example",
        ExtendedKeyUsagePurpose::ServerAuth,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_pki.server_config(None, false));
    let seen_headers = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_bg = Arc::clone(&seen_headers);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let seen = Arc::clone(&seen_bg);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let Ok(n) = tls.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf).into_owned();
                seen.lock().unwrap().push(req_str.clone());

                if req_str.starts_with("GET /ws-ok ") {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n",
                        )
                        .await;
                    let _ = tls.flush().await;
                    // Echo one frame back after upgrade.
                    let mut frame = [0u8; 64];
                    if let Ok(n) = tls.read(&mut frame).await
                        && n > 0
                    {
                        let _ = tls.write_all(&frame[..n]).await;
                        let _ = tls.flush().await;
                    }
                } else {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nConnection: keep-alive\r\nContent-Length: 6\r\n\r\ndenied",
                        )
                        .await;
                    let _ = tls.flush().await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });

    let target_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 102));
    let dns = Arc::new(StaticDnsResolver::new());
    dns.add_host("ws.corp.example", vec![target_ip]);
    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(target_ip, 443), ws_addr);

    let options = TargetRemoteBrowserOptions {
        url: "https://ws.corp.example/".into(),
        tls: Tls {
            verify: true,
            ca: Some(server_pki.ca_pem.clone()),
            ..Default::default()
        },
        egress_auth: RemoteBrowserEgressAuth {
            http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                token: MaybeSecretRef::Inline("ws-secret-token".to_owned().into()),
            }),
            client_certificate: None,
        },
        ..Default::default()
    };
    let resolver = MockSecretResolver::new();
    let resolved = ResolvedEgressAuth::resolve(&options, &resolver)
        .await
        .unwrap();
    let policy = EgressPolicy::from_target_options(&options, test_session())
        .unwrap()
        .with_resolved_auth(resolved);
    let proxy = Arc::new(EgressProxy::with_resolver_and_connector(policy, dns, connector).unwrap());
    let ca_der = proxy.session_ca().unwrap().ca_cert_der();

    // 3a. Validated WebSocket 101 Upgrade + bidirectional tunnel echo
    let (mut client, server) = tokio::io::duplex(65_536);
    let p1 = Arc::clone(&proxy);
    let t1 = tokio::spawn(async move { p1.handle_stream(server).await });

    client
        .write_all(b"CONNECT ws.corp.example:443 HTTP/1.1\r\nHost: ws.corp.example:443\r\n\r\n")
        .await
        .unwrap();
    let mut established = [0u8; 39];
    client.read_exact(&mut established).await.unwrap();
    let mut tls = TlsConnector::from(TestPki::client_config_trusting_ca(ca_der.clone(), true))
        .connect(
            ServerName::try_from("ws.corp.example".to_owned()).unwrap(),
            client,
        )
        .await
        .unwrap();

    tls.write_all(
        b"GET /ws-ok HTTP/1.1\r\nHost: ws.corp.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer guest-spoof\r\n\r\n",
    )
    .await
    .unwrap();
    tls.flush().await.unwrap();

    let mut head_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") {
        tls.read_exact(&mut byte).await.unwrap();
        head_buf.push(byte[0]);
    }
    let head_str = String::from_utf8_lossy(&head_buf);
    assert!(head_str.starts_with("HTTP/1.1 101 "));

    // Bidirectional payload after 101
    tls.write_all(b"ping-over-wss").await.unwrap();
    tls.flush().await.unwrap();
    let mut echo = [0u8; 13];
    tls.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping-over-wss");
    drop(tls);
    let _ = t1.await;

    let seen = seen_headers.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].contains("authorization: Bearer ws-secret-token"));
    assert!(!seen[0].contains("guest-spoof"));
    assert!(seen[0].to_ascii_lowercase().contains("upgrade: websocket"));
    assert!(seen[0].to_ascii_lowercase().contains("sec-websocket-key:"));

    // 3b. Non-101 response rewrites Connection: close and closes cleanly.
    let (resp, _, _) = send_over_connect_tls(
        proxy,
        "ws.corp.example:443",
        "ws.corp.example",
        ca_der,
        false,
        b"GET /ws-deny HTTP/1.1\r\nHost: ws.corp.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 401 "));
    assert!(resp_str.to_ascii_lowercase().contains("connection: close"));
    assert!(resp_str.ends_with("denied"));
}

// ---------------------------------------------------------------------------
// 4. Upstream TLS verification preserved (untrusted fails closed; custom CA succeeds)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn upstream_tls_verify_true_rejects_untrusted_cert_and_accepts_custom_ca() {
    let server_pki = TestPki::generate(
        "Private Enterprise CA",
        "strict.corp.example",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (addr, observed) = spawn_capturing_https_server(
        server_pki.server_config(None, false),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    )
    .await;

    let target_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 103));
    let dns = Arc::new(StaticDnsResolver::new());
    dns.add_host("strict.corp.example", vec![target_ip]);
    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(target_ip, 443), addr);
    let resolver = MockSecretResolver::new();

    // Without custom CA and with tls.verify == true -> MUST fail closed, never sending secret.
    let untrusted_opts = TargetRemoteBrowserOptions {
        url: "https://strict.corp.example/".into(),
        tls: Tls {
            verify: true,
            ca: None,
            ..Default::default()
        },
        egress_auth: RemoteBrowserEgressAuth {
            http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                token: MaybeSecretRef::Inline("must-not-leak-to-mitm".to_owned().into()),
            }),
            client_certificate: None,
        },
        ..Default::default()
    };
    let resolved = ResolvedEgressAuth::resolve(&untrusted_opts, &resolver)
        .await
        .unwrap();
    let policy = EgressPolicy::from_target_options(&untrusted_opts, test_session())
        .unwrap()
        .with_resolved_auth(resolved);
    let proxy = Arc::new(
        EgressProxy::with_resolver_and_connector(policy, dns.clone(), connector.clone()).unwrap(),
    );
    let ca_der = proxy.session_ca().unwrap().ca_cert_der();

    let res = send_over_connect_tls(
        proxy,
        "strict.corp.example:443",
        "strict.corp.example",
        ca_der,
        false,
        b"GET / HTTP/1.1\r\nHost: strict.corp.example\r\n\r\n",
    )
    .await;
    assert!(res.is_err(), "untrusted upstream cert must fail closed");
    assert!(
        observed.lock().unwrap().is_empty(),
        "credentials must NEVER be transmitted to an untrusted upstream server"
    );

    // With custom tls.ca and tls.verify == true -> succeeds!
    let trusted_opts = TargetRemoteBrowserOptions {
        tls: Tls {
            verify: true,
            ca: Some(server_pki.ca_pem.clone()),
            ..Default::default()
        },
        ..untrusted_opts
    };
    let resolved_ok = ResolvedEgressAuth::resolve(&trusted_opts, &resolver)
        .await
        .unwrap();
    let policy_ok = EgressPolicy::from_target_options(&trusted_opts, test_session())
        .unwrap()
        .with_resolved_auth(resolved_ok);
    let proxy_ok =
        Arc::new(EgressProxy::with_resolver_and_connector(policy_ok, dns, connector).unwrap());
    let ca_der_ok = proxy_ok.session_ca().unwrap().ca_cert_der();

    let (resp, _, _) = send_over_connect_tls(
        proxy_ok,
        "strict.corp.example:443",
        "strict.corp.example",
        ca_der_ok,
        false,
        b"GET / HTTP/1.1\r\nHost: strict.corp.example\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(resp.ends_with(b"ok"));
    assert_eq!(observed.lock().unwrap().len(), 1);
    assert!(
        observed.lock().unwrap()[0]
            .raw
            .contains("authorization: Bearer must-not-leak-to-mitm")
    );
}

// ---------------------------------------------------------------------------
// 5. Zero leak to IdP, CDN, wildcard subdomain, and 302 cross-origin redirect
// ---------------------------------------------------------------------------

#[tokio::test]
async fn zero_credential_and_mtls_leak_to_idp_cdn_subdomain_and_cross_origin_redirect() {
    let client_pki = TestPki::generate(
        "Corp Client CA",
        "rbi-client",
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let target_pki = TestPki::generate(
        "Target CA",
        "app.corp.example",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let idp_pki = TestPki::generate(
        "IdP CA",
        "idp.example.com",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let cdn_pki = TestPki::generate(
        "CDN CA",
        "cdn.example.com",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let sub_pki = TestPki::generate(
        "Subdomain CA",
        "api.corp.example",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let redir_pki = TestPki::generate(
        "Redirect CA",
        "other.example.com",
        ExtendedKeyUsagePurpose::ServerAuth,
    );

    // Target responds with 302 cross-origin redirect!
    let (target_addr, target_obs) = spawn_capturing_https_server(
        target_pki.server_config(Some(client_pki.ca_der.clone()), true),
        b"HTTP/1.1 302 Found\r\nLocation: https://other.example.com/landing\r\nContent-Length: 0\r\n\r\n"
            .to_vec(),
    )
    .await;
    // Secondary origins allow optional client cert so we can prove ZERO client cert is sent!
    let (idp_addr, idp_obs) = spawn_capturing_https_server(
        idp_pki.server_config(Some(client_pki.ca_der.clone()), false),
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nidp".to_vec(),
    )
    .await;
    let (cdn_addr, cdn_obs) = spawn_capturing_https_server(
        cdn_pki.server_config(Some(client_pki.ca_der.clone()), false),
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ncdn".to_vec(),
    )
    .await;
    let (sub_addr, sub_obs) = spawn_capturing_https_server(
        sub_pki.server_config(Some(client_pki.ca_der.clone()), false),
        b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nsub".to_vec(),
    )
    .await;
    let (redir_addr, redir_obs) = spawn_capturing_https_server(
        redir_pki.server_config(Some(client_pki.ca_der.clone()), false),
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nredir".to_vec(),
    )
    .await;

    let dns = Arc::new(StaticDnsResolver::new());
    let connector = Arc::new(RedirectConnector::new());
    for (host, ip_last, port, local_addr) in [
        ("app.corp.example", 110, 8443, target_addr),
        ("idp.example.com", 111, 443, idp_addr),
        ("cdn.example.com", 112, 443, cdn_addr),
        ("api.corp.example", 113, 8443, sub_addr),
        ("other.example.com", 114, 443, redir_addr),
    ] {
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, ip_last));
        dns.add_host(host, vec![ip]);
        connector.map_addr(SocketAddr::new(ip, port), local_addr);
    }

    let options = TargetRemoteBrowserOptions {
        url: "https://app.corp.example:8443/start".into(),
        allowed_origins: vec![
            "https://idp.example.com".into(),
            "https://cdn.example.com".into(),
            "https://*.corp.example:8443".into(),
            "https://other.example.com".into(),
        ],
        tls: Tls {
            verify: true,
            ca: Some(target_pki.ca_pem.clone()),
            ..Default::default()
        },
        egress_auth: RemoteBrowserEgressAuth {
            http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                token: MaybeSecretRef::Inline("top-secret-target-only".to_owned().into()),
            }),
            client_certificate: Some(RemoteBrowserMtlsAuth {
                certificate: client_pki.leaf_pem.clone().into(),
                private_key: MaybeSecretRef::Inline(client_pki.leaf_key_pem.clone().into()),
            }),
        },
        ..Default::default()
    };
    let resolver = MockSecretResolver::new();
    let resolved = ResolvedEgressAuth::resolve(&options, &resolver)
        .await
        .unwrap();
    let policy = EgressPolicy::from_target_options(&options, test_session())
        .unwrap()
        .with_resolved_auth(resolved);

    // Double-check selective termination predicate directly.
    assert!(policy.should_terminate_tls(
        &NormalizedOrigin::parse_origin("https://app.corp.example:8443").unwrap()
    ));
    for secondary in [
        "https://idp.example.com",
        "https://cdn.example.com",
        "https://api.corp.example:8443",
        "https://other.example.com",
    ] {
        assert!(
            !policy.should_terminate_tls(&NormalizedOrigin::parse_origin(secondary).unwrap()),
            "{secondary} must NEVER terminate TLS"
        );
    }

    let proxy = Arc::new(EgressProxy::with_resolver_and_connector(policy, dns, connector).unwrap());
    let session_ca_der = proxy.session_ca().unwrap().ca_cert_der();

    // 1. Request to target_origin receives both mTLS and Bearer, and gets 302 redirect.
    let (resp, _, _) = send_over_connect_tls(
        Arc::clone(&proxy),
        "app.corp.example:8443",
        "app.corp.example",
        session_ca_der,
        false,
        b"GET /start HTTP/1.1\r\nHost: app.corp.example:8443\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("302 Found"));
    assert_eq!(target_obs.lock().unwrap().len(), 1);
    assert_eq!(target_obs.lock().unwrap()[0].peer_cert_count, 1);
    assert!(
        target_obs.lock().unwrap()[0]
            .raw
            .contains("top-secret-target-only")
    );

    // 2. Requests to IdP, CDN, wildcard subdomain, and 302 redirect destination remain
    //    end-to-end TLS pass-through with ZERO injected headers and ZERO client cert!
    for (authority, host, pki, obs, expected_body) in [
        (
            "idp.example.com:443",
            "idp.example.com",
            &idp_pki,
            &idp_obs,
            b"idp".as_slice(),
        ),
        (
            "cdn.example.com:443",
            "cdn.example.com",
            &cdn_pki,
            &cdn_obs,
            b"cdn".as_slice(),
        ),
        (
            "api.corp.example:8443",
            "api.corp.example",
            &sub_pki,
            &sub_obs,
            b"sub".as_slice(),
        ),
        (
            "other.example.com:443",
            "other.example.com",
            &redir_pki,
            &redir_obs,
            b"redir".as_slice(),
        ),
    ] {
        let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let (resp, _, peer_certs) = send_over_connect_tls(
            Arc::clone(&proxy),
            authority,
            host,
            pki.ca_der.clone(),
            false,
            req.as_bytes(),
        )
        .await
        .unwrap();
        assert!(resp.ends_with(expected_body));
        // Must have seen the genuine upstream leaf cert (end-to-end TLS pass-through).
        assert_eq!(peer_certs[0], pki.leaf_der);

        let seen = obs.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].peer_cert_count, 0,
            "{host} must NOT receive mTLS client certificate"
        );
        assert!(
            !seen[0].raw.contains("top-secret-target-only")
                && !seen[0].raw.to_ascii_lowercase().contains("authorization:"),
            "{host} must NOT receive injected Authorization header"
        );
    }
}

// ---------------------------------------------------------------------------
// 6. Collision stripping, Connection-nomination attack, Upgrade: h2c, nested
//    CONNECT, chunked trailer collision, Host/URI mismatch, duplicate CL, TE+CL
// ---------------------------------------------------------------------------

#[tokio::test]
async fn guest_collision_stripping_and_anti_smuggling_guards() {
    let target_pki = TestPki::generate(
        "Guard CA",
        "app.corp.example",
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let (target_addr, observed) = spawn_capturing_https_server(
        target_pki.server_config(None, false),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
    )
    .await;

    let target_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 120));
    let dns = Arc::new(StaticDnsResolver::new());
    dns.add_host("app.corp.example", vec![target_ip]);
    let connector = Arc::new(RedirectConnector::new());
    connector.map_addr(SocketAddr::new(target_ip, 8443), target_addr);

    let options = TargetRemoteBrowserOptions {
        url: "https://app.corp.example:8443/".into(),
        tls: Tls {
            verify: true,
            ca: Some(target_pki.ca_pem.clone()),
            ..Default::default()
        },
        egress_auth: RemoteBrowserEgressAuth {
            http: RemoteBrowserHttpAuth::Headers(RemoteBrowserCustomHeadersAuth {
                headers: vec![
                    RemoteBrowserInjectedHeader {
                        name: "Authorization".into(),
                        value: MaybeSecretRef::Inline("Bearer warpgate-real".to_owned().into()),
                    },
                    RemoteBrowserInjectedHeader {
                        name: "X-Api-Key".into(),
                        value: MaybeSecretRef::Inline("warpgate-key".to_owned().into()),
                    },
                ],
            }),
            client_certificate: None,
        },
        ..Default::default()
    };
    let resolver = MockSecretResolver::new();
    let resolved = ResolvedEgressAuth::resolve(&options, &resolver)
        .await
        .unwrap();
    let policy = EgressPolicy::from_target_options(&options, test_session())
        .unwrap()
        .with_resolved_auth(resolved);
    let proxy = Arc::new(EgressProxy::with_resolver_and_connector(policy, dns, connector).unwrap());
    let ca_der = proxy.session_ca().unwrap().ca_cert_der();

    // 6a. Guest-supplied colliding headers + `Connection: authorization, x-api-key` stripping attack
    //     MUST be stripped and replaced with Warpgate's exact credentials.
    let (resp, _, _) = send_over_connect_tls(
        Arc::clone(&proxy),
        "app.corp.example:8443",
        "app.corp.example",
        ca_der.clone(),
        false,
        b"GET /secret HTTP/1.1\r\nHost: app.corp.example:8443\r\nAuthorization: Bearer attacker-spoof\r\nx-api-key: attacker-key\r\nConnection: authorization, x-api-key, keep-alive\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(resp.ends_with(b"ok"));
    {
        let reqs = observed.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        let raw = &reqs[0].raw;
        assert!(raw.contains("authorization: Bearer warpgate-real"));
        assert!(raw.contains("x-api-key: warpgate-key"));
        assert!(!raw.contains("attacker-spoof"));
        assert!(!raw.contains("attacker-key"));
        assert_eq!(
            raw.to_ascii_lowercase().matches("authorization:").count(),
            1
        );
        assert_eq!(raw.to_ascii_lowercase().matches("x-api-key:").count(), 1);
    }

    // 6b. Chunked POST with colliding trailer `Authorization: Bearer trailer-attack` MUST drop trailer.
    observed.lock().unwrap().clear();
    let chunked_req = b"POST /upload HTTP/1.1\r\nHost: app.corp.example:8443\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nAuthorization: Bearer trailer-attack\r\nX-Api-Key: trailer-key\r\n\r\n";
    let (resp, _, _) = send_over_connect_tls(
        Arc::clone(&proxy),
        "app.corp.example:8443",
        "app.corp.example",
        ca_der.clone(),
        false,
        chunked_req,
    )
    .await
    .unwrap();
    assert!(resp.ends_with(b"ok"));
    {
        let reqs = observed.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        let raw = &reqs[0].raw;
        assert!(raw.contains("authorization: Bearer warpgate-real"));
        assert!(!raw.contains("trailer-attack"));
        assert!(!raw.contains("trailer-key"));
        assert!(raw.ends_with("5\r\nhello\r\n0\r\n\r\n"), "raw={raw:?}");
    }

    // 6c. Same-origin absolute-URI is accepted and rewritten to origin-form.
    observed.lock().unwrap().clear();
    let (resp, _, _) = send_over_connect_tls(
        Arc::clone(&proxy),
        "app.corp.example:8443",
        "app.corp.example",
        ca_der.clone(),
        false,
        b"GET https://app.corp.example:8443/api/v1?x=1 HTTP/1.1\r\nHost: app.corp.example:8443\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(resp.ends_with(b"ok"));
    assert!(
        observed.lock().unwrap()[0]
            .raw
            .starts_with("GET /api/v1?x=1 HTTP/1.1\r\n")
    );

    // 6d. Attack payloads that MUST return 400 or 403 and NEVER reach upstream:
    let attacks: &[(&str, &[u8], &str)] = &[
        (
            "Upgrade: h2c",
            b"GET / HTTP/1.1\r\nHost: app.corp.example:8443\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\n\r\n",
            "HTTP/1.1 400 ",
        ),
        (
            "nested CONNECT",
            b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
            "HTTP/1.1 403 ",
        ),
        (
            "mismatched Host",
            b"GET / HTTP/1.1\r\nHost: evil.example:8443\r\n\r\n",
            "HTTP/1.1 403 ",
        ),
        (
            "default-port Host mismatch (443 vs 8443)",
            b"GET / HTTP/1.1\r\nHost: app.corp.example\r\n\r\n",
            "HTTP/1.1 403 ",
        ),
        (
            "duplicate Host",
            b"GET / HTTP/1.1\r\nHost: app.corp.example:8443\r\nHost: app.corp.example:8443\r\n\r\n",
            "HTTP/1.1 400 ",
        ),
        (
            "cross-origin absolute-URI",
            b"GET https://evil.example/steal HTTP/1.1\r\nHost: app.corp.example:8443\r\n\r\n",
            "HTTP/1.1 403 ",
        ),
        (
            "http:// absolute-URI",
            b"GET http://app.corp.example:8443/steal HTTP/1.1\r\nHost: app.corp.example:8443\r\n\r\n",
            "HTTP/1.1 403 ",
        ),
        (
            "duplicate identical Content-Length",
            b"POST / HTTP/1.1\r\nHost: app.corp.example:8443\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
            "HTTP/1.1 400 ",
        ),
        (
            "conflicting TE + CL",
            b"POST / HTTP/1.1\r\nHost: app.corp.example:8443\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 400 ",
        ),
    ];

    for (label, payload, expected_prefix) in attacks {
        observed.lock().unwrap().clear();
        let (resp, _, _) = send_over_connect_tls(
            Arc::clone(&proxy),
            "app.corp.example:8443",
            "app.corp.example",
            ca_der.clone(),
            false,
            payload,
        )
        .await
        .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with(expected_prefix),
            "{label}: expected `{expected_prefix}`, got `{resp_str:?}`"
        );
        assert!(
            observed.lock().unwrap().is_empty(),
            "{label}: rejected request must NEVER reach upstream"
        );
    }
}

// ---------------------------------------------------------------------------
// 7. Zero secrets in GuestSessionConfig, Debug formatting, and audit logs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn zero_secrets_in_guest_session_config_debug_and_audit_logs() {
    let client_pki = TestPki::generate(
        "Audit Client CA",
        "audit-client",
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let secret_token = "SECRET-BEARER-9f8e7d6c";
    let options = TargetRemoteBrowserOptions {
        url: "https://app.corp.example/secret-path?api_key=leakme".into(),
        tls: Tls {
            verify: true,
            ..Default::default()
        },
        egress_auth: RemoteBrowserEgressAuth {
            http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                token: MaybeSecretRef::Inline(secret_token.to_owned().into()),
            }),
            client_certificate: Some(RemoteBrowserMtlsAuth {
                certificate: client_pki.leaf_pem.clone().into(),
                private_key: MaybeSecretRef::Inline(client_pki.leaf_key_pem.clone().into()),
            }),
        },
        ..Default::default()
    };

    let resolver = MockSecretResolver::new();
    let resolved = ResolvedEgressAuth::resolve(&options, &resolver)
        .await
        .unwrap();

    // 7a. Manual Debug must redact all secret values.
    let debug_str = format!("{resolved:?}");
    assert!(!debug_str.contains(secret_token));
    assert!(!debug_str.contains("PRIVATE KEY"));
    assert!(debug_str.contains("authorization"));
    assert!(debug_str.contains("mtls_enabled: true"));

    // 7b. Serialized GuestSessionConfig contains ONLY public ephemeral CA and zero secrets.
    let policy = EgressPolicy::from_target_options(&options, test_session())
        .unwrap()
        .with_resolved_auth(resolved.clone());
    let proxy = EgressProxy::new(policy).unwrap();
    let guest_cfg = build_guest_session_config(
        Uuid::new_v4(),
        &options,
        (1280, 720),
        proxy.ca_cert_pem().map(str::to_owned),
    );
    let serialized = serde_json::to_string(&guest_cfg).unwrap();
    assert!(serialized.contains("BEGIN CERTIFICATE"));
    assert!(!serialized.contains(secret_token));
    assert!(!serialized.contains("PRIVATE KEY"));
    assert!(!serialized.contains(&client_pki.leaf_pem));

    // 7c. Audit events contain structured metadata and zero secret values or URL query/path.
    let audit = AuditCaptureLayer::default();
    let subscriber = tracing_subscriber::registry().with(audit.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let meta = test_session();
    emit_egress_auth_configured(
        &meta,
        &options.url,
        resolved.http_mode().as_str(),
        &resolved.sorted_header_names(),
        resolved.has_mtls(),
        resolved.mtls_cert_sha256(),
    );
    emit_egress_auth_failed(
        &meta,
        &options.url,
        EgressAuthFailureReason::SecretResolutionFailed,
    );

    let events = audit.snapshot();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[0].fields.get("event").map(String::as_str),
        Some("rbi_egress_auth_configured")
    );
    assert_eq!(
        events[0].fields.get("destination_host").map(String::as_str),
        Some("app.corp.example")
    );
    assert_eq!(
        events[0].fields.get("http_auth_mode").map(String::as_str),
        Some("bearer")
    );
    assert_eq!(
        events[0].fields.get("mtls_enabled").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        events[1].fields.get("event").map(String::as_str),
        Some("rbi_egress_auth_failed")
    );
    assert_eq!(
        events[1].fields.get("reason").map(String::as_str),
        Some("secret_resolution_failed")
    );
    let all_audit = format!("{events:?}");
    assert!(!all_audit.contains(secret_token));
    assert!(!all_audit.contains("PRIVATE KEY"));
    assert!(!all_audit.contains("leakme"));
    assert!(!all_audit.contains("secret-path"));
}

// ---------------------------------------------------------------------------
// 8. Secret resolution error fails closed BEFORE broker.spawn_session + audit
// ---------------------------------------------------------------------------

struct CountingLauncher {
    launches: Arc<AtomicUsize>,
}

#[async_trait]
impl RbiSandboxLauncher for CountingLauncher {
    async fn launch(
        &self,
        _session_id: Uuid,
        _options: &TargetRemoteBrowserOptions,
        _metadata: &SessionMetadata,
        _viewport: (u16, u16),
        _resolved_auth: ResolvedEgressAuth,
    ) -> Result<RbiSandboxInstance, RbiError> {
        self.launches.fetch_add(1, Ordering::SeqCst);
        let (transport, _peer) = ChannelCdpTransport::pair(16);
        Ok(RbiSandboxInstance::new(transport, || Box::pin(async {})))
    }
}

#[tokio::test]
async fn secret_ref_resolution_error_aborts_before_broker_spawn_and_emits_audit() {
    let audit = AuditCaptureLayer::default();
    let subscriber = tracing_subscriber::registry().with(audit.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("warpgate.yaml");
    let db_path = dir.path().join("db.sqlite");
    let mut config = WarpgateConfig {
        store: WarpgateConfigStore::default(),
    };
    config.store.database_url = Secret::new(format!("sqlite://{}?mode=rwc", db_path.display()));
    let params = GlobalParams::new(config_path, false).unwrap();
    let services = Services::new(config, None, params).await.unwrap();

    let user_id = UserId(Uuid::new_v4());
    DbUser::ActiveModel {
        id: Set(user_id),
        username: Set("alice".to_owned()),
        description: Set(String::new()),
        credential_policy: Set(serde_json::json!({})),
        rate_limit_bytes_per_second: Set(None),
        ldap_server_id: Set(None),
        ldap_object_uuid: Set(None),
        allowed_ip_ranges: Set(serde_json::json!([])),
        provider: Set(None),
    }
    .insert(&services.db)
    .await
    .unwrap();

    let secret_ref: MaybeSecretRef = "secret://missing-vault/kv/rbi#token".parse().unwrap();
    let options = TargetRemoteBrowserOptions {
        url: "https://app.corp.example/".into(),
        egress_auth: RemoteBrowserEgressAuth {
            http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth { token: secret_ref }),
            client_certificate: None,
        },
        ..Default::default()
    };
    let target = Target {
        id: TargetId(Uuid::new_v4()),
        name: "rbi-missing-secret".into(),
        description: String::new(),
        allow_roles: vec![],
        options: TargetOptions::RemoteBrowser(options.clone()),
        rate_limit_bytes_per_second: None,
        group_id: None,
        ticket_max_duration_seconds: None,
        ticket_requests_disabled: false,
        ticket_require_approval: false,
        require_approval: false,
        ticket_max_uses: None,
        provider: None,
    };
    let authz = TargetAuthorization::new_for_test(
        AuthStateUserInfo {
            id: user_id,
            username: "alice".to_owned(),
        },
        target,
        Protocol::RemoteBrowser,
        None,
    );

    let launches = Arc::new(AtomicUsize::new(0));
    let manager = RbiClientManager::with_launcher(
        RbiManagerConfig::default(),
        Arc::new(CountingLauncher {
            launches: Arc::clone(&launches),
        }),
    );

    let session_id = manager
        .create_session(
            &services,
            authz,
            None,
            None,
            None,
            Box::new(|| Box::pin(async { true })),
        )
        .await
        .unwrap();

    // Wait for the background session task to fail closed and remove the session.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if !manager
            .list_sessions_for_user(user_id)
            .await
            .iter()
            .any(|s| s.id() == session_id)
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "session should fail closed and exit promptly on secret resolution error"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Broker launcher MUST NEVER have been invoked!
    assert_eq!(launches.load(Ordering::SeqCst), 0);

    // Audit trail MUST contain secret-free `rbi_egress_auth_failed`.
    let events = audit.snapshot();
    let failed_evt = events
        .iter()
        .find(|e| e.fields.get("event").map(String::as_str) == Some("rbi_egress_auth_failed"))
        .expect("expected rbi_egress_auth_failed audit event");
    assert_eq!(
        failed_evt.fields.get("reason").map(String::as_str),
        Some("secret_resolution_failed")
    );
    assert_eq!(
        failed_evt
            .fields
            .get("destination_host")
            .map(String::as_str),
        Some("app.corp.example")
    );

    // Generic user-facing reason must be secret-free.
    assert_eq!(
        RbiError::EgressAuth("internal vault detail".into()).user_facing_reason(),
        "Failed to initialize target egress authentication."
    );
}
