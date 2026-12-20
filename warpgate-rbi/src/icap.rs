//! RFC 3507 ICAP client (`RESPMOD` with `Preview` / `100 Continue`, `icap://` and `icaps://`).
//!
//! Strictly fail-closed: only `ICAP/1.0 204 No Modifications` without any infection/violation
//! header is accepted as [`IcapVerdict::Clean`]. Any infection header, `403`, modified `200 OK`
//! response, TLS error, timeout, I/O failure, or malformed response rejects the transfer.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use warpgate_common::IcapScannerConfig;

use crate::audit::sanitize_icap_threat;

const MAX_ICAP_HEADER_BYTES: usize = 16 * 1024;
const ICAP_CHUNK_SIZE: usize = 64 * 1024;
const DEFAULT_ICAP_PORT: u16 = 1344;
const DEFAULT_ICAPS_PORT: u16 = 11344;

/// Strict fail-closed verdict returned by an [`IcapScanner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcapVerdict {
    Clean,
    Infected { threat: String },
    Unavailable { reason: String },
}

/// Trait abstracting an ICAP scanner so tests can inject deterministic stubs.
#[async_trait]
pub trait IcapScanner: Send + Sync {
    fn profile_name(&self) -> &str;

    async fn scan_file(
        &self,
        path: &Path,
        size_bytes: u64,
        detected_mime: &str,
        sanitized_filename: &str,
    ) -> IcapVerdict;
}

/// Production RFC 3507 ICAP client supporting `icap://` (plain TCP) and `icaps://` (TLS).
pub struct Rfc3507IcapClient {
    profile_name: String,
    request_uri: String,
    host: String,
    port: u16,
    host_header: String,
    tls_config: Option<Arc<ClientConfig>>,
    connect_timeout: Duration,
    scan_timeout: Duration,
    preview_bytes: usize,
}

impl Rfc3507IcapClient {
    /// Builds a validated RFC 3507 client for a named operator-managed scanner profile.
    pub fn new(
        profile_name: impl Into<String>,
        config: &IcapScannerConfig,
    ) -> Result<Self, String> {
        let profile_name = profile_name.into();
        config.validate(&profile_name)?;

        let parsed = Url::parse(&config.url)
            .map_err(|e| format!("invalid ICAP URL for profile {profile_name:?}: {e}"))?;
        let use_tls = match parsed.scheme() {
            "icap" => false,
            "icaps" => true,
            other => {
                return Err(format!(
                    "unsupported ICAP URL scheme {other:?} for profile {profile_name:?}"
                ));
            }
        };
        let host = parsed
            .host_str()
            .ok_or_else(|| format!("missing host in ICAP URL for profile {profile_name:?}"))?
            .to_owned();
        let port = parsed.port().unwrap_or(if use_tls {
            DEFAULT_ICAPS_PORT
        } else {
            DEFAULT_ICAP_PORT
        });
        let default_port = if use_tls {
            DEFAULT_ICAPS_PORT
        } else {
            DEFAULT_ICAP_PORT
        };
        let host_header = if port == default_port {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let tls_config = if use_tls {
            Some(Arc::new(config.tls.client_config().map_err(|e| {
                format!("failed to build TLS config for ICAP profile {profile_name:?}: {e}")
            })?))
        } else {
            None
        };

        Ok(Self {
            profile_name,
            request_uri: config.url.clone(),
            host,
            port,
            host_header,
            tls_config,
            connect_timeout: Duration::from_secs(u64::from(config.connect_timeout_seconds)),
            scan_timeout: Duration::from_secs(u64::from(config.scan_timeout_seconds)),
            preview_bytes: config.preview_bytes,
        })
    }

    async fn connect(&self) -> Result<Box<dyn IcapStream>, String> {
        let addr = format!("{}:{}", self.host, self.port);
        let tcp = tokio::time::timeout(self.connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| "connect timeout".to_owned())?
            .map_err(|e| format!("connect error: {e}"))?;
        let _ = tcp.set_nodelay(true);

        if let Some(tls_cfg) = &self.tls_config {
            let server_name_str = self
                .host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&self.host)
                .to_owned();
            let server_name = ServerName::try_from(server_name_str)
                .map_err(|_| "invalid TLS server name".to_owned())?;
            let connector = TlsConnector::from(Arc::clone(tls_cfg));
            let tls_stream =
                tokio::time::timeout(self.connect_timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| "TLS handshake timeout".to_owned())?
                    .map_err(|e| format!("TLS handshake failed: {e}"))?;
            Ok(Box::new(tls_stream))
        } else {
            Ok(Box::new(tcp))
        }
    }

    async fn scan_file_inner(
        &self,
        path: &Path,
        size_bytes: u64,
        detected_mime: &str,
        sanitized_filename: &str,
    ) -> IcapVerdict {
        let mut file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(e) => {
                return IcapVerdict::Unavailable {
                    reason: format!("failed to open staged file: {e}"),
                };
            }
        };

        let mut stream = match self.connect().await {
            Ok(s) => s,
            Err(reason) => return IcapVerdict::Unavailable { reason },
        };

        let safe_mime = sanitize_header_token(detected_mime, "application/octet-stream");
        let safe_filename = sanitize_header_filename(sanitized_filename);
        let res_hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {safe_mime}\r\nContent-Disposition: attachment; filename=\"{safe_filename}\"\r\nContent-Length: {size_bytes}\r\n\r\n"
        );
        let res_body_offset = res_hdr.len();

        let use_preview = self.preview_bytes > 0;
        let preview_advertised = if use_preview {
            usize::try_from(size_bytes)
                .unwrap_or(self.preview_bytes)
                .min(self.preview_bytes)
        } else {
            0
        };

        let mut req_hdr = format!(
            "RESPMOD {} ICAP/1.0\r\nHost: {}\r\nUser-Agent: Warpgate-RBI/1.0\r\nAllow: 204\r\n",
            self.request_uri, self.host_header
        );
        if use_preview {
            req_hdr.push_str(&format!("Preview: {preview_advertised}\r\n"));
        }
        req_hdr.push_str(&format!(
            "Encapsulated: res-hdr=0, res-body={res_body_offset}\r\n\r\n"
        ));

        if let Err(e) = stream.write_all(req_hdr.as_bytes()).await {
            return IcapVerdict::Unavailable {
                reason: format!("failed to write ICAP headers: {e}"),
            };
        }
        if let Err(e) = stream.write_all(res_hdr.as_bytes()).await {
            return IcapVerdict::Unavailable {
                reason: format!("failed to write encapsulated HTTP headers: {e}"),
            };
        }

        if use_preview {
            let mut preview_buf = vec![0u8; preview_advertised];
            if preview_advertised > 0
                && let Err(e) = file.read_exact(&mut preview_buf).await
            {
                return IcapVerdict::Unavailable {
                    reason: format!("failed to read preview bytes: {e}"),
                };
            }
            if !preview_buf.is_empty()
                && let Err(e) = write_chunk(&mut *stream, &preview_buf).await
            {
                return IcapVerdict::Unavailable {
                    reason: format!("failed to write preview chunk: {e}"),
                };
            }

            let eof_after_preview =
                u64::try_from(preview_advertised).unwrap_or(u64::MAX) >= size_bytes;
            let terminator = if eof_after_preview {
                b"0; ieof\r\n\r\n".as_slice()
            } else {
                b"0\r\n\r\n".as_slice()
            };
            if let Err(e) = stream.write_all(terminator).await {
                return IcapVerdict::Unavailable {
                    reason: format!("failed to terminate preview: {e}"),
                };
            }
            if let Err(e) = stream.flush().await {
                return IcapVerdict::Unavailable {
                    reason: format!("failed to flush preview: {e}"),
                };
            }

            if eof_after_preview {
                return read_and_parse_verdict(&mut *stream).await;
            }

            let interim = match read_icap_response_head(&mut *stream).await {
                Ok(head) => head,
                Err(reason) => return IcapVerdict::Unavailable { reason },
            };
            if interim.status != 100 {
                return classify_icap_response(&interim);
            }
        }

        let mut buf = vec![0u8; ICAP_CHUNK_SIZE];
        loop {
            let n = match file.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    return IcapVerdict::Unavailable {
                        reason: format!("failed reading staged file during ICAP scan: {e}"),
                    };
                }
            };
            if n == 0 {
                break;
            }
            let Some(chunk) = buf.get(..n) else {
                break;
            };
            if let Err(e) = write_chunk(&mut *stream, chunk).await {
                return IcapVerdict::Unavailable {
                    reason: format!("failed streaming body chunk to ICAP: {e}"),
                };
            }
        }
        if let Err(e) = stream.write_all(b"0\r\n\r\n").await {
            return IcapVerdict::Unavailable {
                reason: format!("failed finalizing ICAP body: {e}"),
            };
        }
        if let Err(e) = stream.flush().await {
            return IcapVerdict::Unavailable {
                reason: format!("failed flushing ICAP request: {e}"),
            };
        }

        read_and_parse_verdict(&mut *stream).await
    }
}

#[async_trait]
impl IcapScanner for Rfc3507IcapClient {
    fn profile_name(&self) -> &str {
        &self.profile_name
    }

    async fn scan_file(
        &self,
        path: &Path,
        size_bytes: u64,
        detected_mime: &str,
        sanitized_filename: &str,
    ) -> IcapVerdict {
        match tokio::time::timeout(
            self.scan_timeout,
            self.scan_file_inner(path, size_bytes, detected_mime, sanitized_filename),
        )
        .await
        {
            Ok(verdict) => verdict,
            Err(_) => IcapVerdict::Unavailable {
                reason: "ICAP scan timeout".to_owned(),
            },
        }
    }
}

trait IcapStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IcapStream for T {}

async fn write_chunk<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    chunk: &[u8],
) -> std::io::Result<()> {
    let header = format!("{:x}\r\n", chunk.len());
    writer.write_all(header.as_bytes()).await?;
    writer.write_all(chunk).await?;
    writer.write_all(b"\r\n").await?;
    Ok(())
}

struct ParsedIcapHead {
    status: u16,
    headers: Vec<(String, String)>,
}

async fn read_icap_response_head<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<ParsedIcapHead, String> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            && let Some(head_bytes) = buf.get(..pos)
        {
            return parse_icap_head(head_bytes);
        }
        if buf.len() >= MAX_ICAP_HEADER_BYTES {
            return Err("ICAP response headers exceeded maximum size".to_owned());
        }
        let n = reader
            .read(&mut tmp)
            .await
            .map_err(|e| format!("failed reading ICAP response: {e}"))?;
        if n == 0 {
            return Err("ICAP server closed connection before response headers".to_owned());
        }
        let remaining = MAX_ICAP_HEADER_BYTES.saturating_sub(buf.len());
        let take = n.min(remaining);
        if let Some(slice) = tmp.get(..take) {
            buf.extend_from_slice(slice);
        }
        if take < n {
            return Err("ICAP response headers exceeded maximum size".to_owned());
        }
    }
}

fn parse_icap_head(raw: &[u8]) -> Result<ParsedIcapHead, String> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| "ICAP response headers are not valid UTF-8".to_owned())?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty ICAP response".to_owned())?;
    let mut parts = status_line.split_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| "missing ICAP version".to_owned())?;
    if !version.eq_ignore_ascii_case("ICAP/1.0") {
        return Err(format!("unexpected ICAP protocol version: {version}"));
    }
    let status: u16 = parts
        .next()
        .ok_or_else(|| "missing ICAP status code".to_owned())?
        .parse()
        .map_err(|_| "invalid ICAP status code".to_owned())?;

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "malformed ICAP header line".to_owned())?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok(ParsedIcapHead { status, headers })
}

fn extract_infection_header(head: &ParsedIcapHead) -> Option<String> {
    for target in ["x-infection-found", "x-virus-id", "x-violations-found"] {
        if let Some((_, val)) = head.headers.iter().find(|(k, _)| k == target) {
            return Some(sanitize_icap_threat(val));
        }
    }
    None
}

fn classify_icap_response(head: &ParsedIcapHead) -> IcapVerdict {
    if let Some(threat) = extract_infection_header(head) {
        return IcapVerdict::Infected { threat };
    }
    match head.status {
        204 => IcapVerdict::Clean,
        403 => IcapVerdict::Infected {
            threat: "policy_denied_403".to_owned(),
        },
        200 => IcapVerdict::Infected {
            threat: "content_modified_200".to_owned(),
        },
        other => IcapVerdict::Unavailable {
            reason: format!("unexpected ICAP status {other}"),
        },
    }
}

async fn read_and_parse_verdict<R: AsyncRead + Unpin + ?Sized>(reader: &mut R) -> IcapVerdict {
    match read_icap_response_head(reader).await {
        Ok(head) => classify_icap_response(&head),
        Err(reason) => IcapVerdict::Unavailable { reason },
    }
}

fn sanitize_header_token(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\\' | ';'))
        .take(127)
        .collect();
    if cleaned.is_empty() {
        fallback.to_owned()
    } else {
        cleaned
    }
}

fn sanitize_header_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\\' | ';' | '/' | ':'))
        .take(128)
        .collect();
    if cleaned.is_empty() {
        "file".to_owned()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Arc;

    use rcgen::generate_simple_self_signed;
    use rustls::ServerConfig;
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use tempfile::NamedTempFile;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use warpgate_common::{IcapFailMode, IcapScannerConfig, Tls};

    use super::{IcapScanner, IcapVerdict, Rfc3507IcapClient};

    fn write_temp_file(bytes: &[u8]) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(bytes).unwrap();
        f.flush().unwrap();
        f
    }

    async fn read_until_end_of_chunked<S: AsyncReadExt + Unpin>(s: &mut S) -> Vec<u8> {
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
            let parts: Vec<usize> = received
                .windows(4)
                .enumerate()
                .filter_map(|(i, w)| (w == b"\r\n\r\n").then_some(i + 4))
                .collect();
            if parts.len() >= 2 {
                let body = &received[parts[1]..];
                if body == b"0\r\n\r\n"
                    || body == b"0; ieof\r\n\r\n"
                    || body.ends_with(b"\r\n0\r\n\r\n")
                    || body.ends_with(b"\r\n0; ieof\r\n\r\n")
                {
                    break;
                }
            }
        }
        received
    }

    async fn read_chunked_body_only<S: AsyncReadExt + Unpin>(s: &mut S) -> Vec<u8> {
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
            if received == b"0\r\n\r\n"
                || received == b"0; ieof\r\n\r\n"
                || received.ends_with(b"\r\n0\r\n\r\n")
                || received.ends_with(b"\r\n0; ieof\r\n\r\n")
            {
                break;
            }
        }
        received
    }

    #[tokio::test]
    async fn icap_preview_ieof_204_clean() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let req = read_until_end_of_chunked(&mut sock).await;
            let text = String::from_utf8_lossy(&req);
            assert!(text.starts_with("RESPMOD icap://"));
            assert!(text.contains("Allow: 204"));
            assert!(text.contains("0; ieof\r\n\r\n"));
            sock.write_all(b"ICAP/1.0 204 No Modifications\r\nISTag: \"test-1\"\r\n\r\n")
                .await
                .unwrap();
        });

        let cfg = IcapScannerConfig {
            url: format!("icap://{addr}/avscan"),
            tls: Tls::default(),
            connect_timeout_seconds: 2,
            scan_timeout_seconds: 5,
            preview_bytes: 4096,
            fail_mode: IcapFailMode::FailClosed,
        };
        let client = Rfc3507IcapClient::new("test-av", &cfg).unwrap();
        let file = write_temp_file(b"hello world");
        let verdict = client
            .scan_file(file.path(), 11, "text/plain", "hello.txt")
            .await;
        assert_eq!(verdict, IcapVerdict::Clean);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn icap_preview_100_continue_then_eicar_infection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let preview = read_until_end_of_chunked(&mut sock).await;
            assert!(preview.windows(5).any(|w| w == b"0\r\n\r\n"));
            sock.write_all(b"ICAP/1.0 100 Continue\r\n\r\n")
                .await
                .unwrap();
            let rest = read_chunked_body_only(&mut sock).await;
            assert!(!rest.is_empty());
            sock.write_all(
                b"ICAP/1.0 200 OK\r\nX-Infection-Found: Type=0; Resolution=2; Threat=Eicar-Test-Signature;\r\n\r\n",
            )
            .await
            .unwrap();
        });

        let cfg = IcapScannerConfig {
            url: format!("icap://{addr}/avscan"),
            tls: Tls::default(),
            connect_timeout_seconds: 2,
            scan_timeout_seconds: 5,
            preview_bytes: 8,
            fail_mode: IcapFailMode::FailClosed,
        };
        let client = Rfc3507IcapClient::new("test-av", &cfg).unwrap();
        let payload = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let file = write_temp_file(payload);
        let verdict = client
            .scan_file(file.path(), payload.len() as u64, "text/plain", "eicar.txt")
            .await;
        match verdict {
            IcapVerdict::Infected { threat } => {
                assert!(threat.contains("Eicar-Test-Signature"), "got {threat}");
            }
            other => panic!("expected Infected, got {other:?}"),
        }
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn icap_fails_closed_on_403_modified_200_timeout_and_outage() {
        // 403 -> Infected
        let l403 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a403 = l403.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l403.accept().await.unwrap();
            let _ = read_until_end_of_chunked(&mut s).await;
            let _ = s.write_all(b"ICAP/1.0 403 Forbidden\r\n\r\n").await;
        });
        let c403 = Rfc3507IcapClient::new(
            "av",
            &IcapScannerConfig {
                url: format!("icap://{a403}/av"),
                tls: Tls::default(),
                connect_timeout_seconds: 2,
                scan_timeout_seconds: 3,
                preview_bytes: 4096,
                fail_mode: IcapFailMode::FailClosed,
            },
        )
        .unwrap();
        let file = write_temp_file(b"data");
        assert!(matches!(
            c403.scan_file(file.path(), 4, "text/plain", "a.txt").await,
            IcapVerdict::Infected { .. }
        ));

        // 200 without infection header -> still Infected (modified response rejected)
        let l200 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a200 = l200.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l200.accept().await.unwrap();
            let _ = read_until_end_of_chunked(&mut s).await;
            let _ = s.write_all(b"ICAP/1.0 200 OK\r\n\r\n").await;
        });
        let c200 = Rfc3507IcapClient::new(
            "av",
            &IcapScannerConfig {
                url: format!("icap://{a200}/av"),
                tls: Tls::default(),
                connect_timeout_seconds: 2,
                scan_timeout_seconds: 3,
                preview_bytes: 4096,
                fail_mode: IcapFailMode::FailClosed,
            },
        )
        .unwrap();
        assert!(matches!(
            c200.scan_file(file.path(), 4, "text/plain", "a.txt").await,
            IcapVerdict::Infected { .. }
        ));

        // Timeout -> Unavailable
        let lto = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ato = lto.local_addr().unwrap();
        tokio::spawn(async move {
            let (_s, _) = lto.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let cto = Rfc3507IcapClient::new(
            "av",
            &IcapScannerConfig {
                url: format!("icap://{ato}/av"),
                tls: Tls::default(),
                connect_timeout_seconds: 1,
                scan_timeout_seconds: 1,
                preview_bytes: 4096,
                fail_mode: IcapFailMode::FailClosed,
            },
        )
        .unwrap();
        assert!(matches!(
            cto.scan_file(file.path(), 4, "text/plain", "a.txt").await,
            IcapVerdict::Unavailable { .. }
        ));

        // Closed port -> Unavailable
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let cdead = Rfc3507IcapClient::new(
            "av",
            &IcapScannerConfig {
                url: format!("icap://{dead_addr}/av"),
                tls: Tls::default(),
                connect_timeout_seconds: 1,
                scan_timeout_seconds: 2,
                preview_bytes: 4096,
                fail_mode: IcapFailMode::FailClosed,
            },
        )
        .unwrap();
        assert!(matches!(
            cdead.scan_file(file.path(), 4, "text/plain", "a.txt").await,
            IcapVerdict::Unavailable { .. }
        ));
    }

    #[tokio::test]
    async fn icaps_verifies_custom_ca_and_rejects_untrusted_cert() {
        let certified = generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_pem = certified.cert.pem();
        let key_pem = certified.signing_key.serialize_pem();
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap();
        let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let server_cfg = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let _ = read_until_end_of_chunked(&mut tls).await;
                    let _ = tls
                        .write_all(b"ICAP/1.0 204 No Modifications\r\n\r\n")
                        .await;
                }
            }
        });

        let file = write_temp_file(b"tls payload");

        // Custom CA trusted -> Clean
        let trusted = Rfc3507IcapClient::new(
            "tls-av",
            &IcapScannerConfig {
                url: format!("icaps://localhost:{}/av", addr.port()),
                tls: Tls {
                    verify: true,
                    ca: Some(cert_pem),
                    ..Default::default()
                },
                connect_timeout_seconds: 2,
                scan_timeout_seconds: 5,
                preview_bytes: 4096,
                fail_mode: IcapFailMode::FailClosed,
            },
        )
        .unwrap();
        assert_eq!(
            trusted
                .scan_file(file.path(), 11, "text/plain", "ok.txt")
                .await,
            IcapVerdict::Clean
        );

        // Wait — connect via 127.0.0.1 wouldn't match cert SAN `localhost`; test untrusted CA by
        // calling a separate server with empty CA store on the same port.
        let untrusted = Rfc3507IcapClient::new(
            "tls-av",
            &IcapScannerConfig {
                url: format!("icaps://localhost:{}/av", addr.port()),
                tls: Tls {
                    verify: true,
                    ca: None,
                    ..Default::default()
                },
                connect_timeout_seconds: 2,
                scan_timeout_seconds: 5,
                preview_bytes: 4096,
                fail_mode: IcapFailMode::FailClosed,
            },
        )
        .unwrap();
        assert!(matches!(
            untrusted
                .scan_file(file.path(), 11, "text/plain", "ok.txt")
                .await,
            IcapVerdict::Unavailable { .. }
        ));
        srv.abort();
    }
}
