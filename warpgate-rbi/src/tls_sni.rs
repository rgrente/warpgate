use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::audit::EgressBlockReason;

/// Default maximum bytes read while peeking a TLS ClientHello (32 KiB).
pub const DEFAULT_MAX_CLIENT_HELLO_BYTES: usize = 32 * 1024;
/// Default timeout for peeking the initial TLS ClientHello after CONNECT 200.
pub const DEFAULT_TLS_PEEK_TIMEOUT: Duration = Duration::from_secs(5);

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const TLS_SNI_HOST_NAME_TYPE: u8 = 0x00;
const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_MAX_RECORD_PAYLOAD: usize = 16_384;

/// Errors that can occur when peeking and parsing a TLS ClientHello.
#[derive(Debug, Error)]
pub enum TlsPeekError {
    #[error("timed out waiting for TLS ClientHello")]
    Timeout,

    #[error("connection closed before complete TLS ClientHello was received")]
    UnexpectedEof,

    #[error("non-TLS traffic detected on CONNECT tunnel")]
    NotTls,

    #[error("TLS ClientHello exceeded maximum allowed size of {max_bytes} bytes")]
    ClientHelloTooLarge { max_bytes: usize },

    #[error("malformed TLS ClientHello: {0}")]
    InvalidClientHello(&'static str),

    #[error("TLS ClientHello did not include an SNI host_name extension")]
    MissingSni,

    #[error("TLS 1.3 Encrypted Client Hello (ECH) extension is forbidden")]
    EncryptedClientHelloForbidden,

    #[error("I/O error while reading TLS ClientHello: {0}")]
    Io(#[from] std::io::Error),
}

impl TlsPeekError {
    pub const fn to_block_reason(&self) -> EgressBlockReason {
        match self {
            Self::Timeout => EgressBlockReason::TlsPeekTimeout,
            Self::ClientHelloTooLarge { .. } => EgressBlockReason::TlsClientHelloTooLarge,
            Self::MissingSni => EgressBlockReason::TlsSniMissing,
            Self::EncryptedClientHelloForbidden => {
                EgressBlockReason::TlsEncryptedClientHelloForbidden
            }
            Self::NotTls | Self::UnexpectedEof | Self::InvalidClientHello(_) | Self::Io(_) => {
                EgressBlockReason::TlsNotDetected
            }
        }
    }
}

/// Result of peeking the initial TLS ClientHello from a client stream.
#[derive(Debug, Clone)]
pub struct PeekedClientHello {
    /// The parsed RFC 6066 SNI `host_name` value.
    pub server_name: String,
    /// Exact raw wire bytes read from the client stream, to be replayed verbatim
    /// either to upstream (pass-through) or into `PrefixedStream` (TLS termination).
    pub raw_bytes: Vec<u8>,
}

/// Reads and parses the initial TLS ClientHello from `stream` (starting with any
/// `initial_bytes` already buffered), enforcing `max_bytes` and `timeout`.
pub async fn peek_client_hello<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial_bytes: Vec<u8>,
    max_bytes: usize,
    timeout: Duration,
) -> Result<PeekedClientHello, TlsPeekError> {
    peek_client_hello_with_sni_policy(stream, initial_bytes, max_bytes, timeout, true).await
}

/// Reads and parses the initial TLS ClientHello from `stream`, optionally allowing
/// missing SNI (for IP-literal HTTPS targets per RFC 6066).
pub async fn peek_client_hello_with_sni_policy<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial_bytes: Vec<u8>,
    max_bytes: usize,
    timeout: Duration,
    require_sni: bool,
) -> Result<PeekedClientHello, TlsPeekError> {
    tokio::time::timeout(
        timeout,
        peek_client_hello_inner(stream, initial_bytes, max_bytes, require_sni),
    )
    .await
    .map_err(|_| TlsPeekError::Timeout)?
}

async fn peek_client_hello_inner<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut raw_bytes: Vec<u8>,
    max_bytes: usize,
    require_sni: bool,
) -> Result<PeekedClientHello, TlsPeekError> {
    if raw_bytes.len() > max_bytes {
        return Err(TlsPeekError::ClientHelloTooLarge { max_bytes });
    }

    let mut parse_offset: usize = 0;
    let mut handshake_buf = Vec::new();
    let mut expected_handshake_total: Option<usize> = None;

    loop {
        // Ensure at least the 5-byte TLS record header is available.
        let header_end = parse_offset
            .checked_add(TLS_RECORD_HEADER_LEN)
            .ok_or(TlsPeekError::ClientHelloTooLarge { max_bytes })?;
        read_at_least(stream, &mut raw_bytes, header_end, max_bytes).await?;

        let header =
            raw_bytes
                .get(parse_offset..header_end)
                .ok_or(TlsPeekError::InvalidClientHello(
                    "record header out of bounds",
                ))?;
        let mut header_cursor = ByteCursor::new(header);
        let content_type = header_cursor.read_u8()?;
        let version_major = header_cursor.read_u8()?;
        let version_minor = header_cursor.read_u8()?;
        let record_len = usize::from(header_cursor.read_u16()?);

        if content_type != TLS_CONTENT_TYPE_HANDSHAKE
            || version_major != 0x03
            || version_minor > 0x04
        {
            return Err(TlsPeekError::NotTls);
        }
        if record_len == 0 || record_len > TLS_MAX_RECORD_PAYLOAD {
            return Err(TlsPeekError::InvalidClientHello(
                "invalid TLS record length",
            ));
        }

        let record_end = header_end
            .checked_add(record_len)
            .ok_or(TlsPeekError::ClientHelloTooLarge { max_bytes })?;
        if record_end > max_bytes {
            return Err(TlsPeekError::ClientHelloTooLarge { max_bytes });
        }

        read_at_least(stream, &mut raw_bytes, record_end, max_bytes).await?;
        let payload =
            raw_bytes
                .get(header_end..record_end)
                .ok_or(TlsPeekError::InvalidClientHello(
                    "record payload out of bounds",
                ))?;

        handshake_buf.extend_from_slice(payload);
        parse_offset = record_end;

        if expected_handshake_total.is_none() && handshake_buf.len() >= 4 {
            let mut hs_cursor = ByteCursor::new(&handshake_buf);
            let hs_type = hs_cursor.read_u8()?;
            if hs_type != TLS_HANDSHAKE_CLIENT_HELLO {
                return Err(TlsPeekError::NotTls);
            }
            let hs_len = hs_cursor.read_u24()?;
            let total = hs_len
                .checked_add(4)
                .ok_or(TlsPeekError::ClientHelloTooLarge { max_bytes })?;
            if total > max_bytes {
                return Err(TlsPeekError::ClientHelloTooLarge { max_bytes });
            }
            expected_handshake_total = Some(total);
        }

        if let Some(total) = expected_handshake_total
            && handshake_buf.len() >= total
        {
            let client_hello_msg =
                handshake_buf
                    .get(..total)
                    .ok_or(TlsPeekError::InvalidClientHello(
                        "handshake length mismatch",
                    ))?;
            let server_name = parse_client_hello_sni_with_policy(client_hello_msg, require_sni)?;
            return Ok(PeekedClientHello {
                server_name,
                raw_bytes,
            });
        }
    }
}

async fn read_at_least<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    target_len: usize,
    max_bytes: usize,
) -> Result<(), TlsPeekError> {
    if target_len > max_bytes {
        return Err(TlsPeekError::ClientHelloTooLarge { max_bytes });
    }

    let mut tmp = [0u8; 4096];
    while buf.len() < target_len {
        let remaining_budget = max_bytes.saturating_sub(buf.len());
        if remaining_budget == 0 {
            return Err(TlsPeekError::ClientHelloTooLarge { max_bytes });
        }
        let to_read = tmp.len().min(remaining_budget);
        let slice = tmp
            .get_mut(..to_read)
            .ok_or(TlsPeekError::InvalidClientHello("read buffer slice error"))?;
        let n = stream.read(slice).await?;
        if n == 0 {
            return Err(if buf.is_empty() {
                TlsPeekError::UnexpectedEof
            } else if buf.first().copied() != Some(TLS_CONTENT_TYPE_HANDSHAKE) {
                TlsPeekError::NotTls
            } else {
                TlsPeekError::UnexpectedEof
            });
        }
        if let Some(read_bytes) = tmp.get(..n) {
            buf.extend_from_slice(read_bytes);
        }
        // Fail fast on non-TLS initial byte without waiting for 5 bytes.
        if let Some(&first) = buf.first()
            && first != TLS_CONTENT_TYPE_HANDSHAKE
        {
            return Err(TlsPeekError::NotTls);
        }
    }
    Ok(())
}

/// Parses a complete TLS Handshake ClientHello message (including the 4-byte
/// handshake header) and extracts the RFC 6066 SNI `host_name`.
pub fn parse_client_hello_sni(handshake_msg: &[u8]) -> Result<String, TlsPeekError> {
    parse_client_hello_sni_with_policy(handshake_msg, true)
}

fn parse_client_hello_sni_with_policy(
    handshake_msg: &[u8],
    require_sni: bool,
) -> Result<String, TlsPeekError> {
    let mut cursor = ByteCursor::new(handshake_msg);

    let hs_type = cursor.read_u8()?;
    if hs_type != TLS_HANDSHAKE_CLIENT_HELLO {
        return Err(TlsPeekError::NotTls);
    }
    let hs_len = cursor.read_u24()?;
    let body_slice = cursor.read_exact(hs_len)?;
    let mut body = ByteCursor::new(body_slice);

    // legacy_version (2 bytes)
    let version_major = body.read_u8()?;
    let version_minor = body.read_u8()?;
    if version_major != 0x03 || version_minor > 0x04 {
        return Err(TlsPeekError::InvalidClientHello(
            "invalid ClientHello protocol version",
        ));
    }

    // random (32 bytes)
    let _random = body.read_exact(32)?;

    // legacy_session_id (1-byte length + data, max 32 bytes)
    let session_id_len = usize::from(body.read_u8()?);
    if session_id_len > 32 {
        return Err(TlsPeekError::InvalidClientHello(
            "session_id exceeds 32 bytes",
        ));
    }
    let _session_id = body.read_exact(session_id_len)?;

    // cipher_suites (2-byte length + data, non-empty and even)
    let cipher_suites_len = usize::from(body.read_u16()?);
    if cipher_suites_len < 2 || !cipher_suites_len.is_multiple_of(2) {
        return Err(TlsPeekError::InvalidClientHello(
            "invalid cipher_suites length",
        ));
    }
    let _cipher_suites = body.read_exact(cipher_suites_len)?;

    // legacy_compression_methods (1-byte length + data, non-empty)
    let comp_len = usize::from(body.read_u8()?);
    if comp_len == 0 {
        return Err(TlsPeekError::InvalidClientHello(
            "empty compression_methods",
        ));
    }
    let _comp = body.read_exact(comp_len)?;

    // Extensions are optional in TLS 1.2, so absence means missing SNI.
    if body.is_empty() {
        return if require_sni {
            Err(TlsPeekError::MissingSni)
        } else {
            Ok(String::new())
        };
    }

    let extensions_len = usize::from(body.read_u16()?);
    let ext_bytes = body.read_exact(extensions_len)?;
    if !body.is_empty() {
        return Err(TlsPeekError::InvalidClientHello(
            "trailing bytes after ClientHello extensions",
        ));
    }

    let mut ext_cursor = ByteCursor::new(ext_bytes);
    let mut found_sni: Option<String> = None;

    while !ext_cursor.is_empty() {
        let ext_type = ext_cursor.read_u16()?;
        let ext_len = usize::from(ext_cursor.read_u16()?);
        let ext_data = ext_cursor.read_exact(ext_len)?;

        if ext_type == TLS_EXT_ENCRYPTED_CLIENT_HELLO {
            return Err(TlsPeekError::EncryptedClientHelloForbidden);
        }

        if ext_type == TLS_EXT_SERVER_NAME {
            if found_sni.is_some() {
                return Err(TlsPeekError::InvalidClientHello(
                    "duplicate SNI extension in ClientHello",
                ));
            }
            found_sni = parse_sni_extension(ext_data)?;
        }
    }

    if require_sni {
        found_sni.ok_or(TlsPeekError::MissingSni)
    } else {
        Ok(found_sni.unwrap_or_default())
    }
}

fn parse_sni_extension(ext_data: &[u8]) -> Result<Option<String>, TlsPeekError> {
    let mut cursor = ByteCursor::new(ext_data);
    let list_len = usize::from(cursor.read_u16()?);
    let list_bytes = cursor.read_exact(list_len)?;
    if !cursor.is_empty() {
        return Err(TlsPeekError::InvalidClientHello(
            "trailing bytes in SNI extension",
        ));
    }

    let mut list_cursor = ByteCursor::new(list_bytes);
    let mut host_name: Option<String> = None;

    while !list_cursor.is_empty() {
        let name_type = list_cursor.read_u8()?;
        let name_len = usize::from(list_cursor.read_u16()?);
        let name_bytes = list_cursor.read_exact(name_len)?;

        if name_type == TLS_SNI_HOST_NAME_TYPE {
            if host_name.is_some() {
                return Err(TlsPeekError::InvalidClientHello(
                    "duplicate host_name entry in SNI extension",
                ));
            }
            if name_bytes.is_empty() {
                return Err(TlsPeekError::InvalidClientHello("empty SNI host_name"));
            }
            let s = std::str::from_utf8(name_bytes)
                .map_err(|_| TlsPeekError::InvalidClientHello("non-UTF-8 SNI host_name"))?;
            if !s.is_ascii()
                || s.bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                || s.ends_with('.')
            {
                return Err(TlsPeekError::InvalidClientHello(
                    "invalid characters in SNI host_name",
                ));
            }
            host_name = Some(s.to_owned());
        }
    }

    Ok(host_name)
}

/// Panic-free, indexing-free cursor over a byte slice.
struct ByteCursor<'a> {
    remaining: &'a [u8],
}

impl<'a> ByteCursor<'a> {
    const fn new(slice: &'a [u8]) -> Self {
        Self { remaining: slice }
    }

    const fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], TlsPeekError> {
        let (head, tail) = self
            .remaining
            .split_at_checked(n)
            .ok_or(TlsPeekError::InvalidClientHello("truncated ClientHello"))?;
        self.remaining = tail;
        Ok(head)
    }

    fn read_u8(&mut self) -> Result<u8, TlsPeekError> {
        let bytes = self.read_exact(1)?;
        bytes
            .first()
            .copied()
            .ok_or(TlsPeekError::InvalidClientHello("truncated u8"))
    }

    fn read_u16(&mut self) -> Result<u16, TlsPeekError> {
        let bytes = self.read_exact(2)?;
        let arr: [u8; 2] = bytes
            .try_into()
            .map_err(|_| TlsPeekError::InvalidClientHello("truncated u16"))?;
        Ok(u16::from_be_bytes(arr))
    }

    fn read_u24(&mut self) -> Result<usize, TlsPeekError> {
        let bytes = self.read_exact(3)?;
        let [b0, b1, b2]: [u8; 3] = bytes
            .try_into()
            .map_err(|_| TlsPeekError::InvalidClientHello("truncated u24"))?;
        Ok(((usize::from(b0)) << 16) | ((usize::from(b1)) << 8) | usize::from(b2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello_handshake(sni: Option<&str>, extra_exts: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        // legacy_version TLS 1.2 (0x0303)
        body.extend_from_slice(&[0x03, 0x03]);
        // 32-byte random
        body.extend_from_slice(&[0x11; 32]);
        // legacy_session_id length = 0
        body.push(0x00);
        // cipher_suites: 1 suite (0x1301)
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        // legacy_compression_methods: 1 null method
        body.extend_from_slice(&[0x01, 0x00]);

        let mut exts = Vec::new();
        if let Some(host) = sni {
            let host_bytes = host.as_bytes();
            let entry_len = 1 + 2 + host_bytes.len();
            let sni_ext_len = 2 + entry_len;
            exts.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
            exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
            exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
            exts.push(TLS_SNI_HOST_NAME_TYPE);
            exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
            exts.extend_from_slice(host_bytes);
        }
        for &(ext_type, ext_data) in extra_exts {
            exts.extend_from_slice(&ext_type.to_be_bytes());
            exts.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
            exts.extend_from_slice(ext_data);
        }
        if !exts.is_empty() {
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
        }

        let mut handshake = Vec::with_capacity(4 + body.len());
        handshake.push(TLS_HANDSHAKE_CLIENT_HELLO);
        let len = body.len();
        handshake.push(((len >> 16) & 0xff) as u8);
        handshake.push(((len >> 8) & 0xff) as u8);
        handshake.push((len & 0xff) as u8);
        handshake.extend_from_slice(&body);
        handshake
    }

    #[test]
    fn rejects_encrypted_client_hello_extension_even_with_outer_sni() {
        // Synthetic ECH extension payload (type = outer (0x00), dummy cipher/config/enc/payload).
        let ech_payload = [0x00, 0x00, 0x01, 0x00, 0x01, 0xaa, 0x00, 0x02, 0xbb, 0xcc];

        // 1. ClientHello with both valid outer SNI and ECH (0xfe0d) must be rejected.
        let with_sni_and_ech = build_client_hello_handshake(
            Some("outer.example.com"),
            &[(TLS_EXT_ENCRYPTED_CLIENT_HELLO, &ech_payload)],
        );
        let err = parse_client_hello_sni(&with_sni_and_ech).unwrap_err();
        assert!(matches!(err, TlsPeekError::EncryptedClientHelloForbidden));
        assert_eq!(
            err.to_block_reason(),
            EgressBlockReason::TlsEncryptedClientHelloForbidden
        );

        // 2. ClientHello with ECH (0xfe0d) and require_sni = false (IP literal target) must also be rejected.
        let err_no_sni_req =
            parse_client_hello_sni_with_policy(&with_sni_and_ech, false).unwrap_err();
        assert!(matches!(
            err_no_sni_req,
            TlsPeekError::EncryptedClientHelloForbidden
        ));

        // 3. ClientHello with ECH (0xfe0d) alone (no SNI) must be rejected with EncryptedClientHelloForbidden.
        let ech_only =
            build_client_hello_handshake(None, &[(TLS_EXT_ENCRYPTED_CLIENT_HELLO, &ech_payload)]);
        assert!(matches!(
            parse_client_hello_sni(&ech_only),
            Err(TlsPeekError::EncryptedClientHelloForbidden)
        ));

        // 4. Normal ClientHello with SNI and a benign non-ECH extension still succeeds.
        let benign =
            build_client_hello_handshake(Some("app.example.com"), &[(0x002b, &[0x02, 0x03, 0x04])]);
        assert_eq!(parse_client_hello_sni(&benign).unwrap(), "app.example.com");
    }
}
