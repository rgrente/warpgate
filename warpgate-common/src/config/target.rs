use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use poem::http::{HeaderName, HeaderValue};
use poem_openapi::registry::{MetaSchemaRef, Registry};
use poem_openapi::types::{IsObjectType, ParseError, ParseFromJSON, ParseResult, ToJSON, Type};
use poem_openapi::{Enum, Object, Union};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use warpgate_tls::{
    RustlsSetupError, ServerVerification, TlsCryptoLevel, TlsMode, add_pem_certificates,
    configure_tls_connector, set_client_certificate,
};

use super::defaults::{
    _default_empty_string, _default_empty_vec, _default_mysql_port,
    _default_postgres_idle_timeout_str, _default_postgres_port, _default_rdp_port,
    _default_ssh_ca_mount, _default_ssh_port, _default_username, _default_vnc_port,
};
use crate::secrets::{MaybeSecretRef, SecretRef, StoredSecrets};
use crate::{
    PostQuantumPolicy, Protocol, ProviderId, Secret, SshClientKeyId, StoredSecret, TargetGroupId,
    TargetId,
};

macro_rules! openapi_object_via {
    ($domain:ty, $api:ty) => {
        impl Type for $domain {
            const IS_REQUIRED: bool = true;
            type RawValueType = Self;
            type RawElementValueType = Self;

            fn name() -> Cow<'static, str> {
                <$api>::name()
            }

            fn schema_ref() -> MetaSchemaRef {
                <$api>::schema_ref()
            }

            fn register(registry: &mut Registry) {
                <$api>::register(registry);
            }

            fn as_raw_value(&self) -> Option<&Self::RawValueType> {
                Some(self)
            }

            fn raw_element_iter<'a>(
                &'a self,
            ) -> Box<dyn Iterator<Item = &'a Self::RawElementValueType> + 'a> {
                Box::new(std::iter::once(self))
            }
        }

        impl IsObjectType for $domain {}

        impl ParseFromJSON for $domain {
            fn parse_from_json(value: Option<serde_json::Value>) -> ParseResult<Self> {
                <$api>::parse_from_json(value)
                    .map(Into::into)
                    .map_err(ParseError::propagate)
            }
        }

        impl ToJSON for $domain {
            fn to_json(&self) -> Option<serde_json::Value> {
                <$api>::from(self.clone()).to_json()
            }
        }
    };
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct KubernetesTargetCertificateAuth {
    #[schemars(with = "String")]
    pub certificate: Secret<String>,
    pub private_key: MaybeSecretRef,
}

impl Default for KubernetesTargetCertificateAuth {
    fn default() -> Self {
        Self {
            certificate: Secret::new(String::new()),
            private_key: MaybeSecretRef::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(
    from = "SerializedTargetSSHOptions",
    into = "SerializedTargetSSHOptions"
)]
pub struct TargetSSHOptions {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub crypto_level: SshCryptoLevel,
    pub auth: SSHTargetAuth,
    pub jump_host: Option<TargetId>,
    pub inactivity_timeout_seconds: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum SshCryptoLevel {
    /// Adds SHA-1 key exchanges and MACs, CBC ciphers, 3DES, DSA and RSA-SHA1
    #[serde(rename = "allow_legacy")]
    AllowLegacy,
    /// Current secure algorithms
    #[serde(rename = "modern")]
    #[default]
    Modern,
    /// Only post-quantum hybrid key exchanges
    #[serde(rename = "post_quantum_only")]
    PostQuantumOnly,
}

// How `TargetSSHOptions` is read and written everywhere: the admin API, stored
// rows and GitOps resource files. It carries the boolean that `crypto_level`
// superseded, so that all three keep accepting it under one rule. The boolean
// and this struct go away in v0.32.
// Not a doc comment: poem and schemars would copy one into the schemas.
#[derive(Deserialize, Serialize, Object, JsonSchema)]
#[oai(rename = "TargetSSHOptions")]
#[schemars(rename = "TargetSSHOptions")]
struct SerializedTargetSSHOptions {
    host: String,
    #[serde(default = "_default_ssh_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    port: u16,
    #[serde(default = "_default_username")]
    username: String,
    /// Deprecated, to be removed in v0.32: use `crypto_level`. Ignored when
    /// `crypto_level` is set.
    #[serde(default)]
    #[oai(deprecated)]
    #[schemars(extend("deprecated" = true))]
    allow_insecure_algos: bool,
    // No doc comment: a description wraps the enum reference in allOf, which
    // typescript-fetch misgenerates.
    #[serde(default)]
    crypto_level: Option<SshCryptoLevel>,
    #[serde(default)]
    auth: SSHTargetAuth,
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    jump_host: Option<TargetId>,
    /// Capped at the global `ssh_inactivity_timeout_seconds` parameter
    #[serde(default)]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    inactivity_timeout_seconds: Option<u64>,
}

impl From<SerializedTargetSSHOptions> for TargetSSHOptions {
    fn from(serialized: SerializedTargetSSHOptions) -> Self {
        let from_boolean = if serialized.allow_insecure_algos {
            SshCryptoLevel::AllowLegacy
        } else {
            SshCryptoLevel::Modern
        };
        Self {
            host: serialized.host,
            port: serialized.port,
            username: serialized.username,
            crypto_level: serialized.crypto_level.unwrap_or(from_boolean),
            auth: serialized.auth,
            jump_host: serialized.jump_host,
            inactivity_timeout_seconds: serialized.inactivity_timeout_seconds,
        }
    }
}

impl From<TargetSSHOptions> for SerializedTargetSSHOptions {
    fn from(options: TargetSSHOptions) -> Self {
        Self {
            host: options.host,
            port: options.port,
            username: options.username,
            allow_insecure_algos: options.crypto_level == SshCryptoLevel::AllowLegacy,
            crypto_level: Some(options.crypto_level),
            auth: options.auth,
            jump_host: options.jump_host,
            inactivity_timeout_seconds: options.inactivity_timeout_seconds,
        }
    }
}

openapi_object_via!(TargetSSHOptions, SerializedTargetSSHOptions);

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum SSHTargetAuth {
    #[serde(rename = "password")]
    Password(SshTargetPasswordAuth),
    #[serde(rename = "publickey")]
    PublicKey(SshTargetPublicKeyAuth),
    #[serde(rename = "certificate")]
    Certificate(SshTargetCertificateAuth),
    #[serde(rename = "iam_role")]
    IamRole(SshTargetIamRoleAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct SshTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct SshTargetPublicKeyAuth {
    /// Specific stored client key to authenticate with; `None` uses the keys
    /// marked default.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    pub key_id: Option<SshClientKeyId>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct SshTargetCertificateAuth {
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    #[schemars(length(min = 1, max = 64), pattern(r"^[A-Za-z0-9._-]+$"))]
    pub backend: String,

    /// Mount of the SSH secrets engine
    #[serde(default = "_default_ssh_ca_mount")]
    #[oai(
        default = "_default_ssh_ca_mount",
        validator(min_length = 1, max_length = 255, pattern = r"^[A-Za-z0-9_-]+$")
    )]
    #[schemars(length(min = 1, max = 255), pattern(r"^[A-Za-z0-9_-]+$"))]
    pub mount: String,

    /// Signing role
    #[oai(validator(min_length = 1, max_length = 255, pattern = r"^[A-Za-z0-9_-]+$"))]
    #[schemars(length(min = 1, max = 255), pattern(r"^[A-Za-z0-9_-]+$"))]
    pub role: String,
}

impl Default for SshTargetCertificateAuth {
    fn default() -> Self {
        Self {
            backend: String::new(),
            mount: _default_ssh_ca_mount(),
            role: String::new(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct SshTargetIamRoleAuth {}

impl Default for SSHTargetAuth {
    fn default() -> Self {
        Self::PublicKey(SshTargetPublicKeyAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetHTTPOptions {
    #[serde(default = "_default_empty_string")]
    pub url: String,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub headers: HashMap<String, String>,

    #[serde(default)]
    pub external_host: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum RemoteBrowserClipboardMode {
    #[default]
    #[serde(rename = "disabled")]
    #[oai(rename = "disabled")]
    Disabled,
    #[serde(rename = "copy_only")]
    #[oai(rename = "copy_only")]
    CopyOnly,
    #[serde(rename = "paste_only")]
    #[oai(rename = "paste_only")]
    PasteOnly,
    #[serde(rename = "bidirectional")]
    #[oai(rename = "bidirectional")]
    Bidirectional,
}

pub const DEFAULT_RBI_MAX_FILE_SIZE_BYTES: u64 = 25 * 1024 * 1024;
pub const MAX_RBI_FILE_SIZE_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_RBI_MAX_SESSION_TOTAL_BYTES: u64 = 100 * 1024 * 1024;
pub const MAX_RBI_SESSION_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_RBI_MAX_FILES_PER_SESSION: u32 = 20;
pub const MAX_RBI_FILES_PER_SESSION: u32 = 200;
pub const MAX_RBI_ALLOWED_MIME_TYPES: usize = 64;
pub const MAX_RBI_MIME_TYPE_LEN: usize = 127;
pub const MAX_RBI_ICAP_PROFILE_NAME_LEN: usize = 64;

const fn _default_rbi_max_file_size_bytes() -> u64 {
    DEFAULT_RBI_MAX_FILE_SIZE_BYTES
}

const fn _default_rbi_max_session_total_bytes() -> u64 {
    DEFAULT_RBI_MAX_SESSION_TOTAL_BYTES
}

const fn _default_rbi_max_files_per_session() -> u32 {
    DEFAULT_RBI_MAX_FILES_PER_SESSION
}

pub fn is_valid_canonical_mime_type(mime: &str) -> bool {
    if mime.is_empty() || mime.len() > MAX_RBI_MIME_TYPE_LEN {
        return false;
    }
    if mime.contains('*') || mime.contains(';') || mime.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((top, sub)) = mime.split_once('/') else {
        return false;
    };
    if sub.contains('/') || top.is_empty() || sub.is_empty() {
        return false;
    }
    let valid_part = |part: &str| {
        let mut bytes = part.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return false;
        }
        bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-' | b'_')
        })
    };
    valid_part(top) && valid_part(sub)
}

pub fn is_valid_icap_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_RBI_ICAP_PROFILE_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserFileTransferPolicy {
    /// Maximum size of a single uploaded or downloaded file in bytes (default: 25 MiB, max: 256 MiB).
    #[oai(
        default = "_default_rbi_max_file_size_bytes",
        validator(minimum(value = "1"), maximum(value = "268435456"))
    )]
    #[schemars(range(min = 1, max = 268_435_456))]
    pub max_file_size_bytes: u64,

    /// Cumulative byte budget across all uploads and downloads in one session (default: 100 MiB, max: 1 GiB).
    #[oai(
        default = "_default_rbi_max_session_total_bytes",
        validator(minimum(value = "1"), maximum(value = "1073741824"))
    )]
    #[schemars(range(min = 1, max = 1_073_741_824))]
    pub max_session_total_bytes: u64,

    /// Maximum number of file transfers per session (default: 20, max: 200).
    #[oai(
        default = "_default_rbi_max_files_per_session",
        validator(minimum(value = "1"), maximum(value = "200"))
    )]
    #[schemars(range(min = 1, max = 200))]
    pub max_files_per_session: u32,

    /// Explicit canonical MIME type allowlist (e.g. "application/pdf", "image/png", "text/plain").
    /// Wildcards (any entry containing '*') are rejected. Empty list fails closed when upload/download is enabled.
    #[oai(default)]
    pub allowed_mime_types: Vec<String>,

    /// Optional reference to an operator-configured global ICAP scanner profile name.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[oai(validator(min_length = 1, max_length = 64, pattern = r"^[A-Za-z0-9._-]+$"))]
    #[schemars(length(min = 1, max = 64), pattern(r"^[A-Za-z0-9._-]+$"))]
    pub icap_profile: Option<String>,
}

impl Default for RemoteBrowserFileTransferPolicy {
    fn default() -> Self {
        Self {
            max_file_size_bytes: DEFAULT_RBI_MAX_FILE_SIZE_BYTES,
            max_session_total_bytes: DEFAULT_RBI_MAX_SESSION_TOTAL_BYTES,
            max_files_per_session: DEFAULT_RBI_MAX_FILES_PER_SESSION,
            allowed_mime_types: Vec::new(),
            icap_profile: None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserTransferPolicy {
    // Plain comment and no `#[oai(default)]`: either wraps the enum in allOf,
    // which typescript-fetch misgenerates.
    pub clipboard: RemoteBrowserClipboardMode,
    #[oai(default)]
    pub upload: bool,
    #[oai(default)]
    pub download: bool,
    #[oai(default)]
    pub print: bool,
    #[oai(default)]
    pub file_transfer: RemoteBrowserFileTransferPolicy,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserViewport {
    #[oai(validator(minimum(value = "320"), maximum(value = "7680")))]
    #[schemars(range(min = 320, max = 7680))]
    pub width: u16,
    #[oai(validator(minimum(value = "240"), maximum(value = "4320")))]
    #[schemars(range(min = 240, max = 4320))]
    pub height: u16,
}

impl Default for RemoteBrowserViewport {
    fn default() -> Self {
        Self {
            width: 1920,
            height: 1080,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserSessionLimits {
    /// Maximum session duration in seconds
    #[oai(validator(minimum(value = "60")))]
    #[schemars(range(min = 60))]
    pub max_duration_seconds: Option<u32>,
    /// Idle timeout in seconds
    #[oai(validator(minimum(value = "30")))]
    #[schemars(range(min = 30))]
    pub idle_timeout_seconds: Option<u32>,
    /// Maximum viewport dimensions
    pub viewport_max: Option<RemoteBrowserViewport>,
}

impl Default for RemoteBrowserSessionLimits {
    fn default() -> Self {
        Self {
            max_duration_seconds: Some(3600),
            idle_timeout_seconds: Some(900),
            viewport_max: Some(RemoteBrowserViewport::default()),
        }
    }
}

pub const MAX_EGRESS_AUTH_HEADERS: usize = 16;
pub const MAX_EGRESS_MTLS_CERT_BYTES: usize = 262_144;
pub const FORBIDDEN_EGRESS_AUTH_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "trailers",
    "upgrade",
    "http2-settings",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-accept",
    "sec-websocket-extensions",
    "sec-websocket-protocol",
    "expect",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "forwarded",
];

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserEgressAuth {
    // Plain comment and NO `#[oai(default)]`: either wraps the Union in allOf,
    // which typescript-fetch misgenerates.
    pub http: RemoteBrowserHttpAuth,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_certificate: Option<RemoteBrowserMtlsAuth>,
}

impl RemoteBrowserEgressAuth {
    pub const fn is_configured(&self) -> bool {
        !matches!(self.http, RemoteBrowserHttpAuth::None(_)) || self.client_certificate.is_some()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum RemoteBrowserHttpAuth {
    #[serde(rename = "none")]
    None(RemoteBrowserHttpNoneAuth),
    #[serde(rename = "basic")]
    Basic(RemoteBrowserBasicAuth),
    #[serde(rename = "bearer")]
    Bearer(RemoteBrowserBearerAuth),
    #[serde(rename = "headers")]
    Headers(RemoteBrowserCustomHeadersAuth),
}

impl Default for RemoteBrowserHttpAuth {
    fn default() -> Self {
        Self::None(RemoteBrowserHttpNoneAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
pub struct RemoteBrowserHttpNoneAuth {}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserBasicAuth {
    pub username: String,
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserBearerAuth {
    pub token: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserInjectedHeader {
    pub name: String,
    pub value: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserCustomHeadersAuth {
    pub headers: Vec<RemoteBrowserInjectedHeader>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct RemoteBrowserMtlsAuth {
    #[schemars(with = "String")]
    #[oai(validator(max_length = 262144))]
    pub certificate: Secret<String>,
    pub private_key: MaybeSecretRef,
}

impl Default for RemoteBrowserMtlsAuth {
    fn default() -> Self {
        Self {
            certificate: Secret::new(String::new()),
            private_key: MaybeSecretRef::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct TargetRemoteBrowserOptions {
    pub url: String,

    #[oai(default)]
    pub allowed_origins: Vec<String>,

    #[oai(default)]
    pub allow_private_egress: bool,

    #[oai(default)]
    pub tls: Tls,

    #[oai(default)]
    pub transfer_policy: RemoteBrowserTransferPolicy,

    #[oai(default)]
    pub session_limits: RemoteBrowserSessionLimits,

    #[oai(default)]
    pub egress_auth: RemoteBrowserEgressAuth,
}

// `#[serde(default)]` sits on the container, not on each field, so that
// `Default` is the single source for both an absent `tls` block and an absent
// key inside a present one. Spelling the two separately is how `verify` came to
// mean `false` for an omitted block and `true` for an empty one. Kept as a plain
// comment: a doc comment here would surface in the OpenAPI schema.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(default)]
pub struct Tls {
    pub mode: TlsMode,
    pub verify: bool,
    pub crypto_level: TlsCryptoLevel,
    /// PEM certificates trusted in addition to the system roots when `verify`
    /// is on
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
}

// The API form of `Tls`. A request may omit `crypto_level`. The field is an `Option` and not
// `#[oai(default)]`: a default wraps the enum reference in `allOf`, which client generators mistype
#[derive(Object)]
#[oai(rename = "Tls")]
struct ApiTls {
    mode: TlsMode,
    verify: bool,
    // To be required in 0.32.
    crypto_level: Option<TlsCryptoLevel>,
    /// PEM certificates trusted in addition to the system roots when `verify`
    /// is on
    #[oai(validator(max_length = 262144))]
    ca: Option<String>,
}

impl From<ApiTls> for Tls {
    fn from(tls: ApiTls) -> Self {
        Self {
            mode: tls.mode,
            verify: tls.verify,
            crypto_level: tls.crypto_level.unwrap_or_default(),
            ca: tls.ca,
        }
    }
}

impl From<Tls> for ApiTls {
    fn from(tls: Tls) -> Self {
        Self {
            mode: tls.mode,
            verify: tls.verify,
            crypto_level: Some(tls.crypto_level),
            ca: tls.ca,
        }
    }
}

openapi_object_via!(Tls, ApiTls);

impl Default for Tls {
    fn default() -> Self {
        Self {
            mode: TlsMode::default(),
            // A target that says nothing about certificate checking is not
            // asking for it to be off.
            verify: true,
            crypto_level: TlsCryptoLevel::default(),
            ca: None,
        }
    }
}

impl Tls {
    pub fn verification(&self) -> ServerVerification<'_> {
        if self.verify {
            ServerVerification::Roots {
                extra_roots: self.ca.as_deref().map(str::as_bytes),
            }
        } else {
            ServerVerification::Skip
        }
    }

    /// Fails if `ca` is set but holds no valid certificate
    pub fn check_ca(&self) -> Result<(), RustlsSetupError> {
        match &self.ca {
            Some(pem) => add_pem_certificates(&mut RootCertStore::empty(), pem.as_bytes()),
            None => Ok(()),
        }
    }

    /// Client config for a TLS connection to the target
    pub fn client_config(&self) -> Result<ClientConfig, RustlsSetupError> {
        configure_tls_connector(self.verification(), self.crypto_level)
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum DatabaseTargetAuth {
    #[serde(rename = "password")]
    Password(DatabaseTargetPasswordAuth),
    #[serde(rename = "iam_role")]
    IamRole(DatabaseTargetIamRoleAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct DatabaseTargetPasswordAuth {
    #[serde(default)]
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct DatabaseTargetIamRoleAuth {}

impl Default for DatabaseTargetAuth {
    fn default() -> Self {
        Self::Password(DatabaseTargetPasswordAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetMySqlOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_mysql_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub auth: DatabaseTargetAuth,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub default_database_name: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum PostgresProtocolVersion {
    #[serde(rename = "3.0")]
    #[oai(rename = "3.0")]
    V3_0,
    #[default]
    #[serde(rename = "3.2")]
    #[oai(rename = "3.2")]
    V3_2,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetPostgresOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_postgres_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub auth: DatabaseTargetAuth,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default = "_default_postgres_idle_timeout_str")]
    pub idle_timeout: Option<String>,

    #[serde(default)]
    pub default_database_name: Option<String>,

    #[serde(default)]
    pub protocol_version: PostgresProtocolVersion,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetVncOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_vnc_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default)]
    pub auth: VncTargetAuth,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum VncTargetAuth {
    #[serde(rename = "none")]
    None(VncTargetNoneAuth),
    #[serde(rename = "password")]
    Password(VncTargetPasswordAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct VncTargetNoneAuth {}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct VncTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

impl Default for VncTargetAuth {
    fn default() -> Self {
        Self::None(VncTargetNoneAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Enum, Default, JsonSchema)]
pub enum RdpTargetCompression {
    #[default]
    #[serde(rename = "remotefx")]
    #[oai(rename = "remotefx")]
    RemoteFX,
    #[serde(rename = "lossless")]
    #[oai(rename = "lossless")]
    Lossless,
    /// MS-RDPEGFX
    #[serde(rename = "graphics_pipeline")]
    #[oai(rename = "graphics_pipeline")]
    GraphicsPipeline,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetRdpOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_rdp_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub domain: Option<String>,

    /// Kerberos KDC for network-level authentication: `tcp://dc:88`, `udp://dc:88`
    /// or a KDC proxy `https://` URL. When set, CredSSP negotiates Kerberos (falling
    /// back to NTLM), which accounts barred from NTLM (Protected Users) require.
    /// The target host must then be a name matching its `TERMSRV/` SPN, not an IP.
    /// A post-quantum only crypto level refuses every KDC except an `https://` proxy.
    #[serde(default)]
    #[oai(validator(max_length = 2048, pattern = r"^$|^(tcp|udp|https?)://.+"))]
    #[schemars(length(max = 2048), pattern(r"^$|^(tcp|udp|https?)://.+"))]
    pub kdc_url: Option<String>,

    #[serde(default)]
    pub auth: RdpTargetAuth,

    /// Verify the RDP server's TLS certificate against the system root store.
    /// RDP servers commonly use self-signed certificates, so this is off by default.
    #[serde(default)]
    pub verify_tls: bool,

    #[serde(default)]
    pub compression: RdpTargetCompression,

    /// Show the target's own sign-in screen instead of logging on automatically.
    /// The stored credentials still pass network-level authentication (CredSSP).
    #[serde(default)]
    pub interactive_logon: bool,

    // TLS compatibility/security profile used for the target-facing RDP connection.
    // Kept as a plain comment so OpenAPI emits a direct enum reference. A field
    // description wraps the enum in allOf, which typescript-fetch misgenerates.
    #[serde(default)]
    pub tls_security: RdpTlsSecurity,

    // `None` is `Normal`
    #[serde(default)]
    pub crypto_level: Option<TlsCryptoLevel>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum RdpTlsSecurity {
    /// ~ Windows 2016/10
    #[serde(rename = "tls_1_2")]
    #[default]
    Tls12,
    /// ~ Windows 2012/8
    #[serde(rename = "tls_1_2_with_legacy_ciphers")]
    Tls12WithLegacyCiphers,
    /// ~ Windows 2008/Vista
    #[serde(rename = "tls_1_0_unsafe")]
    Tls10Unsafe,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum RdpTargetAuth {
    #[serde(rename = "password")]
    Password(RdpTargetPasswordAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct RdpTargetPasswordAuth {
    pub password: MaybeSecretRef,
}

impl Default for RdpTargetAuth {
    fn default() -> Self {
        Self::Password(RdpTargetPasswordAuth {
            password: MaybeSecretRef::default(),
        })
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetKubernetesOptions {
    #[serde(default = "_default_empty_string")]
    pub cluster_url: String,

    #[serde(default)]
    pub tls: Tls,

    #[serde(default)]
    pub auth: KubernetesTargetAuth,

    // What reaches the cluster as `Impersonate-*` headers. Plain comment: a
    // field description wraps the enum in allOf, which typescript-fetch
    // misgenerates.
    #[serde(default)]
    pub impersonation: KubernetesImpersonation,
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum KubernetesImpersonation {
    /// Client-supplied impersonation headers are dropped
    #[serde(rename = "off")]
    #[default]
    Off,
    /// Client-supplied impersonation headers are forwarded as-is
    #[serde(rename = "allow_all")]
    AllowAll,
    /// `Impersonate-User` is set to the Warpgate username; client-supplied
    /// impersonation headers are dropped
    #[serde(rename = "warpgate_username")]
    WarpgateUsername,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum KubernetesTargetAuth {
    #[serde(rename = "token")]
    Token(KubernetesTargetTokenAuth),
    #[serde(rename = "certificate")]
    Certificate(KubernetesTargetCertificateAuth),
    #[serde(rename = "iam_role")]
    IamRole(KubernetesTargetIamRoleAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct KubernetesTargetTokenAuth {
    pub token: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, Default, JsonSchema)]
pub struct KubernetesTargetIamRoleAuth {}

impl Default for KubernetesTargetAuth {
    fn default() -> Self {
        Self::Certificate(KubernetesTargetCertificateAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object)]
pub struct Target {
    #[serde(default)]
    pub id: TargetId,
    pub name: String,
    pub description: String,
    #[serde(default = "_default_empty_vec")]
    pub allow_roles: Vec<String>,
    #[serde(flatten)]
    pub options: TargetOptions,
    pub rate_limit_bytes_per_second: Option<u32>,
    pub group_id: Option<TargetGroupId>,
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_requests_disabled: bool,
    pub ticket_require_approval: bool,
    pub require_approval: bool,
    pub ticket_max_uses: Option<i16>,
    #[serde(default)]
    pub provider: Option<ProviderId>,
}

// The admin API's request body for creating or updating a target. GitOps
// resource files are parsed through it too, which applies the same validators.
// Not a doc comment: poem would copy one into the OpenAPI schema.
#[derive(Object)]
pub struct TargetDataRequest {
    pub name: String,
    pub description: Option<String>,
    pub options: TargetOptions,
    pub rate_limit_bytes_per_second: Option<u32>,
    pub group_id: Option<TargetGroupId>,
    #[oai(validator(minimum(value = "1")))]
    pub ticket_max_duration_seconds: Option<i64>,
    pub ticket_requests_disabled: bool,
    pub ticket_require_approval: bool,
    pub require_approval: bool,
    #[oai(validator(minimum(value = "1")))]
    pub ticket_max_uses: Option<i16>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[oai(discriminator_name = "kind", one_of)]
pub enum TargetOptions {
    #[serde(rename = "ssh")]
    Ssh(TargetSSHOptions),
    #[serde(rename = "http")]
    Http(TargetHTTPOptions),
    #[serde(rename = "kubernetes")]
    Kubernetes(TargetKubernetesOptions),
    #[serde(rename = "mysql")]
    MySql(TargetMySqlOptions),
    #[serde(rename = "postgres")]
    Postgres(TargetPostgresOptions),
    #[serde(rename = "vnc")]
    Vnc(TargetVncOptions),
    #[serde(rename = "rdp")]
    Rdp(TargetRdpOptions),
    #[serde(rename = "remote_browser")]
    RemoteBrowser(TargetRemoteBrowserOptions),
}

impl TargetOptions {
    pub const fn tls(&self) -> Option<&Tls> {
        match self {
            Self::Http(TargetHTTPOptions { tls, .. })
            | Self::Kubernetes(TargetKubernetesOptions { tls, .. })
            | Self::MySql(TargetMySqlOptions { tls, .. })
            | Self::Postgres(TargetPostgresOptions { tls, .. })
            | Self::RemoteBrowser(TargetRemoteBrowserOptions { tls, .. }) => Some(tls),
            Self::Ssh(_) | Self::Rdp(_) | Self::Vnc(_) => None,
        }
    }

    /// Resolve global policy overrides before using these options for a real connection.
    #[must_use]
    pub fn for_connection(mut self, policy: &PostQuantumPolicy) -> Self {
        let required = policy.targets.contains(self.protocol());
        match &mut self {
            Self::Ssh(options) => {
                if required {
                    options.crypto_level = SshCryptoLevel::PostQuantumOnly;
                }
            }
            Self::Http(TargetHTTPOptions { tls, .. })
            | Self::Kubernetes(TargetKubernetesOptions { tls, .. })
            | Self::MySql(TargetMySqlOptions { tls, .. })
            | Self::Postgres(TargetPostgresOptions { tls, .. }) => {
                if required {
                    tls.crypto_level = TlsCryptoLevel::PostQuantumOnly;
                }
                if tls.crypto_level == TlsCryptoLevel::PostQuantumOnly {
                    tls.mode = TlsMode::Required;
                }
            }
            Self::RemoteBrowser(TargetRemoteBrowserOptions { tls, .. }) => {
                // Pass-through CONNECT tunnels cannot enforce PQ key-exchange yet,
                // so do not auto-upgrade RemoteBrowser to PostQuantumOnly; enforce
                // TlsMode::Required when explicitly configured.
                if tls.crypto_level == TlsCryptoLevel::PostQuantumOnly {
                    tls.mode = TlsMode::Required;
                }
            }
            Self::Rdp(options) => {
                if required {
                    options.crypto_level = Some(TlsCryptoLevel::PostQuantumOnly);
                }
                if options.crypto_level == Some(TlsCryptoLevel::PostQuantumOnly) {
                    options.tls_security = RdpTlsSecurity::Tls12;
                }
            }
            Self::Vnc(_) => {}
        }
        self
    }

    /// Every external secret reference among the credentials
    pub fn secret_references(&self) -> Vec<SecretRef> {
        self.clone()
            .secrets_mut()
            .into_iter()
            .filter_map(|s| s.as_reference().cloned())
            .collect()
    }

    pub const fn protocol(&self) -> Protocol {
        match self {
            Self::Ssh(_) => Protocol::Ssh,
            Self::Http(_) => Protocol::Http,
            Self::Kubernetes(_) => Protocol::Kubernetes,
            Self::MySql(_) => Protocol::MySql,
            Self::Postgres(_) => Protocol::Postgres,
            Self::Vnc(_) => Protocol::Vnc,
            Self::Rdp(_) => Protocol::Rdp,
            Self::RemoteBrowser(_) => Protocol::RemoteBrowser,
        }
    }

    // both used for connection instructions

    pub fn external_host(&self) -> Option<&str> {
        match self {
            Self::Http(options) => options.external_host.as_deref(),
            _ => None,
        }
    }

    pub fn default_database_name(&self) -> Option<&str> {
        match self {
            Self::MySql(options) => options.default_database_name.as_deref(),
            Self::Postgres(options) => options.default_database_name.as_deref(),
            _ => None,
        }
    }
}

/// List refs to all credential slots of a target
pub trait TargetSecrets {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef>;
}

impl TargetSecrets for TargetSSHOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match &mut self.auth {
            SSHTargetAuth::Password(auth) => vec![&mut auth.password],
            SSHTargetAuth::PublicKey(_)
            | SSHTargetAuth::Certificate(_)
            | SSHTargetAuth::IamRole(_) => vec![],
        }
    }
}

impl TargetSecrets for TargetHTTPOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        vec![]
    }
}

impl TargetHTTPOptions {
    fn redact_credentials(&mut self) {
        // redact secrets/tokens that might be passed via headers
        self.headers.values_mut().for_each(String::clear);
        // redact auth from the URL
        let Some(mut url) = url::Url::parse(&self.url).ok().filter(url::Url::has_host) else {
            self.url.clear();
            return;
        };
        // Only a URL with credentials is rewritten. `Url` normalizes its
        // output, and the GitOps plan treats every field that redaction
        // changes as a credential.
        if !url.username().is_empty() || url.password().is_some() {
            // Infallible once the URL has a host
            let _ = url.set_username("");
            let _ = url.set_password(None);
            self.url = url.into();
        }
    }
}

impl TargetSecrets for TargetKubernetesOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match &mut self.auth {
            KubernetesTargetAuth::Token(auth) => vec![&mut auth.token],
            KubernetesTargetAuth::Certificate(auth) => vec![&mut auth.private_key],
            KubernetesTargetAuth::IamRole(_) => vec![],
        }
    }
}

impl TargetSecrets for DatabaseTargetAuth {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match self {
            Self::Password(auth) => vec![&mut auth.password],
            Self::IamRole(_) => vec![],
        }
    }
}

impl TargetSecrets for TargetMySqlOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        self.auth.secrets_mut()
    }
}

impl TargetSecrets for TargetPostgresOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        self.auth.secrets_mut()
    }
}

impl TargetSecrets for TargetVncOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match &mut self.auth {
            VncTargetAuth::Password(auth) => vec![&mut auth.password],
            VncTargetAuth::None(_) => vec![],
        }
    }
}

impl TargetSecrets for TargetRdpOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        let RdpTargetAuth::Password(auth) = &mut self.auth;
        vec![&mut auth.password]
    }
}

impl TargetSecrets for TargetRemoteBrowserOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        let mut slots = Vec::new();
        match &mut self.egress_auth.http {
            RemoteBrowserHttpAuth::None(_) => {}
            RemoteBrowserHttpAuth::Basic(auth) => slots.push(&mut auth.password),
            RemoteBrowserHttpAuth::Bearer(auth) => slots.push(&mut auth.token),
            RemoteBrowserHttpAuth::Headers(auth) => {
                for header in &mut auth.headers {
                    slots.push(&mut header.value);
                }
            }
        }
        if let Some(mtls) = &mut self.egress_auth.client_certificate {
            slots.push(&mut mtls.private_key);
        }
        slots
    }
}

fn redact_url_userinfo(raw: &mut String) {
    let Some(mut parsed) = url::Url::parse(raw).ok().filter(url::Url::has_host) else {
        raw.clear();
        return;
    };
    // Only a URL with credentials is rewritten. `Url` normalizes its
    // output, and the GitOps plan treats every field that redaction
    // changes as a credential.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        // Infallible once the URL has a host
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        *raw = parsed.into();
    }
}

pub fn validate_egress_basic_username(username: &str) -> Result<(), String> {
    if username
        .bytes()
        .any(|b| b == b':' || b == b'\r' || b == b'\n' || b == b'\0')
    {
        return Err(
            "basic auth username must not contain ':', CR, LF, or NUL characters".to_owned(),
        );
    }
    Ok(())
}

pub fn validate_egress_basic_credentials(username: &str, password: &str) -> Result<(), String> {
    validate_egress_basic_username(username)?;
    if password
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
    {
        return Err("basic auth password must not contain CR, LF, or NUL characters".to_owned());
    }
    if username.is_empty() && password.is_empty() {
        return Err("basic auth requires a non-empty username or password".to_owned());
    }
    Ok(())
}

pub fn validate_egress_bearer_token(token: &str) -> Result<(), String> {
    if token.trim().is_empty() {
        return Err("bearer token must not be empty".to_owned());
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(
            "bearer token must contain only visible ASCII characters without whitespace or control bytes"
                .to_owned(),
        );
    }
    Ok(())
}

pub fn validate_egress_header_name(name: &str) -> Result<HeaderName, String> {
    let parsed = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| format!("invalid HTTP header name '{name}'"))?;
    if FORBIDDEN_EGRESS_AUTH_HEADERS.contains(&parsed.as_str()) {
        return Err(format!(
            "HTTP header '{}' is forbidden in egress authentication",
            parsed.as_str()
        ));
    }
    Ok(parsed)
}

pub fn validate_egress_header_value(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("custom header value must not be empty".to_owned());
    }
    if value.bytes().any(|b| {
        b == b'\r' || b == b'\n' || b == b'\0' || (b != b'\t' && !(0x20..=0x7e).contains(&b))
    }) {
        return Err(
            "custom header value must contain only visible ASCII characters, spaces, or tabs"
                .to_owned(),
        );
    }
    HeaderValue::from_str(value)
        .map_err(|_| "custom header value is not a valid RFC 9110 header value".to_owned())?;
    Ok(())
}

pub fn validate_egress_mtls_certificate_pem(
    cert_pem: &str,
) -> Result<Vec<CertificateDer<'static>>, String> {
    if cert_pem.len() > MAX_EGRESS_MTLS_CERT_BYTES {
        return Err(format!(
            "client certificate PEM exceeds maximum size of {MAX_EGRESS_MTLS_CERT_BYTES} bytes"
        ));
    }
    if cert_pem.trim().is_empty() {
        return Err("client certificate PEM must not be empty".to_owned());
    }
    let has_private_key_header = cert_pem.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("-----BEGIN ") && trimmed.contains("PRIVATE KEY")
    });
    if has_private_key_header || PrivateKeyDer::from_pem_slice(cert_pem.as_bytes()).is_ok() {
        return Err(
            "client certificate field must not contain a PEM private key; place the private key in private_key"
                .to_owned(),
        );
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid client certificate PEM: {e}"))?;
    if certs.is_empty() {
        return Err("client certificate PEM contains no valid X.509 certificates".to_owned());
    }
    Ok(certs)
}

pub fn validate_egress_mtls_pair(
    cert_pem: &str,
    key_pem: &str,
    crypto_level: TlsCryptoLevel,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = validate_egress_mtls_certificate_pem(cert_pem)?;
    if key_pem.trim().is_empty() {
        return Err("client certificate private key must not be empty".to_owned());
    }
    let _ = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| format!("invalid client private key PEM: {e}"))?;
    let mut cfg = configure_tls_connector(ServerVerification::Skip, crypto_level)
        .map_err(|e| format!("failed to initialize TLS config for mTLS validation: {e}"))?;
    set_client_certificate(&mut cfg, cert_pem.as_bytes(), key_pem.as_bytes()).map_err(|e| {
        format!("client certificate and private key do not match or are invalid: {e}")
    })?;
    Ok(certs)
}

impl TargetRemoteBrowserOptions {
    pub fn redact_credentials(&mut self) {
        // Redact auth from the URL and allowed origins, mirroring
        // TargetHTTPOptions::redact_credentials.
        redact_url_userinfo(&mut self.url);
        for origin in &mut self.allowed_origins {
            redact_url_userinfo(origin);
        }
        if let Some(mtls) = &mut self.egress_auth.client_certificate {
            mtls.certificate = Secret::new(String::new());
        }
    }

    pub fn validate_egress_auth(&self) -> Result<(), String> {
        if !self.egress_auth.is_configured() {
            return Ok(());
        }

        let parsed_url = url::Url::parse(&self.url)
            .map_err(|e| format!("invalid target URL for egress authentication: {e}"))?;
        if parsed_url.scheme() != "https" || !parsed_url.has_host() {
            return Err("egress authentication requires an https:// target URL".to_owned());
        }
        if self.tls.mode == TlsMode::Disabled {
            return Err(
                "egress authentication cannot be enabled when target TLS mode is disabled"
                    .to_owned(),
            );
        }

        match &self.egress_auth.http {
            RemoteBrowserHttpAuth::None(_) => {}
            RemoteBrowserHttpAuth::Basic(auth) => {
                validate_egress_basic_username(&auth.username)?;
                match &auth.password {
                    MaybeSecretRef::Inline(stored) => {
                        let revealed = stored
                            .reveal()
                            .map_err(|e| format!("failed to decrypt basic auth password: {e}"))?;
                        validate_egress_basic_credentials(
                            &auth.username,
                            revealed.expose_secret(),
                        )?;
                    }
                    MaybeSecretRef::Reference(_) => {}
                    MaybeSecretRef::Malformed(_) => {
                        return Err("malformed secret reference in basic auth password".to_owned());
                    }
                }
            }
            RemoteBrowserHttpAuth::Bearer(auth) => match &auth.token {
                MaybeSecretRef::Inline(stored) => {
                    let revealed = stored
                        .reveal()
                        .map_err(|e| format!("failed to decrypt bearer token: {e}"))?;
                    validate_egress_bearer_token(revealed.expose_secret())?;
                }
                MaybeSecretRef::Reference(_) => {}
                MaybeSecretRef::Malformed(_) => {
                    return Err("malformed secret reference in bearer token".to_owned());
                }
            },
            RemoteBrowserHttpAuth::Headers(auth) => {
                if auth.headers.is_empty() || auth.headers.len() > MAX_EGRESS_AUTH_HEADERS {
                    return Err(format!(
                        "custom headers auth requires between 1 and {MAX_EGRESS_AUTH_HEADERS} headers"
                    ));
                }
                let mut seen = HashSet::with_capacity(auth.headers.len());
                for header in &auth.headers {
                    let parsed_name = validate_egress_header_name(&header.name)?;
                    if !seen.insert(parsed_name.as_str().to_owned()) {
                        return Err(format!(
                            "duplicate custom header '{}' (header names are case-insensitive)",
                            parsed_name.as_str()
                        ));
                    }
                    match &header.value {
                        MaybeSecretRef::Inline(stored) => {
                            let revealed = stored.reveal().map_err(|e| {
                                format!(
                                    "failed to decrypt value for custom header '{}': {e}",
                                    parsed_name.as_str()
                                )
                            })?;
                            validate_egress_header_value(revealed.expose_secret())?;
                        }
                        MaybeSecretRef::Reference(_) => {}
                        MaybeSecretRef::Malformed(_) => {
                            return Err(format!(
                                "malformed secret reference in custom header '{}'",
                                parsed_name.as_str()
                            ));
                        }
                    }
                }
            }
        }

        if let Some(mtls) = &self.egress_auth.client_certificate {
            let cert_pem = mtls.certificate.expose_secret();
            validate_egress_mtls_certificate_pem(cert_pem)?;
            match &mtls.private_key {
                MaybeSecretRef::Inline(stored) => {
                    let revealed = stored
                        .reveal()
                        .map_err(|e| format!("failed to decrypt client private key: {e}"))?;
                    validate_egress_mtls_pair(
                        cert_pem,
                        revealed.expose_secret(),
                        self.tls.crypto_level,
                    )?;
                }
                MaybeSecretRef::Reference(_) => {}
                MaybeSecretRef::Malformed(_) => {
                    return Err(
                        "malformed secret reference in client certificate private key".to_owned(),
                    );
                }
            }
        }

        Ok(())
    }

    pub fn validate_file_transfer_policy(&self) -> Result<(), String> {
        let policy = &self.transfer_policy.file_transfer;
        if policy.max_file_size_bytes == 0 || policy.max_file_size_bytes > MAX_RBI_FILE_SIZE_BYTES {
            return Err(format!(
                "max_file_size_bytes must be between 1 and {MAX_RBI_FILE_SIZE_BYTES}"
            ));
        }
        if policy.max_session_total_bytes == 0
            || policy.max_session_total_bytes > MAX_RBI_SESSION_TOTAL_BYTES
        {
            return Err(format!(
                "max_session_total_bytes must be between 1 and {MAX_RBI_SESSION_TOTAL_BYTES}"
            ));
        }
        if policy.max_file_size_bytes > policy.max_session_total_bytes {
            return Err("max_file_size_bytes must not exceed max_session_total_bytes".to_owned());
        }
        if policy.max_files_per_session == 0
            || policy.max_files_per_session > MAX_RBI_FILES_PER_SESSION
        {
            return Err(format!(
                "max_files_per_session must be between 1 and {MAX_RBI_FILES_PER_SESSION}"
            ));
        }
        if policy.allowed_mime_types.len() > MAX_RBI_ALLOWED_MIME_TYPES {
            return Err(format!(
                "allowed_mime_types must contain at most {MAX_RBI_ALLOWED_MIME_TYPES} entries"
            ));
        }
        let mut seen = HashSet::with_capacity(policy.allowed_mime_types.len());
        for mime in &policy.allowed_mime_types {
            if !is_valid_canonical_mime_type(mime) {
                return Err(format!(
                    "invalid MIME type {mime:?}: expected canonical lowercase type/subtype without wildcards or parameters"
                ));
            }
            if !seen.insert(mime.as_str()) {
                return Err(format!(
                    "duplicate MIME type {mime:?} in allowed_mime_types"
                ));
            }
        }
        if let Some(profile) = &policy.icap_profile
            && !is_valid_icap_profile_name(profile)
        {
            return Err(format!(
                "invalid icap_profile name {profile:?}: expected 1..={MAX_RBI_ICAP_PROFILE_NAME_LEN} characters matching [A-Za-z0-9._-]"
            ));
        }
        Ok(())
    }
}

impl TargetSecrets for TargetOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        match self {
            Self::Ssh(o) => o.secrets_mut(),
            Self::Http(o) => o.secrets_mut(),
            Self::Kubernetes(o) => o.secrets_mut(),
            Self::MySql(o) => o.secrets_mut(),
            Self::Postgres(o) => o.secrets_mut(),
            Self::Vnc(o) => o.secrets_mut(),
            Self::Rdp(o) => o.secrets_mut(),
            Self::RemoteBrowser(o) => o.secrets_mut(),
        }
    }
}

impl StoredSecrets for TargetOptions {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        self.secrets_mut()
            .into_iter()
            .filter_map(|slot| {
                // Only looks like a reference; it may be a legacy plaintext password
                if let MaybeSecretRef::Malformed(raw) = slot {
                    *slot = MaybeSecretRef::Inline(std::mem::take(raw).into());
                }
                slot.inline_mut()
            })
            .collect()
    }

    fn redact(&mut self) {
        for secret in self.stored_secrets_mut() {
            *secret = StoredSecret::default();
        }
        match self {
            Self::Http(options) => options.redact_credentials(),
            Self::RemoteBrowser(options) => options.redact_credentials(),
            _ => {}
        }
    }
}

impl StoredSecrets for Target {
    fn stored_secrets_mut(&mut self) -> Vec<&mut StoredSecret> {
        self.options.stored_secrets_mut()
    }

    fn redact(&mut self) {
        self.options.redact();
    }
}

#[cfg(test)]
mod tests {

    use serde_json::json;

    use super::{
        DatabaseTargetAuth, DatabaseTargetIamRoleAuth, DatabaseTargetPasswordAuth, MaybeSecretRef,
        PostQuantumPolicy, PostgresProtocolVersion, Protocol, RdpTargetCompression, RdpTlsSecurity,
        RemoteBrowserClipboardMode, RemoteBrowserSessionLimits, RemoteBrowserTransferPolicy,
        RemoteBrowserViewport, SSHTargetAuth, SecretRef, SshCryptoLevel, SshTargetCertificateAuth,
        SshTargetIamRoleAuth, SshTargetPasswordAuth, SshTargetPublicKeyAuth, Target,
        TargetHTTPOptions, TargetKubernetesOptions, TargetMySqlOptions, TargetOptions,
        TargetPostgresOptions, TargetRdpOptions, TargetRemoteBrowserOptions, TargetSSHOptions, Tls,
        TlsCryptoLevel, TlsMode,
    };
    use crate::{PostQuantumTargetProtocol, StoredSecrets};

    const REFERENCE: &str = "secret://vault-prod/secret/db#password";

    fn ssh_options(auth: SSHTargetAuth) -> TargetOptions {
        let mut options: TargetSSHOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        options.auth = auth;
        TargetOptions::Ssh(options)
    }

    fn reference() -> MaybeSecretRef {
        SecretRef {
            backend: "vault-prod".into(),
            mount: "secret".into(),
            path: "db".into(),
            field: "password".into(),
        }
        .into()
    }

    fn db_password_auth(password: MaybeSecretRef) -> DatabaseTargetAuth {
        DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth { password })
    }

    #[test]
    fn password_references_are_collected() {
        let ssh = ssh_options(SSHTargetAuth::Password(SshTargetPasswordAuth {
            password: reference(),
        }));
        let mut mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        mysql.auth = db_password_auth(reference());
        let mut postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        postgres.auth = db_password_auth(reference());

        for options in [
            ssh,
            TargetOptions::MySql(mysql),
            TargetOptions::Postgres(postgres),
        ] {
            let refs = options.secret_references();
            assert_eq!(refs.len(), 1);
            assert_eq!(refs[0].to_string(), REFERENCE);
        }
    }

    #[test]
    fn inline_and_non_password_credentials_are_not_references() {
        let mut mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        mysql.auth = DatabaseTargetAuth::IamRole(DatabaseTargetIamRoleAuth::default());
        let mut postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        postgres.auth = db_password_auth(MaybeSecretRef::default());
        let cases = [
            ssh_options(SSHTargetAuth::Password(SshTargetPasswordAuth {
                password: MaybeSecretRef::default(),
            })),
            ssh_options(SSHTargetAuth::PublicKey(SshTargetPublicKeyAuth::default())),
            ssh_options(SSHTargetAuth::Certificate(
                SshTargetCertificateAuth::default(),
            )),
            ssh_options(SSHTargetAuth::IamRole(SshTargetIamRoleAuth::default())),
            TargetOptions::MySql(mysql),
            TargetOptions::Postgres(postgres),
            TargetOptions::Http(serde_json::from_str(r#"{"url":"http://x"}"#).unwrap()),
            TargetOptions::Kubernetes(serde_json::from_str("{}").unwrap()),
        ];
        for options in cases {
            assert!(options.secret_references().is_empty());
        }
    }

    /// A reference names where a credential lives; encrypting or blanking it
    /// would hide which backend a target uses from both the UI and the resolver.
    #[test]
    fn references_are_not_stored_secrets() {
        let mut options = ssh_options(SSHTargetAuth::Password(SshTargetPasswordAuth {
            password: reference(),
        }));
        let original = options.clone();

        assert!(options.stored_secrets_mut().is_empty());
        assert!(!options.reencrypt_all().unwrap());
        options.redact();
        assert_eq!(options, original);
    }

    /// These fields stopped being `Option`, and m00087 drops the explicit nulls
    /// left behind rather than translating them. Their defaults therefore have to
    /// keep producing what the old `unwrap_or` did.
    #[test]
    fn an_omitted_field_defaults_to_what_the_option_fell_back_to() {
        let ssh: TargetSSHOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        let http: TargetHTTPOptions = serde_json::from_str(r#"{"url":"http://t"}"#).unwrap();
        let mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        let postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        let rdp: TargetRdpOptions = serde_json::from_str("{}").unwrap();

        assert_eq!(ssh.crypto_level, SshCryptoLevel::Modern);
        assert!(http.headers.is_empty());
        assert_eq!(postgres.protocol_version, PostgresProtocolVersion::V3_2);
        assert_eq!(rdp.compression, RdpTargetCompression::RemoteFX);
        assert_eq!(rdp.tls_security, RdpTlsSecurity::Tls12);
        let empty_password = DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth::default());
        assert_eq!(mysql.auth, empty_password);
        assert_eq!(postgres.auth, empty_password);
    }

    fn ssh_from(json: serde_json::Value) -> TargetSSHOptions {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn crypto_level_falls_back_to_the_boolean_it_superseded() {
        use SshCryptoLevel::{AllowLegacy, Modern, PostQuantumOnly};
        let level = |json| ssh_from(json).crypto_level;

        assert_eq!(
            level(json!({"host": "h", "allow_insecure_algos": true})),
            AllowLegacy
        );
        assert_eq!(
            level(json!({"host": "h", "allow_insecure_algos": false})),
            Modern
        );
        assert_eq!(
            level(
                json!({"host": "h", "allow_insecure_algos": true, "crypto_level": "post_quantum_only"})
            ),
            PostQuantumOnly
        );
        assert_eq!(
            level(
                json!({"host": "h", "allow_insecure_algos": false, "crypto_level": "allow_legacy"})
            ),
            AllowLegacy
        );
    }

    /// A node that predates `crypto_level` reads only the boolean, and GitOps
    /// accepts exactly the keys a parsed resource serializes back.
    #[test]
    fn serialized_options_keep_the_boolean_in_step_with_the_level() {
        for (level, name, boolean) in [
            (SshCryptoLevel::AllowLegacy, "allow_legacy", true),
            (SshCryptoLevel::Modern, "modern", false),
            (SshCryptoLevel::PostQuantumOnly, "post_quantum_only", false),
        ] {
            let mut options = ssh_from(json!({"host": "h"}));
            options.crypto_level = level;
            let stored = serde_json::to_value(options).unwrap();
            assert_eq!(stored["crypto_level"], name);
            assert_eq!(stored["allow_insecure_algos"], boolean);
        }
    }

    #[test]
    fn the_api_requires_the_boolean_and_lets_the_level_override_it() {
        use poem_openapi::types::{ParseFromJSON, ToJSON};
        let parse = |json| TargetSSHOptions::parse_from_json(Some(json));
        let auth = json!({"kind": "PublicKey"});
        let base = json!({"host": "h", "port": 22, "username": "u", "auth": auth});
        let with = |extra: serde_json::Value| {
            let mut request = base.clone();
            request
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            request
        };

        assert!(parse(base.clone()).is_err());
        assert!(parse(with(json!({"crypto_level": "PostQuantumOnly"}))).is_err());

        let legacy = parse(with(json!({"allow_insecure_algos": true}))).unwrap();
        assert_eq!(legacy.crypto_level, SshCryptoLevel::AllowLegacy);
        let response = legacy.to_json().unwrap();
        assert_eq!(response["allow_insecure_algos"], true);
        assert_eq!(response["crypto_level"], "AllowLegacy");

        let post_quantum = parse(with(
            json!({"allow_insecure_algos": false, "crypto_level": "PostQuantumOnly"}),
        ))
        .unwrap();
        assert_eq!(post_quantum.crypto_level, SshCryptoLevel::PostQuantumOnly);
        assert_eq!(
            post_quantum.to_json().unwrap()["allow_insecure_algos"],
            false
        );

        let both = with(json!({"allow_insecure_algos": true, "crypto_level": "Modern"}));
        assert_eq!(parse(both).unwrap().crypto_level, SshCryptoLevel::Modern);
    }

    #[test]
    fn tls_crypto_level_is_optional_in_api_requests() {
        use poem_openapi::types::ParseFromJSON;
        use warpgate_tls::TlsCryptoLevel;

        let parse = |json| Tls::parse_from_json(Some(json)).unwrap().crypto_level;
        assert_eq!(
            parse(json!({"mode": "Required", "verify": true})),
            TlsCryptoLevel::Normal
        );
        assert_eq!(
            parse(json!({"mode": "Required", "verify": true, "crypto_level": "PostQuantumOnly"})),
            TlsCryptoLevel::PostQuantumOnly
        );
    }

    #[test]
    fn tls_ca_survives_the_api_form() {
        use poem_openapi::types::{ParseFromJSON, ToJSON};

        let pem = "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n";
        let tls =
            Tls::parse_from_json(Some(json!({"mode": "Required", "verify": true, "ca": pem})))
                .unwrap();
        assert_eq!(tls.ca.as_deref(), Some(pem));
        assert_eq!(tls.to_json().unwrap()["ca"], pem);
    }

    fn default_options(protocol: Protocol) -> TargetOptions {
        let options = |kind: &str, body: serde_json::Value| {
            serde_json::from_value(json!({ kind: body })).unwrap()
        };
        match protocol {
            Protocol::Ssh => options("ssh", json!({"host": "h"})),
            Protocol::Http => options("http", json!({"url": "http://t"})),
            Protocol::Kubernetes => options("kubernetes", json!({"cluster_url": "https://k"})),
            Protocol::MySql => options("mysql", json!({"host": "h"})),
            Protocol::Postgres => options("postgres", json!({"host": "h"})),
            Protocol::Vnc => options("vnc", json!({"host": "h"})),
            Protocol::Rdp => options("rdp", json!({"host": "h"})),
            Protocol::RemoteBrowser => {
                options("remote_browser", json!({"url": "https://app.example.com"}))
            }
        }
    }

    #[test]
    fn the_target_policy_tightens_exactly_the_protocols_it_can() {
        let everything = PostQuantumPolicy {
            targets: Protocol::all().collect(),
            ..Default::default()
        };
        for protocol in Protocol::all() {
            let stored = default_options(protocol);
            assert_eq!(stored.protocol(), protocol);
            assert_eq!(
                stored.clone().for_connection(&PostQuantumPolicy::default()),
                stored,
                "{protocol}"
            );
            assert_eq!(
                stored.clone().for_connection(&everything) != stored,
                PostQuantumTargetProtocol::of(protocol).is_some(),
                "{protocol}"
            );
        }
    }

    #[test]
    fn post_quantum_only_tls_cannot_be_skipped() {
        let policy = PostQuantumPolicy {
            targets: [Protocol::MySql].into_iter().collect(),
            ..Default::default()
        };
        let TargetOptions::MySql(mysql) = default_options(Protocol::MySql).for_connection(&policy)
        else {
            unreachable!()
        };
        assert_eq!(mysql.tls.crypto_level, TlsCryptoLevel::PostQuantumOnly);
        assert_eq!(mysql.tls.mode, TlsMode::Required);

        let mut own_choice: TargetHTTPOptions =
            serde_json::from_value(json!({"url": "http://t"})).unwrap();
        own_choice.tls.mode = TlsMode::Disabled;
        own_choice.tls.crypto_level = TlsCryptoLevel::PostQuantumOnly;
        let TargetOptions::Http(http) =
            TargetOptions::Http(own_choice).for_connection(&PostQuantumPolicy::default())
        else {
            unreachable!()
        };
        assert_eq!(http.tls.mode, TlsMode::Required);

        let TargetOptions::Ssh(ssh) =
            default_options(Protocol::Ssh).for_connection(&PostQuantumPolicy {
                targets: [Protocol::Ssh].into_iter().collect(),
                ..Default::default()
            })
        else {
            unreachable!()
        };
        assert_eq!(ssh.crypto_level, SshCryptoLevel::PostQuantumOnly);

        let legacy_rdp: TargetOptions = serde_json::from_value(json!({"rdp": {
            "host": "h", "tls_security": "tls_1_0_unsafe", "crypto_level": "post_quantum_only",
        }}))
        .unwrap();
        let TargetOptions::Rdp(rdp) = legacy_rdp.for_connection(&PostQuantumPolicy::default())
        else {
            unreachable!()
        };
        assert_eq!(rdp.tls_security, RdpTlsSecurity::Tls12);
    }

    /// The two ways of saying "nothing specified" — an absent `tls` block and an
    /// empty one — must both resolve to verifying.
    #[test]
    fn every_target_kind_defaults_to_verifying() {
        use serde_json::from_str;

        let http = |json: &str| from_str::<TargetHTTPOptions>(json).unwrap().tls;
        let mysql = |json: &str| from_str::<TargetMySqlOptions>(json).unwrap().tls;
        let postgres = |json: &str| from_str::<TargetPostgresOptions>(json).unwrap().tls;
        let kubernetes = |json: &str| from_str::<TargetKubernetesOptions>(json).unwrap().tls;
        let remote_browser = |json: &str| from_str::<TargetRemoteBrowserOptions>(json).unwrap().tls;

        for tls in [
            http(r#"{"url":"http://t"}"#),
            http(r#"{"url":"http://t","tls":{}}"#),
            mysql("{}"),
            mysql(r#"{"tls":{}}"#),
            postgres("{}"),
            postgres(r#"{"tls":{}}"#),
            kubernetes("{}"),
            kubernetes(r#"{"tls":{}}"#),
            remote_browser(r#"{"url":"https://t"}"#),
            remote_browser(r#"{"url":"https://t","tls":{}}"#),
        ] {
            assert!(tls.verify);
            assert_eq!(tls, Tls::default());
        }
    }

    /// Fails when a protocol gains a credential field that `secrets_mut` does not
    /// list: every sentinel string in the serialized options must be a slot.
    #[test]
    fn every_secret_field_is_a_slot() {
        use std::str::FromStr;

        use super::{
            KubernetesTargetAuth, KubernetesTargetCertificateAuth, KubernetesTargetTokenAuth,
            MaybeSecretRef, RdpTargetAuth, RdpTargetPasswordAuth, SSHTargetAuth,
            SshTargetPasswordAuth, TargetOptions, TargetSecrets, VncTargetAuth,
            VncTargetPasswordAuth,
        };

        fn sentinels(value: &serde_json::Value) -> usize {
            match value {
                serde_json::Value::String(s) => usize::from(s == "s"),
                serde_json::Value::Object(map) => map.values().map(sentinels).sum(),
                serde_json::Value::Array(items) => items.iter().map(sentinels).sum(),
                _ => 0,
            }
        }

        let secret = || MaybeSecretRef::from_str("s").unwrap();
        let mut ssh: TargetSSHOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        ssh.auth = SSHTargetAuth::Password(SshTargetPasswordAuth { password: secret() });
        let mut mysql: TargetMySqlOptions = serde_json::from_str("{}").unwrap();
        mysql.auth =
            DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth { password: secret() });
        let mut postgres: TargetPostgresOptions = serde_json::from_str("{}").unwrap();
        postgres.auth =
            DatabaseTargetAuth::Password(DatabaseTargetPasswordAuth { password: secret() });
        let mut vnc: super::TargetVncOptions = serde_json::from_str(r#"{"host":"h"}"#).unwrap();
        vnc.auth = VncTargetAuth::Password(VncTargetPasswordAuth { password: secret() });
        let mut rdp: TargetRdpOptions = serde_json::from_str("{}").unwrap();
        rdp.auth = RdpTargetAuth::Password(RdpTargetPasswordAuth { password: secret() });
        let mut k8s_token: TargetKubernetesOptions = serde_json::from_str("{}").unwrap();
        k8s_token.auth = KubernetesTargetAuth::Token(KubernetesTargetTokenAuth { token: secret() });
        let mut k8s_cert: TargetKubernetesOptions = serde_json::from_str("{}").unwrap();
        k8s_cert.auth = KubernetesTargetAuth::Certificate(KubernetesTargetCertificateAuth {
            certificate: "c".to_string().into(),
            private_key: secret(),
        });
        let mut rbi_basic: TargetRemoteBrowserOptions =
            serde_json::from_str(r#"{"url":"https://app.example.com"}"#).unwrap();
        rbi_basic.egress_auth.http =
            super::RemoteBrowserHttpAuth::Basic(super::RemoteBrowserBasicAuth {
                username: "svc".into(),
                password: secret(),
            });
        let mut rbi_bearer: TargetRemoteBrowserOptions =
            serde_json::from_str(r#"{"url":"https://app.example.com"}"#).unwrap();
        rbi_bearer.egress_auth.http =
            super::RemoteBrowserHttpAuth::Bearer(super::RemoteBrowserBearerAuth {
                token: secret(),
            });
        let mut rbi_headers_and_mtls: TargetRemoteBrowserOptions =
            serde_json::from_str(r#"{"url":"https://app.example.com"}"#).unwrap();
        rbi_headers_and_mtls.egress_auth = super::RemoteBrowserEgressAuth {
            http: super::RemoteBrowserHttpAuth::Headers(super::RemoteBrowserCustomHeadersAuth {
                headers: vec![
                    super::RemoteBrowserInjectedHeader {
                        name: "X-Api-Key".into(),
                        value: secret(),
                    },
                    super::RemoteBrowserInjectedHeader {
                        name: "X-Tenant".into(),
                        value: secret(),
                    },
                ],
            }),
            client_certificate: Some(super::RemoteBrowserMtlsAuth {
                certificate: "c".to_string().into(),
                private_key: secret(),
            }),
        };

        for mut options in [
            TargetOptions::Ssh(ssh),
            TargetOptions::MySql(mysql),
            TargetOptions::Postgres(postgres),
            TargetOptions::Vnc(vnc),
            TargetOptions::Rdp(rdp),
            TargetOptions::Kubernetes(k8s_token),
            TargetOptions::Kubernetes(k8s_cert),
            TargetOptions::Http(serde_json::from_str(r#"{"url":"http://t"}"#).unwrap()),
            TargetOptions::RemoteBrowser(
                serde_json::from_str(r#"{"url":"https://app.example.com"}"#).unwrap(),
            ),
            TargetOptions::RemoteBrowser(rbi_basic),
            TargetOptions::RemoteBrowser(rbi_bearer),
            TargetOptions::RemoteBrowser(rbi_headers_and_mtls),
        ] {
            let rendered = serde_json::to_value(&options).unwrap();
            assert_eq!(
                options.secrets_mut().len(),
                sentinels(&rendered),
                "{rendered}"
            );
        }
    }

    /// Session snapshots are stored redacted; everything else about the target has
    /// to survive, since the snapshot is what the session list displays.
    #[test]
    fn redaction_blanks_credentials_and_keeps_the_rest() {
        use std::str::FromStr;

        let mut mysql: TargetMySqlOptions =
            serde_json::from_str(r#"{"host":"db","username":"root"}"#).unwrap();
        mysql.auth = db_password_auth(MaybeSecretRef::from_str("hunter2").unwrap());
        let options = TargetOptions::MySql(mysql);

        let snapshot = serde_json::to_value(options.redacted()).unwrap();

        assert_eq!(snapshot["mysql"]["auth"]["password"], "");
        assert_eq!(snapshot["mysql"]["host"], "db");
        assert_eq!(snapshot["mysql"]["username"], "root");
    }

    const MALFORMED: &str = "secret://not a valid ref";

    fn malformed_options() -> TargetOptions {
        let options: TargetOptions = serde_json::from_value(serde_json::json!({
            "mysql": {"host": "db", "auth": {"kind": "password", "password": MALFORMED}}
        }))
        .unwrap();
        assert!(matches!(
            &options,
            TargetOptions::MySql(mysql)
                if mysql.auth == db_password_auth(MaybeSecretRef::Malformed(MALFORMED.into()))
        ));
        options
    }

    /// A stored string that only looks like a reference may be a legacy
    /// plaintext password.
    #[test]
    fn malformed_reference_is_redacted() {
        let snapshot = serde_json::to_value(malformed_options().redacted()).unwrap();

        assert_eq!(snapshot["mysql"]["auth"]["password"], "", "{snapshot}");
        assert_eq!(snapshot["mysql"]["host"], "db");
    }

    /// An HTTP target's upstream credentials live in its headers and in the
    /// URL's userinfo, not in a secret slot.
    #[test]
    fn redaction_blanks_http_headers_and_url_userinfo() {
        let target: Target = serde_json::from_value(serde_json::json!({
            "name": "web", "description": "", "rate_limit_bytes_per_second": null,
            "group_id": null, "ticket_max_duration_seconds": null,
            "ticket_requests_disabled": false, "ticket_require_approval": false,
            "require_approval": false, "ticket_max_uses": null,
            "http": {
                "url": "https://u:p4ss@upstream.example:8443/base?q=1",
                "headers": {"Authorization": "Bearer s3cr3t-upstream"},
            },
        }))
        .unwrap();

        for snapshot in [
            serde_json::to_value(target.redacted()).unwrap(),
            serde_json::to_value(target.options.redacted()).unwrap(),
        ] {
            let http = snapshot.get("http").unwrap();
            assert_eq!(http["url"], "https://upstream.example:8443/base?q=1");
            assert_eq!(http["headers"]["Authorization"], "", "{snapshot}");
        }
    }

    #[test]
    fn url_redaction_only_touches_userinfo() {
        for (url, redacted) in [
            ("http://upstream/a@b?c=@", "http://upstream/a@b?c=@"),
            ("HTTP://Upstream", "HTTP://Upstream"),
            ("http://a:b@c@upstream", "http://upstream/"),
            ("u:p@upstream/x", ""),
            ("", ""),
        ] {
            let mut options: TargetHTTPOptions = serde_json::from_str("{}").unwrap();
            options.url = url.into();
            let TargetOptions::Http(options) = TargetOptions::Http(options).redacted() else {
                unreachable!()
            };
            assert_eq!(options.url, redacted, "{url}");
        }
    }

    #[test]
    fn malformed_reference_is_a_stored_secret() {
        assert_eq!(malformed_options().stored_secrets_mut().len(), 1);
    }

    #[test]
    fn remote_browser_defaults_are_restrictive() {
        let options: TargetRemoteBrowserOptions =
            serde_json::from_str(r#"{"url":"https://app.example.com"}"#).unwrap();

        assert_eq!(options.url, "https://app.example.com");
        assert!(options.allowed_origins.is_empty());
        assert!(!options.allow_private_egress);
        assert_eq!(options.tls, Tls::default());
        assert_eq!(
            options.transfer_policy,
            RemoteBrowserTransferPolicy {
                clipboard: RemoteBrowserClipboardMode::Disabled,
                upload: false,
                download: false,
                print: false,
                file_transfer: super::RemoteBrowserFileTransferPolicy::default(),
            }
        );
        assert_eq!(
            options.session_limits,
            RemoteBrowserSessionLimits {
                max_duration_seconds: Some(3600),
                idle_timeout_seconds: Some(900),
                viewport_max: Some(RemoteBrowserViewport {
                    width: 1920,
                    height: 1080,
                }),
            }
        );

        let nested_empty: TargetRemoteBrowserOptions = serde_json::from_str(
            r#"{"url":"https://app.example.com","tls":{},"transfer_policy":{},"session_limits":{}}"#,
        )
        .unwrap();
        assert_eq!(nested_empty, options);
    }

    #[test]
    fn remote_browser_serde_roundtrip() {
        let options = TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
            url: "https://internal.example.com:8443/dashboard".into(),
            allowed_origins: vec![
                "https://internal.example.com:8443".into(),
                "https://sso.example.com".into(),
            ],
            allow_private_egress: true,
            tls: Tls {
                mode: TlsMode::Required,
                verify: true,
                crypto_level: TlsCryptoLevel::Normal,
                ca: Some("-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n".into()),
            },
            transfer_policy: RemoteBrowserTransferPolicy {
                clipboard: RemoteBrowserClipboardMode::CopyOnly,
                upload: false,
                download: true,
                print: false,
                file_transfer: super::RemoteBrowserFileTransferPolicy::default(),
            },
            session_limits: RemoteBrowserSessionLimits {
                max_duration_seconds: Some(1800),
                idle_timeout_seconds: Some(300),
                viewport_max: Some(RemoteBrowserViewport {
                    width: 2560,
                    height: 1440,
                }),
            },
            egress_auth: super::RemoteBrowserEgressAuth::default(),
        });

        let json = serde_json::to_string(&options).unwrap();
        let parsed: TargetOptions = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, options);
        assert_eq!(parsed.protocol(), Protocol::RemoteBrowser);
    }

    #[test]
    fn remote_browser_redaction_strips_url_credentials_and_keeps_policy() {
        let target: Target = serde_json::from_value(serde_json::json!({
            "name": "rbi", "description": "", "rate_limit_bytes_per_second": null,
            "group_id": null, "ticket_max_duration_seconds": null,
            "ticket_requests_disabled": false, "ticket_require_approval": false,
            "require_approval": false, "ticket_max_uses": null,
            "remote_browser": {
                "url": "https://user:s3cr3t@app.example.com:8443/start?tab=1",
                "allowed_origins": [
                    "https://app.example.com:8443",
                    "https://u:p@extra.example.com",
                    "u:p@unparseable.example.com",
                ],
                "allow_private_egress": false,
            },
        }))
        .unwrap();

        for snapshot in [
            serde_json::to_value(target.redacted()).unwrap(),
            serde_json::to_value(target.options.redacted()).unwrap(),
        ] {
            let rbi = snapshot.get("remote_browser").unwrap();
            assert_eq!(rbi["url"], "https://app.example.com:8443/start?tab=1");
            assert_eq!(
                rbi["allowed_origins"],
                json!([
                    "https://app.example.com:8443",
                    "https://extra.example.com/",
                    ""
                ])
            );
            assert_eq!(rbi["allow_private_egress"], false);
        }

        // URL without credentials is untouched (no spurious normalization).
        for (url, redacted) in [
            (
                "https://app.example.com/a@b?c=@",
                "https://app.example.com/a@b?c=@",
            ),
            ("HTTPS://App.Example.Com", "HTTPS://App.Example.Com"),
            ("https://a:b@c@app.example.com", "https://app.example.com/"),
            ("u:p@app.example.com/x", ""),
            ("", ""),
        ] {
            let mut options = TargetRemoteBrowserOptions {
                url: url.into(),
                ..Default::default()
            };
            options.redact_credentials();
            assert_eq!(options.url, redacted, "{url}");
        }
    }

    fn generate_test_cert_and_key() -> (String, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["client.internal".to_owned()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn remote_browser_egress_auth_defaults_and_openapi_discriminator() {
        use poem_openapi::types::{ParseFromJSON, ToJSON};

        use super::{
            RemoteBrowserBasicAuth, RemoteBrowserBearerAuth, RemoteBrowserCustomHeadersAuth,
            RemoteBrowserEgressAuth, RemoteBrowserHttpAuth, RemoteBrowserInjectedHeader,
        };

        let opts: TargetRemoteBrowserOptions =
            serde_json::from_str(r#"{"url":"https://app.example.com"}"#).unwrap();
        assert!(!opts.egress_auth.is_configured());
        assert_eq!(opts.egress_auth, RemoteBrowserEgressAuth::default());

        // Serde uses lowercase discriminators; OpenAPI uses PascalCase discriminators.
        for (auth, serde_kind, oai_kind) in [
            (RemoteBrowserHttpAuth::default(), "none", "None"),
            (
                RemoteBrowserHttpAuth::Basic(RemoteBrowserBasicAuth {
                    username: "svc".into(),
                    password: MaybeSecretRef::Inline("pw".to_owned().into()),
                }),
                "basic",
                "Basic",
            ),
            (
                RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                    token: MaybeSecretRef::Inline("tok-123".to_owned().into()),
                }),
                "bearer",
                "Bearer",
            ),
            (
                RemoteBrowserHttpAuth::Headers(RemoteBrowserCustomHeadersAuth {
                    headers: vec![RemoteBrowserInjectedHeader {
                        name: "X-Api-Key".into(),
                        value: MaybeSecretRef::Inline("val-1".to_owned().into()),
                    }],
                }),
                "headers",
                "Headers",
            ),
        ] {
            let serde_val = serde_json::to_value(&auth).unwrap();
            assert_eq!(serde_val["kind"], serde_kind);
            let roundtrip: RemoteBrowserHttpAuth = serde_json::from_value(serde_val).unwrap();
            assert_eq!(roundtrip, auth);

            let oai_val = auth.to_json().unwrap();
            assert_eq!(oai_val["kind"], oai_kind);
            let oai_rt = RemoteBrowserHttpAuth::parse_from_json(Some(oai_val)).unwrap();
            assert_eq!(oai_rt, auth);
        }
    }

    #[test]
    fn remote_browser_egress_auth_redaction_and_secret_references() {
        use super::{
            RemoteBrowserBasicAuth, RemoteBrowserCustomHeadersAuth, RemoteBrowserEgressAuth,
            RemoteBrowserHttpAuth, RemoteBrowserInjectedHeader, RemoteBrowserMtlsAuth,
            TargetSecrets,
        };

        let (cert_pem, key_pem) = generate_test_cert_and_key();

        // Inline secrets + mTLS cert must be redacted while Basic.username and header names survive.
        let mut opts = TargetRemoteBrowserOptions {
            url: "https://app.example.com".into(),
            egress_auth: RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::Basic(RemoteBrowserBasicAuth {
                    username: "breakglass-svc".into(),
                    password: MaybeSecretRef::Inline("super-secret-pass".to_owned().into()),
                }),
                client_certificate: Some(RemoteBrowserMtlsAuth {
                    certificate: cert_pem.clone().into(),
                    private_key: MaybeSecretRef::Inline(key_pem.clone().into()),
                }),
            },
            ..Default::default()
        };
        let target_opts = TargetOptions::RemoteBrowser(opts.clone());
        assert!(target_opts.secret_references().is_empty());
        let redacted = serde_json::to_value(target_opts.redacted()).unwrap();
        let rbi = &redacted["remote_browser"];
        assert_eq!(rbi["egress_auth"]["http"]["username"], "breakglass-svc");
        assert_eq!(rbi["egress_auth"]["http"]["password"], "");
        assert_eq!(rbi["egress_auth"]["client_certificate"]["certificate"], "");
        assert_eq!(rbi["egress_auth"]["client_certificate"]["private_key"], "");
        let rendered = redacted.to_string();
        assert!(!rendered.contains("super-secret-pass"));
        assert!(!rendered.contains("BEGIN CERTIFICATE"));
        assert!(!rendered.contains("BEGIN PRIVATE KEY"));

        // External secret:// references survive redaction and are collected by secret_references(),
        // while inline/malformed header values are cleared and header names are preserved.
        opts.egress_auth = RemoteBrowserEgressAuth {
            http: RemoteBrowserHttpAuth::Headers(RemoteBrowserCustomHeadersAuth {
                headers: vec![
                    RemoteBrowserInjectedHeader {
                        name: "X-Api-Key".into(),
                        value: reference(),
                    },
                    RemoteBrowserInjectedHeader {
                        name: "X-Legacy".into(),
                        value: MaybeSecretRef::Malformed(MALFORMED.into()),
                    },
                ],
            }),
            client_certificate: Some(RemoteBrowserMtlsAuth {
                certificate: cert_pem.into(),
                private_key: reference(),
            }),
        };
        let target_opts = TargetOptions::RemoteBrowser(opts);
        let refs = target_opts.secret_references();
        assert_eq!(refs.len(), 2);
        assert!(refs.iter().all(|r| r.to_string() == REFERENCE));

        let redacted = serde_json::to_value(target_opts.redacted()).unwrap();
        let headers = &redacted["remote_browser"]["egress_auth"]["http"]["headers"];
        assert_eq!(headers[0]["name"], "X-Api-Key");
        assert_eq!(headers[0]["value"], REFERENCE);
        assert_eq!(headers[1]["name"], "X-Legacy");
        assert_eq!(headers[1]["value"], "");
        assert_eq!(
            redacted["remote_browser"]["egress_auth"]["client_certificate"]["certificate"],
            ""
        );
        assert_eq!(
            redacted["remote_browser"]["egress_auth"]["client_certificate"]["private_key"],
            REFERENCE
        );

        // Encrypting inline secrets does not fail and mutates slots via TargetSecrets.
        target_opts.clone().secrets_mut();
    }

    #[test]
    fn remote_browser_egress_auth_validation_rules_and_encrypted_envelope() {
        use super::{
            FORBIDDEN_EGRESS_AUTH_HEADERS, RemoteBrowserBasicAuth, RemoteBrowserBearerAuth,
            RemoteBrowserCustomHeadersAuth, RemoteBrowserEgressAuth, RemoteBrowserHttpAuth,
            RemoteBrowserInjectedHeader, RemoteBrowserMtlsAuth,
        };

        let (cert_pem, key_pem) = generate_test_cert_and_key();
        let (other_cert_pem, _) = generate_test_cert_and_key();

        // Plaintext HTTP target rejected when egress_auth is configured.
        let mut http_target = TargetRemoteBrowserOptions {
            url: "http://app.internal".into(),
            egress_auth: RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                    token: MaybeSecretRef::Inline("tok123".to_owned().into()),
                }),
                client_certificate: None,
            },
            ..Default::default()
        };
        assert!(http_target.validate_egress_auth().is_err());

        // TlsMode::Disabled rejected even on https:// URL.
        http_target.url = "https://app.internal".into();
        http_target.tls.mode = TlsMode::Disabled;
        assert!(http_target.validate_egress_auth().is_err());
        http_target.tls.mode = TlsMode::Required;
        assert!(http_target.validate_egress_auth().is_ok());

        // Basic auth validation: colon, CRLF/NUL, empty credentials rejected.
        for (user, pass, expect_ok) in [
            ("svc", "secret", true),
            ("svc", "", true),
            ("", "secret", true),
            ("", "", false),
            ("bad:user", "secret", false),
            ("bad\r\nuser", "secret", false),
            ("svc", "bad\npass", false),
            ("svc", "bad\0pass", false),
        ] {
            let opts = TargetRemoteBrowserOptions {
                url: "https://app.internal".into(),
                egress_auth: RemoteBrowserEgressAuth {
                    http: RemoteBrowserHttpAuth::Basic(RemoteBrowserBasicAuth {
                        username: user.into(),
                        password: MaybeSecretRef::Inline(pass.to_owned().into()),
                    }),
                    client_certificate: None,
                },
                ..Default::default()
            };
            assert_eq!(
                opts.validate_egress_auth().is_ok(),
                expect_ok,
                "{user:?}/{pass:?}"
            );
        }

        // Bearer validation: empty, whitespace, CTL rejected.
        for (tok, expect_ok) in [
            ("eyJhbGciOiJIUzI1NiJ9.payload.sig", true),
            ("", false),
            ("   ", false),
            ("has space", false),
            ("bad\r\ntok", false),
            ("bad\0tok", false),
        ] {
            let opts = TargetRemoteBrowserOptions {
                url: "https://app.internal".into(),
                egress_auth: RemoteBrowserEgressAuth {
                    http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                        token: MaybeSecretRef::Inline(tok.to_owned().into()),
                    }),
                    client_certificate: None,
                },
                ..Default::default()
            };
            assert_eq!(opts.validate_egress_auth().is_ok(), expect_ok, "{tok:?}");
        }

        // Custom headers validation: count 1..=16, case-insensitive uniqueness, forbidden blocklist, CR/LF/NUL.
        let empty_headers = TargetRemoteBrowserOptions {
            url: "https://app.internal".into(),
            egress_auth: RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::Headers(RemoteBrowserCustomHeadersAuth {
                    headers: vec![],
                }),
                client_certificate: None,
            },
            ..Default::default()
        };
        assert!(empty_headers.validate_egress_auth().is_err());

        let too_many_headers = TargetRemoteBrowserOptions {
            url: "https://app.internal".into(),
            egress_auth: RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::Headers(RemoteBrowserCustomHeadersAuth {
                    headers: (0..17)
                        .map(|i| RemoteBrowserInjectedHeader {
                            name: format!("X-Header-{i}"),
                            value: MaybeSecretRef::Inline("val".to_owned().into()),
                        })
                        .collect(),
                }),
                client_certificate: None,
            },
            ..Default::default()
        };
        assert!(too_many_headers.validate_egress_auth().is_err());

        let dup_headers = TargetRemoteBrowserOptions {
            url: "https://app.internal".into(),
            egress_auth: RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::Headers(RemoteBrowserCustomHeadersAuth {
                    headers: vec![
                        RemoteBrowserInjectedHeader {
                            name: "X-Api-Key".into(),
                            value: MaybeSecretRef::Inline("a".to_owned().into()),
                        },
                        RemoteBrowserInjectedHeader {
                            name: "x-api-key".into(),
                            value: MaybeSecretRef::Inline("b".to_owned().into()),
                        },
                    ],
                }),
                client_certificate: None,
            },
            ..Default::default()
        };
        assert!(dup_headers.validate_egress_auth().is_err());

        for forbidden in FORBIDDEN_EGRESS_AUTH_HEADERS {
            let opts = TargetRemoteBrowserOptions {
                url: "https://app.internal".into(),
                egress_auth: RemoteBrowserEgressAuth {
                    http: RemoteBrowserHttpAuth::Headers(RemoteBrowserCustomHeadersAuth {
                        headers: vec![RemoteBrowserInjectedHeader {
                            name: (*forbidden).to_owned(),
                            value: MaybeSecretRef::Inline("val".to_owned().into()),
                        }],
                    }),
                    client_certificate: None,
                },
                ..Default::default()
            };
            assert!(
                opts.validate_egress_auth().is_err(),
                "forbidden header {forbidden} must be rejected"
            );
        }

        // Pseudo-header and CRLF header value rejected.
        for (name, val) in [
            (":authority", "app.internal"),
            ("X-Good", "bad\r\nInjected: 1"),
            ("X-Good", "bad\0val"),
            ("X-Good", ""),
        ] {
            let opts = TargetRemoteBrowserOptions {
                url: "https://app.internal".into(),
                egress_auth: RemoteBrowserEgressAuth {
                    http: RemoteBrowserHttpAuth::Headers(RemoteBrowserCustomHeadersAuth {
                        headers: vec![RemoteBrowserInjectedHeader {
                            name: name.into(),
                            value: MaybeSecretRef::Inline(val.to_owned().into()),
                        }],
                    }),
                    client_certificate: None,
                },
                ..Default::default()
            };
            assert!(opts.validate_egress_auth().is_err(), "{name}={val:?}");
        }

        // mTLS validation: valid pair passes; private key in certificate rejected; mismatched key rejected.
        let valid_mtls = TargetRemoteBrowserOptions {
            url: "https://app.internal".into(),
            egress_auth: RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::default(),
                client_certificate: Some(RemoteBrowserMtlsAuth {
                    certificate: cert_pem.clone().into(),
                    private_key: MaybeSecretRef::Inline(key_pem.clone().into()),
                }),
            },
            ..Default::default()
        };
        assert!(valid_mtls.validate_egress_auth().is_ok());

        let key_in_cert = TargetRemoteBrowserOptions {
            url: "https://app.internal".into(),
            egress_auth: RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::default(),
                client_certificate: Some(RemoteBrowserMtlsAuth {
                    certificate: format!("{cert_pem}\n{key_pem}").into(),
                    private_key: MaybeSecretRef::Inline(key_pem.clone().into()),
                }),
            },
            ..Default::default()
        };
        assert!(key_in_cert.validate_egress_auth().is_err());

        let mismatched_mtls = TargetRemoteBrowserOptions {
            url: "https://app.internal".into(),
            egress_auth: RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::default(),
                client_certificate: Some(RemoteBrowserMtlsAuth {
                    certificate: other_cert_pem.into(),
                    private_key: MaybeSecretRef::Inline(key_pem.clone().into()),
                }),
            },
            ..Default::default()
        };
        assert!(mismatched_mtls.validate_egress_auth().is_err());

        // Re-validating encrypted inline envelopes (`enc:v1:...`) succeeds transparently via reveal().
        let mut encrypted_opts = TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions {
            url: "https://app.internal".into(),
            egress_auth: RemoteBrowserEgressAuth {
                http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                    token: MaybeSecretRef::Inline("tok-secret-value".to_owned().into()),
                }),
                client_certificate: Some(RemoteBrowserMtlsAuth {
                    certificate: cert_pem.into(),
                    private_key: MaybeSecretRef::Inline(key_pem.into()),
                }),
            },
            ..Default::default()
        });
        encrypted_opts.encrypt_all().unwrap();
        if let TargetOptions::RemoteBrowser(rbi) = &encrypted_opts {
            assert!(rbi.validate_egress_auth().is_ok());
        } else {
            panic!("expected RemoteBrowser");
        }
    }

    #[test]
    fn remote_browser_file_transfer_policy_validation_and_defaults() {
        let mut opts = TargetRemoteBrowserOptions {
            url: "https://app.internal".into(),
            ..Default::default()
        };
        assert_eq!(
            opts.transfer_policy.file_transfer.max_file_size_bytes,
            25 * 1024 * 1024
        );
        assert_eq!(
            opts.transfer_policy.file_transfer.max_session_total_bytes,
            100 * 1024 * 1024
        );
        assert_eq!(opts.transfer_policy.file_transfer.max_files_per_session, 20);
        assert!(
            opts.transfer_policy
                .file_transfer
                .allowed_mime_types
                .is_empty()
        );
        assert!(opts.transfer_policy.file_transfer.icap_profile.is_none());
        assert!(opts.validate_file_transfer_policy().is_ok());

        opts.transfer_policy.file_transfer.allowed_mime_types = vec![
            "application/pdf".into(),
            "image/png".into(),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document".into(),
        ];
        opts.transfer_policy.file_transfer.icap_profile = Some("clamav-prod_1.0".into());
        assert!(opts.validate_file_transfer_policy().is_ok());

        // Reject wildcards, uppercase, parameters, duplicates.
        for bad_mime in [
            "*/*",
            "image/*",
            "Application/PDF",
            "text/plain; charset=utf-8",
            "",
        ] {
            let mut bad = opts.clone();
            bad.transfer_policy.file_transfer.allowed_mime_types = vec![bad_mime.into()];
            assert!(
                bad.validate_file_transfer_policy().is_err(),
                "expected {bad_mime:?} rejected"
            );
        }
        let mut dup = opts.clone();
        dup.transfer_policy.file_transfer.allowed_mime_types =
            vec!["text/plain".into(), "text/plain".into()];
        assert!(dup.validate_file_transfer_policy().is_err());

        // Reject max_file_size_bytes > max_session_total_bytes and out-of-range bounds.
        let mut bad_quota = opts.clone();
        bad_quota.transfer_policy.file_transfer.max_file_size_bytes = 500;
        bad_quota
            .transfer_policy
            .file_transfer
            .max_session_total_bytes = 499;
        assert!(bad_quota.validate_file_transfer_policy().is_err());

        let mut bad_files = opts.clone();
        bad_files
            .transfer_policy
            .file_transfer
            .max_files_per_session = 201;
        assert!(bad_files.validate_file_transfer_policy().is_err());

        // Reject invalid icap_profile names (including URLs attempting SSRF).
        for bad_profile in [
            "icap://169.254.169.254/av",
            "../evil",
            "",
            "a b",
            "bad/name",
        ] {
            let mut bad = opts.clone();
            bad.transfer_policy.file_transfer.icap_profile = Some(bad_profile.into());
            assert!(
                bad.validate_file_transfer_policy().is_err(),
                "expected {bad_profile:?} rejected"
            );
        }
    }
}
