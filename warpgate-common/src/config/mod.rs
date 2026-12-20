mod defaults;
mod specific_target;
mod target;
mod warnings;

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::time::Duration;

use defaults::{
    _default_audit_retention, _default_cookie_max_age, _default_database_url, _default_false,
    _default_http_listen, _default_kubernetes_listen, _default_mysql_advertised_version,
    _default_mysql_listen, _default_postgres_listen, _default_rdp_listen, _default_recordings_path,
    _default_retention, _default_session_max_age, _default_ssh_listen, _default_vnc_listen,
};
use poem::http::uri::Authority;
use poem_openapi::{Object, Union};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
pub use specific_target::*;
pub use target::*;
use uuid::Uuid;
pub use warnings::{clear_config_warnings, emit_config_warning, emit_runtime_warning, warnings};
use warpgate_sso::SsoProviderConfig;
use warpgate_tls::IntoTlsCertificateRelativePaths;

use crate::auth::CredentialKind;
use crate::helpers::hash::hash_password;
use crate::helpers::ipnet::WarpgateIpNet;
use crate::helpers::otp::OtpSecretKey;
use crate::{GlobalParams, ListenEndpoint, ProviderId, RoleId, Secret, UserId};

#[derive(Debug, Clone, PartialEq, Eq, Union)]
#[oai(discriminator_name = "kind", one_of)]
pub enum UserAuthCredential {
    Password(UserPasswordCredential),
    PublicKey(UserPublicKeyCredential),
    Certificate(UserCertificateCredential),
    Totp(UserTotpCredential),
    Sso(UserSsoCredential),
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserPasswordCredential {
    pub hash: Secret<String>,
}

impl UserPasswordCredential {
    pub fn from_password(password: &Secret<String>) -> Self {
        Self {
            hash: Secret::new(hash_password(password.expose_secret())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserPublicKeyCredential {
    pub key: Secret<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserCertificateCredential {
    pub certificate_pem: Secret<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserTotpCredential {
    pub key: OtpSecretKey,
}
#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct UserSsoCredential {
    pub provider: Option<String>,
    pub email: Option<String>,
    /// The IdP's `sub` claim, matched when the provider has `match_by: subject`
    pub subject: Option<String>,
}

impl UserAuthCredential {
    pub const fn kind(&self) -> CredentialKind {
        match self {
            Self::Password(_) => CredentialKind::Password,
            Self::PublicKey(_) => CredentialKind::PublicKey,
            Self::Certificate(_) => CredentialKind::Certificate,
            Self::Totp(_) => CredentialKind::Totp,
            Self::Sso(_) => CredentialKind::Sso,
        }
    }
}

/// Coerce [] to None
#[allow(clippy::ref_option)] // serde's skip_serializing_if signature
fn credential_entry_is_unset(entry: &Option<Vec<CredentialKind>>) -> bool {
    entry.as_ref().is_none_or(Vec::is_empty)
}

#[derive(Debug, Deserialize, Serialize, Clone, Object, Default)]
pub struct UserRequireCredentialsPolicy {
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub http: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub kubernetes: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub ssh: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub mysql: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub postgres: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub vnc: Option<Vec<CredentialKind>>,
    #[serde(skip_serializing_if = "credential_entry_is_unset")]
    pub rdp: Option<Vec<CredentialKind>>,
}

impl UserRequireCredentialsPolicy {
    #[must_use]
    pub fn upgrade_to_otp(&self, with_existing_credentials: &[UserAuthCredential]) -> Self {
        let mut copy = self.clone();

        if let Some(policy) = &mut copy.http
            && !policy.is_empty()
        {
            if !policy.contains(&CredentialKind::Totp) {
                policy.push(CredentialKind::Totp);
            }
        } else {
            // Upgrade to OTP only if there is a password credential
            let mut kinds = vec![];
            if with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::Password)
            {
                kinds.push(CredentialKind::Password);
            }
            if !kinds.is_empty() {
                kinds.push(CredentialKind::Totp);
                copy.http = Some(kinds);
            }
        }

        if let Some(policy) = &mut copy.ssh
            && !policy.is_empty()
        {
            if !policy.contains(&CredentialKind::Totp) {
                policy.push(CredentialKind::Totp);
            }
        } else {
            // Upgrade to OTP only if there is a password or public key credential
            let has_password = with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::Password);
            let has_pubkey = with_existing_credentials
                .iter()
                .any(|c| c.kind() == CredentialKind::PublicKey);
            let mut kinds = vec![];
            if has_password {
                kinds.push(CredentialKind::Password);
            } else if has_pubkey {
                kinds.push(CredentialKind::PublicKey);
            }
            if !kinds.is_empty() {
                kinds.push(CredentialKind::Totp);
                copy.ssh = Some(kinds);
            }
        }
        copy
    }
}

#[derive(Debug, Clone, Object)]
pub struct User {
    pub id: UserId,
    pub username: String,
    pub description: String,
    pub credential_policy: Option<UserRequireCredentialsPolicy>,
    pub rate_limit_bytes_per_second: Option<i64>,
    pub ldap_server_id: Option<Uuid>,
    pub allowed_ip_ranges: Option<Vec<WarpgateIpNet>>,
}

#[derive(Debug, Clone, Object)]
pub struct UserDetails {
    pub inner: User,
    pub credentials: Vec<UserAuthCredential>,
    pub roles: Vec<String>,
}

impl Deref for UserDetails {
    type Target = User;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Object)]
pub struct Role {
    pub id: RoleId,
    pub name: String,
    pub description: String,
    pub is_default: bool,
    pub provider: Option<ProviderId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Object)]
pub struct AdminRole {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub builtin: bool,

    pub targets_create: bool,
    pub targets_edit: bool,
    pub targets_delete: bool,

    pub users_create: bool,
    pub users_edit: bool,
    pub users_delete: bool,

    pub access_roles_create: bool,
    pub access_roles_edit: bool,
    pub access_roles_delete: bool,
    pub access_roles_assign: bool,

    pub sessions_view: bool,
    pub sessions_terminate: bool,
    pub approve_sessions: bool,

    pub recordings_view: bool,

    pub tickets_create: bool,
    pub tickets_delete: bool,

    pub config_edit: bool,

    pub admin_roles_manage: bool,

    pub ticket_requests_manage: bool,

    pub gitops_manage: bool,

    pub ssh_keys_create: bool,
    pub ssh_keys_edit: bool,
    pub ssh_keys_delete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema, strum::EnumIter)]
#[serde(rename_all = "snake_case")]
pub enum AdminPermission {
    TargetsCreate,
    TargetsEdit,
    TargetsDelete,
    UsersCreate,
    UsersEdit,
    UsersDelete,
    AccessRolesCreate,
    AccessRolesEdit,
    AccessRolesDelete,
    AccessRolesAssign,
    SessionsView,
    SessionsTerminate,
    ApproveSessions,
    RecordingsView,
    TicketsCreate,
    TicketsDelete,
    ConfigEdit,
    AdminRolesManage,
    TicketRequestsManage,
    GitopsManage,
    SshKeysCreate,
    SshKeysEdit,
    SshKeysDelete,
}

impl AdminRole {
    pub const fn has_permission(&self, perm: AdminPermission) -> bool {
        match perm {
            AdminPermission::TargetsCreate => self.targets_create,
            AdminPermission::TargetsEdit => self.targets_edit,
            AdminPermission::TargetsDelete => self.targets_delete,
            AdminPermission::UsersCreate => self.users_create,
            AdminPermission::UsersEdit => self.users_edit,
            AdminPermission::UsersDelete => self.users_delete,
            AdminPermission::AccessRolesCreate => self.access_roles_create,
            AdminPermission::AccessRolesEdit => self.access_roles_edit,
            AdminPermission::AccessRolesDelete => self.access_roles_delete,
            AdminPermission::AccessRolesAssign => self.access_roles_assign,
            AdminPermission::SessionsView => self.sessions_view,
            AdminPermission::SessionsTerminate => self.sessions_terminate,
            AdminPermission::ApproveSessions => self.approve_sessions,
            AdminPermission::RecordingsView => self.recordings_view,
            AdminPermission::TicketsCreate => self.tickets_create,
            AdminPermission::TicketsDelete => self.tickets_delete,
            AdminPermission::ConfigEdit => self.config_edit,
            AdminPermission::AdminRolesManage => self.admin_roles_manage,
            AdminPermission::TicketRequestsManage => self.ticket_requests_manage,
            AdminPermission::GitopsManage => self.gitops_manage,
            AdminPermission::SshKeysCreate => self.ssh_keys_create,
            AdminPermission::SshKeysEdit => self.ssh_keys_edit,
            AdminPermission::SshKeysDelete => self.ssh_keys_delete,
        }
    }
}

use strum::IntoEnumIterator;

impl AdminPermission {
    /// The bit this permission occupies in an [`AdminPermissionSet`].
    const fn bit(self) -> u32 {
        1 << self as u32
    }
}

/// The set of admin permissions a principal holds, folded from their assigned roles once so
/// every consumer — the endpoint gate, the "is this an admin?" checks, and the UI
/// serialization — reads one value instead of re-deriving the model three different ways.
///
/// An administrator is a principal holding at least one permission: a role that grants nothing
/// confers no admin standing (there is no such thing as a permissionless admin).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminPermissionSet(u32);

impl AdminPermissionSet {
    /// No permissions — the principal is not an administrator.
    #[must_use]
    pub const fn none() -> Self {
        Self(0)
    }

    /// Every permission, e.g. for an admin token.
    #[must_use]
    pub fn all() -> Self {
        Self(AdminPermission::iter().fold(0, |bits, perm| bits | perm.bit()))
    }

    /// The union of the permissions granted by `roles`.
    #[must_use]
    pub fn from_roles(roles: impl IntoIterator<Item = AdminRole>) -> Self {
        let mut bits = 0;
        for role in roles {
            for perm in AdminPermission::iter() {
                if role.has_permission(perm) {
                    bits |= perm.bit();
                }
            }
        }
        Self(bits)
    }

    #[must_use]
    pub const fn contains(self, perm: AdminPermission) -> bool {
        self.0 & perm.bit() != 0
    }

    /// Every permission in `other` is also in `self`.
    #[must_use]
    pub const fn is_superset_of(self, other: Self) -> bool {
        other.0 & !self.0 == 0
    }

    /// Holding any permission at all makes the principal an administrator.
    #[must_use]
    pub const fn is_admin(self) -> bool {
        self.0 != 0
    }
}

#[cfg(test)]
mod admin_permission_set_tests {
    use uuid::Uuid;

    use super::{AdminPermission, AdminPermissionSet, AdminRole};

    fn empty_role() -> AdminRole {
        AdminRole {
            id: Uuid::nil(),
            name: String::new(),
            description: String::new(),
            builtin: false,
            targets_create: false,
            targets_edit: false,
            targets_delete: false,
            users_create: false,
            users_edit: false,
            users_delete: false,
            access_roles_create: false,
            access_roles_edit: false,
            access_roles_delete: false,
            access_roles_assign: false,
            sessions_view: false,
            sessions_terminate: false,
            approve_sessions: false,
            recordings_view: false,
            tickets_create: false,
            tickets_delete: false,
            config_edit: false,
            admin_roles_manage: false,
            ticket_requests_manage: false,
            gitops_manage: false,
            ssh_keys_create: false,
            ssh_keys_edit: false,
            ssh_keys_delete: false,
        }
    }

    #[test]
    fn empty_is_not_admin() {
        let set = AdminPermissionSet::from_roles([]);
        assert_eq!(set, AdminPermissionSet::none());
        assert!(!set.is_admin());
        assert!(!set.contains(AdminPermission::ConfigEdit));
    }

    #[test]
    fn unions_roles_and_reports_admin() {
        let mut a = empty_role();
        a.targets_create = true;
        let mut b = empty_role();
        b.config_edit = true;
        let set = AdminPermissionSet::from_roles([a, b]);
        assert!(set.is_admin());
        assert!(set.contains(AdminPermission::TargetsCreate));
        assert!(set.contains(AdminPermission::ConfigEdit));
        assert!(!set.contains(AdminPermission::UsersDelete));
    }

    #[test]
    fn superset_requires_every_permission() {
        let mut narrow = empty_role();
        narrow.users_edit = true;
        let mut broad = narrow.clone();
        broad.config_edit = true;
        let narrow = AdminPermissionSet::from_roles([narrow]);
        let broad = AdminPermissionSet::from_roles([broad]);
        assert!(broad.is_superset_of(narrow));
        assert!(!narrow.is_superset_of(broad));
        assert!(narrow.is_superset_of(narrow));
        assert!(narrow.is_superset_of(AdminPermissionSet::none()));
    }

    #[test]
    fn role_granting_nothing_is_not_admin() {
        let set = AdminPermissionSet::from_roles([empty_role()]);
        assert!(!set.is_admin());
        assert_eq!(set, AdminPermissionSet::none());
    }
}

#[derive(
    Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq, Copy, JsonSchema, clap::ValueEnum,
)]
pub enum SshHostKeyVerificationMode {
    #[serde(rename = "prompt")]
    #[default]
    Prompt,
    #[serde(rename = "auto_accept")]
    AutoAccept,
    #[serde(rename = "auto_reject")]
    AutoReject,
    #[serde(rename = "ignore")]
    Ignore,
}

#[derive(
    Debug, Deserialize, Serialize, Clone, Copy, Default, PartialEq, Eq, JsonSchema, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct SshConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_ssh_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// Legacy directory for the SSH host keys (`host-ed25519`, `host-rsa`).
    /// If set, key files are re-imported into the database, after which the option can be removed from the config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<String>,

    /// Only seeds the `ssh_host_key_verification` parameter when the database
    /// row is first created; the admin UI owns the setting afterwards.
    #[serde(default)]
    pub host_key_verification: Option<SshHostKeyVerificationMode>,

    /// Deprecated: the `ssh_inactivity_timeout_seconds` parameter replaces
    /// it. Only seeds the parameter during the upgrade that adds it.
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>", extend("deprecated" = true))]
    pub inactivity_timeout: Option<Duration>,

    /// Deprecated: the `ssh_keepalive_interval_seconds` parameter replaces
    /// it. Only seeds the parameter during the upgrade that adds it.
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>", extend("deprecated" = true))]
    pub keepalive_interval: Option<Duration>,

    /// Deprecated: the `ssh_target_handshake_timeout_seconds` parameter
    /// replaces it. Only seeds the parameter during the upgrade that adds it.
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<String>", extend("deprecated" = true))]
    pub target_handshake_timeout: Option<Duration>,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_ssh_listen(),
            proxy_protocol: false,
            keys: None,
            host_key_verification: <_>::default(),
            external_port: None,
            external_host: None,
            inactivity_timeout: None,
            keepalive_interval: None,
            target_handshake_timeout: None,
        }
    }
}

impl SshConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }

    pub fn keys_path(&self, params: &GlobalParams) -> PathBuf {
        params
            .paths_relative_to()
            .join(self.keys.as_deref().unwrap_or("./data/keys"))
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct SniCertificateConfig {
    pub certificate: String,
    pub key: String,
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct HttpConfig {
    #[serde(default = "_default_http_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    /// Other cluster nodes connect directly and are exempt
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    #[serde(default)]
    pub trust_x_forwarded_headers: bool,

    #[serde(default = "_default_session_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub session_max_age: Duration,

    #[serde(default = "_default_cookie_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub cookie_max_age: Duration,

    #[serde(default)]
    pub sni_certificates: Vec<SniCertificateConfig>,

    /// API endpoints allowed when using token auth. Each item is a "<METHOD> <path>".
    /// `<METHOD>` may be `*`. In `<path>`, `*` matches one segment and `**` any number.
    #[serde(default)]
    pub user_api_token_allowed_endpoints: Option<Vec<String>>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen: _default_http_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            trust_x_forwarded_headers: false,
            session_max_age: _default_session_max_age(),
            cookie_max_age: _default_cookie_max_age(),
            sni_certificates: vec![],
            user_api_token_allowed_endpoints: None,
        }
    }
}

impl HttpConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

impl IntoTlsCertificateRelativePaths for HttpConfig {
    fn certificate_path(&self) -> PathBuf {
        self.certificate.as_str().into()
    }

    fn key_path(&self) -> PathBuf {
        self.key.as_str().into()
    }
}

impl IntoTlsCertificateRelativePaths for SniCertificateConfig {
    fn certificate_path(&self) -> PathBuf {
        self.certificate.as_str().into()
    }

    fn key_path(&self) -> PathBuf {
        self.key.as_str().into()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct MySqlConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_mysql_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    /// The server version advertised to clients during the handshake.
    /// We can't auto-match the target's version since the target is only known
    /// after the handshake, but clients use it to pick a protocol dialect.
    #[serde(default = "_default_mysql_advertised_version")]
    pub advertised_version: String,
}

impl Default for MySqlConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_mysql_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            advertised_version: _default_mysql_advertised_version(),
        }
    }
}

impl MySqlConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct KubernetesConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_kubernetes_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    #[serde(default = "_default_session_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub session_max_age: Duration,
}

impl Default for KubernetesConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_kubernetes_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            session_max_age: _default_session_max_age(),
        }
    }
}

impl KubernetesConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct PostgresConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_postgres_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,
}

impl Default for PostgresConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_postgres_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
        }
    }
}

impl PostgresConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct VncConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_vnc_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    /// Enable Apple-DH (ARD / type 30) auth. It does not support TLS unlike VeNCrypt
    #[serde(default = "_default_false")]
    pub enable_ard_auth: bool,
}

impl Default for VncConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_vnc_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
            enable_ard_auth: false,
        }
    }
}

impl VncConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct RdpConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_rdp_listen")]
    pub listen: ListenEndpoint,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,
}

impl Default for RdpConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_rdp_listen(),
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: "".into(),
            key: "".into(),
        }
    }
}

impl RdpConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct RecordingsConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_recordings_path")]
    pub path: String,
}

impl Default for RecordingsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            path: _default_recordings_path(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct LogConfig {
    #[serde(default = "_default_retention", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub retention: Duration,

    #[serde(default = "_default_audit_retention", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub audit_retention: Duration,

    #[serde(default)]
    pub send_to: Option<String>,

    #[serde(default)]
    pub format: LogFormat,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            retention: _default_retention(),
            audit_retention: _default_audit_retention(),
            send_to: None,
            format: LogFormat::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationMode {
    #[default]
    Local,
    External,
}

fn _default_authzen_action() -> String {
    "connect".to_owned()
}

fn _default_authzen_resource_type() -> String {
    "target".to_owned()
}

const fn _default_authzen_native_approval_ttl_secs() -> u64 {
    600
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Hash, Default, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AuthzenAuthScheme {
    #[default]
    Bearer,
    Basic,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(untagged)]
pub enum AuthzenForwardClaim {
    Name(String),
    WithDefault {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        default: Option<serde_json::Value>,
    },
}

impl AuthzenForwardClaim {
    pub fn name(&self) -> &str {
        match self {
            Self::Name(name) | Self::WithDefault { name, .. } => name,
        }
    }

    pub fn default_value(&self) -> Option<&serde_json::Value> {
        match self {
            Self::Name(_) => None,
            Self::WithDefault { default, .. } => default.as_ref(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
pub struct AuthzenYamlConfig {
    pub evaluation_endpoint: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_search_endpoint: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluations_endpoint: Option<String>,

    #[serde(default)]
    pub auth_scheme: AuthzenAuthScheme,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<String>")]
    pub bearer_token: Option<Secret<String>>,

    #[serde(default)]
    pub allow_insecure_http: bool,

    #[serde(default = "_default_authzen_action")]
    pub action: String,

    #[serde(default = "_default_authzen_resource_type")]
    pub resource_type: String,

    #[serde(default = "_default_authzen_native_approval_ttl_secs")]
    pub native_approval_ttl_seconds: u64,

    /// Additional provider-specific HTTP headers sent on every AuthZEN request
    /// (for example `Openfga-Authorization-Model-Id` or tenant routing headers).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[schemars(with = "BTreeMap<String, String>")]
    pub headers: BTreeMap<String, Secret<String>>,

    /// Explicit allowlist of additional verified OIDC ID-token claim names
    /// (e.g. `["roles", "department"]` or `[{ name: "role", default: "" }]`)
    /// to project into `subject.properties` alongside `issuer` and `groups`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_claims: Vec<AuthzenForwardClaim>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, JsonSchema)]
pub struct AuthorizationConfig {
    #[serde(default)]
    pub mode: AuthorizationMode,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authzen: Option<AuthzenYamlConfig>,
}

impl AuthorizationConfig {
    /// Fail-fast validation of the `authorization` block.
    ///
    /// In `mode: local`, no external client is constructed (unused `authzen`
    /// blocks are reported via `WarpgateConfig::validate`).
    /// In `mode: external`, validates the complete `authzen` configuration.
    pub fn validate(&self) -> Result<(), crate::authzen::AuthorizationConfigError> {
        crate::authzen::AuthzenSettings::from_authorization_config(self).map(|_| ())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum IcapFailMode {
    #[default]
    FailClosed,
}

const fn _default_icap_connect_timeout_seconds() -> u32 {
    3
}

const fn _default_icap_scan_timeout_seconds() -> u32 {
    30
}

const fn _default_icap_preview_bytes() -> usize {
    4096
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
pub struct IcapScannerConfig {
    /// `icap://host:1344/service` or `icaps://host:11344/service`
    pub url: String,
    /// TLS verification and optional custom CA when using `icaps://` (default `verify = true`).
    #[serde(default)]
    pub tls: Tls,
    /// TCP/TLS connect timeout in seconds (default 3, range 1..=60).
    #[serde(default = "_default_icap_connect_timeout_seconds")]
    #[schemars(range(min = 1, max = 60))]
    pub connect_timeout_seconds: u32,
    /// Full scan timeout in seconds (default 30, range 1..=300).
    #[serde(default = "_default_icap_scan_timeout_seconds")]
    #[schemars(range(min = 1, max = 300))]
    pub scan_timeout_seconds: u32,
    /// Preview bytes advertised in ICAP `Preview:` header (default 4096, max 65536).
    #[serde(default = "_default_icap_preview_bytes")]
    #[schemars(range(min = 0, max = 65536))]
    pub preview_bytes: usize,
    /// Always `fail_closed` in Lot 2.3 (reject transfer if ICAP errors or times out).
    #[serde(default)]
    pub fail_mode: IcapFailMode,
}

impl IcapScannerConfig {
    pub fn validate(&self, profile_name: &str) -> Result<(), String> {
        if !is_valid_icap_profile_name(profile_name) {
            return Err(format!(
                "invalid ICAP profile name {profile_name:?}: expected 1..={MAX_RBI_ICAP_PROFILE_NAME_LEN} characters matching [A-Za-z0-9._-]"
            ));
        }
        if self.url.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(format!(
                "ICAP scanner profile {profile_name:?} URL must not contain control characters"
            ));
        }
        let parsed = url::Url::parse(&self.url)
            .map_err(|e| format!("invalid ICAP scanner profile {profile_name:?} URL: {e}"))?;
        if !matches!(parsed.scheme(), "icap" | "icaps") {
            return Err(format!(
                "ICAP scanner profile {profile_name:?} URL must use icap:// or icaps:// scheme"
            ));
        }
        if !parsed.has_host() {
            return Err(format!(
                "ICAP scanner profile {profile_name:?} URL must include a host"
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(format!(
                "ICAP scanner profile {profile_name:?} URL must not contain embedded credentials"
            ));
        }
        if parsed.fragment().is_some() {
            return Err(format!(
                "ICAP scanner profile {profile_name:?} URL must not contain a fragment"
            ));
        }
        if !(1..=60).contains(&self.connect_timeout_seconds) {
            return Err(format!(
                "ICAP scanner profile {profile_name:?} connect_timeout_seconds must be between 1 and 60"
            ));
        }
        if !(1..=300).contains(&self.scan_timeout_seconds) {
            return Err(format!(
                "ICAP scanner profile {profile_name:?} scan_timeout_seconds must be between 1 and 300"
            ));
        }
        if self.preview_bytes > 65_536 {
            return Err(format!(
                "ICAP scanner profile {profile_name:?} preview_bytes must be at most 65536"
            ));
        }
        self.tls.check_ca().map_err(|e| {
            format!("ICAP scanner profile {profile_name:?} has invalid TLS CA certificate: {e}")
        })?;
        Ok(())
    }
}

pub const DEFAULT_RBI_BROKER_SOCKET_PATH: &str = "/run/warpgate-rbi/broker.sock";
pub const DEFAULT_RBI_EGRESS_SOCKET_DIR: &str = "/run/warpgate-rbi/egress";
pub const DEFAULT_RBI_MAX_SESSIONS_PER_USER: usize = 4;
pub const DEFAULT_RBI_MAX_TOTAL_SESSIONS: usize = 32;
pub const DEFAULT_RBI_MAX_BUFFERED_FRAMES: usize = 16;
pub const DEFAULT_RBI_MAX_BUFFERED_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RBI_SESSIONS_PER_USER_CAP: usize = 1024;
pub const MAX_RBI_TOTAL_SESSIONS_CAP: usize = 4096;
pub const MAX_RBI_BUFFERED_FRAMES_CAP: usize = 256;
pub const MIN_RBI_BUFFERED_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_RBI_BUFFERED_FRAME_BYTES_CAP: usize = 256 * 1024 * 1024;
pub const MAX_RBI_BROKER_TRANSPORTS: usize = 64;

fn _default_rbi_broker_socket_path() -> PathBuf {
    PathBuf::from(DEFAULT_RBI_BROKER_SOCKET_PATH)
}

fn _default_rbi_egress_socket_dir() -> PathBuf {
    PathBuf::from(DEFAULT_RBI_EGRESS_SOCKET_DIR)
}

const fn _default_rbi_enable_h264_capture() -> bool {
    true
}

const fn _default_rbi_max_sessions_per_user() -> usize {
    DEFAULT_RBI_MAX_SESSIONS_PER_USER
}

const fn _default_rbi_max_total_sessions() -> usize {
    DEFAULT_RBI_MAX_TOTAL_SESSIONS
}

const fn _default_rbi_max_buffered_frames() -> usize {
    DEFAULT_RBI_MAX_BUFFERED_FRAMES
}

const fn _default_rbi_max_buffered_frame_bytes() -> usize {
    DEFAULT_RBI_MAX_BUFFERED_FRAME_BYTES
}

/// Declarative resource profile requested from `warpgate-rbi-broker` (1:1 with `SessionProfile`).
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Hash, Default, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RbiSessionProfileConfig {
    /// Standard isolated Chromium sandbox (2 vCPU, 1536 MiB RAM, 512 PIDs).
    #[default]
    Standard,
    /// Higher-memory profile for heavy web applications (2 vCPU, 3072 MiB RAM, 768 PIDs).
    HighMemory,
    /// Minimal resource profile for lightweight targets (1 vCPU, 1024 MiB RAM, 256 PIDs).
    Compact,
}

/// Declarative broker worker transport entry in `rbi.broker_transports`.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RbiBrokerTransportConfig {
    /// Co-located `warpgate-rbi-broker` over `SO_PEERCRED`-verified Unix domain sockets (Linux only).
    LocalUds {
        /// Optional override; defaults to `rbi.broker_socket_path` when omitted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        socket_path: Option<PathBuf>,
        /// Optional override; defaults to `rbi.egress_socket_dir` when omitted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        egress_socket_dir: Option<PathBuf>,
    },
    /// Remote KVM worker running `warpgate-rbi-broker --listen-quic` over TLS 1.3 QUIC+mTLS.
    RemoteQuicMtls {
        /// Unique worker identifier (`1..=64` ASCII `[A-Za-z0-9._-]`) for logs and scheduling.
        name: String,
        /// UDP socket address (`IP:port`) of the remote broker's QUIC+mTLS listener.
        address: SocketAddr,
        /// TLS SNI / DNS name verified against the remote broker's server certificate.
        server_name: String,
        /// Path to PEM-encoded CA certificate(s) verifying the remote broker's server certificate.
        ca_certificate: PathBuf,
        /// Path to PEM-encoded client certificate chain presented by Warpgate for mTLS.
        client_certificate: PathBuf,
        /// Path to PEM-encoded client private key matching `client_certificate`.
        client_key: PathBuf,
        /// Additional worker management/control-plane IPs to block in `ip_filter`
        /// (`address.ip()` is always blocked automatically).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        management_ips: Vec<IpAddr>,
    },
}

/// Validation errors for [`RbiServerConfig`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RbiConfigError {
    #[error("invalid `rbi.{field}` path: {reason}")]
    InvalidPath { field: String, reason: String },

    #[error("invalid `rbi.{field}` value {value}: {reason}")]
    OutOfRange {
        field: &'static str,
        value: usize,
        reason: String,
    },

    #[error("invalid `rbi.{field}`: unspecified IP address `{ip}` is not allowed")]
    UnspecifiedManagementIp { field: String, ip: IpAddr },

    #[error("invalid `rbi.broker_transports`: {0}")]
    InvalidBrokerTransport(String),

    #[error("invalid `rbi.icap_scanners.{name}`: {reason}")]
    InvalidIcapScanner { name: String, reason: String },
}

fn validate_rbi_path(field: impl Into<String>, path: &Path) -> Result<(), RbiConfigError> {
    let field = field.into();
    let raw = path.as_os_str();
    if raw.is_empty() || path.to_str().is_some_and(|s| s.trim().is_empty()) {
        return Err(RbiConfigError::InvalidPath {
            field,
            reason: "path must not be empty".to_owned(),
        });
    }
    if raw.as_encoded_bytes().contains(&0) {
        return Err(RbiConfigError::InvalidPath {
            field,
            reason: "path must not contain NUL bytes".to_owned(),
        });
    }
    Ok(())
}

fn is_valid_rbi_worker_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
pub struct RbiServerConfig {
    /// Unix domain socket path for a co-located `warpgate-rbi-broker`
    /// (default `/run/warpgate-rbi/broker.sock`). Relative paths resolve against `paths_relative_to`.
    #[serde(default = "_default_rbi_broker_socket_path")]
    pub broker_socket_path: PathBuf,

    /// Host directory where Warpgate binds per-session egress UDS sockets
    /// (default `/run/warpgate-rbi/egress`). Relative paths resolve against `paths_relative_to`.
    #[serde(default = "_default_rbi_egress_socket_dir")]
    pub egress_socket_dir: PathBuf,

    /// Optional directory for Warpgate-resident file-transfer staging directories (`0700`/`0600`).
    /// When omitted (`None`), defaults to `<paths_relative_to>/rbi-sas` (e.g. `/data/rbi-sas`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_root_dir: Option<PathBuf>,

    /// Additional host management/control-plane IPs merged with auto-detected local NIC IPs
    /// and remote broker worker IPs in `EgressPolicy` (`ip_filter`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_management_ips: Vec<IpAddr>,

    /// Requests optional guest `Xvfb + ffmpeg` WRBI v2 H.264 capture (default `true`;
    /// falls back automatically to WRBI v1 JPEG/WebP when unsupported).
    #[serde(default = "_default_rbi_enable_h264_capture")]
    pub enable_h264_capture: bool,

    /// Declarative sandbox resource profile requested from the broker (default `standard`).
    #[serde(default)]
    pub profile: RbiSessionProfileConfig,

    /// Maximum concurrent RBI sessions per user on this node (default `4`, range `1..=1024`).
    #[serde(default = "_default_rbi_max_sessions_per_user")]
    #[schemars(range(min = 1, max = 1024))]
    pub max_sessions_per_user: usize,

    /// Maximum concurrent RBI sessions across all users on this node (default `32`, range `1..=4096`).
    #[serde(default = "_default_rbi_max_total_sessions")]
    #[schemars(range(min = 1, max = 4096))]
    pub max_total_sessions: usize,

    /// Maximum buffered media frames per session outbox before GOP/frame shedding (default `16`, range `1..=256`).
    #[serde(default = "_default_rbi_max_buffered_frames")]
    #[schemars(range(min = 1, max = 256))]
    pub max_buffered_frames: usize,

    /// Maximum buffered media frame bytes per session outbox (default `16777216` / 16 MiB, range `65536..=268435456`).
    #[serde(default = "_default_rbi_max_buffered_frame_bytes")]
    #[schemars(range(min = 65536, max = 268435456))]
    pub max_buffered_frame_bytes: usize,

    /// Optional explicit multi-worker broker pool (`local_uds` and/or `remote_quic_mtls`).
    /// When empty, defaults to a single `local_uds` worker using `broker_socket_path` and `egress_socket_dir`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broker_transports: Vec<RbiBrokerTransportConfig>,

    /// Operator-managed named ICAP scanner profiles referenced by target `file_transfer.icap_profile`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub icap_scanners: BTreeMap<String, IcapScannerConfig>,
}

impl Default for RbiServerConfig {
    fn default() -> Self {
        Self {
            broker_socket_path: _default_rbi_broker_socket_path(),
            egress_socket_dir: _default_rbi_egress_socket_dir(),
            sas_root_dir: None,
            host_management_ips: Vec::new(),
            enable_h264_capture: _default_rbi_enable_h264_capture(),
            profile: RbiSessionProfileConfig::default(),
            max_sessions_per_user: _default_rbi_max_sessions_per_user(),
            max_total_sessions: _default_rbi_max_total_sessions(),
            max_buffered_frames: _default_rbi_max_buffered_frames(),
            max_buffered_frame_bytes: _default_rbi_max_buffered_frame_bytes(),
            broker_transports: Vec::new(),
            icap_scanners: BTreeMap::new(),
        }
    }
}

impl RbiServerConfig {
    pub fn validate(&self) -> Result<(), RbiConfigError> {
        validate_rbi_path("broker_socket_path", &self.broker_socket_path)?;
        validate_rbi_path("egress_socket_dir", &self.egress_socket_dir)?;
        if let Some(sas_root_dir) = self.sas_root_dir.as_deref() {
            validate_rbi_path("sas_root_dir", sas_root_dir)?;
        }

        if !(1..=MAX_RBI_SESSIONS_PER_USER_CAP).contains(&self.max_sessions_per_user) {
            return Err(RbiConfigError::OutOfRange {
                field: "max_sessions_per_user",
                value: self.max_sessions_per_user,
                reason: format!("must be between 1 and {MAX_RBI_SESSIONS_PER_USER_CAP}"),
            });
        }
        if !(1..=MAX_RBI_TOTAL_SESSIONS_CAP).contains(&self.max_total_sessions) {
            return Err(RbiConfigError::OutOfRange {
                field: "max_total_sessions",
                value: self.max_total_sessions,
                reason: format!("must be between 1 and {MAX_RBI_TOTAL_SESSIONS_CAP}"),
            });
        }
        if self.max_sessions_per_user > self.max_total_sessions {
            return Err(RbiConfigError::OutOfRange {
                field: "max_sessions_per_user",
                value: self.max_sessions_per_user,
                reason: format!(
                    "must not exceed `rbi.max_total_sessions` ({})",
                    self.max_total_sessions
                ),
            });
        }
        if !(1..=MAX_RBI_BUFFERED_FRAMES_CAP).contains(&self.max_buffered_frames) {
            return Err(RbiConfigError::OutOfRange {
                field: "max_buffered_frames",
                value: self.max_buffered_frames,
                reason: format!("must be between 1 and {MAX_RBI_BUFFERED_FRAMES_CAP}"),
            });
        }
        if !(MIN_RBI_BUFFERED_FRAME_BYTES..=MAX_RBI_BUFFERED_FRAME_BYTES_CAP)
            .contains(&self.max_buffered_frame_bytes)
        {
            return Err(RbiConfigError::OutOfRange {
                field: "max_buffered_frame_bytes",
                value: self.max_buffered_frame_bytes,
                reason: format!(
                    "must be between {MIN_RBI_BUFFERED_FRAME_BYTES} and {MAX_RBI_BUFFERED_FRAME_BYTES_CAP}"
                ),
            });
        }

        for ip in &self.host_management_ips {
            if ip.is_unspecified() {
                return Err(RbiConfigError::UnspecifiedManagementIp {
                    field: "host_management_ips".to_owned(),
                    ip: *ip,
                });
            }
        }

        if self.broker_transports.len() > MAX_RBI_BROKER_TRANSPORTS {
            return Err(RbiConfigError::InvalidBrokerTransport(format!(
                "at most {MAX_RBI_BROKER_TRANSPORTS} transports are allowed (got {})",
                self.broker_transports.len()
            )));
        }

        let mut seen_names: HashSet<&str> = HashSet::new();
        for (idx, transport) in self.broker_transports.iter().enumerate() {
            match transport {
                RbiBrokerTransportConfig::LocalUds {
                    socket_path,
                    egress_socket_dir,
                } => {
                    if let Some(path) = socket_path.as_deref() {
                        validate_rbi_path(format!("broker_transports[{idx}].socket_path"), path)?;
                    }
                    if let Some(dir) = egress_socket_dir.as_deref() {
                        validate_rbi_path(
                            format!("broker_transports[{idx}].egress_socket_dir"),
                            dir,
                        )?;
                    }
                }
                RbiBrokerTransportConfig::RemoteQuicMtls {
                    name,
                    address,
                    server_name,
                    ca_certificate,
                    client_certificate,
                    client_key,
                    management_ips,
                } => {
                    if !is_valid_rbi_worker_name(name) {
                        return Err(RbiConfigError::InvalidBrokerTransport(format!(
                            "entry [{idx}] has invalid worker name {name:?}: expected 1..=64 ASCII characters matching [A-Za-z0-9._-]"
                        )));
                    }
                    if !seen_names.insert(name.as_str()) {
                        return Err(RbiConfigError::InvalidBrokerTransport(format!(
                            "duplicate remote_quic_mtls worker name {name:?}"
                        )));
                    }
                    if address.ip().is_unspecified() || address.port() == 0 {
                        return Err(RbiConfigError::InvalidBrokerTransport(format!(
                            "worker {name:?} has invalid address `{address}`: IP must be specified and port must be > 0"
                        )));
                    }
                    if server_name.is_empty()
                        || server_name
                            .bytes()
                            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                        || server_name.contains("://")
                        || server_name.contains('/')
                        || rustls_pki_types::ServerName::try_from(server_name.as_str()).is_err()
                    {
                        return Err(RbiConfigError::InvalidBrokerTransport(format!(
                            "worker {name:?} has invalid TLS server_name {server_name:?}"
                        )));
                    }
                    validate_rbi_path(
                        format!("broker_transports[{idx}].ca_certificate"),
                        ca_certificate,
                    )?;
                    validate_rbi_path(
                        format!("broker_transports[{idx}].client_certificate"),
                        client_certificate,
                    )?;
                    validate_rbi_path(format!("broker_transports[{idx}].client_key"), client_key)?;
                    for ip in management_ips {
                        if ip.is_unspecified() {
                            return Err(RbiConfigError::UnspecifiedManagementIp {
                                field: format!("broker_transports[{idx}].management_ips"),
                                ip: *ip,
                            });
                        }
                    }
                }
            }
        }

        for (name, scanner) in &self.icap_scanners {
            scanner
                .validate(name)
                .map_err(|reason| RbiConfigError::InvalidIcapScanner {
                    name: name.clone(),
                    reason,
                })?;
        }

        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct WarpgateConfigStore {
    #[serde(default)]
    pub sso_providers: Vec<SsoProviderConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recordings: Option<RecordingsConfig>,

    #[serde(default)]
    pub external_host: Option<String>,

    /// For SQLite, `sqlite:<directory>`: the database is
    /// `<directory>/db.sqlite3`, relative to the config file's directory.
    /// As in any URL, write `%`, `?` and `#` in the path as `%25`, `%3F` and
    /// `%23`.
    #[serde(default = "_default_database_url")]
    #[schemars(with = "String")]
    pub database_url: Secret<String>,

    #[serde(default)]
    pub ssh: SshConfig,

    #[serde(default)]
    pub http: HttpConfig,

    #[serde(default)]
    pub kubernetes: KubernetesConfig,

    #[serde(default)]
    pub mysql: MySqlConfig,

    #[serde(default)]
    pub postgres: PostgresConfig,

    #[serde(default)]
    pub vnc: VncConfig,

    #[serde(default)]
    pub rdp: RdpConfig,

    #[serde(default)]
    pub log: LogConfig,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<AuthorizationConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbi: Option<RbiServerConfig>,
}

impl Default for WarpgateConfigStore {
    fn default() -> Self {
        Self {
            sso_providers: vec![],
            recordings: <_>::default(),
            external_host: None,
            database_url: _default_database_url(),
            ssh: <_>::default(),
            http: <_>::default(),
            kubernetes: <_>::default(),
            mysql: <_>::default(),
            postgres: <_>::default(),
            vnc: <_>::default(),
            rdp: <_>::default(),
            log: <_>::default(),
            authorization: None,
            rbi: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WarpgateConfig {
    pub store: WarpgateConfigStore,
}

/// Ignores anything that does not look like a bare hostname or at least a
/// legacy host:port.
fn bare_host_name(value: &str) -> Option<String> {
    Some(value.parse::<Authority>().ok()?.host().to_owned())
}

impl WarpgateConfig {
    pub fn external_host_name(&self) -> Option<String> {
        bare_host_name(self.store.external_host.as_deref()?)
    }

    /// The host where /@warpgate API access is allowed, here either the HTTP external host or the global external host
    pub fn control_plane_host(&self) -> Option<String> {
        let external_host = self.external_host_name()?;
        Some(
            self.store
                .http
                .external_host
                .as_deref()
                .and_then(bare_host_name)
                .unwrap_or(external_host),
        )
    }

    pub fn validate(&self) {
        if let Some(ext) = self.store.external_host.as_deref() {
            let tip = "`external_host` takes a bare hostname - set the external port via the `http.external_port` instead.";
            match self.external_host_name() {
                None => emit_config_warning(format!(
                    "Your `external_host` config option is set to `{ext}`, which is not a hostname and will be ignored. {tip}"
                )),
                Some(host) if host != ext => emit_config_warning(format!(
                    "Your `external_host` config option is set to `{ext}` - only `{host}` will be used. {tip}"
                )),
                Some(_) => {}
            }
        }

        if let Some(authz) = self.store.authorization.as_ref()
            && authz.mode == AuthorizationMode::Local
            && authz.authzen.is_some()
        {
            emit_config_warning(
                "`authorization.authzen` is configured while `authorization.mode` is `local`; external AuthZEN authorization is inactive and `authorization.authzen` has no effect"
                    .to_owned(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CredentialKind, Secret, UserAuthCredential, UserPasswordCredential,
        UserPublicKeyCredential, UserRequireCredentialsPolicy, WarpgateConfig, WarpgateConfigStore,
    };

    #[test]
    fn default_config_store_omits_recordings() {
        let config = serde_json::to_value(WarpgateConfigStore::default()).unwrap();
        let config = config.as_object().unwrap();

        assert!(!config.contains_key("recordings"));
        assert!(!config.contains_key("rbi"));
    }

    #[test]
    fn icap_scanner_config_validation_rejects_ssrf_and_invalid_urls() {
        use super::IcapScannerConfig;

        let ok = IcapScannerConfig {
            url: "icaps://icap.corp.internal:11344/avscan".into(),
            tls: Default::default(),
            connect_timeout_seconds: 3,
            scan_timeout_seconds: 30,
            preview_bytes: 4096,
            fail_mode: Default::default(),
        };
        assert!(ok.validate("corp-av").is_ok());

        for bad_url in [
            "http://icap.corp.internal:1344/av",
            "https://icap.corp.internal/av",
            "icap://user:pass@icap.corp.internal:1344/av",
            "icap:///no-host",
            "icap://icap.corp.internal:1344/av#frag",
            "icap://icap.corp.internal:1344/av\r\nInjected: 1",
        ] {
            let mut bad = ok.clone();
            bad.url = bad_url.into();
            assert!(
                bad.validate("corp-av").is_err(),
                "expected {bad_url:?} rejected"
            );
        }

        assert!(ok.validate("bad/profile").is_err());
        let mut bad_preview = ok.clone();
        bad_preview.preview_bytes = 65_537;
        assert!(bad_preview.validate("corp-av").is_err());
    }

    #[test]
    fn external_host_name_keeps_only_a_hostname() {
        let name = |ext: &str| {
            WarpgateConfig {
                store: WarpgateConfigStore {
                    external_host: Some(ext.to_owned()),
                    ..Default::default()
                },
            }
            .external_host_name()
        };

        assert_eq!(
            name("warp.example.com").as_deref(),
            Some("warp.example.com")
        );
        assert_eq!(
            name("warp.example.com:8888").as_deref(),
            Some("warp.example.com")
        );
        assert_eq!(name("https://warp.example.com:8888"), None);
        assert_eq!(name("warp.example.com/gateway"), None);
    }

    #[test]
    fn control_plane_host_needs_external_host() {
        let host = |ext: Option<&str>, http_ext: Option<&str>| {
            WarpgateConfig {
                store: WarpgateConfigStore {
                    external_host: ext.map(ToOwned::to_owned),
                    http: super::HttpConfig {
                        external_host: http_ext.map(ToOwned::to_owned),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            }
            .control_plane_host()
        };

        assert_eq!(host(None, None), None);
        assert_eq!(host(None, Some("portal.example.com")), None);
        assert_eq!(
            host(Some("example.com"), None).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            host(Some("example.com"), Some("portal.example.com:8443")).as_deref(),
            Some("portal.example.com")
        );
    }

    #[test]
    fn upgrade_to_otp_preserves_ssh_pubkey_and_avoids_duplicate_totp() {
        let pubkey_cred = UserAuthCredential::PublicKey(UserPublicKeyCredential {
            key: Secret::new("ssh-ed25519 AAAA".into()),
        });
        let pubkey_only = [pubkey_cred.clone()];
        let upgraded = UserRequireCredentialsPolicy::default().upgrade_to_otp(&pubkey_only);
        assert_eq!(upgraded.http, None);
        assert_eq!(
            upgraded.ssh,
            Some(vec![CredentialKind::PublicKey, CredentialKind::Totp])
        );

        let password_and_pubkey = [
            UserAuthCredential::Password(UserPasswordCredential {
                hash: Secret::new("hash".into()),
            }),
            pubkey_cred,
        ];
        let upgraded_both =
            UserRequireCredentialsPolicy::default().upgrade_to_otp(&password_and_pubkey);
        assert_eq!(
            upgraded_both.http,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );
        assert_eq!(
            upgraded_both.ssh,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );

        let already_upgraded = upgraded_both.upgrade_to_otp(&password_and_pubkey);
        assert_eq!(
            already_upgraded.http,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );
        assert_eq!(
            already_upgraded.ssh,
            Some(vec![CredentialKind::Password, CredentialKind::Totp])
        );

        let empty_vecs = UserRequireCredentialsPolicy {
            http: Some(vec![]),
            ssh: Some(vec![]),
            ..Default::default()
        }
        .upgrade_to_otp(&pubkey_only);
        assert_eq!(empty_vecs.http, Some(vec![]));
        assert_eq!(
            empty_vecs.ssh,
            Some(vec![CredentialKind::PublicKey, CredentialKind::Totp])
        );
    }

    #[test]
    fn rbi_server_config_defaults_and_validation() {
        use super::{
            DEFAULT_RBI_BROKER_SOCKET_PATH, DEFAULT_RBI_EGRESS_SOCKET_DIR,
            DEFAULT_RBI_MAX_BUFFERED_FRAME_BYTES, DEFAULT_RBI_MAX_BUFFERED_FRAMES,
            DEFAULT_RBI_MAX_SESSIONS_PER_USER, DEFAULT_RBI_MAX_TOTAL_SESSIONS,
            RbiBrokerTransportConfig, RbiConfigError, RbiServerConfig, RbiSessionProfileConfig,
        };

        let def = RbiServerConfig::default();
        assert!(def.validate().is_ok());

        let parsed: RbiServerConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, def);
        assert_eq!(
            parsed.broker_socket_path,
            std::path::PathBuf::from(DEFAULT_RBI_BROKER_SOCKET_PATH)
        );
        assert_eq!(
            parsed.egress_socket_dir,
            std::path::PathBuf::from(DEFAULT_RBI_EGRESS_SOCKET_DIR)
        );
        assert_eq!(parsed.sas_root_dir, None);
        assert!(parsed.enable_h264_capture);
        assert_eq!(parsed.profile, RbiSessionProfileConfig::Standard);
        assert_eq!(
            parsed.max_sessions_per_user,
            DEFAULT_RBI_MAX_SESSIONS_PER_USER
        );
        assert_eq!(parsed.max_total_sessions, DEFAULT_RBI_MAX_TOTAL_SESSIONS);
        assert_eq!(parsed.max_buffered_frames, DEFAULT_RBI_MAX_BUFFERED_FRAMES);
        assert_eq!(
            parsed.max_buffered_frame_bytes,
            DEFAULT_RBI_MAX_BUFFERED_FRAME_BYTES
        );
        assert!(parsed.broker_transports.is_empty());
        assert!(parsed.icap_scanners.is_empty());

        // Invalid paths (empty / whitespace / NUL)
        let mut bad_path = def.clone();
        bad_path.broker_socket_path = std::path::PathBuf::from("   ");
        assert!(matches!(
            bad_path.validate(),
            Err(RbiConfigError::InvalidPath { .. })
        ));

        let mut nul_path = def.clone();
        nul_path.sas_root_dir = Some(std::path::PathBuf::from("/data/bad\0sas"));
        assert!(matches!(
            nul_path.validate(),
            Err(RbiConfigError::InvalidPath { .. })
        ));

        // Out-of-range limits
        let mut bad_limits = def.clone();
        bad_limits.max_sessions_per_user = 0;
        assert!(matches!(
            bad_limits.validate(),
            Err(RbiConfigError::OutOfRange {
                field: "max_sessions_per_user",
                ..
            })
        ));

        let mut per_user_gt_total = def.clone();
        per_user_gt_total.max_sessions_per_user = 10;
        per_user_gt_total.max_total_sessions = 4;
        assert!(matches!(
            per_user_gt_total.validate(),
            Err(RbiConfigError::OutOfRange {
                field: "max_sessions_per_user",
                ..
            })
        ));

        let mut bad_frames = def.clone();
        bad_frames.max_buffered_frames = 0;
        assert!(matches!(
            bad_frames.validate(),
            Err(RbiConfigError::OutOfRange {
                field: "max_buffered_frames",
                ..
            })
        ));

        let mut bad_frame_bytes = def.clone();
        bad_frame_bytes.max_buffered_frame_bytes = 1024;
        assert!(matches!(
            bad_frame_bytes.validate(),
            Err(RbiConfigError::OutOfRange {
                field: "max_buffered_frame_bytes",
                ..
            })
        ));

        // Unspecified management IPs rejected
        let mut bad_ip = def.clone();
        bad_ip.host_management_ips = vec!["0.0.0.0".parse().unwrap()];
        assert!(matches!(
            bad_ip.validate(),
            Err(RbiConfigError::UnspecifiedManagementIp { .. })
        ));

        // RemoteQuicMtls validation: duplicate name, bad SNI, unspecified address
        let valid_remote = RbiBrokerTransportConfig::RemoteQuicMtls {
            name: "worker-1".to_owned(),
            address: "10.10.0.5:4433".parse().unwrap(),
            server_name: "worker-1.internal".to_owned(),
            ca_certificate: std::path::PathBuf::from("/etc/wg/ca.pem"),
            client_certificate: std::path::PathBuf::from("/etc/wg/client.pem"),
            client_key: std::path::PathBuf::from("/etc/wg/client.key"),
            management_ips: vec!["10.10.0.6".parse().unwrap()],
        };
        let mut ok_remote = def.clone();
        ok_remote.broker_transports = vec![valid_remote.clone()];
        assert!(ok_remote.validate().is_ok());

        let mut dup_remote = def.clone();
        dup_remote.broker_transports = vec![valid_remote.clone(), valid_remote];
        assert!(matches!(
            dup_remote.validate(),
            Err(RbiConfigError::InvalidBrokerTransport(_))
        ));

        let mut bad_sni = def.clone();
        bad_sni.broker_transports = vec![RbiBrokerTransportConfig::RemoteQuicMtls {
            name: "worker-2".to_owned(),
            address: "10.10.0.5:4433".parse().unwrap(),
            server_name: "https://worker-2.internal".to_owned(),
            ca_certificate: std::path::PathBuf::from("/etc/wg/ca.pem"),
            client_certificate: std::path::PathBuf::from("/etc/wg/client.pem"),
            client_key: std::path::PathBuf::from("/etc/wg/client.key"),
            management_ips: Vec::new(),
        }];
        assert!(matches!(
            bad_sni.validate(),
            Err(RbiConfigError::InvalidBrokerTransport(_))
        ));

        // N-02: invalid ICAP scanner rejected by RbiServerConfig::validate()
        let mut bad_icap = def;
        bad_icap.icap_scanners.insert(
            "bad-av".to_owned(),
            super::IcapScannerConfig {
                url: "http://icap.internal/av".into(),
                tls: Default::default(),
                connect_timeout_seconds: 3,
                scan_timeout_seconds: 30,
                preview_bytes: 4096,
                fail_mode: Default::default(),
            },
        );
        assert!(matches!(
            bad_icap.validate(),
            Err(RbiConfigError::InvalidIcapScanner { .. })
        ));
    }
}
