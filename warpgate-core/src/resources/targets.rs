use std::collections::HashMap;

use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DbErr, EntityTrait, ModelTrait, QueryFilter,
    Set, TransactionSession, TransactionTrait,
};
use uuid::Uuid;
pub use warpgate_common::TargetDataRequest;
use warpgate_common::{
    FORBIDDEN_WILDCARD_SUFFIXES, RoleId, RowId, SSHTargetAuth, SshClientKeyId, StoredSecrets,
    Target as TargetConfig, TargetGroupId, TargetId, TargetOptions, TargetRemoteBrowserOptions,
    WarpgateError,
};
use warpgate_db_entities::{
    KnownHost, Role, SshClientKey, Target, TargetGroup, TargetRoleAssignment, TargetSession,
    Ticket, TicketRequest, begin_write,
};
use warpgate_resources::{
    Comparable, ComparableValues, OptionReferences, ResourceKind, Row, TargetSpec,
};

use super::audit::{Audited, ChangedBy, Subject, Unaudited};
use super::{
    Actor, AdmittedSessions, OwnedEntity, ResourceError, check_name, name_taken, names_of,
};
use crate::db::is_unique_violation;
use crate::logging::AuditEvent;

impl OwnedEntity for Target::Entity {
    type Id = TargetId;
    const KIND: ResourceKind = ResourceKind::Target;
    const ID: Self::Column = Target::Column::Id;
    const NAME: Self::Column = Target::Column::Name;
    const PROVIDER: Self::Column = Target::Column::Provider;
}

fn serialize_options_for_storage(
    mut options: TargetOptions,
) -> Result<serde_json::Value, WarpgateError> {
    options.encrypt_all()?;
    Ok(serde_json::to_value(options)?)
}

fn validate_wildcard_allowed_origin_host(origin: &str, domain: &str) -> Result<(), ResourceError> {
    let host = domain.to_ascii_lowercase();
    let Some(suffix) = host.strip_prefix("*.") else {
        return Err(ResourceError::InvalidAllowedOrigin(format!(
            "{origin:?}: wildcard '*' is only allowed as a single leading '*.' label"
        )));
    };

    if suffix.contains('*') {
        return Err(ResourceError::InvalidAllowedOrigin(format!(
            "{origin:?}: wildcard '*' is only allowed as a single leading '*.' label"
        )));
    }

    if suffix.is_empty()
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || !suffix.contains('.')
        || suffix.split('.').any(str::is_empty)
    {
        return Err(ResourceError::InvalidAllowedOrigin(format!(
            "{origin:?}: wildcard domain suffix must have at least two non-empty labels"
        )));
    }

    if suffix.parse::<std::net::IpAddr>().is_ok()
        || suffix.contains(':')
        || suffix.contains('[')
        || suffix.contains(']')
    {
        return Err(ResourceError::InvalidAllowedOrigin(format!(
            "{origin:?}: wildcard origin must not target an IP literal"
        )));
    }

    let parsed_suffix = url::Url::parse(&format!("https://{suffix}")).map_err(|_| {
        ResourceError::InvalidAllowedOrigin(format!(
            "{origin:?}: wildcard domain suffix is invalid"
        ))
    })?;

    let canonical_suffix = match parsed_suffix.host() {
        Some(url::Host::Domain(canonical)) => canonical.to_ascii_lowercase(),
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => {
            return Err(ResourceError::InvalidAllowedOrigin(format!(
                "{origin:?}: wildcard origin must not target an IP literal"
            )));
        }
        None => {
            return Err(ResourceError::InvalidAllowedOrigin(format!(
                "{origin:?}: wildcard domain suffix is invalid"
            )));
        }
    };

    if canonical_suffix.contains('*')
        || canonical_suffix.starts_with('.')
        || canonical_suffix.ends_with('.')
        || !canonical_suffix.contains('.')
        || canonical_suffix.split('.').any(str::is_empty)
    {
        return Err(ResourceError::InvalidAllowedOrigin(format!(
            "{origin:?}: wildcard domain suffix must have at least two non-empty labels"
        )));
    }

    if FORBIDDEN_WILDCARD_SUFFIXES.contains(&canonical_suffix.as_str()) {
        return Err(ResourceError::InvalidAllowedOrigin(format!(
            "{origin:?}: wildcard origin is not allowed for public-suffix or multi-tenant domain '{canonical_suffix}'"
        )));
    }

    Ok(())
}

fn validate_remote_browser_options(
    options: &TargetRemoteBrowserOptions,
) -> Result<(), ResourceError> {
    let parsed = url::Url::parse(&options.url)
        .map_err(|err| ResourceError::InvalidTargetUrl(err.to_string()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ResourceError::InvalidTargetUrl(
            "URL must use http or https scheme".into(),
        ));
    }
    if !parsed.has_host() {
        return Err(ResourceError::InvalidTargetUrl(
            "URL must include a host".into(),
        ));
    }

    for origin in &options.allowed_origins {
        let parsed = url::Url::parse(origin)
            .map_err(|err| ResourceError::InvalidAllowedOrigin(format!("{origin:?}: {err}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(ResourceError::InvalidAllowedOrigin(format!(
                "{origin:?}: origin must use http or https scheme"
            )));
        }
        if !parsed.has_host() {
            return Err(ResourceError::InvalidAllowedOrigin(format!(
                "{origin:?}: origin must include a host"
            )));
        }
        if parsed.port() == Some(0) {
            return Err(ResourceError::InvalidAllowedOrigin(format!(
                "{origin:?}: port must be non-zero"
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ResourceError::InvalidAllowedOrigin(format!(
                "{origin:?}: origin must not contain credentials"
            )));
        }
        if parsed.path() != "/"
            || origin.ends_with('/')
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(ResourceError::InvalidAllowedOrigin(format!(
                "{origin:?}: origin must not include a path, query, or fragment"
            )));
        }
        if let Some(url::Host::Domain(domain)) = parsed.host()
            && domain.contains('*')
        {
            validate_wildcard_allowed_origin_host(origin, domain)?;
        }
    }

    options
        .validate_egress_auth()
        .map_err(ResourceError::InvalidEgressAuth)?;
    options
        .validate_file_transfer_policy()
        .map_err(ResourceError::InvalidFileTransferPolicy)?;

    Ok(())
}

fn set_data(
    model: &mut Target::ActiveModel,
    data: &TargetDataRequest,
) -> Result<(), ResourceError> {
    if let Some(tls) = data.options.tls() {
        tls.check_ca().map_err(ResourceError::InvalidTlsCa)?;
    }
    if let TargetOptions::RemoteBrowser(options) = &data.options {
        validate_remote_browser_options(options)?;
    }
    model.name = Set(data.name.clone());
    model.description = Set(data.description.clone().unwrap_or_default());
    model.options = Set(serialize_options_for_storage(data.options.clone())?);
    model.rate_limit_bytes_per_second = Set(data.rate_limit_bytes_per_second.map(i64::from));
    model.group_id = Set(data.group_id);
    model.ticket_max_duration_seconds = Set(data.ticket_max_duration_seconds);
    model.ticket_requests_disabled = Set(data.ticket_requests_disabled);
    model.ticket_require_approval = Set(data.ticket_require_approval);
    model.require_approval = Set(data.require_approval);
    model.ticket_max_uses = Set(data.ticket_max_uses);
    Ok(())
}

/// Names of the rows that targets reference by ID
#[derive(Default)]
pub(super) struct Names {
    pub(super) groups: HashMap<TargetGroupId, String>,
    pub(super) keys: HashMap<SshClientKeyId, String>,
    pub(super) targets: HashMap<TargetId, String>,
}

impl Names {
    /// Loads only the names that `targets` reference
    pub(super) async fn referenced_by<C: ConnectionTrait>(
        db: &C,
        targets: &[&TargetConfig],
    ) -> Result<Self, DbErr> {
        let (mut groups, mut keys, mut jump_hosts) = (vec![], vec![], vec![]);
        for target in targets {
            groups.extend(target.group_id);
            if let TargetOptions::Ssh(ssh) = &target.options {
                jump_hosts.extend(ssh.jump_host);
                if let SSHTargetAuth::PublicKey(auth) = &ssh.auth {
                    keys.extend(auth.key_id);
                }
            }
        }

        Ok(Self {
            groups: names_of::<TargetGroup::Entity, _>(db, groups).await?,
            keys: names_of::<SshClientKey::Entity, _>(db, keys).await?,
            targets: names_of::<Target::Entity, _>(db, jump_hosts).await?,
        })
    }
}

pub(super) fn row(mut target: TargetConfig, roles: Vec<String>, names: &Names) -> Row<TargetSpec> {
    let mut references = OptionReferences::default();
    if let TargetOptions::Ssh(ssh) = &mut target.options {
        // A deleted jump host keeps its ID as the name. No row is called
        // that, so a plan refuses the target.
        references.jump_host = ssh.jump_host.take().map(|id| {
            let name = names.targets.get(&id).cloned();
            name.unwrap_or_else(|| id.to_string())
        });
        if let SSHTargetAuth::PublicKey(auth) = &mut ssh.auth {
            // A deleted key is treated as no key. A connection falls back
            // to the default keys in the same way.
            references.client_key = auth
                .key_id
                .take()
                .and_then(|id| names.keys.get(&id).cloned());
        }
    }
    Row {
        id: target.id.uuid(),
        name: target.name,
        provider: target.provider,
        live: TargetSpec {
            description: target.description,
            group: target
                .group_id
                .and_then(|id| names.groups.get(&id).cloned()),
            roles,
            options: target.options,
            rate_limit_bytes_per_second: target.rate_limit_bytes_per_second,
            ticket_max_duration_seconds: target.ticket_max_duration_seconds,
            ticket_requests_disabled: target.ticket_requests_disabled,
            ticket_require_approval: target.ticket_require_approval,
            require_approval: target.require_approval,
            ticket_max_uses: target.ticket_max_uses,
            references,
        },
    }
}

impl Audited for Target::Model {
    fn subject(&self) -> Subject {
        Subject::of::<Target::Entity>(self.id)
    }

    fn name(&self) -> String {
        self.name.clone()
    }

    async fn compared<C: ConnectionTrait>(
        &self,
        db: &C,
    ) -> Result<ComparableValues, WarpgateError> {
        let target = TargetConfig::try_from(self.clone())?;
        let names = Names::referenced_by(db, &[&target]).await?;
        // A role assignment has a log entry of its own
        Ok(row(target, vec![], &names).live.compared()?)
    }
}

pub async fn create<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    data: &TargetDataRequest,
) -> Result<Unaudited<Target::Model>, ResourceError> {
    check_name(&data.name)?;
    let mut model = Target::ActiveModel {
        id: Set(TargetId(Uuid::new_v4())),
        kind: Set((&data.options).into()),
        provider: Set(actor.provider_id()),
        ..Default::default()
    };
    set_data(&mut model, data)?;
    let target = model.insert(db).await.map_err(name_taken)?;
    Ok(Unaudited::created(target))
}

pub async fn update<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    id: TargetId,
    data: &TargetDataRequest,
) -> Result<Unaudited<Target::Model>, ResourceError> {
    check_name(&data.name)?;
    let before = Target::Entity::find_by_id(id)
        .one(db)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(before.provider)?;
    if before.kind != (&data.options).into() {
        return Err(ResourceError::ProtocolChange);
    }

    let mut model: Target::ActiveModel = before.clone().into();
    set_data(&mut model, data)?;
    let after = model.update(db).await.map_err(name_taken)?;
    Ok(Unaudited::updated(before, after))
}

pub async fn delete<C: ConnectionTrait + TransactionTrait>(
    db: &C,
    actor: Actor,
    id: TargetId,
) -> Result<(Unaudited<Target::Model>, AdmittedSessions), ResourceError> {
    let txn = begin_write(db).await?;
    let target = Target::Entity::find_by_id(id)
        .one(&txn)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(target.provider)?;

    TargetRoleAssignment::Entity::delete_many()
        .filter(TargetRoleAssignment::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;

    TicketRequest::Entity::delete_many()
        .filter(TicketRequest::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;

    let admitted = TargetSession::open_user_sessions_admitted_by_tickets(
        &txn,
        Ticket::Column::TargetId.eq(target.id),
    )
    .await?;
    Ticket::Entity::delete_many()
        .filter(Ticket::Column::TargetId.eq(target.id))
        .exec(&txn)
        .await?;

    let options = serde_json::from_value::<TargetOptions>(target.options.clone())
        .map_err(WarpgateError::from)?;
    if let TargetOptions::Ssh(ssh_options) = &options {
        KnownHost::Entity::delete_many()
            .filter(KnownHost::Column::Host.eq(&ssh_options.host))
            .filter(KnownHost::Column::Port.eq(i32::from(ssh_options.port)))
            .exec(&txn)
            .await?;
    }

    target.clone().delete(&txn).await?;
    txn.commit().await?;
    Ok((Unaudited::deleted(target), AdmittedSessions(admitted)))
}

/// Logged with [`RoleAssignmentChange::audit`]
#[derive(Debug)]
#[must_use]
pub struct RoleAssignmentChange {
    pub(super) target: Target::Model,
    pub(super) role: Role::Model,
    pub(super) added: bool,
}

impl RoleAssignmentChange {
    pub fn audit(&self, by: ChangedBy) {
        AuditEvent::TargetRoleChanged {
            added: self.added,
            target_id: self.target.id,
            target_name: self.target.name.clone(),
            role_id: self.role.id,
            role_name: self.role.name.clone(),
            by,
        }
        .emit();
    }
}

/// The rows of an assignment that `actor` may change. Role assignments have
/// no owner column, so the target's owner decides
async fn assignment_rows<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    target_id: TargetId,
    role_id: RoleId,
) -> Result<(Target::Model, Role::Model), ResourceError> {
    let target = Target::Entity::find_by_id(target_id)
        .one(db)
        .await?
        .ok_or(ResourceError::NotFound)?;
    actor.may_write(target.provider)?;
    let role = Role::Entity::find_by_id(role_id)
        .one(db)
        .await?
        .ok_or(ResourceError::NotFound)?;
    Ok((target, role))
}

pub async fn add_role<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    target_id: TargetId,
    role_id: RoleId,
) -> Result<RoleAssignmentChange, ResourceError> {
    let (target, role) = assignment_rows(db, actor, target_id, role_id).await?;
    TargetRoleAssignment::ActiveModel {
        target_id: Set(target_id),
        role_id: Set(role_id),
    }
    .insert(db)
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            ResourceError::RoleAlreadyAssigned
        } else {
            err.into()
        }
    })?;
    Ok(RoleAssignmentChange {
        target,
        role,
        added: true,
    })
}

pub async fn remove_role<C: ConnectionTrait>(
    db: &C,
    actor: Actor,
    target_id: TargetId,
    role_id: RoleId,
) -> Result<RoleAssignmentChange, ResourceError> {
    let (target, role) = assignment_rows(db, actor, target_id, role_id).await?;
    let result = TargetRoleAssignment::Entity::delete_by_id((target_id, role_id))
        .exec(db)
        .await?;
    if result.rows_affected == 0 {
        return Err(ResourceError::NotFound);
    }
    Ok(RoleAssignmentChange {
        target,
        role,
        added: false,
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use sea_orm::Database;
    use warpgate_common::{
        MaybeSecretRef, RemoteBrowserBasicAuth, RemoteBrowserBearerAuth, RemoteBrowserEgressAuth,
        RemoteBrowserHttpAuth, RemoteBrowserMtlsAuth, TargetDataRequest, TargetOptions,
        TargetRemoteBrowserOptions,
    };
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::Target as DbTarget;
    use warpgate_db_migrations::migrate_database;

    use super::{create, update};
    use crate::resources::{Actor, ResourceError};

    #[tokio::test]
    async fn remote_browser_egress_auth_db_encrypt_update_and_validation() {
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let fake_key_pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END PRIVATE KEY-----\n";

        let make_req =
            |name: &str, description: Option<&str>, options: TargetRemoteBrowserOptions| {
                TargetDataRequest {
                    name: name.into(),
                    description: description.map(str::to_owned),
                    options: TargetOptions::RemoteBrowser(options),
                    rate_limit_bytes_per_second: None,
                    group_id: None,
                    ticket_max_duration_seconds: None,
                    ticket_requests_disabled: false,
                    ticket_require_approval: false,
                    require_approval: false,
                    ticket_max_uses: None,
                }
            };

        // 1. Pasting private key into `certificate` is rejected with InvalidEgressAuth.
        let bad_cert_req = make_req(
            "rbi-bad-cert",
            None,
            TargetRemoteBrowserOptions {
                url: "https://app.internal".into(),
                egress_auth: RemoteBrowserEgressAuth {
                    http: RemoteBrowserHttpAuth::default(),
                    client_certificate: Some(RemoteBrowserMtlsAuth {
                        certificate: fake_key_pem.to_owned().into(),
                        private_key: MaybeSecretRef::Inline(fake_key_pem.to_owned().into()),
                    }),
                },
                ..Default::default()
            },
        );
        assert!(matches!(
            create(&db, Actor::Admin, &bad_cert_req).await,
            Err(ResourceError::InvalidEgressAuth(_))
        ));

        // 2. Plaintext http:// target with egress_auth is rejected with InvalidEgressAuth.
        let bad_scheme_req = make_req(
            "rbi-bad-http",
            None,
            TargetRemoteBrowserOptions {
                url: "http://app.internal".into(),
                egress_auth: RemoteBrowserEgressAuth {
                    http: RemoteBrowserHttpAuth::Bearer(RemoteBrowserBearerAuth {
                        token: MaybeSecretRef::Inline("tok-123".to_owned().into()),
                    }),
                    client_certificate: None,
                },
                ..Default::default()
            },
        );
        assert!(matches!(
            create(&db, Actor::Admin, &bad_scheme_req).await,
            Err(ResourceError::InvalidEgressAuth(_))
        ));

        // 3. Valid HTTPS target with Basic auth succeeds; re-saving unchanged encrypted
        //    inline envelopes (`enc:v1:...` / `wgenc:v1:...`) on an unrelated edit succeeds!
        let valid_req = make_req(
            "rbi-valid-auth",
            Some("initial"),
            TargetRemoteBrowserOptions {
                url: "https://app.internal".into(),
                egress_auth: RemoteBrowserEgressAuth {
                    http: RemoteBrowserHttpAuth::Basic(RemoteBrowserBasicAuth {
                        username: "svc-user".into(),
                        password: MaybeSecretRef::Inline("secret-pass-42".to_owned().into()),
                    }),
                    client_certificate: None,
                },
                ..Default::default()
            },
        );
        let created_model: DbTarget::Model = create(&db, Actor::Admin, &valid_req)
            .await
            .unwrap()
            .skip_audit();

        // Reload as Target config (as GET /targets/:id returns to TargetsEdit admins),
        // mutate description only, and update without touching inline secrets.
        let loaded: warpgate_common::Target = created_model.clone().try_into().unwrap();
        let update_req = TargetDataRequest {
            name: loaded.name,
            description: Some("updated-description".into()),
            options: loaded.options,
            rate_limit_bytes_per_second: loaded.rate_limit_bytes_per_second,
            group_id: loaded.group_id,
            ticket_max_duration_seconds: loaded.ticket_max_duration_seconds,
            ticket_requests_disabled: loaded.ticket_requests_disabled,
            ticket_require_approval: loaded.ticket_require_approval,
            require_approval: loaded.require_approval,
            ticket_max_uses: loaded.ticket_max_uses,
        };
        let updated = update(&db, Actor::Admin, created_model.id, &update_req)
            .await
            .expect("updating target with unchanged encrypted inline secrets must succeed");
        assert_eq!(updated.skip_audit().description, "updated-description");
    }
}
