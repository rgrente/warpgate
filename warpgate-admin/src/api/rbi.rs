use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, OpenApi};
use warpgate_common::{AdminPermission, AdminPermissionSet, WarpgateError};

use super::AdminContext;

pub struct Api;

fn require_icap_profiles_permission(permissions: AdminPermissionSet) -> Result<(), WarpgateError> {
    if permissions.contains(AdminPermission::TargetsCreate)
        || permissions.contains(AdminPermission::TargetsEdit)
        || permissions.contains(AdminPermission::ConfigEdit)
    {
        Ok(())
    } else {
        Err(WarpgateError::NoAdminPermission(
            AdminPermission::TargetsEdit,
        ))
    }
}

#[derive(ApiResponse)]
enum GetRbiIcapProfilesResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<String>>),
}

#[OpenApi]
impl Api {
    /// Returns the sorted list of operator-configured global ICAP scanner profile names
    /// without exposing scanner URLs, hostnames, TLS settings, or CA certificates.
    #[oai(
        path = "/rbi/icap-profiles",
        method = "get",
        operation_id = "get_rbi_icap_profiles"
    )]
    async fn api_get_rbi_icap_profiles(
        &self,
        admin: AdminContext,
    ) -> Result<GetRbiIcapProfilesResponse, WarpgateError> {
        require_icap_profiles_permission(admin.permissions())?;

        let config = admin.services().config.lock().await;
        let mut profiles: Vec<String> = config
            .store
            .rbi
            .as_ref()
            .map(|rbi| rbi.icap_scanners.keys().cloned().collect())
            .unwrap_or_default();
        profiles.sort();
        Ok(GetRbiIcapProfilesResponse::Ok(Json(profiles)))
    }
}

#[cfg(test)]
mod tests {
    use poem::error::ResponseError;
    use poem::http::StatusCode;
    use uuid::Uuid;
    use warpgate_common::{AdminPermissionSet, AdminRole};

    use super::require_icap_profiles_permission;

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
    fn icap_profiles_returns_403_without_target_or_config_permission() {
        let mut role = empty_role();
        role.sessions_view = true;
        let read_only_sessions = AdminPermissionSet::from_roles([role]);

        let err = require_icap_profiles_permission(read_only_sessions)
            .expect_err("admin without target/config permissions must be denied");
        assert_eq!(err.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn icap_profiles_allows_targets_create_edit_or_config_edit() {
        let mut create = empty_role();
        create.targets_create = true;
        let mut edit = empty_role();
        edit.targets_edit = true;
        let mut config = empty_role();
        config.config_edit = true;

        for role in [create, edit, config] {
            assert!(
                require_icap_profiles_permission(AdminPermissionSet::from_roles([role])).is_ok(),
            );
        }
    }
}
