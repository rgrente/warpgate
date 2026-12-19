use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, OpenApi};

use super::AdminContext;

pub struct Api;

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
    ) -> GetRbiIcapProfilesResponse {
        let config = admin.services().config.lock().await;
        let mut profiles: Vec<String> = config
            .store
            .rbi
            .as_ref()
            .map(|rbi| rbi.icap_scanners.keys().cloned().collect())
            .unwrap_or_default();
        profiles.sort();
        GetRbiIcapProfilesResponse::Ok(Json(profiles))
    }
}
