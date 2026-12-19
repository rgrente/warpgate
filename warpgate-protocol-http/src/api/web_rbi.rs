use std::sync::Arc;

use poem::Request;
use poem::session::Session;
use poem::web::Data;
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use warpgate_admin::api::cluster_proxy::proxy_or_serve;
use warpgate_common::{TargetId, UserSessionId};
use warpgate_common_http::logging::get_client_socket_addr;
use warpgate_db_entities::Target::TargetKind;
use warpgate_rbi::RbiClientManager;

use crate::api::auth_scheme::AuthedSession;
use crate::api::common::web_client_session_owner;
use crate::api::web_clients::{
    CreateWebClientSessionResponse, DeleteWebClientSessionResponse, GetWebClientSessionResponse,
    create_web_client_session, get_web_client_session,
};

pub struct Api;

#[derive(Object)]
struct CreateWebRbiSessionBody {
    target_id: TargetId,
    /// Initial viewport dimensions requested by the browser; clamped to `session_limits.viewport_max`.
    width: Option<u16>,
    height: Option<u16>,
}

#[derive(Object)]
pub struct WebRbiSessionSummary {
    pub session_id: UserSessionId,
    pub target_name: String,
    pub target_kind: TargetKind,
}

#[derive(ApiResponse)]
pub enum ListWebRbiSessionsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<WebRbiSessionSummary>>),
    #[oai(status = 403)]
    Forbidden,
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/web-rbi/sessions",
        method = "post",
        operation_id = "create_web_rbi_session"
    )]
    async fn api_create_web_rbi_session(
        &self,
        req: &Request,
        session: &Session,
        ctx: AuthedSession,
        body: Json<CreateWebRbiSessionBody>,
        manager: Data<&Arc<RbiClientManager>>,
    ) -> poem::Result<CreateWebClientSessionResponse> {
        let remote_address = get_client_socket_addr(req, ctx.services()).await;
        create_web_client_session(
            &ctx,
            session,
            body.target_id,
            |authorization, proof, post_approval_check| {
                manager.create_session(
                    ctx.services(),
                    authorization,
                    proof,
                    remote_address,
                    body.width.zip(body.height),
                    post_approval_check,
                )
            },
        )
        .await
    }

    #[oai(
        path = "/web-rbi/sessions",
        method = "get",
        operation_id = "list_web_rbi_sessions"
    )]
    async fn api_list_web_rbi_sessions(
        &self,
        ctx: AuthedSession,
        manager: Data<&Arc<RbiClientManager>>,
    ) -> poem::Result<ListWebRbiSessionsResponse> {
        let Some(user) = ctx.auth.as_full_user() else {
            return Ok(ListWebRbiSessionsResponse::Forbidden);
        };
        let mut sessions: Vec<WebRbiSessionSummary> = manager
            .list_user_sessions(&user)
            .await
            .into_iter()
            .map(|s| WebRbiSessionSummary {
                session_id: s.id(),
                target_name: s.target_name().into(),
                target_kind: *s.target_kind(),
            })
            .collect();
        sessions.sort_by_key(|s| s.session_id.0);
        Ok(ListWebRbiSessionsResponse::Ok(Json(sessions)))
    }

    #[oai(
        path = "/web-rbi/sessions/:session_id",
        method = "get",
        operation_id = "get_web_rbi_session"
    )]
    async fn api_get_web_rbi_session(
        &self,
        ctx: AuthedSession,
        req: &Request,
        Path(session_id): Path<UserSessionId>,
        manager: Data<&Arc<RbiClientManager>>,
    ) -> poem::Result<GetWebClientSessionResponse> {
        get_web_client_session(&ctx, req, session_id, &manager).await
    }

    #[oai(
        path = "/web-rbi/sessions/:session_id",
        method = "delete",
        operation_id = "delete_web_rbi_session"
    )]
    async fn api_delete_web_rbi_session(
        &self,
        ctx: AuthedSession,
        req: &Request,
        Path(session_id): Path<UserSessionId>,
        manager: Data<&Arc<RbiClientManager>>,
    ) -> poem::Result<DeleteWebClientSessionResponse> {
        let owner = web_client_session_owner(&ctx, session_id).await?;
        proxy_or_serve(&ctx, req, owner, None::<&()>, || async {
            let Some(user) = ctx.auth.as_full_user() else {
                return Ok(DeleteWebClientSessionResponse::NotFound);
            };
            let Some(session) = manager.lookup_user_session(session_id, &user).await else {
                return Ok(DeleteWebClientSessionResponse::NotFound);
            };
            session.mark_user_closed();
            manager.remove_session(session_id).await;
            Ok(DeleteWebClientSessionResponse::Deleted)
        })
        .await
    }
}
