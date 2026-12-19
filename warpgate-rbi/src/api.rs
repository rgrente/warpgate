use std::sync::Arc;

use poem::http::StatusCode;
use poem::web::websocket::{Message, WebSocket};
use poem::web::{Data, Path};
use poem::{IntoResponse, handler};
use tracing::debug;
use warpgate_common::UserSessionId;
use warpgate_common_http::SessionKeepalive;
use warpgate_common_http::auth::AuthenticatedRequestContext;
use warpgate_web_clients_common::{ClientManager, run_stream_loop};

use crate::manager::RbiClientManager;
use crate::protocol::{RbiClientMessage, RbiServerMessage};

/// Encodes an outbound [`RbiServerMessage`] into a WebSocket frame.
///
/// Valid `Frame` (WRBI v1) and `H264Frame` (WRBI v2) messages are encoded as compact binary
/// frames; non-frame messages and v1 frames whose base64 payload fails to decode fall back to
/// JSON `Message::Text`.
pub fn encode_server_ws_message(msg: &RbiServerMessage) -> Message {
    if let Some(bytes) = msg.to_binary_frame() {
        Message::Binary(bytes)
    } else {
        Message::Text(msg.to_json_string())
    }
}

/// WebSocket upgrade handler for `/api/web-rbi/sessions/:session_id/stream`.
///
/// Enforces full-user authentication and `user_id` session ownership via [`RbiClientManager`],
/// cancels the disconnect grace timer on attach, replays the current session phase, and pumps
/// bounded `RbiServerMessage` / validated `RbiClientMessage` traffic using `run_stream_loop`.
#[handler]
pub async fn ws_handler(
    Path(session_id): Path<UserSessionId>,
    ctx: Data<&AuthenticatedRequestContext>,
    manager: Data<&Arc<RbiClientManager>>,
    session_keepalive: Option<Data<&SessionKeepalive>>,
    ws: WebSocket,
) -> poem::Result<impl IntoResponse> {
    let session = match ctx.auth.as_full_user() {
        Some(user) => manager.lookup_user_session(session_id, &user).await,
        None => None,
    };
    let Some(session) = session else {
        return Err(poem::Error::from_string(
            "Session not found",
            StatusCode::NOT_FOUND,
        ));
    };

    session.cancel_disconnect_timer().await;

    let registry = ClientManager::clone(&manager);
    let session_keepalive = session_keepalive.map(|x| x.guard());

    Ok(ws.on_upgrade(move |socket| async move {
        session.replay_phase().await;
        session.replay_navigation_state().await;
        session.replay_transfer_capabilities().await;

        let input_session = Arc::clone(&session);

        run_stream_loop(
            &session,
            registry,
            socket,
            encode_server_ws_message,
            move |text| {
                let session = Arc::clone(&input_session);
                async move {
                    match RbiClientMessage::parse(&text) {
                        Ok(client_msg) => {
                            session.send_input(client_msg);
                        }
                        Err(err) => {
                            debug!(
                                session = %session.id(),
                                error = %err,
                                "Rejected invalid or disallowed RBI client WS message"
                            );
                        }
                    }
                }
            },
        )
        .await;

        drop(session_keepalive);
    }))
}
