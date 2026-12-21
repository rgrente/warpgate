use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures::{Stream, StreamExt};
use poem::http::{HeaderValue, StatusCode, header};
use poem::session::Session;
use poem::web::Data;
use poem::{Body, Request, Response, handler};
use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::{ApiResponse, Object, OpenApi};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use uuid::Uuid;
use warpgate_admin::api::cluster_proxy::{proxy_or_serve, proxy_or_serve_body};
use warpgate_common::{TargetId, UserSessionId};
use warpgate_common_http::auth::AuthenticatedRequestContext;
use warpgate_common_http::logging::get_client_socket_addr;
use warpgate_db_entities::Target::TargetKind;
use warpgate_rbi::{
    FileTransferBlockReason, FileUploadError, RbiClientManager, rfc6266_content_disposition,
    sanitize_transfer_filename,
};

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
    /// Optional client `window.devicePixelRatio` (clamped server-side to `[1.0, 2.0]`).
    #[oai(default)]
    device_pixel_ratio: Option<f32>,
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

#[derive(Serialize)]
struct FileTransferUploadJson {
    transfer_id: Uuid,
    sha256: String,
    size_bytes: u64,
    detected_mime: String,
    filename: String,
}

#[derive(Serialize)]
struct FileTransferErrorJson {
    reason: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detected_mime: Option<String>,
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body)
}

fn parse_request_id(req: &Request) -> Option<Uuid> {
    let query = req.uri().query().or_else(|| req.original_uri().query())?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == "request_id"
        {
            return Uuid::parse_str(v).ok();
        }
    }
    None
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    let lower = content_type.to_ascii_lowercase();
    if !lower.starts_with("multipart/form-data") {
        return None;
    }
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let val = v.trim().trim_matches('"');
            if !val.is_empty()
                && val.len() <= 128
                && val.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn parse_header_filename(disposition: &str) -> Option<String> {
    for param in disposition.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("filename")
        {
            let unquoted = v.trim().trim_matches('"');
            if !unquoted.is_empty() {
                return Some(sanitize_transfer_filename(unquoted));
            }
        }
    }
    None
}

struct BytesStreamReader<S> {
    stream: S,
    buffered: Vec<u8>,
    offset: usize,
}

impl<S> BytesStreamReader<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            buffered: Vec::new(),
            offset: 0,
        }
    }
}

impl<S, B> AsyncRead for BytesStreamReader<S>
where
    S: Stream<Item = Result<B, io::Error>> + Unpin,
    B: AsRef<[u8]>,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset >= self.buffered.len() {
            self.buffered.clear();
            self.offset = 0;
            match Pin::new(&mut self.stream).poll_next(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    self.buffered.extend_from_slice(chunk.as_ref());
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let Some(avail) = self.buffered.get(self.offset..) else {
            self.buffered.clear();
            self.offset = 0;
            return Poll::Ready(Ok(()));
        };
        let n = avail.len().min(buf.remaining());
        if let Some(chunk) = avail.get(..n) {
            buf.put_slice(chunk);
        }
        self.offset += n;
        if self.offset >= self.buffered.len() {
            self.buffered.clear();
            self.offset = 0;
        }
        Poll::Ready(Ok(()))
    }
}

/// Zero-buffering RFC 7578 streaming reader extracting the first `file` part (or first part with
/// a `filename` parameter) from a `multipart/form-data` body without accumulating the whole file
/// in memory.
struct StreamingMultipartFileReader<S> {
    inner: S,
    delim: Vec<u8>,
    tail: Vec<u8>,
    eof: bool,
}

const MAX_MULTIPART_HEADER_BYTES: usize = 16 * 1024;

async fn open_multipart_file_part<S, B>(
    mut stream: S,
    boundary: &str,
) -> Result<(String, StreamingMultipartFileReader<S>), String>
where
    S: Stream<Item = Result<B, io::Error>> + Unpin,
    B: AsRef<[u8]>,
{
    let start_boundary = format!("--{boundary}");
    let delim = format!("\r\n--{boundary}").into_bytes();
    let mut buf: Vec<u8> = Vec::with_capacity(4096);

    async fn read_more<S, B>(s: &mut S, b: &mut Vec<u8>) -> Result<bool, String>
    where
        S: Stream<Item = Result<B, io::Error>> + Unpin,
        B: AsRef<[u8]>,
    {
        match s.next().await {
            Some(Ok(chunk)) => {
                b.extend_from_slice(chunk.as_ref());
                Ok(true)
            }
            Some(Err(e)) => Err(format!("multipart read error: {e}")),
            None => Ok(false),
        }
    }

    loop {
        if let Some(pos) = buf
            .windows(start_boundary.len())
            .position(|w| w == start_boundary.as_bytes())
        {
            let after_start = pos + start_boundary.len();
            if buf.len() < after_start + 2 {
                if !read_more(&mut stream, &mut buf).await? {
                    return Err("truncated multipart boundary".to_owned());
                }
                continue;
            }
            let Some(line_end) = buf.get(after_start..after_start + 2) else {
                return Err("truncated multipart boundary".to_owned());
            };
            if line_end == b"--" {
                return Err("multipart body contained no file part".to_owned());
            }
            if line_end != b"\r\n" {
                return Err("malformed multipart boundary line ending".to_owned());
            }
            buf.drain(..after_start + 2);
            break;
        }
        if buf.len() > MAX_MULTIPART_HEADER_BYTES {
            return Err("multipart preamble exceeded limit".to_owned());
        }
        if !read_more(&mut stream, &mut buf).await? {
            return Err("multipart boundary not found".to_owned());
        }
    }

    // Parse part headers until `\r\n\r\n`.
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_MULTIPART_HEADER_BYTES {
            return Err("multipart part headers exceeded limit".to_owned());
        }
        if !read_more(&mut stream, &mut buf).await? {
            return Err("truncated multipart part headers".to_owned());
        }
    };

    let header_bytes = buf
        .get(..header_end)
        .ok_or_else(|| "truncated multipart part headers".to_owned())?;
    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| "invalid UTF-8 in multipart headers".to_owned())?;
    let mut filename = None;
    for line in header_text.split("\r\n") {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-disposition")
        {
            filename = parse_header_filename(val);
        }
    }
    let filename = filename.unwrap_or_else(|| "upload.bin".to_owned());
    buf.drain(..header_end + 4);

    Ok((
        filename,
        StreamingMultipartFileReader {
            inner: stream,
            delim,
            tail: buf,
            eof: false,
        },
    ))
}

impl<S, B> AsyncRead for StreamingMultipartFileReader<S>
where
    S: Stream<Item = Result<B, io::Error>> + Unpin,
    B: AsRef<[u8]>,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof {
            return Poll::Ready(Ok(()));
        }

        let delim_len = self.delim.len();
        loop {
            if let Some(pos) = self.tail.windows(delim_len).position(|w| w == self.delim) {
                if pos > 0 {
                    let take = pos.min(buf.remaining());
                    if let Some(chunk) = self.tail.get(..take) {
                        buf.put_slice(chunk);
                    }
                    self.tail.drain(..take);
                    return Poll::Ready(Ok(()));
                }
                self.eof = true;
                self.tail.clear();
                return Poll::Ready(Ok(()));
            }

            // Emit bytes guaranteed NOT to be part of a split boundary delimiter.
            let safe_len = self.tail.len().saturating_sub(delim_len);
            if safe_len > 0 {
                let take = safe_len.min(buf.remaining());
                if let Some(chunk) = self.tail.get(..take) {
                    buf.put_slice(chunk);
                }
                self.tail.drain(..take);
                return Poll::Ready(Ok(()));
            }

            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    self.tail.extend_from_slice(chunk.as_ref());
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated multipart upload body",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

fn map_upload_error(err: FileUploadError) -> Response {
    match err {
        FileUploadError::PolicyDisabled => json_response(
            StatusCode::FORBIDDEN,
            &FileTransferErrorJson {
                reason: FileTransferBlockReason::PolicyDisabled.as_str().to_owned(),
                message: "File uploads are disabled for this target.".to_owned(),
                sha256: None,
                detected_mime: None,
            },
        ),
        FileUploadError::ChooserExpired | FileUploadError::SessionClosed => json_response(
            StatusCode::GONE,
            &FileTransferErrorJson {
                reason: FileTransferBlockReason::SessionRevoked.as_str().to_owned(),
                message: "File chooser request has expired or the session closed.".to_owned(),
                sha256: None,
                detected_mime: None,
            },
        ),
        FileUploadError::InvalidRequest(msg) => json_response(
            StatusCode::BAD_REQUEST,
            &FileTransferErrorJson {
                reason: FileTransferBlockReason::InvalidRequest.as_str().to_owned(),
                message: msg,
                sha256: None,
                detected_mime: None,
            },
        ),
        FileUploadError::GuestUnavailable(msg) => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &FileTransferErrorJson {
                reason: FileTransferBlockReason::GuestTransferFailed
                    .as_str()
                    .to_owned(),
                message: msg,
                sha256: None,
                detected_mime: None,
            },
        ),
        FileUploadError::Rejected(rej) => {
            let status = match rej.reason {
                FileTransferBlockReason::SizeLimitExceeded
                | FileTransferBlockReason::SessionQuotaExceeded
                | FileTransferBlockReason::FileCountExceeded => StatusCode::PAYLOAD_TOO_LARGE,
                FileTransferBlockReason::MimeNotAllowed
                | FileTransferBlockReason::MimeMismatch
                | FileTransferBlockReason::EmptyAllowlist => StatusCode::UNSUPPORTED_MEDIA_TYPE,
                FileTransferBlockReason::IcapUnavailable => StatusCode::SERVICE_UNAVAILABLE,
                FileTransferBlockReason::PolicyDisabled => StatusCode::FORBIDDEN,
                FileTransferBlockReason::SessionRevoked => StatusCode::GONE,
                _ => StatusCode::UNPROCESSABLE_ENTITY,
            };
            json_response(
                status,
                &FileTransferErrorJson {
                    reason: rej.reason.as_str().to_owned(),
                    message: rej.detail,
                    sha256: (!rej.sha256.is_empty()).then_some(rej.sha256),
                    detected_mime: (!rej.detected_mime.is_empty()).then_some(rej.detected_mime),
                },
            )
        }
    }
}

/// `POST /@warpgate/api/web-rbi/sessions/:session_id/transfers/upload?request_id=<uuid>`
///
/// Accepts `application/octet-stream` (with `X-Filename` header) or streaming `multipart/form-data`.
/// Enforces session authentication (including Warpgate's global cross-origin/CSRF and
/// control-plane-host checks in `inject_request_authorization`), session ownership (`404` for
/// cross-user access), and cross-node streaming `proxy_or_serve_body`.
#[handler]
pub async fn api_upload_file_transfer(
    ctx: Data<&AuthenticatedRequestContext>,
    req: &Request,
    body: Body,
    poem::web::Path(session_id): poem::web::Path<UserSessionId>,
    manager: Data<&Arc<RbiClientManager>>,
) -> poem::Result<Response> {
    let owner = web_client_session_owner(&ctx, session_id).await?;
    proxy_or_serve_body(&ctx, req, body, owner, |local_body| async {
        let Some(user) = ctx.auth.as_full_user() else {
            return Ok(Response::builder().status(StatusCode::NOT_FOUND).finish());
        };
        let Some(session) = manager.lookup_user_session(session_id, &user).await else {
            return Ok(Response::builder().status(StatusCode::NOT_FOUND).finish());
        };
        let Some(request_id) = parse_request_id(req) else {
            return Ok(json_response(
                StatusCode::BAD_REQUEST,
                &FileTransferErrorJson {
                    reason: FileTransferBlockReason::InvalidRequest.as_str().to_owned(),
                    message: "Missing or invalid request_id query parameter.".to_owned(),
                    sha256: None,
                    detected_mime: None,
                },
            ));
        };
        let Some(ft_handle) = session.file_transfer_handle().await else {
            return Ok(json_response(
                StatusCode::FORBIDDEN,
                &FileTransferErrorJson {
                    reason: FileTransferBlockReason::PolicyDisabled.as_str().to_owned(),
                    message: "File transfers are not enabled for this session.".to_owned(),
                    sha256: None,
                    detected_mime: None,
                },
            ));
        };

        let content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream");

        let byte_stream = local_body
            .into_bytes_stream()
            .map(|r| r.map_err(io::Error::other));

        let result = if let Some(boundary) = extract_multipart_boundary(content_type) {
            match open_multipart_file_part(byte_stream, &boundary).await {
                Ok((filename, reader)) => {
                    ft_handle.handle_upload(request_id, &filename, reader).await
                }
                Err(msg) => Err(FileUploadError::InvalidRequest(msg)),
            }
        } else {
            let raw_name = req
                .headers()
                .get("x-filename")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("upload.bin");
            let reader = BytesStreamReader::new(byte_stream);
            ft_handle.handle_upload(request_id, raw_name, reader).await
        };

        match result {
            Ok(ok) => Ok(json_response(
                StatusCode::OK,
                &FileTransferUploadJson {
                    transfer_id: ok.transfer_id,
                    sha256: ok.sha256,
                    size_bytes: ok.size_bytes,
                    detected_mime: ok.detected_mime,
                    filename: ok.filename,
                },
            )),
            Err(err) => Ok(map_upload_error(err)),
        }
    })
    .await
}

/// `GET /@warpgate/api/web-rbi/sessions/:session_id/transfers/:transfer_id`
///
/// Serves a verified staged download once exclusively to the owning session user with hardened
/// anti-XSS/sniffing headers (`Content-Disposition: attachment`, `application/octet-stream`,
/// `X-Content-Type-Options: nosniff`, `CSP: default-src 'none'; sandbox`, `Cache-Control: no-store`).
#[handler]
pub async fn api_download_file_transfer(
    ctx: Data<&AuthenticatedRequestContext>,
    req: &Request,
    poem::web::Path((session_id, transfer_id)): poem::web::Path<(UserSessionId, Uuid)>,
    manager: Data<&Arc<RbiClientManager>>,
) -> poem::Result<Response> {
    let owner = web_client_session_owner(&ctx, session_id).await?;
    proxy_or_serve(&ctx, req, owner, None::<&()>, || async {
        let Some(user) = ctx.auth.as_full_user() else {
            return Ok(Response::builder().status(StatusCode::NOT_FOUND).finish());
        };
        let Some(session) = manager.lookup_user_session(session_id, &user).await else {
            return Ok(Response::builder().status(StatusCode::NOT_FOUND).finish());
        };
        let Some(ft_handle) = session.file_transfer_handle().await else {
            return Ok(Response::builder().status(StatusCode::NOT_FOUND).finish());
        };
        let Some(consumed) = ft_handle.take_download(transfer_id).await else {
            return Ok(Response::builder().status(StatusCode::NOT_FOUND).finish());
        };

        let disposition = rfc6266_content_disposition(&consumed.meta.filename);
        let size_bytes = consumed.meta.size_bytes;

        let stream = futures::stream::unfold(consumed, |mut c| async move {
            let mut buf = vec![0u8; 64 * 1024];
            match c.file.read(&mut buf).await {
                Ok(0) => None,
                Ok(n) => {
                    buf.truncate(n);
                    Some((Ok::<_, io::Error>(buf), c))
                }
                Err(err) => Some((Err(err), c)),
            }
        });

        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_LENGTH, size_bytes.to_string())
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; sandbox",
            )
            .header(header::CACHE_CONTROL, "no-store");
        if let Ok(hv) = HeaderValue::from_str(&disposition) {
            builder = builder.header(header::CONTENT_DISPOSITION, hv);
        }
        Ok(builder.body(Body::from_bytes_stream(stream)))
    })
    .await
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
                manager.create_session_with_dpr(
                    ctx.services(),
                    authorization,
                    proof,
                    remote_address,
                    body.width.zip(body.height),
                    body.device_pixel_ratio,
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
            session.clear_file_transfer().await;
            manager.remove_session(session_id).await;
            Ok(DeleteWebClientSessionResponse::Deleted)
        })
        .await
    }
}
