use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, warn};
use warpgate_common::{
    RemoteBrowserClipboardMode, RemoteBrowserSessionLimits, RemoteBrowserTransferPolicy,
};

use crate::audit::emit_transfer_blocked;
use crate::error::RbiError;
use crate::media::{AdaptiveMediaController, ScreencastParams, clamp_viewport};
use crate::policy::SessionMetadata;
use crate::protocol::{KeyEventType, RbiClientMessage, RbiServerMessage, TransferChannel};

/// Maximum single inbound CDP JSON-RPC frame size (16 MiB) to bound memory on screencast frames.
pub const MAX_CDP_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of in-flight CDP command IDs tracked for response/error correlation.
const MAX_PENDING_CDP_COMMANDS: usize = 256;

/// CDP modifier bitmask: Alt = 1, Ctrl = 2, Meta/Command = 4, Shift = 8.
const MODIFIER_ALT: u8 = 1;
const MODIFIER_CTRL: u8 = 2;
const MODIFIER_META: u8 = 4;
const MODIFIER_SHIFT: u8 = 8;

/// Abstract bidirectional transport carrying Chrome DevTools Protocol JSON-RPC messages.
#[async_trait]
pub trait CdpTransport: Send + Sync {
    /// Sends a single serialized JSON-RPC command string.
    async fn send(&self, message: String) -> Result<(), RbiError>;

    /// Receives the next serialized JSON-RPC message string, or `Ok(None)` on clean EOF.
    async fn recv(&self) -> Result<Option<String>, RbiError>;

    /// Closes the transport cleanly.
    async fn close(&self) -> Result<(), RbiError>;
}

/// Chromium `--remote-debugging-pipe` NUL-delimited (`\0`) CDP transport over any async stream
/// (Unix domain socket, vsock bridge, or in-memory duplex stream).
pub struct NulDelimitedCdpTransport<R, W> {
    reader: Mutex<BufReader<R>>,
    writer: Mutex<W>,
    max_frame_bytes: usize,
}

impl<S> NulDelimitedCdpTransport<tokio::io::ReadHalf<S>, tokio::io::WriteHalf<S>>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    pub fn from_stream(stream: S) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self::new(r, w)
    }
}

impl<R, W> NulDelimitedCdpTransport<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader: Mutex::new(BufReader::new(reader)),
            writer: Mutex::new(writer),
            max_frame_bytes: MAX_CDP_FRAME_BYTES,
        }
    }

    #[must_use]
    pub const fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes;
        self
    }
}

#[async_trait]
impl<R, W> CdpTransport for NulDelimitedCdpTransport<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    async fn send(&self, message: String) -> Result<(), RbiError> {
        if message.as_bytes().contains(&0) {
            return Err(RbiError::Cdp(
                "outbound CDP message must not contain NUL bytes".to_owned(),
            ));
        }
        if message.len() > self.max_frame_bytes {
            return Err(RbiError::Cdp(format!(
                "outbound CDP message size {} exceeds limit {}",
                message.len(),
                self.max_frame_bytes
            )));
        }

        let mut writer = self.writer.lock().await;
        writer.write_all(message.as_bytes()).await?;
        writer.write_all(&[0u8]).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn recv(&self) -> Result<Option<String>, RbiError> {
        let mut reader = self.reader.lock().await;
        let mut buf = Vec::new();
        loop {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(RbiError::TransportClosed);
            }

            if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
                if buf.len().saturating_add(nul_pos) > self.max_frame_bytes {
                    return Err(RbiError::Cdp(format!(
                        "inbound CDP frame exceeds maximum {} bytes",
                        self.max_frame_bytes
                    )));
                }
                if let Some(slice) = chunk.get(..nul_pos) {
                    buf.extend_from_slice(slice);
                }
                reader.consume(nul_pos.saturating_add(1));
                let text = String::from_utf8(buf)
                    .map_err(|e| RbiError::Cdp(format!("invalid UTF-8 in CDP frame: {e}")))?;
                return Ok(Some(text));
            }

            let chunk_len = chunk.len();
            if buf.len().saturating_add(chunk_len) > self.max_frame_bytes {
                return Err(RbiError::Cdp(format!(
                    "inbound CDP frame exceeds maximum {} bytes",
                    self.max_frame_bytes
                )));
            }
            buf.extend_from_slice(chunk);
            reader.consume(chunk_len);
        }
    }

    async fn close(&self) -> Result<(), RbiError> {
        let mut writer = self.writer.lock().await;
        let _ = writer.shutdown().await;
        Ok(())
    }
}

/// In-memory channel-backed [`CdpTransport`] for deterministic unit & integration testing.
pub struct ChannelCdpTransport {
    tx: Mutex<Option<mpsc::Sender<String>>>,
    rx: Mutex<mpsc::Receiver<String>>,
}

/// Peer handle returned alongside [`ChannelCdpTransport::pair`] simulating the Chromium CDP pipe.
pub struct ChannelCdpPeer {
    pub inbound_commands: mpsc::Receiver<String>,
    pub outbound_events: mpsc::Sender<String>,
}

impl ChannelCdpTransport {
    /// Creates a connected `(client_transport, mock_chromium_peer)` pair.
    pub fn pair(capacity: usize) -> (Arc<Self>, ChannelCdpPeer) {
        let (cmd_tx, cmd_rx) = mpsc::channel(capacity.max(1));
        let (evt_tx, evt_rx) = mpsc::channel(capacity.max(1));
        let transport = Arc::new(Self {
            tx: Mutex::new(Some(cmd_tx)),
            rx: Mutex::new(evt_rx),
        });
        let peer = ChannelCdpPeer {
            inbound_commands: cmd_rx,
            outbound_events: evt_tx,
        };
        (transport, peer)
    }
}

#[async_trait]
impl CdpTransport for ChannelCdpTransport {
    async fn send(&self, message: String) -> Result<(), RbiError> {
        let sender = self.tx.lock().await.clone();
        let Some(tx) = sender else {
            return Err(RbiError::TransportClosed);
        };
        tx.send(message)
            .await
            .map_err(|_| RbiError::TransportClosed)
    }

    async fn recv(&self) -> Result<Option<String>, RbiError> {
        Ok(self.rx.lock().await.recv().await)
    }

    async fn close(&self) -> Result<(), RbiError> {
        let _ = self.tx.lock().await.take();
        Ok(())
    }
}

/// Outcome of dispatching a validated [`RbiClientMessage`] through [`CdpDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputDispatchOutcome {
    Dispatched,
    Resized { width: u16, height: u16 },
    TransferBlocked(TransferChannel),
    Ignored,
}

/// High-level event produced by [`CdpDriver::next_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CdpDriverEvent {
    Frame(RbiServerMessage),
    TransferBlocked(TransferChannel),
    ChildTargetAttached {
        session_id: String,
        /// `true` when this target was recorded as the primary attached Page target.
        is_primary_page: bool,
    },
}

/// Strictly-typed Chrome DevTools Protocol JSON-RPC driver for an isolated RBI Chromium instance.
///
/// Only exposes an explicit allowlist of CDP operations (policy enforcement, screencast media,
/// viewport sizing, navigation, and input dispatch). Never exposes `Runtime.evaluate` or raw
/// command passthrough from client WebSockets.
pub struct CdpDriver {
    transport: Arc<dyn CdpTransport>,
    next_id: AtomicU64,
    primary_page_session_id: Mutex<Option<String>>,
    page_sessions: Mutex<Vec<String>>,
    pending_commands: Mutex<VecDeque<(u64, &'static str)>>,
}

impl CdpDriver {
    pub fn new(transport: Arc<dyn CdpTransport>) -> Self {
        Self {
            transport,
            next_id: AtomicU64::new(1),
            primary_page_session_id: Mutex::new(None),
            page_sessions: Mutex::new(Vec::new()),
            pending_commands: Mutex::new(VecDeque::with_capacity(32)),
        }
    }

    /// Returns the currently tracked primary Page target `sessionId`, if attached.
    pub async fn primary_page_session_id(&self) -> Option<String> {
        self.primary_page_session_id.lock().await.clone()
    }

    /// Overrides the tracked primary Page target `sessionId` (primarily for tests or pre-attached targets).
    pub async fn set_primary_page_session_id(&self, session_id: Option<String>) {
        *self.primary_page_session_id.lock().await = session_id;
    }

    async fn require_page_session_id(&self, method: &'static str) -> Result<String, RbiError> {
        self.primary_page_session_id().await.ok_or_else(|| {
            RbiError::Cdp(format!(
                "cannot send {method} before a primary Page target session is attached"
            ))
        })
    }

    async fn record_pending_command(&self, id: u64, method: &'static str) {
        let mut pending = self.pending_commands.lock().await;
        if pending.len() >= MAX_PENDING_CDP_COMMANDS {
            pending.pop_front();
        }
        pending.push_back((id, method));
    }

    async fn take_pending_command(&self, id: u64) -> Option<&'static str> {
        let mut pending = self.pending_commands.lock().await;
        let idx = pending.iter().position(|(cmd_id, _)| *cmd_id == id)?;
        pending.remove(idx).map(|(_, method)| method)
    }

    /// Sends a typed CDP command over the underlying transport.
    async fn send_command(
        &self,
        method: &'static str,
        params: Value,
        cdp_session_id: Option<&str>,
    ) -> Result<u64, RbiError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = if let Some(sid) = cdp_session_id {
            json!({
                "id": id,
                "method": method,
                "params": params,
                "sessionId": sid,
            })
        } else {
            json!({
                "id": id,
                "method": method,
                "params": params,
            })
        };
        let encoded = serde_json::to_string(&payload)
            .map_err(|e| RbiError::Cdp(format!("failed to encode CDP command {method}: {e}")))?;
        self.record_pending_command(id, method).await;
        self.transport.send(encoded).await?;
        Ok(id)
    }

    /// Applies initial Browser-scoped transfer-policy and target-attachment hooks immediately upon
    /// CDP attach:
    /// - `Target.setAutoAttach` (`flatten: true`) so existing and future page/child targets attach
    ///   with their own flattened `sessionId`
    /// - `Browser.setDownloadBehavior(deny)` when downloads are disabled
    /// - `Browser.setPermission` for clipboard read/write according to clipboard policy
    ///
    /// If a primary Page target `sessionId` is already attached, also applies page-scoped hooks
    /// (`Page.enable`, `Page.setInterceptFileChooserDialog(true)`) on that page session.
    pub async fn apply_initial_policies(
        &self,
        policy: &RemoteBrowserTransferPolicy,
    ) -> Result<(), RbiError> {
        self.send_command(
            "Target.setAutoAttach",
            json!({
                "autoAttach": true,
                "waitForDebuggerOnStart": false,
                "flatten": true,
            }),
            None,
        )
        .await?;

        if !policy.download {
            self.send_command(
                "Browser.setDownloadBehavior",
                json!({
                    "behavior": "deny",
                    "eventsEnabled": true,
                }),
                None,
            )
            .await?;
        }

        self.apply_clipboard_permissions(policy.clipboard).await?;

        if let Some(page_sid) = self.primary_page_session_id().await {
            self.apply_child_target_policies(&page_sid, policy).await?;
        }

        Ok(())
    }

    /// Requests the current target list (`Target.getTargets`) so any pre-existing unattached
    /// `page` target can be explicitly attached via `Target.attachToTarget`.
    pub async fn request_targets(&self) -> Result<(), RbiError> {
        self.send_command("Target.getTargets", json!({}), None)
            .await?;
        Ok(())
    }

    /// Applies page-scoped transfer hooks on an attached target (`Target.attachedToTarget`).
    pub async fn apply_child_target_policies(
        &self,
        child_session_id: &str,
        policy: &RemoteBrowserTransferPolicy,
    ) -> Result<(), RbiError> {
        self.send_command("Page.enable", json!({}), Some(child_session_id))
            .await?;

        if !policy.upload {
            self.send_command(
                "Page.setInterceptFileChooserDialog",
                json!({ "enabled": true }),
                Some(child_session_id),
            )
            .await?;
        }

        Ok(())
    }

    async fn apply_clipboard_permissions(
        &self,
        mode: RemoteBrowserClipboardMode,
    ) -> Result<(), RbiError> {
        let (read_write_setting, sanitized_write_setting) = match mode {
            RemoteBrowserClipboardMode::Disabled => ("denied", "denied"),
            RemoteBrowserClipboardMode::CopyOnly => ("denied", "granted"),
            RemoteBrowserClipboardMode::PasteOnly => ("denied", "denied"),
            RemoteBrowserClipboardMode::Bidirectional => ("granted", "granted"),
        };

        self.send_command(
            "Browser.setPermission",
            json!({
                "permission": { "name": "clipboard-read-write" },
                "setting": read_write_setting,
            }),
            None,
        )
        .await?;

        self.send_command(
            "Browser.setPermission",
            json!({
                "permission": { "name": "clipboard-sanitized-write" },
                "setting": sanitized_write_setting,
            }),
            None,
        )
        .await?;

        Ok(())
    }

    /// Navigates the active primary Page target to `url`.
    pub async fn navigate(&self, url: &str) -> Result<(), RbiError> {
        let page_sid = self.require_page_session_id("Page.navigate").await?;
        self.send_command("Page.navigate", json!({ "url": url }), Some(&page_sid))
            .await?;
        Ok(())
    }

    /// Sets the primary Page viewport via `Emulation.setDeviceMetricsOverride`.
    pub async fn set_viewport(&self, width: u16, height: u16) -> Result<(), RbiError> {
        let page_sid = self
            .require_page_session_id("Emulation.setDeviceMetricsOverride")
            .await?;
        self.send_command(
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": width,
                "height": height,
                "deviceScaleFactor": 1,
                "mobile": false,
            }),
            Some(&page_sid),
        )
        .await?;
        Ok(())
    }

    /// Starts (or updates) adaptive JPEG/WebP screencast streaming via `Page.startScreencast`.
    pub async fn start_screencast(&self, params: ScreencastParams) -> Result<(), RbiError> {
        let page_sid = self.require_page_session_id("Page.startScreencast").await?;
        self.send_command(
            "Page.startScreencast",
            json!({
                "format": params.format.cdp_format(),
                "quality": params.quality,
                "maxWidth": params.max_width,
                "maxHeight": params.max_height,
                "everyNthFrame": params.every_nth_frame,
            }),
            Some(&page_sid),
        )
        .await?;
        Ok(())
    }

    /// Stops screencast streaming via `Page.stopScreencast` if a primary Page target is attached.
    pub async fn stop_screencast(&self) -> Result<(), RbiError> {
        let Some(page_sid) = self.primary_page_session_id().await else {
            return Ok(());
        };
        self.send_command("Page.stopScreencast", json!({}), Some(&page_sid))
            .await?;
        Ok(())
    }

    /// Acknowledges a `Page.screencastFrame` so Chromium continues producing frames.
    pub async fn ack_screencast_frame(
        &self,
        screencast_session_id: u64,
        cdp_session_id: Option<&str>,
    ) -> Result<(), RbiError> {
        let owned_sid;
        let target_sid = match cdp_session_id {
            Some(sid) => Some(sid),
            None => {
                owned_sid = self.primary_page_session_id().await;
                owned_sid.as_deref()
            }
        };
        let Some(sid) = target_sid else {
            return Ok(());
        };
        self.send_command(
            "Page.screencastFrameAck",
            json!({ "sessionId": screencast_session_id }),
            Some(sid),
        )
        .await?;
        Ok(())
    }

    /// Cancels an in-flight download when `transfer_policy.download == false`.
    pub async fn cancel_download(
        &self,
        guid: &str,
        cdp_session_id: Option<&str>,
    ) -> Result<(), RbiError> {
        self.send_command(
            "Browser.cancelDownload",
            json!({ "guid": guid }),
            cdp_session_id,
        )
        .await?;
        Ok(())
    }

    /// Dispatches a validated [`RbiClientMessage`] to Chromium via CDP, enforcing transfer policy
    /// (print/clipboard shortcuts) and viewport clamping against `session_limits.viewport_max`.
    pub async fn dispatch_input(
        &self,
        msg: &RbiClientMessage,
        policy: &RemoteBrowserTransferPolicy,
        limits: &RemoteBrowserSessionLimits,
        session_meta: &SessionMetadata,
    ) -> Result<InputDispatchOutcome, RbiError> {
        match msg {
            RbiClientMessage::MouseMove { x, y, modifiers } => {
                let Some(page_sid) = self.primary_page_session_id().await else {
                    debug!(
                        session_id = %session_meta.session_id,
                        "Ignoring mouse move before primary Page target is attached"
                    );
                    return Ok(InputDispatchOutcome::Ignored);
                };
                self.send_command(
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": "mouseMoved",
                        "x": x,
                        "y": y,
                        "modifiers": modifiers,
                    }),
                    Some(&page_sid),
                )
                .await?;
                Ok(InputDispatchOutcome::Dispatched)
            }
            RbiClientMessage::MouseButton {
                x,
                y,
                button,
                pressed,
                click_count,
                modifiers,
            } => {
                let Some(page_sid) = self.primary_page_session_id().await else {
                    debug!(
                        session_id = %session_meta.session_id,
                        "Ignoring mouse button event before primary Page target is attached"
                    );
                    return Ok(InputDispatchOutcome::Ignored);
                };
                let event_type = if *pressed {
                    "mousePressed"
                } else {
                    "mouseReleased"
                };
                self.send_command(
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": event_type,
                        "x": x,
                        "y": y,
                        "button": button.cdp_name(),
                        "clickCount": click_count,
                        "modifiers": modifiers,
                    }),
                    Some(&page_sid),
                )
                .await?;
                Ok(InputDispatchOutcome::Dispatched)
            }
            RbiClientMessage::Wheel {
                x,
                y,
                delta_x,
                delta_y,
                modifiers,
            } => {
                let Some(page_sid) = self.primary_page_session_id().await else {
                    debug!(
                        session_id = %session_meta.session_id,
                        "Ignoring wheel event before primary Page target is attached"
                    );
                    return Ok(InputDispatchOutcome::Ignored);
                };
                self.send_command(
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": "mouseWheel",
                        "x": x,
                        "y": y,
                        "deltaX": delta_x,
                        "deltaY": delta_y,
                        "modifiers": modifiers,
                    }),
                    Some(&page_sid),
                )
                .await?;
                Ok(InputDispatchOutcome::Dispatched)
            }
            RbiClientMessage::Key {
                event_type,
                key,
                code,
                text,
                windows_virtual_key_code,
                modifiers,
            } => {
                match blocked_key_shortcut(*event_type, key, *modifiers, policy) {
                    Some(BlockedKeyShortcut::Transfer(channel, reason)) => {
                        emit_transfer_blocked(session_meta, channel, reason);
                        return Ok(InputDispatchOutcome::TransferBlocked(channel));
                    }
                    Some(BlockedKeyShortcut::DevTools(reason)) => {
                        debug!(
                            session_id = %session_meta.session_id,
                            key = %key,
                            modifiers = *modifiers,
                            reason = reason,
                            "Blocked DevTools keyboard shortcut"
                        );
                        return Ok(InputDispatchOutcome::Ignored);
                    }
                    None => {}
                }

                let Some(page_sid) = self.primary_page_session_id().await else {
                    debug!(
                        session_id = %session_meta.session_id,
                        "Ignoring key event before primary Page target is attached"
                    );
                    return Ok(InputDispatchOutcome::Ignored);
                };

                let mut params = json!({
                    "type": event_type.cdp_name(),
                    "key": key,
                    "code": code,
                    "modifiers": modifiers,
                });
                if let Some(obj) = params.as_object_mut() {
                    if let Some(t) = text {
                        obj.insert("text".to_owned(), json!(t));
                    }
                    if let Some(vk) = windows_virtual_key_code {
                        obj.insert("windowsVirtualKeyCode".to_owned(), json!(vk));
                    }
                }
                self.send_command("Input.dispatchKeyEvent", params, Some(&page_sid))
                    .await?;
                Ok(InputDispatchOutcome::Dispatched)
            }
            RbiClientMessage::Resize { width, height } => {
                let (clamped_w, clamped_h) = clamp_viewport(*width, *height, limits);
                if self.primary_page_session_id().await.is_some() {
                    self.set_viewport(clamped_w, clamped_h).await?;
                }
                Ok(InputDispatchOutcome::Resized {
                    width: clamped_w,
                    height: clamped_h,
                })
            }
            RbiClientMessage::ClipboardPaste { text } => {
                if !matches!(
                    policy.clipboard,
                    RemoteBrowserClipboardMode::PasteOnly
                        | RemoteBrowserClipboardMode::Bidirectional
                ) {
                    emit_transfer_blocked(
                        session_meta,
                        TransferChannel::Clipboard,
                        "clipboard_paste_denied",
                    );
                    return Ok(InputDispatchOutcome::TransferBlocked(
                        TransferChannel::Clipboard,
                    ));
                }
                let Some(page_sid) = self.primary_page_session_id().await else {
                    return Ok(InputDispatchOutcome::Ignored);
                };
                const MAX_PASTE_BYTES: usize = 64 * 1024;
                let bounded = if text.len() > MAX_PASTE_BYTES {
                    let mut end = MAX_PASTE_BYTES;
                    while !text.is_char_boundary(end) {
                        end = end.saturating_sub(1);
                    }
                    &text[..end]
                } else {
                    text.as_str()
                };
                self.send_command(
                    "Input.insertText",
                    json!({ "text": bounded }),
                    Some(&page_sid),
                )
                .await?;
                Ok(InputDispatchOutcome::Dispatched)
            }
            RbiClientMessage::Ping { .. } => Ok(InputDispatchOutcome::Ignored),
        }
    }

    /// Reads and processes inbound CDP JSON-RPC messages until a high-level [`CdpDriverEvent`]
    /// is produced or the CDP transport closes cleanly (`Ok(None)`).
    pub async fn next_event(
        &self,
        policy: &RemoteBrowserTransferPolicy,
        session_meta: &SessionMetadata,
        media: &mut AdaptiveMediaController,
    ) -> Result<Option<CdpDriverEvent>, RbiError> {
        loop {
            let Some(raw) = self.transport.recv().await? else {
                return Ok(None);
            };
            let parsed: Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(err) => {
                    warn!(session_id = %session_meta.session_id, error = %err, "Ignoring malformed CDP frame");
                    continue;
                }
            };

            let Some(method) = parsed.get("method").and_then(Value::as_str) else {
                let cmd_id = parsed.get("id").and_then(Value::as_u64);
                let cmd_method = match cmd_id {
                    Some(id) => self.take_pending_command(id).await,
                    None => None,
                };
                if let Some(err) = parsed.get("error") {
                    let error_code = err.get("code").and_then(Value::as_i64);
                    let error_message = err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown CDP error");
                    warn!(
                        session_id = %session_meta.session_id,
                        command_id = ?cmd_id,
                        method = cmd_method.unwrap_or("<unknown>"),
                        cdp_error_code = ?error_code,
                        cdp_error_message = error_message,
                        "CDP command returned error response"
                    );
                }
                if cmd_method.as_deref() == Some("Target.getTargets")
                    && let Some(infos) = parsed
                        .get("result")
                        .and_then(|r| r.get("targetInfos"))
                        .and_then(Value::as_array)
                {
                    for info in infos {
                        let is_page = info.get("type").and_then(Value::as_str) == Some("page");
                        let attached = info
                            .get("attached")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        if is_page
                            && !attached
                            && let Some(target_id) = info.get("targetId").and_then(Value::as_str)
                            && let Err(err) = self
                                .send_command(
                                    "Target.attachToTarget",
                                    json!({
                                        "targetId": target_id,
                                        "flatten": true,
                                    }),
                                    None,
                                )
                                .await
                        {
                            warn!(
                                session_id = %session_meta.session_id,
                                target_id = %target_id,
                                error = %err,
                                "Failed to send CDP Target.attachToTarget"
                            );
                        }
                    }
                }
                continue;
            };

            let cdp_session_id = parsed.get("sessionId").and_then(Value::as_str);
            let params = parsed.get("params");
            tracing::debug!(method = %method, cdp_session_id = ?cdp_session_id, "CDP inbound event");

            match method {
                "Page.screencastFrame" => {
                    let Some(params) = params else {
                        continue;
                    };
                    let Some(data) = params.get("data").and_then(Value::as_str) else {
                        continue;
                    };
                    if let Some(sc_sid) = params.get("sessionId").and_then(Value::as_u64) {
                        self.ack_screencast_frame(sc_sid, cdp_session_id).await?;
                    }
                    let metadata = params.get("metadata");
                    let width = metadata
                        .and_then(|m| m.get("deviceWidth"))
                        .and_then(Value::as_u64)
                        .and_then(|v| u16::try_from(v).ok())
                        .unwrap_or_else(|| media.current_params().max_width);
                    let height = metadata
                        .and_then(|m| m.get("deviceHeight"))
                        .and_then(Value::as_u64)
                        .and_then(|v| u16::try_from(v).ok())
                        .unwrap_or_else(|| media.current_params().max_height);

                    let seq = media.next_seq();
                    return Ok(Some(CdpDriverEvent::Frame(
                        RbiServerMessage::frame_with_format(
                            data.to_owned(),
                            width,
                            height,
                            seq,
                            media.format(),
                        ),
                    )));
                }
                "Page.fileChooserOpened" => {
                    if !policy.upload {
                        emit_transfer_blocked(
                            session_meta,
                            TransferChannel::Upload,
                            "file_chooser_intercepted",
                        );
                        return Ok(Some(CdpDriverEvent::TransferBlocked(
                            TransferChannel::Upload,
                        )));
                    }
                }
                "Browser.downloadWillBegin" => {
                    if !policy.download {
                        if let Some(guid) = params
                            .and_then(|p| p.get("guid"))
                            .and_then(Value::as_str)
                        {
                            let _ = self.cancel_download(guid, cdp_session_id).await;
                        }
                        emit_transfer_blocked(
                            session_meta,
                            TransferChannel::Download,
                            "download_denied",
                        );
                        return Ok(Some(CdpDriverEvent::TransferBlocked(
                            TransferChannel::Download,
                        )));
                    }
                }
                "Target.attachedToTarget" => {
                    if let Some(child_sid) = params
                        .and_then(|p| p.get("sessionId"))
                        .and_then(Value::as_str)
                    {
                        let target_type = params
                            .and_then(|p| p.get("targetInfo"))
                            .and_then(|info| info.get("type"))
                            .and_then(Value::as_str);
                        let is_page_target = target_type.is_none_or(|t| t == "page");
                        let is_frame_target =
                            matches!(target_type, None | Some("page" | "iframe"));
                        let mut is_primary_page = false;
                        if is_page_target {
                            {
                                let mut pages = self.page_sessions.lock().await;
                                if !pages.iter().any(|id| id == child_sid) {
                                    pages.push(child_sid.to_owned());
                                }
                            }
                            let mut guard = self.primary_page_session_id.lock().await;
                            if guard.is_none() {
                                *guard = Some(child_sid.to_owned());
                                is_primary_page = true;
                            }
                        }
                        if is_frame_target {
                            self.apply_child_target_policies(child_sid, policy).await?;
                        }

                        return Ok(Some(CdpDriverEvent::ChildTargetAttached {
                            session_id: child_sid.to_owned(),
                            is_primary_page,
                        }));
                    }
                }
                "Target.detachedFromTarget" => {
                    if let Some(detached_sid) = params
                        .and_then(|p| p.get("sessionId"))
                        .and_then(Value::as_str)
                    {
                        let fallback_page = {
                            let mut pages = self.page_sessions.lock().await;
                            pages.retain(|id| id != detached_sid);
                            pages.first().cloned()
                        };
                        let mut guard = self.primary_page_session_id.lock().await;
                        if guard.as_deref() == Some(detached_sid) {
                            *guard = fallback_page;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Closes the underlying CDP transport.
    pub async fn close(&self) -> Result<(), RbiError> {
        self.transport.close().await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockedKeyShortcut {
    Transfer(TransferChannel, &'static str),
    DevTools(&'static str),
}

/// Checks whether a keyboard event invokes a blocked DevTools or transfer shortcut
/// (DevTools / print / clipboard).
fn blocked_key_shortcut(
    event_type: KeyEventType,
    key: &str,
    modifiers: u8,
    policy: &RemoteBrowserTransferPolicy,
) -> Option<BlockedKeyShortcut> {
    if !matches!(event_type, KeyEventType::KeyDown | KeyEventType::RawKeyDown) {
        return None;
    }

    let has_alt = (modifiers & MODIFIER_ALT) != 0;
    let has_ctrl = (modifiers & MODIFIER_CTRL) != 0;
    let has_meta = (modifiers & MODIFIER_META) != 0;
    let has_shift = (modifiers & MODIFIER_SHIFT) != 0;
    let has_primary_modifier = has_ctrl || has_meta;

    // Unconditionally block DevTools shortcuts (F12, Ctrl/Meta+Shift+I/J/C, Meta+Alt+I/J/C).
    // Checked before clipboard shortcuts so Ctrl/Meta+Shift+C (Inspect Element) is blocked
    // even when clipboard copy is allowed.
    let is_devtools_letter = key.eq_ignore_ascii_case("i")
        || key.eq_ignore_ascii_case("j")
        || key.eq_ignore_ascii_case("c");
    if key.eq_ignore_ascii_case("f12")
        || (has_primary_modifier && has_shift && is_devtools_letter)
        || (has_meta && has_alt && is_devtools_letter)
    {
        return Some(BlockedKeyShortcut::DevTools("devtools_shortcut_blocked"));
    }

    // Legacy X11 / Windows clipboard shortcuts: Ctrl+Insert (copy), Shift+Insert (paste).
    if key.eq_ignore_ascii_case("insert") {
        if has_ctrl
            && matches!(
                policy.clipboard,
                RemoteBrowserClipboardMode::Disabled | RemoteBrowserClipboardMode::PasteOnly
            )
        {
            return Some(BlockedKeyShortcut::Transfer(
                TransferChannel::Clipboard,
                "clipboard_copy_blocked",
            ));
        }
        if has_shift
            && matches!(
                policy.clipboard,
                RemoteBrowserClipboardMode::Disabled | RemoteBrowserClipboardMode::CopyOnly
            )
        {
            return Some(BlockedKeyShortcut::Transfer(
                TransferChannel::Clipboard,
                "clipboard_paste_blocked",
            ));
        }
    }

    if !has_primary_modifier {
        return None;
    }

    if key.eq_ignore_ascii_case("p") && !policy.print {
        return Some(BlockedKeyShortcut::Transfer(
            TransferChannel::Print,
            "print_shortcut_blocked",
        ));
    }

    if (key.eq_ignore_ascii_case("c") || key.eq_ignore_ascii_case("x"))
        && matches!(
            policy.clipboard,
            RemoteBrowserClipboardMode::Disabled | RemoteBrowserClipboardMode::PasteOnly
        )
    {
        return Some(BlockedKeyShortcut::Transfer(
            TransferChannel::Clipboard,
            "clipboard_copy_blocked",
        ));
    }

    if key.eq_ignore_ascii_case("v")
        && matches!(
            policy.clipboard,
            RemoteBrowserClipboardMode::Disabled | RemoteBrowserClipboardMode::CopyOnly
        )
    {
        return Some(BlockedKeyShortcut::Transfer(
            TransferChannel::Clipboard,
            "clipboard_paste_blocked",
        ));
    }

    None
}
