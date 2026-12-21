use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, mpsc, oneshot};
use tracing::{debug, warn};
use warpgate_common::{
    RemoteBrowserClipboardMode, RemoteBrowserSessionLimits, RemoteBrowserTransferPolicy,
};

use crate::audit::emit_transfer_blocked;
use crate::error::RbiError;
use crate::media::{AdaptiveMediaController, EffectiveViewport, ScreencastParams, clamp_viewport};
use crate::policy::SessionMetadata;
use crate::protocol::{
    FrameFormat, KeyEventType, RbiClientMessage, RbiServerMessage, TransferChannel,
};

/// Maximum single inbound CDP JSON-RPC frame size (16 MiB) to bound memory on screencast frames.
pub const MAX_CDP_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of in-flight CDP command IDs tracked for response/error correlation.
const MAX_PENDING_CDP_COMMANDS: usize = 256;

/// CDP modifier bitmask: Alt = 1, Ctrl = 2, Meta/Command = 4, Shift = 8.
const MODIFIER_ALT: u8 = 1;
const MODIFIER_CTRL: u8 = 2;
const MODIFIER_META: u8 = 4;
const MODIFIER_SHIFT: u8 = 8;

/// CDP `Runtime.addBinding` name used to report computed CSS cursor changes from the guest page.
pub const CURSOR_BINDING_NAME: &str = "__warpgateCursor";

/// Isolated CDP execution world name for [`CURSOR_BINDING_NAME`] and the cursor observer script
/// so untrusted page JavaScript in the main world cannot see or invoke the binding.
pub const CURSOR_EXECUTION_WORLD_NAME: &str = "warpgate_rbi_cursor";

/// Small passive mousemove/mouseover/scroll script injected via `Page.addScriptToEvaluateOnNewDocument`
/// to report computed CSS cursor changes (coalesced via `requestAnimationFrame` and only on change)
/// via `window.__warpgateCursor(cursor)`.
const CURSOR_OBSERVER_SCRIPT: &str = r#"(() => {
  const key = Symbol.for('__warpgateCursorObserver');
  if (window[key]) return;
  window[key] = true;
  const POINTER_SELECTOR = 'a[href], area[href], button, [role="button"], [role="link"], [role="menuitem"], [role="tab"], [role="option"], summary, select, label[for], input[type="button"], input[type="submit"], input[type="reset"], input[type="checkbox"], input[type="radio"], input[type="file"]';
  let last = '';
  let lastX = -1;
  let lastY = -1;
  let pendingTarget = null;
  let needsPointHit = false;
  let rafScheduled = false;
  const inspect = (target) => {
    const fn = window.__warpgateCursor;
    if (typeof fn !== 'function') return;
    let el = target;
    if (el && el.nodeType !== 1) el = el.parentElement;
    let cur = 'default';
    if (el && typeof window.getComputedStyle === 'function') {
      try {
        const raw = window.getComputedStyle(el).cursor || 'default';
        const part = raw.includes(',') ? raw.split(',').pop().trim() : raw.trim();
        if (part === 'auto') {
          const tag = el.tagName;
          if (
            el.isContentEditable ||
            tag === 'TEXTAREA' ||
            (tag === 'INPUT' && !/^(button|submit|reset|checkbox|radio|range|color|image|file)$/i.test(el.type || ''))
          ) {
            cur = 'text';
          } else if (typeof el.closest === 'function' && el.closest(POINTER_SELECTOR)) {
            cur = 'pointer';
          } else {
            cur = 'default';
          }
        } else {
          cur = part || 'default';
        }
      } catch (_) {
        cur = 'default';
      }
    }
    if (cur !== last) {
      last = cur;
      try { fn(cur); } catch (_) {}
    }
  };
  const flush = () => {
    rafScheduled = false;
    if (needsPointHit) {
      needsPointHit = false;
      pendingTarget = null;
      if (lastX < 0 || lastY < 0 || typeof document.elementFromPoint !== 'function') return;
      try {
        let hit = document.elementFromPoint(lastX, lastY);
        while (hit && hit.shadowRoot && typeof hit.shadowRoot.elementFromPoint === 'function') {
          const inner = hit.shadowRoot.elementFromPoint(lastX, lastY);
          if (!inner || inner === hit) break;
          hit = inner;
        }
        inspect(hit);
      } catch (_) {}
      return;
    }
    if (pendingTarget) {
      const target = pendingTarget;
      pendingTarget = null;
      inspect(target);
    }
  };
  const schedule = () => {
    if (rafScheduled) return;
    rafScheduled = true;
    if (typeof window.requestAnimationFrame === 'function') {
      window.requestAnimationFrame(flush);
    } else {
      setTimeout(flush, 16);
    }
  };
  const report = (e) => {
    if (typeof e.clientX === 'number' && typeof e.clientY === 'number') {
      lastX = e.clientX;
      lastY = e.clientY;
    }
    pendingTarget = (typeof e.composedPath === 'function' && e.composedPath()[0]) || e.target;
    needsPointHit = false;
    schedule();
  };
  const onScroll = () => {
    if (lastX < 0 || lastY < 0) return;
    needsPointHit = true;
    schedule();
  };
  window.addEventListener('mousemove', report, { passive: true, capture: true });
  window.addEventListener('mouseover', report, { passive: true, capture: true });
  window.addEventListener('scroll', onScroll, { passive: true, capture: true });
})();"#;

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

/// Bounded channel depth for the dedicated NUL-delimited CDP writer task.
const NUL_WRITER_CHANNEL_CAPACITY: usize = 64;

enum NulWriterCommand {
    Frame {
        bytes: Vec<u8>,
        reply: oneshot::Sender<Result<(), RbiError>>,
    },
    Close {
        reply: oneshot::Sender<Result<(), RbiError>>,
    },
}

enum NulWriterState<W> {
    Idle(Option<W>),
    Spawned(mpsc::Sender<NulWriterCommand>),
    Closed,
}

async fn run_nul_writer_task<W>(mut writer: W, mut rx: mpsc::Receiver<NulWriterCommand>)
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    while let Some(cmd) = rx.recv().await {
        match cmd {
            NulWriterCommand::Frame { bytes, reply } => {
                let res = async {
                    writer.write_all(&bytes).await?;
                    writer.flush().await?;
                    Ok::<(), RbiError>(())
                }
                .await;
                let failed = res.is_err();
                let _ = reply.send(res);
                if failed {
                    // Underlying writer errored (possibly mid-write); exit so no subsequent
                    // frame can be concatenated onto a partial write.
                    break;
                }
            }
            NulWriterCommand::Close { reply } => {
                let _ = writer.shutdown().await;
                let _ = reply.send(Ok(()));
                break;
            }
        }
    }
}

/// Chromium `--remote-debugging-pipe` NUL-delimited (`\0`) CDP transport over any async stream
/// (Unix domain socket, vsock bridge, or in-memory duplex stream).
///
/// Both [`CdpTransport::recv`] and [`CdpTransport::send`] are cancel-safe:
/// - `recv` buffers partial inbound bytes inside `self.reader`, so cancelling mid-frame never drops
///   bytes already read from the stream.
/// - `send` dispatches complete NUL-terminated frames to a dedicated writer task over a bounded
///   `mpsc` channel so cancelling a `send` future can never split `message` and its trailing `\0`
///   byte on the wire.
pub struct NulDelimitedCdpTransport<R, W> {
    reader: Mutex<(BufReader<R>, Vec<u8>)>,
    writer: Mutex<NulWriterState<W>>,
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
    W: AsyncWrite + Unpin + Send + 'static,
{
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader: Mutex::new((BufReader::new(reader), Vec::new())),
            writer: Mutex::new(NulWriterState::Idle(Some(writer))),
            max_frame_bytes: MAX_CDP_FRAME_BYTES,
        }
    }

    #[must_use]
    pub const fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes;
        self
    }

    async fn writer_sender(&self) -> Result<mpsc::Sender<NulWriterCommand>, RbiError> {
        let mut guard = self.writer.lock().await;
        match &mut *guard {
            NulWriterState::Spawned(tx) => Ok(tx.clone()),
            NulWriterState::Idle(slot) => {
                let Some(writer) = slot.take() else {
                    *guard = NulWriterState::Closed;
                    return Err(RbiError::TransportClosed);
                };
                let (tx, rx) = mpsc::channel(NUL_WRITER_CHANNEL_CAPACITY);
                tokio::spawn(run_nul_writer_task(writer, rx));
                *guard = NulWriterState::Spawned(tx.clone());
                Ok(tx)
            }
            NulWriterState::Closed => Err(RbiError::TransportClosed),
        }
    }
}

#[async_trait]
impl<R, W> CdpTransport for NulDelimitedCdpTransport<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send + 'static,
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

        let mut bytes = message.into_bytes();
        bytes.push(0u8);

        let tx = self.writer_sender().await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(NulWriterCommand::Frame {
            bytes,
            reply: reply_tx,
        })
        .await
        .map_err(|_| RbiError::TransportClosed)?;
        reply_rx.await.map_err(|_| RbiError::TransportClosed)?
    }

    async fn recv(&self) -> Result<Option<String>, RbiError> {
        let mut guard = self.reader.lock().await;
        let (reader, pending) = &mut *guard;
        loop {
            let chunk = reader.fill_buf().await?;
            if chunk.is_empty() {
                if pending.is_empty() {
                    return Ok(None);
                }
                pending.clear();
                return Err(RbiError::TransportClosed);
            }

            if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
                if pending.len().saturating_add(nul_pos) > self.max_frame_bytes {
                    pending.clear();
                    reader.consume(nul_pos.saturating_add(1));
                    return Err(RbiError::Cdp(format!(
                        "inbound CDP frame exceeds maximum {} bytes",
                        self.max_frame_bytes
                    )));
                }
                if let Some(slice) = chunk.get(..nul_pos) {
                    pending.extend_from_slice(slice);
                }
                reader.consume(nul_pos.saturating_add(1));
                let frame = std::mem::take(pending);
                let text = String::from_utf8(frame)
                    .map_err(|e| RbiError::Cdp(format!("invalid UTF-8 in CDP frame: {e}")))?;
                return Ok(Some(text));
            }

            let chunk_len = chunk.len();
            if pending.len().saturating_add(chunk_len) > self.max_frame_bytes {
                pending.clear();
                reader.consume(chunk_len);
                return Err(RbiError::Cdp(format!(
                    "inbound CDP frame exceeds maximum {} bytes",
                    self.max_frame_bytes
                )));
            }
            pending.extend_from_slice(chunk);
            reader.consume(chunk_len);
        }
    }

    async fn close(&self) -> Result<(), RbiError> {
        let prev = {
            let mut guard = self.writer.lock().await;
            std::mem::replace(&mut *guard, NulWriterState::Closed)
        };
        match prev {
            NulWriterState::Idle(Some(mut writer)) => {
                let _ = writer.shutdown().await;
            }
            NulWriterState::Spawned(tx) => {
                let (reply_tx, reply_rx) = oneshot::channel();
                if tx
                    .send(NulWriterCommand::Close { reply: reply_tx })
                    .await
                    .is_ok()
                {
                    let _ = reply_rx.await;
                }
            }
            NulWriterState::Idle(None) | NulWriterState::Closed => {}
        }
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
#[derive(Debug, Clone, PartialEq)]
pub enum CdpDriverEvent {
    Frame(RbiServerMessage),
    TransferBlocked(TransferChannel),
    NavigationState {
        url: String,
        can_go_back: bool,
        can_go_forward: bool,
    },
    CursorChanged {
        cursor: String,
    },
    ChildTargetAttached {
        session_id: String,
        /// `true` when this target was recorded as the primary attached Page target.
        is_primary_page: bool,
    },
    FileChooserOpened {
        cdp_session_id: Option<String>,
        backend_node_id: Option<i64>,
        multiple: bool,
    },
    DownloadWillBegin {
        guid: String,
        suggested_filename: String,
    },
    DownloadProgress {
        guid: String,
        state: String,
        total_bytes: u64,
        received_bytes: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistoryNavigationAction {
    SyncOnly,
    GoBack,
    GoForward,
}

#[derive(Debug, Clone, Copy)]
struct PendingCdpCommand {
    id: u64,
    method: &'static str,
    history_action: Option<HistoryNavigationAction>,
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
    primary_frame_id: Mutex<Option<String>>,
    effective_dpr_bits: AtomicU64,
    nav_state_flags: Mutex<(bool, bool)>,
    last_navigation_state: Mutex<Option<(String, bool, bool)>>,
    last_cursor: Mutex<Option<&'static str>>,
    page_sessions: Mutex<Vec<String>>,
    pending_commands: Mutex<VecDeque<PendingCdpCommand>>,
}

impl CdpDriver {
    pub fn new(transport: Arc<dyn CdpTransport>) -> Self {
        Self {
            transport,
            next_id: AtomicU64::new(1),
            primary_page_session_id: Mutex::new(None),
            primary_frame_id: Mutex::new(None),
            effective_dpr_bits: AtomicU64::new(1.0_f64.to_bits()),
            nav_state_flags: Mutex::new((false, false)),
            last_navigation_state: Mutex::new(None),
            last_cursor: Mutex::new(None),
            page_sessions: Mutex::new(Vec::new()),
            pending_commands: Mutex::new(VecDeque::with_capacity(32)),
        }
    }

    async fn emit_navigation_state_if_changed(
        &self,
        url: String,
        can_go_back: bool,
        can_go_forward: bool,
    ) -> Option<CdpDriverEvent> {
        let mut last = self.last_navigation_state.lock().await;
        if let Some((prev_url, prev_back, prev_forward)) = last.as_ref()
            && prev_url == &url
            && *prev_back == can_go_back
            && *prev_forward == can_go_forward
        {
            return None;
        }
        *last = Some((url.clone(), can_go_back, can_go_forward));
        Some(CdpDriverEvent::NavigationState {
            url,
            can_go_back,
            can_go_forward,
        })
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

    async fn record_pending_command(
        &self,
        id: u64,
        method: &'static str,
        history_action: Option<HistoryNavigationAction>,
    ) {
        let mut pending = self.pending_commands.lock().await;
        if pending.len() >= MAX_PENDING_CDP_COMMANDS {
            pending.pop_front();
        }
        pending.push_back(PendingCdpCommand {
            id,
            method,
            history_action,
        });
    }

    async fn take_pending_command(&self, id: u64) -> Option<PendingCdpCommand> {
        let mut pending = self.pending_commands.lock().await;
        let idx = pending.iter().position(|cmd| cmd.id == id)?;
        pending.remove(idx)
    }

    /// Sends a typed CDP command over the underlying transport.
    async fn send_command(
        &self,
        method: &'static str,
        params: Value,
        cdp_session_id: Option<&str>,
    ) -> Result<u64, RbiError> {
        self.send_command_with_history_action(method, params, cdp_session_id, None)
            .await
    }

    async fn send_command_with_history_action(
        &self,
        method: &'static str,
        params: Value,
        cdp_session_id: Option<&str>,
        history_action: Option<HistoryNavigationAction>,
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
        self.record_pending_command(id, method, history_action)
            .await;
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

        if policy.download {
            self.send_command(
                "Browser.setDownloadBehavior",
                json!({
                    "behavior": "allowAndName",
                    "downloadPath": format!(
                        "{}/{}",
                        warpgate_rbi_broker::DEFAULT_GUEST_SAS_DIR,
                        warpgate_rbi_broker::GUEST_SAS_OUT_SUBDIR
                    ),
                    "eventsEnabled": true,
                }),
                None,
            )
            .await?;
        } else {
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

    /// Applies page-scoped transfer and UX hooks on an attached target (`Target.attachedToTarget`).
    pub async fn apply_child_target_policies(
        &self,
        child_session_id: &str,
        policy: &RemoteBrowserTransferPolicy,
    ) -> Result<(), RbiError> {
        self.send_command("Page.enable", json!({}), Some(child_session_id))
            .await?;

        self.send_command(
            "Page.setInterceptFileChooserDialog",
            json!({ "enabled": true }),
            Some(child_session_id),
        )
        .await?;

        if policy.upload {
            self.send_command("DOM.enable", json!({}), Some(child_session_id))
                .await?;
        }

        self.send_command("Runtime.enable", json!({}), Some(child_session_id))
            .await?;

        self.send_command(
            "Runtime.addBinding",
            json!({
                "name": CURSOR_BINDING_NAME,
                "executionContextName": CURSOR_EXECUTION_WORLD_NAME,
            }),
            Some(child_session_id),
        )
        .await?;

        self.send_command(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({
                "source": CURSOR_OBSERVER_SCRIPT,
                "worldName": CURSOR_EXECUTION_WORLD_NAME,
            }),
            Some(child_session_id),
        )
        .await?;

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

    /// Requests navigation history to step backward one entry via `Page.navigateToHistoryEntry`.
    pub async fn go_back(&self) -> Result<(), RbiError> {
        let page_sid = self
            .require_page_session_id("Page.getNavigationHistory")
            .await?;
        self.send_command_with_history_action(
            "Page.getNavigationHistory",
            json!({}),
            Some(&page_sid),
            Some(HistoryNavigationAction::GoBack),
        )
        .await?;
        Ok(())
    }

    /// Requests navigation history to step forward one entry via `Page.navigateToHistoryEntry`.
    pub async fn go_forward(&self) -> Result<(), RbiError> {
        let page_sid = self
            .require_page_session_id("Page.getNavigationHistory")
            .await?;
        self.send_command_with_history_action(
            "Page.getNavigationHistory",
            json!({}),
            Some(&page_sid),
            Some(HistoryNavigationAction::GoForward),
        )
        .await?;
        Ok(())
    }

    /// Reloads the active primary Page target via `Page.reload`.
    pub async fn reload(&self) -> Result<(), RbiError> {
        let page_sid = self.require_page_session_id("Page.reload").await?;
        self.send_command("Page.reload", json!({}), Some(&page_sid))
            .await?;
        Ok(())
    }

    /// Requests navigation history on `page_sid` to refresh `can_go_back` / `can_go_forward`.
    pub async fn request_navigation_history(&self) -> Result<(), RbiError> {
        let page_sid = self
            .require_page_session_id("Page.getNavigationHistory")
            .await?;
        self.send_command_with_history_action(
            "Page.getNavigationHistory",
            json!({}),
            Some(&page_sid),
            Some(HistoryNavigationAction::SyncOnly),
        )
        .await?;
        Ok(())
    }

    /// Sets the primary Page viewport via `Emulation.setDeviceMetricsOverride` without altering
    /// `--kiosk` X11 window state (`0 px` browser chrome preserved).
    pub async fn set_viewport(&self, width: u16, height: u16) -> Result<(), RbiError> {
        self.set_effective_viewport(EffectiveViewport {
            css_width: width,
            css_height: height,
            stream_width: width,
            stream_height: height,
            effective_dpr: 1.0,
        })
        .await
    }

    /// Applies an [`EffectiveViewport`] (logical CSS layout viewport + uniform HiDPI
    /// `deviceScaleFactor`/`scale`) via `Emulation.setDeviceMetricsOverride`, preserving the
    /// chromeless X11 `--kiosk` window (zero `Browser.setWindowBounds` calls) and keeping
    /// `dontSetVisibleSize: true` so X11 Aura never clips `(stream_width, stream_height)` down to
    /// `(css_width, css_height)` when `effective_dpr > 1.0`.
    pub async fn set_effective_viewport(&self, eff: EffectiveViewport) -> Result<(), RbiError> {
        let page_sid = self
            .require_page_session_id("Emulation.setDeviceMetricsOverride")
            .await?;
        let scale = if eff.effective_dpr.is_finite() && eff.effective_dpr > 0.0 {
            eff.effective_dpr
        } else {
            1.0
        };
        self.effective_dpr_bits
            .store(scale.to_bits(), Ordering::Relaxed);
        self.send_command(
            "Emulation.setDeviceMetricsOverride",
            json!({
                "width": eff.css_width,
                "height": eff.css_height,
                "deviceScaleFactor": scale,
                "scale": scale,
                "screenWidth": eff.css_width,
                "screenHeight": eff.css_height,
                "positionX": 0,
                "positionY": 0,
                "dontSetVisibleSize": true,
                "mobile": false,
            }),
            Some(&page_sid),
        )
        .await?;
        Ok(())
    }

    fn current_input_scale(&self) -> f64 {
        let scale = f64::from_bits(self.effective_dpr_bits.load(Ordering::Relaxed));
        if scale.is_finite() && scale > 0.0 {
            scale
        } else {
            1.0
        }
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

    /// Cancels an in-flight download when `transfer_policy.download == false` or oversized.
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

    /// Attaches verified guest-staged file paths to a pending `<input type="file">` chooser via
    /// CDP `DOM.setFileInputFiles`.
    pub async fn set_file_input_files(
        &self,
        backend_node_id: i64,
        files: &[String],
        cdp_session_id: Option<&str>,
    ) -> Result<(), RbiError> {
        self.send_command(
            "DOM.setFileInputFiles",
            json!({
                "backendNodeId": backend_node_id,
                "files": files,
            }),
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
                // Chromium divides `Input.dispatchMouseEvent` coordinates by `scale` when
                // `Emulation.setDeviceMetricsOverride(scale = effective_dpr)` is active.
                let scale = self.current_input_scale();
                self.send_command(
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": "mouseMoved",
                        "x": x * scale,
                        "y": y * scale,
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
                let scale = self.current_input_scale();
                self.send_command(
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": event_type,
                        "x": x * scale,
                        "y": y * scale,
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
                let scale = self.current_input_scale();
                self.send_command(
                    "Input.dispatchMouseEvent",
                    json!({
                        "type": "mouseWheel",
                        "x": x * scale,
                        "y": y * scale,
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
                match blocked_key_shortcut(
                    *event_type,
                    key,
                    code,
                    *windows_virtual_key_code,
                    *modifiers,
                    policy,
                ) {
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
            RbiClientMessage::Resize { width, height, .. } => {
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
            RbiClientMessage::Navigate { .. } => {
                // Navigation must be validated against the session's `EgressPolicy` by the manager
                // before invoking `CdpDriver::navigate`.
                Ok(InputDispatchOutcome::Ignored)
            }
            RbiClientMessage::GoBack => {
                if self.primary_page_session_id().await.is_none() {
                    return Ok(InputDispatchOutcome::Ignored);
                }
                self.go_back().await?;
                Ok(InputDispatchOutcome::Dispatched)
            }
            RbiClientMessage::GoForward => {
                if self.primary_page_session_id().await.is_none() {
                    return Ok(InputDispatchOutcome::Ignored);
                }
                self.go_forward().await?;
                Ok(InputDispatchOutcome::Dispatched)
            }
            RbiClientMessage::Reload => {
                if self.primary_page_session_id().await.is_none() {
                    return Ok(InputDispatchOutcome::Ignored);
                }
                self.reload().await?;
                Ok(InputDispatchOutcome::Dispatched)
            }
            RbiClientMessage::Ping { .. }
            | RbiClientMessage::MediaCapabilities { .. }
            | RbiClientMessage::RequestKeyframe
            | RbiClientMessage::CancelFileChooser { .. }
            | RbiClientMessage::DismissDownload { .. } => Ok(InputDispatchOutcome::Ignored),
        }
    }

    /// Cancel-safely receives the next raw inbound CDP JSON-RPC frame string from the transport,
    /// or `Ok(None)` on clean EOF.
    ///
    /// Callers using `tokio::select!` MUST poll `recv_raw_frame()` inside the `select!` branch and
    /// execute [`Self::process_raw_frame`] in the match body outside `select!` so an already-consumed
    /// CDP frame is never dropped while awaiting outbound CDP responses (`Page.screencastFrameAck`,
    /// `apply_child_target_policies`, `Browser.cancelDownload`, etc.).
    pub async fn recv_raw_frame(&self) -> Result<Option<String>, RbiError> {
        self.transport.recv().await
    }

    /// Processes a single already-received raw CDP JSON-RPC frame, executing any required outbound
    /// CDP responses/policies and returning `Ok(Some(event))` when a high-level [`CdpDriverEvent`]
    /// is produced, or `Ok(None)` if the frame was handled internally or ignored.
    pub async fn process_raw_frame(
        &self,
        raw: &str,
        policy: &RemoteBrowserTransferPolicy,
        session_meta: &SessionMetadata,
        media: &mut AdaptiveMediaController,
    ) -> Result<Option<CdpDriverEvent>, RbiError> {
        let parsed: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(err) => {
                warn!(session_id = %session_meta.session_id, error = %err, "Ignoring malformed CDP frame");
                return Ok(None);
            }
        };

        let Some(method) = parsed.get("method").and_then(Value::as_str) else {
            let cmd_id = parsed.get("id").and_then(Value::as_u64);
            let pending_cmd = match cmd_id {
                Some(id) => self.take_pending_command(id).await,
                None => None,
            };
            let cmd_method = pending_cmd.map(|cmd| cmd.method);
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
            if cmd_method == Some("Target.getTargets")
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
            if cmd_method == Some("Page.getNavigationHistory")
                && let Some(result) = parsed.get("result")
                && let (Some(current_index), Some(entries)) = (
                    result
                        .get("currentIndex")
                        .and_then(Value::as_u64)
                        .and_then(|v| usize::try_from(v).ok()),
                    result.get("entries").and_then(Value::as_array),
                )
            {
                let min_back_index = usize::from(
                    entries
                        .first()
                        .and_then(|entry| entry.get("url"))
                        .and_then(Value::as_str)
                        .is_some_and(|u| u.eq_ignore_ascii_case("about:blank")),
                );
                let can_go_back = current_index > min_back_index && current_index < entries.len();
                let can_go_forward = current_index.saturating_add(1) < entries.len();
                *self.nav_state_flags.lock().await = (can_go_back, can_go_forward);

                let target_index = match pending_cmd.and_then(|c| c.history_action) {
                    Some(HistoryNavigationAction::GoBack) if can_go_back => Some(current_index - 1),
                    Some(HistoryNavigationAction::GoForward) if can_go_forward => {
                        Some(current_index + 1)
                    }
                    _ => None,
                };
                if let Some(target_idx) = target_index
                    && let Some(entry_id) = entries
                        .get(target_idx)
                        .and_then(|entry| entry.get("id"))
                        .and_then(Value::as_i64)
                    && let Some(page_sid) = self.primary_page_session_id().await
                {
                    self.send_command(
                        "Page.navigateToHistoryEntry",
                        json!({ "entryId": entry_id }),
                        Some(&page_sid),
                    )
                    .await?;
                }

                let current_url = entries
                    .get(current_index)
                    .and_then(|entry| entry.get("url"))
                    .and_then(Value::as_str)
                    .map(strip_url_credentials)
                    .unwrap_or_default();

                if let Some(evt) = self
                    .emit_navigation_state_if_changed(current_url, can_go_back, can_go_forward)
                    .await
                {
                    return Ok(Some(evt));
                }
            }
            return Ok(None);
        };

        let cdp_session_id = parsed.get("sessionId").and_then(Value::as_str);
        let params = parsed.get("params");
        tracing::debug!(method = %method, cdp_session_id = ?cdp_session_id, "CDP inbound event");

        match method {
            "Page.screencastFrame" => {
                let Some(params) = params else {
                    return Ok(None);
                };
                let Some(data) = params.get("data").and_then(Value::as_str) else {
                    return Ok(None);
                };
                if let Some(sc_sid) = params.get("sessionId").and_then(Value::as_u64) {
                    self.ack_screencast_frame(sc_sid, cdp_session_id).await?;
                }
                let metadata = params.get("metadata");
                let width = metadata
                    .and_then(|m| m.get("deviceWidth"))
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
                    .filter(|&v| v > 0)
                    .unwrap_or_else(|| media.current_params().max_width);
                let height = metadata
                    .and_then(|m| m.get("deviceHeight"))
                    .and_then(Value::as_u64)
                    .and_then(|v| u16::try_from(v).ok())
                    .filter(|&v| v > 0)
                    .unwrap_or_else(|| media.current_params().max_height);

                let format =
                    FrameFormat::detect_from_base64(data).unwrap_or_else(|| media.format());
                let seq = media.next_seq();
                return Ok(Some(CdpDriverEvent::Frame(
                    RbiServerMessage::frame_with_format(
                        data.to_owned(),
                        width,
                        height,
                        seq,
                        format,
                    ),
                )));
            }
            "Page.frameNavigated" => {
                let primary_sid = self.primary_page_session_id().await;
                let is_primary_session = match (cdp_session_id, primary_sid.as_deref()) {
                    (Some(sid), Some(primary)) => sid == primary,
                    _ => true,
                };
                if !is_primary_session {
                    return Ok(None);
                }
                let Some(frame) = params.and_then(|p| p.get("frame")) else {
                    return Ok(None);
                };
                let is_top_level = frame.get("parentId").is_none_or(Value::is_null);
                if !is_top_level {
                    return Ok(None);
                }
                if let Some(frame_id) = frame.get("id").and_then(Value::as_str) {
                    *self.primary_frame_id.lock().await = Some(frame_id.to_owned());
                }
                let Some(raw_url) = frame.get("url").and_then(Value::as_str) else {
                    return Ok(None);
                };
                if let Some(page_sid) = primary_sid.as_deref() {
                    let _ = self
                        .send_command_with_history_action(
                            "Page.getNavigationHistory",
                            json!({}),
                            Some(page_sid),
                            Some(HistoryNavigationAction::SyncOnly),
                        )
                        .await;
                }
                let (can_go_back, can_go_forward) = *self.nav_state_flags.lock().await;
                if let Some(evt) = self
                    .emit_navigation_state_if_changed(
                        strip_url_credentials(raw_url),
                        can_go_back,
                        can_go_forward,
                    )
                    .await
                {
                    return Ok(Some(evt));
                }
            }
            "Page.navigatedWithinDocument" => {
                let primary_sid = self.primary_page_session_id().await;
                let is_primary_session = match (cdp_session_id, primary_sid.as_deref()) {
                    (Some(sid), Some(primary)) => sid == primary,
                    _ => true,
                };
                if !is_primary_session {
                    return Ok(None);
                }
                let Some(params) = params else {
                    return Ok(None);
                };
                if let Some(frame_id) = params.get("frameId").and_then(Value::as_str) {
                    let primary_frame = self.primary_frame_id.lock().await.clone();
                    if let Some(expected_id) = primary_frame
                        && expected_id != frame_id
                    {
                        return Ok(None);
                    }
                }
                let Some(raw_url) = params.get("url").and_then(Value::as_str) else {
                    return Ok(None);
                };
                if let Some(page_sid) = primary_sid.as_deref() {
                    let _ = self
                        .send_command_with_history_action(
                            "Page.getNavigationHistory",
                            json!({}),
                            Some(page_sid),
                            Some(HistoryNavigationAction::SyncOnly),
                        )
                        .await;
                }
                let (can_go_back, can_go_forward) = *self.nav_state_flags.lock().await;
                if let Some(evt) = self
                    .emit_navigation_state_if_changed(
                        strip_url_credentials(raw_url),
                        can_go_back,
                        can_go_forward,
                    )
                    .await
                {
                    return Ok(Some(evt));
                }
            }
            "Runtime.bindingCalled" => {
                if let Some(params) = params
                    && params.get("name").and_then(Value::as_str) == Some(CURSOR_BINDING_NAME)
                {
                    let raw_cursor = params
                        .get("payload")
                        .and_then(Value::as_str)
                        .unwrap_or("default");
                    let cursor = sanitize_css_cursor(raw_cursor);
                    let mut last = self.last_cursor.lock().await;
                    if *last == Some(cursor) {
                        return Ok(None);
                    }
                    *last = Some(cursor);
                    return Ok(Some(CdpDriverEvent::CursorChanged {
                        cursor: cursor.to_owned(),
                    }));
                }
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
                let backend_node_id = params
                    .and_then(|p| p.get("backendNodeId"))
                    .and_then(Value::as_i64);
                let multiple = params.and_then(|p| p.get("mode")).and_then(Value::as_str)
                    == Some("selectMultiple");
                return Ok(Some(CdpDriverEvent::FileChooserOpened {
                    cdp_session_id: cdp_session_id.map(ToOwned::to_owned),
                    backend_node_id,
                    multiple,
                }));
            }
            "Browser.downloadWillBegin" => {
                let guid = params
                    .and_then(|p| p.get("guid"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !policy.download {
                    if !guid.is_empty() {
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
                if !guid.is_empty() {
                    let suggested_filename = params
                        .and_then(|p| p.get("suggestedFilename"))
                        .and_then(Value::as_str)
                        .unwrap_or("download.bin")
                        .to_owned();
                    return Ok(Some(CdpDriverEvent::DownloadWillBegin {
                        guid: guid.to_owned(),
                        suggested_filename,
                    }));
                }
            }
            "Browser.downloadProgress" => {
                if policy.download
                    && let Some(p) = params
                    && let Some(guid) = p.get("guid").and_then(Value::as_str)
                    && let Some(state) = p.get("state").and_then(Value::as_str)
                {
                    let total_bytes = json_non_negative_u64(p.get("totalBytes"));
                    let received_bytes = json_non_negative_u64(p.get("receivedBytes"));
                    return Ok(Some(CdpDriverEvent::DownloadProgress {
                        guid: guid.to_owned(),
                        state: state.to_owned(),
                        total_bytes,
                        received_bytes,
                    }));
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
                    let is_frame_target = matches!(target_type, None | Some("page" | "iframe"));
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

        Ok(None)
    }

    /// Reads and processes inbound CDP JSON-RPC messages until a high-level [`CdpDriverEvent`]
    /// is produced or the CDP transport closes cleanly (`Ok(None)`).
    ///
    /// Note: this convenience method is NOT cancel-safe across `tokio::select!` because it awaits
    /// outbound CDP commands after consuming an inbound frame. Callers using `tokio::select!`
    /// should poll [`Self::recv_raw_frame`] in the `select!` branch and call
    /// [`Self::process_raw_frame`] outside `select!`.
    pub async fn next_event(
        &self,
        policy: &RemoteBrowserTransferPolicy,
        session_meta: &SessionMetadata,
        media: &mut AdaptiveMediaController,
    ) -> Result<Option<CdpDriverEvent>, RbiError> {
        loop {
            let Some(raw) = self.recv_raw_frame().await? else {
                return Ok(None);
            };
            if let Some(event) = self
                .process_raw_frame(&raw, policy, session_meta, media)
                .await?
            {
                return Ok(Some(event));
            }
        }
    }

    /// Closes the underlying CDP transport.
    pub async fn close(&self) -> Result<(), RbiError> {
        self.transport.close().await
    }
}

/// Sanitizes a CSS cursor value reported by the guest page against a strict allowlist,
/// defaulting to `"default"` for any unrecognized or untrusted value.
pub fn sanitize_css_cursor(raw: &str) -> &'static str {
    match raw.trim() {
        "default" => "default",
        "pointer" => "pointer",
        "text" => "text",
        "crosshair" => "crosshair",
        "move" => "move",
        "not-allowed" => "not-allowed",
        "wait" => "wait",
        "progress" => "progress",
        "help" => "help",
        "grab" => "grab",
        "grabbing" => "grabbing",
        "zoom-in" => "zoom-in",
        "zoom-out" => "zoom-out",
        "ew-resize" => "ew-resize",
        "ns-resize" => "ns-resize",
        "nesw-resize" => "nesw-resize",
        "nwse-resize" => "nwse-resize",
        "col-resize" => "col-resize",
        "row-resize" => "row-resize",
        "all-scroll" => "all-scroll",
        "none" => "none",
        _ => "default",
    }
}

fn json_non_negative_u64(val: Option<&Value>) -> u64 {
    let Some(v) = val else {
        return 0;
    };
    if let Some(u) = v.as_u64() {
        return u;
    }
    if let Some(i) = v.as_i64() {
        return u64::try_from(i).unwrap_or(0);
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
        && f > 0.0
    {
        return f as u64;
    }
    0
}

/// Strips any embedded username/password credentials from a URL before forwarding it to clients.
pub fn strip_url_credentials(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut parsed) => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("");
                let _ = parsed.set_password(None);
            }
            parsed.into()
        }
        Err(_) => raw.to_owned(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockedKeyShortcut {
    Transfer(TransferChannel, &'static str),
    DevTools(&'static str),
}

fn matches_key_code_vk(
    key: &str,
    code: &str,
    windows_virtual_key_code: Option<i32>,
    expected_key: &str,
    expected_code: &str,
    expected_vk: i32,
) -> bool {
    key.eq_ignore_ascii_case(expected_key)
        || code.eq_ignore_ascii_case(expected_code)
        || windows_virtual_key_code == Some(expected_vk)
}

/// Checks whether a keyboard event invokes a blocked DevTools or transfer shortcut
/// (DevTools / print / clipboard), checking `key`, `code`, and `windows_virtual_key_code`
/// uniformly so non-US layouts or stripped `key` fields cannot bypass enforcement.
fn blocked_key_shortcut(
    event_type: KeyEventType,
    key: &str,
    code: &str,
    windows_virtual_key_code: Option<i32>,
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

    let is_f12 = matches_key_code_vk(key, code, windows_virtual_key_code, "F12", "F12", 123);
    let is_i = matches_key_code_vk(key, code, windows_virtual_key_code, "i", "KeyI", 73);
    let is_j = matches_key_code_vk(key, code, windows_virtual_key_code, "j", "KeyJ", 74);
    let is_c = matches_key_code_vk(key, code, windows_virtual_key_code, "c", "KeyC", 67);
    let is_devtools_letter = is_i || is_j || is_c;

    // Unconditionally block DevTools shortcuts (F12, Ctrl/Meta+Shift+I/J/C, Meta+Alt+I/J/C).
    // Checked before clipboard shortcuts so Ctrl/Meta+Shift+C (Inspect Element) is blocked
    // even when clipboard copy is allowed.
    if is_f12
        || (has_primary_modifier && has_shift && is_devtools_letter)
        || (has_meta && has_alt && is_devtools_letter)
    {
        return Some(BlockedKeyShortcut::DevTools("devtools_shortcut_blocked"));
    }

    // Legacy X11 / Windows clipboard shortcuts: Ctrl+Insert (copy), Shift+Insert (paste).
    if matches_key_code_vk(key, code, windows_virtual_key_code, "insert", "Insert", 45) {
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

    if matches_key_code_vk(key, code, windows_virtual_key_code, "p", "KeyP", 80) && !policy.print {
        return Some(BlockedKeyShortcut::Transfer(
            TransferChannel::Print,
            "print_shortcut_blocked",
        ));
    }

    let is_x = matches_key_code_vk(key, code, windows_virtual_key_code, "x", "KeyX", 88);
    if (is_c || is_x)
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

    if matches_key_code_vk(key, code, windows_virtual_key_code, "v", "KeyV", 86)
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use tokio::sync::Mutex;

    use super::*;

    struct RecordingCdpTransport {
        sent: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl CdpTransport for RecordingCdpTransport {
        async fn send(&self, message: String) -> Result<(), RbiError> {
            self.sent.lock().await.push(message);
            Ok(())
        }

        async fn recv(&self) -> Result<Option<String>, RbiError> {
            Ok(None)
        }

        async fn close(&self) -> Result<(), RbiError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn cursor_observer_injects_in_isolated_world_with_raf_throttling() {
        let transport = Arc::new(RecordingCdpTransport {
            sent: Mutex::new(Vec::new()),
        });
        let driver = CdpDriver::new(transport.clone());
        let policy = RemoteBrowserTransferPolicy::default();

        driver
            .apply_child_target_policies("child-sid-1", &policy)
            .await
            .expect("apply_child_target_policies should succeed");

        let sent = transport.sent.lock().await;
        let parsed: Vec<Value> = sent
            .iter()
            .map(|raw| serde_json::from_str(raw).expect("valid CDP JSON"))
            .collect();

        let binding = parsed
            .iter()
            .find(|v| v["method"] == "Runtime.addBinding")
            .expect("Runtime.addBinding command");
        assert_eq!(binding["params"]["name"], CURSOR_BINDING_NAME);
        assert_eq!(
            binding["params"]["executionContextName"],
            CURSOR_EXECUTION_WORLD_NAME
        );

        let script_cmd = parsed
            .iter()
            .find(|v| v["method"] == "Page.addScriptToEvaluateOnNewDocument")
            .expect("Page.addScriptToEvaluateOnNewDocument command");
        assert_eq!(
            script_cmd["params"]["worldName"],
            CURSOR_EXECUTION_WORLD_NAME
        );
        let source = script_cmd["params"]["source"]
            .as_str()
            .expect("script source string");
        assert!(source.contains("requestAnimationFrame"));
        assert!(source.contains("rafScheduled"));
        assert!(source.contains("setTimeout(flush, 16)"));
        assert!(source.contains("document.elementFromPoint"));
    }
}
