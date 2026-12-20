//! Shared plumbing for Warpgate's browser client crates (`warpgate-web-ssh`,
//! `warpgate-web-desktop`). Both proxy a backend protocol to a WebSocket and need the
//! same machinery: a buffered outbound queue that survives brief reconnects, a session
//! phase the browser can render, a liveness flag, a disconnect grace timer, an in-memory
//! registry of live sessions, the admission gate and the WebSocket pump loop.
//!
//! Only the message type and the protocol-specific `create_session`/event loop differ,
//! so those live in each crate; everything here is generic over the message type `M`.

use std::collections::{HashMap, VecDeque};
use std::fmt::{Debug, Display};
use std::future::Future;
use std::net::SocketAddr;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use poem::web::websocket::{Message, WebSocketStream};
use serde::Serialize;
use tokio::sync::futures::Notified;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use warpgate_common::auth::RememberApprovalBy;
use warpgate_common::{
    FromTargetOptions, Protocol, UserFacingReason, UserId, UserSessionId, WarpgateError,
};
use warpgate_common_http::auth::FullUserAuthorization;
use warpgate_core::approvals::{
    Admission, GatedConnection, admit_target_session_with_revalidation,
};
use warpgate_core::authorization::AuthorizationProofSource;
use warpgate_core::{
    AdmittedTarget, Services, SessionHandle, State, TargetAuthorization, UserSessionStateInit,
    WarpgateServerHandle,
};
use warpgate_db_entities::Target::TargetKind;

/// Session grace period: how long a session lingers without a WebSocket attached before the
/// manager reaps it, so a page reload / brief network blip can reattach and replay the buffer.
const DISCONNECT_GRACE: Duration = Duration::from_secs(60);

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum time `run_stream_loop` waits after cancellation for `run_web_client_lifecycle`
/// to enqueue the terminal `SessionPhase::Closed` message and mark the session dead.
/// Keeps logout/revocation teardown strictly bounded even if a backend hangs.
const CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveSessionPhase {
    AwaitingApproval,
    Connecting,
    Connected,
}

/// Session phase as reported to the frontend
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum SessionPhase {
    AwaitingApproval,
    Connecting,
    Connected,
    Closed {
        reason: CloseReason,
        message: Option<String>,
    },
}

impl From<LiveSessionPhase> for SessionPhase {
    fn from(phase: LiveSessionPhase) -> Self {
        match phase {
            LiveSessionPhase::AwaitingApproval => Self::AwaitingApproval,
            LiveSessionPhase::Connecting => Self::Connecting,
            LiveSessionPhase::Connected => Self::Connected,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    ApprovalRejected,
    ApprovalTimedOut,
    Error,
    Disconnected,
}

pub struct WebSessionHandle(CancellationToken);

impl SessionHandle for WebSessionHandle {
    fn close(&mut self) {
        self.0.cancel();
    }
}

/// Whether a buffered outbound message may be dropped when the buffer is over budget.
///
/// Structural messages (session phase, resize, …) must return `false` — losing one desyncs
/// the client. A terminal's byte stream can shed the oldest output; a desktop can shed old
/// framebuffer deltas but never a resize. Each crate's `ServerMessage` implements this.
pub trait Sheddable {
    fn is_droppable(&self) -> bool;

    /// Optional payload byte footprint for droppable messages (used when a byte cap is enforced).
    /// Non-droppable messages are never counted against byte caps.
    fn droppable_bytes(&self) -> usize {
        0
    }
}

/// Snapshot of an [`Outbox`]'s droppable-message occupancy and cumulative drop counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxStats {
    pub queued_droppable: usize,
    pub queued_droppable_bytes: usize,
    pub dropped_droppable: u64,
}

/// outbound queue and latest phase
struct Outbox<M> {
    buffer: VecDeque<M>,
    /// Max retained *droppable* messages; non-droppable ones are never counted or shed.
    shed_cap: usize,
    /// Optional max retained *droppable* payload bytes; non-droppable ones are never counted or shed.
    shed_byte_cap: Option<usize>,
    /// Current count of queued droppable messages in `buffer`.
    queued_droppable: usize,
    /// Current total payload bytes of queued droppable messages in `buffer`.
    queued_droppable_bytes: usize,
    /// Cumulative number of droppable messages dropped (evicted oldest or rejected oversized).
    dropped_droppable: u64,
    phase: SessionPhase,
    /// The latest phase is still in `buffer`, not yet delivered
    phase_queued: bool,
}

impl<M: Sheddable + From<SessionPhase>> Outbox<M> {
    fn new(initial_capacity: usize, shed_cap: usize, shed_byte_cap: Option<usize>) -> Self {
        Self {
            buffer: VecDeque::with_capacity(initial_capacity),
            shed_cap,
            shed_byte_cap,
            queued_droppable: 0,
            queued_droppable_bytes: 0,
            dropped_droppable: 0,
            phase: SessionPhase::Connecting,
            phase_queued: false,
        }
    }

    /// Queue a message, evicting the oldest droppable messages whenever `shed_cap` or
    /// `shed_byte_cap` would be exceeded (never evicting non-droppable structural messages).
    ///
    /// Returns `(enqueued, dropped_now)` where `enqueued` is `false` only if a single droppable
    /// message alone exceeds `shed_byte_cap` (or `shed_cap == 0`) and is shed immediately.
    fn enqueue(&mut self, msg: M) -> (bool, u64) {
        if !msg.is_droppable() {
            self.buffer.push_back(msg);
            return (true, 0);
        }

        let msg_bytes = msg.droppable_bytes();
        if self.shed_cap == 0
            || self
                .shed_byte_cap
                .is_some_and(|byte_cap| msg_bytes > byte_cap)
        {
            self.dropped_droppable = self.dropped_droppable.saturating_add(1);
            return (false, 1);
        }

        let mut dropped_now = 0u64;
        while self.queued_droppable >= self.shed_cap
            || self
                .shed_byte_cap
                .is_some_and(|cap| self.queued_droppable_bytes.saturating_add(msg_bytes) > cap)
        {
            let Some(idx) = self.buffer.iter().position(Sheddable::is_droppable) else {
                break;
            };
            if let Some(evicted) = self.buffer.remove(idx) {
                self.queued_droppable = self.queued_droppable.saturating_sub(1);
                self.queued_droppable_bytes = self
                    .queued_droppable_bytes
                    .saturating_sub(evicted.droppable_bytes());
                self.dropped_droppable = self.dropped_droppable.saturating_add(1);
                dropped_now = dropped_now.saturating_add(1);
            }
        }

        self.queued_droppable = self.queued_droppable.saturating_add(1);
        self.queued_droppable_bytes = self.queued_droppable_bytes.saturating_add(msg_bytes);
        self.buffer.push_back(msg);
        (true, dropped_now)
    }

    /// Attempts to queue a message without evicting any existing queued message.
    ///
    /// Non-droppable messages always succeed. Droppable messages succeed only when both
    /// `queued_droppable < shed_cap` and `queued_droppable_bytes + msg_bytes <= shed_byte_cap`
    /// (if configured); otherwise returns `false` without mutating the queue or drop counters.
    fn try_enqueue_without_eviction(&mut self, msg: M) -> bool {
        if !msg.is_droppable() {
            self.buffer.push_back(msg);
            return true;
        }
        let msg_bytes = msg.droppable_bytes();
        if self.queued_droppable >= self.shed_cap
            || self
                .shed_byte_cap
                .is_some_and(|cap| self.queued_droppable_bytes.saturating_add(msg_bytes) > cap)
        {
            return false;
        }
        self.queued_droppable = self.queued_droppable.saturating_add(1);
        self.queued_droppable_bytes = self.queued_droppable_bytes.saturating_add(msg_bytes);
        self.buffer.push_back(msg);
        true
    }

    fn transition(&mut self, phase: SessionPhase) {
        self.phase = phase.clone();
        self.phase_queued = true;
        let _ = self.enqueue(M::from(phase));
    }

    /// Re-send the current phase to a newly attached client, unless it is already
    /// queued: a duplicate `connected` makes the web SSH client open a second channel.
    fn replay_phase(&mut self) {
        if !self.phase_queued {
            self.transition(self.phase.clone());
        }
    }

    fn drain(&mut self) -> Vec<M> {
        self.phase_queued = false;
        self.queued_droppable = 0;
        self.queued_droppable_bytes = 0;
        self.buffer.drain(..).collect()
    }

    const fn stats(&self) -> OutboxStats {
        OutboxStats {
            queued_droppable: self.queued_droppable,
            queued_droppable_bytes: self.queued_droppable_bytes,
            dropped_droppable: self.dropped_droppable,
        }
    }
}

/// Protocol-agnostic session core: identity, a bounded replayable outbound buffer, the
/// session phase, a cancellation token, a liveness flag, and the disconnect grace timer.
/// Each crate wraps this with its protocol-specific backend handles and input methods
/// (and `Deref`s to it for the shared surface).
pub struct WebSession<M> {
    id: UserSessionId,
    user_id: UserId,
    target_name: String,
    target_kind: TargetKind,

    // Kept alive so the registered Warpgate session (and its DB row) isn't dropped early.
    server_handle: Arc<Mutex<WarpgateServerHandle>>,

    cancel: CancellationToken,

    outbox: Mutex<Outbox<M>>,
    output_notify: Notify,

    is_dead: AtomicBool,
    disconnect_grace_expired: Arc<AtomicBool>,
    disconnect_timer: Mutex<Option<JoinHandle<()>>>,
}

impl<M: Sheddable + From<SessionPhase>> WebSession<M> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: UserSessionId,
        user_id: UserId,
        target_name: String,
        target_kind: TargetKind,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        cancel: CancellationToken,
        initial_capacity: usize,
        shed_cap: usize,
    ) -> Self {
        Self::new_with_byte_cap(
            id,
            user_id,
            target_name,
            target_kind,
            server_handle,
            cancel,
            initial_capacity,
            shed_cap,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_byte_cap(
        id: UserSessionId,
        user_id: UserId,
        target_name: String,
        target_kind: TargetKind,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        cancel: CancellationToken,
        initial_capacity: usize,
        shed_cap: usize,
        shed_byte_cap: Option<usize>,
    ) -> Self {
        Self {
            id,
            user_id,
            target_name,
            target_kind,
            server_handle,
            cancel,
            outbox: Mutex::new(Outbox::new(initial_capacity, shed_cap, shed_byte_cap)),
            output_notify: Notify::new(),
            is_dead: AtomicBool::new(false),
            disconnect_grace_expired: Arc::new(AtomicBool::new(false)),
            disconnect_timer: Mutex::new(None),
        }
    }

    /// Queue an outbound message and wake any waiting sender.
    pub async fn push(&self, msg: M) {
        let _ = self.push_counted(msg).await;
    }

    /// Queue an outbound message, returning how many droppable messages were shed during enqueue
    /// (oldest evicted or oversized rejected). Updates byte/count accounting atomically.
    pub async fn push_counted(&self, msg: M) -> u64 {
        let (enqueued, dropped) = self.outbox.lock().await.enqueue(msg);
        if enqueued {
            self.output_notify.notify_waiters();
        }
        dropped
    }

    /// Attempts to queue an outbound message without evicting any existing queued message.
    ///
    /// Returns `true` if the message was enqueued and waiters were notified, or `false` if the
    /// outbox is currently at its droppable frame/byte capacity (leaving existing frames untouched).
    pub async fn try_push_without_eviction(&self, msg: M) -> bool {
        let enqueued = self.outbox.lock().await.try_enqueue_without_eviction(msg);
        if enqueued {
            self.output_notify.notify_waiters();
        }
        enqueued
    }

    /// Returns the current droppable queue occupancy and cumulative drop count.
    pub async fn outbox_stats(&self) -> OutboxStats {
        self.outbox.lock().await.stats()
    }

    pub async fn set_phase(&self, phase: LiveSessionPhase) {
        self.transition(phase.into()).await;
    }

    async fn transition(&self, phase: SessionPhase) {
        self.outbox.lock().await.transition(phase);
        self.output_notify.notify_waiters();
    }

    async fn end(&self, reason: CloseReason, message: Option<String>) {
        self.transition(SessionPhase::Closed { reason, message })
            .await;
        self.is_dead.store(true, Ordering::Release);
        self.output_notify.notify_waiters();
    }

    pub async fn replay_phase(&self) {
        self.outbox.lock().await.replay_phase();
        self.output_notify.notify_waiters();
    }

    pub async fn drain_buffer(&self) -> Vec<M> {
        self.outbox.lock().await.drain()
    }

    pub fn wait_buffer(&self) -> Notified<'_> {
        self.output_notify.notified()
    }

    pub const fn id(&self) -> UserSessionId {
        self.id
    }

    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    pub fn target_name(&self) -> &str {
        &self.target_name
    }

    pub const fn target_kind(&self) -> &TargetKind {
        &self.target_kind
    }

    fn is_dead(&self) -> bool {
        self.is_dead.load(Ordering::Acquire)
    }

    pub const fn cancellation(&self) -> &CancellationToken {
        &self.cancel
    }

    pub const fn server_handle(&self) -> &Arc<Mutex<WarpgateServerHandle>> {
        &self.server_handle
    }

    /// Ask the lifecycle task to tear this session down (admin disconnect, reaping).
    pub fn abort(&self) {
        self.cancel.cancel();
    }

    /// Forward cancellation event into mpsc channel
    pub fn forward_cancellation(&self, abort_tx: UnboundedSender<()>) {
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            cancel.cancelled().await;
            let _ = abort_tx.send(());
        });
    }

    /// Arm the grace timer that reaps this session if no client attaches in time.
    pub async fn start_disconnect_timer<S: ManagedSession>(&self, registry: ClientManager<S>) {
        self.start_disconnect_timer_with_grace(registry, DISCONNECT_GRACE)
            .await;
    }

    /// Arm a disconnect grace timer with an explicit duration (useful for deterministic tests).
    pub async fn start_disconnect_timer_with_grace<S: ManagedSession>(
        &self,
        registry: ClientManager<S>,
        grace: Duration,
    ) {
        let id = self.id;
        let expired = Arc::clone(&self.disconnect_grace_expired);
        let timer = tokio::spawn(async move {
            tokio::time::sleep(grace).await;
            expired.store(true, Ordering::SeqCst);
            registry.remove_session(id).await;
        });
        let mut slot = self.disconnect_timer.lock().await;
        if let Some(prev) = slot.replace(timer) {
            prev.abort();
        }
    }

    /// Returns `true` if this session was reaped because its disconnect grace timer expired.
    pub fn is_disconnect_grace_expired(&self) -> bool {
        self.disconnect_grace_expired.load(Ordering::SeqCst)
    }

    pub async fn cancel_disconnect_timer(&self) {
        if let Some(handle) = self.disconnect_timer.lock().await.take() {
            handle.abort();
        }
    }
}

/// A live session held by a [`ClientManager`].
pub trait ManagedSession: Send + Sync + 'static {
    fn id(&self) -> UserSessionId;
    fn user_id(&self) -> UserId;
    /// Invoked when the manager drops this session (abort the backend)
    fn on_removed(&self);
}

pub async fn register_provisional_web_client_session(
    services: &Services,
    protocol: Protocol,
    remote_address: Option<SocketAddr>,
    cancel: &CancellationToken,
) -> Result<Arc<Mutex<WarpgateServerHandle>>, WarpgateError> {
    let server_handle = State::register_node_local_user_session(
        &services.state,
        protocol,
        UserSessionStateInit {
            remote_address,
            handle: Box::new(WebSessionHandle(cancel.clone())),
        },
    )
    .await?;
    server_handle.lock().await.mark_provisional();
    Ok(server_handle)
}

/// Post-approval authorization check executed after admin approval succeeds and
/// immediately before registering the `TargetSession`, confirming the
/// provisional `UserSession`, and connecting to the target backend. Returning
/// `false` denies the session without inserting a `TargetSession` or dialing
/// the target.
pub type PostApprovalCheck = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send>;

/// `connect` connects to target and relays until the backend is done
#[allow(clippy::too_many_arguments)]
pub async fn run_web_client_lifecycle<S, M, O, E, Fut>(
    session: &Arc<S>,
    registry: ClientManager<S>,
    services: &Services,
    authorization: TargetAuthorization<O>,
    proof: Option<AuthorizationProofSource>,
    remote_address: Option<SocketAddr>,
    post_approval_check: PostApprovalCheck,
    connect: impl FnOnce(AdmittedTarget<O>) -> Fut,
) where
    S: ManagedSession + Deref<Target = WebSession<M>>,
    M: Sheddable + From<SessionPhase>,
    O: FromTargetOptions + Send + Sync,
    E: Display + UserFacingReason,
    Fut: Future<Output = Result<(), E>>,
{
    let _cancel_on_exit = session.cancellation().clone().drop_guard();
    let cancel = session.cancellation();
    // Cancellation drops the gate future, which withdraws the approval request.
    let admission = tokio::select! {
        () = cancel.cancelled() => None,
        admission = admit(session, services, authorization, proof, remote_address, post_approval_check) => Some(admission),
    };
    let (reason, message) =
        resolve_admitted_lifecycle(session.id(), cancel, admission, connect).await;
    // If admission did not confirm the provisional session (denied, refused,
    // expired, cancelled, or errored), discard the provisional DB rows now
    // rather than waiting for the last `Arc<S>` to drop.
    session
        .server_handle()
        .lock()
        .await
        .discard_if_provisional()
        .await;
    session.end(reason, message).await;
    registry.remove_session(session.id()).await;
}

async fn resolve_admitted_lifecycle<T, E, Fut>(
    session_id: UserSessionId,
    cancel: &CancellationToken,
    admission: Option<Result<AdmissionOutcome<T>, WarpgateError>>,
    connect: impl FnOnce(T) -> Fut,
) -> (CloseReason, Option<String>)
where
    E: Display + UserFacingReason,
    Fut: Future<Output = Result<(), E>>,
{
    match admission {
        Some(Ok(AdmissionOutcome::Admitted(admitted))) if !cancel.is_cancelled() => {
            match connect(admitted).await {
                Err(error) if !cancel.is_cancelled() => {
                    (CloseReason::Error, Some(error.user_facing_reason()))
                }
                // The backend ended because we told it to.
                _ => (CloseReason::Disconnected, None),
            }
        }
        Some(Ok(AdmissionOutcome::Admitted(_))) | None => (CloseReason::Disconnected, None),
        Some(Ok(AdmissionOutcome::Refused)) => (CloseReason::ApprovalRejected, None),
        Some(Ok(AdmissionOutcome::Expired)) => (CloseReason::ApprovalTimedOut, None),
        Some(Ok(AdmissionOutcome::Denied)) => {
            warn!(
                session = %session_id,
                "Web client session denied by post-approval authorization check"
            );
            (
                CloseReason::Error,
                Some("Access denied by authorization policy".to_owned()),
            )
        }
        Some(Err(error)) => {
            warn!(session = %session_id, %error, "Failed to admit the web client session");
            (CloseReason::Error, Some(error.user_facing_reason()))
        }
    }
}

enum AdmissionOutcome<T> {
    Admitted(T),
    Refused,
    Expired,
    Denied,
}

impl<O> From<Admission<O>> for AdmissionOutcome<AdmittedTarget<O>> {
    fn from(admission: Admission<O>) -> Self {
        match admission {
            Admission::Admitted(admitted) => Self::Admitted(admitted),
            Admission::Refused => Self::Refused,
            Admission::Expired => Self::Expired,
            Admission::Denied => Self::Denied,
        }
    }
}

async fn admit<M, O>(
    session: &WebSession<M>,
    services: &Services,
    authorization: TargetAuthorization<O>,
    proof: Option<AuthorizationProofSource>,
    remote_address: Option<SocketAddr>,
    post_approval_check: PostApprovalCheck,
) -> Result<AdmissionOutcome<AdmittedTarget<O>>, WarpgateError>
where
    M: Sheddable + From<SessionPhase>,
    O: FromTargetOptions + Send + Sync,
{
    admit_target_session_with_revalidation(
        services,
        session.server_handle(),
        authorization,
        GatedConnection {
            remote_ip: remote_address.map(|address| address.ip()),
            credentials: RememberApprovalBy::Nothing,
        },
        proof,
        || async {
            session.set_phase(LiveSessionPhase::AwaitingApproval).await;
            Ok(())
        },
        |_, waited_for_approval| async move {
            if waited_for_approval {
                Ok(post_approval_check().await)
            } else {
                Ok(true)
            }
        },
    )
    .await
    .map(AdmissionOutcome::from)
}

/// In-memory registry of live sessions, keyed by id. Each crate wraps this and adds its own
/// protocol-specific `create_session`.
pub struct ClientManager<S> {
    sessions: Arc<Mutex<HashMap<UserSessionId, Arc<S>>>>,
}

impl<S> Default for ClientManager<S> {
    fn default() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

// avoid S: Clone
impl<S> Clone for ClientManager<S> {
    fn clone(&self) -> Self {
        Self {
            sessions: self.sessions.clone(),
        }
    }
}

impl<S: ManagedSession> ClientManager<S> {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn lookup_user_session(
        &self,
        id: UserSessionId,
        user: &FullUserAuthorization,
    ) -> Option<Arc<S>> {
        self.sessions
            .lock()
            .await
            .get(&id)
            .filter(|session| session.user_id() == user.user_id())
            .cloned()
    }

    pub async fn list_user_sessions(&self, user: &FullUserAuthorization) -> Vec<Arc<S>> {
        self.list_sessions_for_user(user.user_id()).await
    }

    pub async fn list_sessions_for_user(&self, user_id: UserId) -> Vec<Arc<S>> {
        self.sessions
            .lock()
            .await
            .values()
            .filter(|session| session.user_id() == user_id)
            .cloned()
            .collect()
    }

    pub async fn total_sessions(&self) -> usize {
        self.sessions.lock().await.len()
    }

    pub async fn try_insert(
        &self,
        session: Arc<S>,
        max_per_user: usize,
    ) -> Result<(), WarpgateError> {
        self.try_insert_with_limits(session, max_per_user, None)
            .await
    }

    pub async fn try_insert_with_limits(
        &self,
        session: Arc<S>,
        max_per_user: usize,
        max_total: Option<usize>,
    ) -> Result<(), WarpgateError> {
        let mut sessions = self.sessions.lock().await;
        if let Some(limit) = max_total
            && sessions.len() >= limit
        {
            return Err(WarpgateError::SessionLimitReached);
        }
        let live = sessions
            .values()
            .filter(|s| s.user_id() == session.user_id())
            .count();
        if live >= max_per_user {
            return Err(WarpgateError::SessionLimitReached);
        }
        sessions.insert(session.id(), session);
        Ok(())
    }

    pub async fn remove_session(&self, id: UserSessionId) {
        if let Some(session) = self.sessions.lock().await.remove(&id) {
            session.on_removed();
        }
    }
}

pub async fn run_stream_loop<S, M, Fut>(
    session: &Arc<S>,
    registry: ClientManager<S>,
    socket: WebSocketStream,
    encode: impl Fn(&M) -> Message,
    mut decode_and_handle: impl FnMut(String) -> Fut,
) where
    S: ManagedSession + Deref<Target = WebSession<M>>,
    M: Sheddable + From<SessionPhase>,
    Fut: Future<Output = ()> + Send,
{
    let (mut sink, mut stream) = socket.split();

    let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // consume the immediate first tick

    let cancel = session.cancellation();
    let mut client_closed = false;

    loop {
        let notified = session.wait_buffer();
        tokio::pin!(notified);
        notified.as_mut().enable();

        // flush entire outbound buffer before reading inputs
        let mut closed = false;
        let batch = session.drain_buffer().await;
        let had_messages = !batch.is_empty();
        for msg in batch {
            if sink.feed(encode(&msg)).await.is_err() {
                closed = true;
                break;
            }
        }
        if !closed && had_messages && sink.flush().await.is_err() {
            closed = true;
        }
        if closed {
            client_closed = true;
            break;
        }
        if session.is_dead() || cancel.is_cancelled() {
            break;
        }

        tokio::select! {
            biased;

            () = cancel.cancelled() => break,

            () = notified.as_mut() => {}

            maybe_msg = stream.next() => {
                match maybe_msg {
                    Some(Ok(Message::Text(text))) => decode_and_handle(text).await,
                    Some(Ok(Message::Close(_))) | None => {
                        client_closed = true;
                        break;
                    }
                    _ => {}
                }
            }

            _ = keepalive.tick() => {
                if sink.send(Message::Ping(vec![])).await.is_err() {
                    client_closed = true;
                    break;
                }
            }
        }
    }

    if !client_closed {
        // When cancelled, give `run_web_client_lifecycle` a short bounded window
        // to finish tearing down the backend and enqueue `SessionPhase::Closed`.
        if cancel.is_cancelled() && !session.is_dead() {
            let _ = tokio::time::timeout(CLOSE_DRAIN_TIMEOUT, async {
                while !session.is_dead() {
                    let notified = session.wait_buffer();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if session.is_dead() {
                        break;
                    }
                    notified.await;
                }
            })
            .await;
        }

        // Flush any final structural messages (such as `SessionPhase::Closed`) that
        // were queued just before or during cancellation teardown.
        let trailing = session.drain_buffer().await;
        let mut fed_trailing = false;
        let mut sink_ok = true;
        for msg in trailing {
            if !msg.is_droppable() {
                if sink.feed(encode(&msg)).await.is_err() {
                    fed_trailing = false;
                    sink_ok = false;
                    break;
                }
                fed_trailing = true;
            }
        }
        if fed_trailing && sink.flush().await.is_err() {
            sink_ok = false;
        }
        if sink_ok {
            let _ = sink.send(Message::Close(None)).await;
        }
    }

    if cancel.is_cancelled() || session.is_dead() {
        session.cancel_disconnect_timer().await;
        registry.remove_session(session.id()).await;
    } else {
        session.start_disconnect_timer(registry).await;
    }
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::type_complexity
)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    struct TestMessage(SessionPhase);

    impl From<SessionPhase> for TestMessage {
        fn from(phase: SessionPhase) -> Self {
            Self(phase)
        }
    }

    impl Sheddable for TestMessage {
        fn is_droppable(&self) -> bool {
            false
        }
    }

    fn outbox() -> Outbox<TestMessage> {
        Outbox::new(0, 16, None)
    }

    #[test]
    fn replay_does_not_repeat_an_undelivered_phase() {
        let mut outbox = outbox();
        outbox.transition(SessionPhase::Connecting);
        outbox.transition(SessionPhase::Connected);

        // the first WebSocket attaches before anything was delivered
        outbox.replay_phase();

        assert_eq!(
            outbox.drain(),
            vec![
                TestMessage(SessionPhase::Connecting),
                TestMessage(SessionPhase::Connected),
            ]
        );
    }

    #[test]
    fn replay_resends_the_phase_after_delivery() {
        let mut outbox = outbox();
        outbox.transition(SessionPhase::Connected);
        outbox.drain();

        // a reconnecting WebSocket needs the current phase again
        outbox.replay_phase();
        outbox.replay_phase();

        assert_eq!(outbox.drain(), vec![TestMessage(SessionPhase::Connected)]);
    }

    #[derive(Debug)]
    struct DummyError;

    impl Display for DummyError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("dummy")
        }
    }

    impl UserFacingReason for DummyError {
        fn user_facing_reason(&self) -> String {
            "dummy".to_owned()
        }
    }

    #[tokio::test]
    async fn admitted_lifecycle_allows_connect() {
        let cancel = CancellationToken::new();
        let connected = Arc::new(AtomicBool::new(false));
        let connected_clone = connected.clone();

        let (reason, message) = resolve_admitted_lifecycle(
            UserSessionId(uuid::Uuid::new_v4()),
            &cancel,
            Some(Ok(AdmissionOutcome::Admitted(()))),
            move |()| async move {
                connected_clone.store(true, Ordering::SeqCst);
                Ok::<(), DummyError>(())
            },
        )
        .await;

        assert!(connected.load(Ordering::SeqCst));
        assert_eq!(reason, CloseReason::Disconnected);
        assert_eq!(message, None);
    }

    #[tokio::test]
    async fn denied_admission_skips_connect_with_policy_error() {
        let cancel = CancellationToken::new();
        let connected = Arc::new(AtomicBool::new(false));
        let connected_clone = connected.clone();

        let (reason, message) = resolve_admitted_lifecycle(
            UserSessionId(uuid::Uuid::new_v4()),
            &cancel,
            Some(Ok(AdmissionOutcome::Denied)),
            move |()| async move {
                connected_clone.store(true, Ordering::SeqCst);
                Ok::<(), DummyError>(())
            },
        )
        .await;

        assert!(
            !connected.load(Ordering::SeqCst),
            "backend connect must not run when post-approval authorization denies"
        );
        assert_eq!(reason, CloseReason::Error);
        assert_eq!(
            message.as_deref(),
            Some("Access denied by authorization policy")
        );
    }

    #[tokio::test]
    async fn refused_admission_skips_connect() {
        let cancel = CancellationToken::new();
        let connected = Arc::new(AtomicBool::new(false));
        let connected_clone = connected.clone();

        let (reason, message) = resolve_admitted_lifecycle(
            UserSessionId(uuid::Uuid::new_v4()),
            &cancel,
            Some(Ok(AdmissionOutcome::Refused)),
            move |()| async move {
                connected_clone.store(true, Ordering::SeqCst);
                Ok::<(), DummyError>(())
            },
        )
        .await;

        assert!(!connected.load(Ordering::SeqCst));
        assert_eq!(reason, CloseReason::ApprovalRejected);
        assert_eq!(message, None);
    }

    #[derive(Debug, PartialEq)]
    enum SizedMessage {
        Phase(SessionPhase),
        Frame { id: u64, bytes: usize },
    }

    impl From<SessionPhase> for SizedMessage {
        fn from(phase: SessionPhase) -> Self {
            Self::Phase(phase)
        }
    }

    impl Sheddable for SizedMessage {
        fn is_droppable(&self) -> bool {
            matches!(self, Self::Frame { .. })
        }

        fn droppable_bytes(&self) -> usize {
            match self {
                Self::Frame { bytes, .. } => *bytes,
                Self::Phase(_) => 0,
            }
        }
    }

    #[test]
    fn outbox_evicts_oldest_on_byte_and_count_caps_and_resets_atomically_on_drain() {
        let mut outbox = Outbox::<SizedMessage>::new(8, 3, Some(100));
        outbox.transition(SessionPhase::Connected);
        assert_eq!(
            outbox.enqueue(SizedMessage::Frame { id: 1, bytes: 40 }),
            (true, 0)
        );
        assert_eq!(
            outbox.enqueue(SizedMessage::Frame { id: 2, bytes: 40 }),
            (true, 0)
        );
        // Exceeding 100B evicts oldest frame (id=1), retaining id=2 (40B) + id=3 (50B) = 90B.
        assert_eq!(
            outbox.enqueue(SizedMessage::Frame { id: 3, bytes: 50 }),
            (true, 1)
        );
        assert_eq!(
            outbox.stats(),
            OutboxStats {
                queued_droppable: 2,
                queued_droppable_bytes: 90,
                dropped_droppable: 1,
            }
        );

        // Single oversized frame (> 100B) is shed immediately without evicting valid frames.
        assert_eq!(
            outbox.enqueue(SizedMessage::Frame { id: 4, bytes: 101 }),
            (false, 1)
        );
        assert_eq!(outbox.stats().queued_droppable, 2);
        assert_eq!(outbox.stats().queued_droppable_bytes, 90);
        assert_eq!(outbox.stats().dropped_droppable, 2);

        let drained = outbox.drain();
        assert_eq!(outbox.stats().queued_droppable, 0);
        assert_eq!(outbox.stats().queued_droppable_bytes, 0);
        assert_eq!(
            drained,
            vec![
                SizedMessage::Phase(SessionPhase::Connected),
                SizedMessage::Frame { id: 2, bytes: 40 },
                SizedMessage::Frame { id: 3, bytes: 50 },
            ]
        );
    }

    #[test]
    fn outbox_try_enqueue_without_eviction_preserves_existing_frames_when_full() {
        let mut outbox = Outbox::<SizedMessage>::new(4, 2, Some(100));
        assert!(outbox.try_enqueue_without_eviction(SizedMessage::Frame { id: 1, bytes: 40 }));
        assert!(outbox.try_enqueue_without_eviction(SizedMessage::Frame { id: 2, bytes: 40 }));
        // Count cap reached -> rejected without evicting id=1 or incrementing dropped_droppable.
        assert!(!outbox.try_enqueue_without_eviction(SizedMessage::Frame { id: 3, bytes: 0 }));
        assert_eq!(
            outbox.stats(),
            OutboxStats {
                queued_droppable: 2,
                queued_droppable_bytes: 80,
                dropped_droppable: 0,
            }
        );

        // Byte cap reached with count capacity remaining -> rejected without eviction.
        let mut byte_capped = Outbox::<SizedMessage>::new(4, 4, Some(50));
        assert!(byte_capped.try_enqueue_without_eviction(SizedMessage::Frame { id: 1, bytes: 40 }));
        assert!(!byte_capped.try_enqueue_without_eviction(SizedMessage::Frame { id: 2, bytes: 20 }));
        assert_eq!(
            byte_capped.drain(),
            vec![SizedMessage::Frame { id: 1, bytes: 40 }]
        );

        // Non-droppable structural messages still succeed even when droppable cap is full.
        assert!(outbox.try_enqueue_without_eviction(SizedMessage::Phase(SessionPhase::Connected)));
        assert_eq!(
            outbox.drain(),
            vec![
                SizedMessage::Frame { id: 1, bytes: 40 },
                SizedMessage::Frame { id: 2, bytes: 40 },
                SizedMessage::Phase(SessionPhase::Connected),
            ]
        );
    }

    struct TestSession {
        inner: WebSession<TestMessage>,
        removed: AtomicBool,
    }

    impl Deref for TestSession {
        type Target = WebSession<TestMessage>;

        fn deref(&self) -> &Self::Target {
            &self.inner
        }
    }

    impl ManagedSession for TestSession {
        fn id(&self) -> UserSessionId {
            self.inner.id()
        }

        fn user_id(&self) -> UserId {
            self.inner.user_id()
        }

        fn on_removed(&self) {
            self.removed.store(true, Ordering::SeqCst);
            self.inner.abort();
        }
    }

    #[tokio::test]
    async fn run_stream_loop_exits_and_removes_immediately_on_cancellation() {
        use poem::listener::{Acceptor, Listener, TcpListener};
        use poem::web::websocket::WebSocket;
        use poem::{IntoResponse, Route, Server, handler};
        use sea_orm::Database;
        use tokio::sync::oneshot;
        use uuid::Uuid;
        use warpgate_common::NodeId;
        use warpgate_core::CachedParameter;
        use warpgate_core::rate_limiting::RateLimiterRegistry;
        use warpgate_db_entities::Parameters::{
            self, ConfigMigrationValues, set_config_migration_values,
        };
        use warpgate_db_migrations::migrate_database;

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let rate_limiters = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
        let policy = Arc::new(CachedParameter::new(db.clone(), |db| {
            Box::pin(Parameters::Entity::post_quantum_policy(db))
        }));
        let state = State::new(&db, &rate_limiters, NodeId(Uuid::new_v4()), policy);

        let cancel = CancellationToken::new();
        let server_handle = State::register_node_local_user_session(
            &state,
            Protocol::RemoteBrowser,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(WebSessionHandle(cancel.clone())),
            },
        )
        .await
        .unwrap();
        let session_id = server_handle.lock().await.user_session_id();

        let session = Arc::new(TestSession {
            inner: WebSession::new(
                session_id,
                UserId(Uuid::new_v4()),
                "rbi-target".into(),
                TargetKind::RemoteBrowser,
                server_handle,
                cancel.clone(),
                8,
                8,
            ),
            removed: AtomicBool::new(false),
        });
        let registry: ClientManager<TestSession> = ClientManager::new();
        registry.try_insert(session.clone(), 4).await.unwrap();

        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (finished_tx, finished_rx) = oneshot::channel::<()>();
        let started_tx = Arc::new(Mutex::new(Some(started_tx)));
        let finished_tx = Arc::new(Mutex::new(Some(finished_tx)));

        let session_for_ws = session.clone();
        let registry_for_ws = registry.clone();

        #[handler]
        fn ws_handler(
            ws: WebSocket,
            poem::web::Data(ctx): poem::web::Data<&(
                Arc<TestSession>,
                ClientManager<TestSession>,
                Arc<Mutex<Option<oneshot::Sender<()>>>>,
                Arc<Mutex<Option<oneshot::Sender<()>>>>,
            )>,
        ) -> impl IntoResponse {
            let (session, registry, started_tx, finished_tx) = ctx.clone();
            ws.on_upgrade(move |socket| async move {
                if let Some(tx) = started_tx.lock().await.take() {
                    let _ = tx.send(());
                }
                run_stream_loop(
                    &session,
                    registry,
                    socket,
                    |_| Message::Text("phase".into()),
                    |_| async {},
                )
                .await;
                if let Some(tx) = finished_tx.lock().await.take() {
                    let _ = tx.send(());
                }
            })
        }

        let app = Route::new().at(
            "/ws",
            poem::EndpointExt::data(
                ws_handler,
                (session_for_ws, registry_for_ws, started_tx, finished_tx),
            ),
        );
        let acceptor = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap();
        let addr = *acceptor.local_addr()[0].as_socket_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = Server::new_with_acceptor(acceptor).run(app).await;
        });

        // Keep client WebSocket open so loop exit can only come from cancellation.
        let (_client_ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .unwrap();
        started_rx.await.unwrap();

        let started_at = std::time::Instant::now();
        cancel.cancel();

        tokio::time::timeout(Duration::from_secs(2), finished_rx)
            .await
            .expect("run_stream_loop did not exit promptly on cancellation")
            .unwrap();

        assert!(
            started_at.elapsed() < Duration::from_secs(2),
            "cancellation should bypass the 60s DISCONNECT_GRACE timer"
        );
        assert!(session.removed.load(Ordering::SeqCst));
        assert!(registry.sessions.lock().await.is_empty());

        server_task.abort();
    }

    #[tokio::test]
    async fn run_stream_loop_exits_and_removes_immediately_when_dead() {
        use poem::listener::{Acceptor, Listener, TcpListener};
        use poem::web::websocket::WebSocket;
        use poem::{IntoResponse, Route, Server, handler};
        use sea_orm::Database;
        use tokio::sync::oneshot;
        use uuid::Uuid;
        use warpgate_common::NodeId;
        use warpgate_core::CachedParameter;
        use warpgate_core::rate_limiting::RateLimiterRegistry;
        use warpgate_db_entities::Parameters::{
            self, ConfigMigrationValues, set_config_migration_values,
        };
        use warpgate_db_migrations::migrate_database;

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let rate_limiters = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
        let policy = Arc::new(CachedParameter::new(db.clone(), |db| {
            Box::pin(Parameters::Entity::post_quantum_policy(db))
        }));
        let state = State::new(&db, &rate_limiters, NodeId(Uuid::new_v4()), policy);

        let cancel = CancellationToken::new();
        let server_handle = State::register_node_local_user_session(
            &state,
            Protocol::RemoteBrowser,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(WebSessionHandle(cancel.clone())),
            },
        )
        .await
        .unwrap();
        let session_id = server_handle.lock().await.user_session_id();

        let session = Arc::new(TestSession {
            inner: WebSession::new(
                session_id,
                UserId(Uuid::new_v4()),
                "rbi-target".into(),
                TargetKind::RemoteBrowser,
                server_handle,
                cancel,
                8,
                8,
            ),
            removed: AtomicBool::new(false),
        });
        let registry: ClientManager<TestSession> = ClientManager::new();
        registry.try_insert(session.clone(), 4).await.unwrap();

        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (finished_tx, finished_rx) = oneshot::channel::<()>();
        let started_tx = Arc::new(Mutex::new(Some(started_tx)));
        let finished_tx = Arc::new(Mutex::new(Some(finished_tx)));

        let session_for_ws = session.clone();
        let registry_for_ws = registry.clone();

        #[handler]
        fn ws_handler(
            ws: WebSocket,
            poem::web::Data(ctx): poem::web::Data<&(
                Arc<TestSession>,
                ClientManager<TestSession>,
                Arc<Mutex<Option<oneshot::Sender<()>>>>,
                Arc<Mutex<Option<oneshot::Sender<()>>>>,
            )>,
        ) -> impl IntoResponse {
            let (session, registry, started_tx, finished_tx) = ctx.clone();
            ws.on_upgrade(move |socket| async move {
                if let Some(tx) = started_tx.lock().await.take() {
                    let _ = tx.send(());
                }
                run_stream_loop(
                    &session,
                    registry,
                    socket,
                    |_| Message::Text("phase".into()),
                    |_| async {},
                )
                .await;
                if let Some(tx) = finished_tx.lock().await.take() {
                    let _ = tx.send(());
                }
            })
        }

        let app = Route::new().at(
            "/ws",
            poem::EndpointExt::data(
                ws_handler,
                (session_for_ws, registry_for_ws, started_tx, finished_tx),
            ),
        );
        let acceptor = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap();
        let addr = *acceptor.local_addr()[0].as_socket_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = Server::new_with_acceptor(acceptor).run(app).await;
        });

        let (_client_ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .unwrap();
        started_rx.await.unwrap();

        // Mark session dead without cancelling the token first.
        session.end(CloseReason::Disconnected, None).await;

        tokio::time::timeout(Duration::from_secs(2), finished_rx)
            .await
            .expect("run_stream_loop did not exit promptly when session ended")
            .unwrap();

        assert!(session.disconnect_timer.lock().await.is_none());
        assert!(session.removed.load(Ordering::SeqCst));
        assert!(registry.sessions.lock().await.is_empty());

        server_task.abort();
    }

    #[tokio::test]
    async fn run_stream_loop_waits_for_closed_phase_and_sends_close_frame_on_cancel() {
        use poem::listener::{Acceptor, Listener, TcpListener};
        use poem::web::websocket::WebSocket;
        use poem::{IntoResponse, Route, Server, handler};
        use sea_orm::Database;
        use tokio::sync::oneshot;
        use tokio_tungstenite::tungstenite::Message as ClientMessage;
        use uuid::Uuid;
        use warpgate_common::NodeId;
        use warpgate_core::CachedParameter;
        use warpgate_core::rate_limiting::RateLimiterRegistry;
        use warpgate_db_entities::Parameters::{
            self, ConfigMigrationValues, set_config_migration_values,
        };
        use warpgate_db_migrations::migrate_database;

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        migrate_database(&db).await.unwrap();

        let rate_limiters = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
        let policy = Arc::new(CachedParameter::new(db.clone(), |db| {
            Box::pin(Parameters::Entity::post_quantum_policy(db))
        }));
        let state = State::new(&db, &rate_limiters, NodeId(Uuid::new_v4()), policy);

        let cancel = CancellationToken::new();
        let server_handle = State::register_node_local_user_session(
            &state,
            Protocol::Ssh,
            UserSessionStateInit {
                remote_address: None,
                handle: Box::new(WebSessionHandle(cancel.clone())),
            },
        )
        .await
        .unwrap();
        let session_id = server_handle.lock().await.user_session_id();

        let session = Arc::new(TestSession {
            inner: WebSession::new(
                session_id,
                UserId(Uuid::new_v4()),
                "ssh-target".into(),
                TargetKind::Ssh,
                server_handle,
                cancel.clone(),
                8,
                8,
            ),
            removed: AtomicBool::new(false),
        });
        let registry: ClientManager<TestSession> = ClientManager::new();
        registry.try_insert(session.clone(), 4).await.unwrap();

        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (finished_tx, finished_rx) = oneshot::channel::<()>();
        let started_tx = Arc::new(Mutex::new(Some(started_tx)));
        let finished_tx = Arc::new(Mutex::new(Some(finished_tx)));

        let session_for_ws = session.clone();
        let registry_for_ws = registry.clone();

        #[handler]
        fn ws_handler(
            ws: WebSocket,
            poem::web::Data(ctx): poem::web::Data<&(
                Arc<TestSession>,
                ClientManager<TestSession>,
                Arc<Mutex<Option<oneshot::Sender<()>>>>,
                Arc<Mutex<Option<oneshot::Sender<()>>>>,
            )>,
        ) -> impl IntoResponse {
            let (session, registry, started_tx, finished_tx) = ctx.clone();
            ws.on_upgrade(move |socket| async move {
                if let Some(tx) = started_tx.lock().await.take() {
                    let _ = tx.send(());
                }
                run_stream_loop(
                    &session,
                    registry,
                    socket,
                    |msg| Message::Text(format!("{:?}", msg.0)),
                    |_| async {},
                )
                .await;
                if let Some(tx) = finished_tx.lock().await.take() {
                    let _ = tx.send(());
                }
            })
        }

        let app = Route::new().at(
            "/ws",
            poem::EndpointExt::data(
                ws_handler,
                (session_for_ws, registry_for_ws, started_tx, finished_tx),
            ),
        );
        let acceptor = TcpListener::bind("127.0.0.1:0")
            .into_acceptor()
            .await
            .unwrap();
        let addr = *acceptor.local_addr()[0].as_socket_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = Server::new_with_acceptor(acceptor).run(app).await;
        });

        let (mut client_ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .unwrap();
        started_rx.await.unwrap();

        // Simulate `DELETE /sessions/{id}`: cancel fires first, then lifecycle teardown
        // enqueues `SessionPhase::Closed` shortly afterward.
        let session_for_end = session.clone();
        cancel.cancel();
        let end_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            session_for_end.end(CloseReason::Disconnected, None).await;
        });

        let first = tokio::time::timeout(Duration::from_secs(2), client_ws.next())
            .await
            .expect("timed out waiting for closed phase frame")
            .expect("stream ended before closed phase frame")
            .unwrap();
        match first {
            ClientMessage::Text(text) => {
                assert_eq!(
                    text,
                    format!(
                        "{:?}",
                        SessionPhase::Closed {
                            reason: CloseReason::Disconnected,
                            message: None,
                        }
                    )
                );
            }
            other => panic!("expected Text closed phase frame, got {other:?}"),
        }

        let second = tokio::time::timeout(Duration::from_secs(2), client_ws.next())
            .await
            .expect("timed out waiting for websocket Close frame")
            .expect("stream ended before websocket Close frame")
            .unwrap();
        assert!(
            matches!(second, ClientMessage::Close(_)),
            "expected Close frame after closed phase, got {second:?}"
        );

        end_task.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), finished_rx)
            .await
            .expect("run_stream_loop did not exit promptly after close drain")
            .unwrap();

        assert!(session.removed.load(Ordering::SeqCst));
        assert!(registry.sessions.lock().await.is_empty());

        server_task.abort();
    }
}
