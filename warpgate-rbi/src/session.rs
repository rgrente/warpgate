use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use warpgate_common::{RemoteBrowserSessionLimits, UserId, UserSessionId};
use warpgate_core::WarpgateServerHandle;
use warpgate_db_entities::Target::TargetKind;
use warpgate_web_clients_common::{ManagedSession, WebSession};

use crate::audit::SessionRevokeReason;
use crate::media::{DEFAULT_MAX_BUFFERED_FRAME_BYTES, DEFAULT_MAX_BUFFERED_FRAMES};
use crate::protocol::{RbiClientMessage, RbiServerMessage};

/// Maximum queued inbound client input messages before shedding excess pointer moves.
pub const INPUT_CHANNEL_CAPACITY: usize = 256;

/// Session-duration and idle-inactivity timer limits enforced by [`run_limit_timers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RbiSessionTimers {
    pub max_duration: Option<Duration>,
    pub idle_timeout: Option<Duration>,
}

impl RbiSessionTimers {
    pub fn from_limits(limits: &RemoteBrowserSessionLimits) -> Self {
        Self {
            max_duration: limits
                .max_duration_seconds
                .map(|s| Duration::from_secs(u64::from(s))),
            idle_timeout: limits
                .idle_timeout_seconds
                .map(|s| Duration::from_secs(u64::from(s))),
        }
    }
}

/// Live RBI session held in [`crate::RbiClientManager`], wrapping `WebSession<RbiServerMessage>`.
pub struct RbiSession {
    core: WebSession<RbiServerMessage>,
    input_tx: OnceLock<mpsc::Sender<RbiClientMessage>>,
    activity_tx: watch::Sender<Instant>,
    revoke_reason: Mutex<Option<SessionRevokeReason>>,
    latest_navigation_state: Mutex<Option<(String, bool, bool)>>,
    user_closed: AtomicBool,
    dropped_frames: AtomicU64,
}

impl RbiSession {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: UserSessionId,
        user_id: UserId,
        target_name: String,
        target_kind: TargetKind,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        cancel: CancellationToken,
        max_buffered_frames: usize,
        max_buffered_frame_bytes: usize,
    ) -> Self {
        let frame_cap = max_buffered_frames.max(1);
        let byte_cap = max_buffered_frame_bytes.max(1);
        let (activity_tx, _rx) = watch::channel(Instant::now());
        Self {
            core: WebSession::new_with_byte_cap(
                id,
                user_id,
                target_name,
                target_kind,
                server_handle,
                cancel,
                frame_cap.saturating_add(16),
                frame_cap,
                Some(byte_cap),
            ),
            input_tx: OnceLock::new(),
            activity_tx,
            revoke_reason: Mutex::new(None),
            latest_navigation_state: Mutex::new(None),
            user_closed: AtomicBool::new(false),
            dropped_frames: AtomicU64::new(0),
        }
    }

    pub fn with_default_buffers(
        id: UserSessionId,
        user_id: UserId,
        target_name: String,
        target_kind: TargetKind,
        server_handle: Arc<Mutex<WarpgateServerHandle>>,
        cancel: CancellationToken,
    ) -> Self {
        Self::new(
            id,
            user_id,
            target_name,
            target_kind,
            server_handle,
            cancel,
            DEFAULT_MAX_BUFFERED_FRAMES,
            DEFAULT_MAX_BUFFERED_FRAME_BYTES,
        )
    }

    /// Binds the inbound client-input channel consumed by the CDP driver task.
    pub fn bind_input(&self, input_tx: mpsc::Sender<RbiClientMessage>) {
        let _ = self.input_tx.set(input_tx);
    }

    /// Subscribes to user-activity timestamps for the `idle_timeout` enforcement loop.
    pub fn subscribe_activity(&self) -> watch::Receiver<Instant> {
        self.activity_tx.subscribe()
    }

    /// Records real user interaction (resets `idle_timeout`).
    pub fn record_activity(&self) {
        let _ = self.activity_tx.send(Instant::now());
    }

    /// Forwards a validated [`RbiClientMessage`] to the CDP driver task.
    ///
    /// Updates user activity iff `msg.is_user_activity()` is true (`Ping` never resets `idle_timeout`).
    pub fn send_input(&self, msg: RbiClientMessage) {
        if msg.is_user_activity() {
            self.record_activity();
        }
        if let Some(tx) = self.input_tx.get() {
            // Non-blocking try_send prevents a stalled backend from blocking the WS read loop.
            let _ = tx.try_send(msg);
        }
    }

    /// Pushes a droppable frame into the bounded drop-oldest outbox, returning the number of frames
    /// shed due to frame-count or byte-budget backpressure.
    ///
    /// Eviction and byte/frame accounting occur atomically inside the outbox lock on both enqueue
    /// and drain, preventing counter drift across WebSocket disconnects or mid-batch send errors.
    pub async fn push_frame(&self, frame: RbiServerMessage) -> u64 {
        let dropped = self.core.push_counted(frame).await;
        if dropped > 0 {
            self.dropped_frames.fetch_add(dropped, Ordering::Relaxed);
        }
        dropped
    }

    /// Total frames dropped due to slow-client backpressure or oversized payloads.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped_frames.load(Ordering::Relaxed)
    }

    /// Marks that the owning user explicitly closed this session (e.g. `DELETE /sessions/:id`).
    pub fn mark_user_closed(&self) {
        self.user_closed.store(true, Ordering::SeqCst);
    }

    pub fn is_user_closed(&self) -> bool {
        self.user_closed.load(Ordering::SeqCst)
    }

    /// Marks an explicit revocation or expiry reason (first reason wins) and cancels the session.
    pub async fn revoke(&self, reason: SessionRevokeReason) {
        {
            let mut guard = self.revoke_reason.lock().await;
            if guard.is_none() {
                *guard = Some(reason);
            }
        }
        self.core.abort();
    }

    /// Returns the recorded revocation reason, if any.
    pub async fn revoke_reason(&self) -> Option<SessionRevokeReason> {
        *self.revoke_reason.lock().await
    }

    /// Caches the latest top-level navigation state for replay on WebSocket attach/reconnect.
    pub async fn set_latest_navigation_state(
        &self,
        url: String,
        can_go_back: bool,
        can_go_forward: bool,
    ) {
        *self.latest_navigation_state.lock().await = Some((url, can_go_back, can_go_forward));
    }

    /// Replays the latest cached [`RbiServerMessage::NavigationState`], if any, to a newly
    /// attached or reconnected viewer WebSocket.
    pub async fn replay_navigation_state(&self) {
        let state = self.latest_navigation_state.lock().await.clone();
        if let Some((url, can_go_back, can_go_forward)) = state {
            self.core
                .push(RbiServerMessage::NavigationState {
                    url,
                    can_go_back,
                    can_go_forward,
                })
                .await;
        }
    }
}

impl Deref for RbiSession {
    type Target = WebSession<RbiServerMessage>;

    fn deref(&self) -> &Self::Target {
        &self.core
    }
}

impl ManagedSession for RbiSession {
    fn id(&self) -> UserSessionId {
        self.core.id()
    }

    fn user_id(&self) -> UserId {
        self.core.user_id()
    }

    fn on_removed(&self) {
        self.core.abort();
    }
}

/// Runs `session_limits.max_duration` and `idle_timeout` enforcement timers until either timer
/// fires or `session.cancellation()` is cancelled.
///
/// On expiry, pushes an informative [`RbiServerMessage::Error`], records the revocation reason,
/// and cancels the session immediately.
pub async fn run_limit_timers(session: Arc<RbiSession>, timers: RbiSessionTimers) {
    let cancel = session.cancellation().clone();
    let started_at = Instant::now();
    let max_deadline = timers.max_duration.map(|d| started_at + d);
    let mut activity_rx = session.subscribe_activity();

    loop {
        let idle_deadline = timers.idle_timeout.map(|d| *activity_rx.borrow() + d);

        let max_sleep = async {
            match max_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };

        let idle_sleep = async {
            match idle_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };

        tokio::select! {
            biased;

            () = cancel.cancelled() => break,

            () = max_sleep => {
                session
                    .push(RbiServerMessage::Error {
                        message: "Session reached maximum duration limit.".to_owned(),
                    })
                    .await;
                session.revoke(SessionRevokeReason::MaxDurationExceeded).await;
                break;
            }

            () = idle_sleep => {
                if let Some(idle_timeout) = timers.idle_timeout {
                    let latest = *activity_rx.borrow();
                    if Instant::now().saturating_duration_since(latest) < idle_timeout {
                        continue;
                    }
                }
                session
                    .push(RbiServerMessage::Error {
                        message: "Session closed due to inactivity timeout.".to_owned(),
                    })
                    .await;
                session.revoke(SessionRevokeReason::IdleTimeoutExceeded).await;
                break;
            }

            changed = activity_rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
        }
    }
}
