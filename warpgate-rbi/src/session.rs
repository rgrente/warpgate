use std::collections::HashMap;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, RwLock as StdRwLock};
use std::time::{Duration, Instant as StdInstant};

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use uuid::Uuid;
use warpgate_common::{
    RemoteBrowserSessionLimits, RemoteBrowserTransferPolicy, UserId, UserSessionId,
};
use warpgate_core::WarpgateServerHandle;
use warpgate_db_entities::Target::TargetKind;
use warpgate_rbi_broker::{
    AsyncByteStream, BrokerError, GuestFileTransferRequest, GuestFileTransferResponse, read_frame,
    write_frame,
};
use warpgate_web_clients_common::{ManagedSession, WebSession};

use crate::audit::{
    FileTransferAuditDetails, FileTransferBlockReason, FileTransferDirection, IcapAuditStatus,
    SessionRevokeReason, emit_file_transfer_blocked,
};
use crate::cdp::CdpDriver;
use crate::file_transfer::{
    ConsumedDownload, FileTransferRejection, SessionFileSas, sanitize_transfer_filename,
};
use crate::media::{DEFAULT_MAX_BUFFERED_FRAME_BYTES, DEFAULT_MAX_BUFFERED_FRAMES};
use crate::policy::{PolicyEventSink, SessionMetadata};
use crate::protocol::{RbiClientMessage, RbiServerMessage, TransferChannel};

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

/// TTL for a pending intercepted `<input type="file">` chooser request (5 minutes).
pub const PENDING_FILE_CHOOSER_TTL: Duration = Duration::from_secs(300);
/// Delay before issuing `CleanupUpload` on the guest after `DOM.setFileInputFiles`.
pub const GUEST_UPLOAD_CLEANUP_DELAY: Duration = Duration::from_secs(60);
/// Maximum concurrent in-flight browser downloads tracked per session.
pub const MAX_IN_FLIGHT_DOWNLOADS: usize = 32;

/// Connector opening a fresh host-initiated file-transfer RPC stream (`vsock:3131` or QUIC `0x05`).
#[async_trait]
pub trait GuestFileTransferConnector: Send + Sync {
    async fn open(&self) -> Result<Box<dyn AsyncByteStream>, BrokerError>;
}

/// Local UDS connector bridged by `warpgate-rbi-broker` to guest `vsock:3131`.
#[cfg(unix)]
pub struct LocalUdsFileTransferConnector {
    uds_path: PathBuf,
}

#[cfg(unix)]
impl LocalUdsFileTransferConnector {
    pub const fn new(uds_path: PathBuf) -> Self {
        Self { uds_path }
    }
}

#[cfg(unix)]
#[async_trait]
impl GuestFileTransferConnector for LocalUdsFileTransferConnector {
    async fn open(&self) -> Result<Box<dyn AsyncByteStream>, BrokerError> {
        let stream = tokio::net::UnixStream::connect(&self.uds_path).await?;
        Ok(Box::new(stream))
    }
}

/// Remote QUIC+mTLS connector opening host-initiated `0x05` `FileTransferTunnel` streams.
pub struct RemoteQuicFileTransferConnector {
    client: Arc<crate::remote_broker::RemoteQuicBrokerClient>,
    session_id: Uuid,
}

impl RemoteQuicFileTransferConnector {
    pub const fn new(
        client: Arc<crate::remote_broker::RemoteQuicBrokerClient>,
        session_id: Uuid,
    ) -> Self {
        Self { client, session_id }
    }
}

#[async_trait]
impl GuestFileTransferConnector for RemoteQuicFileTransferConnector {
    async fn open(&self) -> Result<Box<dyn AsyncByteStream>, BrokerError> {
        let stream = self
            .client
            .open_file_transfer_stream(self.session_id)
            .await?;
        Ok(Box::new(stream))
    }
}

#[derive(Debug, Clone)]
pub struct PendingFileChooser {
    pub request_id: Uuid,
    pub cdp_session_id: Option<String>,
    pub backend_node_id: i64,
    pub multiple: bool,
    pub created_at: StdInstant,
}

/// Result returned when an upload passes the SAS inspection pipeline and is attached to Chromium.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileUploadSuccess {
    pub transfer_id: Uuid,
    pub sha256: String,
    pub size_bytes: u64,
    pub detected_mime: String,
    pub filename: String,
}

/// Error returned when an upload fails policy, validation, inspection, or guest handoff.
#[derive(Debug, Clone)]
pub enum FileUploadError {
    PolicyDisabled,
    ChooserExpired,
    InvalidRequest(String),
    Rejected(FileTransferRejection),
    GuestUnavailable(String),
    SessionClosed,
}

/// Live session-scoped file transfer coordinator bound to [`RbiSession`].
pub struct RbiFileTransferHandle {
    sas: Arc<SessionFileSas>,
    policy: RemoteBrowserTransferPolicy,
    metadata: SessionMetadata,
    driver: Arc<CdpDriver>,
    connector: Option<Arc<dyn GuestFileTransferConnector>>,
    policy_event_sink: Option<PolicyEventSink>,
    cancel: CancellationToken,
    session: Arc<RbiSession>,
    pending_chooser: Mutex<Option<PendingFileChooser>>,
    in_flight_downloads: Mutex<HashMap<String, String>>,
    cleanup_delay: Duration,
}

impl RbiFileTransferHandle {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sas: Arc<SessionFileSas>,
        policy: RemoteBrowserTransferPolicy,
        metadata: SessionMetadata,
        driver: Arc<CdpDriver>,
        connector: Option<Arc<dyn GuestFileTransferConnector>>,
        policy_event_sink: Option<PolicyEventSink>,
        cancel: CancellationToken,
        session: Arc<RbiSession>,
    ) -> Self {
        Self {
            sas,
            policy,
            metadata,
            driver,
            connector,
            policy_event_sink,
            cancel,
            session,
            pending_chooser: Mutex::new(None),
            in_flight_downloads: Mutex::new(HashMap::new()),
            cleanup_delay: GUEST_UPLOAD_CLEANUP_DELAY,
        }
    }

    #[must_use]
    pub const fn with_cleanup_delay(mut self, delay: Duration) -> Self {
        self.cleanup_delay = delay;
        self
    }

    pub fn sas(&self) -> &Arc<SessionFileSas> {
        &self.sas
    }

    pub const fn policy(&self) -> &RemoteBrowserTransferPolicy {
        &self.policy
    }

    fn record_policy_event(
        &self,
        allowed: bool,
        direction: FileTransferDirection,
        sha256: &str,
        size_bytes: u64,
        detected_mime: &str,
        verdict: &str,
    ) {
        if let Some(sink) = &self.policy_event_sink {
            let event = if allowed {
                "file_transfer_allowed"
            } else {
                "file_transfer_blocked"
            };
            let detail = format!(
                "{} sha256={} size={} mime={} {}",
                direction.as_str(),
                sha256,
                size_bytes,
                detected_mime,
                verdict
            );
            sink.emit(event, &detail);
        }
    }

    /// Registers a pending intercepted `<input type="file">` chooser and notifies the viewer UI.
    pub async fn register_file_chooser(
        &self,
        cdp_session_id: Option<String>,
        backend_node_id: Option<i64>,
        multiple: bool,
    ) {
        let Some(backend_node_id) = backend_node_id else {
            warn!(
                session_id = %self.metadata.session_id,
                "Ignoring Page.fileChooserOpened without backendNodeId"
            );
            return;
        };
        let request_id = Uuid::new_v4();
        *self.pending_chooser.lock().await = Some(PendingFileChooser {
            request_id,
            cdp_session_id,
            backend_node_id,
            multiple,
            created_at: StdInstant::now(),
        });
        self.session
            .push(RbiServerMessage::FileChooserRequested {
                request_id,
                multiple,
                accept: Vec::new(),
                max_file_size_bytes: self.policy.file_transfer.max_file_size_bytes,
                allowed_mime_types: self.policy.file_transfer.allowed_mime_types.clone(),
            })
            .await;
    }

    pub async fn cancel_file_chooser(&self, request_id: Uuid) {
        let mut guard = self.pending_chooser.lock().await;
        if guard.as_ref().is_some_and(|c| c.request_id == request_id) {
            *guard = None;
        }
    }

    pub async fn dismiss_download(&self, transfer_id: Uuid) -> bool {
        self.sas.dismiss_download(transfer_id).await
    }

    pub async fn take_download(&self, transfer_id: Uuid) -> Option<ConsumedDownload> {
        self.sas.take_download_for_serve(transfer_id).await
    }

    pub async fn record_download_begin(&self, guid: String, suggested_filename: String) {
        let mut guard = self.in_flight_downloads.lock().await;
        if guard.len() >= MAX_IN_FLIGHT_DOWNLOADS {
            let _ = self.driver.cancel_download(&guid, None).await;
            return;
        }
        guard.insert(guid, sanitize_transfer_filename(&suggested_filename));
    }

    /// Inspects `Browser.downloadProgress` for early oversized-download cancellation and
    /// unexpected Chromium-initiated cancellations (logged at `warn!` and surfaced via
    /// `RbiServerMessage::FileTransferError`).
    /// Returns `Some(filename)` when `state == "completed"` and ready for pull.
    pub async fn handle_download_progress(
        &self,
        guid: &str,
        state: &str,
        total_bytes: u64,
        received_bytes: u64,
    ) -> Option<String> {
        if state.eq_ignore_ascii_case("canceled") || state.eq_ignore_ascii_case("cancelled") {
            let Some(filename) = self.in_flight_downloads.lock().await.remove(guid) else {
                debug!(
                    session_id = %self.metadata.session_id,
                    guid,
                    state,
                    total_bytes,
                    received_bytes,
                    "Ignoring canceled event for untracked or already-canceled RBI download"
                );
                return None;
            };
            warn!(
                session_id = %self.metadata.session_id,
                guid,
                filename = %filename,
                state,
                total_bytes,
                received_bytes,
                "Chromium canceled in-flight RBI download"
            );
            self.session
                .push(RbiServerMessage::FileTransferError {
                    channel: TransferChannel::Download,
                    reason: FileTransferBlockReason::GuestTransferFailed
                        .as_str()
                        .to_owned(),
                    filename: Some(filename),
                })
                .await;
            return None;
        }

        let max_bytes = self.policy.file_transfer.max_file_size_bytes;
        let observed = total_bytes.max(received_bytes);
        if observed > max_bytes {
            let filename = self
                .in_flight_downloads
                .lock()
                .await
                .remove(guid)
                .unwrap_or_else(|| "download.bin".to_owned());
            let _ = self.driver.cancel_download(guid, None).await;
            emit_file_transfer_blocked(
                &self.metadata,
                &FileTransferAuditDetails {
                    direction: FileTransferDirection::Download,
                    transfer_id: Uuid::new_v4(),
                    sha256: "",
                    size_bytes: observed,
                    detected_mime: "",
                    filename: &filename,
                    icap_status: IcapAuditStatus::Skipped,
                    icap_profile: self.policy.file_transfer.icap_profile.as_deref(),
                },
                FileTransferBlockReason::SizeLimitExceeded,
                None,
            );
            self.record_policy_event(
                false,
                FileTransferDirection::Download,
                "",
                observed,
                "",
                FileTransferBlockReason::SizeLimitExceeded.as_str(),
            );
            self.session
                .push(RbiServerMessage::TransferBlocked {
                    channel: TransferChannel::Download,
                })
                .await;
            self.session
                .push(RbiServerMessage::FileTransferError {
                    channel: TransferChannel::Download,
                    reason: FileTransferBlockReason::SizeLimitExceeded
                        .as_str()
                        .to_owned(),
                    filename: Some(filename),
                })
                .await;
            return None;
        }

        if state.eq_ignore_ascii_case("completed") {
            let filename = self
                .in_flight_downloads
                .lock()
                .await
                .remove(guid)
                .unwrap_or_else(|| "download.bin".to_owned());
            return Some(filename);
        }

        None
    }

    /// Runs the full upload pipeline: verify pending chooser -> SAS 4-stage inspection ->
    /// `StageUpload` via `vsock:3131` -> CDP `DOM.setFileInputFiles` -> immediate host unlink ->
    /// delayed guest `CleanupUpload`.
    pub async fn handle_upload<R>(
        &self,
        request_id: Uuid,
        raw_filename: &str,
        reader: R,
    ) -> Result<FileUploadSuccess, FileUploadError>
    where
        R: tokio::io::AsyncRead + Unpin,
    {
        if !self.policy.upload {
            return Err(FileUploadError::PolicyDisabled);
        }
        if self.cancel.is_cancelled() || self.sas.is_closed().await {
            return Err(FileUploadError::SessionClosed);
        }

        let chooser = {
            let guard = self.pending_chooser.lock().await;
            let Some(c) = guard.as_ref() else {
                return Err(FileUploadError::ChooserExpired);
            };
            if c.request_id != request_id {
                return Err(FileUploadError::InvalidRequest(
                    "upload request_id does not match active file chooser".to_owned(),
                ));
            }
            if c.created_at.elapsed() > PENDING_FILE_CHOOSER_TTL {
                drop(guard);
                *self.pending_chooser.lock().await = None;
                return Err(FileUploadError::ChooserExpired);
            }
            c.clone()
        };

        let Some(connector) = &self.connector else {
            return Err(FileUploadError::GuestUnavailable(
                "file-transfer guest channel is not available".to_owned(),
            ));
        };

        let verified = match self
            .sas
            .inspect_stream(
                FileTransferDirection::Upload,
                raw_filename,
                reader,
                &self.cancel,
            )
            .await
        {
            Ok(v) => v,
            Err(rej) => {
                self.record_policy_event(
                    false,
                    FileTransferDirection::Upload,
                    &rej.sha256,
                    rej.size_bytes,
                    &rej.detected_mime,
                    rej.reason.as_str(),
                );
                self.session
                    .push(RbiServerMessage::FileTransferError {
                        channel: TransferChannel::Upload,
                        reason: rej.reason.as_str().to_owned(),
                        filename: Some(rej.filename.clone()),
                    })
                    .await;
                return Err(FileUploadError::Rejected(rej));
            }
        };

        // Stream verified bytes to guest via host-initiated StageUpload RPC.
        let mut guest_stream = connector.open().await.map_err(|err| {
            FileUploadError::GuestUnavailable(format!("failed opening guest ft stream: {err}"))
        })?;
        write_frame(
            &mut guest_stream,
            &GuestFileTransferRequest::StageUpload {
                transfer_id: verified.transfer_id,
                filename: verified.filename.clone(),
                size_bytes: verified.size_bytes,
            },
        )
        .await
        .map_err(|err| FileUploadError::GuestUnavailable(err.to_string()))?;

        let mut file = tokio::fs::File::open(&verified.path)
            .await
            .map_err(|err| FileUploadError::GuestUnavailable(err.to_string()))?;
        let copy_res = tokio::io::copy(&mut file, &mut guest_stream).await;
        drop(file);
        if let Err(err) = copy_res {
            return Err(FileUploadError::GuestUnavailable(format!(
                "failed streaming upload to guest: {err}"
            )));
        }
        use tokio::io::AsyncWriteExt;
        guest_stream
            .flush()
            .await
            .map_err(|err| FileUploadError::GuestUnavailable(err.to_string()))?;

        let resp: Option<GuestFileTransferResponse> =
            read_frame(&mut guest_stream).await.map_err(|err| {
                FileUploadError::GuestUnavailable(format!("failed reading StageUpload ack: {err}"))
            })?;
        let guest_path = match resp {
            Some(GuestFileTransferResponse::UploadStaged { guest_path }) => guest_path,
            Some(GuestFileTransferResponse::Error { code, message }) => {
                return Err(FileUploadError::GuestUnavailable(format!(
                    "guest rejected StageUpload ({code:?}): {message}"
                )));
            }
            other => {
                return Err(FileUploadError::GuestUnavailable(format!(
                    "unexpected StageUpload response: {other:?}"
                )));
            }
        };

        // Attach staged guest file via CDP DOM.setFileInputFiles and consume chooser.
        let guest_path_str = guest_path.to_string_lossy().into_owned();
        if let Err(err) = self
            .driver
            .set_file_input_files(
                chooser.backend_node_id,
                &[guest_path_str],
                chooser.cdp_session_id.as_deref(),
            )
            .await
        {
            let transfer_id = verified.transfer_id;
            let sha256 = verified.sha256.clone();
            let size_bytes = verified.size_bytes;
            let detected_mime = verified.detected_mime.clone();
            let filename = verified.filename.clone();
            let icap_status = verified.icap_status;
            // Best-effort immediate guest cleanup so no orphan staged file remains in guest tmpfs.
            if let Ok(mut cleanup_stream) = connector.open().await {
                let _ = write_frame(
                    &mut cleanup_stream,
                    &GuestFileTransferRequest::CleanupUpload { transfer_id },
                )
                .await;
                let _ = read_frame::<_, GuestFileTransferResponse>(&mut cleanup_stream).await;
            }
            emit_file_transfer_blocked(
                &self.metadata,
                &FileTransferAuditDetails {
                    direction: FileTransferDirection::Upload,
                    transfer_id,
                    sha256: &sha256,
                    size_bytes,
                    detected_mime: &detected_mime,
                    filename: &filename,
                    icap_status,
                    icap_profile: self.policy.file_transfer.icap_profile.as_deref(),
                },
                FileTransferBlockReason::GuestTransferFailed,
                None,
            );
            self.record_policy_event(
                false,
                FileTransferDirection::Upload,
                &sha256,
                size_bytes,
                &detected_mime,
                FileTransferBlockReason::GuestTransferFailed.as_str(),
            );
            verified.delete_now();
            return Err(FileUploadError::GuestUnavailable(format!(
                "CDP DOM.setFileInputFiles failed: {err}"
            )));
        }
        {
            let mut guard = self.pending_chooser.lock().await;
            if guard.as_ref().is_some_and(|c| c.request_id == request_id) {
                *guard = None;
            }
        }

        let transfer_id = verified.transfer_id;
        let sha256 = verified.sha256.clone();
        let size_bytes = verified.size_bytes;
        let detected_mime = verified.detected_mime.clone();
        let filename = verified.filename.clone();
        // Immediately wipe host `.verified` staging file after handoff to guest.
        verified.delete_now();

        self.record_policy_event(
            true,
            FileTransferDirection::Upload,
            &sha256,
            size_bytes,
            &detected_mime,
            "allowed",
        );

        // Schedule best-effort guest `CleanupUpload` after Chromium reads the staged file.
        let cleanup_connector = Arc::clone(connector);
        let cleanup_delay = self.cleanup_delay;
        let cancel_clone = self.cancel.clone();
        tokio::spawn(async move {
            tokio::select! {
                () = tokio::time::sleep(cleanup_delay) => {}
                () = cancel_clone.cancelled() => return,
            }
            if let Ok(mut stream) = cleanup_connector.open().await {
                let _ = write_frame(
                    &mut stream,
                    &GuestFileTransferRequest::CleanupUpload { transfer_id },
                )
                .await;
                let _ = read_frame::<_, GuestFileTransferResponse>(&mut stream).await;
            }
        });

        Ok(FileUploadSuccess {
            transfer_id,
            sha256,
            size_bytes,
            detected_mime,
            filename,
        })
    }

    /// Pulls a completed download from the guest via `PullDownload` (which immediately unlinks the
    /// guest copy), runs the 4-stage SAS inspection pipeline, stores the verified copy for one-shot
    /// owner retrieval, and notifies `WebRbi.svelte` (`DownloadReady` or `FileTransferError`).
    pub async fn pull_and_inspect_download(&self, guid: String, filename: String) {
        if !self.policy.download || self.cancel.is_cancelled() || self.sas.is_closed().await {
            return;
        }
        let Some(connector) = &self.connector else {
            debug!(
                session_id = %self.metadata.session_id,
                "Cannot pull download: guest file-transfer connector unavailable"
            );
            return;
        };

        let mut guest_stream = match connector.open().await {
            Ok(s) => s,
            Err(err) => {
                warn!(
                    session_id = %self.metadata.session_id,
                    error = %err,
                    "Failed opening guest file-transfer stream for PullDownload"
                );
                self.session
                    .push(RbiServerMessage::FileTransferError {
                        channel: TransferChannel::Download,
                        reason: FileTransferBlockReason::GuestTransferFailed
                            .as_str()
                            .to_owned(),
                        filename: Some(filename),
                    })
                    .await;
                return;
            }
        };

        let max_bytes = self.policy.file_transfer.max_file_size_bytes;
        if let Err(err) = write_frame(
            &mut guest_stream,
            &GuestFileTransferRequest::PullDownload { guid, max_bytes },
        )
        .await
        {
            warn!(session_id = %self.metadata.session_id, error = %err, "Failed sending PullDownload");
            return;
        }

        let resp: Option<GuestFileTransferResponse> = match read_frame(&mut guest_stream).await {
            Ok(r) => r,
            Err(err) => {
                warn!(session_id = %self.metadata.session_id, error = %err, "Failed reading PullDownload ack");
                return;
            }
        };
        let size_bytes = match resp {
            Some(GuestFileTransferResponse::DownloadReady { size_bytes, .. }) => size_bytes,
            Some(GuestFileTransferResponse::Error { code, message }) => {
                warn!(
                    session_id = %self.metadata.session_id,
                    ?code,
                    %message,
                    "Guest rejected PullDownload"
                );
                let reason = match code {
                    warpgate_rbi_broker::GuestFileTransferErrorCode::SizeLimitExceeded => {
                        FileTransferBlockReason::SizeLimitExceeded
                    }
                    _ => FileTransferBlockReason::GuestTransferFailed,
                };
                emit_file_transfer_blocked(
                    &self.metadata,
                    &FileTransferAuditDetails {
                        direction: FileTransferDirection::Download,
                        transfer_id: Uuid::new_v4(),
                        sha256: "",
                        size_bytes: 0,
                        detected_mime: "",
                        filename: &filename,
                        icap_status: IcapAuditStatus::Skipped,
                        icap_profile: self.policy.file_transfer.icap_profile.as_deref(),
                    },
                    reason,
                    None,
                );
                self.record_policy_event(
                    false,
                    FileTransferDirection::Download,
                    "",
                    0,
                    "",
                    reason.as_str(),
                );
                self.session
                    .push(RbiServerMessage::TransferBlocked {
                        channel: TransferChannel::Download,
                    })
                    .await;
                self.session
                    .push(RbiServerMessage::FileTransferError {
                        channel: TransferChannel::Download,
                        reason: reason.as_str().to_owned(),
                        filename: Some(filename),
                    })
                    .await;
                return;
            }
            _ => return,
        };

        let bounded_reader = guest_stream.take(size_bytes.min(max_bytes.saturating_add(1)));
        match self
            .sas
            .inspect_stream(
                FileTransferDirection::Download,
                &filename,
                bounded_reader,
                &self.cancel,
            )
            .await
        {
            Ok(verified) => {
                let transfer_id = verified.transfer_id;
                let sha256 = verified.sha256.clone();
                let verified_size = verified.size_bytes;
                let mime_type = verified.detected_mime.clone();
                let safe_name = verified.filename.clone();
                if self.sas.store_download(verified).await.is_ok() {
                    self.record_policy_event(
                        true,
                        FileTransferDirection::Download,
                        &sha256,
                        verified_size,
                        &mime_type,
                        "allowed",
                    );
                    self.session
                        .push(RbiServerMessage::DownloadReady {
                            transfer_id,
                            filename: safe_name,
                            size_bytes: verified_size,
                            mime_type,
                            sha256,
                        })
                        .await;
                }
            }
            Err(rej) => {
                self.record_policy_event(
                    false,
                    FileTransferDirection::Download,
                    &rej.sha256,
                    rej.size_bytes,
                    &rej.detected_mime,
                    rej.reason.as_str(),
                );
                self.session
                    .push(RbiServerMessage::TransferBlocked {
                        channel: TransferChannel::Download,
                    })
                    .await;
                self.session
                    .push(RbiServerMessage::FileTransferError {
                        channel: TransferChannel::Download,
                        reason: rej.reason.as_str().to_owned(),
                        filename: Some(rej.filename),
                    })
                    .await;
            }
        }
    }

    /// Cancels any pending chooser and wipes all session-scoped staged files immediately.
    pub async fn close_and_wipe(&self) {
        *self.pending_chooser.lock().await = None;
        self.in_flight_downloads.lock().await.clear();
        self.sas.close_and_wipe().await;
    }
}

/// Live RBI session held in [`crate::RbiClientManager`], wrapping `WebSession<RbiServerMessage>`.
pub struct RbiSession {
    core: WebSession<RbiServerMessage>,
    input_tx: StdRwLock<mpsc::Sender<RbiClientMessage>>,
    input_rx: StdMutex<Option<mpsc::Receiver<RbiClientMessage>>>,
    file_transfer: Mutex<Option<Arc<RbiFileTransferHandle>>>,
    sas_session_dir: OnceLock<PathBuf>,
    activity_tx: watch::Sender<Instant>,
    revoke_reason: Mutex<Option<SessionRevokeReason>>,
    latest_navigation_state: Mutex<Option<(String, bool, bool)>>,
    transfer_capabilities: Mutex<Option<(bool, bool)>>,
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
        let (input_tx, input_rx) = mpsc::channel(INPUT_CHANNEL_CAPACITY);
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
            input_tx: StdRwLock::new(input_tx),
            input_rx: StdMutex::new(Some(input_rx)),
            file_transfer: Mutex::new(None),
            sas_session_dir: OnceLock::new(),
            activity_tx,
            revoke_reason: Mutex::new(None),
            latest_navigation_state: Mutex::new(None),
            transfer_capabilities: Mutex::new(None),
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

    /// Takes the pre-allocated inbound client-input receiver for consumption by the CDP driver
    /// task, preserving any messages (such as `MediaCapabilities`) queued while the sandbox was
    /// booting.
    pub fn take_input_rx(&self) -> Option<mpsc::Receiver<RbiClientMessage>> {
        self.input_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Replaces the inbound client-input sender (used by tests or custom driver bindings) and
    /// clears any untaken pre-allocated receiver.
    pub fn bind_input(&self, input_tx: mpsc::Sender<RbiClientMessage>) {
        *self
            .input_tx
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = input_tx;
        *self
            .input_rx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Binds the session's controlled file-transfer coordinator.
    pub async fn bind_file_transfer(&self, handle: Arc<RbiFileTransferHandle>) {
        let _ = self
            .sas_session_dir
            .set(handle.sas().session_dir().to_path_buf());
        *self.file_transfer.lock().await = Some(handle);
    }

    /// Returns the session's controlled file-transfer coordinator, if bound.
    pub async fn file_transfer_handle(&self) -> Option<Arc<RbiFileTransferHandle>> {
        self.file_transfer.lock().await.clone()
    }

    /// Clears and wipes the session's controlled file-transfer staging area.
    pub async fn clear_file_transfer(&self) {
        *self.transfer_capabilities.lock().await = None;
        if let Some(handle) = self.file_transfer.lock().await.take() {
            handle.close_and_wipe().await;
        }
        if let Some(dir) = self.sas_session_dir.get() {
            let _ = std::fs::remove_dir_all(dir);
        }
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
        let tx = self
            .input_tx
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        // Non-blocking try_send prevents a stalled backend from blocking the WS read loop.
        let _ = tx.try_send(msg);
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
        self.clear_file_transfer().await;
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

    /// Caches the session's effective file-transfer capabilities for replay on
    /// WebSocket attach/reconnect.
    pub async fn set_transfer_capabilities(&self, upload: bool, download: bool) {
        *self.transfer_capabilities.lock().await = Some((upload, download));
    }

    /// Replays the cached [`RbiServerMessage::TransferCapabilities`], if any, to
    /// a newly attached or reconnected viewer WebSocket.
    pub async fn replay_transfer_capabilities(&self) {
        let caps = *self.transfer_capabilities.lock().await;
        if let Some((upload, download)) = caps {
            self.core
                .push(RbiServerMessage::TransferCapabilities { upload, download })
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
        if let Some(dir) = self.sas_session_dir.get() {
            let _ = std::fs::remove_dir_all(dir);
        }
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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex as StdMutex};

    use tempfile::tempdir;
    use tokio_util::sync::CancellationToken;
    use tracing::Level;
    use tracing::field::{Field, Visit};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use uuid::Uuid;
    use warpgate_common::{
        GlobalParams, Protocol, RemoteBrowserClipboardMode, RemoteBrowserFileTransferPolicy,
        RemoteBrowserTransferPolicy, Secret, TargetId, TargetSessionId, UserId, WarpgateConfig,
        WarpgateConfigStore,
    };
    use warpgate_core::Services;
    use warpgate_db_entities::Parameters::{ConfigMigrationValues, set_config_migration_values};
    use warpgate_db_entities::Target::TargetKind;
    use warpgate_web_clients_common::register_provisional_web_client_session;

    use super::{RbiFileTransferHandle, RbiSession};
    use crate::cdp::{CdpDriver, ChannelCdpTransport};
    use crate::file_transfer::SessionFileSas;
    use crate::policy::SessionMetadata;
    use crate::protocol::{RbiServerMessage, TransferChannel};

    #[derive(Clone, Default)]
    struct WarnCaptureLayer {
        events: Arc<StdMutex<Vec<HashMap<String, String>>>>,
    }

    struct WarnFieldVisitor(HashMap<String, String>);

    impl Visit for WarnFieldVisitor {
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }

        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }
    }

    impl<S: tracing::Subscriber> Layer<S> for WarnCaptureLayer {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            if *event.metadata().level() != Level::WARN {
                return;
            }
            let mut visitor = WarnFieldVisitor(HashMap::new());
            event.record(&mut visitor);
            self.events.lock().unwrap().push(visitor.0);
        }
    }

    #[tokio::test]
    async fn handle_download_progress_logs_warn_and_notifies_ui_on_chromium_cancel() {
        let warn_layer = WarnCaptureLayer::default();
        let captured_warns = Arc::clone(&warn_layer.events);
        let subscriber = tracing_subscriber::registry().with(warn_layer);
        let _guard = tracing::subscriber::set_default(subscriber);

        set_config_migration_values(ConfigMigrationValues::default());
        let tmp = tempdir().unwrap();
        let config_path = tmp.path().join("warpgate.yaml");
        let db_path = tmp.path().join("db.sqlite");
        let mut store = WarpgateConfigStore::default();
        store.database_url = Secret::new(format!("sqlite://{}?mode=rwc", db_path.display()));
        let config = WarpgateConfig { store };
        let params = GlobalParams::new(config_path, false).unwrap();
        let services = Services::new(config, None, params).await.unwrap();

        let cancel = CancellationToken::new();
        let server_handle = register_provisional_web_client_session(
            &services,
            Protocol::RemoteBrowser,
            None,
            &cancel,
        )
        .await
        .unwrap();
        let user_session_id = server_handle.lock().await.user_session_id();
        let session = Arc::new(RbiSession::with_default_buffers(
            user_session_id,
            UserId(Uuid::new_v4()),
            "rbi-target".to_owned(),
            TargetKind::RemoteBrowser,
            server_handle,
            cancel.clone(),
        ));

        let policy = RemoteBrowserTransferPolicy {
            clipboard: RemoteBrowserClipboardMode::Disabled,
            upload: true,
            download: true,
            print: false,
            file_transfer: RemoteBrowserFileTransferPolicy {
                max_file_size_bytes: 1024,
                max_session_total_bytes: 4096,
                max_files_per_session: 10,
                allowed_mime_types: vec!["text/plain".to_owned(), "application/pdf".to_owned()],
                icap_profile: None,
            },
        };
        let metadata = SessionMetadata {
            session_id: TargetSessionId(Uuid::new_v4()),
            user_id: session.user_id(),
            target_id: TargetId(Uuid::new_v4()),
            target_name: "rbi-target".to_owned(),
        };
        let sas = Arc::new(
            SessionFileSas::new(
                &tmp.path().join("sas"),
                policy.file_transfer.clone(),
                metadata.clone(),
                None,
            )
            .unwrap(),
        );
        let (transport, _peer) = ChannelCdpTransport::pair(16);
        let driver = Arc::new(CdpDriver::new(transport));
        let handle = RbiFileTransferHandle::new(
            sas,
            policy,
            metadata,
            driver,
            None,
            None,
            cancel,
            Arc::clone(&session),
        );

        // 1. American spelling "canceled"
        handle
            .record_download_begin("dl-canceled".to_owned(), "sample.txt".to_owned())
            .await;
        assert_eq!(
            handle
                .handle_download_progress("dl-canceled", "canceled", 42, 0)
                .await,
            None
        );
        assert!(
            !handle
                .in_flight_downloads
                .lock()
                .await
                .contains_key("dl-canceled")
        );
        let msgs = session.drain_buffer().await;
        assert_eq!(msgs.len(), 1);
        assert!(matches!(
            &msgs[0],
            RbiServerMessage::FileTransferError {
                channel: TransferChannel::Download,
                reason,
                filename: Some(name),
            } if reason == "guest_transfer_failed" && name == "sample.txt"
        ));
        {
            let warns = captured_warns.lock().unwrap();
            assert!(
                warns.iter().any(|fields| {
                    fields.get("guid").map(String::as_str) == Some("dl-canceled")
                        && fields.get("filename").map(String::as_str) == Some("sample.txt")
                }),
                "expected WARN log for dl-canceled, got {warns:?}"
            );
        }

        // 2. British spelling "cancelled"
        captured_warns.lock().unwrap().clear();
        handle
            .record_download_begin("dl-cancelled".to_owned(), "report.pdf".to_owned())
            .await;
        assert_eq!(
            handle
                .handle_download_progress("dl-cancelled", "cancelled", 100, 10)
                .await,
            None
        );
        assert!(
            !handle
                .in_flight_downloads
                .lock()
                .await
                .contains_key("dl-cancelled")
        );
        let msgs = session.drain_buffer().await;
        assert_eq!(msgs.len(), 1);
        assert!(matches!(
            &msgs[0],
            RbiServerMessage::FileTransferError {
                channel: TransferChannel::Download,
                reason,
                filename: Some(name),
            } if reason == "guest_transfer_failed" && name == "report.pdf"
        ));
        {
            let warns = captured_warns.lock().unwrap();
            assert!(
                warns.iter().any(|fields| {
                    fields.get("guid").map(String::as_str) == Some("dl-cancelled")
                        && fields.get("filename").map(String::as_str) == Some("report.pdf")
                }),
                "expected WARN log for dl-cancelled, got {warns:?}"
            );
        }

        // 3. Deduplication after Warpgate-initiated oversized cancel
        handle
            .record_download_begin("dl-big".to_owned(), "huge.pdf".to_owned())
            .await;
        assert_eq!(
            handle
                .handle_download_progress("dl-big", "inProgress", 2048, 100)
                .await,
            None
        );
        let msgs = session.drain_buffer().await;
        assert_eq!(msgs.len(), 2);
        assert!(matches!(
            &msgs[0],
            RbiServerMessage::TransferBlocked {
                channel: TransferChannel::Download
            }
        ));
        assert!(matches!(
            &msgs[1],
            RbiServerMessage::FileTransferError {
                channel: TransferChannel::Download,
                reason,
                filename: Some(name),
            } if reason == "size_limit_exceeded" && name == "huge.pdf"
        ));

        captured_warns.lock().unwrap().clear();
        assert_eq!(
            handle
                .handle_download_progress("dl-big", "canceled", 0, 0)
                .await,
            None
        );
        assert_eq!(
            handle
                .handle_download_progress("dl-big", "canceled", 2048, 100)
                .await,
            None
        );
        assert!(session.drain_buffer().await.is_empty());
        assert!(captured_warns.lock().unwrap().is_empty());
    }
}
