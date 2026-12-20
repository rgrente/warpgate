use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{error, warn};
use url::Url;
use uuid::Uuid;
use warpgate_common::{TargetId, TargetSessionId, UserId};
use warpgate_db_entities::Recording::RecordingKind;

use super::writer::NDJsonRecordingWriter;
use super::{Error, Recorder, RecordingWriterOpener, Result};

/// Maximum number of encoded media frames buffered in memory before backpressure sheds frames.
pub const MAX_QUEUED_FRAMES: usize = 64;
/// Maximum total media payload bytes buffered in memory before backpressure sheds frames (16 MiB).
pub const MAX_QUEUED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of control/timeline events buffered alongside media frames.
pub const MAX_QUEUED_CONTROL_EVENTS: usize = 256;
/// Minimum interval between fallback WRBI v1 `ImageFrame` recordings (10 fps cap).
pub const MIN_FALLBACK_FRAME_INTERVAL: Duration = Duration::from_millis(100);

const IMAGE_KEYFRAME_INTERVAL_SECS: f32 = 2.0;
const IMAGE_KEYFRAME_BYTES: usize = 1024 * 1024;
const MAX_RECORDED_URL_LEN: usize = 512;
const MAX_POLICY_EVENT_LEN: usize = 64;
const MAX_POLICY_DETAIL_LEN: usize = 256;
const GAP_AUDIT_MIN_INTERVAL: Duration = Duration::from_secs(5);
const FINALIZE_TIMEOUT: Duration = Duration::from_secs(10);

const GAP_REASON_BACKPRESSURE: &str = "storage_backpressure";
const GAP_REASON_OVERSIZED_FRAME: &str = "frame_exceeds_queue_budget";

/// Recording metadata stored in `recordings.metadata` JSON for `RecordingKind::RemoteBrowser`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum RemoteBrowserRecordingMetadata {
    #[serde(rename = "remote_browser")]
    RemoteBrowser {
        target_name: String,
        target_host: String,
        initial_width: u16,
        initial_height: u16,
    },
}

/// One timestamped line in `data.ndjson` for an RBI session recording.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RemoteBrowserRecordingItem {
    Resize {
        time: f32,
        width: u16,
        height: u16,
    },
    /// WRBI v2 raw H.264 Annex-B Access Unit (SPS/PPS+IDR when `keyframe == true`).
    H264Frame {
        time: f32,
        width: u16,
        height: u16,
        keyframe: bool,
        timestamp_ms: u32,
        #[serde(with = "warpgate_common::helpers::serde_base64")]
        data: Bytes,
    },
    /// WRBI v1 fallback compressed frame (JPEG or WebP). Every frame is self-contained.
    ImageFrame {
        time: f32,
        width: u16,
        height: u16,
        format: String,
        #[serde(with = "warpgate_common::helpers::serde_base64")]
        data: Bytes,
    },
    /// Sanitized navigation URL: scheme + host + optional port + path ONLY.
    /// Userinfo, query parameters, and fragments are strictly stripped.
    Navigation {
        time: f32,
        url: String,
    },
    /// Secret-free security/lifecycle event (`egress_blocked`, `egress_auth_failed`,
    /// `transfer_blocked`, `file_transfer_allowed`, `file_transfer_blocked`, `session_revoked`).
    PolicyEvent {
        time: f32,
        event: String,
        detail: String,
    },
    /// Pointer button click / move audit marker (viewport coordinates).
    PointerInput {
        time: f32,
        x: u16,
        y: u16,
        buttons: u8,
    },
    /// Explicit gap marker emitted when bounded recorder backpressure drops frames.
    RecordingGap {
        time: f32,
        dropped_frames: u64,
        reason: String,
    },
}

/// One line in the append-only `index.ndjson` sidecar for an RBI session recording.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RbiIndexEntry {
    /// Byte offset in `data.ndjson` of an H.264 keyframe (`keyframe == true`)
    /// or periodic WRBI v1 `ImageFrame` seek anchor (at least every 2s or 1 MiB).
    Keyframe {
        time: f32,
        offset: usize,
    },
    Resize {
        time: f32,
        width: u16,
        height: u16,
    },
    Input {
        time: f32,
    },
    /// Navigation, policy, or recording-gap marker rendered on the scrubber timeline.
    Event {
        time: f32,
        kind: String,
        label: String,
    },
    End {
        time: f32,
    },
}

/// Sanitizes a navigation URL for session recording persistence.
///
/// Only allows `http` and `https` schemes with a host, rebuilds strictly from
/// `scheme://host[:port]/path`, strips userinfo, `?query`, and `#fragment`, filters to ASCII
/// graphic characters excluding `?` and `#`, and truncates to `512` characters.
pub fn sanitize_recording_navigation_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?;
    let mut rebuilt = format!("{scheme}://{host}");
    if let Some(port) = parsed.port() {
        rebuilt.push(':');
        rebuilt.push_str(&port.to_string());
    }
    let path = parsed.path();
    if path.is_empty() {
        rebuilt.push('/');
    } else {
        rebuilt.push_str(path);
    }

    let sanitized: String = rebuilt
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '?' | '#'))
        .take(MAX_RECORDED_URL_LEN)
        .collect();

    if sanitized.is_empty() {
        None
    } else {
        Some(sanitized)
    }
}

/// Sanitizes a short label/detail string for secret-free timeline persistence.
///
/// Drops control characters, collapses ASCII whitespace runs into single spaces, trims, and
/// truncates to `max_len` ASCII characters.
pub fn sanitize_recording_label(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut pending_space = false;

    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if !ch.is_ascii_graphic() {
            continue;
        }
        if pending_space {
            if out.len() + 1 >= max_len {
                break;
            }
            out.push(' ');
            pending_space = false;
        }
        if out.len() >= max_len {
            break;
        }
        out.push(ch);
    }

    out
}

/// Scans H.264 Annex-B start codes (`00 00 01` and `00 00 00 01`) without decoding video pixels
/// and returns `true` iff any NAL unit has `forbidden_zero_bit == 0` and `nal_unit_type` equal to
/// `5` (IDR slice) or `7` (SPS).
pub fn is_h264_keyframe_annex_b(annex_b: &[u8]) -> bool {
    let mut i = 0usize;
    while let Some(rest) = annex_b.get(i..) {
        match rest {
            [0x00, 0x00, 0x00, 0x01, nal_byte, ..] => {
                if (nal_byte & 0x80) == 0 && matches!(nal_byte & 0x1F, 5 | 7) {
                    return true;
                }
                i += 5;
            }
            [0x00, 0x00, 0x01, nal_byte, ..] => {
                if (nal_byte & 0x80) == 0 && matches!(nal_byte & 0x1F, 5 | 7) {
                    return true;
                }
                i += 4;
            }
            [_, _, _, _, ..] => i += 1,
            _ => break,
        }
    }
    false
}

/// Detects compressed image format from magic bytes without decoding pixels.
pub fn detect_image_format(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP".as_slice()) {
        Some("webp")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("jpeg")
    } else {
        None
    }
}

#[derive(Clone, Debug)]
struct AuditContext {
    session_id: TargetSessionId,
    user_id: Option<UserId>,
    target_id: Option<TargetId>,
    target_name: String,
}

enum RecorderCommand {
    Resize {
        time: f32,
        width: u16,
        height: u16,
    },
    H264Frame {
        time: f32,
        width: u16,
        height: u16,
        keyframe: bool,
        timestamp_ms: u32,
        data: Bytes,
        gap: Option<(u64, &'static str)>,
    },
    ImageFrame {
        time: f32,
        width: u16,
        height: u16,
        format: &'static str,
        data: Bytes,
        gap: Option<(u64, &'static str)>,
    },
    Navigation {
        time: f32,
        url: String,
    },
    PolicyEvent {
        time: f32,
        event: String,
        detail: String,
    },
    PointerInput {
        time: f32,
        x: u16,
        y: u16,
        buttons: u8,
        record_heatmap_tick: bool,
    },
    InputTick {
        time: f32,
    },
}

impl RecorderCommand {
    fn frame_byte_len(&self) -> Option<usize> {
        match self {
            Self::H264Frame { data, .. } | Self::ImageFrame { data, .. } => Some(data.len()),
            Self::Resize { .. }
            | Self::Navigation { .. }
            | Self::PolicyEvent { .. }
            | Self::PointerInput { .. }
            | Self::InputTick { .. } => None,
        }
    }
}

struct QueueState {
    tx: Option<mpsc::Sender<RecorderCommand>>,
    closed: bool,
    queued_frames: usize,
    queued_bytes: usize,
    queued_control_events: usize,
    max_queued_frames: usize,
    max_queued_bytes: usize,
    seen_first_h264_keyframe: bool,
    awaiting_keyframe: bool,
    pending_gap_frames: u64,
    pending_gap_reason: &'static str,
    last_gap_audit_at: Option<Instant>,
    last_image_recorded_at: Option<Instant>,
    last_recorded_nav_url: Option<String>,
    audit_ctx: AuditContext,
}

impl QueueState {
    fn new(session_id: TargetSessionId, max_queued_frames: usize, max_queued_bytes: usize) -> Self {
        Self {
            tx: None,
            closed: false,
            queued_frames: 0,
            queued_bytes: 0,
            queued_control_events: 0,
            max_queued_frames: max_queued_frames.max(1),
            max_queued_bytes: max_queued_bytes.max(1),
            seen_first_h264_keyframe: false,
            awaiting_keyframe: false,
            pending_gap_frames: 0,
            pending_gap_reason: GAP_REASON_BACKPRESSURE,
            last_gap_audit_at: None,
            last_image_recorded_at: None,
            last_recorded_nav_url: None,
            audit_ctx: AuditContext {
                session_id,
                user_id: None,
                target_id: None,
                target_name: String::new(),
            },
        }
    }

    fn record_gap_drop(&mut self, reason: &'static str, enter_awaiting_keyframe: bool) {
        self.pending_gap_frames = self.pending_gap_frames.saturating_add(1);
        self.pending_gap_reason = reason;
        if enter_awaiting_keyframe {
            self.awaiting_keyframe = true;
        }
        let now = Instant::now();
        let should_audit = self
            .last_gap_audit_at
            .is_none_or(|prev| now.saturating_duration_since(prev) >= GAP_AUDIT_MIN_INTERVAL);
        if should_audit {
            self.last_gap_audit_at = Some(now);
            let ctx = &self.audit_ctx;
            let user_id = ctx.user_id.map_or_else(String::new, |id| id.0.to_string());
            let target_id = ctx
                .target_id
                .map_or_else(String::new, |id| id.0.to_string());
            warn!(
                target: "audit",
                _type = "rbi_recording_gap",
                event = "rbi_recording_gap",
                session_id = %ctx.session_id,
                user_id = %user_id,
                target_id = %target_id,
                target_name = %ctx.target_name,
                dropped_frames = self.pending_gap_frames,
                reason = reason,
                "RBI session recording dropped frames due to bounded backpressure"
            );
        }
    }

    fn take_pending_gap(&mut self) -> Option<(u64, &'static str)> {
        if self.pending_gap_frames == 0 {
            return None;
        }
        let dropped = self.pending_gap_frames;
        let reason = self.pending_gap_reason;
        self.pending_gap_frames = 0;
        self.pending_gap_reason = GAP_REASON_BACKPRESSURE;
        Some((dropped, reason))
    }

    fn release_command(&mut self, cmd: &RecorderCommand) {
        if let Some(len) = cmd.frame_byte_len() {
            self.queued_frames = self.queued_frames.saturating_sub(1);
            self.queued_bytes = self.queued_bytes.saturating_sub(len);
        } else {
            self.queued_control_events = self.queued_control_events.saturating_sub(1);
        }
    }
}

struct WriterState {
    offset: usize,
    duration: f32,
    bytes_since_image_keyframe: usize,
    last_image_keyframe_time: f32,
    has_image_keyframe: bool,
}

impl WriterState {
    const fn new() -> Self {
        Self {
            offset: 0,
            duration: 0.0,
            bytes_since_image_keyframe: 0,
            last_image_keyframe_time: 0.0,
            has_image_keyframe: false,
        }
    }
}

async fn write_data_line(
    data_writer: &NDJsonRecordingWriter,
    st: &mut WriterState,
    item: &RemoteBrowserRecordingItem,
) -> Result<usize> {
    let start_offset = st.offset;
    let len = data_writer.write_json_line(item).await?;
    st.offset = st.offset.saturating_add(len);
    Ok(start_offset)
}

async fn flush_gap_marker(
    data_writer: &NDJsonRecordingWriter,
    index_writer: &NDJsonRecordingWriter,
    st: &mut WriterState,
    time: f32,
    dropped_frames: u64,
    reason: &str,
) -> Result<()> {
    let gap_item = RemoteBrowserRecordingItem::RecordingGap {
        time,
        dropped_frames,
        reason: reason.to_owned(),
    };
    write_data_line(data_writer, st, &gap_item).await?;
    index_writer
        .write_json_line(&RbiIndexEntry::Event {
            time,
            kind: "recording_gap".to_owned(),
            label: format!("Dropped {dropped_frames} frames ({reason})"),
        })
        .await?;
    Ok(())
}

async fn process_command(
    data_writer: &NDJsonRecordingWriter,
    index_writer: &NDJsonRecordingWriter,
    st: &mut WriterState,
    cmd: RecorderCommand,
) -> Result<()> {
    match cmd {
        RecorderCommand::Resize {
            time,
            width,
            height,
        } => {
            st.duration = st.duration.max(time);
            let item = RemoteBrowserRecordingItem::Resize {
                time,
                width,
                height,
            };
            write_data_line(data_writer, st, &item).await?;
            index_writer
                .write_json_line(&RbiIndexEntry::Resize {
                    time,
                    width,
                    height,
                })
                .await?;
        }
        RecorderCommand::H264Frame {
            time,
            width,
            height,
            keyframe,
            timestamp_ms,
            data,
            gap,
        } => {
            st.duration = st.duration.max(time);
            if let Some((dropped, reason)) = gap {
                flush_gap_marker(data_writer, index_writer, st, time, dropped, reason).await?;
            }
            let item = RemoteBrowserRecordingItem::H264Frame {
                time,
                width,
                height,
                keyframe,
                timestamp_ms,
                data,
            };
            let frame_offset = write_data_line(data_writer, st, &item).await?;
            if keyframe {
                index_writer
                    .write_json_line(&RbiIndexEntry::Keyframe {
                        time,
                        offset: frame_offset,
                    })
                    .await?;
            }
        }
        RecorderCommand::ImageFrame {
            time,
            width,
            height,
            format,
            data,
            gap,
        } => {
            st.duration = st.duration.max(time);
            if let Some((dropped, reason)) = gap {
                flush_gap_marker(data_writer, index_writer, st, time, dropped, reason).await?;
            }
            let item = RemoteBrowserRecordingItem::ImageFrame {
                time,
                width,
                height,
                format: format.to_owned(),
                data,
            };
            let before = st.offset;
            let frame_offset = write_data_line(data_writer, st, &item).await?;
            let line_len = st.offset.saturating_sub(before);
            st.bytes_since_image_keyframe = st.bytes_since_image_keyframe.saturating_add(line_len);
            if !st.has_image_keyframe
                || st.bytes_since_image_keyframe >= IMAGE_KEYFRAME_BYTES
                || (time - st.last_image_keyframe_time) >= IMAGE_KEYFRAME_INTERVAL_SECS
            {
                index_writer
                    .write_json_line(&RbiIndexEntry::Keyframe {
                        time,
                        offset: frame_offset,
                    })
                    .await?;
                st.bytes_since_image_keyframe = 0;
                st.last_image_keyframe_time = time;
                st.has_image_keyframe = true;
            }
        }
        RecorderCommand::Navigation { time, url } => {
            st.duration = st.duration.max(time);
            let item = RemoteBrowserRecordingItem::Navigation {
                time,
                url: url.clone(),
            };
            write_data_line(data_writer, st, &item).await?;
            index_writer
                .write_json_line(&RbiIndexEntry::Event {
                    time,
                    kind: "navigation".to_owned(),
                    label: url,
                })
                .await?;
        }
        RecorderCommand::PolicyEvent {
            time,
            event,
            detail,
        } => {
            st.duration = st.duration.max(time);
            let item = RemoteBrowserRecordingItem::PolicyEvent {
                time,
                event: event.clone(),
                detail: detail.clone(),
            };
            write_data_line(data_writer, st, &item).await?;
            index_writer
                .write_json_line(&RbiIndexEntry::Event {
                    time,
                    kind: event,
                    label: detail,
                })
                .await?;
        }
        RecorderCommand::PointerInput {
            time,
            x,
            y,
            buttons,
            record_heatmap_tick,
        } => {
            st.duration = st.duration.max(time);
            let item = RemoteBrowserRecordingItem::PointerInput {
                time,
                x,
                y,
                buttons,
            };
            write_data_line(data_writer, st, &item).await?;
            if record_heatmap_tick {
                index_writer
                    .write_json_line(&RbiIndexEntry::Input { time })
                    .await?;
            }
        }
        RecorderCommand::InputTick { time } => {
            st.duration = st.duration.max(time);
            index_writer
                .write_json_line(&RbiIndexEntry::Input { time })
                .await?;
        }
    }
    Ok(())
}

/// Non-blocking, zero-host-transcoding session recorder for `RecordingKind::RemoteBrowser`.
///
/// Taps elementary H.264 Annex-B Access Units (WRBI v2) or rate-capped JPEG/WebP frames (WRBI v1)
/// through a bounded in-memory queue (`64` frames / `16 MiB` default) so slow disk/S3 sinks
/// never block live RBI sessions or exhaust memory.
pub struct RemoteBrowserRecorder {
    recording_id: Uuid,
    started_at: Instant,
    queue: Arc<StdMutex<QueueState>>,
    writer_task: Mutex<Option<JoinHandle<()>>>,
}

impl RemoteBrowserRecorder {
    async fn init_with_limits(
        opener: &RecordingWriterOpener,
        max_queued_frames: usize,
        max_queued_bytes: usize,
        #[cfg(test)] start_gate: Option<Arc<tokio::sync::Notify>>,
    ) -> Result<Self> {
        let data_writer = opener.open_ndjson_data().await?;
        let index_writer = opener.open_index().await?;
        let recording_id = opener.model.id;
        let session_id = opener.model.session_id;
        let started_at = Instant::now();
        let shutdown_token = opener.shutdown.clone();

        let cap = max_queued_frames
            .max(1)
            .saturating_add(MAX_QUEUED_CONTROL_EVENTS);
        let (tx, mut rx) = mpsc::channel::<RecorderCommand>(cap);

        let queue = Arc::new(StdMutex::new(QueueState::new(
            session_id,
            max_queued_frames,
            max_queued_bytes,
        )));
        queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .tx = Some(tx);

        let queue_for_task = Arc::clone(&queue);
        let handle = opener.shutdown_tracker.spawn(async move {
            #[cfg(test)]
            if let Some(gate) = start_gate {
                gate.notified().await;
            }

            let mut st = WriterState::new();
            let mut failed = false;

            loop {
                tokio::select! {
                    biased;
                    () = shutdown_token.cancelled() => {
                        let mut q = queue_for_task.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                        q.closed = true;
                        drop(q.tx.take());
                        break;
                    }
                    maybe_cmd = rx.recv() => {
                        let Some(cmd) = maybe_cmd else {
                            break;
                        };
                        queue_for_task.lock().unwrap_or_else(std::sync::PoisonError::into_inner).release_command(&cmd);
                        if !failed && let Err(error) = process_command(&data_writer, &index_writer, &mut st, cmd).await {
                            failed = true;
                            if !matches!(error, Error::Closed) {
                                error!(%error, %recording_id, "Failed to write RBI recording item");
                            }
                        }
                    }
                }
            }

            while let Ok(cmd) = rx.try_recv() {
                queue_for_task
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .release_command(&cmd);
                if !failed
                    && let Err(error) =
                        process_command(&data_writer, &index_writer, &mut st, cmd).await
                {
                    failed = true;
                    if !matches!(error, Error::Closed) {
                        error!(%error, %recording_id, "Failed to drain RBI recording item");
                    }
                }
            }

            let tail_gap = {
                let mut q = queue_for_task
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.closed = true;
                drop(q.tx.take());
                q.take_pending_gap()
            };

            if !failed && let Some((dropped, reason)) = tail_gap {
                let time = st.duration.max(started_at.elapsed().as_secs_f32());
                st.duration = time;
                if let Err(error) =
                    flush_gap_marker(&data_writer, &index_writer, &mut st, time, dropped, reason)
                        .await
                    && !matches!(error, Error::Closed)
                {
                    error!(%error, %recording_id, "Failed to write tail RBI recording gap marker");
                }
            }

            if let Err(error) = index_writer
                .write_json_line(&RbiIndexEntry::End { time: st.duration })
                .await
                && !matches!(error, Error::Closed)
            {
                error!(%error, %recording_id, "Failed to write RBI recording index footer");
            }
        });

        Ok(Self {
            recording_id,
            started_at,
            queue,
            writer_task: Mutex::new(Some(handle)),
        })
    }

    /// Returns the database ID of this recording.
    pub const fn recording_id(&self) -> Uuid {
        self.recording_id
    }

    /// Populates identity context used for rate-limited `rbi_recording_gap` audit warnings.
    pub fn attach_audit_context(&self, user_id: UserId, target_id: TargetId, target_name: String) {
        let mut q = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.audit_ctx.user_id = Some(user_id);
        q.audit_ctx.target_id = Some(target_id);
        q.audit_ctx.target_name = target_name;
    }

    fn elapsed_secs(&self) -> f32 {
        self.started_at.elapsed().as_secs_f32()
    }

    fn enqueue_control(&self, cmd: RecorderCommand) {
        let mut q = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.closed || q.queued_control_events >= MAX_QUEUED_CONTROL_EVENTS {
            return;
        }
        let Some(tx) = q.tx.clone() else {
            return;
        };
        if tx.try_send(cmd).is_ok() {
            q.queued_control_events = q.queued_control_events.saturating_add(1);
        }
    }

    /// Records a viewport resize event (non-blocking).
    pub fn record_resize(&self, width: u16, height: u16) {
        if width == 0 || height == 0 {
            return;
        }
        self.enqueue_control(RecorderCommand::Resize {
            time: self.elapsed_secs(),
            width,
            height,
        });
    }

    /// Records a WRBI v2 raw H.264 Annex-B Access Unit (non-blocking, zero transcoding).
    pub fn record_h264_frame(&self, data: Bytes, width: u16, height: u16, timestamp_ms: u32) {
        if width == 0 || height == 0 || data.is_empty() {
            return;
        }
        let keyframe = is_h264_keyframe_annex_b(&data);
        let time = self.elapsed_secs();
        let data_len = data.len();

        let mut q = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.closed {
            return;
        }
        if !q.seen_first_h264_keyframe && !keyframe {
            return;
        }
        if q.awaiting_keyframe && !keyframe {
            q.record_gap_drop(GAP_REASON_BACKPRESSURE, true);
            return;
        }
        if data_len > q.max_queued_bytes {
            q.record_gap_drop(GAP_REASON_OVERSIZED_FRAME, true);
            return;
        }
        if q.queued_frames >= q.max_queued_frames
            || q.queued_bytes.saturating_add(data_len) > q.max_queued_bytes
        {
            q.record_gap_drop(GAP_REASON_BACKPRESSURE, true);
            return;
        }
        let Some(tx) = q.tx.clone() else {
            return;
        };

        let gap = q.take_pending_gap();
        let cmd = RecorderCommand::H264Frame {
            time,
            width,
            height,
            keyframe,
            timestamp_ms,
            data,
            gap,
        };
        match tx.try_send(cmd) {
            Ok(()) => {
                q.queued_frames = q.queued_frames.saturating_add(1);
                q.queued_bytes = q.queued_bytes.saturating_add(data_len);
                if keyframe {
                    q.seen_first_h264_keyframe = true;
                    q.awaiting_keyframe = false;
                }
            }
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                if let RecorderCommand::H264Frame {
                    gap: Some((dropped, reason)),
                    ..
                } = cmd
                {
                    q.pending_gap_frames = q.pending_gap_frames.saturating_add(dropped);
                    q.pending_gap_reason = reason;
                }
                q.record_gap_drop(GAP_REASON_BACKPRESSURE, true);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                q.closed = true;
            }
        }
    }

    /// Records a fallback WRBI v1 compressed image frame (JPEG or WebP), rate-capped at 10 fps.
    pub fn record_image_frame(&self, data: Bytes, width: u16, height: u16) {
        if width == 0 || height == 0 || data.is_empty() {
            return;
        }
        let Some(format) = detect_image_format(&data) else {
            return;
        };
        let now = Instant::now();
        let time = self.elapsed_secs();
        let data_len = data.len();

        let mut q = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.closed {
            return;
        }
        if q.last_image_recorded_at
            .is_some_and(|prev| now.saturating_duration_since(prev) < MIN_FALLBACK_FRAME_INTERVAL)
        {
            return;
        }
        self.enqueue_image_locked(&mut q, now, time, width, height, format, data, data_len);
    }

    /// Records a fallback WRBI v1 base64-encoded image frame, checking the 10 fps rate cap
    /// BEFORE decoding base64 so throttled frames incur negligible CPU overhead.
    pub fn record_image_frame_base64(&self, base64_data: &str, width: u16, height: u16) {
        if width == 0 || height == 0 || base64_data.is_empty() {
            return;
        }
        let now = Instant::now();
        {
            let q = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if q.closed {
                return;
            }
            if q.last_image_recorded_at.is_some_and(|prev| {
                now.saturating_duration_since(prev) < MIN_FALLBACK_FRAME_INTERVAL
            }) {
                return;
            }
        }

        let Ok(decoded) = data_encoding::BASE64.decode(base64_data.as_bytes()) else {
            return;
        };
        let Some(format) = detect_image_format(&decoded) else {
            return;
        };
        let data = Bytes::from(decoded);
        let data_len = data.len();
        let time = self.elapsed_secs();

        let mut q = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.closed {
            return;
        }
        if q.last_image_recorded_at
            .is_some_and(|prev| now.saturating_duration_since(prev) < MIN_FALLBACK_FRAME_INTERVAL)
        {
            return;
        }
        self.enqueue_image_locked(&mut q, now, time, width, height, format, data, data_len);
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_image_locked(
        &self,
        q: &mut QueueState,
        now: Instant,
        time: f32,
        width: u16,
        height: u16,
        format: &'static str,
        data: Bytes,
        data_len: usize,
    ) {
        if data_len > q.max_queued_bytes {
            q.record_gap_drop(GAP_REASON_OVERSIZED_FRAME, false);
            return;
        }
        if q.queued_frames >= q.max_queued_frames
            || q.queued_bytes.saturating_add(data_len) > q.max_queued_bytes
        {
            q.record_gap_drop(GAP_REASON_BACKPRESSURE, false);
            return;
        }
        let Some(tx) = q.tx.clone() else {
            return;
        };

        let gap = q.take_pending_gap();
        let cmd = RecorderCommand::ImageFrame {
            time,
            width,
            height,
            format,
            data,
            gap,
        };
        match tx.try_send(cmd) {
            Ok(()) => {
                q.queued_frames = q.queued_frames.saturating_add(1);
                q.queued_bytes = q.queued_bytes.saturating_add(data_len);
                q.last_image_recorded_at = Some(now);
            }
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                if let RecorderCommand::ImageFrame {
                    gap: Some((dropped, reason)),
                    ..
                } = cmd
                {
                    q.pending_gap_frames = q.pending_gap_frames.saturating_add(dropped);
                    q.pending_gap_reason = reason;
                }
                q.record_gap_drop(GAP_REASON_BACKPRESSURE, false);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                q.closed = true;
            }
        }
    }

    /// Records a sanitized navigation URL (`scheme://host[:port]/path` only).
    /// Consecutive identical sanitized URLs are deduplicated.
    pub fn record_navigation(&self, raw_url: &str) {
        let Some(url) = sanitize_recording_navigation_url(raw_url) else {
            return;
        };
        let time = self.elapsed_secs();
        let mut q = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.closed || q.queued_control_events >= MAX_QUEUED_CONTROL_EVENTS {
            return;
        }
        if q.last_recorded_nav_url.as_deref() == Some(url.as_str()) {
            return;
        }
        let Some(tx) = q.tx.clone() else {
            return;
        };
        if tx
            .try_send(RecorderCommand::Navigation {
                time,
                url: url.clone(),
            })
            .is_ok()
        {
            q.queued_control_events = q.queued_control_events.saturating_add(1);
            q.last_recorded_nav_url = Some(url);
        }
    }

    /// Records a secret-free security or lifecycle policy event.
    pub fn record_policy_event(&self, event: &str, detail: &str) {
        let event = sanitize_recording_label(event, MAX_POLICY_EVENT_LEN);
        if event.is_empty() {
            return;
        }
        let detail = sanitize_recording_label(detail, MAX_POLICY_DETAIL_LEN);
        self.enqueue_control(RecorderCommand::PolicyEvent {
            time: self.elapsed_secs(),
            event,
            detail,
        });
    }

    /// Records a pointer button state marker in viewport coordinates.
    pub fn record_pointer_input(&self, x: u16, y: u16, buttons: u8, record_heatmap_tick: bool) {
        self.enqueue_control(RecorderCommand::PointerInput {
            time: self.elapsed_secs(),
            x,
            y,
            buttons,
            record_heatmap_tick,
        });
    }

    /// Records a timestamp-only user input heatmap tick in `index.ndjson`.
    /// Never writes keystrokes, characters, or clipboard payloads to `data.ndjson`.
    pub fn record_input_tick(&self) {
        self.enqueue_control(RecorderCommand::InputTick {
            time: self.elapsed_secs(),
        });
    }

    /// Closes the recorder queue and waits (bounded by `FINALIZE_TIMEOUT`) for all queued items
    /// and the `index.ndjson` footer to finish flushing.
    pub async fn finalize(&self) {
        {
            let mut q = self
                .queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            q.closed = true;
            drop(q.tx.take());
        }
        let handle = self.writer_task.lock().await.take();
        if let Some(handle) = handle {
            match tokio::time::timeout(FINALIZE_TIMEOUT, handle).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    error!(%error, recording_id = %self.recording_id, "RBI recorder writer task panicked");
                }
                Err(_) => {
                    warn!(recording_id = %self.recording_id, "Timed out waiting for RBI recorder finalize");
                }
            }
        }
    }
}

impl Drop for RemoteBrowserRecorder {
    fn drop(&mut self) {
        let mut q = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.closed = true;
        drop(q.tx.take());
    }
}

impl Recorder for RemoteBrowserRecorder {
    fn kind() -> RecordingKind {
        RecordingKind::RemoteBrowser
    }

    async fn new(opener: &RecordingWriterOpener) -> Result<Self> {
        Self::init_with_limits(
            opener,
            MAX_QUEUED_FRAMES,
            MAX_QUEUED_BYTES,
            #[cfg(test)]
            None,
        )
        .await
    }
}

#[cfg(test)]
impl RemoteBrowserRecorder {
    pub(crate) async fn new_with_test_gate(
        opener: &RecordingWriterOpener,
        max_queued_frames: usize,
        max_queued_bytes: usize,
        start_gate: Arc<tokio::sync::Notify>,
    ) -> Result<Self> {
        Self::init_with_limits(
            opener,
            max_queued_frames,
            max_queued_bytes,
            Some(start_gate),
        )
        .await
    }
}

#[cfg(test)]
#[cfg(feature = "sqlite")]
mod tests {
    use std::path::PathBuf;

    use sea_orm::ActiveValue::Set;
    use sea_orm::{ActiveModelTrait, Database, EntityTrait, IntoActiveModel};
    use time::OffsetDateTime;
    use tracing::field::{Field, Visit};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use warpgate_common::GlobalParams;
    use warpgate_db_entities::Parameters::{
        self, ConfigMigrationValues, set_config_migration_values,
    };
    use warpgate_db_entities::Recording;
    use warpgate_db_migrations::migrate_database;

    use super::*;
    use crate::recordings::{RecordingFile, SessionRecordings};

    const TEST_NODE_ID: warpgate_common::NodeId = warpgate_common::NodeId(Uuid::from_u128(42));

    const SAMPLE_IDR_AU: &[u8] = &[
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1F, // SPS
        0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80, // PPS
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00, // IDR
    ];
    const SAMPLE_P_AU: &[u8] = &[0x00, 0x00, 0x01, 0x41, 0x9A, 0x22, 0x11];
    const SAMPLE_JPEG: &[u8] = &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F'];
    const SAMPLE_WEBP: &[u8] = b"RIFF\x12\x00\x00\x00WEBPVP8 ";

    struct TestEnv {
        db: sea_orm::DatabaseConnection,
        recordings: SessionRecordings,
        root: PathBuf,
        session_id: TargetSessionId,
    }

    impl TestEnv {
        async fn new() -> Self {
            set_config_migration_values(ConfigMigrationValues::default());
            let db = Database::connect("sqlite::memory:").await.unwrap();
            migrate_database(&db).await.unwrap();
            let root = std::env::temp_dir().join(format!("wg-rbi-rec-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();

            let mut params_row = Parameters::Entity::get(&db)
                .await
                .unwrap()
                .into_active_model();
            params_row.recordings_enable = Set(true);
            params_row.update(&db).await.unwrap();

            let params = GlobalParams::new(root.join("warpgate.yaml"), false).unwrap();
            let recordings = SessionRecordings::new(db.clone(), &params, TEST_NODE_ID);
            let session_id = TargetSessionId(Uuid::new_v4());
            warpgate_db_entities::TargetSession::ActiveModel {
                id: Set(session_id),
                user_session_id: Set(warpgate_common::UserSessionId(Uuid::new_v4())),
                target_snapshot: Set("{}".into()),
                target_id: Set(TargetId(Uuid::new_v4())),
                started: Set(OffsetDateTime::now_utc()),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();

            Self {
                db,
                recordings,
                root,
                session_id,
            }
        }

        async fn wait_for_idle(&self) {
            tokio::time::timeout(Duration::from_secs(10), async {
                while !self.recordings.shutdown_tracker.is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        }

        async fn recording_model(&self) -> Recording::Model {
            Recording::Entity::find()
                .one(&self.db)
                .await
                .unwrap()
                .unwrap()
        }

        async fn read_files(&self) -> (Vec<u8>, Vec<u8>) {
            let model = self.recording_model().await;
            let data_path = self
                .recordings
                .access(&model, RecordingFile::NDJsonData)
                .await
                .unwrap()
                .local_path()
                .unwrap()
                .to_path_buf();
            let index_path = self
                .recordings
                .access(&model, RecordingFile::Index)
                .await
                .unwrap()
                .local_path()
                .unwrap()
                .to_path_buf();
            (
                std::fs::read(data_path).unwrap(),
                std::fs::read(index_path).unwrap(),
            )
        }
    }

    impl Drop for TestEnv {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[derive(Clone, Default)]
    struct AuditGapCapture(Arc<StdMutex<Vec<(String, String)>>>);

    struct AuditVisitor {
        event: Option<String>,
        reason: Option<String>,
    }

    impl Visit for AuditVisitor {
        fn record_str(&mut self, field: &Field, value: &str) {
            if field.name() == "event" {
                self.event = Some(value.to_owned());
            } else if field.name() == "reason" {
                self.reason = Some(value.to_owned());
            }
        }

        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let v = format!("{value:?}");
            if field.name() == "event" && self.event.is_none() {
                self.event = Some(v);
            } else if field.name() == "reason" && self.reason.is_none() {
                self.reason = Some(v);
            }
        }
    }

    impl<S: tracing::Subscriber> Layer<S> for AuditGapCapture {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            if event.metadata().target() != "audit" {
                return;
            }
            let mut visitor = AuditVisitor {
                event: None,
                reason: None,
            };
            event.record(&mut visitor);
            if let Some(ev) = visitor.event {
                self.0
                    .lock()
                    .unwrap()
                    .push((ev, visitor.reason.unwrap_or_default()));
            }
        }
    }

    #[test]
    fn sanitize_navigation_url_strips_userinfo_query_fragment_and_control_chars() {
        assert_eq!(
            sanitize_recording_navigation_url(
                "https://alice:hunter2@app.example.com:8443/oauth/callback?code=SECRET#access_token=JWT"
            ),
            Some("https://app.example.com:8443/oauth/callback".to_owned())
        );
        assert_eq!(
            sanitize_recording_navigation_url("https://app.example.com:443/dashboard?token=abc"),
            Some("https://app.example.com/dashboard".to_owned())
        );
        assert_eq!(
            sanitize_recording_navigation_url("http://[::1]:8080/admin?foo=bar#baz"),
            Some("http://[::1]:8080/admin".to_owned())
        );
        assert_eq!(
            sanitize_recording_navigation_url("https://example.com\r\nX-Injected:1/a\tb"),
            None
        );
        let long_url = format!("https://example.com/{}", "a".repeat(600));
        assert_eq!(
            sanitize_recording_navigation_url(&long_url).unwrap().len(),
            MAX_RECORDED_URL_LEN
        );
        for rejected in [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "blob:https://example.com/123",
            "file:///etc/passwd",
            "about:blank",
            "not a url",
            "https://example.com/a\tb",
        ] {
            assert_eq!(
                sanitize_recording_navigation_url(rejected),
                None,
                "expected rejection for {rejected}"
            );
        }
        assert_eq!(
            sanitize_recording_label("hello\r\n  world\t!  ", 64),
            "hello world !"
        );
    }

    #[test]
    fn h264_keyframe_and_image_magic_detection() {
        assert!(is_h264_keyframe_annex_b(SAMPLE_IDR_AU));
        assert!(is_h264_keyframe_annex_b(&[0x00, 0x00, 0x01, 0x25, 0x88]));
        assert!(is_h264_keyframe_annex_b(&[
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42
        ]));
        assert!(!is_h264_keyframe_annex_b(SAMPLE_P_AU));
        assert!(!is_h264_keyframe_annex_b(&[
            0x00, 0x00, 0x00, 0x01, 0x85, 0x00
        ]));
        assert!(!is_h264_keyframe_annex_b(&[]));

        assert_eq!(detect_image_format(SAMPLE_JPEG), Some("jpeg"));
        assert_eq!(detect_image_format(SAMPLE_WEBP), Some("webp"));
        assert_eq!(detect_image_format(b"not an image"), None);
    }

    #[tokio::test]
    async fn h264_disk_recording_exact_keyframe_offsets_and_redaction() {
        let env = TestEnv::new().await;
        let meta = RemoteBrowserRecordingMetadata::RemoteBrowser {
            target_name: "corp-web".into(),
            target_host: "app.example.com".into(),
            initial_width: 1280,
            initial_height: 720,
        };
        let rec: RemoteBrowserRecorder = env
            .recordings
            .start(&env.session_id, meta)
            .await
            .unwrap()
            .unwrap();
        rec.attach_audit_context(
            UserId(Uuid::new_v4()),
            TargetId(Uuid::new_v4()),
            "corp-web".into(),
        );

        rec.record_resize(1280, 720);
        // Leading delta frame before first keyframe must be dropped silently.
        rec.record_h264_frame(Bytes::from_static(SAMPLE_P_AU), 1280, 720, 0);
        rec.record_h264_frame(Bytes::from_static(SAMPLE_IDR_AU), 1280, 720, 33);
        rec.record_navigation(
            "https://alice:TOPSECRET@app.example.com/callback?code=OAUTH_CODE#token=FRAG_TOKEN",
        );
        // Consecutive duplicate after sanitization must be deduplicated.
        rec.record_navigation("https://app.example.com/callback?code=OTHER_CODE");
        rec.record_h264_frame(Bytes::from_static(SAMPLE_P_AU), 1280, 720, 66);
        rec.record_policy_event("egress_blocked", "evil.example.com (origin_not_allowed)");
        rec.record_pointer_input(120, 240, 1, true);
        rec.record_input_tick();
        rec.record_h264_frame(Bytes::from_static(SAMPLE_IDR_AU), 1280, 720, 100);
        rec.finalize().await;
        drop(rec);
        env.wait_for_idle().await;

        let model = env.recording_model().await;
        assert_eq!(model.kind, RecordingKind::RemoteBrowser);
        assert!(model.ended.is_some());

        let (data_bytes, index_bytes) = env.read_files().await;
        let data_text = String::from_utf8(data_bytes.clone()).unwrap();
        let index_text = String::from_utf8(index_bytes).unwrap();

        for secret in [
            "alice",
            "TOPSECRET",
            "OAUTH_CODE",
            "OTHER_CODE",
            "FRAG_TOKEN",
        ] {
            assert!(
                !data_text.contains(secret) && !index_text.contains(secret),
                "leaked {secret} into recording files"
            );
        }

        let entries: Vec<RbiIndexEntry> = index_text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let keyframes: Vec<usize> = entries
            .iter()
            .filter_map(|e| match e {
                RbiIndexEntry::Keyframe { offset, .. } => Some(*offset),
                _ => None,
            })
            .collect();
        assert_eq!(keyframes.len(), 2);

        for offset in keyframes {
            let line = data_bytes[offset..].split(|b| *b == b'\n').next().unwrap();
            let item: RemoteBrowserRecordingItem = serde_json::from_slice(line).unwrap();
            match item {
                RemoteBrowserRecordingItem::H264Frame { keyframe, data, .. } => {
                    assert!(keyframe);
                    assert_eq!(data.as_ref(), SAMPLE_IDR_AU);
                }
                other => panic!("expected H264Frame keyframe at offset {offset}, got {other:?}"),
            }
        }

        let nav_count = data_text
            .lines()
            .filter(|l| l.contains(r#""type":"navigation""#))
            .count();
        assert_eq!(nav_count, 1);
        assert!(entries.iter().any(|e| matches!(
            e,
            RbiIndexEntry::Resize {
                width: 1280,
                height: 720,
                ..
            }
        )));
        assert!(
            entries
                .iter()
                .any(|e| matches!(e, RbiIndexEntry::Input { .. }))
        );
        assert!(
            entries.iter().any(
                |e| matches!(e, RbiIndexEntry::Event { kind, .. } if kind == "egress_blocked")
            )
        );
        assert!(matches!(entries.last(), Some(RbiIndexEntry::End { .. })));
    }

    #[tokio::test]
    async fn fallback_image_rate_cap_10fps_and_periodic_keyframes() {
        let env = TestEnv::new().await;
        let rec: RemoteBrowserRecorder = env
            .recordings
            .start(
                &env.session_id,
                RemoteBrowserRecordingMetadata::RemoteBrowser {
                    target_name: "fallback".into(),
                    target_host: "example.com".into(),
                    initial_width: 800,
                    initial_height: 600,
                },
            )
            .await
            .unwrap()
            .unwrap();

        let b64_jpeg = data_encoding::BASE64.encode(SAMPLE_JPEG);
        // Burst of 5 frames inside <100ms must record only 1 frame.
        for _ in 0..5 {
            rec.record_image_frame_base64(&b64_jpeg, 800, 600);
        }
        rec.record_image_frame(Bytes::from_static(b"invalid"), 800, 600);
        tokio::time::sleep(MIN_FALLBACK_FRAME_INTERVAL + Duration::from_millis(20)).await;
        rec.record_image_frame(Bytes::from_static(SAMPLE_WEBP), 800, 600);
        rec.finalize().await;
        drop(rec);
        env.wait_for_idle().await;

        let (data_bytes, index_bytes) = env.read_files().await;
        let items: Vec<RemoteBrowserRecordingItem> = String::from_utf8(data_bytes.clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(items.len(), 2);
        assert!(
            matches!(&items[0], RemoteBrowserRecordingItem::ImageFrame { format, .. } if format == "jpeg")
        );
        assert!(
            matches!(&items[1], RemoteBrowserRecordingItem::ImageFrame { format, .. } if format == "webp")
        );

        let entries: Vec<RbiIndexEntry> = String::from_utf8(index_bytes)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let kf_offset = entries
            .iter()
            .find_map(|e| match e {
                RbiIndexEntry::Keyframe { offset, .. } => Some(*offset),
                _ => None,
            })
            .unwrap();
        let kf_line = data_bytes[kf_offset..]
            .split(|b| *b == b'\n')
            .next()
            .unwrap();
        assert!(matches!(
            serde_json::from_slice::<RemoteBrowserRecordingItem>(kf_line).unwrap(),
            RemoteBrowserRecordingItem::ImageFrame { .. }
        ));
    }

    #[tokio::test]
    async fn bounded_queue_frame_and_byte_cap_gop_shedding_gap_and_audit_warning() {
        let capture = AuditGapCapture::default();
        let subscriber = tracing_subscriber::registry().with(capture.clone());
        let _guard = tracing::subscriber::set_default(subscriber);

        let env = TestEnv::new().await;
        let gate = Arc::new(tokio::sync::Notify::new());
        let storage = crate::recordings::storage::Storage::load(&env.db, &env.recordings.params)
            .await
            .unwrap();
        let name = Uuid::new_v4().to_string();
        let folder = storage.recording_folder(&env.session_id, &name);
        std::fs::create_dir_all(&folder).unwrap();
        let model = Recording::ActiveModel {
            id: Set(Uuid::new_v4()),
            started: Set(OffsetDateTime::now_utc()),
            session_id: Set(env.session_id),
            name: Set(name),
            kind: Set(RecordingKind::RemoteBrowser),
            metadata: Set("{}".into()),
            generation: Set(crate::recordings::RECORDING_GENERATION),
            node_id: Set(Some(TEST_NODE_ID)),
            ..Default::default()
        }
        .insert(&env.db)
        .await
        .unwrap();
        let opener = RecordingWriterOpener {
            storage,
            completion: crate::recordings::writer::RecordingCompletion::new(
                env.db.clone(),
                model.id,
            ),
            model,
            db: env.db.clone(),
            live: env.recordings.live.clone(),
            params: env.recordings.params.clone(),
            shutdown: env.recordings.shutdown.clone(),
            shutdown_tracker: env.recordings.shutdown_tracker.clone(),
        };
        let construction = opener.completion.register_writer().await;
        // Max 2 frames, max 64 bytes while writer is paused at `gate`.
        let rec = RemoteBrowserRecorder::new_with_test_gate(&opener, 2, 64, Arc::clone(&gate))
            .await
            .unwrap();
        construction.finished(None).await.unwrap();
        rec.attach_audit_context(
            UserId(Uuid::new_v4()),
            TargetId(Uuid::new_v4()),
            "gap-target".into(),
        );

        // Fill queue with 1st IDR + 1st P-frame (2 frames <= 2).
        rec.record_h264_frame(Bytes::from_static(SAMPLE_IDR_AU), 640, 480, 0);
        rec.record_h264_frame(Bytes::from_static(SAMPLE_P_AU), 640, 480, 33);
        // 3rd frame hits max_queued_frames=2 -> drop + enter awaiting_keyframe.
        rec.record_h264_frame(Bytes::from_static(SAMPLE_P_AU), 640, 480, 66);
        // Oversized keyframe (valid IDR header padded past max_queued_bytes=64) -> drop with
        // GAP_REASON_OVERSIZED_FRAME and stay awaiting_keyframe.
        let mut oversized_idr = SAMPLE_IDR_AU.to_vec();
        oversized_idr.resize(80, 0xAA);
        rec.record_h264_frame(Bytes::from(oversized_idr), 640, 480, 99);
        // Trailing P-frame while awaiting_keyframe -> also shed.
        rec.record_h264_frame(Bytes::from_static(SAMPLE_P_AU), 640, 480, 132);

        // Unblock writer so queue drains, then push resuming keyframe.
        gate.notify_one();
        tokio::time::sleep(Duration::from_millis(50)).await;
        rec.record_h264_frame(Bytes::from_static(SAMPLE_IDR_AU), 640, 480, 166);
        rec.finalize().await;
        drop(rec);
        env.wait_for_idle().await;

        let (data_bytes, index_bytes) = env.read_files().await;
        let items: Vec<RemoteBrowserRecordingItem> = String::from_utf8(data_bytes)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let gap = items
            .iter()
            .find_map(|i| match i {
                RemoteBrowserRecordingItem::RecordingGap {
                    dropped_frames,
                    reason,
                    ..
                } => Some((*dropped_frames, reason.as_str())),
                _ => None,
            })
            .expect("expected RecordingGap marker");
        assert!(
            gap.0 >= 3,
            "expected at least 3 dropped frames, got {}",
            gap.0
        );
        assert_eq!(gap.1, GAP_REASON_BACKPRESSURE);

        let entries: Vec<RbiIndexEntry> = String::from_utf8(index_bytes)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(
            entries
                .iter()
                .any(|e| matches!(e, RbiIndexEntry::Event { kind, .. } if kind == "recording_gap"))
        );

        let audit_events = capture.0.lock().unwrap();
        assert!(
            audit_events.iter().any(|(ev, _)| ev == "rbi_recording_gap"),
            "expected rbi_recording_gap audit warning, got {audit_events:?}"
        );
    }

    #[tokio::test]
    async fn byte_budget_backpressure_and_oversized_keyframe_emit_gap() {
        let env = TestEnv::new().await;
        let gate = Arc::new(tokio::sync::Notify::new());
        let storage = crate::recordings::storage::Storage::load(&env.db, &env.recordings.params)
            .await
            .unwrap();
        let name = Uuid::new_v4().to_string();
        let folder = storage.recording_folder(&env.session_id, &name);
        std::fs::create_dir_all(&folder).unwrap();
        let model = Recording::ActiveModel {
            id: Set(Uuid::new_v4()),
            started: Set(OffsetDateTime::now_utc()),
            session_id: Set(env.session_id),
            name: Set(name),
            kind: Set(RecordingKind::RemoteBrowser),
            metadata: Set("{}".into()),
            generation: Set(crate::recordings::RECORDING_GENERATION),
            node_id: Set(Some(TEST_NODE_ID)),
            ..Default::default()
        }
        .insert(&env.db)
        .await
        .unwrap();
        let opener = RecordingWriterOpener {
            storage,
            completion: crate::recordings::writer::RecordingCompletion::new(
                env.db.clone(),
                model.id,
            ),
            model,
            db: env.db.clone(),
            live: env.recordings.live.clone(),
            params: env.recordings.params.clone(),
            shutdown: env.recordings.shutdown.clone(),
            shutdown_tracker: env.recordings.shutdown_tracker.clone(),
        };
        let construction = opener.completion.register_writer().await;
        // High frame cap (10), tight byte budget (40 bytes) so cumulative byte limit triggers first.
        let rec = RemoteBrowserRecorder::new_with_test_gate(&opener, 10, 40, Arc::clone(&gate))
            .await
            .unwrap();
        construction.finished(None).await.unwrap();

        // 24-byte IDR fits (24 <= 40).
        rec.record_h264_frame(Bytes::from_static(SAMPLE_IDR_AU), 640, 480, 0);
        // 7-byte P-frame fits (31 <= 40).
        rec.record_h264_frame(Bytes::from_static(SAMPLE_P_AU), 640, 480, 33);
        // 24-byte second IDR overflows byte budget (31 + 24 = 55 > 40) -> drop.
        rec.record_h264_frame(Bytes::from_static(SAMPLE_IDR_AU), 640, 480, 66);

        gate.notify_one();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Resuming IDR flushes the byte-budget backpressure gap marker.
        rec.record_h264_frame(Bytes::from_static(SAMPLE_IDR_AU), 640, 480, 75);
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Oversized keyframe (64 > 40) -> GAP_REASON_OVERSIZED_FRAME.
        let mut oversized_idr = SAMPLE_IDR_AU.to_vec();
        oversized_idr.resize(64, 0xBB);
        rec.record_h264_frame(Bytes::from(oversized_idr), 640, 480, 99);
        // Normal IDR resumes and flushes the oversized-frame gap marker.
        rec.record_h264_frame(Bytes::from_static(SAMPLE_IDR_AU), 640, 480, 132);
        rec.finalize().await;
        drop(rec);
        env.wait_for_idle().await;

        let (data_bytes, _) = env.read_files().await;
        let items: Vec<RemoteBrowserRecordingItem> = String::from_utf8(data_bytes)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let gaps: Vec<(u64, &str)> = items
            .iter()
            .filter_map(|i| match i {
                RemoteBrowserRecordingItem::RecordingGap {
                    dropped_frames,
                    reason,
                    ..
                } => Some((*dropped_frames, reason.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(
            gaps.len(),
            2,
            "expected 2 RecordingGap markers, got {gaps:?}"
        );
        assert_eq!(gaps[0], (1, GAP_REASON_BACKPRESSURE));
        assert_eq!(gaps[1], (1, GAP_REASON_OVERSIZED_FRAME));
    }
}
