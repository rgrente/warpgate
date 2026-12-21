use std::collections::VecDeque;

use warpgate_common::RemoteBrowserSessionLimits;
use warpgate_rbi_broker::SessionProfile;
use warpgate_web_clients_common::Sheddable;

use crate::protocol::{FrameFormat, RbiServerMessage};

/// Minimum allowed RBI viewport width in pixels.
pub const MIN_VIEWPORT_WIDTH: u16 = 320;
/// Minimum allowed RBI viewport height in pixels.
pub const MIN_VIEWPORT_HEIGHT: u16 = 240;
/// Minimum allowed client `devicePixelRatio`.
pub const MIN_DEVICE_PIXEL_RATIO: f32 = 1.0;
/// Maximum allowed client `devicePixelRatio`.
pub const MAX_DEVICE_PIXEL_RATIO: f32 = 2.0;

/// Default maximum buffered droppable frames per RBI session.
pub const DEFAULT_MAX_BUFFERED_FRAMES: usize = 16;
/// Default maximum buffered droppable frame payload bytes per RBI session (4 MiB).
pub const DEFAULT_MAX_BUFFERED_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of H.264 Access Units retained in [`InitialGopCache`] before viewer activation.
pub const MAX_CACHED_GOP_FRAMES: usize = 128;
/// Maximum cumulative Annex-B bytes retained in [`InitialGopCache`] before viewer activation (4 MiB).
pub const MAX_CACHED_GOP_BYTES: usize = 4 * 1024 * 1024;

/// Default initial screencast quality (1-100).
pub const DEFAULT_INITIAL_QUALITY: u8 = 75;
/// Default minimum adaptive screencast quality under congestion.
pub const DEFAULT_MIN_QUALITY: u8 = 35;
/// Default maximum adaptive screencast quality when healthy.
pub const DEFAULT_MAX_QUALITY: u8 = 85;
/// Default maximum `everyNthFrame` skip factor under congestion.
pub const DEFAULT_MAX_EVERY_NTH_FRAME: u32 = 4;

/// Clamps a requested viewport size to `[320x240, session_limits.viewport_max]` and aligns both
/// dimensions down to even integers (`& !1`) so `yuv420p` H.264 encoders never receive odd sizes.
///
/// Falls back to `RemoteBrowserViewport::default()` (1920x1080) if `viewport_max` is `None`.
pub fn clamp_viewport(width: u16, height: u16, limits: &RemoteBrowserSessionLimits) -> (u16, u16) {
    let max = limits.viewport_max.clone().unwrap_or_default();
    let max_w = (max.width & !1).max(MIN_VIEWPORT_WIDTH);
    let max_h = (max.height & !1).max(MIN_VIEWPORT_HEIGHT);
    (
        (width.clamp(MIN_VIEWPORT_WIDTH, max_w) & !1).max(MIN_VIEWPORT_WIDTH),
        (height.clamp(MIN_VIEWPORT_HEIGHT, max_h) & !1).max(MIN_VIEWPORT_HEIGHT),
    )
}

/// Deterministic logical CSS and even-aligned physical stream viewport computed from a client's
/// requested dimensions, optional `devicePixelRatio`, target `session_limits.viewport_max`, and
/// active Kata [`SessionProfile`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EffectiveViewport {
    /// Logical CSS layout viewport width in pixels (`Emulation.setDeviceMetricsOverride.width`
    /// and coordinate space for CDP `Input.dispatchMouseEvent`).
    pub css_width: u16,
    /// Logical CSS layout viewport height in pixels.
    pub css_height: u16,
    /// Even-aligned physical framebuffer/stream width (`& !1`, `ffmpeg -video_size`,
    /// and `<canvas>.width`).
    pub stream_width: u16,
    /// Even-aligned physical framebuffer/stream height (`& !1`).
    pub stream_height: u16,
    /// Uniform scale factor (`stream_width / css_width`, in `[1.0, 2.0]`) passed as
    /// `deviceScaleFactor` to Chromium CDP.
    pub effective_dpr: f64,
}

/// Computes the effective even-aligned physical viewport ceiling `(ceil_w, ceil_h)` bounded by
/// `min(target.session_limits.viewport_max, profile.max_physical_viewport())` and `>= 320x240`.
pub fn effective_viewport_ceiling(
    limits: &RemoteBrowserSessionLimits,
    profile: SessionProfile,
) -> (u16, u16) {
    let target_max = limits.viewport_max.clone().unwrap_or_default();
    let (profile_max_w, profile_max_h) = profile.max_physical_viewport();
    let ceil_w = (target_max.width.min(profile_max_w) & !1).max(MIN_VIEWPORT_WIDTH);
    let ceil_h = (target_max.height.min(profile_max_h) & !1).max(MIN_VIEWPORT_HEIGHT);
    (ceil_w, ceil_h)
}

/// Computes a deterministic [`EffectiveViewport`] bounded by `[320x240, min(viewport_max, profile_cap)]`,
/// sanitized `devicePixelRatio` in `[1.0, 2.0]` (quantized to `0.05` increments), and even physical
/// stream dimensions (`& !1`) required by `libx264 yuv420p`.
pub fn compute_effective_viewport(
    req_w: u16,
    req_h: u16,
    raw_dpr: Option<f32>,
    limits: &RemoteBrowserSessionLimits,
    profile: SessionProfile,
) -> EffectiveViewport {
    let dpr = match raw_dpr {
        Some(v) if v.is_finite() && v > MIN_DEVICE_PIXEL_RATIO => {
            let clamped = v.clamp(MIN_DEVICE_PIXEL_RATIO, MAX_DEVICE_PIXEL_RATIO);
            (clamped * 20.0).round() / 20.0
        }
        _ => MIN_DEVICE_PIXEL_RATIO,
    };

    let (ceil_w, ceil_h) = effective_viewport_ceiling(limits, profile);

    let css_w = req_w.clamp(MIN_VIEWPORT_WIDTH, ceil_w);
    let css_h = req_h.clamp(MIN_VIEWPORT_HEIGHT, ceil_h);

    let fit_dpr = dpr
        .min(f32::from(ceil_w) / f32::from(css_w))
        .min(f32::from(ceil_h) / f32::from(css_h))
        .max(MIN_DEVICE_PIXEL_RATIO);

    let stream_w =
        ((f32::from(css_w) * fit_dpr).round() as u16).clamp(MIN_VIEWPORT_WIDTH, ceil_w) & !1;
    let stream_h =
        ((f32::from(css_h) * fit_dpr).round() as u16).clamp(MIN_VIEWPORT_HEIGHT, ceil_h) & !1;

    if (fit_dpr - MIN_DEVICE_PIXEL_RATIO).abs() < f32::EPSILON {
        EffectiveViewport {
            css_width: stream_w,
            css_height: stream_h,
            stream_width: stream_w,
            stream_height: stream_h,
            effective_dpr: 1.0,
        }
    } else {
        let effective_dpr = (f64::from(stream_w) / f64::from(css_w)).clamp(
            f64::from(MIN_DEVICE_PIXEL_RATIO),
            f64::from(MAX_DEVICE_PIXEL_RATIO),
        );
        EffectiveViewport {
            css_width: css_w,
            css_height: css_h,
            stream_width: stream_w,
            stream_height: stream_h,
            effective_dpr,
        }
    }
}

/// Result of pushing a message into [`BoundedFrameQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnqueueOutcome {
    /// Whether the pushed message was retained (`false` only if a single droppable frame alone
    /// exceeded `max_frame_bytes` and was shed to prevent OOM).
    pub accepted: bool,
    /// Number of oldest droppable frames evicted to make room for this message.
    pub dropped_frames: u64,
}

/// Bounded drop-oldest outbound queue for [`RbiServerMessage`].
///
/// Guarantees that slow clients can neither OOM Warpgate (bounded by BOTH `max_frames` AND
/// `max_frame_bytes`) nor starve non-droppable control/security messages (`Phase`, `ResizeAck`,
/// `TransferBlocked`, `Error`), which are never dropped.
#[derive(Debug)]
pub struct BoundedFrameQueue {
    queue: VecDeque<RbiServerMessage>,
    max_frames: usize,
    max_frame_bytes: usize,
    queued_frames: usize,
    queued_frame_bytes: usize,
    dropped_frames: u64,
    total_enqueued_frames: u64,
}

impl BoundedFrameQueue {
    /// Creates a new bounded queue with `max_frames` and `max_frame_bytes` caps.
    pub fn new(max_frames: usize, max_frame_bytes: usize) -> Self {
        Self {
            queue: VecDeque::with_capacity(max_frames.saturating_add(8)),
            max_frames: max_frames.max(1),
            max_frame_bytes: max_frame_bytes.max(1),
            queued_frames: 0,
            queued_frame_bytes: 0,
            dropped_frames: 0,
            total_enqueued_frames: 0,
        }
    }

    /// Pushes a message into the queue.
    ///
    /// - Non-droppable messages (`!msg.is_droppable()`) are ALWAYS enqueued and never evicted.
    /// - Droppable frames (`msg.is_droppable()`) evict the oldest queued droppable frame(s) until
    ///   both `queued_frames <= max_frames` and `queued_frame_bytes <= max_frame_bytes`.
    /// - A single droppable frame larger than `max_frame_bytes` is dropped immediately so an
    ///   oversized frame can never break the byte budget.
    pub fn push(&mut self, msg: RbiServerMessage) -> EnqueueOutcome {
        if !msg.is_droppable() {
            self.queue.push_back(msg);
            return EnqueueOutcome {
                accepted: true,
                dropped_frames: 0,
            };
        }

        self.total_enqueued_frames = self.total_enqueued_frames.saturating_add(1);
        let frame_bytes = msg.payload_bytes();

        if frame_bytes > self.max_frame_bytes {
            self.dropped_frames = self.dropped_frames.saturating_add(1);
            return EnqueueOutcome {
                accepted: false,
                dropped_frames: 1,
            };
        }

        let mut dropped_now = 0u64;
        while self.queued_frames >= self.max_frames
            || self.queued_frame_bytes.saturating_add(frame_bytes) > self.max_frame_bytes
        {
            let Some(idx) = self.queue.iter().position(Sheddable::is_droppable) else {
                break;
            };
            if let Some(evicted) = self.queue.remove(idx) {
                self.queued_frames = self.queued_frames.saturating_sub(1);
                self.queued_frame_bytes = self
                    .queued_frame_bytes
                    .saturating_sub(evicted.payload_bytes());
                self.dropped_frames = self.dropped_frames.saturating_add(1);
                dropped_now = dropped_now.saturating_add(1);
            }
        }

        self.queued_frames = self.queued_frames.saturating_add(1);
        self.queued_frame_bytes = self.queued_frame_bytes.saturating_add(frame_bytes);
        self.queue.push_back(msg);

        EnqueueOutcome {
            accepted: true,
            dropped_frames: dropped_now,
        }
    }

    /// Pops the next message in FIFO order.
    pub fn pop_front(&mut self) -> Option<RbiServerMessage> {
        let msg = self.queue.pop_front()?;
        if msg.is_droppable() {
            self.queued_frames = self.queued_frames.saturating_sub(1);
            self.queued_frame_bytes = self.queued_frame_bytes.saturating_sub(msg.payload_bytes());
        }
        Some(msg)
    }

    /// Drains all currently queued messages in FIFO order.
    pub fn drain_all(&mut self) -> Vec<RbiServerMessage> {
        self.queued_frames = 0;
        self.queued_frame_bytes = 0;
        self.queue.drain(..).collect()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub const fn queued_frames(&self) -> usize {
        self.queued_frames
    }

    pub const fn queued_frame_bytes(&self) -> usize {
        self.queued_frame_bytes
    }

    pub const fn dropped_frames(&self) -> u64 {
        self.dropped_frames
    }

    pub const fn total_enqueued_frames(&self) -> u64 {
        self.total_enqueued_frames
    }
}

impl Default for BoundedFrameQueue {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_BUFFERED_FRAMES,
            DEFAULT_MAX_BUFFERED_FRAME_BYTES,
        )
    }
}

/// Parameters passed to CDP `Page.startScreencast`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreencastParams {
    pub format: FrameFormat,
    pub quality: u8,
    pub max_width: u16,
    pub max_height: u16,
    pub every_nth_frame: u32,
}

/// Configuration for [`AdaptiveMediaController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveMediaConfig {
    pub format: FrameFormat,
    pub initial_quality: u8,
    pub min_quality: u8,
    pub max_quality: u8,
    pub quality_step_down: u8,
    pub quality_step_up: u8,
    pub max_every_nth_frame: u32,
    pub healthy_frames_before_upgrade: u32,
}

impl Default for AdaptiveMediaConfig {
    fn default() -> Self {
        Self {
            format: FrameFormat::Jpeg,
            initial_quality: DEFAULT_INITIAL_QUALITY,
            min_quality: DEFAULT_MIN_QUALITY,
            max_quality: DEFAULT_MAX_QUALITY,
            quality_step_down: 10,
            quality_step_up: 5,
            max_every_nth_frame: DEFAULT_MAX_EVERY_NTH_FRAME,
            healthy_frames_before_upgrade: 20,
        }
    }
}

/// Steady-state frame delivery counters tracked by [`AdaptiveMediaController`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MediaStats {
    /// Total screencast frames forwarded to the session outbox.
    pub frames_sent: u64,
    /// Total frame payload bytes forwarded to the session outbox.
    pub bytes_sent: u64,
    /// Total frames shed by the bounded session outbox due to slow-client backpressure.
    pub outbox_drops: u64,
}

/// Adaptive frame-pacing controller for `Page.startScreencast`.
///
/// Steps down JPEG/WebP quality and increases `every_nth_frame` when the bounded outbound queue
/// drops frames due to slow clients, and gradually restores quality once delivery stays healthy.
#[derive(Debug)]
pub struct AdaptiveMediaController {
    config: AdaptiveMediaConfig,
    quality: u8,
    every_nth_frame: u32,
    viewport_width: u16,
    viewport_height: u16,
    healthy_streak: u32,
    next_seq: u64,
    stats: MediaStats,
}

impl AdaptiveMediaController {
    pub fn new(config: AdaptiveMediaConfig, viewport_width: u16, viewport_height: u16) -> Self {
        let min_q = config.min_quality.clamp(10, 100);
        let max_q = config.max_quality.clamp(min_q, 100);
        let initial_q = config.initial_quality.clamp(min_q, max_q);
        Self {
            config: AdaptiveMediaConfig {
                min_quality: min_q,
                max_quality: max_q,
                initial_quality: initial_q,
                max_every_nth_frame: config.max_every_nth_frame.max(1),
                healthy_frames_before_upgrade: config.healthy_frames_before_upgrade.max(1),
                ..config
            },
            quality: initial_q,
            every_nth_frame: 1,
            viewport_width: viewport_width.max(MIN_VIEWPORT_WIDTH),
            viewport_height: viewport_height.max(MIN_VIEWPORT_HEIGHT),
            healthy_streak: 0,
            next_seq: 1,
            stats: MediaStats::default(),
        }
    }

    /// Returns cumulative steady-state frame delivery counters for this session.
    pub const fn stats(&self) -> MediaStats {
        self.stats
    }

    #[must_use]
    pub const fn with_format(mut self, format: FrameFormat) -> Self {
        self.config.format = format;
        self
    }

    pub const fn current_params(&self) -> ScreencastParams {
        ScreencastParams {
            format: self.config.format,
            quality: self.quality,
            max_width: self.viewport_width,
            max_height: self.viewport_height,
            every_nth_frame: self.every_nth_frame,
        }
    }

    pub const fn format(&self) -> FrameFormat {
        self.config.format
    }

    pub const fn next_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    /// Updates target screencast dimensions after a clamped viewport resize.
    pub fn set_viewport(&mut self, width: u16, height: u16) -> ScreencastParams {
        self.viewport_width = width.max(MIN_VIEWPORT_WIDTH);
        self.viewport_height = height.max(MIN_VIEWPORT_HEIGHT);
        self.current_params()
    }

    /// Records a forwarded frame (`frame_bytes` payload size) together with any outbox drops
    /// (`dropped_delta`) caused by enqueueing it, updating cumulative [`MediaStats`] and returning
    /// updated [`ScreencastParams`] if quality or frame-skip parameters changed.
    pub fn record_frame_delivery(
        &mut self,
        frame_bytes: usize,
        dropped_delta: u64,
    ) -> Option<ScreencastParams> {
        self.stats.frames_sent = self.stats.frames_sent.saturating_add(1);
        self.stats.bytes_sent = self.stats.bytes_sent.saturating_add(frame_bytes as u64);
        self.on_frame_delivery(dropped_delta)
    }

    /// Records congestion (`dropped_delta > 0` frames shed). Returns updated [`ScreencastParams`]
    /// if the quality or frame-skip parameters changed and screencast should be reconfigured.
    pub fn on_frame_delivery(&mut self, dropped_delta: u64) -> Option<ScreencastParams> {
        if dropped_delta > 0 {
            self.stats.outbox_drops = self.stats.outbox_drops.saturating_add(dropped_delta);
            self.healthy_streak = 0;
            let prev_quality = self.quality;
            let prev_skip = self.every_nth_frame;

            if self.quality > self.config.min_quality {
                self.quality = self
                    .quality
                    .saturating_sub(self.config.quality_step_down)
                    .max(self.config.min_quality);
            } else if self.every_nth_frame < self.config.max_every_nth_frame {
                self.every_nth_frame = self.every_nth_frame.saturating_add(1);
            }

            if self.quality != prev_quality || self.every_nth_frame != prev_skip {
                return Some(self.current_params());
            }
            return None;
        }

        self.healthy_streak = self.healthy_streak.saturating_add(1);
        if self.healthy_streak < self.config.healthy_frames_before_upgrade {
            return None;
        }
        self.healthy_streak = 0;

        let prev_quality = self.quality;
        let prev_skip = self.every_nth_frame;

        if self.every_nth_frame > 1 {
            self.every_nth_frame = self.every_nth_frame.saturating_sub(1);
        } else if self.quality < self.config.max_quality {
            self.quality = self
                .quality
                .saturating_add(self.config.quality_step_up)
                .min(self.config.max_quality);
        }

        if self.quality != prev_quality || self.every_nth_frame != prev_skip {
            Some(self.current_params())
        } else {
            None
        }
    }
}

/// GOP-aware backpressure controller for WRBI v2 H.264 Access Unit streams.
///
/// Dropping a predicted inter-frame (`is_keyframe == false`) breaks the reference chain for all
/// remaining frames in the current Group of Pictures (GOP). Once any non-keyframe is dropped or
/// shed (or when a client explicitly requests a keyframe after decode error / reconnect),
/// `awaiting_keyframe` becomes `true` and every subsequent non-keyframe Access Unit is skipped
/// until the next keyframe (`is_keyframe == true`) arrives.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GopShedder {
    awaiting_keyframe: bool,
    shed_frames: u64,
}

impl GopShedder {
    pub const fn new() -> Self {
        Self {
            awaiting_keyframe: false,
            shed_frames: 0,
        }
    }

    /// Returns `true` when non-keyframe Access Units are currently being skipped pending the next
    /// IDR/SPS keyframe.
    pub const fn awaiting_keyframe(&self) -> bool {
        self.awaiting_keyframe
    }

    /// Total non-keyframe Access Units skipped by this shedder while awaiting a keyframe.
    pub const fn shed_frames(&self) -> u64 {
        self.shed_frames
    }

    /// Decides whether an incoming H.264 Access Unit should be forwarded to the outbox.
    ///
    /// - A keyframe (`is_keyframe == true`) clears `awaiting_keyframe` and is always forwarded.
    /// - A non-keyframe (`is_keyframe == false`) is skipped if `awaiting_keyframe == true`.
    pub fn should_forward(&mut self, is_keyframe: bool) -> bool {
        if is_keyframe {
            self.awaiting_keyframe = false;
            true
        } else if self.awaiting_keyframe {
            self.shed_frames = self.shed_frames.saturating_add(1);
            false
        } else {
            true
        }
    }

    /// Records that a frame was dropped/shed (by outbox backpressure or client loss).
    ///
    /// When a non-keyframe (`is_keyframe == false`) is dropped, sets `awaiting_keyframe = true`
    /// so subsequent non-keyframes are skipped until the next keyframe arrives.
    pub fn on_frame_dropped(&mut self, is_keyframe: bool) {
        if !is_keyframe {
            self.awaiting_keyframe = true;
        }
    }

    /// Updates shedder state after pushing a frame to the bounded outbox.
    ///
    /// - If a non-keyframe encountered any drop (`dropped_delta > 0`), or if the pushed frame
    ///   itself exceeded `max_frame_bytes` (`oversized == true`), sets `awaiting_keyframe = true`.
    /// - If a non-oversized keyframe evicted older stale frames from the outbox, the new keyframe
    ///   itself is queued cleanly so `awaiting_keyframe` stays `false`.
    pub fn on_outbox_push(&mut self, is_keyframe: bool, dropped_delta: u64, oversized: bool) {
        if oversized || (!is_keyframe && dropped_delta > 0) {
            self.awaiting_keyframe = true;
        }
    }

    /// Forces skipping non-keyframe packets until the next keyframe arrives (e.g. upon client
    /// `RequestKeyframe` after WebCodecs decoder error or WebSocket reconnect).
    pub fn request_keyframe(&mut self) {
        self.awaiting_keyframe = true;
    }
}

/// Single H.264 Access Unit retained in [`InitialGopCache`] pending viewer WRBI v2 activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedGopFrame {
    pub width: u16,
    pub height: u16,
    pub timestamp_ms: u32,
    pub annex_b: Vec<u8>,
    pub is_keyframe: bool,
}

/// Bounded ring-style cache holding the most recent keyframe-led H.264 GOP while
/// `!viewer_h264_active` (for example when `RemoteBrowserRecorder` opened `vsock:3130`
/// prior to `MediaCapabilities { h264_webcodecs: true }`).
///
/// Invariant: whenever `frames` is non-empty, `frames[0].is_keyframe == true`,
/// `frames.len() <= max_frames`, and `total_bytes <= max_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialGopCache {
    frames: Vec<CachedGopFrame>,
    total_bytes: usize,
    max_frames: usize,
    max_bytes: usize,
}

impl Default for InitialGopCache {
    fn default() -> Self {
        Self::new()
    }
}

impl InitialGopCache {
    pub const fn new() -> Self {
        Self::with_limits(MAX_CACHED_GOP_FRAMES, MAX_CACHED_GOP_BYTES)
    }

    pub const fn with_limits(max_frames: usize, max_bytes: usize) -> Self {
        Self {
            frames: Vec::new(),
            total_bytes: 0,
            max_frames,
            max_bytes,
        }
    }

    /// Updates the cache with a newly arrived H.264 Access Unit.
    ///
    /// - A keyframe (`is_keyframe == true`) resets the cache and becomes the new leading frame if
    ///   it fits within `max_frames > 0` and `max_bytes`; otherwise the cache is cleared.
    /// - A delta frame (`is_keyframe == false`) is appended only if the cache already starts with
    ///   a valid keyframe and both frame-count and byte caps remain satisfied; otherwise the cache
    ///   is invalidated (`clear()`) until the next keyframe arrives.
    pub fn push(&mut self, frame: CachedGopFrame) {
        let bytes = frame.annex_b.len();
        if frame.is_keyframe {
            self.clear();
            if self.max_frames > 0 && bytes <= self.max_bytes {
                self.total_bytes = bytes;
                self.frames.push(frame);
            }
            return;
        }

        if self.frames.is_empty() {
            return;
        }

        if self.frames.len() < self.max_frames
            && self.total_bytes.saturating_add(bytes) <= self.max_bytes
        {
            self.total_bytes = self.total_bytes.saturating_add(bytes);
            self.frames.push(frame);
        } else {
            self.clear();
        }
    }

    /// Returns `true` if the cache holds a valid keyframe-led sequence that fits entirely within
    /// the given session outbox frame-count and byte budgets (ensuring replay cannot evict the
    /// leading IDR keyframe).
    pub const fn can_replay_within(
        &self,
        max_buffered_frames: usize,
        max_buffered_bytes: usize,
    ) -> bool {
        !self.frames.is_empty()
            && self.frames.len() <= max_buffered_frames
            && self.total_bytes <= max_buffered_bytes
    }

    /// Drains all cached Access Units in presentation order and resets retained memory to `0`.
    pub fn drain(&mut self) -> Vec<CachedGopFrame> {
        self.total_bytes = 0;
        std::mem::take(&mut self.frames)
    }

    /// Clears all cached Access Units and frees retained payload memory.
    pub fn clear(&mut self) {
        self.frames.clear();
        self.frames.shrink_to_fit();
        self.total_bytes = 0;
    }

    pub const fn len(&self) -> usize {
        self.frames.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

#[cfg(test)]
mod tests {
    use warpgate_common::RemoteBrowserViewport;

    use super::*;

    #[test]
    fn clamp_viewport_aligns_odd_requests_and_odd_limits_to_even_pixels() {
        let default_limits = RemoteBrowserSessionLimits::default();
        assert_eq!(clamp_viewport(597, 938, &default_limits), (596, 938));
        assert_eq!(clamp_viewport(1281, 721, &default_limits), (1280, 720));
        assert_eq!(clamp_viewport(321, 241, &default_limits), (320, 240));
        assert_eq!(clamp_viewport(100, 100, &default_limits), (320, 240));

        let odd_max_limits = RemoteBrowserSessionLimits {
            viewport_max: Some(RemoteBrowserViewport {
                width: 1365,
                height: 767,
            }),
            ..Default::default()
        };
        assert_eq!(clamp_viewport(1920, 1080, &odd_max_limits), (1364, 766));

        let tiny_odd_limits = RemoteBrowserSessionLimits {
            viewport_max: Some(RemoteBrowserViewport {
                width: 319,
                height: 239,
            }),
            ..Default::default()
        };
        assert_eq!(clamp_viewport(500, 500, &tiny_odd_limits), (320, 240));
    }

    #[test]
    fn nt_res_01_effective_viewport_clamps_to_profile_and_target_ceilings() {
        let permissive_limits = RemoteBrowserSessionLimits {
            viewport_max: Some(RemoteBrowserViewport {
                width: 7680,
                height: 4320,
            }),
            ..Default::default()
        };

        let profiles = [
            (SessionProfile::Compact, 1280u16, 720u16),
            (SessionProfile::Standard, 1920u16, 1080u16),
            (SessionProfile::HighMemory, 2560u16, 1440u16),
        ];

        for (profile, cap_w, cap_h) in profiles {
            for (req_w, req_h) in [(0u16, 0u16), (100, 100)] {
                let eff =
                    compute_effective_viewport(req_w, req_h, None, &permissive_limits, profile);
                assert_eq!(eff.css_width, 320);
                assert_eq!(eff.css_height, 240);
                assert_eq!(eff.stream_width, 320);
                assert_eq!(eff.stream_height, 240);
                assert!((eff.effective_dpr - 1.0).abs() < f64::EPSILON);
            }

            for (req_w, req_h) in [(7680u16, 4320u16), (16384, 16384)] {
                let eff =
                    compute_effective_viewport(req_w, req_h, None, &permissive_limits, profile);
                assert_eq!(eff.css_width, cap_w);
                assert_eq!(eff.css_height, cap_h);
                assert_eq!(eff.stream_width, cap_w);
                assert_eq!(eff.stream_height, cap_h);
                assert_eq!(eff.stream_width % 2, 0);
                assert_eq!(eff.stream_height % 2, 0);
                assert!((eff.effective_dpr - 1.0).abs() < f64::EPSILON);
            }
        }

        // Target viewport_max tighter than HighMemory profile cap must still bind.
        let tight_limits = RemoteBrowserSessionLimits {
            viewport_max: Some(RemoteBrowserViewport {
                width: 1600,
                height: 900,
            }),
            ..Default::default()
        };
        let eff = compute_effective_viewport(
            7680,
            4320,
            Some(2.0),
            &tight_limits,
            SessionProfile::HighMemory,
        );
        assert_eq!(eff.css_width, 1600);
        assert_eq!(eff.css_height, 900);
        assert_eq!(eff.stream_width, 1600);
        assert_eq!(eff.stream_height, 900);
    }

    #[test]
    fn nt_res_02_effective_viewport_enforces_even_alignment_for_yuv420p() {
        let default_limits = RemoteBrowserSessionLimits::default();
        let odd_req = compute_effective_viewport(
            1365,
            767,
            Some(1.0),
            &default_limits,
            SessionProfile::Standard,
        );
        assert_eq!(odd_req.css_width, 1364);
        assert_eq!(odd_req.css_height, 766);
        assert_eq!(odd_req.stream_width, 1364);
        assert_eq!(odd_req.stream_height, 766);
        assert_eq!(odd_req.stream_width % 2, 0);
        assert_eq!(odd_req.stream_height % 2, 0);
        assert!((odd_req.effective_dpr - 1.0).abs() < f64::EPSILON);

        let tiny_odd_limits = RemoteBrowserSessionLimits {
            viewport_max: Some(RemoteBrowserViewport {
                width: 319,
                height: 239,
            }),
            ..Default::default()
        };
        let tiny_eff = compute_effective_viewport(
            500,
            500,
            Some(2.0),
            &tiny_odd_limits,
            SessionProfile::Standard,
        );
        assert_eq!(tiny_eff.css_width, 320);
        assert_eq!(tiny_eff.css_height, 240);
        assert_eq!(tiny_eff.stream_width, 320);
        assert_eq!(tiny_eff.stream_height, 240);
        assert_eq!(tiny_eff.stream_width % 2, 0);
        assert_eq!(tiny_eff.stream_height % 2, 0);
        assert!((tiny_eff.effective_dpr - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn nt_res_03_effective_viewport_sanitizes_dpr_and_fits_hidpi_under_profile_cap() {
        let default_limits = RemoteBrowserSessionLimits::default();
        let bad_dprs = [
            None,
            Some(f32::NAN),
            Some(f32::INFINITY),
            Some(f32::NEG_INFINITY),
            Some(0.0),
            Some(-2.0),
            Some(0.5),
            Some(1.0),
        ];

        for raw_dpr in bad_dprs {
            let eff = compute_effective_viewport(
                1280,
                720,
                raw_dpr,
                &default_limits,
                SessionProfile::Standard,
            );
            assert!(eff.effective_dpr.is_finite());
            assert!((eff.effective_dpr - 1.0).abs() < f64::EPSILON);
            assert_eq!(eff.css_width, 1280);
            assert_eq!(eff.css_height, 720);
            assert_eq!(eff.stream_width, 1280);
            assert_eq!(eff.stream_height, 720);
        }

        // Extreme DPR (99.0) clamps to <= 2.0 and fits within Standard 1920x1080 cap.
        let extreme = compute_effective_viewport(
            640,
            360,
            Some(99.0),
            &default_limits,
            SessionProfile::Standard,
        );
        assert!(extreme.effective_dpr.is_finite());
        assert!(extreme.effective_dpr <= 2.0);
        assert_eq!(extreme.css_width, 640);
        assert_eq!(extreme.css_height, 360);
        assert_eq!(extreme.stream_width, 1280);
        assert_eq!(extreme.stream_height, 720);
        assert!((extreme.effective_dpr - 2.0).abs() < 1e-6);

        // 1280x720 @ dpr=2.0 on Standard -> css=1280x720, stream=1920x1080, effective_dpr=1.5
        let std_hidpi = compute_effective_viewport(
            1280,
            720,
            Some(2.0),
            &default_limits,
            SessionProfile::Standard,
        );
        assert!(std_hidpi.effective_dpr.is_finite());
        assert_eq!(std_hidpi.css_width, 1280);
        assert_eq!(std_hidpi.css_height, 720);
        assert_eq!(std_hidpi.stream_width, 1920);
        assert_eq!(std_hidpi.stream_height, 1080);
        assert!((std_hidpi.effective_dpr - 1.5).abs() < 1e-6);

        // 1280x720 @ dpr=2.0 on HighMemory (with permissive viewport_max) -> stream=2560x1440, effective_dpr=2.0
        let high_limits = RemoteBrowserSessionLimits {
            viewport_max: Some(RemoteBrowserViewport {
                width: 2560,
                height: 1440,
            }),
            ..Default::default()
        };
        let high_hidpi = compute_effective_viewport(
            1280,
            720,
            Some(2.0),
            &high_limits,
            SessionProfile::HighMemory,
        );
        assert!(high_hidpi.effective_dpr.is_finite());
        assert_eq!(high_hidpi.css_width, 1280);
        assert_eq!(high_hidpi.css_height, 720);
        assert_eq!(high_hidpi.stream_width, 2560);
        assert_eq!(high_hidpi.stream_height, 1440);
        assert!((high_hidpi.effective_dpr - 2.0).abs() < 1e-6);
    }

    #[test]
    fn adaptive_media_controller_tracks_steady_state_stats() {
        let mut ctrl = AdaptiveMediaController::new(AdaptiveMediaConfig::default(), 1280, 720);
        assert_eq!(ctrl.stats(), MediaStats::default());

        let _ = ctrl.record_frame_delivery(1024, 0);
        let _ = ctrl.record_frame_delivery(2048, 2);
        let _ = ctrl.record_frame_delivery(512, 1);

        assert_eq!(
            ctrl.stats(),
            MediaStats {
                frames_sent: 3,
                bytes_sent: 3584,
                outbox_drops: 3,
            }
        );
    }

    #[test]
    fn gop_shedder_skips_deltas_after_non_keyframe_drop_until_next_keyframe() {
        let mut shedder = GopShedder::new();
        assert!(!shedder.awaiting_keyframe());
        assert_eq!(shedder.shed_frames(), 0);

        // Normal GOP progression: keyframe + deltas pass through.
        assert!(shedder.should_forward(true));
        assert!(shedder.should_forward(false));
        assert!(shedder.should_forward(false));
        assert!(!shedder.awaiting_keyframe());

        // Non-keyframe dropped under backpressure -> enter awaiting_keyframe state.
        shedder.on_frame_dropped(false);
        assert!(shedder.awaiting_keyframe());

        // All subsequent non-keyframes are skipped.
        assert!(!shedder.should_forward(false));
        assert!(!shedder.should_forward(false));
        assert!(!shedder.should_forward(false));
        assert_eq!(shedder.shed_frames(), 3);
        assert!(shedder.awaiting_keyframe());

        // Next keyframe clears awaiting_keyframe and resumes forwarding.
        assert!(shedder.should_forward(true));
        assert!(!shedder.awaiting_keyframe());
        assert!(shedder.should_forward(false));
        assert_eq!(shedder.shed_frames(), 3);

        // Keyframe evicting older frames in outbox does not stall the new GOP, whereas an
        // oversized keyframe or a dropped non-keyframe does.
        shedder.on_outbox_push(true, 2, false);
        assert!(!shedder.awaiting_keyframe());
        shedder.on_outbox_push(false, 1, false);
        assert!(shedder.awaiting_keyframe());
        assert!(!shedder.should_forward(false));
        assert!(shedder.should_forward(true));
        assert!(!shedder.awaiting_keyframe());

        shedder.on_outbox_push(true, 1, true);
        assert!(shedder.awaiting_keyframe());
        assert!(shedder.should_forward(true));
        assert!(!shedder.awaiting_keyframe());

        // Explicit RequestKeyframe skips deltas until next keyframe.
        shedder.request_keyframe();
        assert!(shedder.awaiting_keyframe());
        assert!(!shedder.should_forward(false));
        assert!(shedder.should_forward(true));
        assert!(!shedder.awaiting_keyframe());
    }

    fn make_cached_frame(is_keyframe: bool, bytes: usize, ts: u32) -> CachedGopFrame {
        CachedGopFrame {
            width: 1280,
            height: 720,
            timestamp_ms: ts,
            annex_b: vec![if is_keyframe { 0x65 } else { 0x41 }; bytes],
            is_keyframe,
        }
    }

    #[test]
    fn initial_gop_cache_requires_leading_keyframe_and_enforces_caps() {
        let mut cache = InitialGopCache::with_limits(3, 100);
        assert!(cache.is_empty());
        assert!(!cache.can_replay_within(8, 1024));

        // Deltas before any keyframe are ignored.
        cache.push(make_cached_frame(false, 20, 1));
        assert!(cache.is_empty());

        // Keyframe starts GOP; deltas append while within frame & byte limits.
        cache.push(make_cached_frame(true, 40, 2));
        cache.push(make_cached_frame(false, 30, 3));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.total_bytes(), 70);
        assert!(cache.can_replay_within(2, 70));
        assert!(!cache.can_replay_within(1, 70));
        assert!(!cache.can_replay_within(2, 69));

        // Exceeding byte cap invalidates cache cleanly until next keyframe.
        cache.push(make_cached_frame(false, 31, 4));
        assert!(cache.is_empty());
        assert_eq!(cache.total_bytes(), 0);

        // Subsequent delta stays ignored until next keyframe.
        cache.push(make_cached_frame(false, 10, 5));
        assert!(cache.is_empty());

        // Oversized keyframe clears cache without storing.
        cache.push(make_cached_frame(true, 101, 6));
        assert!(cache.is_empty());

        // Valid keyframe + deltas up to frame cap, then overflow clears.
        cache.push(make_cached_frame(true, 10, 7));
        cache.push(make_cached_frame(false, 10, 8));
        cache.push(make_cached_frame(false, 10, 9));
        assert_eq!(cache.len(), 3);
        cache.push(make_cached_frame(false, 10, 10));
        assert!(cache.is_empty());

        // New keyframe resets previous GOP and drain empties memory.
        cache.push(make_cached_frame(true, 20, 11));
        cache.push(make_cached_frame(false, 15, 12));
        cache.push(make_cached_frame(true, 25, 13));
        let drained = cache.drain();
        assert!(cache.is_empty());
        assert_eq!(cache.total_bytes(), 0);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].timestamp_ms, 13);
        assert!(drained[0].is_keyframe);
    }
}
