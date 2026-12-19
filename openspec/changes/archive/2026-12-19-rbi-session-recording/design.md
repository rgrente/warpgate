# Design: RBI Session Recording Integrated into Warpgate Admin UI (`2.2`)

## Baseline & Architectural Alignment

- **Codebase baseline**: `integration/v032` (`b6e07328`).
- **Existing Warpgate recording seams reused directly**:
  - `SessionRecordings::start::<T, M>(&target_session_id, metadata)` (`warpgate-core/src/recordings/mod.rs:215`), gated by `Parameters::recordings_enable`.
  - Folder-based storage layout (`data.ndjson` + `index.ndjson`) supporting Local Disk, S3, and Azure Blob (`warpgate-core/src/recordings/storage.rs`), `RawRecordingWriter` / `NDJsonRecordingWriter`, and graceful `SessionRecordings::shutdown()` (25 s bounded flush).
  - Admin playback API (`warpgate-admin/src/api/recordings_detail.rs`):
    - `GET /@warpgate/admin/api/recordings/:id` (`AdminPermission::RecordingsView`)
    - `GET /@warpgate/admin/api/recordings/:id/data` (`Range: bytes=N-` streaming & S3/Azure presigned or proxied reads)
    - `GET /@warpgate/admin/api/recordings/:id/index` (seek anchors, resize events, heatmap, end duration)
    - `WS /@warpgate/admin/api/recordings/:id/stream` (`LiveChunk` live broadcast + lag replay + cross-node `recording_owner` forwarding)
  - Admin frontend playback framework (`warpgate-web/src/admin/player/{PlaybackController,PlayerToolbar,rangeStream}.ts` and `warpgate-web/src/admin/status/Recording.svelte`).

## 1. Database & Entity Model

- **`warpgate-db-entities/src/Recording.rs`**:
  - Add variant `#[sea_orm(string_value = "remote_browser")] RemoteBrowser` to `RecordingKind`.
  - Update `db_type` to `String(StringLen::N(32))` (matching `TargetKind` in `m00113_remote_browser_target_kind.rs`).
- **`warpgate-db-migrations/src/m00116_remote_browser_recording_kind.rs`**:
  - Widen `recordings.kind` to `VARCHAR(32) NOT NULL` on non-SQLite backends (`up` -> 32, `down` -> 16) with round-trip SQLite test verifying `RecordingKind::RemoteBrowser` persistence and rollback.

## 2. Recording Format (`data.ndjson` + `index.ndjson`)

### Rationale for `data.ndjson` + `index.ndjson` over a Custom Binary Format

Reusing Warpgate's existing `NDJsonRecordingWriter` format gives RBI recordings immediate, zero-friction compatibility with:
1. Local disk, S3, and Azure streaming upload/download (`storage.rs`).
2. HTTP `Range: bytes=N-` random-access seeking (`rangeStream.ts`).
3. Live admin viewing (`WS /stream` with `LiveStreamMessage::Data { data, offset }`, `MAX_LAG_REPLAY_SPAN`, and cross-node cluster proxying).

At the empirically measured WRBI v2 1080p bitrate (**2,256 kbps / 11.50 KiB/AU**), base64 encoding inside `data.ndjson` yields ~**3.0 Mbps (~22.5 MB/min)** — still **12.5× smaller** than raw WRBI v1 JPEG while requiring zero new admin streaming endpoints or custom container parsers.

### `RemoteBrowserRecordingMetadata` (stored in `recordings.metadata` JSON)

```rust
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "type")]
pub enum RemoteBrowserRecordingMetadata {
    #[serde(rename = "remote_browser")]
    RemoteBrowser {
        target_name: String,
        target_host: String, // sanitized via sanitize_destination_host (no credentials/path/query)
        initial_width: u16,
        initial_height: u16,
    },
}
```

### `RemoteBrowserRecordingItem` (lines in `data.ndjson`)

```rust
#[derive(Serialize, Deserialize, Debug, Clone)]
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
        format: String, // "jpeg" | "webp"
        #[serde(with = "warpgate_common::helpers::serde_base64")]
        data: Bytes,
    },
    /// Sanitized navigation URL: scheme + host + optional port + path ONLY.
    /// Userinfo, query parameters (?code=..., ?token=...), and fragments (#access_token=...) are STRIPPED.
    Navigation {
        time: f32,
        url: String,
    },
    /// Secret-free security/lifecycle event (egress_blocked, egress_auth_failed,
    /// transfer_blocked, file_transfer_allowed, file_transfer_blocked, session_revoked).
    /// Note: pre-admission `rbi_egress_auth_failed` (e.g. `secret://` resolution error) aborts
    /// before session/recorder creation; mid-session `rbi_egress_auth_failed` inside `EgressProxy`
    /// (e.g. `upstream_mtls_handshake_failed` from Lot `2.1`) is recorded here with its non-secret reason.
    PolicyEvent {
        time: f32,
        event: String,
        detail: String,
    },
    /// Pointer button click / move audit marker (x, y in viewport coordinates).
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
```

### `IndexEntry` (lines in `index.ndjson`)

```rust
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "type", rename_all = "snake_case")]
enum RbiIndexEntry {
    /// Byte offset in `data.ndjson` of an H.264 keyframe (`is_keyframe == true`)
    /// or periodic WRBI v1 `ImageFrame` seek anchor (at least every 2s or 1 MiB).
    Keyframe { time: f32, offset: usize },
    Resize { time: f32, width: u16, height: u16 },
    Input { time: f32 },
    /// Navigation or policy event marker rendered on the scrubber timeline.
    Event { time: f32, kind: String, label: String },
    End { time: f32 },
}
```

### Sensitive Data & Privacy Rules

1. **URL sanitization**: Every `Navigation` item strips userinfo, `?query`, and `#fragment` (retaining `scheme://host[:port]/path`, truncated to 512 chars, ASCII graphic only) so OAuth authorization codes, SAML tokens, and magic links in URLs are never persisted.
2. **No clipboard plaintext recording**: `RbiClientMessage::ClipboardPaste { text }` is NEVER written to `data.ndjson` (only an optional `Input` timestamp tick in `index.ndjson` or omitted entirely).
3. **No raw keystroke plaintext by default**: `RbiClientMessage::Key` does NOT write typed characters/passwords into `data.ndjson` — only timestamped `IndexEntry::Input { time }` heatmap ticks are emitted, avoiding cleartext password capture in JSON logs. (Rendered pixels remain visible in the video stream, consistent with `Desktop` recordings.)
4. **Zero host-side transcoding**: Warpgate never parses pixels or invokes a video decoder/encoder on the host. It reuses the existing `is_h264_keyframe_au` NAL start-code scanner (`protocol.rs:107`) on `H264Frame` bytes and validates JPEG/WebP magic bytes (`FrameFormat::detect_from_bytes`) on `ImageFrame` bytes.

## 3. Capture & Backpressure Architecture (`warpgate-rbi/src/manager.rs`)

### Pre-Outbox Media Tap & Stream Selection

1. **Start recording at admission**: In `drive_admitted_session` (`manager.rs:1059`), call `services.recordings.start::<RemoteBrowserRecorder, _>(&target_session_id, metadata).await`. If `recordings_enable == false`, `recorder` is `None` (zero overhead).
2. **Independent of viewer capability/backpressure**:
   - When `recorder.is_some()` and the guest supports `h264_capture` (`sandbox.media_uds_path` or `remote_media_rx` present), **connect the guest H.264 media stream (`vsock:3130` / QUIC `0x04`) immediately at session start**, even if the connected viewer uses `WRBI v1` JPEG or has temporarily disconnected during the 60s grace period!
   - Tap every received `GuestMediaAuFrame` into the recorder **before** `gop_shedder` / `session.push_frame` so slow viewer connections never create holes in the audit recording.
   - If the guest does not provide `vsock:3130` H.264 (fallback image without `Xvfb`/`ffmpeg`), tap `CdpDriverEvent::Frame` (WRBI v1 JPEG/WebP) into `RemoteBrowserRecorder`, rate-capped to at most `10 fps` (`MIN_FALLBACK_FRAME_INTERVAL = 100ms`) so fallback recordings stay bounded in size.
3. **Bounded Non-Blocking Queue (`mpsc::channel`, max 64 frames / 16 MiB byte budget)**:
   - `RemoteBrowserRecorder` spawns an internal writer task draining a bounded channel so disk/S3 latency NEVER blocks the RBI event loop.
   - If the channel is full (e.g. S3 outage or saturated disk), drop incoming non-keyframes using a dedicated `GopShedder` inside the recorder, increment `dropped_frames`, emit a `rbi_recording_gap` audit warning (rate-limited), and write a `RecordingGap { time, dropped_frames, reason }` item as soon as capacity returns (followed by the next IDR keyframe).
4. **Clean finalization**:
   - On session close, revocation, crash, or `SessionRecordings::shutdown()`, send final `PolicyEvent` (if revoked), flush queued items with bounded timeout, write `RbiIndexEntry::End { time }`, and drop writers so `RecordingCompletion` stamps `recordings.ended` in the database.

## 4. Admin UI Playback (`warpgate-web/src/admin/player/RemoteBrowserRecordingPlayer.svelte`)

- Registered in `warpgate-web/src/admin/status/Recording.svelte`:
  ```svelte
  {#if recording?.kind === RecordingKind.RemoteBrowser}
      <RemoteBrowserRecordingPlayer {recording} />
  {/if}
  ```
- **Dual-codec player**:
  - Reuses `PlaybackController`, `PlayerToolbar`, and `rangeStream.ts` (`DATA_URL`, `INDEX_URL`, `STREAM_URL`).
  - **H.264 path (`H264Frame`)**: Uses browser `WebCodecs` `VideoDecoder` (`avc1.42E01F`, Annex-B chunks via `EncodedVideoChunk`), resetting/flushing decoder cleanly on seek to the nearest preceding `IndexEntry::Keyframe` byte offset in `index.ndjson`, feeding the IDR + subsequent delta frames up to the target timestamp, and painting decoded `VideoFrame`s onto `<canvas>` (`frame.close()` immediately to prevent GPU memory leaks).
  - **Unsupported WebCodecs fallback notice**: If an admin opens an H.264 recording in a browser/context without `VideoDecoder` support, show an explicit actionable notice (use HTTPS + Chromium/Edge/Safari/Firefox with WebCodecs) while still displaying the full Navigation & Security Event timeline!
  - **WRBI v1 path (`ImageFrame`)**: Decodes JPEG/WebP base64 blobs via `createImageBitmap` onto the same `<canvas>`.
  - **Live-watch mode**: Subscribes to `WS /@warpgate/admin/api/recordings/:id/stream`. For live H.264 sessions, splices from the last keyframe in the snapshot or waits for the first live `keyframe: true` `H264Frame` before feeding the `VideoDecoder`.
  - **Timeline & Audit Overlay**: Renders scrubber markers from `index.ndjson` (`Event` entries) and a collapsible chronological event list (navigated origins/paths, blocked egress, blocked transfers, file-transfer SHA-256 verdicts) where clicking any event seeks the player directly to that timestamp.

## 5. Performance & Storage Sizing

- At 1080p 24 fps (WRBI v2 baseline): ~3.0 Mbps in `data.ndjson` (~1.35 GB/hour active scrolling, much lower when idle since x264 emits tiny P-frames on static pages).
- Zero additional guest CPU cost when viewer already negotiates WRBI v2 (single `ffmpeg` stream shared by viewer + recorder).
- When viewer uses WRBI v1 while recording uses WRBI v2, guest runs both Xvfb+ffmpeg (recording) and CDP screencast (viewer); document this overhead and cap fallback WRBI v1 recording at 10 fps when H.264 is absent.
