# rbi-session-recording Specification

## Purpose

Defines native visual and security-timeline session recording (`RecordingKind::RemoteBrowser`) for Warpgate Remote Browser Isolation (RBI) sessions using Warpgate's `SessionRecordings` infrastructure (`data.ndjson` + `index.ndjson`), tapping the pre-outbox WRBI v2 H.264 Annex-B elementary stream (with WRBI v1 JPEG/WebP fallback) with zero host-side video transcoding, bounded GOP-aware backpressure, strict URL/credential redaction, and Admin UI archived and live playback.

## Requirements

### Requirement: Native Warpgate recording of RBI sessions with zero host transcoding
When global session recording (`Parameters::recordings_enable`) is enabled, Warpgate SHALL record `RemoteBrowser` sessions as `RecordingKind::RemoteBrowser` using `SessionRecordings` (`data.ndjson` + `index.ndjson`), tapping the WRBI v2 H.264 Annex-B elementary stream (with automatic fallback to WRBI v1 JPEG/WebP frames when guest H.264 capture is unavailable) without decoding or re-encoding video pixels on the Warpgate host.

#### Scenario: WRBI v2 session recorded with keyframe seek anchors
- **WHEN** `recordings_enable` is `true` and an RBI session streams WRBI v2 H.264 Access Units
- **THEN** Warpgate SHALL persist `H264Frame` items to `data.ndjson`, record an `IndexEntry::Keyframe` byte offset in `index.ndjson` for every `is_keyframe == true` Access Unit, and finalize `IndexEntry::End` and `recordings.ended` upon session close or revocation

#### Scenario: Slow or disconnected viewer does not drop recorded frames
- **WHEN** a viewer experiences WebSocket backpressure causing client outbox frame drops or disconnects temporarily
- **THEN** `RemoteBrowserRecorder` SHALL continue capturing the pre-outbox guest media stream without mirroring client-side outbox drops

#### Scenario: Fallback recording when H.264 capture is unavailable
- **WHEN** `recordings_enable` is `true` and the guest sandbox does not provide a `vsock:3130` H.264 stream
- **THEN** `RemoteBrowserRecorder` SHALL record rate-capped WRBI v1 `ImageFrame` items with periodic keyframe seek anchors in `index.ndjson`

### Requirement: Bounded backpressure and secret-free recording timeline
`RemoteBrowserRecorder` SHALL bound in-memory buffering so storage stalls cannot exhaust Warpgate memory or block the live RBI session, and SHALL strictly exclude credentials, URL query parameters/fragments, clipboard text, and raw keystroke characters from recorded metadata.

#### Scenario: Storage stall triggers bounded GOP-aware drop with gap audit
- **WHEN** the underlying recording sink (disk or S3/Azure) stalls and fills the recorder's bounded queue
- **THEN** the recorder SHALL shed non-keyframe frames using GOP-aware shedding, emit a `RecordingGap` item and a `rbi_recording_gap` audit warning, and resume cleanly at the next keyframe without crashing or stalling the RBI session

#### Scenario: Sensitive URL tokens and clipboard payloads redacted from recording
- **WHEN** the remote browser navigates to a URL containing userinfo, query parameters (such as `?code=` or `?token=`), or fragments, or when the user pastes clipboard text or types credentials
- **THEN** `data.ndjson` and `index.ndjson` SHALL store only the sanitized `scheme://host[:port]/path` for navigation events and SHALL NOT persist query strings, fragments, userinfo, clipboard text, or cleartext keystroke characters

### Requirement: Admin UI playback, seeking, and live viewing
Administrators holding `AdminPermission::RecordingsView` SHALL be able to replay completed RBI recordings with keyframe-accurate seeking and watch in-progress RBI recordings live inside the Warpgate Admin UI across both single-node and clustered deployments.

#### Scenario: Admin replays completed H.264 RBI recording with seek and event timeline
- **WHEN** an authorized admin opens a completed `RecordingKind::RemoteBrowser` recording in the Admin UI using a WebCodecs-capable browser
- **THEN** `RemoteBrowserRecordingPlayer` SHALL load `index.ndjson` and `data.ndjson` via HTTP `Range` requests, decode `H264Frame` GOPs onto the canvas, seek cleanly to any timestamp or navigation/policy event marker, and reject unauthorized users without `RecordingsView`

#### Scenario: Admin watches active RBI recording live
- **WHEN** an authorized admin opens an in-progress `RecordingKind::RemoteBrowser` recording
- **THEN** the Admin UI SHALL attach to `/@warpgate/admin/api/recordings/:id/stream` (proxied to the owning cluster node when applicable) and render live frames starting from the nearest keyframe alongside real-time navigation and policy events
