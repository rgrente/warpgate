# Proposal: RBI Session Recording Integrated into Warpgate Admin UI (`2.2`)

## Why

Warpgate provides native session recording and in-browser Admin UI playback for SSH (`Terminal`), RDP/VNC (`Desktop`), Kubernetes (`Kubernetes`), and raw network (`Traffic`) sessions, backed by unified Disk/S3/Azure storage, HTTP `Range` seeking, and live-watch WebSockets. `RemoteBrowser` (RBI) sessions currently emit structured audit events (`rbi_session_admitted`, `rbi_egress_blocked`, `rbi_egress_auth_configured`, `rbi_egress_auth_failed`, `rbi_transfer_blocked`, `rbi_session_closed`) but have no visual or timeline session recording.

With **WRBI v2** (`openspec/specs/rbi-wrbi-v2/spec.md`) empirically validated on Kata 4.4.0 at **23.97 fps / 2,256 kbps (~11.5 KiB/AU — 17× smaller than WRBI v1 JPEG)** with zero host-side video transcoding, Warpgate can record RBI sessions directly from the elementary H.264 Annex-B Access Unit stream (with automatic fallback to WRBI v1 JPEG frames when H.264 capture is unavailable), store them via Warpgate's existing `SessionRecordings` infrastructure (`data.ndjson` + `index.ndjson`), and play them back—both archived and live—inside the Warpgate Admin UI.

## Target Stream & Git Lineage

- **Target stream**: `rgrente/warpgate` (`origin`) converged `v0.32.0+` integration lineage (`integration/v032`, baseline `b6e07328`), implemented on an isolated feature branch (`feat/rbi-session-recording`) branched from `integration/v032`.
- **Upstream & PR #3090 boundary**: Strictly fork-only (`origin`). **Zero writes to `warp-tech/warpgate` (`upstream`)** and **no modifications to Draft PR #3090** (`origin/feat/authzen-native-admission`).

## What Changes

- Add `RecordingKind::RemoteBrowser` (`"remote_browser"`) to `warpgate-db-entities/src/Recording.rs` (with DB migration `m00116_remote_browser_recording_kind` widening `recordings.kind` from `String(16)` to `String(32)` on non-SQLite backends for parity with `m00113_remote_browser_target_kind`).
- Implement `RemoteBrowserRecorder` in `warpgate-core/src/recordings/remote_browser.rs`, conforming to Warpgate's `Recorder` trait and folder layout (`data.ndjson` + `index.ndjson`), supporting:
  - **WRBI v2 H.264 Annex-B Access Units** (primary, zero host-side video decoding/re-encoding; every IDR/SPS keyframe records a byte-offset seek anchor in `index.ndjson`).
  - **WRBI v1 JPEG/WebP frames** (automatic fallback when guest H.264 capture is unavailable, rate-capped to bound storage).
  - **Secret-free structured timeline events**: sanitized navigation transitions (origin + path only; userinfo, query strings, and fragments stripped), policy/security events (`egress_blocked`, `egress_auth_failed`, `transfer_blocked`, `file_transfer_allowed`, `file_transfer_blocked`, `revoked`), viewport resizes, pointer clicks, and redacted/gated keyboard metadata (never recording `ClipboardPaste` plaintext or cleartext passwords).
  - **Bounded non-blocking recorder queue** with GOP-aware drop and explicit `RecordingGap` markers + `rbi_recording_gap` audit warning so slow disk/S3 storage never OOMs Warpgate or stalls live RBI sessions.
- Wire `RemoteBrowserRecorder` into `RbiClientManager` (`warpgate-rbi/src/manager.rs`), tapping the media stream **before** per-viewer outbox shedding (so slow or temporarily disconnected viewers still produce complete audit recordings), respecting global `Parameters::recordings_enable` and closing cleanly on session end, revocation, or graceful shutdown.
- Add `RemoteBrowserRecordingPlayer.svelte` in `warpgate-web/src/admin/player/` and wire it into `Recording.svelte` for `RecordingKind.RemoteBrowser`, reusing `PlaybackController`, `PlayerToolbar`, `rangeStream.ts`, HTTP `Range` seeking, live-watch WebSocket streaming (`/@warpgate/admin/api/recordings/:id/stream`), WebCodecs `VideoDecoder` (H.264) + `createImageBitmap` (JPEG fallback), and a Security/Navigation event timeline panel.

## Capabilities

### New Capabilities

- `rbi-session-recording`: visual and security-timeline recording of RBI sessions via Warpgate's `SessionRecordings` subsystem with zero host-side video transcoding and native Admin UI playback (recorded and live).

### Modified Capabilities

- None promoted directly; builds on canonical `remote-browser-access`, `rbi-wrbi-v2`, and `rbi-egress-auth` without modifying existing `Terminal`, `Desktop`, `Kubernetes`, or `Traffic` recording formats or players.

## Out of Scope

- Host-side video decoding, re-encoding, or MP4/WebM server-side remuxing using C/C++ codecs on untrusted guest pixels (strictly forbidden by the RBI zero-host-transcoding trust boundary).
- OCR/full-text indexing of rendered frames or pixel-level masking of password fields rendered by target web pages (documented residual: visual frames capture what the browser renders, matching RDP/VNC `Desktop` recordings).
- Audio capture/recording.
- Mandatory fail-closed session termination on storage write errors (optional future compliance mode; Vague 2.2 documents bounded queue + explicit `RecordingGap` audit event as the default, while defining the hook cleanly).
- Any modification to `warp-tech/warpgate` (`upstream`) or Draft PR #3090.

## Impact

- `warpgate-db-entities` & `warpgate-db-migrations`: `RecordingKind::RemoteBrowser`, `m00116_remote_browser_recording_kind`.
- `warpgate-core`: `recordings/remote_browser.rs` (`RemoteBrowserRecorder`, `RemoteBrowserRecordingItem`, `RemoteBrowserRecordingMetadata`, `IndexEntry`).
- `warpgate-rbi`: recorder lifecycle integration in `manager.rs`, pre-outbox media tap (WRBI v2 & WRBI v1), sanitized navigation/policy event forwarding, `rbi_recording_gap` audit event.
- `warpgate-admin`: zero new API endpoints required (reuses `/recordings/:id`, `/data`, `/index`, `/stream` with `AdminPermission::RecordingsView` and cross-node `recording_owner` proxying); OpenAPI enum regeneration.
- `warpgate-web`: `RemoteBrowserRecordingPlayer.svelte`, `Recording.svelte`, regenerated admin TS client.
- `warpgate-rbi-broker` & guest OCI image: **zero changes required** (`vsock:3130` H.264 stream already exists).
