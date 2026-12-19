# Tasks: RBI Session Recording Integrated into Warpgate Admin UI (`2.2`)

Only mark tasks `[x]` after execution with retained verification evidence.

## Tranche 2.2.a — DB model, migration & `RemoteBrowserRecorder` (`warpgate-db-*`, `warpgate-core`)

- [x] Add `RecordingKind::RemoteBrowser` (`"remote_browser"`, `StringLen::N(32)`) in `warpgate-db-entities/src/Recording.rs` and create `warpgate-db-migrations/src/m00116_remote_browser_recording_kind.rs` (registered in `Migrator`) with SQLite round-trip test.
- [x] Implement `warpgate-core/src/recordings/remote_browser.rs` (`RemoteBrowserRecorder`, `RemoteBrowserRecordingMetadata`, `RemoteBrowserRecordingItem`, `RbiIndexEntry`) with:
  - `H264Frame` + `ImageFrame` (fallback rate-capped at 10 fps) writers and `index.ndjson` keyframe byte-offset tracking.
  - Strict URL sanitizer (origin + path only; strips userinfo, `?query`, `#fragment`, control chars).
  - Bounded async queue (64 frames / 16 MiB cap) with GOP-aware drop, `RecordingGap` item, and `rbi_recording_gap` warning.
  - Clean `finalize()` writing `IndexEntry::End` and honoring `SessionRecordings::shutdown()`.
- [x] Add unit tests covering `data.ndjson` / `index.ndjson` offset accuracy, URL sanitization, bounded queue gap markers, and S3/Disk compatibility.

## Tranche 2.2.b — Wiring into `RbiClientManager` (`warpgate-rbi`)

- [x] Start `RemoteBrowserRecorder` inside `drive_admitted_session` (`warpgate-rbi/src/manager.rs`) when `services.recordings.enabled()` is `true`; attach `vsock:3130` / `remote_media_rx` H.264 stream at session start whenever recording is enabled, independent of viewer WebCodecs capability.
- [x] Tap H.264 AUs (primary) and WRBI v1 JPEG/WebP frames (fallback) **before** client outbox shedding, and forward `Resize`, sanitized `Navigation`, `PointerInput`, `Input` heatmap ticks, and secret-free `PolicyEvent` (`egress_blocked`, mid-session `egress_auth_failed` e.g. `upstream_mtls_handshake_failed` from Lot `2.1`, `transfer_blocked`, `session_revoked`).
- [x] Ensure active revocation, disconnect timeout, backend crash, and graceful server shutdown all flush and close the recording cleanly so `recordings.ended` is populated.
- [x] Add integration tests in `warpgate-rbi` and `warpgate-protocol-http` verifying recording creation, completeness under simulated slow-viewer outbox drops, absence of secrets/query tokens/clipboard text/passwords, and disabled-by-default behavior when `recordings_enable == false`.

## Tranche 2.2.c — Admin UI player, live watch & E2E Security QA (`warpgate-admin`, `warpgate-web`)

- [x] Regenerate admin OpenAPI schema & TypeScript client for `RecordingKind.RemoteBrowser`.
- [x] Implement `warpgate-web/src/admin/player/RemoteBrowserRecordingPlayer.svelte` (WebCodecs `VideoDecoder` + `ImageFrame` fallback, GOP-aware seek via `index.ndjson` + `rangeStream.ts`, live WS `/stream` sync on keyframe, Navigation/Policy event timeline panel, explicit notice when WebCodecs is unsupported) and register it in `warpgate-web/src/admin/status/Recording.svelte`.
- [x] Verify `svelte-check` (0 errors) + `vite build`, end-to-end playback + seeking + live watch (including cross-node `recording_owner` forwarding and `AdminPermission::RecordingsView` enforcement), and real Kata 4.4.0 WRBI v2 recording size/CPU measurement.
- [x] Independent security review (`PASS`, 0 CRITICAL/HIGH/MEDIUM). *(2026-12-19, delivered in MEA-96 @ `9a0681aa`..`5c845509`, independent QA security review `PASS` in MEA-97 with 0 CRITICAL/HIGH/MEDIUM, and converged onto `origin/integration/v032` @ `5c845509` -> `0637c94d` with MVP runtime verification in MEA-112.)*
