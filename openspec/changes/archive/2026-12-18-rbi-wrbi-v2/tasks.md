# Tasks: WRBI v2 Media Transport (Vague 3c)

- [x] **1. Protocol & GOP-Aware Backpressure (`warpgate-rbi`)**:
  - Add `WRBI v2` 24-byte header encoder/parser (`protocol.rs`), `MediaCapabilities { h264_webcodecs }` and `RequestKeyframe` to `RbiClientMessage`, and Annex-B Access Unit NALU keyframe detector (`is_h264_keyframe_au`).
  - Implement GOP-aware shedding (`GopShedder` / `awaiting_keyframe` + pre-enqueue outbox saturation & `CursorChanged` eviction checks) in `media.rs` / `manager.rs` with unit & integration tests.
- [x] **2. Guest H.264 Capture & Broker Media Bridge (`warpgate-rbi-broker`)**:
  - Add `Xvfb + ffmpeg libx264` capture pipeline + O(N) cursor `AnnexBAccessUnitSplitter` in `guest.rs` (fallback to CDP screencast if `Xvfb`/`ffmpeg` absent) and `vsock:3130` listener verifying `peer_cid == VMADDR_CID_HOST`.
  - Add broker media bridge (`media_uds_path` / `vsock:3130`) in `broker.rs` / `protocol.rs`.
- [x] **3. Frontend `WebCodecs VideoDecoder` (`warpgate-web/src/gateway/WebRbi.svelte`)**:
  - Probe `VideoDecoder.isConfigSupported({ codec: 'avc1.42E01F' })`, send `MediaCapabilities`, decode `WRBI v2` binary frames onto canvas, bound `decodeQueueSize <= 8`, and send `RequestKeyframe` on decode error/reconnect with automatic fallback to `WRBI v1` (including after 3 consecutive runtime decoder errors).
- [x] **4. Tests & Independent Security Review**:
  - `cargo test -p warpgate-rbi -p warpgate-rbi-broker --offline` (**86 passed, 0 failed**), `warpgate-web` (`svelte-check` 0 errors + `vite build`), and `gemini-4-neon` independent review (**APPROVED**, 0 CRITICAL/HIGH/MEDIUM).
