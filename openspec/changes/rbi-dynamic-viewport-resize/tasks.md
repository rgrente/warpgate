# Implementation Tasks: Dynamic RBI Viewport & Resolution Adaptation on Window Resize (`1.2b` / `MEA-124`)

> **Governance & execution rules**:
> - Execution starts **only after** `MEA-140` (upstream compliance Lots A–E) completes on `integration/v032` and `paperclip-sec` validates §4 of `design.md` (`Gate 1.2b-SEC`, reviewable jointly with `1.1`).
> - All tasks target `rgrente/warpgate` (`origin`) on `integration/v032` (plus guest OCI rebuild / `/srv/data/projects/warpgate-dev-preview/mvp` verification in Lot `1.2b-C`).
> - **Mark a task `[x]` ONLY when executed with retained verification evidence** (commit SHA + test output), never when merely specified.
> - **Strict PR isolation**: **ZERO OpenSpec artifacts** (`openspec/`, `.openspec*`, `.gitignore` edits) may ever enter any code repository or commit.
> - **Zero writes to `upstream` (`warp-tech/warpgate`)** and **Draft PR `#3090` (`bbe91c9b`) strictly untouched**.
> - Each Dev lot (`1.2b-A`, `1.2b-B`, `1.2b-C`) is calibrated for **1 focused `paperclip-dev` run (< 45 min / < 60 turns)**.

---

## Gate `1.2b-SEC` — Pre-Dev Security Sign-Off (`paperclip-sec`)

- [ ] **SEC-1.2b** Submit `openspec/changes/rbi-dynamic-viewport-resize/design.md` (§4: `SessionProfile` pixel/RAM ceilings, `500ms` server-side anti-DoS coalescer, always-on `vsock:3131` SAS isolation when `upload == false && download == false`, and UID-1000 + seccomp-BPF enforcement on respawned `ffmpeg`/`xrandr`) to `paperclip-sec` and record `PASS` before starting Lot `1.2b-A`.

---

## Lot `1.2b-A` — Profile Ceilings, DPR/Even-Alignment Math & Wire Protocol Types

*Target budget: 1 `paperclip-dev` run (~35 min / < 45 turns). Base: `origin/integration/v032` post-`MEA-140`.*

- [ ] **A2.1** Add `SessionProfile::max_physical_viewport()` and `SessionProfile::h264_bitrate_kbps()` (`Compact`: `1280×720` / `1500k`, `Standard`: `1920×1080` / `2500k`, `HighMemory`: `2560×1440` / `4500k`), `GuestSessionConfig::{max_viewport_width, max_viewport_height}` (`#[serde(default)]`), `GuestFileTransferRequest::ResizeDisplay { width, height }`, `GuestFileTransferResponse::DisplayResized { width, height }`, and `GuestFileTransferErrorCode::{EncoderReconfigureFailed, RateLimited}` in `warpgate-rbi-broker/src/protocol.rs`.
- [ ] **A2.2** Implement `EffectiveViewport` and `compute_effective_viewport` in `warpgate-rbi/src/media.rs`: sanitize `device_pixel_ratio` (`[1.0, 2.0]`, non-finite/`<=1.0` -> `1.0`), clamp CSS viewport to `min(target.session_limits.viewport_max, profile.max_physical_viewport())`, fit DPR uniformly within the physical bounding box, and align `stream_width` / `stream_height` to even pixels (`& !1`, `>= 320×240`) for `libx264 yuv420p`.
- [ ] **A2.3** Extend `RbiClientMessage::Resize` (`#[serde(default)] device_pixel_ratio: Option<f32>`), `RbiServerMessage::ResizeAck` (`width`, `height`, `stream_width`, `stream_height`, `effective_dpr`), and `CreateWebRbiSessionBody` (`device_pixel_ratio: Option<f32>` in `warpgate-protocol-http/src/api/web_rbi.rs`).
- [ ] **A2.4** Add unit tests covering `NT-RES-01`, `NT-RES-02`, `NT-RES-03`, and `NT-RES-09` (profile ceiling clamping, odd-to-even `yuv420p` alignment, NaN/Inf/extreme DPR handling, and backward-compatible `Resize` JSON parsing with `deny_unknown_fields`) and verify `wg-build.sh test-rbi`, `test-http`, and `cargo cranky -p warpgate-rbi-broker -p warpgate-rbi`.

---

## Lot `1.2b-B` — Guest `Xvfb`/RANDR + Live `ffmpeg` Hot-Swap & Rollback (`warpgate-rbi-guest`)

*Target budget: 1 `paperclip-dev` run (~40 min / < 50 turns). Base: `integration/v032` after Lot `1.2b-A`.*

- [ ] **B2.1** Update `build_xvfb_command` (`warpgate-rbi-broker/src/guest.rs`) and `warpgate-rbi-guest` startup (`src/bin/warpgate-rbi-guest.rs`) to size `Xvfb` at `<max_viewport_width>x<max_viewport_height>x24 +extension RANDR -nolisten tcp -noreset` and scale `build_ffmpeg_x11grab_args` `-maxrate` / `-bufsize` to the active capture resolution; add `x11-xserver-utils` to `warpgate-rbi-broker/deploy/Containerfile`.
- [ ] **B2.2** Always start the `VMADDR_CID_HOST`-verified `vsock:3131` (or UDS) guest RPC listener in `warpgate-rbi-guest`, keeping `prepare_guest_sas_dirs` and `StageUpload`/`PullDownload`/`CleanupUpload` strictly gated on `sas_enabled` (`PolicyDisabled` when disabled, `NT-RES-05`) while routing `ResizeDisplay { width, height }` (validating non-zero, even alignment, `<= max_viewport`, and `400ms` guest rate floor, `NT-RES-06`) to the live media controller.
- [ ] **B2.3** Implement serialized live `ffmpeg` hot-reconfiguration over the persistent `vsock:3130` `media_stream` in `guest.rs`: cleanly `SIGTERM` + reap the previous `ffmpeg` child (`0` zombie PIDs), run best-effort privilege-dropped (`UID/GID 1000`, `groups(&[])`) + seccomp-filtered `xrandr --fb`, spawn the new privilege-dropped + seccomp-filtered `ffmpeg` (`-i :99+0,0`), emit the new `[SPS][PPS][IDR]` keyframe AU tagged with `(new_w, new_h)` and monotonic `timestamp_ms`, and automatically roll back to `(prev_w, prev_h)` (`EncoderReconfigureFailed`) if the new `ffmpeg` fails to start (`NT-RES-07`, `NT-RES-08`).
- [ ] **B2.4** Add unit and async mock-stream tests (`NT-RES-05`..`NT-RES-08`) in `warpgate-rbi-broker` verifying SAS gating when transfers are disabled, persistent `vsock:3130` multi-resolution AU switching, zero zombie child processes, and fail-safe rollback; verify `wg-build.sh test-rbi` and `cargo cranky -p warpgate-rbi-broker`.

---

## Lot `1.2b-C` — Host Coalescer, CDP Window Bounds, `WebRbi.svelte` HiDPI & Live E2E

*Target budget: 1 `paperclip-dev` run (~40 min / < 50 turns). Base: `integration/v032` after Lot `1.2b-B`.*

- [ ] **C2.1** Update `CdpDriver` (`warpgate-rbi/src/cdp.rs`) to synchronize top-level X11 window bounds (`Browser.getWindowForTarget` + `Browser.setWindowBounds` at `(0, 0, stream_width, stream_height)`) alongside `Emulation.setDeviceMetricsOverride(css_width, css_height, effective_dpr)`, and wire `always-available` `GuestFileTransferConnector` (local UDS & remote QUIC `0x05`) into `drive_admitted_session` (`warpgate-rbi/src/manager.rs`).
- [ ] **C2.2** Implement the server-side `500ms` resize cooldown + 1-slot latest-wins coalescer (`pending_resize: Option<EffectiveViewport>`) and no-op deduplicator in `warpgate-rbi/src/manager.rs` (`NT-RES-04`), invoking `ResizeDisplay` over `vsock:3131` / QUIC `0x05` when WRBI v2 capture is active, degrading gracefully to WRBI v1 `Page.startScreencast` if H.264 capture becomes unavailable, and scaling `RemoteBrowserRecorder` `PointerInput` coordinates to `(stream_width, stream_height)` (`NT-RES-10`).
- [ ] **C2.3** Update `warpgate-web/src/gateway/WebRbi.svelte` (and regenerate gateway OpenAPI client/schema): observe `ResizeObserver` + `window.devicePixelRatio` changes (`250ms` debounce), pass `device_pixel_ratio` on `createWebRbiSession` and `resize` WS messages, size `<canvas>` backing pixels to `stream_width × stream_height` while mapping `canvasCoords()` strictly to logical `width × height` (`NT-RES-10`), and verify `RemoteBrowserRecordingPlayer.svelte` mid-recording resolution transitions.
- [ ] **C2.4** Run `wg-build.sh test-rbi`, `test-http` (including `web_rbi_e2e` resize + burst coalescing + HiDPI tests), `cargo cranky --workspace --all-features`, `biome ci`, OpenAPI diff check, rebuild guest OCI image + Warpgate binaries, and verify live dynamic window resize E2E on `/srv/data/projects/warpgate-dev-preview/mvp` (`0` pixelation, `0` zombie PIDs, `0` OpenSpec leakage).
