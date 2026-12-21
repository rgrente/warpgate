# Proposal: End-to-End RBI Low-Latency & Fluidity Pipeline (`rbi-perf-fluidity-pipeline` / `MEA-163`)

## Problem Statement

Despite the delivery of Vague 3 (`1080p H.264 WebCodecs` over `WRBI v2`), real-world hands-on usage on the live Kata 4.4.0 preview stack remains perceptibly sluggish and non-fluid (`MEA-156` / `MEA-163`). A read-only end-to-end code and live-recording audit (`MEA-163#document-report`) identified five compounding root causes across the guest capture pipeline, host transport, and browser viewer:

1. **+166.7 ms fixed dead latency inside the Kata guest (4 full frames buffered prior to `vsock:3130`)**:
   - `build_ffmpeg_x11grab_args` (`warpgate-rbi-broker/src/guest.rs`) appends `-x264-params sliced-threads=0` without `-threads 1`, overriding `-tune zerolatency` (`sliced_threads=1`) into frame-level threading (`threads=4 sliced_threads=0` verified in the H.264 SEI NALU of live Kata recordings = **3 frames = +125.0 ms** internal `libx264` buffering).
   - `AnnexBAccessUnitSplitter` reads an unpacketized raw `-f h264` byte stream without `-flush_packets 1` and waits for the start code of frame `N+1` before emitting frame `N` (**+1 frame = +41.7 ms**).
2. **Silent `ffmpeg` crash on odd viewport dimensions (`40%` of recorded human sessions falling back to ~6.0 fps WRBI v1 JPEG)**:
   - `yuv420p` requires even width and height, yet neither `WebRbi.svelte`, `clamp_viewport`, nor `warpgate-rbi-guest` aligns dimensions to `& !1`. Any odd width or height (`75%` of arbitrary window sizes) causes `ffmpeg` to exit immediately at `t = 0` with `stderr` discarded (`Stdio::null()`), silently dropping the session to `6.0 fps` CDP JPEG (`p50 = 186.5 ms`).
3. **~200 ms trailing ghost X11 cursor & permanent 3:2 pulldown judder**:
   - `x11grab` defaults to `-draw_mouse 1`, baking a delayed X11 cursor into the video stream behind the local CSS hardware cursor (`style:cursor={remoteCursor}`), while `24 fps` (`41.67 ms`) does not divide `60 Hz` / `120 Hz` displays.
4. **Host transport & `GopShedder` stalls (`warpgate-common`, `warpgate-rbi`)**:
   - `ListenEndpoint` omits `TCP_NODELAY` on accepted HTTP/WebSocket sockets (`+20–40 ms` Nagle + Linux Delayed-ACK stalls on sub-MSS P-frames).
   - When `RemoteBrowserRecorder` is active, it consumes `Frame 0` (`[SPS][PPS][IDR]`) before the viewer's `MediaCapabilities` arrives, delaying H.264 activation by a full `2.0 s` GOP while starting a redundant `Page.startScreencast`.
   - `CursorChanged` shares the droppable outbox budget and triggers `gop_shedder.on_frame_dropped(false)`, freezing H.264 video for up to `2.0 s` on rapid cursor hover transitions, while `input_rx` dispatches uncoalesced `MouseMove`/`Wheel` bursts sequentially ahead of media frames.
5. **Browser viewer friction & lack of live latency telemetry (`WebRbi.svelte`, `cdp.rs`)**:
   - `onWheel` forwards raw `WheelEvent.deltaX/deltaY` without normalizing `e.deltaMode`, making mouse-wheel scrolling **~33× too slow** (`3 px` per notch) on Firefox/Linux (`DOM_DELTA_LINE`).
   - `VideoDecoder.configure` hardcodes `avc1.42E01F` (Level 3.1 = 720p max) even on 1080p Level 4.0 (`avc1.42c028`) streams, `VideoDecoder.output` draws synchronously outside `requestAnimationFrame` (causing redundant full-canvas YUV→RGB blits during packet bursts), and `CURSOR_OBSERVER_SCRIPT` runs `elementFromPoint` + `getComputedStyle` synchronously during `scroll`/`mousemove` capture phases.

## Target Stream & Sequential Gated Delivery Model

- **Target Git lineage & human-gated branch policy**:
  - Fork: `rgrente/warpgate` (`origin`), final convergence branch **`integration/v032`** (post-`MEA-140` baseline; Step 1 `MEA-166` landed at `ad070ef3`, fully compliant with `Cranky.toml`, `rustfmt`, `biome ci`, 100% YAML `RbiServerConfig`, and multi-OS portability).
  - **Feature-branch isolation before human `GO`**: Because every step requires hands-on human validation (`GATE-1..5`) on the Docker preview stack, all subsequent implementation lots (`Step 2` onward) MUST execute and deploy `rbi-minimal` from dedicated feature branch **`feat/rbi-perf-fluidity`** (`origin/feat/rbi-perf-fluidity`, branched from `ad070ef3`), with **zero push or merge onto `integration/v032`** until Romain gives an explicit `GO` for convergence.
- **Ordered step-by-step rollout with mandatory minimalist Docker deployment & human validation gate after EVERY step** (per Romain's explicit direction on `MEA-163`):
  1. **Step 1 (`Lot P0-1`)**: Guest zero-delay `30 fps` H.264 pipeline (`-threads 2` preserving `sliced_threads=1`, `-draw_mouse 0`, self-delimited `-f flv` zero-lookahead AU reader, even `& !1` alignment, bounded `ffmpeg stderr` warning) **+ bootstrap & deployment of the minimalist 3-container Docker test stack** (`/srv/data/projects/warpgate-dev-preview/rbi-minimal/` on `https://10.10.10.33:18892`) → **Human test gate**.
  2. **Step 2 (`Lot P0-2`)**: Host `TCP_NODELAY`, bounded initial GOP replay cache (instant `t = 0` H.264 even with recording), `CursorChanged` isolation from `GopShedder`, and `input_rx` `MouseMove`/`Wheel` coalescing **+ redeploy on `rbi-minimal`** → **Human test gate**.
  3. **Step 3 (`Lot P0-3`)**: Frontend `WebRbi.svelte` `WheelEvent.deltaMode` normalization, dynamic SPS `avc1.PPCCLL` codec string, 1-slot VSync `pendingVideoFrame` pacing, `rAF`-throttled `CURSOR_OBSERVER_SCRIPT`, and opt-in `?rbi_debug=1` end-to-end latency HUD (`Pong` RTT + `Input→Photon p50/p95 ms`) **+ redeploy on `rbi-minimal`** → **Human test gate**.
  4. **Step 3b (`Lot P0-4` — Cold-Boot H.264 Race Fix + True `60 fps` Pipeline, per `GATE-3` feedback)**:
     - **Cold-boot `MediaCapabilities` race fix**: pre-allocate `(input_tx, input_rx)` inside `RbiSession::new()` (eliminating the `~3.3 s` window during Kata VM `launch_cancellable_with_policy_sink` where `OnceLock` dropped `MediaCapabilities { h264_webcodecs: true }` sent by `WebRbi.svelte` `ws.onOpen`, which forced normal cold sessions onto `45 Mbps` WRBI v1 JPEG while only post-boot `?rbi_debug=1` reloads got H.264), prioritize `input_rx` ahead of `screencast_grace_sleep`, and re-announce `media_capabilities` upon `phase: 'connected'` in `WebRbi.svelte`.
     - **True `60 fps` WRBI v2 H.264 (`16.67 ms` VSync match)**: raise `DEFAULT_H264_FRAMERATE` from `30` to **`60`** (`-framerate 60`, `1.0 s` GOP `-g 60`, `-crf 25 -maxrate 4000k -bufsize 4000k`, Level `4.2` `avc1.42c02a` at `1080p60`), raise `SessionProfile::Standard` / `HighMemory` CPU quota to `3.0` vCPUs (`cpu_quota_us: 300_000`, `default_vcpus = 3`) to prevent CFS throttling during `1080p60` scroll bursts, align 60 fps frame buffers (`DEFAULT_MAX_BUFFERED_FRAMES = 16`, `MAX_CACHED_GOP_FRAMES = 128`, `MAX_CACHED_GOP_BYTES = 4 MiB`, client `MAX_DECODE_QUEUE_SIZE = 16`), rebuild host binaries + frontend + guest Kata OCI image, and **redeploy on `rbi-minimal`** → **Human test gate (`GATE-3b`)**.
  5. **Step 4 (`Vague P1` — `rbi-dynamic-viewport-resize` / `MEA-124`)**: Execute existing OpenSpec `openspec/changes/rbi-dynamic-viewport-resize/` (`Lots 1.2b-A..C`) + `--warm-pool-size 1` & Chromium initial `about:blank` single navigation **+ redeploy on `rbi-minimal`** → **Human test gate (`GATE-4`)**.
  6. **Step 5 (`Vague P2` — Conditional zero-idle-CPU in-process `XDamage` + `XShmGetImage` + `libx264`)**: Optional follow-up structural change replacing external `ffmpeg x11grab` polling with an in-guest privilege-dropped Rust `XDamage` + `XShmGetImage` + `libx264` FFI encoder (`60 fps` active / `0 fps` idle, on-demand `ForceKeyframe` `< 15 ms`) **+ redeploy on `rbi-minimal`** → **Human test gate (`GATE-5`)**.

## Out of Scope & Boundaries

- **Zero wire-breaking change to `WRBI v2` binary frame headers (`24 bytes`) or `vsock:3130` `GuestMediaAuFrame` (`12 bytes` + Annex-B)**: Vague P0 (`Lots P0-1..P0-3`) preserves 100% binary wire compatibility across guest, remote QUIC broker (`0x04`), recorder (`RecordingKind::RemoteBrowser`), and viewer.
- **No hardware GPU / VA-API / WebRTC changes**: the Xeon E5-2640 v3 host has no `/dev/dri` GPU; CPU slice-threaded `libx264` over `TCP_NODELAY` WebSockets achieves `~42–58 ms` in P0 without NAT/firewall or audit-recording regressions.
- **Strict repository & OpenSpec isolation**:
  - **ZERO OpenSpec artifacts** (`openspec/`, `.openspec*`, `.gitignore` edits) may ever be created or committed in any code repository (`rgrente/warpgate`, `rgrente/warpgate-portal`, or `/srv/data/projects/warpgate-dev-preview`).
  - **ZERO writes, pushes, or PRs on `upstream` (`warp-tech/warpgate`)**; frozen Draft PR `#3090` (`bbe91c9b`) remains untouched.
