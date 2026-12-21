# Proposal: Dynamic RBI Viewport & Resolution Adaptation on Window Resize (`1.2b` / `MEA-124`)

## Why

During live E2E testing of the Warpgate RBI MVP (`MEA-93` / `MEA-124`), resizing or maximizing the operator's browser window caused visible blur/pixelation and failed to adapt the isolated remote browser stream cleanly.

A deep audit of `integration/v032` identified four coupled architectural root causes across `WebRbi.svelte`, `warpgate-rbi`, and `warpgate-rbi-guest`:

1. **Static Guest `Xvfb` Framebuffer & `ffmpeg x11grab` Dimensions (`warpgate-rbi-broker/src/bin/warpgate-rbi-guest.rs:212-238, 513-536`)**:
   - `warpgate-rbi-guest` boots `Xvfb :99 -screen 0 <W>x<H>x24` and `ffmpeg -f x11grab -video_size <W>x<H> -i :99 -c:v libx264` once using the initial session dimensions (for example `960x600` if opened in a half-screen window), without `+extension RANDR` and without any runtime encoder reconfiguration path.
2. **Partial CDP-Only Resize & Coordinate Desynchronization in WRBI v2 (`warpgate-rbi/src/cdp.rs:1069-1077`, `manager.rs:1751-1764`)**:
   - When the viewer window grows (e.g. `960x600` → `1920x1020`), `WebRbi.svelte` sends `RbiClientMessage::Resize`, which updates only CDP `Emulation.setDeviceMetricsOverride` and emits `ResizeAck`, without resizing Chromium's top-level X11 window (`Browser.setWindowBounds`), `Xvfb`, or `ffmpeg`.
   - Under WRBI v2 H.264 (`viewer_h264_active == true`), the next H.264 Access Unit arriving 24ms later snaps `canvas.width`/`canvas.height` back to the initial `960x600` stream size (`WebRbi.svelte:488-492`), producing upscaled blur/clipping AND desynchronizing mouse coordinates (`canvas.width = 960` mapped against Blink's `1920`-wide CSS viewport).
3. **`devicePixelRatio` Blindness & Odd-Dimension `libx264 yuv420p` Failure**:
   - `WebRbi.svelte` ignores `window.devicePixelRatio` on Retina/HiDPI displays (stretching `1x` pixels across `1.5x`/`2x` physical panels) and sends unaligned `Math.floor(clientWidth)` dimensions — whereas `ffmpeg libx264 -pix_fmt yuv420p` rejects odd pixel widths or heights (`width not divisible by 2`).
4. **Unbounded MicroVM Profile vs. `viewport_max` Mismatch**:
   - `RemoteBrowserViewport` (`warpgate-common/src/config/target.rs:416`) allows schema values up to `7680x4320` (8K), which would exhaust cgroup RAM (`1024..1536 MiB`) and vCPU (`1..2 vCPU`) if fed directly to `Xvfb` + `libx264` inside a `Compact` or `Standard` Kata microVM.

This change specifies **Warpgate `1.2b` (`rbi-dynamic-viewport-resize` / `MEA-124`)**: end-to-end debounced `Resize` + `devicePixelRatio` propagation, server-side anti-DoS coalescing/rate-limiting, Kata `SessionProfile`-bounded physical pixel and bitrate caps with even `yuv420p` alignment, live guest `Xvfb`/RANDR + CDP window/metrics + `ffmpeg` H.264 encoder reconfiguration over persistent `vsock:3130`, crisp HiDPI canvas/input coordinate separation, and deterministic fail-safe rollback (or WRBI v1 fallback) if `Xvfb` or `ffmpeg` refuses reconfiguration.

## Target Stream & Git Lineage

- **Active feature branch (Human-Gated Step 4 of `MEA-163`)**: `rgrente/warpgate` (`origin`) dedicated branch **`feat/rbi-perf-fluidity`** (continuing from human-validated Step 3c commit `f68c413f`). **Zero push or merge onto `integration/v032` or `main` before Romain's explicit post-preview `GO`** (post-validation convergence tracked in `rbi-perf-fluidity-pipeline` `CONV-1`).
- **Guest OCI image & minimalist preview**: `warpgate-rbi-broker/deploy/Containerfile` (pinned Debian 13 `trixie` adding `x11-xserver-utils` for `xrandr` under UID 1000 + seccomp-BPF) deployed to `/srv/data/projects/warpgate-dev-preview/rbi-minimal/` (`https://10.10.10.33:18892`, 3 lightweight containers, `--warm-pool-size 1`).
- **Companion repositories**: `/srv/data/projects/warpgate-portal` (`master` @ `db22aef`) — zero changes required (delegates to `/@warpgate/#/web-rbi/start/:id`).
- **Upstream & PR #3090 boundary (strictly read-only)**:
  - **Zero writes** to `warp-tech/warpgate` (`upstream`).
  - **Frozen Draft PR #3090** (`bbe91c9b`) and `feat/authzen-v032-rebased` (`7beba0a8`) untouched.
  - **Zero OpenSpec leakage**: all specification files live exclusively in `/srv/data/projects/warpgate-openspec` (`origin/docs/openspec`). Zero `openspec/`, `.openspec*`, or `.gitignore` edits may ever enter any code repository.

## What Changes

- **Kata `SessionProfile` Physical Resolution/Bitrate Ceilings (`60 fps`), DPR Scaling & Even-Pixel Alignment (`warpgate-rbi`, `warpgate-rbi-broker`)**:
  - Enforce hard physical encoded resolution and `60 fps` `1.0 s`-VBV bitrate ceilings per `SessionProfile`, intersected with `target.session_limits.viewport_max`:
    - `Compact` (`1 vCPU, 1024 MiB`): max **`1280 × 720`** (`921,600` px, `-maxrate 2000k -bufsize 2000k`),
    - `Standard` (`3 vCPU, 1536 MiB`): max **`1920 × 1080`** (`2,073,600` px, `-maxrate 4000k -bufsize 4000k`),
    - `HighMemory` (`3 vCPU, 3072 MiB`): max **`2560 × 1440`** (`3,686,400` px, `-maxrate 6000k -bufsize 6000k`).
  - Clamp optional client `device_pixel_ratio` into `[1.0, 2.0]`, scale uniformly so `(css_w * effective_dpr, css_h * effective_dpr)` never exceeds the effective physical bounding box or pixel budget, and align physical dimensions `(stream_width, stream_height)` to even integers (`& !1`, `>= 320×240`) so `libx264 yuv420p` never fails on odd browser window sizes.
- **Server-Side Anti-DoS Rate-Limiting & Latest-Wins Coalescing (`warpgate-rbi`)**:
  - Enforce a server-side minimum resize interval (`MIN_SERVER_RESIZE_INTERVAL = 500ms`) with a bounded 1-slot latest-wins coalescer (`pending_resize: Option<EffectiveViewport>`) and no-op deduplication so malicious raw WebSocket `Resize` floods cannot fork-bomb guest `ffmpeg` / `xrandr` processes or exhaust microVM `pids.max`.
- **Synchronized Chromeless `--kiosk` X11 + Guest `Xvfb`/RANDR + Live `60 fps` FLV `ffmpeg` Reconfiguration + Single-Navigation `about:blank` & Warm Pool (`warpgate-rbi`, `warpgate-rbi-broker`)**:
  - Boot `Xvfb` at `<max_stream_width>x<max_stream_height>x24 +extension RANDR -nolisten tcp -noreset` (`~7.9 MiB` on `Standard`, `~14.1 MiB` on `HighMemory`), ensuring `x11grab` at `+0,0` can never hit X11 `BadMatch` out-of-bounds errors, and launch Chromium in X11 chromeless `--kiosk` mode (`--window-position=0,0 --window-size=<max_stream_width>,<max_stream_height>`) initially pointing at `"about:blank"` so `CdpDriver` attaches policies, `CURSOR_OBSERVER_SCRIPT`, and initial `EffectiveViewport` before executing a single `Page.navigate(&options.url)` (eliminating double initial navigation while keeping strict `http://`/`https://` validation on `GuestSessionConfig.target_url`).
  - Enable `--warm-pool-size 1` (`--max-sessions 3`) on `rbi-minimal` (`warpgate-rbi-broker`) so 1 secret-free pre-booted Kata microVM stands ready ahead of the single-shot `GuestSessionConfig` handshake.
  - Keep the existing `VMADDR_CID_HOST`-verified guest RPC listener (`vsock:3131` / remote QUIC `0x05`) active for all sessions (while keeping `/run/warpgate-rbi-guest/sas` creation and `StageUpload`/`PullDownload`/`CleanupUpload` strictly gated on `transfer_policy.upload || transfer_policy.download`) and add a declarative `ResizeDisplay { width, height }` RPC.
  - On resize: update CDP viewport/HiDPI rasterization (`Emulation.setDeviceMetricsOverride` with `width: css_w, height: css_h, deviceScaleFactor: effective_dpr, scale: effective_dpr`, **preserving X11 `--kiosk` fullscreen state with `0 px` browser chrome and never transitioning a `--kiosk` window to `windowState: "normal"`**), then instruct `warpgate-rbi-guest` to serialize stopping the old `ffmpeg` child (`SIGTERM` → reap), run best-effort privilege-dropped/seccomp-filtered `xrandr` update, and spawn a fresh `60 fps` `-flush_packets 1 -f flv pipe:1` `ffmpeg` H.264 encoder read by `FlvH264AuReader` (with session-monotonic `timestamp_ms`) writing an immediate `[SPS][PPS][IDR]` keyframe AU onto the **existing persistent `vsock:3130` / QUIC `0x04` media stream**.
  - **Fail-safe recovery**: if `xrandr` is absent or refuses a mode, capture continues seamlessly on the pre-allocated `<max_w>x<max_h>` `Xvfb` root screen; if the new `ffmpeg` fails to start, the guest rolls back to the prior working resolution (and if H.264 capture becomes unavailable, `warpgate-rbi` falls back automatically to WRBI v1 CDP `Page.startScreencast` without dropping the user's session).
- **Flicker-Free HiDPI-Accurate `WebRbi.svelte` Viewer & Recording Timeline Consistency (`warpgate-web`, `warpgate-core`)**:
  - Observe both `ResizeObserver` and `devicePixelRatio` changes (`250ms` client debounce) in `WebRbi.svelte`, pass optional `device_pixel_ratio` on `POST /@warpgate/api/web-rbi/sessions` and `RbiClientMessage::Resize`, enrich `RbiServerMessage::ResizeAck` with `stream_width`, `stream_height`, and `effective_dpr` so `<canvas>` updates its physical backing size atomically on the first decoded frame of the new resolution (`0` black-flash clear) while `canvasCoords()` dispatches exact `1:1` CSS layout coordinates to CDP, and scale `RemoteBrowserRecorder` `PointerInput` coordinates to match recorded physical video frames.

## Capabilities

### New Capabilities

- `rbi-dynamic-viewport-resize`: Debounced `Resize` and `devicePixelRatio` adaptation across `WebRbi.svelte`, `warpgate-rbi`, and `warpgate-rbi-guest` (`Xvfb`/RANDR + CDP window bounds + live WRBI v2 `ffmpeg` H.264 reconfiguration) under Kata microVM profile ceilings, server-side anti-DoS coalescing, and fail-safe encoder rollback.

### Modified Capabilities

- Refines `remote-browser-access`, `rbi-wrbi-v2`, and `rbi-session-recording` viewport and media-stream reconfiguration behavior while preserving backward-compatible WebSocket/HTTP schemas (`device_pixel_ratio` optional via `#[serde(default)]`) and remote QUIC+mTLS broker compatibility.

## Out of Scope

- **Zero code implementation in `MEA-160`**: specification and lot breakdown only.
- **Hardware GPU / VA-API encoding or 4K/8K software H.264 inside Kata microVMs**: software `libx264 ultrafast zerolatency` inside `1..2 vCPU` Kata microVMs is intentionally capped at `1280×720` (`Compact`), `1920×1080` (`Standard`), and `2560×1440` (`HighMemory`) to guarantee deterministic CPU/RAM headroom and `< 50ms` frame latency.
- **Multi-monitor / multi-window detach (`1.2.2` `rbi-multitab-popup-ux`)**: multi-tab and popup switching is tracked separately in `rbi-multitab-popup-ux`.

## Impact

- `warpgate-rbi-broker`: `src/protocol.rs` (`SessionProfile` max physical resolution & bitrate helpers, `GuestSessionConfig::max_viewport_{width,height}`, `GuestFileTransferRequest::ResizeDisplay` & `GuestFileTransferResponse::DisplayResized`), `src/guest.rs` (`Xvfb +extension RANDR` max-screen builder, profile-scaled `ffmpeg` bitrate args, privilege-dropped/seccomp-filtered optional `xrandr` runner, live `MediaCaptureController` hot-swapping `ffmpeg` over persistent `vsock:3130` with rollback), `src/bin/warpgate-rbi-guest.rs` (always-on `vsock:3131` RPC listener with strict `sas_enabled` file-transfer gate), `deploy/Containerfile` (`x11-xserver-utils`).
- `warpgate-rbi`: `src/media.rs` (`EffectiveViewport`, `compute_effective_viewport`, profile caps, even-pixel alignment), `src/protocol.rs` (`RbiClientMessage::Resize { width, height, device_pixel_ratio }`, `RbiServerMessage::ResizeAck { width, height, stream_width, stream_height, effective_dpr }`), `src/cdp.rs` (`Browser.getWindowForTarget` + `Browser.setWindowBounds` + `Emulation.setDeviceMetricsOverride`), `src/manager.rs` (`500ms` server resize cooldown & 1-slot latest-wins coalescer, `ResizeDisplay` RPC call, WRBI v1 fail-safe fallback, HiDPI `PointerInput` recording scaling).
- `warpgate-protocol-http` & `warpgate-web`: `src/api/web_rbi.rs` (`CreateWebRbiSessionBody::device_pixel_ratio`), `warpgate-web/src/gateway/WebRbi.svelte` (`devicePixelRatio` watcher, physical vs. CSS canvas coordinate mapping), regenerated OpenAPI client/schema.
