# Design: Dynamic RBI Viewport & Resolution Adaptation on Window Resize (`1.2b` / `MEA-124`)

- **Status**: Upstream OpenSpec architectural & anti-DoS security specification (`MEA-160` / `[KEEP-2]`, Warpgate `1.2b` / `MEA-124`).
- **Pre-implementation security check**: Submit anti-DoS bounds, `vsock:3131` SAS isolation when transfers are disabled, secret-free `--warm-pool-size 1` standby VM isolation, `"about:blank"` launch URL validation boundary, and `xrandr`/`ffmpeg` privilege-drop + seccomp invariants (§4) to `paperclip-sec` (`Gate 1.2b-SEC`) before Dev implementation.
- **Target Git lineage (Human-Gated Step 4 of `MEA-163`)**: `rgrente/warpgate` (`origin`) dedicated feature branch **`feat/rbi-perf-fluidity`** (from human-validated Step 3c commit `f68c413f`; **zero push or merge onto `integration/v032` or `main` before Romain's explicit `GO`**), plus guest image `warpgate-rbi-broker/deploy/Containerfile` and minimalist preview `/srv/data/projects/warpgate-dev-preview/rbi-minimal/` (`https://10.10.10.33:18892`).
- **Strict boundaries**: Zero writes to `warp-tech/warpgate` (`upstream`); Draft PR `#3090` (`bbe91c9b`) untouched; zero OpenSpec artifacts (`openspec/`, `.openspec*`, `.gitignore`) in any code repository.

---

## 1. End-to-End Reconfiguration Sequence

```mermaid
sequenceDiagram
    participant UI as WebRbi.svelte
    participant RBI as warpgate-rbi (Host)
    participant CDP as Guest Chromium (CDP vsock:3127)
    participant GUEST as warpgate-rbi-guest (RPC vsock:3131)
    participant ENC as Xvfb (:99) + ffmpeg (vsock:3130)

    UI->>UI: ResizeObserver / DPR change (debounce 250ms)
    UI->>RBI: WS {"type":"resize","width":css_w,"height":css_h,"device_pixel_ratio":dpr}
    RBI->>RBI: Coalesce (500ms min interval) + clamp to min(viewport_max, SessionProfile cap) + even align (& !1)
    RBI->>CDP: Emulation.setDeviceMetricsOverride(css_w, css_h, eff_dpr, scale=eff_dpr) [kiosk X11 preserved]
    RBI->>GUEST: RPC ResizeDisplay { width: stream_w, height: stream_h } (vsock:3131 / QUIC 0x05)
    GUEST->>ENC: 1. SIGTERM + reap old ffmpeg (keep vsock:3130 stream open)
    GUEST->>ENC: 2. Best-effort xrandr (UID 1000 + seccomp; non-fatal on pre-allocated max Xvfb)
    GUEST->>ENC: 3. Spawn new 60fps FLV ffmpeg (-video_size stream_w x stream_h, FlvH264AuReader, UID 1000 + seccomp)
    ENC-->>RBI: Immediate H.264 [SPS][PPS][IDR] keyframe AU (width=stream_w, height=stream_h) on vsock:3130
    GUEST-->>RBI: RPC DisplayResized { width: stream_w, height: stream_h }
    RBI-->>UI: WS {"type":"resize_ack","width":css_w,"height":css_h,"stream_width":stream_w,"stream_height":stream_h,"effective_dpr":eff_dpr}
    RBI-->>UI: Binary WRBI v2 H.264 keyframe (stream_w x stream_h)
    UI->>UI: VideoDecoder.configure(stream_w, stream_h) + canvas backing=stream_w x stream_h + mouse mapped to css_w x css_h
```

---

## 2. Kata MicroVM Profile Ceilings, DPR Math & Wire Contracts

### 2.1 Profile-Aware Physical Framebuffer & Bitrate Caps (`SessionProfile`)

Software `libx264` (`-preset ultrafast -tune zerolatency -pix_fmt yuv420p`) memory and CPU usage scale linearly with physical macroblock count (`(stream_w / 16) * (stream_h / 16)`). To guarantee that neither an unprivileged client nor a permissive target `viewport_max` (up to `7680×4320` in schema) can trigger cgroup OOM (`memory.max`) or starve CDP inside a Kata microVM, each `SessionProfile` enforces a hard physical resolution ceiling and matched VBV bitrate budget:

| `SessionProfile` | Broker cgroup v2 Limits | Hard Max Physical Stream (`max_w × max_h`) | Max Physical Pixels | `Xvfb` Backing Pixmap (32bpp) | `60 fps` `ffmpeg libx264` `-maxrate` / `-bufsize` (`1.0 s` VBV) |
|---|---|---|---|---|---|
| `Compact` | `1 vCPU`, `1024 MiB`, `256 PIDs` | **`1280 × 720`** (720p) | `921,600` px | `~3.5 MiB` | `2000k` / `2000k` |
| `Standard` *(default)* | `3 vCPU`, `1536 MiB`, `512 PIDs` | **`1920 × 1080`** (1080p) | `2,073,600` px | `~7.9 MiB` | `4000k` / `4000k` |
| `HighMemory` | `3 vCPU`, `3072 MiB`, `768 PIDs` | **`2560 × 1440`** (1440p QHD) | `3,686,400` px | `~14.1 MiB` | `6000k` / `6000k` |

Effective session physical ceiling computed once at admission:
- `ceil_w = (target_viewport_max.width.min(profile_max.0)).max(MIN_VIEWPORT_WIDTH) & !1`
- `ceil_h = (target_viewport_max.height.min(profile_max.1)).max(MIN_VIEWPORT_HEIGHT) & !1`
- `max_pixels = u32::from(ceil_w) * u32::from(ceil_h)`

### 2.2 Deterministic `EffectiveViewport` Computation (`warpgate-rbi/src/media.rs`)

```rust
pub const MIN_VIEWPORT_WIDTH: u16 = 320;
pub const MIN_VIEWPORT_HEIGHT: u16 = 240;
pub const MIN_DEVICE_PIXEL_RATIO: f32 = 1.0;
pub const MAX_DEVICE_PIXEL_RATIO: f32 = 2.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EffectiveViewport {
    /// Logical CSS layout viewport width in pixels (`Emulation.setDeviceMetricsOverride.width`
    /// and coordinate space for CDP `Input.dispatchMouseEvent`).
    pub css_width: u16,
    /// Logical CSS layout viewport height in pixels.
    pub css_height: u16,
    /// Even-aligned physical framebuffer/stream width (`& !1`, `Browser.setWindowBounds`,
    /// `ffmpeg -video_size`, and `<canvas>.width`).
    pub stream_width: u16,
    /// Even-aligned physical framebuffer/stream height (`& !1`).
    pub stream_height: u16,
    /// Uniform scale factor (`stream_width / css_width`, in `[1.0, 2.0]`) passed as
    /// `deviceScaleFactor` to Chromium CDP.
    pub effective_dpr: f64,
}
```

Algorithm (`compute_effective_viewport(req_w, req_h, raw_dpr, limits, profile)`):
1. **Sanitize DPR**: if `raw_dpr` is `None`, `!dpr.is_finite()`, or `<= 1.0`, set `dpr = 1.0`; else clamp to `[1.0, 2.0]` (quantized to `1/20` = `0.05` increments to absorb fractional browser zoom float noise).
2. **Clamp logical CSS dimensions**:
   - `css_w = req_w.clamp(MIN_VIEWPORT_WIDTH, ceil_w)`
   - `css_h = req_h.clamp(MIN_VIEWPORT_HEIGHT, ceil_h)`
3. **Fit DPR uniformly under physical ceiling `(ceil_w, ceil_h, max_pixels)`**:
   - `scale_w = f32::from(ceil_w) / f32::from(css_w)`
   - `scale_h = f32::from(ceil_h) / f32::from(css_h)`
   - `fit_dpr = dpr.min(scale_w).min(scale_h).max(1.0)`
4. **Even-pixel alignment for `libx264 yuv420p` (`width % 2 == 0 && height % 2 == 0`)**:
   - `stream_w = ((f32::from(css_w) * fit_dpr).round() as u16).clamp(MIN_VIEWPORT_WIDTH, ceil_w) & !1`
   - `stream_h = ((f32::from(css_h) * fit_dpr).round() as u16).clamp(MIN_VIEWPORT_HEIGHT, ceil_h) & !1`
   - If `fit_dpr == 1.0`, align `css_w = stream_w` and `css_h = stream_h` so 1:1 non-HiDPI displays have exact integer `effective_dpr = 1.0` with zero sub-pixel resampling.
   - Otherwise `effective_dpr = (f64::from(stream_w) / f64::from(css_w)).clamp(1.0, 2.0)`.

**Concrete examples**:
- `960×600` initial window maximized to `1919×1017` (`dpr = 1.0`, `Standard` `1920×1080` cap) → `css = 1918×1016`, `stream = 1918×1016`, `effective_dpr = 1.0` (100% sharp native pixels, even-aligned for `yuv420p`).
- Retina MacBook `1280×720` CSS window (`dpr = 2.0`, `Standard` `1920×1080` cap) → `fit_dpr = 1.5`, `css = 1280×720`, `stream = 1920×1080`, `effective_dpr = 1.5` (crisp HiDPI rendering without shrinking web page fonts or exceeding the 1080p Kata ceiling!).
- Retina MacBook `1280×720` CSS window (`dpr = 2.0`, `HighMemory` `2560×1440` cap) → `fit_dpr = 2.0`, `css = 1280×720`, `stream = 2560×1440`, `effective_dpr = 2.0`.

### 2.3 Backward-Compatible Wire Protocol Extensions

1. **HTTP Session Creation (`warpgate-protocol-http/src/api/web_rbi.rs`)**:
   ```rust
   #[derive(Object)]
   struct CreateWebRbiSessionBody {
       target_id: TargetId,
       width: Option<u16>,
       height: Option<u16>,
       /// Optional client `window.devicePixelRatio` (clamped server-side to `[1.0, 2.0]`).
       #[oai(default)]
       device_pixel_ratio: Option<f32>,
   }
   ```
2. **WebSocket Client → Server (`warpgate-rbi/src/protocol.rs`)**:
   ```rust
   Resize {
       width: u16,
       height: u16,
       #[serde(default)]
       device_pixel_ratio: Option<f32>,
   },
   ```
   *(100% backward-compatible with existing clients/tests sending `{"type":"resize","width":1280,"height":720}` under `#[serde(deny_unknown_fields)]`.)*
3. **WebSocket Server → Client (`warpgate-rbi/src/protocol.rs`)**:
   ```rust
   ResizeAck {
       /// Clamped logical CSS viewport width (input coordinate space).
       width: u16,
       /// Clamped logical CSS viewport height (input coordinate space).
       height: u16,
       /// Physical encoded video/framebuffer width (`& !1`).
       stream_width: u16,
       /// Physical encoded video/framebuffer height (`& !1`).
       stream_height: u16,
       /// Applied CDP `deviceScaleFactor`.
       effective_dpr: f64,
   },
   ```
4. **Host ↔ Guest Handshake & Control RPC (`warpgate-rbi-broker/src/protocol.rs`)**:
   - `GuestSessionConfig` adds optional `#[serde(default)]` ceiling fields:
     ```rust
     #[serde(default, skip_serializing_if = "Option::is_none")]
     pub max_viewport_width: Option<u16>,
     #[serde(default, skip_serializing_if = "Option::is_none")]
     pub max_viewport_height: Option<u16>,
     ```
   - `GuestFileTransferRequest` / `GuestFileTransferResponse` (over `vsock:3131` / QUIC `0x05`, maintaining `#[serde(deny_unknown_fields)]`) add:
     ```rust
     // Request variant:
     ResizeDisplay {
         width: u16,
         height: u16,
     }
     // Response variant:
     DisplayResized {
         width: u16,
         height: u16,
     }
     // Error code variant on GuestFileTransferErrorCode:
     EncoderReconfigureFailed,
     RateLimited,
     ```

---

## 3. Guest `Xvfb`/RANDR + CDP + Live `ffmpeg` Reconfiguration Architecture

### 3.1 Pre-Allocated Max `Xvfb` Framebuffer + Optional RANDR (`warpgate-rbi-guest`)
- At guest startup (`warpgate-rbi-guest`), `Xvfb` is launched once with:
  ```text
  Xvfb :99 -screen 0 <max_w>x<max_h>x24 +extension RANDR -nolisten tcp -noreset
  ```
  where `(max_w, max_h)` is `GuestSessionConfig::{max_viewport_width, max_viewport_height}` (clamped to `[initial_viewport, 2560×1440]` and even-aligned).
- **Why pre-allocating `<max_w>x<max_h>` is essential**:
  - Xorg `Xvfb` cannot expand its root framebuffer beyond its startup `-screen 0` allocation. Pre-allocating `1920×1080×24` (`~7.9 MiB`) or `2560×1440×24` (`~14.1 MiB`) costs `< 1%` of microVM RAM and guarantees that `ffmpeg -f x11grab -video_size <stream_w>x<stream_h> -i :99+0,0` NEVER reads out of bounds (`X11 BadMatch`), even when growing from `800×600` to `1920×1080`!
- **RANDR screen update (`xrandr`)**:
  - `Containerfile` adds Debian 13 `x11-xserver-utils` (`xrandr`).
  - When `xrandr` is present in `$PATH`, `warpgate-rbi-guest` runs `xrandr -display :99 --fb <stream_w>x<stream_h>` **only after dropping privileges to `uid = 1000, gid = 1000, groups(&[])` and installing `install_chromium_seccomp_filter()`** (`AF_VSOCK` blocked, `2s` hard timeout, zero shell invocation).
  - If `xrandr` is absent (e.g. older guest image) or returns non-zero (e.g. `Xvfb` RANDR mode limitation), `warpgate-rbi-guest` logs a `debug!`/`warn!` diagnostic and proceeds seamlessly because `<max_w>x<max_h>` `Xvfb` + Chromium window sizing at `(0, 0)` already renders the exact `<stream_w>x<stream_h>` region captured by `ffmpeg -i :99+0,0`.

### 3.2 Chromeless X11 `--kiosk` Window Geometry, Single-Navigation `"about:blank"` Launch & HiDPI Rasterization (`CdpDriver`)
- **Single-navigation `"about:blank"` Chromium CLI launch**:
  - During the single-shot handshake, `apply_guest_session_files` strictly validates `session_cfg.target_url` as `http://` or `https://` (`validate_target_url` continues rejecting `"about:blank"`, `file://`, `chrome://`, `javascript:`, whitespace, and control chars on `GuestSessionConfig`).
  - `warpgate-rbi-guest` launches Chromium with initial CLI target `"about:blank"` (`build_chromium_launch_spec` permits exact `"about:blank"` in addition to `validate_target_url`), eliminating the premature pre-CDP navigation to `session_cfg.target_url`. `CdpDriver` attaches, installs `CURSOR_OBSERVER_SCRIPT` + transfer policies, applies the initial `EffectiveViewport`, and performs a **single** `Page.navigate(&options.url)` (`cdp.rs` already treats `entries[0] == "about:blank"` as `min_back_index = 1`).
- **Preserving `0 px` Chromeless `--kiosk` X11 Window Across Resizes & HiDPI**:
  - Under X11 (`Xvfb :99 -screen 0 <max_w>x<max_h>x24 +extension RANDR`), `warpgate-rbi-guest` launches Chromium with `--ozone-platform=x11 --kiosk --test-type --noerrdialogs --disable-infobars --disable-session-crashed-bubble --window-position=0,0 --window-size=<max_w>,<max_h>` so the frameless kiosk `WebContents` window permanently spans `(0, 0, max_w, max_h)` with `0 px` tab strip, omnibox, CSD titlebar, or `--no-sandbox` banner (proven in `MEA-172`).
  - **CRITICAL `--kiosk` invariant**: `CdpDriver` MUST NOT transition a `--kiosk` X11 window to `windowState: "normal"` via `Browser.setWindowBounds` (which in Chromium either errors or exits kiosk fullscreen and re-exposes the ~88 px browser tab bar/omnibox).
  - Instead, `CdpDriver::set_effective_viewport(eff: EffectiveViewport)` sends `Emulation.setDeviceMetricsOverride({ width: eff.css_width, height: eff.css_height, deviceScaleFactor: eff.effective_dpr, scale: eff.effective_dpr, screenWidth: eff.css_width, screenHeight: eff.css_height, positionX: 0, positionY: 0, dontSetVisibleSize: true, mobile: false })` on the primary Page session (verifying `dontSetVisibleSize: true` vs `false` on X11 Aura so the host `aura::Window` never clips `(stream_width, stream_height)` down to `(css_width, css_height)` on `:99` when `effective_dpr > 1.0`) so Blink lays out at `(css_width, css_height)` with `window.devicePixelRatio == effective_dpr` while Viz composites the crisp physical `(stream_width, stream_height)` region at `(0, 0)..(stream_width, stream_height)` on `:99` for `ffmpeg -f x11grab -video_size <stream_w>x<stream_h> -i :99+0,0`. (If CDP `Input.dispatchMouseEvent` under `scale = effective_dpr` expects scaled widget coordinates or unscaled CSS coordinates in Chromium 143+/156+, normalize in `CdpDriver` / `WebRbi.svelte` and verify empirically via live Kata E2E click hit-testing at both `effective_dpr = 1.0` and `effective_dpr = 1.5`).

### 3.3 Persistent `vsock:3130` Media Stream & Zero-Zombie `60 fps` FLV `ffmpeg` Hot-Swap
- `run_media_server` in `warpgate-rbi-guest` accepts the `vsock:3130` (or UDS) `media_stream` once, records a single session-wide `session_started = Instant::now()`, and enters a loop driven by serialized `ResizeDisplay` requests:
  1. **Terminate old `ffmpeg` cleanly**: send `SIGTERM`, wait up to `500ms`, `SIGKILL` + `wait()` if needed (**guaranteed 0 zombie processes** and at most **1** `ffmpeg` child alive at any time).
  2. **Optional best-effort `xrandr`** (UID 1000 + seccomp-BPF, bounded `2s` timeout; non-fatal if `Xvfb` rejects RANDR mode changes).
  3. **Spawn new `60 fps` FLV `ffmpeg`** (`UID 1000 + seccomp-BPF`, `-f x11grab -draw_mouse 0 -framerate 60 -video_size <stream_w>x<stream_h> -i :99+0,0 -threads 2 -g 60 -maxrate/-bufsize <profile_kbps>k -flush_packets 1 -f flv pipe:1`) read by a fresh zero-lookahead `FlvH264AuReader` while **keeping `media_stream` open**.
  4. **Verify first keyframe / liveness & fail-safe rollback**:
     - The new `ffmpeg` immediately emits its FLV sequence header + IDR keyframe tag, which `FlvH264AuReader` converts into a self-contained `[SPS][PPS][IDR]` Annex-B AU framed as `GuestMediaAuFrame { width: stream_w, height: stream_h, timestamp_ms: monotonic_session_ms, annex_b }` over `vsock:3130` (never resetting `timestamp_ms` to `0`).
     - If `ffmpeg` fails to spawn or exits with error before emitting its first AU (within `1.5s`), `warpgate-rbi-guest` automatically **rolls back** by respawning `ffmpeg` at `(prev_w, prev_h)` and replies `GuestFileTransferResponse::Error { code: EncoderReconfigureFailed, ... }`.
     - On `EncoderReconfigureFailed` (or `media_rx` EOF), `warpgate-rbi` keeps the user session alive: if rollback succeeded at `(prev_w, prev_h)`, it reverts CDP metrics and emits `ResizeAck` with `(prev_w, prev_h)`; if H.264 died completely, it sets `viewer_h264_active = false` and activates **WRBI v1 `Page.startScreencast`** automatically!

### 3.4 Flicker-Free Viewer HiDPI Canvas, Warm-Pool Startup & Recording Pointer Consistency
- **`WebRbi.svelte`**:
  - Tracks `viewportCssWidth` / `viewportCssHeight` (from `ResizeAck.{width, height}`) separately from `streamWidth` / `streamHeight` (from `ResizeAck.{stream_width, stream_height}` and incoming frame headers).
  - **Zero black-flash resize**: when WRBI v2 H.264 is active, receiving `ResizeAck` updates logical coordinate state without clearing `<canvas>.width`/`.height` prematurely; `tick()` resizes `canvas.width = w; canvas.height = h` atomically on the exact `requestAnimationFrame` that blits the first decoded `VideoFrame` at the new resolution.
  - `canvasCoords(e)` computes `x = ((e.clientX - rect.left) * viewportCssWidth) / rect.width` and `y = ((e.clientY - rect.top) * viewportCssHeight) / rect.height`, keeping CDP mouse/wheel events 100% aligned even when `effective_dpr > 1.0` or while a new H.264 keyframe is in flight.
  - Watches DPR changes (monitor move / browser zoom) via `window` `resize` + `matchMedia(\`(resolution: \${window.devicePixelRatio}dppx)\`)` piped into the existing `250ms` RxJS `resizeRequests` stream.
- **Standby MicroVM Warm Pool (`--warm-pool-size 1` on `rbi-minimal`)**:
  - `rbi-minimal/compose.yaml` configures `warpgate-rbi-broker` with `--warm-pool-size 1 --max-sessions 3` so 1 secret-free standby Kata microVM is pre-booted and waiting on `vsock:3127` handshake, cutting session cold-boot latency by `~2.5–3.0 s`.
- **`RemoteBrowserRecorder`**:
  - `rec.record_resize(eff.stream_width, eff.stream_height)` records physical video dimensions matching `H264Frame.{width, height}`, and `PointerInput` coordinates in `manager.rs` are scaled by `(x * stream_width / css_width, y * stream_height / css_height)` so Admin UI `RemoteBrowserRecordingPlayer.svelte` click ripples align accurately with the recorded H.264 canvas.

---

## 4. Security & Anti-DoS Bounds (for `paperclip-sec` Verification)

| Threat / Abuse Vector | Concrete Bound & Fail-Safe Invariant |
|---|---|
| ** DoS-1: WebSocket `Resize` Flood (Guest Fork-Bomb / `pids.max` Exhaustion)** | Never trust client `250ms` debounce: `warpgate-rbi` enforces **`MIN_SERVER_RESIZE_INTERVAL = 500ms`**, no-op deduplication when `(css_w, css_h, stream_w, stream_h)` is unchanged, and a **1-slot latest-wins coalescer** (`pending_resize`). `warpgate-rbi-guest` additionally enforces serialized single-`ffmpeg` lifecycle (`SIGTERM` + `wait()` before spawn) and a `400ms` guest floor (`RateLimited`). Maximum `<= 2` `ffmpeg` spawns/sec per session, `<= 1` live `ffmpeg` PID at all times. |
| **DoS-2: 8K Resolution OOM / CPU Exhaustion inside Kata MicroVM** | Physical dimensions are hard-clamped to `min(target.session_limits.viewport_max, profile.max_physical_viewport())` (`1280×720` `Compact`, `1920×1080` `Standard`, `2560×1440` `HighMemory`), DPR is clamped to `[1.0, 2.0]` (`NaN`/`±Inf`/`<=0` sanitized to `1.0`), and guest `ResizeDisplay` independently rejects `0`, odd dimensions, or dimensions exceeding `GuestSessionConfig::max_viewport_{width,height}`. |
| **DoS-3: Odd-Dimension `libx264 yuv420p` Crash** | Both host `compute_effective_viewport` and guest `ResizeDisplay` validator enforce even dimensions (`width & !1`, `height & !1`, `>= 320×240`). |
| **Sec-1: Always-On `vsock:3131` RPC vs. Disabled File Transfer SAS** | `vsock:3131` accepts connections ONLY from `VMADDR_CID_HOST` (`2`), unreachable from guest UID 1000 processes (`AF_VSOCK` blocked by seccomp-BPF). When `transfer_policy.upload == false && transfer_policy.download == false`, `warpgate-rbi-guest` **does NOT create `/run/warpgate-rbi-guest/sas/{in,out}`** and unconditionally rejects `StageUpload`, `PullDownload`, and `CleanupUpload` with `GuestFileTransferErrorCode::PolicyDisabled`, permitting ONLY `ResizeDisplay`. |
| **Sec-2: Privilege Drop & Seccomp on Respawned `ffmpeg` / `xrandr` & `"about:blank"` Boundary** | Every respawned `ffmpeg` and optional `xrandr` child drops to `uid = 1000, gid = 1000`, clears supplementary groups (`groups(&[])`), uses direct `Command::new` `argv` (zero `/bin/sh`), and installs `install_chromium_seccomp_filter()` in `pre_exec`. `GuestSessionConfig.target_url` handshake validation continues to require `http://` or `https://` (`"about:blank"`, `file://`, `chrome://`, `javascript:` rejected fail-closed); only `build_chromium_launch_spec` permits exact `"about:blank"` for pre-CDP startup. |
| **Sec-3: Secret-Free Standby MicroVM Warm Pool (`--warm-pool-size 1`)** | Pre-warmed Kata microVMs boot `warpgate-rbi-guest` paused on `accept_single_shot_handshake_vsock_with_stream(3127)` with **zero** tenant metadata, target URLs, custom CAs, or host `EgressProxy` sockets attached; each claimed microVM accepts at most 1 handshake and is unconditionally destroyed via `DestroySession` on session close (`0` cross-session reuse). |
| **Availability-1: `Xvfb` / `xrandr` / `ffmpeg` Failure Fail-Safe** | `xrandr` failure is non-fatal on pre-allocated `<max_w>x<max_h>` `Xvfb`; `ffmpeg` respawn failure rolls back to `(prev_w, prev_h)` or degrades gracefully to WRBI v1 CDP screencast without terminating the user's RBI session. |

### Mandatory Negative & Fail-Safe Tests (`paperclip-dev` Must Implement)
- **NT-RES-01**: `Resize` with `0×0`, `100×100`, `16384×16384`, or `7680×4320` on `Standard` profile -> clamped to `[320×240, 1920×1080]` even dimensions (`1920×1080`).
- **NT-RES-02**: `Resize` with odd dimensions `1365×767` (`dpr = 1.0`) -> aligned to `1364×766` (zero `libx264` `not divisible by 2` failure).
- **NT-RES-03**: `Resize` with extreme/non-finite DPR (`device_pixel_ratio: 99.0`, `-2.0`, `0.0`, `NaN`, `Inf`) -> clamped cleanly within `[1.0, 2.0]` and profile pixel budget (`stream_w * stream_h <= max_pixels`).
- **NT-RES-04**: Burst of 50 rapid WebSocket `Resize` messages within `200ms` -> server coalesces to at most 1 initial + 1 trailing `ResizeDisplay` RPC after `500ms` cooldown (`<= 2` RPCs total, zero unbounded queue).
- **NT-RES-05**: Guest `vsock:3131` with `upload: false, download: false` -> `ResizeDisplay` succeeds (or validates bounds), while `StageUpload` and `PullDownload` fail closed with `PolicyDisabled` and `/run/warpgate-rbi-guest/sas` is absent.
- **NT-RES-06**: Guest `ResizeDisplay` with odd dimensions or dimensions exceeding `max_viewport_{width,height}` -> rejected fail-closed with `InvalidRequest`, leaving running `ffmpeg` untouched.
- **NT-RES-07**: Simulated `ffmpeg` failure on new dimensions -> guest rolls back to prior working dimensions (or host falls back to WRBI v1 screencast) while keeping the RBI session alive.
- **NT-RES-08**: Respawned `ffmpeg` and `xrandr` command builders reject `uid == 0` / `gid == 0` and invalid `DISPLAY` strings (`tcp/evil:99`).
- **NT-RES-09**: Backward compatibility: legacy `{"type":"resize","width":1280,"height":720}` (without `device_pixel_ratio`) parses cleanly, while unknown extra fields (`{"type":"resize","width":1280,"height":720,"raw_cdp":"..."}`) fail closed.
- **NT-RES-10**: HiDPI coordinate accuracy (`css = 1280×720`, `stream = 1920×1080`, `effective_dpr = 1.5`) -> mouse click at bottom-right corner of `<canvas>` dispatches exact CSS/target coordinates to CDP `Input.dispatchMouseEvent`, records `(1920, 1080)` in `RemoteBrowserRecorder`, and preserves `0 px` browser chrome (`y = 0..20` `#0f172a`) across resizes.
- **NT-RES-11**: `"about:blank"` URL validation boundary -> `validate_target_url` (used by `apply_guest_session_files` on `GuestSessionConfig.target_url`) rejects `"about:blank"`, `"file:///etc/passwd"`, `"chrome://version"`, and `"javascript:alert(1)"` fail-closed, while `build_chromium_launch_spec` accepts exact `"about:blank"` (and valid `http://`/`https://` URLs) and rejects all other schemes (`"about:blank#x"`, `"about:srcdoc"`, `file://`, `chrome://`, `javascript:`).

### `Gate 1.2b-SEC` Sign-Off (`MEA-173` — `PASS`, `0` P0, `0` P1) & Mandatory P2 Implementation Guardrails
- **G-SEC-01 (`Lot 1.2b-B`)**: Add explicit `if !cfg.allow_upload { send_ft_error(&mut stream, ErrCode::PolicyDisabled, "upload disabled").await?; return Ok(()); }` at the start of `Req::CleanupUpload` in `handle_file_transfer_stream` (`warpgate-rbi-broker/src/guest.rs`) and assert `CleanupUpload` -> `PolicyDisabled` in `NT-RES-05`.
- **G-SEC-02 (`Lot 1.2b-B`)**: Clamp initial `(viewport_w, viewport_h)` into `[320×240, 2560×1440]` (`& !1`) **before** computing `(max_w, max_h)` via `.max(viewport_w).min(2560)` / `.max(viewport_h).min(1440)` (`& !1`), avoiding any Rust `Ord::clamp(min, max)` panic when `min > max` (`NT-RES-06`).
- **G-SEC-03 (`Lot 1.2b-B/C`)**: Poll the single in-flight `ResizeDisplay` RPC future in a dedicated non-blocking `tokio::select!` branch in `drive_admitted_session` (`warpgate-rbi/src/manager.rs`) with a strict `5 s` host timeout (never `.await`-blocking `input_rx` or `60 fps` `media_rx`), and raise `GUEST_FILE_TRANSFER_MAX_CONNS` from `4` to `8` in `warpgate-rbi-broker/src/guest.rs` (matching `Semaphore::new(8)` in `broker.rs`).
- **G-SEC-04 (`Lot 1.2b-B`)**: On `xrandr` `2 s` timeout, explicitly reap the child via `terminate_child_gracefully` (`SIGKILL` + `wait()`, `0` zombies), and guard guest reconfiguration with `try_lock` returning `RateLimited` immediately if a hot-swap is already active (`NT-RES-08`).

---

## 5. Calibrated Dev Lot Breakdown (`< 45 min / < 60 turns` per run)

| Order | Lot ID | Owner | Scope & Target Files (`feat/rbi-perf-fluidity`) | Est. Budget | Verification Gate |
|---|---|---|---|---|---|
| **0** | **Gate `1.2b-SEC`** | `paperclip-sec` | Upstream security sign-off on anti-DoS bounds, `vsock:3131` SAS gating, `"about:blank"` URL boundary, `--warm-pool-size 1` secret-free isolation, and `xrandr`/`ffmpeg` seccomp/UID-1000 drop (§4). | ~15 min | Binary `PASS` verdict before `1.2b-A`. |
| **1** | **Lot `1.2b-A`** | `paperclip-dev` | **Profile Caps (`60 fps`), DPR/Even-Alignment Math & Wire Protocol Types**: `warpgate-rbi-broker/src/protocol.rs`, `warpgate-rbi/src/{media.rs, protocol.rs}`, `warpgate-protocol-http/src/api/web_rbi.rs` (`CreateWebRbiSessionBody::device_pixel_ratio`). | **~35 min**<br>(< 45 turns) | `wg-build.sh test-rbi`, `test-http` (`NT-RES-01..03`, `NT-RES-09`), `cranky`, `fmt-check` on `feat/rbi-perf-fluidity`. |
| **2** | **Lot `1.2b-B`** | `paperclip-dev` | **Guest `Xvfb`/RANDR + `"about:blank"` Kiosk Startup + Live `60 fps` FLV `ffmpeg` Hot-Swap & Rollback**: `warpgate-rbi-broker/src/{guest.rs, bin/warpgate-rbi-guest.rs}`, `warpgate-rbi-broker/deploy/Containerfile` (`x11-xserver-utils`), unit & mock-stream hot-swap/rollback tests. | **~40 min**<br>(< 50 turns) | `wg-build.sh test-rbi` (`NT-RES-05..08`, `NT-RES-11`, persistent `vsock:3130` multi-res FLV AU stream & rollback), `cranky`, `fmt-check` on `feat/rbi-perf-fluidity`. |
| **3** | **Lot `1.2b-C`** | `paperclip-dev` | **Host 500ms Coalescer, Chromeless CDP HiDPI, Flicker-Free `WebRbi.svelte`, `--warm-pool-size 1` & `rbi-minimal` E2E**: `warpgate-rbi/src/{cdp.rs, manager.rs, session.rs}`, `warpgate-web/src/gateway/WebRbi.svelte`, OpenAPI regen, `--warm-pool-size 1` + guest OCI rebuild & live `rbi-minimal` (`https://10.10.10.33:18892`) E2E. | **~40 min**<br>(< 50 turns) | `wg-build.sh test-rbi`, `test-http` (`NT-RES-04`, `NT-RES-10`), `biome ci`, `cranky`, Kata 4.4.0 E2E resize + HiDPI + `0 px` chrome + warm-pool check on `rbi-minimal` -> **`GATE-4` (Romain)**. |
| **4** | **Gate `1.2b-QA`** | `paperclip-qa` | Functional & anti-DoS QA verification (post-`GATE-4` or pre-convergence if requested). | 1 gate run | Binary `PASS` before merge/promotion. |
