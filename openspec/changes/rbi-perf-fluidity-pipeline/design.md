# Technical Design: End-to-End RBI Low-Latency & Fluidity Pipeline (`rbi-perf-fluidity-pipeline`)

## 1. End-to-End Latency Architecture (Vague P0 Target: `~28–45 ms` @ `60 fps`, Instant `t = 0` Cold-Boot H.264)

```
WebRbi.svelte (Input + VSync Decode + ?rbi_debug=1 HUD)
  │  Click/Key: 0 ms | Move/Wheel (deltaMode-normalized): 0–16.7 ms rAF
  │  Re-announces media_capabilities on ws.onOpen AND phase === 'connected'
  ▼  WSS (ListenEndpoint TCP_NODELAY = true)
warpgate-rbi (RbiSession pre-bound input_tx/input_rx -> drive_admitted_session)
  │  • Pre-allocated input_tx in RbiSession::new() -> 0 dropped MediaCapabilities during 3.3 s Kata cold boot!
  │  • input_rx prioritized & coalesced (latest MouseMove + summed Wheel per wake)
  │  • Pong { ts, h264_active, outbox_queued } for RTT & mode verification
  │  • Initial GOP ring buffer (<= 128 AUs / <= 4 MiB) -> instant t=0 H.264 with Recorder
  │  • CursorChanged isolated from GopShedder (0 false GOP freezes)
  ▼  vsock:3127 (CDP) / vsock:3130 (Media GuestMediaAuFrame, 12B + Annex-B)
warpgate-rbi-guest (Kata microVM, 3.0 vCPU Standard quota, UID/GID 1000 + seccomp-BPF denying AF_VSOCK)
  │  • Even-aligned viewport (width & !1, height & !1, >= 320x240)
  │  • Xvfb :99 <W>x<H>x24 -nolisten tcp -noreset
  │  • ffmpeg -f x11grab -draw_mouse 0 -framerate 60 -i :99
  │    -c:v libx264 -profile:v baseline -preset ultrafast -tune zerolatency
  │    -threads 2 (sliced_threads=1 -> 0-frame encoder buffer!)
  │    -pix_fmt yuv420p -crf 25 -maxrate 4000k -bufsize 4000k -g 60
  │    -fflags +nobuffer -flags +low_delay -flush_packets 1 -f flv pipe:1
  └─► FlvH264AuReader (exact u24 Tag DataSize -> 0.0 ms lookahead retention,
      AVCDecoderConfigurationRecord SPS/PPS injection on every IDR AU)
```

---

## 2. Step 1 (`Lot P0-1`) — Guest Zero-Delay 30 fps H.264 Pipeline & Even Alignment

### 2.1 Deterministic Even-Pixel Alignment (`yuv420p` Invariant)
- **`warpgate-rbi/src/media.rs` (`clamp_viewport`)**:
  - Clamp to `[MIN_VIEWPORT_WIDTH (320), max_w]` and `[MIN_VIEWPORT_HEIGHT (240), max_h]`, then clear bit 0 (`& !1`), re-applying `.max(MIN_VIEWPORT_WIDTH)` / `.max(MIN_VIEWPORT_HEIGHT)` so output dimensions are guaranteed even (`width % 2 == 0 && height % 2 == 0`) and `>= 320×240` (even when `viewport_max` itself was configured to an odd integer such as `1365×767`, rounding down `max_w & !1`).
- **`warpgate-rbi-broker/src/guest.rs` (`H264CaptureConfig::new`, `build_xvfb_command`, `build_ffmpeg_x11grab_args`) & `src/bin/warpgate-rbi-guest.rs`**:
  - Normalize `viewport_w` and `viewport_h` in `warpgate-rbi-guest` and `H264CaptureConfig::new` via `align_even_dimension(dim, min_even)` (`(dim.max(min_even)) & !1`) before spawning `Xvfb`, Chromium (`--window-size`), and `ffmpeg` (`-video_size`), ensuring all three guest components agree on identical even dimensions.
  - Reject odd dimensions in `build_ffmpeg_x11grab_args` with `BrokerError::GuestConfig` if a caller manually constructs an unaligned struct, failing fast and explicitly in unit tests.

### 2.2 Slice-Threaded Zero-Latency `ffmpeg` Flags (`30 fps`, No Ghost Cursor)
- Update `DEFAULT_H264_FRAMERATE` from `24` to **`30`** (`33.33 ms`, exact `1:2` / `1:4` divisor of `60 Hz` / `120 Hz` displays).
- Update `build_ffmpeg_x11grab_args(cfg)` to emit:
  ```text
  -hide_banner -loglevel error
  -fflags +nobuffer -flags +low_delay
  -f x11grab -draw_mouse 0 -framerate <fps> -video_size <W>x<H> -i <display>
  -c:v libx264 -profile:v baseline -preset ultrafast -tune zerolatency
  -threads 2 -pix_fmt yuv420p -crf 25 -maxrate 2500k -bufsize 3000k -g <fps*2>
  -flush_packets 1 -f flv pipe:1
  ```
  - **Why `-threads 2` without `sliced-threads=0`**: `-tune zerolatency` sets `bframes=0`, `rc_lookahead=0`, `sync_lookahead=0`, `scenecut=0`, and **`sliced_threads=1`**. With `-threads 2` and `sliced_threads=1`, both worker threads slice the *same* frame horizontally and flush it immediately upon completion (**`0` frames buffered**, vs `3` frames = `125 ms` buffered under `threads=4, sliced_threads=0`), while respecting the 2.0-core guest cgroup ceiling (`SessionProfile::Standard`).
  - **Why `-draw_mouse 0`**: eliminates the `~200 ms` trailing X11 cursor and avoids `XFixesGetCursorImage` + delta macroblock encoding on hover over static pages.

### 2.3 Zero-Lookahead Bounded FLV Tag Reader (`FlvH264AuReader` / `serve_flv_h264_stream`)
- Because `ffmpeg -f flv` writes self-delimited tags (`11-byte` header containing exact `DataSize: u24 BE` + `DataSize` payload + `4-byte` `PreviousTagSize`) and flushes each frame immediately with `-flush_packets 1`, the guest reads exact byte counts via `read_exact` and emits each `GuestMediaAuFrame` **at `0.0 ms` lookahead** (without waiting `33.3–41.7 ms` for frame `N+1`'s Annex-B start code):
  1. **Header validation**: Read 9-byte FLV header (`b"FLV"`, version `1`, `data_offset: u32 BE >= 9`); skip `data_offset - 9` extra header bytes (bounded `<= 1024`) + 4-byte `PreviousTagSize0`.
  2. **Tag loop**:
     - Read 11-byte tag header (`EOF` on byte 0 = clean stream end).
     - `tag_type = hdr[0] & 0x1F`, `data_size = u24_be(hdr[1..4])`.
     - **Hard memory cap**: if `data_size > MAX_MEDIA_AU_BYTES` (`4 MiB`), abort with `BrokerError::Protocol("FLV tag exceeds MAX_MEDIA_AU_BYTES")`.
     - Read `data_size` payload bytes + 4-byte `PreviousTagSize`.
     - Non-video tags (`tag_type != 9`, e.g. `18` `onMetaData`) are skipped cleanly.
  3. **AVC Video Tag (`tag_type == 9`, `data_size >= 5`, `(payload[0] & 0x0F) == 7`)**:
     - `frame_type = payload[0] >> 4` (`1` = keyframe), `avc_packet_type = payload[1]`.
     - **`avc_packet_type == 0` (AVC Sequence Header / `AVCDecoderConfigurationRecord`)**:
       - Parse `payload[5..]`: `nal_length_size = ((cfg[4] & 0x03) + 1) as usize` (`1, 2, or 4`; reject `3`), `num_sps = (cfg[5] & 0x1F) as usize`, each `[len: u16 BE][sps]`, then `num_pps = u8`, each `[len: u16 BE][pps]` — strictly using `.get(...)` slice bounds (`0` indexing panics, `Cranky.toml` compliant).
       - Cache `sps_pps_annex_b` as `[00 00 00 01 <sps>...][00 00 00 01 <pps>...]`. Do not emit a standalone frame yet.
     - **`avc_packet_type == 1` (AVC NALU Access Unit)**:
       - Parse length-prefixed NALUs in `payload[5..]` using `nal_length_size`; check for presence of SPS (`7`), PPS (`8`), and IDR (`5`).
       - Build Annex-B `Vec<u8>`: if `(frame_type == 1 || has_idr)` and `(!has_sps || !has_pps)` and `!sps_pps_annex_b.is_empty()`, prepend `sps_pps_annex_b` **before** the converted `[00 00 00 01 <nalu>]` units. (Crucial because `ffmpeg -f flv` sets `AVFMT_GLOBALHEADER`, emitting SPS/PPS once in `avc_packet_type == 0` rather than repeating them inside periodic `-g 60` IDR tags; prepending `sps_pps_annex_b` guarantees every keyframe AU on `vsock:3130` is a self-contained `[SPS][PPS][IDR]` Annex-B frame).
       - Emit `GuestMediaAuFrame` immediately via a single buffered/coalesced write (`12 B` header + `annex_b` in one `write_all` buffer or flushed `BufWriter`) on `vsock:3130`.
- Keep `AnnexBAccessUnitSplitter` and `serve_h264_stream` intact for existing unit-test and raw Annex-B compatibility; wire `warpgate-rbi-guest` `run_media_server` to `serve_flv_h264_stream`.
- **Bounded `ffmpeg stderr` diagnostics**: `build_ffmpeg_command` pipes `stderr` (`Stdio::piped()`); `run_media_server` drains at most `4096` bytes asynchronously (`AsyncReadExt::take(4096)`) and logs `tracing::warn!(status = ?exit_status, stderr = %captured, "Guest ffmpeg capture exited unexpectedly")` if `ffmpeg` exits before `shutdown_rx` fires.

---

## 3. Step 2 (`Lot P0-2`) — Host `TCP_NODELAY`, Initial GOP Cache, `CursorChanged` Isolation & Input Coalescing

### 3.1 `TCP_NODELAY` Across All Warpgate HTTP/HTTPS/WebSocket Listeners
- In `warpgate-common/src/types/listen_endpoint.rs`:
  - Call `let _ = socket.set_tcp_nodelay(true);` in `bind_socket` (inherited by accepted sockets on Linux).
  - Implement a small `NodelayAcceptor<A>` wrapper around `poem::listener::TcpAcceptor` in `poem_acceptor` and apply `let _ = stream.set_nodelay(true);` in `tcp_accept_stream` so every accepted `TcpStream` across Linux, macOS, and Windows disables Nagle's algorithm before TLS/HTTP/WebSocket framing.

### 3.2 Bounded Initial GOP Replay Cache & Deferred Fallback Screencast (`warpgate-rbi/src/manager.rs`)
- Maintain a bounded `InitialGopCache` (`frames: Vec<GuestMediaAuFrame>`, `total_bytes: usize`, capped at `MAX_CACHED_GOP_FRAMES = 64` and `MAX_CACHED_GOP_BYTES = 2 * 1024 * 1024`):
  - While `!viewer_h264_active`, every AU arriving from `media_rx` (e.g. when `RemoteBrowserRecorder` opened `vsock:3130` at admission) updates `InitialGopCache`: `is_keyframe == true` resets and starts the cache; subsequent delta AUs append if the cache holds a leading keyframe and stays within caps (otherwise the cache invalidates cleanly until the next keyframe).
  - When `RbiClientMessage::MediaCapabilities { h264_webcodecs: true }` arrives and `!viewer_h264_active`: if `InitialGopCache` contains a valid keyframe-led sequence of `<= config.max_buffered_frames` frames, immediately replay those frames into `session.push_frame`, set `viewer_h264_active = true`, stop any fallback screencast, and clear `InitialGopCache` — achieving **`0 ms` keyframe wait and bit-exact P-frame reference continuity**.
  - When `options.enable_h264_capture` is active (`sandbox.media_uds_path.is_some() || remote_media_rx.is_some()`), delay starting fallback `Page.startScreencast` at initial target attach by a `400 ms` grace timer so sessions whose client negotiates `h264_webcodecs: true` within `400 ms` never start or tear down CDP JPEG screencasting at all.

### 3.3 `CursorChanged` Isolation from `GopShedder` & `input_rx` Coalescing
- **`CursorChanged` isolation**:
  - Remove `if viewer_h264_active && dropped > 0 { gop_shedder.on_frame_dropped(false); }` from `CdpDriverEvent::CursorChanged` (`manager.rs`), and skip pushing redundant `CursorChanged` messages when `cursor == last_sent_cursor`. Better still, coalesce `CursorChanged` via non-evicting dedup or ensure `CursorChanged` cannot evict a queued `H264Frame` in `Outbox`, eliminating `2.0 s` video freezes on hover.
- **`input_rx` coalescing**:
  - When waking on `input_rx.recv()`, drain immediately available queued messages via `input_rx.try_recv()` (bounded batch `<= 64`): coalesce consecutive `RbiClientMessage::MouseMove` events into the latest `(x, y, modifiers)` and coalesce consecutive `RbiClientMessage::Wheel` events with identical `modifiers` by summing `(delta_x, delta_y)` at the latest `(x, y)`, while preserving exact ordering around non-coalescible events (`MouseButton`, `Key`, `Navigate`, etc.).
- **Enriched server media diagnostics**:
  - Track AU inter-arrival deltas (`p50_ms`, `p95_ms`, `max_ms`) in `drive_admitted_session` and include them in `RBI steady-state media stats`, plus log an explicit `warn!` whenever `media_rx` returns `None` while the session is still open (`WRBI v2 guest media stream closed; falling back to WRBI v1 screencast`).

---

## 4. Step 3 (`Lot P0-3`) — `WebRbi.svelte` Smoothness, Dynamic SPS Codec, `deltaMode` Wheel & `?rbi_debug=1` HUD

### 4.1 `WheelEvent.deltaMode` Normalization & Even Initial Viewport
- In `warpgate-web/src/gateway/WebRbi.svelte`:
  - `viewportSize()` aligns `width` and `height` to even integers (`Math.max(320, Math.floor(w) & ~1)`, `Math.max(240, Math.floor(h) & ~1)`).
  - `onWheel(e)` normalizes `deltaX` and `deltaY` into CSS pixels before accumulating `pendingWheel`:
    - `e.deltaMode === 1` (`DOM_DELTA_LINE`, Firefox/Linux default): multiply by `36`.
    - `e.deltaMode === 2` (`DOM_DELTA_PAGE`): multiply by `viewportHeight || 720` (and `viewportWidth || 1280` for `deltaX`).
    - `e.deltaMode === 0` (`DOM_DELTA_PIXEL`): factor `1`.

### 4.2 Dynamic SPS `avc1.PPCCLL` Codec String & 1-Slot VSync `pendingVideoFrame`
- **SPS parser (`extractAvcCodecFromAnnexB(annexB: Uint8Array): string`)**:
  - Scan Annex-B start codes (`00 00 01` / `00 00 00 01`) for NALU type `7` (`(nalHeader & 0x1f) === 7`) with at least 4 bytes (`nalHeader, profileIdc, constraintFlags, levelIdc`), returning `` `avc1.${hex2(profileIdc)}${hex2(constraintFlags)}${hex2(levelIdc)}` `` (e.g. `avc1.42c028` for 1080p Constrained Baseline Level 4.0) with safe fallback `'avc1.42E01F'`.
  - Pass this dynamic codec string to `videoDecoder.configure(...)` (falling back to `'avc1.42E01F'` if `VideoDecoder.isConfigSupported` or `configure` throws).
- **1-slot VSync frame pacing (`pendingVideoFrame: VideoFrame | null`)**:
  - `VideoDecoder.output(frame)` stores `frame` into `pendingVideoFrame`, immediately calling `prev.close()` if an un-painted `VideoFrame` from the same VSync interval was still waiting, and ensures `closeVideoDecoder()` closes any held `pendingVideoFrame`.
  - `tick()` (`requestAnimationFrame`) draws `pendingVideoFrame` onto `canvas`, calls `frame.close()`, clears `pendingVideoFrame`, and updates paint telemetry — guaranteeing at most **1 full-screen YUV→RGB canvas blit per VSync** even during 15-packet bursts.
- **Async `CURSOR_OBSERVER_SCRIPT` (`warpgate-rbi/src/cdp.rs`)**:
  - Coalesce `mousemove` and `scroll` cursor checks inside a single `requestAnimationFrame` callback storing the latest `(clientX, clientY)` so `document.elementFromPoint` and `getComputedStyle` execute at most once per guest frame after layout rather than synchronously inside scroll/pointer event dispatch.

### 4.3 End-to-End Telemetry (`Pong` + `?rbi_debug=1` Overlay HUD)
- **`RbiServerMessage::Pong`** (`warpgate-rbi/src/protocol.rs` & `manager.rs`):
  - Add `Pong { ts: u64, h264_active: bool, outbox_queued: u16 }` (`is_droppable() == false`, `payload_bytes() == 0`).
  - When `RbiClientMessage::Ping { ts: Some(ts) }` arrives in `drive_admitted_session`, push `RbiServerMessage::Pong { ts, h264_active: viewer_h264_active, outbox_queued }`. Unknown message types in older clients remain harmlessly ignored (`default:` branch in `WebRbi.svelte`).
- **Opt-in `?rbi_debug=1` HUD in `WebRbi.svelte`**:
  - Enabled strictly when `new URLSearchParams(location.search).get('rbi_debug') === '1'` (`0` UI change for normal users).
  - Sends `ping` every `2000 ms` with `Math.round(performance.now() * 1000)` to measure exact `wsRttMs` and authoritative `serverH264Active`.
  - Measures `decodeMs` (`t_decoder_output - t_ws_rx`), `fps` (sliding window over painted frames), and **`inputToPhotonMs` (`p50` / `p95`)** from `mousedown` / `keydown` / `wheel` (`performance.now()`) to the next canvas paint of an H.264 AU with `byteLength > 250` (non-skip visual delta) or WRBI v1 frame.
  - Renders a compact, non-interactive (`pointer-events: none`) top-left monospace pill:
    `WRBI v2 H.264 1920×1080 @ 60.0 fps | RTT 1.3 ms | Decode 1.7 ms (q=0) | Input→Photon p50 32 ms / p95 48 ms | Drops 0`.

---

## 4b. Step 3b (`Lot P0-4`) — Cold-Boot `MediaCapabilities` Race Fix + True `60 fps` WRBI v2 H.264 Pipeline

### 4b.1 Root Cause Diagnosed on `GATE-3` Live Logs (`rbi-minimal`)
- On every normal cold session launch (`POST /@warpgate/api/web-rbi/sessions` followed ~20 ms later by `GET .../stream`), `WebRbi.svelte` (`ws.onOpen`) sent `{ "type": "media_capabilities", "h264_webcodecs": true }` while `drive_admitted_session` (`warpgate-rbi/src/manager.rs`) was still awaiting `launcher.launch_cancellable_with_policy_sink(...)` (`~3.3 s` Kata microVM boot) **prior** to calling `session.bind_input(input_tx)`.
- Because `RbiSession::input_tx` (`OnceLock`) was still empty, `RbiSession::send_input` silently dropped `MediaCapabilities`, leaving `client_h264_webcodecs == false` for the entire normal session and falling back to `45 Mbps` WRBI v1 CDP JPEG (`h264_active = false`). Only when reloading the URL with `?rbi_debug=1` on an already-booted session did `MediaCapabilities` arrive after `bind_input`, activating WRBI v2 H.264.

### 4b.2 Pre-Allocated `RbiSession` Input Queue & `phase: 'connected'` Re-Announcement
- **`warpgate-rbi/src/session.rs` (`RbiSession::new`)**:
  - Pre-allocate `mpsc::channel::<RbiClientMessage>(INPUT_CHANNEL_CAPACITY)` immediately inside `RbiSession::new(...)` (`input_tx: std::sync::RwLock<mpsc::Sender<RbiClientMessage>>`, `input_rx: std::sync::Mutex<Option<mpsc::Receiver<RbiClientMessage>>>`).
  - Expose `pub fn take_input_rx(&self) -> Option<mpsc::Receiver<RbiClientMessage>>` for `drive_admitted_session` while preserving `pub fn bind_input(&self, input_tx: mpsc::Sender<RbiClientMessage>)` (replacing `*self.input_tx.write()` and clearing `self.input_rx`) for existing unit-test callers.
- **`warpgate-rbi/src/manager.rs` (`drive_admitted_session`)**:
  - Consume `session.take_input_rx()` so all client messages sent during `Connecting` / Kata VM cold boot (`MediaCapabilities`, initial `Resize`) remain queued in FIFO order.
  - Place `maybe_input = input_rx.recv()` **ahead** of `screencast_grace_sleep` in `tokio::select! { biased; ... }`, and use an extended negotiated H.264 startup grace (`SCREENCAST_H264_NEGOTIATED_GRACE = 1500 ms` when `client_h264_webcodecs && media_rx.is_some()`, keeping `SCREENCAST_FALLBACK_GRACE = 400 ms` when `!client_h264_webcodecs`) so cold-boot H.264 sessions never trigger a spurious WRBI v1 `Page.startScreencast`.
  - When a viewer reconnects and sends `MediaCapabilities { h264_webcodecs: true }` while `viewer_h264_active` is already `true`, invoke `gop_shedder.request_keyframe()` so stale mid-GOP P-frames are not sent ahead of the next `1.0 s` IDR keyframe.
- **`warpgate-web/src/gateway/WebRbi.svelte` (defense-in-depth)**:
  - Track `h264ProbeResolved` and re-send `{ type: 'media_capabilities', h264_webcodecs: h264WebCodecsSupported }` upon receiving `phase === 'connected'` (100% idempotent on the server).

### 4b.3 True `60 fps` Guest Capture (`16.67 ms` VSync Match) & Buffer/vCPU Calibration
- **`warpgate-rbi-broker/src/guest.rs`**:
  - Update `DEFAULT_H264_FRAMERATE` from `30` to **`60`** (`16.67 ms` frame interval, `1:1` match with `60 Hz` displays and `1:2` divisor of `120 Hz` displays).
  - Update `build_ffmpeg_x11grab_args`: set `-maxrate 4000k -bufsize 4000k` (preserving crisp `CRF 25` text during `1080p60` scrolling; dynamic SPS parser in `WebRbi.svelte` automatically negotiates H.264 Level `4.2` `avc1.42c02a`) and set GOP `-g` to `1.0 s` at `>= 60 fps` (`if fps >= 60 { u16::from(fps) } else { u16::from(fps).saturating_mul(2) }`, keeping `-g 60` = `1.0 s` max recovery latency).
- **`warpgate-rbi-broker/src/protocol.rs`, `warpgate-common/src/config/mod.rs`, `deploy/kata-configuration.toml` & `rbi-minimal/rbi/kata-clh.toml`**:
  - Raise `SessionProfile::Standard` and `SessionProfile::HighMemory` cgroup v2 CPU quota from `200_000` (`2.0` vCPUs) to **`300_000` (`3.0` vCPUs)** (`default_vcpus = 3` in Kata config) so simultaneous Chromium 60 Hz Viz rendering and `ffmpeg`/`libx264 -threads 2` `1080p60` encoding never hit CFS period throttling (`nr_throttled = 0`).
- **60 fps buffer alignment (`warpgate-rbi/src/media.rs` & `WebRbi.svelte`)**:
  - Align `DEFAULT_MAX_BUFFERED_FRAMES` from `8` to **`16`** (`267 ms` burst tolerance @ `60 fps`, matching `warpgate_common::DEFAULT_RBI_MAX_BUFFERED_FRAMES = 16`), `MAX_CACHED_GOP_FRAMES` from `64` to **`128`**, and `MAX_CACHED_GOP_BYTES` from `2 MiB` to **`4 MiB`**.
  - In `WebRbi.svelte`, raise `MAX_DECODE_QUEUE_SIZE` from `8` to **`16`** and `paintTimestamps` sliding window cap from `240` to **`360`**.

---

## 4c. Step 3c (`Lot P0-5`) — Chromeless X11 `--kiosk` Viewport (`0 px` Browser Chrome, `0 px` `--no-sandbox` Banner & `1:1` Pointer Alignment)

### 4c.1 Root Cause Diagnosed on `GATE-3b` Hands-On Test
- In `WRBI v1` (`Page.startScreencast`), CDP captured only Blink's inner `WebContents` viewport. Once Step 3b activated `WRBI v2` (`Xvfb` + `ffmpeg -f x11grab -i :99`) at `t = 0` in normal mode, `x11grab` captured the entire `Xvfb` root screen where `build_chromium_launch_spec` (`warpgate-rbi-broker/src/guest.rs`) launched Chromium as a standard desktop browser window (`--window-position=0,0 --window-size=W,H`) **without `--kiosk` or `--test-type`**.
- Consequences:
  1. **Native Chromium UI exposed inside RBI video**: tab strip, omnibox/address bar, navigation buttons, and 3-dot browser menu (`⋮`) appeared beneath Warpgate's own `WebRbi.svelte` toolbar.
  2. **`ShowBadFlagsPrompt` `--no-sandbox` warning infobar visible**: Chromium displayed *"You are using an unsupported command-line flag: --no-sandbox…"*, misleadingly suggesting the session was unsandboxed — whereas true isolation is enforced by the outer **Kata `4.4.0` hardware microVM** (`0` guest NICs, `--read-only` rootfs, `UID/GID 1000` drop with `groups(&[])`, and `install_chromium_seccomp_filter()` blocking `AF_VSOCK`, `io_uring_*`, `ptrace`, and `process_vm_*`).
  3. **`~115–125 px` vertical mouse pointer offset**: `x11grab` mapped `(0, 0)` to the top of Chromium's tab bar while CDP `Input.dispatchMouseEvent(x, y)` mapped `(0, 0)` to `WebContents` below the toolbar + infobar.

### 4c.2 Chromeless X11 Kiosk Launch Flags (`warpgate-rbi-broker/src/guest.rs`)
- In `build_chromium_launch_spec`, when `cfg.x11_display.is_some()`, pass:
  ```text
  --ozone-platform=x11
  --kiosk
  --test-type
  --noerrdialogs
  --disable-infobars
  --disable-session-crashed-bubble
  --window-position=0,0
  ```
  alongside `--window-size=<W>,<H>` (required on bare `Xvfb` without an EWMH window manager so the frameless kiosk window matches the `<W>×<H>` `Xvfb` screen `1:1`).
- `--kiosk` hides 100% of browser chrome (tab strip, omnibox, 3-dot menu, bookmarks bar, status bubble, and client-side window decorations); `--test-type` suppresses `ShowBadFlagsPrompt` (`bad_flags_prompt.cc`) without relaxing TLS certificate validation, SOP/CORS/CSP, or managed enterprise policies; `--noerrdialogs`, `--disable-infobars`, and `--disable-session-crashed-bubble` suppress modal/infobar overlays.
- `WebContents` now occupies `100.0%` of `Xvfb` from `(0, 0)` to `(W, H)`, achieving pixel-exact `1:1` alignment between `x11grab` video pixels and CDP `Input.dispatchMouseEvent(x, y)`.

---

## 5. Minimalist Docker Test Environment Contract (`/srv/data/projects/warpgate-dev-preview/rbi-minimal/`)

To satisfy Romain's requirement for real hands-on validation after every single step without the overhead of OpenFGA, PostgreSQL, OIDC Mock, or SSH/HTTP demo targets:

- **Location & isolation**: `/srv/data/projects/warpgate-dev-preview/rbi-minimal/` (100% out-of-repo, owned by `paperclip-dev` per `MEA-48`), dedicated bridge `warpgate-rbi-min-net`, private LAN binding **`https://10.10.10.33:18892`** only (`0` `0.0.0.0` bindings, `0` conflicts with `mvp` on `18891`).
- **Minimal 3-service runtime**:
  1. `warpgate`: local SQLite database + `target_authorization` local RBAC (`0` OpenFGA/OIDC redirect), direct local login (`admin` / `rbi-tester` credentials documented in `/srv/data/projects/warpgate-dev-preview/rbi-minimal/README.md` and task preview notes), mounting `/srv/data/projects/warpgate-rust-builder/targets/rbi-perf/release/warpgate:ro`.
  2. `rbi-broker`: Kata `runtime-rs` `4.4.0` (`cloud-hypervisor`), isolated `containerd` namespace `warpgate-rbi-min`, isolated cgroup parent `/sys/fs/cgroup/warpgate-rbi-min.slice`, mounting `/srv/data/projects/warpgate-rust-builder/targets/rbi-perf/release/warpgate-rbi-broker:ro` and pinned `--image-ref` `docker.io/library/warpgate-rbi-guest@sha256:<step-digest>` imported into `ctr -n warpgate-rbi-min`.
  3. `cible-rbi-perf`: internal Python HTTP target (`0` host port exposed) serving an **interactive RBI Fluidity & Latency Test Bench** (`60 Hz` motion/tearing bar, click/keypress instant high-contrast flash + counter, dense typography & long scroll bench for wheel `deltaMode`, cursor-shape hover strip for ghost-cursor/GOP-freeze check).
- **Mandatory rebuild & human gate rule**:
  - Whenever `warpgate-rbi-broker` / `warpgate-rbi-guest` changes (e.g. Step 1 `P0-1`, Step 4 `P1`, Step 5 `P2`), `paperclip-dev` MUST rebuild **both** the host `--release` binaries (`warpgate`, `warpgate-rbi-broker`) **and** the immutable guest OCI image (`warpgate-rbi-broker/deploy/Containerfile`), import it into `containerd` (`ctr -n warpgate-rbi-min images import`), update the pinned digest in `rbi-minimal/.env`, restart the 3 services, run an automated E2E smoke check verifying WRBI v2 H.264 frames flow end-to-end, and pause for Romain's validation before the next step is launched.

---

## 6. Security & Upstream Quality Invariants

- **Guest privilege & seccomp boundary unchanged**: `Xvfb` and `ffmpeg` continue to drop to `UID/GID 1000`, clear supplementary groups (`groups(&[])`), and apply `install_chromium_seccomp_filter()` denying `AF_VSOCK` (`x32` ABI rejected).
- **Memory & DoS bounds**: `FlvH264AuReader` enforces `data_size <= MAX_MEDIA_AU_BYTES` (`4 MiB`) before allocation; `InitialGopCache` enforces `<= 64` frames and `<= 2 MiB`; `ffmpeg stderr` capture is capped at `4096` bytes; `input_rx` coalescing drains at most `64` queued events per wake.
- **`Cranky.toml` & multi-OS portability**: zero `.unwrap()` / direct `slice[i]` indexing in production code (`.get(...)` everywhere), `#[cfg(target_os = "linux")]` / `#[cfg(unix)]` boundaries preserved, `cargo cranky`, `rustfmt`, and `biome ci` green at every step.
