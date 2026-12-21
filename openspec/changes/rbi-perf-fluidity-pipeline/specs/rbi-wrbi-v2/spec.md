## ADDED Requirements

### Requirement: Zero-Lookahead Slice-Threaded 60 fps Guest H.264 Capture and Even-Dimension Resilience
When `WRBI v2` H.264 capture is enabled inside the Kata guest, `warpgate-rbi` and `warpgate-rbi-guest` SHALL align capture dimensions to even pixel integers (`>= 320x240`), suppress guest X11 cursor compositing, run `libx264` in slice-threaded zero-latency mode at `60 fps`, and emit self-delimited Access Units over `vsock:3130` with zero lookahead retention.

#### Scenario: Odd browser viewport dimensions do not crash `ffmpeg` or trigger silent WRBI v1 JPEG fallback
- **WHEN** a client requests an RBI session with an odd width, odd height, or both (such as `597x938` or `1365x767`)
- **THEN** `WebRbi.svelte`, `clamp_viewport`, and `warpgate-rbi-guest` SHALL deterministically align the effective capture dimensions to even integers (`width % 2 == 0` and `height % 2 == 0`, at least `320x240`), `ffmpeg` SHALL initialize `yuv420p` H.264 encoding without error, and any unexpected non-zero `ffmpeg` exit SHALL log bounded `stderr` diagnostics at `WARN` level

#### Scenario: Guest H.264 pipeline emits self-contained 60 fps Access Units with zero multi-frame retention, chromeless kiosk viewport, and no baked X11 cursor
- **WHEN** `warpgate-rbi-guest` launches Chromium on `Xvfb` and captures it via `ffmpeg` for `WRBI v2` streaming
- **THEN** Chromium SHALL run in chromeless X11 kiosk mode (`--ozone-platform=x11 --kiosk --test-type --noerrdialogs --disable-infobars --disable-session-crashed-bubble`) so `WebContents` fills `(0, 0)..(W, H)` with zero native tab/toolbar/menu chrome, zero `--no-sandbox` warning infobar, and `1:1` coordinate alignment with CDP `Input.dispatchMouseEvent`, `x11grab` SHALL run at `60 fps` with `-draw_mouse 0`, `libx264` SHALL keep `-tune zerolatency` slice threading active (`-threads 2`, without `sliced-threads=0`, `-crf 25 -maxrate 4000k -bufsize 4000k -g 60`), and the guest FLV tag reader SHALL emit each complete Annex-B Access Unit (prepending cached `[SPS][PPS]` to every IDR keyframe lacking in-band parameter sets) immediately upon tag flush without waiting for frame `N+1`

### Requirement: Low-Latency WebSocket Transport, Cold-Boot Capability Retention, Initial GOP Replay, and Cursor-Isolated GOP Shedding
Warpgate SHALL disable Nagle buffering (`TCP_NODELAY`) on accepted HTTP/WebSocket connections, retain client `MediaCapabilities` sent while the isolated sandbox is still booting so normal cold-boot sessions activate `WRBI v2` H.264 at `t = 0`, activate `WRBI v2` H.264 without waiting for the next periodic keyframe when session recording pre-starts guest media, isolate non-video `CursorChanged` updates from `GopShedder`, and coalesce queued pointer/wheel bursts.

#### Scenario: Early `MediaCapabilities` sent during cold sandbox launch activates WRBI v2 H.264 in normal mode without WRBI v1 JPEG fallback
- **WHEN** a browser client creates a new RBI session, connects its WebSocket immediately during the multi-second Kata microVM cold launch, and sends `MediaCapabilities { h264_webcodecs: true }` before `drive_admitted_session` finishes spawning the sandbox
- **THEN** `RbiSession` SHALL queue the early `MediaCapabilities` message without dropping it (and `WebRbi.svelte` SHALL idempotently re-announce `media_capabilities` upon `phase: "connected"`), activating `WRBI v2` H.264 from the initial keyframe in normal mode without starting fallback `WRBI v1` JPEG screencasting or requiring a post-boot reload

#### Scenario: Accepted WebSocket streams disable Nagle buffering and activate H.264 immediately even with active session recording
- **WHEN** a browser client connects to an RBI session where `RemoteBrowserRecorder` has already attached to the guest H.264 stream prior to `MediaCapabilities { h264_webcodecs: true }`
- **THEN** the accepted TCP connection SHALL have `TCP_NODELAY` enabled and `warpgate-rbi` SHALL replay the bounded current GOP starting from its initial `[SPS][PPS][IDR]` keyframe so the viewer activates `WRBI v2` H.264 immediately without waiting up to `2.0 s` for the next periodic keyframe

#### Scenario: Rapid `CursorChanged` events never trigger H.264 GOP shedding
- **WHEN** guest DOM hover changes emit frequent `CursorChanged` events or experience slow-client outbox pressure
- **THEN** `CursorChanged` processing SHALL NOT mark `GopShedder` as having dropped an H.264 video reference frame and SHALL NOT freeze H.264 delta forwarding

### Requirement: Browser Viewer VSync Pacing, Dynamic SPS Codec Negotiation, Wheel `deltaMode` Normalization, and Opt-In Latency Telemetry
`WebRbi.svelte` SHALL configure `VideoDecoder` from the stream's Annex-B SPS profile/level, pace decoded `VideoFrame` blits to one draw per `requestAnimationFrame`, normalize `WheelEvent` deltas across `deltaMode` units, throttle guest cursor hit-testing via `requestAnimationFrame`, and support an opt-in `?rbi_debug=1` latency HUD backed by WebSocket `Ping`/`Pong`.

#### Scenario: 1080p Level 4.0/4.2 H.264 streams and `DOM_DELTA_LINE` mouse-wheel events behave accurately across browsers
- **WHEN** `WebRbi.svelte` receives a `1920x1080` keyframe whose SPS specifies H.264 Level `4.0` (`avc1.42c028`) or `4.2` (`avc1.42c02a` at `60 fps`) and the user scrolls using a browser emitting `WheelEvent.deltaMode === 1` (`DOM_DELTA_LINE`) or receives a network burst of multiple decoded `VideoFrame`s within one VSync interval
- **THEN** `WebRbi.svelte` SHALL configure `VideoDecoder` using the SPS-derived `avc1.PPCCLL` codec string (with safe fallback), convert line/page wheel deltas into CSS pixel units before dispatching `wheel`, and close superseded `VideoFrame`s so only the freshest frame is blitted per `requestAnimationFrame`

#### Scenario: Opt-in `?rbi_debug=1` query parameter displays live RTT, H.264 mode, decode queue, and Input-to-Photon latency
- **WHEN** an operator opens an RBI session URL with `?rbi_debug=1`
- **THEN** `warpgate-rbi` SHALL respond to `Ping { ts }` with `Pong { ts, h264_active, outbox_queued }` and `WebRbi.svelte` SHALL display a non-interactive overlay HUD reporting active transport/FPS, WebSocket RTT, decode time/queue depth, dropped frames, and `Input→Photon` `p50`/`p95` latency without altering the default UI when `?rbi_debug=1` is absent
