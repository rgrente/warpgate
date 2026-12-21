## ADDED Requirements

### Requirement: Kata profile-bounded physical resolution, `devicePixelRatio` scaling, and even-pixel alignment
Warpgate SHALL adapt Remote Browser Isolation viewport and physical video stream dimensions to client window `Resize` and `devicePixelRatio` changes while enforcing per-`SessionProfile` physical pixel and bitrate ceilings (`1280x720` on `Compact`, `1920x1080` on `Standard`, `2560x1440` on `HighMemory`), target `session_limits.viewport_max`, `[1.0, 2.0]` `devicePixelRatio` bounds, and even pixel dimensions (`width % 2 == 0` and `height % 2 == 0`) required by `yuv420p` H.264 encoding.

#### Scenario: Oversized or odd window dimensions clamp cleanly to profile ceiling and even pixels
- **WHEN** a client requests initial or mid-session dimensions exceeding `target.session_limits.viewport_max` or the active `SessionProfile` ceiling (such as `7680x4320` on a `Standard` `1920x1080` microVM) or requests odd pixel dimensions (such as `1365x767`)
- **THEN** Warpgate SHALL clamp dimensions to `[320x240, min(viewport_max, profile_ceiling)]`, align physical stream dimensions to even integers without failing `libx264`, and report both logical CSS dimensions and physical stream dimensions in `RbiServerMessage::ResizeAck`

#### Scenario: HiDPI `devicePixelRatio` scales crisp physical pixels without exceeding microVM pixel budget
- **WHEN** a client on a HiDPI display (`devicePixelRatio > 1.0`) connects or resizes (for example `1280x720` CSS pixels at `devicePixelRatio = 2.0` on a `Standard` `1920x1080` session)
- **THEN** Warpgate SHALL sanitize non-finite or out-of-range DPR values into `[1.0, 2.0]`, compute the highest uniform `effective_dpr` whose physical `(stream_width, stream_height)` fits within the session's physical ceiling (`1920x1080` at `effective_dpr = 1.5`), and preserve `1:1` CSS layout coordinate accuracy for pointer and wheel input in `WebRbi.svelte`

### Requirement: Server-side anti-DoS resize rate-limiting and latest-wins coalescing
Warpgate SHALL enforce server-side rate-limiting and single-slot coalescing on inbound `RbiClientMessage::Resize` requests independently of browser-side debouncing so rapid resize bursts cannot exhaust guest process limits or CPU.

#### Scenario: Rapid WebSocket `Resize` burst is coalesced without fork-bombing the guest
- **WHEN** a client sends a rapid burst of WebSocket `Resize` messages within the server cooldown window (`500ms`) or sends duplicate dimensions matching the active viewport
- **THEN** `warpgate-rbi` SHALL ignore no-op duplicates, coalesce intermediate sizes in a single latest-wins slot without unbounded queuing, and trigger at most one trailing guest display/encoder reconfiguration after the cooldown elapses

### Requirement: Live guest `Xvfb`/RANDR, chromeless X11 `--kiosk` CDP viewport, and WRBI v2 `60 fps` H.264 encoder reconfiguration with fail-safe rollback
When WRBI v2 H.264 capture is active, `warpgate-rbi` and `warpgate-rbi-guest` SHALL launch X11 Chromium in chromeless `--kiosk` mode on `"about:blank"`, synchronize CDP CSS/HiDPI metrics and pre-allocated `Xvfb`/RANDR state, and hot-reconfigure a `60 fps` FLV `ffmpeg` encoder over persistent `vsock:3130` with strict SAS isolation and fail-safe rollback.

#### Scenario: Mid-session window resize reconfigures `60 fps` H.264 stream and WebCodecs decoder live without browser chrome or black flash
- **WHEN** an active WRBI v2 RBI session receives a debounced resize to new physical dimensions within the pre-allocated `<max_width>x<max_height>` `Xvfb` ceiling
- **THEN** Warpgate SHALL update CDP `Emulation.setDeviceMetricsOverride` without exiting `--kiosk` chromeless mode (`0 px` browser tabs/omnibox), `warpgate-rbi-guest` SHALL cleanly terminate and reap the prior `ffmpeg` child (`0` zombie processes) and spawn a privilege-dropped (`UID/GID 1000`), seccomp-filtered (`AF_VSOCK` denied) `60 fps` FLV `ffmpeg` at the new resolution on the existing `vsock:3130` stream emitting an immediate `[SPS][PPS][IDR]` keyframe with session-monotonic `timestamp_ms`, and `WebRbi.svelte` SHALL reconfigure `VideoDecoder` and update `<canvas>` backing pixels atomically on frame paint without dropping the session

#### Scenario: Disabled file transfers remain fail-closed while `vsock:3131` serves `ResizeDisplay`
- **WHEN** a `RemoteBrowser` session runs with `transfer_policy.upload == false` and `transfer_policy.download == false`
- **THEN** `warpgate-rbi-guest` SHALL accept host-only (`VMADDR_CID_HOST`) `ResizeDisplay` RPCs on `vsock:3131` without creating `/run/warpgate-rbi-guest/sas/{in,out}` and SHALL reject any `StageUpload`, `PullDownload`, or `CleanupUpload` RPC fail-closed with `PolicyDisabled`

#### Scenario: `xrandr` refusal or `ffmpeg` respawn failure triggers non-fatal fail-safe recovery
- **WHEN** optional `xrandr` is absent or refuses a mode, OR a respawned `ffmpeg` process fails to start at the requested dimensions
- **THEN** `xrandr` refusal SHALL remain non-fatal on the pre-allocated `Xvfb` screen, and an `ffmpeg` respawn failure SHALL roll back to the previous working H.264 dimensions (or automatically fall back to WRBI v1 CDP `Page.startScreencast` if H.264 capture is no longer viable) without crashing or terminating the user's RBI session
