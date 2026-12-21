# Implementation Tasks: End-to-End RBI Low-Latency & Fluidity Pipeline (`rbi-perf-fluidity-pipeline` / `MEA-163`)

> **Governance & Sequential Human-Gated Rollout Rules**:
> - Per Romain's direction on `MEA-163`, steps MUST execute **strictly in order** (`Step 1` → `Step 2` → `Step 3` → `Step 4 / MEA-124` → `Step 5`), with **each step deploying/updating the minimalist Docker preview environment** (`/srv/data/projects/warpgate-dev-preview/rbi-minimal/` on `https://10.10.10.33:18892`) and **pausing for Romain's real hands-on test validation** before the next step starts.
> - **Branch & Merge Policy (Human-Gated Feature Branch)**: Step 1 (`MEA-166`) established baseline `ad070ef3`. All subsequent Dev steps (`Step 2` onward) MUST commit, push, and build/deploy `rbi-minimal` exclusively from dedicated feature branch **`feat/rbi-perf-fluidity`** (`rgrente/warpgate` `origin/feat/rbi-perf-fluidity`), maintaining 100% `Cranky.toml`, `rustfmt`, `biome ci`, and multi-OS portability compliance. **Never push or merge onto `integration/v032` or `main` before Romain's explicit `GO`**; convergence onto `integration/v032` is a dedicated post-validation step.
> - **Mark a task `[x]` ONLY when executed with retained verification evidence** (commit SHA + test/preview smoke output).
> - **Strict PR isolation**: **ZERO OpenSpec artifacts** (`openspec/`, `.openspec*`, `.gitignore` edits) in any code repo or preview folder; **ZERO writes to `upstream` (`warp-tech/warpgate`)**.

---

## Step 1 (`Lot P0-1`) — Guest Zero-Delay 30 fps H.264 Pipeline + Minimalist Docker Preview Bootstrap

*Target budget: 1 `paperclip-dev` run (< 45 min / < 55 turns). Eliminates `+166.7 ms` guest frame retention, `40%` odd-dimension 6 fps JPEG crashes, `~200 ms` ghost X11 cursor, and `24/60 Hz` judder.*

- [x] **P0-1.1** Align viewport dimensions to even integers (`& !1`, `>= 320×240`) in `clamp_viewport` (`warpgate-rbi/src/media.rs`), `H264CaptureConfig::new` (`warpgate-rbi-broker/src/guest.rs`), and `warpgate-rbi-guest` (`warpgate-rbi-broker/src/bin/warpgate-rbi-guest.rs`); reject odd dimensions fail-fast in `build_ffmpeg_x11grab_args`. *(Evidence: `MEA-166`, commit `ad070ef3`)*
- [x] **P0-1.2** Update `DEFAULT_H264_FRAMERATE` to `30` and `build_ffmpeg_x11grab_args` in `warpgate-rbi-broker/src/guest.rs`: add `-fflags +nobuffer -flags +low_delay`, `-draw_mouse 0` before `-i <display>`, replace `-x264-params sliced-threads=0` with `-threads 2` (keeping `-tune zerolatency` `sliced_threads=1`), set `-crf 25 -maxrate 2500k -bufsize 3000k -g 60`, and switch output muxing to `-flush_packets 1 -f flv pipe:1`. *(Evidence: `MEA-166`, commit `ad070ef3`)*
- [x] **P0-1.3** Implement bounded zero-lookahead `FlvH264AuReader` + `serve_flv_h264_stream` in `warpgate-rbi-broker/src/guest.rs` (`DataSize <= MAX_MEDIA_AU_BYTES`, `AVCDecoderConfigurationRecord` SPS/PPS extraction & automatic `[SPS][PPS]` prepend on every IDR AU lacking in-band parameter sets, single coalesced `12 B + annex_b` write per frame on `vsock:3130`) + bounded `4 KiB` `ffmpeg stderr` `warn!` capture in `warpgate-rbi-guest.rs` (keeping `AnnexBAccessUnitSplitter` intact). *(Evidence: `MEA-166`, commit `ad070ef3`)*
- [x] **P0-1.4** Add unit tests for odd-to-even clamping, `build_ffmpeg_x11grab_args` (`30 fps`, `-draw_mouse 0`, `-threads 2`, absence of `sliced-threads=0`), and `FlvH264AuReader` (immediate 1-tag emission with `0` lookahead, periodic IDR `[SPS][PPS]` injection, oversized tag rejection); pass `wg-build.sh test-rbi`, `cranky`, and `fmt-check`. *(Evidence: `MEA-166`, commit `ad070ef3`, all tests/linters green)*
- [x] **P0-1.5** Rebuild host `--release` binaries (`warpgate`, `warpgate-rbi-broker`) and immutable guest OCI image (`warpgate-rbi-broker/deploy/Containerfile` imported into `ctr -n warpgate-rbi-min`), bootstrap & deploy `/srv/data/projects/warpgate-dev-preview/rbi-minimal/` (`warpgate` local SQLite auth on `https://10.10.10.33:18892` + `rbi-broker` Kata 4.4.0 + `cible-rbi-perf` interactive fluidity/scroll/cursor test bench), and run E2E smoke check confirming WRBI v2 H.264 30 fps frames (`sliced_threads=1` in SEI) on both even and odd requested viewports. *(Evidence: `MEA-166`, guest OCI `sha256:2d661ef34583aaa67ca5fa1062509ba1a30e7efb19d8c3a946ced0559d119417`, smoke E2E `1280×720` @ `30.7 fps` & `597×938->596×938` @ `31.7 fps`, `sliced_threads=1`, `0` v1 fallback)*
- [x] **GATE-1 (Romain)** Hands-on test on `https://10.10.10.33:18892` (`rbi-minimal`) and explicit GO before launching Step 2. *(Evidence: validated & accepted by Romain on `MEA-163` confirmation gate at `2026-12-20T21:36:25Z`)*

---

## Step 2 (`Lot P0-2`) — Host `TCP_NODELAY`, Initial GOP Cache, `CursorChanged` Isolation & Input Coalescing + Minimalist Docker Redeploy

*Target budget: 1 `paperclip-dev` run (< 40 min / < 50 turns). Starts only after `GATE-1`. Branch: `feat/rbi-perf-fluidity` (branched from `ad070ef3`, pushed only to `origin/feat/rbi-perf-fluidity`; zero push/merge to `integration/v032` before final human `GO`).*

- [x] **P0-2.1** Enable `TCP_NODELAY` on listening and accepted TCP streams in `ListenEndpoint` (`warpgate-common/src/types/listen_endpoint.rs`: `bind_socket`, `NodelayAcceptor` in `poem_acceptor`, and `tcp_accept_stream`) with unit tests verifying `nodelay() == Ok(true)`. *(Evidence: `MEA-169`, commit `6586f4b6` on `origin/feat/rbi-perf-fluidity`)*
- [x] **P0-2.2** Implement bounded `InitialGopCache` (`<= 64` frames, `<= 2 MiB`) and `400 ms` initial fallback `Page.startScreencast` grace delay in `warpgate-rbi/src/manager.rs` so `MediaCapabilities { h264_webcodecs: true }` activates WRBI v2 H.264 at `t = 0` even when `RemoteBrowserRecorder` attached early. *(Evidence: `MEA-169`, commit `6586f4b6` on `origin/feat/rbi-perf-fluidity`)*
- [x] **P0-2.3** Isolate `CdpDriverEvent::CursorChanged` from `GopShedder` (dedup identical cursor values and never invoke `gop_shedder.on_frame_dropped(false)` on cursor events), coalesce queued `MouseMove`/`Wheel` bursts (`<= 64` per wake) from `input_rx`, and add AU inter-arrival quantiles (`p50/p95/max ms`) + premature `media_rx` EOF `warn!` to `manager.rs`. *(Evidence: `MEA-169`, commit `6586f4b6` on `origin/feat/rbi-perf-fluidity`)*
- [x] **P0-2.4** Commit & push on `origin/feat/rbi-perf-fluidity` (never `integration/v032`), pass `wg-build.sh` unit/integration tests (`warpgate-common`, `warpgate-rbi`, `warpgate-protocol-http`), `cranky`, and `fmt-check`; rebuild host `--release` binaries from `feat/rbi-perf-fluidity`, redeploy `/srv/data/projects/warpgate-dev-preview/rbi-minimal/` on `https://10.10.10.33:18892`, and verify instant `t = 0` H.264 activation (including with recording enabled) and `0` GOP freezes under rapid cursor transitions. *(Evidence: `MEA-169`, commit `6586f4b6`, `392/392` nextest + `Cranky.toml` clippy `0` deny, E2E Kata smoke `1280×720` @ `31.9 fps` & `597×938->596×938` @ `32.6 fps`, `v1_total=0`, `sliced_threads=1`)*
- [x] **GATE-2 (Romain)** Hands-on test on `https://10.10.10.33:18892` (`rbi-minimal`) and explicit GO before launching Step 3. *(Evidence: validated & accepted by Romain on `MEA-163` confirmation gate at `2026-12-21T15:13:39Z`)*

---

## Step 3 (`Lot P0-3`) — `WebRbi.svelte` Smoothness, SPS Codec, `deltaMode` Wheel & `?rbi_debug=1` HUD + Minimalist Docker Redeploy

*Target budget: 1 `paperclip-dev` run (< 40 min / < 50 turns). Starts only after `GATE-2`. Branch: `feat/rbi-perf-fluidity` (zero push/merge to `integration/v032` before final human `GO`).*

- [x] **P0-3.1** Update `warpgate-web/src/gateway/WebRbi.svelte`: normalize `onWheel` by `e.deltaMode` (`1 -> ×36`, `2 -> ×viewport`), align `viewportSize()` to even pixels (`& ~1`), parse dynamic `avc1.PPCCLL` codec string from Annex-B SPS NALU (`type === 7`, fallback `'avc1.42E01F'`), and implement 1-slot VSync `pendingVideoFrame` paint coalescing in `tick()` (closing superseded frames immediately). *(Evidence: `MEA-170`, commit `9a3e6347` on `origin/feat/rbi-perf-fluidity`)*
- [x] **P0-3.2** Throttle `CURSOR_OBSERVER_SCRIPT` in `warpgate-rbi/src/cdp.rs` via `requestAnimationFrame` instead of synchronous `scroll`/`mousemove` capture inspection. *(Evidence: `MEA-170`, commit `9a3e6347` on `origin/feat/rbi-perf-fluidity`, isolated world `warpgate_rbi_cursor` unit-tested)*
- [x] **P0-3.3** Add `RbiServerMessage::Pong { ts: u64, h264_active: bool, outbox_queued: u16 }` response to `RbiClientMessage::Ping { ts: Some(ts) }` (`warpgate-rbi/src/{protocol.rs,manager.rs}`) and implement the opt-in `?rbi_debug=1` overlay HUD in `WebRbi.svelte` (`FPS`, `WS RTT ms`, `Decode ms / queue`, `Input→Photon p50/p95 ms`, `Drops`). *(Evidence: `MEA-170`, commit `9a3e6347` on `origin/feat/rbi-perf-fluidity`, unit + integration tests green)*
- [x] **P0-3.4** Commit & push on `origin/feat/rbi-perf-fluidity` (never `integration/v032`), rebuild frontend assets (`npm run build` / `biome ci`), pass `wg-build.sh test-rbi`, `test-http`, `cranky`, and `fmt-check`, rebuild host `--release` `warpgate` binary from `feat/rbi-perf-fluidity`, redeploy `/srv/data/projects/warpgate-dev-preview/rbi-minimal/` on `https://10.10.10.33:18892`, and verify `?rbi_debug=1` HUD metrics (`h264_active = true`, `30 ± 0.5 fps`, `Input→Photon p50 <= 60 ms`). *(Evidence: `MEA-170`, commit `9a3e6347`, `biome ci` + `svelte-check` + `npm run build` `WebRbi-BgReTQ67.js`, `test-rbi` `141/141` + `test-http` `82/82` + `Cranky.toml` `0` deny + `rustfmt`, E2E Kata `4.4.0` smoke `1280×720` @ `32.0 fps` `sps=avc1.42c01f` `pong h264_active=true` `RTT 1.48 ms` `v1_total=0` & `597×938->596×938` @ `31.8 fps` `RTT 0.53 ms` `v1_total=0`)*
- [x] **GATE-3 (Romain)** Hands-on test on `https://10.10.10.33:18892` (with and without `?rbi_debug=1`) -> surfaced critical finding (`2026-12-21T16:16:09Z`: *"en mode debug c'est bcp plus fluide, 60fps c'est cette fluidité que je recjhcer"*): normal cold-boot sessions dropped `MediaCapabilities` during `3.3 s` Kata spawn (`h264_active=false`, `45 Mbps` JPEG) whereas post-boot `?rbi_debug=1` reload activated H.264 (`h264_active=true`), and Romain set **`60 fps`** as the target fluidity bar -> addressed immediately in **Step 3b (`Lot P0-4`)** below.

---

## Step 3b (`Lot P0-4`) — Cold-Boot H.264 Race Fix (`t = 0` Normal Mode) + True `60 fps` WRBI v2 H.264 Pipeline + Minimalist Docker Redeploy

*Target budget: 1 `paperclip-dev` run (< 40 min / < 50 turns). Branch: `feat/rbi-perf-fluidity` (from `9a3e6347`, zero push/merge to `integration/v032` before final human `GO`). Rebuilds host binaries, frontend bundle, AND guest Kata OCI image (`60 fps`).*

- [ ] **P0-4.1** Fix cold-boot `MediaCapabilities` drop race: pre-allocate `(input_tx, input_rx)` inside `RbiSession::new()` (`warpgate-rbi/src/session.rs`, exposing `take_input_rx()` while keeping `bind_input()` test-compatible), consume `session.take_input_rx()` and prioritize `input_rx.recv()` ahead of `screencast_grace_sleep` in `drive_admitted_session` (`warpgate-rbi/src/manager.rs`, with `1500 ms` H.264 startup grace once `client_h264_webcodecs` is negotiated and `gop_shedder.request_keyframe()` on H.264 viewer reconnect), and idempotently re-send `media_capabilities` on `phase === 'connected'` in `WebRbi.svelte`. Add a delayed-launcher (`>= 100 ms` spawn) regression integration test proving `MediaCapabilities` sent at `t = +5 ms` activates WRBI v2 H.264 with `0` `Page.startScreencast` calls.
- [ ] **P0-4.2** Upgrade WRBI v2 H.264 pipeline to **`60 fps`** (`16.67 ms` VSync match): set `DEFAULT_H264_FRAMERATE = 60` and `-maxrate 4000k -bufsize 4000k` with `1.0 s` GOP (`-g 60` at `60 fps`) in `warpgate-rbi-broker/src/guest.rs`; raise `SessionProfile::Standard` & `HighMemory` CPU quota to `300_000` (`3.0` vCPUs) in `warpgate-rbi-broker/src/protocol.rs`, `warpgate-common/src/config/mod.rs` docs, `warpgate-rbi-broker/deploy/kata-configuration.toml`, and `rbi-minimal/rbi/kata-clh.toml` (`default_vcpus = 3`); align 60 fps frame buffers (`DEFAULT_MAX_BUFFERED_FRAMES = 16`, `MAX_CACHED_GOP_FRAMES = 128`, `MAX_CACHED_GOP_BYTES = 4 MiB` in `warpgate-rbi/src/media.rs`, `MAX_DECODE_QUEUE_SIZE = 16` & `paintTimestamps` cap `360` in `WebRbi.svelte`).
- [ ] **P0-4.3** Commit & push on `origin/feat/rbi-perf-fluidity` (never `integration/v032`), pass `npm run lint` + `npm run build`, `wg-build.sh` tests (`warpgate-common`, `warpgate-rbi-broker`, `warpgate-rbi`, `warpgate-protocol-http`), `cranky`, and `fmt-check`; rebuild host `--release` binaries (`warpgate`, `warpgate-rbi-broker`) **AND** immutable guest OCI image (`warpgate-rbi-broker/deploy/Containerfile` imported into `ctr -n warpgate-rbi-min` with updated `@sha256` in `rbi-minimal/.env`), redeploy `rbi-minimal` (`https://10.10.10.33:18892`), and run a **cold-boot E2E smoke test** (connecting WS and sending `media_capabilities` immediately at `t = +20 ms` while Kata VM is still booting!) confirming `h264_active = true`, `v1_total = 0`, and **`~60 fps` (`au_dt_p50_ms <= 18 ms`, SPS Level `4.2` `avc1.42c02a` at `1080p60`)**.
- [ ] **GATE-3b (Romain)** Hands-on test on `https://10.10.10.33:18892` in **normal mode** (without `?rbi_debug=1`, and optionally with `?rbi_debug=1` confirming `@ 60.0 fps`) and explicit GO before launching Step 4 (`Vague P1`).

---

## Step 4 (`Vague P1`) — Dynamic Viewport Resize, HiDPI & Warm-Pool Startup (`rbi-dynamic-viewport-resize` / `MEA-124`)

*Starts only after `GATE-3`. Executed on feature branch (`feat/rbi-perf-fluidity` or `feat/rbi-dynamic-viewport-resize`) with preview deployment on `rbi-minimal` and zero merge to `integration/v032` before Romain's explicit `GO`. Tracked in detail in `openspec/changes/rbi-dynamic-viewport-resize/tasks.md` (`Gate 1.2b-SEC` + `Lots 1.2b-A..C`), extended with `--warm-pool-size 1` and single-navigation `about:blank` Chromium launch.*

- [ ] **P1.1** Complete `openspec/changes/rbi-dynamic-viewport-resize` (`Gate 1.2b-SEC`, `1.2b-A`, `1.2b-B`, `1.2b-C`) + single-navigation `about:blank` startup and `--warm-pool-size 1` on dedicated `feat/*` branch, redeploying `https://10.10.10.33:18892` (`rbi-minimal`) for Romain's real validation.
- [ ] **GATE-4 (Romain)** Hands-on HiDPI & live window-resize validation on `https://10.10.10.33:18892` and explicit GO before deciding/launching Step 5 (`Vague P2`).

---

## Step 5 (`Vague P2` — Conditional Structural Stream) — In-Guest `XDamage` + `XShmGetImage` + `libx264` 60 fps

*Starts only if Romain requests further structural fluidification beyond P0+P1 (`~42–58 ms @ 30 fps` → `~22–34 ms @ 60 fps` with `< 15 ms` on-demand IDR); requires its own dedicated OpenSpec change and dedicated `feat/*` branch prior to Dev.*

- [ ] **P2.1** Author & validate dedicated OpenSpec change `rbi-xdamage-inproc-h264` (`xcb-shm` + `XDamage` event-driven capture + FFI `libx264` + `ForceKeyframe` RPC), execute Dev lots on dedicated `feat/*` branch, and deploy on `rbi-minimal` (`https://10.10.10.33:18892`) for final human validation.

---

## Final Convergence — Post-Validation Fast-Forward onto `integration/v032`

*Executed ONLY after Romain's explicit human `GO` on the validated `feat/*` head.*

- [ ] **CONV-1** Fast-forward / merge the human-validated `feat/rbi-perf-fluidity` head onto `origin/integration/v032` (`0` OpenSpec files in code tree, all CI/lint/test gates green).
