# Warpgate Fork Roadmap (`rgrente/warpgate`)

Decoupled Post-PR & Multi-Wave Roadmap for Romain Grente's Warpgate `v0.32.0+` convergence lineage (`integration/v032`, baseline `ff339af4` → `f766ce75` post-Lot A `MEA-143`), extracted from `remote-browser-access/tasks.md` (`MEA-95` / Arbitrage A1) so delivered capabilities can be promoted cleanly to `openspec/specs/`.

---

## 1. RBI Vague 3 — Scale & Fluidity (Priority 1 — Delivered & Archived)

All Vague 3 deliverables are converged on `origin/integration/v032` and archived in `openspec/changes/archive/`:
- [x] **3a.1 Residual security hardening (`LOW-1..3`, `INFO-1`)** — x32 ABI seccomp rejection, strict chunked framing, `VMADDR_CID_HOST` guest check (`2026-12-19-remote-browser-access`).
- [x] **3a.2 Cold-start instrumentation & fast target poll backoff** (`2026-12-19-remote-browser-access`).
- [x] **Chromium ECH compatibility (`fix/rbi-ech-compat`)** — `EncryptedClientHelloEnabled: false` managed policy while keeping `tls_sni.rs` strictly fail-closed on `0xfe0d` (`MEA-37` / `MEA-41` / `MEA-42`, `2026-12-19-remote-browser-access`).
- [x] **3a.3 Guest supply-chain CI/CD & `--release` 1080p baseline** — pinned Debian 13 (`trixie`) digests, SBOM/Trivy (`0` fixable CVEs), 23.97 fps / 2,256 kbps H.264 1080p Kata 4.4.0 baseline (`MEA-40`, `2026-12-19-remote-browser-access`).
- [x] **3b Remote RBI Broker (`QUIC+mTLS` multiplexed tunnel-back)** — canonical spec [`openspec/specs/remote-rbi-broker/spec.md`](openspec/specs/remote-rbi-broker/spec.md) (`2026-12-18-remote-rbi-broker`).
- [x] **3c Media WRBI v2 (H.264 WebCodecs + GOP-aware backpressure)** — canonical spec [`openspec/specs/rbi-wrbi-v2/spec.md`](openspec/specs/rbi-wrbi-v2/spec.md) (`2026-12-18-rbi-wrbi-v2`).
- [x] **3d Cloud Hypervisor density hardening (`shared_fs = "none"`)** (`2026-12-19-remote-browser-access`).

---

## 2. RBI Vague 2 — PAM Differentiation (Priority 2 — Delivered & Archived)

All Vague 2 PAM deliverables (`2.1`, `2.2`, `2.3`) plus post-MVP micro-fixes (`MEA-127` / `MEA-137` @ `ff339af4`, `MEA-139` @ `f766ce75`) are converged on `origin/integration/v032`, verified on the live MVP stack, and promoted to canonical specs in `openspec/specs/`:
- [x] **2.1 Host-side egress credential & mTLS injection (`rbi-egress-auth`)** — target-origin-scoped `Basic`, `Bearer`, custom HTTP headers, and upstream mTLS inside Warpgate's host `EgressProxy` with zero secret exposure to guest/client (`MEA-43` / `MEA-74` / `MEA-75` QA `PASS` / `MEA-92` converged @ `b6e07328`). Promoted to canonical spec [`openspec/specs/rbi-egress-auth/spec.md`](openspec/specs/rbi-egress-auth/spec.md) (`2026-12-19-rbi-egress-auth`).
- [x] **2.2 RBI Session Recording (`rbi-session-recording`)** — native `RecordingKind::RemoteBrowser` (`m00116`, `data.ndjson` + `index.ndjson`) tapping WRBI v2 H.264 elementary stream pre-outbox (with WRBI v1 JPEG fallback), secret-free Navigation/Policy timeline, and Admin UI player/live-watch (`MEA-96` @ `5c845509` / `MEA-97` QA `PASS`). Promoted to canonical spec [`openspec/specs/rbi-session-recording/spec.md`](openspec/specs/rbi-session-recording/spec.md) (`2026-12-19-rbi-session-recording`, `MEA-113`).
- [x] **2.3 Controlled File Transfer Staging Sas (`rbi-file-transfer-sas`)** — Warpgate-resident streaming staging area (`vsock:3131` / QUIC `0x05`, guest OCI `sha256:c42fe5d9...`) with hard size/quota caps, magic-byte MIME allowlisting, SHA-256 audit + recording `PolicyEvent`, hardened download headers, optional fail-closed RFC 3507 ICAP scanning, `TransferCapabilities` toolbar indicator (`MEA-127` @ `ff339af4`), and container `creat(2)` seccomp + canceled-download notification (`MEA-139` @ `f766ce75`). Promoted to canonical spec [`openspec/specs/rbi-file-transfer-sas/spec.md`](openspec/specs/rbi-file-transfer-sas/spec.md) (`2026-12-19-rbi-file-transfer-sas`, updated in `MEA-144`).

---

## 3. Upstream Standards & CI Compliance (`MEA-140` Remediation Stream — Active Priority)

Following the full architecture & QA audit (`MEA-141` / `MEA-142`), `integration/v032` is being aligned with 100% of `warp-tech/warpgate` CI gates and maintainer standards before any new functional wave:
- [ ] **Lots A & B — Git/MVP convergence, CI quick-fixes & Admin RBAC (`MEA-143`, OpenSpec not required)** — fast-forward `MEA-139` (`f766ce75`) + MVP binary rebuild, MVP script `POST /@warpgate/api/auth/logout` hygiene (`MEA-128` Volet A), `warpgate-portal` dead-branch cleanup, `biome ci` / `warpgate-gitops` fixture / `fmt-toml` / `justfile` / stale `pytest` fixes, and `AdminPermission` enforcement on `GET /@warpgate/admin/api/rbi/icap-profiles`.
- [ ] **Lot C — 100% `warpgate.yaml` RBI Configuration & Zero Env Vars (`rbi-yaml-config-and-portability`, `MEA-144`)** — extend `RbiServerConfig` (`warpgate-common/src/config/mod.rs` + `config-schema.json`) with fail-fast startup validation (including `N-02` on `icap_scanners`), remove `RbiManagerConfig::from_env()`, `RbiClientManager::from_env()`, all `WARPGATE_RBI_*` env constants in `warpgate-rbi`, and `WARPGATE_RBI_EGRESS_DIR` in `warpgate-rbi-broker` (replaced by explicit `--egress-dir` CLI option), and migrate the MVP stack (`init-openfga.py` / `warpgate.yaml` / `compose.yaml`). Tracked in [`openspec/changes/rbi-yaml-config-and-portability/`](openspec/changes/rbi-yaml-config-and-portability/).
- [ ] **Lot E — Multi-OS Portability for Windows & macOS (`rbi-yaml-config-and-portability`, `MEA-144`)** — isolate Unix/Linux primitives (`#[cfg(unix)]` / `#[cfg(target_os = "linux")]`) across `warpgate-protocol-http`, `warpgate-rbi`, and `warpgate-rbi-broker`, provide a clean fail-closed non-Linux runtime stub preserving identical HTTP/OpenAPI schemas, move `nix` under `[target.'cfg(unix)'.dev-dependencies]` in `warpgate-protocol-http/Cargo.toml`, and pass `cargo check`/`build --all-features` on Windows/macOS targets plus `cargo deny check`. Tracked in [`openspec/changes/rbi-yaml-config-and-portability/`](openspec/changes/rbi-yaml-config-and-portability/).
- [ ] **Lot D — `Cranky.toml` Rust Safety & Lint Compliance (OpenSpec not required)** — eliminate all `clippy::indexing_slicing`, `clippy::unwrap_used` in examples, and avoidable `unsafe` blocks (`nix::unistd::Uid::effective()`, `nix::ifaddrs::getifaddrs`), add localized `#[allow(unsafe_code)]` + `// SAFETY:` comments on remaining kernel `AF_VSOCK`/seccomp FFI in `warpgate-rbi-broker`, and enforce `cargo cranky --workspace --all-features`, `rustfmt`, and `biome ci` in `wg-build.sh`.

---

## 4. RBI Vague 1 & HTTP RP UX Backlog (Priority 4 — Next Functional Streams after Lots A–E)

Each functional evolution below modifying Warpgate runtime behavior, protocols, or security boundaries requires a dedicated out-of-repo OpenSpec change in `openspec/changes/` validated with `--strict` prior to implementation:
- [ ] **1.1 Fine-grained RBI × AuthZEN actions & obligations (OpenSpec required)** — extend `warpgate-core::authorization::TargetAuthorizer` / RBI session policy to evaluate fine-grained capabilities or PDP obligations (`copy`, `paste`, `upload`, `download`, `allow_private_egress`) beyond coarse `connect` admission.
- [ ] **1.2 Controlled `Ctrl+C` copy, multi-tab/popup UX & operational polish (OpenSpec required)** — controlled guest-to-client clipboard copy, multi-tab/popup selector in `WebRbi.svelte`, Prometheus `/metrics` endpoint/counters, and residual `INFO-4` items (`host_management_ips` refresh / `spawn_blocking` cgroup cleanup).
- [ ] **1.2b Dynamic RBI viewport & resolution adaptation on window resize (`MEA-124`, OpenSpec required)** — propagate debounced browser `Resize` + `devicePixelRatio` events from `WebRbi.svelte` to `warpgate-rbi` and `warpgate-rbi-guest` (`Xvfb`/RANDR resize + CDP browser viewport + live WRBI v2 `ffmpeg` H.264 encoder reconfiguration) while enforcing Kata microVM CPU, memory, and bandwidth caps to prevent pixelation without resource exhaustion.
- [ ] **HTTP Reverse Proxy session hygiene & explicit disconnect UX (`MEA-128`, split into Volet A / Volet B)**:
  - **Volet A — MVP script logout hygiene & native `cookie_max_age`/`session_max_age` tuning (`MEA-143`, OpenSpec NOT required)**: invoke `POST /@warpgate/api/auth/logout` at the end of `mvp/scripts/smoke-test.py` and `mvp/scripts/seed-mvp.py` so automated runs do not accumulate idle `open` HTTP sessions.
  - **Volet B — Explicit user disconnect / session revocation UX on HTTP Reverse Proxy targets (OpenSpec required)**: design and specify a dedicated user-facing disconnect action or per-target HTTP session termination flow in Warpgate preserving same-origin/cookie security, CSRF protections, and proxied web-application compatibility.

---

## 5. Infrastructure & Kubernetes/HA Feasibility (Parallel Empirical Stream)

- [ ] **Stack & Kubernetes / Multi-Node HA Empirical Study (`stack-kubernetes-integration`)** — contract & security prerequisites (`L6`–`L11`, `MEA-38`, `MEA-39`) are complete and converged on `integration/v032`; 14 empirical topology, CNI/NetworkPolicy, VMM comparison (Kata QEMU / Cloud Hypervisor / Firecracker), and PDP latency/consistency tasks remain tracked in [`openspec/changes/stack-kubernetes-integration/`](openspec/changes/stack-kubernetes-integration/).

---

## 6. Passive Upstream Watch (`warp-tech/warpgate`)

- Passive monitoring of upstream issue `warp-tech/warpgate#3022` and frozen Draft PR `#3090` (`bbe91c9b`) — along with Lot F linear PR slicing prerequisites — is isolated in [`UPSTREAM_AUTHZEN_TRACKING.md`](UPSTREAM_AUTHZEN_TRACKING.md).
