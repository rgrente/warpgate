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
- [ ] **1.1 Fine-grained RBI × AuthZEN actions & obligations (`rbi-authzen-fine-grained-obligations`, `MEA-160`)** — extend `warpgate-core::authorization::TargetAuthorizer` / RBI session policy to evaluate fail-closed fine-grained capabilities or PDP obligations (`copy`, `paste`, `upload`, `download`, `allow_private_egress`) via AuthZEN 1.0 multi-action batch (`source: actions`) or response context (`source: evaluation_context`) instead of static target booleans while preserving non-bypassable target safety ceilings (`MEA-38` revalidation, SAS MIME/ICAP, `allowed_origins`, `FORBIDDEN_NETS`, `host_management_ips`; pending `paperclip-sec` gate before Lots `1.1-A`..`1.1-C`). Tracked in [`openspec/changes/rbi-authzen-fine-grained-obligations/`](openspec/changes/rbi-authzen-fine-grained-obligations/).
- [ ] **1.2.1 Controlled guest-to-client clipboard copy (`rbi-clipboard-control`, OpenSpec required)** — controlled guest-to-client `Ctrl+C` clipboard egress channel with explicit target/session policy gating, payload bounds, and secret-free security/recording audit events (composable with `1.1` AuthZEN `copy` obligations).
- [ ] **1.2.2 Multi-tab & popup UX (`rbi-multitab-popup-ux`, OpenSpec required)** — multi-tab and `window.open` popup selector in `WebRbi.svelte` synchronized with guest Chromium CDP target lifecycle (`Target.setAutoAttach`, active tab switching, and origin-bounded navigation state).
- [ ] **1.2.3 Operational observability & runtime hygiene (`rbi-observability-and-hygiene`, OpenSpec required)** — Prometheus `/metrics` endpoint and RBI session/broker/media counters plus residual `INFO-4` runtime hygiene items (`host_management_ips` refresh and `spawn_blocking` cgroup teardown cleanup).
- [ ] **1.2b Dynamic RBI viewport & resolution adaptation on window resize (`rbi-dynamic-viewport-resize`, `MEA-124` / `MEA-160`)** — propagate debounced browser `Resize` + `devicePixelRatio` events from `WebRbi.svelte` to `warpgate-rbi` (`500ms` anti-DoS coalescer + even-pixel `yuv420p` alignment) and `warpgate-rbi-guest` (`Xvfb` max-screen/`RANDR` + CDP `Browser.setWindowBounds` + live WRBI v2 `ffmpeg` H.264 encoder reconfiguration over persistent `vsock:3130` with fail-safe rollback) while enforcing Kata `SessionProfile` CPU, memory, and resolution caps (`1280×720` `Compact`, `1920×1080` `Standard`, `2560×1440` `HighMemory`; Lots `1.2b-A`..`1.2b-C`). Tracked in [`openspec/changes/rbi-dynamic-viewport-resize/`](openspec/changes/rbi-dynamic-viewport-resize/).
- [ ] **HTTP Reverse Proxy session hygiene & explicit disconnect UX (`MEA-128`, split into Volet A / Volet B)**:
  - **Volet A — MVP script logout hygiene & native `cookie_max_age`/`session_max_age` tuning (`MEA-143`, OpenSpec NOT required)**: invoke `POST /@warpgate/api/auth/logout` at the end of `mvp/scripts/smoke-test.py` and `mvp/scripts/seed-mvp.py` so automated runs do not accumulate idle `open` HTTP sessions.
  - **Volet B — Explicit user disconnect / session revocation UX on HTTP Reverse Proxy targets (OpenSpec required)**: design and specify a dedicated user-facing disconnect action or per-target HTTP session termination flow in Warpgate preserving same-origin/cookie security, CSRF protections, and proxied web-application compatibility.

---

## 5. Infrastructure & Kubernetes/HA Empirical Campaigns (Decoupled from `stack-kubernetes-integration`)

Cross-project contract & security prerequisites (`L6`–`L11`, delayed-approval revalidation `MEA-38`, same-origin/logout hardening `MEA-39`) are complete on `integration/v032`, promoted to canonical spec [`openspec/specs/stack-integration/spec.md`](openspec/specs/stack-integration/spec.md), and archived in [`openspec/changes/archive/2026-12-20-stack-kubernetes-integration/`](openspec/changes/archive/2026-12-20-stack-kubernetes-integration/) (`MEA-158` / `[ARC-2]`; anachronistic `REV-01` deleted per `[DEL-1]`). The 13 remaining empirical topology, CNI, VMM/Firecracker, and HA/PDP measurement campaigns (consolidated into 12 non-redundant items below by merging `K8S-07`/`K8S-08`) gate any future multi-node or Kubernetes production deployment:

### 5.1 Topology, Network Boundaries & Egress Isolation
- [ ] **`K8S-01` Worker & egress topology comparison** — compare `broker-in-pod`, `pod-per-session RuntimeClass`, external systemd-managed KVM workers, and non-Kubernetes multi-gateway HA; assess separating the egress/media tier from the gateway (identity, privileges, and operational costs) without assuming any candidate is already implemented.
- [ ] **`K8S-02` Guest egress-bypass & warm-pool isolation tests** — test guest direct TCP/UDP/DNS/WebRTC egress bypass attempts; verify private-egress restrictions against node, cloud metadata, cluster, and management addresses while retaining legitimate allowlisted destinations; verify warm-pool single-use state isolation.
- [ ] **`K8S-04` Network/host boundary threat model & CNI selection** — enumerate and threat-model all network and host boundaries, credentials, DNS paths, certificate rotation, and broker leases across external workers and Kubernetes-managed KVM workers; select the target CNI explicitly.
- [ ] **`K8S-05` Empirical `NetworkPolicy` & host-firewall negative testing** — test `NetworkPolicy` and host firewall enforcement across pod, node, `hostNetwork`, external worker, and guest traffic paths; negative tests must observe blocked traffic at the destination/network boundary rather than merely asserting installed policy objects.

### 5.2 Multi-Node HA, Quotas & PDP/Database Benchmarks
- [ ] **`K8S-03` Cluster-wide quotas, ownership & client-observed latency telemetry** — test cluster-wide per-user and global session limits (currently node-local in `ClientManager` and `GET /api/web-rbi/sessions`), peer ownership/reauthorization, lifecycle drain, and cleanup; measure browser-observed first usable frame and input-to-photon latency separately from server enqueue telemetry (`first_frame_ms`), frame drops, fallbacks, and control-plane interference.
- [ ] **`K8S-06` Multi-node failure, affinity & split-brain resilience** — verify session affinity/ownership, node loss, reconnect behavior, failure cleanup, split-brain handling, and orphan lease reaping on a multi-node fixture.
- [ ] **`K8S-09` Workload & SLO benchmark protocol** — define representative workloads and SLO thresholds; record hardware/environment, commit/image digests, and raw repetitions for cold/warm first frame, p50/p95/p99 latency, CPU, RSS, capacity, session churn, and network packet loss.
- [ ] **`K8S-10` Gateway ↔ AuthZEN PDP & PostgreSQL pressure measurements** — measure actual gateway↔PDP connection reuse, HTTP protocol behavior, RTT, OpenFGA replica/cache revocation lag (`MINIMIZE_LATENCY` vs `HIGHER_CONSISTENCY`), and PostgreSQL connection pool pressure before selecting caching or multi-replica topology.
- [ ] **`K8S-11` Security & fault-injection chaos suite** — test PDP denial/outage, session/claims expiration, egress denial, SSRF, compromised worker containment, and network partition recovery on isolated fixtures.

### 5.3 VMM & Runtime Evaluation (Cloud Hypervisor / QEMU / Firecracker)
- [ ] **`K8S-07/08` Consolidated VMM & Kata/Firecracker Kubernetes evaluation** — compare current Kata + Cloud Hypervisor, Kata + QEMU, Kata + Firecracker (including `pod-per-session RuntimeClass` on dedicated KVM-capable nodes vs `broker-in-pod` and external workers for RBI and potential PAM sessions), and direct Firecracker (plus gVisor where informative) against a single-node control while preserving browser sandboxing and session/egress security boundaries; verify supported Kata/Firecracker versions/features, `/dev/kvm` and nested-virtualization availability per provider/instance type, and document unsupported combinations; benchmark cold/warm startup, density, compatibility, and user-observed streaming latency without assuming feasibility.

### 5.4 Independent Security Review & Deployment Gate
- [ ] **`K8S-12` Independent security review of production topology** — obtain an independent strong or human security review covering authentication, sandbox/network isolation, and the selected production topology.
- [ ] **`K8S-13` Evidence-based Go/No-Go deployment decision** — record an explicit Go/No-Go decision only after agreed SLO/security thresholds, reproducible empirical evidence, and residual risks are reviewed (no production Kubernetes/HA deployment is authorized prior to this gate).

---

## 6. Passive Upstream Watch (`warp-tech/warpgate`)

- Passive monitoring of upstream issue `warp-tech/warpgate#3022` and frozen Draft PR `#3090` (`bbe91c9b`) — along with Lot F linear PR slicing prerequisites — is isolated in [`UPSTREAM_AUTHZEN_TRACKING.md`](UPSTREAM_AUTHZEN_TRACKING.md).
