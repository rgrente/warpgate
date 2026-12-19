# Warpgate Fork Roadmap (`rgrente/warpgate`)

Decoupled Post-PR & Multi-Wave Roadmap for Romain Grente's Warpgate `v0.32.0+` convergence lineage (`integration/v032`, baseline `0637c94d`), extracted from `remote-browser-access/tasks.md` (`MEA-95` / Arbitrage A1) so delivered capabilities can be promoted cleanly to `openspec/specs/`.

---

## 1. RBI Vague 3 — Scale & Fluidity (Priority 1 — Delivered & Archived)

All Vague 3 deliverables are converged on `origin/integration/v032` (`0637c94d`) and archived in `openspec/changes/archive/`:
- [x] **3a.1 Residual security hardening (`LOW-1..3`, `INFO-1`)** — x32 ABI seccomp rejection, strict chunked framing, `VMADDR_CID_HOST` guest check (`2026-12-19-remote-browser-access`).
- [x] **3a.2 Cold-start instrumentation & fast target poll backoff** (`2026-12-19-remote-browser-access`).
- [x] **Chromium ECH compatibility (`fix/rbi-ech-compat`)** — `EncryptedClientHelloEnabled: false` managed policy while keeping `tls_sni.rs` strictly fail-closed on `0xfe0d` (`MEA-37` / `MEA-41` / `MEA-42`, `2026-12-19-remote-browser-access`).
- [x] **3a.3 Guest supply-chain CI/CD & `--release` 1080p baseline** — pinned Debian 13 (`trixie`) digests, SBOM/Trivy (`0` fixable CVEs), 23.97 fps / 2,256 kbps H.264 1080p Kata 4.4.0 baseline (`MEA-40`, `2026-12-19-remote-browser-access`).
- [x] **3b Remote RBI Broker (`QUIC+mTLS` multiplexed tunnel-back)** — canonical spec [`openspec/specs/remote-rbi-broker/spec.md`](openspec/specs/remote-rbi-broker/spec.md) (`2026-12-18-remote-rbi-broker`).
- [x] **3c Media WRBI v2 (H.264 WebCodecs + GOP-aware backpressure)** — canonical spec [`openspec/specs/rbi-wrbi-v2/spec.md`](openspec/specs/rbi-wrbi-v2/spec.md) (`2026-12-18-rbi-wrbi-v2`).
- [x] **3d Cloud Hypervisor density hardening (`shared_fs = "none"`)** (`2026-12-19-remote-browser-access`).

---

## 2. RBI Vague 2 — PAM Differentiation (Priority 2 — Delivered & Archived)

All Vague 2 PAM deliverables (`2.1`, `2.2`, `2.3`) are converged on `origin/integration/v032` (`0637c94d`), redeployed and smoke-verified on the live MVP stack (`MEA-112`), and promoted to canonical specs in `openspec/specs/`:
- [x] **2.1 Host-side egress credential & mTLS injection (`rbi-egress-auth`)** — target-origin-scoped `Basic`, `Bearer`, custom HTTP headers, and upstream mTLS inside Warpgate's host `EgressProxy` with zero secret exposure to guest/client (`MEA-43` / `MEA-74` / `MEA-75` QA `PASS` / `MEA-92` converged @ `b6e07328`). Promoted to canonical spec [`openspec/specs/rbi-egress-auth/spec.md`](openspec/specs/rbi-egress-auth/spec.md) (`2026-12-19-rbi-egress-auth`).
- [x] **2.2 RBI Session Recording (`rbi-session-recording`)** — native `RecordingKind::RemoteBrowser` (`m00116`, `data.ndjson` + `index.ndjson`) tapping WRBI v2 H.264 elementary stream pre-outbox (with WRBI v1 JPEG fallback), secret-free Navigation/Policy timeline, and Admin UI player/live-watch (`MEA-96` @ `5c845509` / `MEA-97` QA `PASS` / converged on `origin/integration/v032` @ `0637c94d`). Promoted to canonical spec [`openspec/specs/rbi-session-recording/spec.md`](openspec/specs/rbi-session-recording/spec.md) (`2026-12-19-rbi-session-recording`, `MEA-113`).
- [x] **2.3 Controlled File Transfer Staging Sas (`rbi-file-transfer-sas`)** — Warpgate-resident streaming staging area (`vsock:3131` / QUIC `0x05`, guest OCI `sha256:c42fe5d9...`) with hard size/quota caps, magic-byte MIME allowlisting, SHA-256 audit + recording `PolicyEvent`, hardened download headers, and optional fail-closed RFC 3507 ICAP scanning (`MEA-99` @ `0637c94d` / `MEA-100` QA `PASS` / `MEA-112` converged @ `0637c94d` & MVP redeployed). Promoted to canonical spec [`openspec/specs/rbi-file-transfer-sas/spec.md`](openspec/specs/rbi-file-transfer-sas/spec.md) (`2026-12-19-rbi-file-transfer-sas`, `MEA-113`).

---

## 3. RBI Vague 1 — Fine-Grained AuthZEN & UX Polish (Priority 3 — Next Candidate Stream)

With Vague 2 PAM complete, next candidate workstreams are either specifying Vague 1 (`1.1` / `1.2`) in dedicated OpenSpec changes under `openspec/changes/` or executing the empirical topology/HA measurements in `stack-kubernetes-integration` (Section 4):
- [ ] **1.1 Fine-grained RBI × AuthZEN actions & obligations** — extend `warpgate-core::authorization::TargetAuthorizer` / RBI session policy to evaluate fine-grained capabilities or PDP obligations (`copy`, `paste`, `upload`, `download`, `allow_private_egress`) beyond coarse `connect` admission.
- [ ] **1.2 Controlled `Ctrl+C` copy, multi-tab/popup UX & operational polish** — controlled guest-to-client clipboard copy, multi-tab/popup selector in `WebRbi.svelte`, Prometheus `/metrics` endpoint/counters, and residual `INFO-4` items (`host_management_ips` refresh / `spawn_blocking` cgroup cleanup).

---

## 4. Infrastructure & Kubernetes/HA Feasibility (Next Candidate Stream alongside Vague 1)

- [ ] **Stack & Kubernetes / Multi-Node HA Empirical Study (`stack-kubernetes-integration`)** — contract & security prerequisites (`L6`–`L11`, `MEA-38`, `MEA-39`) are complete and converged on `integration/v032` (`0637c94d`); 14 empirical topology, CNI/NetworkPolicy, VMM comparison (Kata QEMU / Cloud Hypervisor / Firecracker), and PDP latency/consistency tasks remain tracked in [`openspec/changes/stack-kubernetes-integration/`](openspec/changes/stack-kubernetes-integration/).

---

## 5. Passive Upstream Watch (`warp-tech/warpgate`)

- Passive monitoring of upstream issue `warp-tech/warpgate#3022` and frozen Draft PR `#3090` (`bbe91c9b`) is isolated in [`UPSTREAM_AUTHZEN_TRACKING.md`](UPSTREAM_AUTHZEN_TRACKING.md).
