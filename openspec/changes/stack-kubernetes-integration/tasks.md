# Tasks: stack integration and Kubernetes feasibility

Checked means executed with retained evidence, not merely designed.

## Contract and security
- [ ] Reconcile initial RBI/AuthZEN independence wording and old portal HTTP 500 description with versioned integrated behavior; preserve all dirty worktrees.
- [ ] Pin exact branches and inspect end-to-end API payloads/statuses, session affinity, target capabilities and all browser/native entrypoints, including cross-node ownership.
- [ ] Reproduce delayed admin-approval mutation end-to-end on isolated fixtures: revoke local role in local/hybrid, delete target, change URL/origins, allow/deny PDP, approve, assert no stale sandbox/backend access. Include external-mode and no-wait controls; retain logs and exact revisions.
- [ ] If reproduced, implement and independently review a fix in an isolated worktree; test current identity, target/options, local grant and PDP after wait, cleanup, errors and residual race. Do not mark the security issue fixed from a helper test.
- [ ] Review redirect/cookie, CSRF, trusted proxy, domain/path collisions, WebSocket and logout with the actual same-origin proxy and portal.
- [ ] Map claims freshness, new-opening policy revocation and already-running session revocation separately, including PDP replica/cache consistency.

## Topology, isolation and measurement
- [ ] Compare broker-in-pod, pod-per-session RuntimeClass, external workers and non-Kubernetes HA; assess separating egress/media from gateway including identity, privileges and costs, without assuming any is implemented.
- [ ] Test guest direct TCP/UDP/DNS/WebRTC egress bypass; verify private-egress restrictions against node, metadata, cluster and management addresses while retaining legitimate destinations. Test warm-pool single-use/state isolation.
- [ ] Test cluster-wide per-user and total limits, peer ownership/reauthorization, lifecycle drain and cleanup; measure browser-observed first frame and input-to-photon separately from server enqueue telemetry, drops, fallbacks and control-plane interference.
- [ ] Investigate whether registering a target session and emitting its started event before post-approval callback denial leads to stale rows, misleading audits or approval reuse; test cleanup before classifying impact.
- [ ] Enumerate and threat-model all network and host boundaries, credentials, DNS, cert rotation and broker leases for external workers and Kubernetes-managed KVM workers; choose CNI explicitly.
- [ ] Test NetworkPolicy and host firewall behavior for pod, node, hostNetwork, external worker and guest paths; negative tests must observe blocked destinations, not merely installed policy objects.
- [ ] Verify affinity/session ownership, node loss, reconnect, failure cleanup, split brain and orphan leases in a multi-node fixture.
- [ ] Compare current Cloud Hypervisor, Kata and Firecracker direct where feasible, and a single-node control; document unsupported combinations rather than assuming feasibility.
- [ ] **Future investigation — Kata Containers + Firecracker on Kubernetes:** evaluate Firecracker as a Kata VMM alongside the current Kata/Cloud Hypervisor setup, including a pod-per-session `RuntimeClass` on dedicated KVM-capable nodes and its fit for RBI and potentially PAM sessions. Compare this with broker-in-pod and external-worker designs; preserve browser sandboxing and the existing session and egress security boundaries. Verify the supported Kata/Firecracker features and versions, `/dev/kvm` availability and nested virtualization for each actual provider/instance type, node isolation and operational complexity. Benchmark cold/warm startup, density, compatibility and user-observed streaming latency against Cloud Hypervisor and, if useful, gVisor. This is a candidate to investigate, not an adopted architecture or a claim of tested compatibility, universal cloud support, 100% Linux compatibility, or a particular startup time.
- [ ] Define workloads and SLOs; record environment, digests and raw repetitions for cold/warm first frame, p50/p95/p99 latency, CPU, RSS, capacity, churn and network loss.
- [ ] Measure actual gateway/PDP connection reuse, protocol, RTT, OpenFGA replica/cache revocation lag and Postgres connection pressure before choosing caching or topology.
- [ ] Test PDP denial/outage, session expiration, egress denial, SSRF, compromised worker and partition recovery in isolated fixtures.
- [ ] Obtain independent strong or human security review of authentication, isolation and production topology; Neon-only reviews are insufficient.
- [ ] Make explicit go/no-go decision only after thresholds, evidence and residual risks are reviewed; no production deployment authorized by this change.

## Review
- [ ] Complete a compliant fresh sandboxed Neon architecture challenge with proven command restrictions; address and independently verify material objections. An advisory challenge ran 2026-12-15 on a disposable snapshot: write and out-of-scope read probes were denied, but `git status --branch` remained allowed despite an exact anchored `git status --short` rule. Static objections and selected source checks are recorded in design.md; no E2E or independent critical-security review was performed.
- [x] Run OpenSpec strict validation across all RBI changes: `npx -y @fission-ai/openspec validate --all --strict` returned 4 passed, 0 failed on 2026-12-15.
