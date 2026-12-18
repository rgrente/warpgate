# Design: Remote RBI Broker

## Trust Boundaries & Key Invariants

1. **EgressProxy stays in Warpgate (never on KVM workers):**
   - `EgressProxy::handle_stream<S: AsyncRead + AsyncWrite>` (`warpgate-rbi/src/proxy.rs`) is already stream-generic.
   - Remote workers NEVER run DNS resolution, IP allowlist/SSRF filtering, target TLS CA/SNI termination, or (in Vague 2) PAM target credentials/mTLS client keys.
   - `host_management_ips` includes both Warpgate's local interfaces and the configured worker mTLS/management IPs to prevent SSRF toward the control plane.

2. **Three Planes Over One Multiplexed mTLS Connection:**
   - Transport: **QUIC + mTLS** (`quinn` + `rustls`, mutual Ed25519/ECDSA X.509 pinning) preferred so independent egress streams cannot cause TCP head-of-line blocking on the CDP control pipe.
   - Stream types (tagged by 1-byte stream-kind header on open):
     - `0x01` **Control & Heartbeat**: length-prefixed JSON (`SpawnSession`, `DestroySession`, `ListSessions`, `HeartbeatLease`) with `#[serde(deny_unknown_fields)]`.
     - `0x02` **Guest Handshake & CDP Pipe**: bidirectional stream opened by Warpgate (or broker-bridged) carrying `session_id` + single-shot `GuestSessionConfig` + `NulDelimitedCdpTransport`.
     - `0x03` **Egress Tunnel-Back**: opened by the remote broker per accepted `vsock:3129` connection from the guest, carrying `session_id` header, routed directly into `EgressProxy::handle_stream` on Warpgate (preserving per-CID 128-permit quota on the broker and per-session quota on Warpgate).

3. **Short Lease Heartbeats & Partition Safety:**
   - Remote leases carry a `heartbeat_ttl` (default `90s`), renewed every `30s` by Warpgate over `0x01`.
   - If heartbeats lapse beyond `heartbeat_ttl`, `reap_orphans()` transitions the lease to `SessionState::Destroying` and tears down the microVM, cgroup, and vsock routes.
   - `max_lease_ttl` (4h) remains as a hard upper bound.

4. **Multi-Worker Scheduling (`BrokerPool`):**
   - Warpgate accepts a list of broker endpoints (local UDS and/or `quic://worker:port` with CA/client cert/key).
   - `ListSessions` / heartbeat responses report `(active_sessions, max_sessions, warm_ready)` so Warpgate picks the least-loaded healthy worker with warm headroom.
