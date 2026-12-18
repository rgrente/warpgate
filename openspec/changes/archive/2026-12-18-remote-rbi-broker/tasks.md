# Tasks: Remote RBI Broker (Vague 3b)

- [x] **1. Transport & Wire Framing (`warpgate-rbi-broker`, `warpgate-rbi`)**:
  - Define `BrokerTransport` trait / enum (`LocalUds`, `RemoteQuicMtls`) and stream-kind framing (`0x01` Control/Heartbeat, `0x02` CDP Pipe, `0x03` Egress Tunnel-Back, `0x04` Media Tunnel-Back).
  - Add `HeartbeatLease` and worker capacity (`active_sessions`, `max_sessions`, `warm_ready`) to `protocol.rs`.
- [x] **2. Remote Broker Listener & Demuxer (`warpgate-rbi-broker`)**:
  - Implement `quinn` QUIC+mTLS server listener with strict `WebPkiClientVerifier` client cert verification and per-CID egress concurrency limits (`128`).
  - Bridge `0x02` CDP stream to guest `vsock:3127` (bounded 20s retry + cancellation `select!`), `0x03` guest `vsock:3129` connections back to Warpgate over QUIC streams (with `SO_PEERCRED` on fallback UDS and `quinn::Connection` propagation on reconnect), and `0x04` guest `vsock:3130` media back to Warpgate.
  - Enforce `heartbeat_ttl` (90s) in `reap_orphans()`.
- [x] **3. Warpgate Client, Egress Tunnel Acceptor & `BrokerPool` (`warpgate-rbi`)**:
  - Implement `RemoteQuicBrokerClient` + `30s` heartbeat task (`Drop` cleanup on `ActiveQuicConnection`), fail-closed `broker_transports` init, single-shot `0x04` `MediaTunnel` (`map.remove`), and route incoming `0x03` streams directly to `EgressProxy::handle_stream`.
  - Add worker management IPs to `host_management_ips` SSRF filter and implement least-loaded `BrokerPool` selection.
- [x] **4. Integration Tests & Independent Security Review**:
  - Tested mTLS auth rejection, multi-stream `0x01`/`0x02`/`0x03`/`0x04` over single QUIC connection, QUIC reconnect egress continuity, `0x02` double-claim/Destroying rejection, and 90s heartbeat expiry reaping (**96 passed, 0 failed**).
  - `gemini-4-neon` independent read-only security review: **APPROVED** (0 CRITICAL/HIGH/MEDIUM).
