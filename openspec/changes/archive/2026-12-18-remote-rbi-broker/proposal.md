# Proposal: Remote RBI Broker (mTLS Multiplexed Tunnel-Back)

## Why
Currently `warpgate-rbi` and `warpgate-rbi-broker` are coupled to the same host kernel and filesystem via three local Unix domain sockets (`broker.sock`, `vsock_uds_path`, and `rbi-egress-<session>.sock`). This prevents deploying Warpgate in containerized/HA topologies (e.g., Kubernetes without nested KVM) or scaling RBI sessions across dedicated bare-metal KVM worker nodes.

## What Changes
- Introduce a `BrokerTransport` abstraction supporting both local UDS (`SO_PEERCRED`) and remote **mTLS + stream multiplexing** (`QUIC+mTLS` preferred to avoid TCP head-of-line blocking between egress streams and the CDP pipe, or `TLS+yamux`).
- Keep `EgressProxy` **strictly inside Warpgate** (`EgressProxy::handle_stream`), multiplexing guest egress streams (`vsock:3129`) and the guest handshake/CDP pipe back from the remote worker to Warpgate over the authenticated mTLS session.
- Replace the 4-hour static lease assumption for remote sessions with active **30–60s lease heartbeats** so worker nodes reap orphaned microVMs promptly upon Warpgate crash or network partition.
- Add multi-worker capacity-aware routing (`BrokerPool`) in `warpgate-rbi`.

## Impact
- `warpgate-rbi`: `BrokerClient` / `BrokerSandboxLauncher` transport abstraction, remote stream acceptor for egress, lease heartbeat task, and multi-worker selection.
- `warpgate-rbi-broker`: mTLS listener, stream demuxer (Control/Heartbeat, CDP pipe, Egress tunnel-back), and remote lease-expiry reaper.
- Zero change to `feat/remote-browser-access` PR before merge; implemented on a stacked branch after PR merge.
