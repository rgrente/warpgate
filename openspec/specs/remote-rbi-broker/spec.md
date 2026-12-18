# remote-rbi-broker Specification

## Purpose

Defines the distributed remote RBI broker architecture enabling Warpgate and `warpgate-rbi-broker` to communicate across hosts over mutually authenticated QUIC+mTLS while keeping `EgressProxy` policy enforcement inside Warpgate and reaping orphaned microVMs via lease heartbeats.

## Requirements

### Requirement: Remote mTLS Broker Transport
Warpgate and `warpgate-rbi-broker` SHALL support mutually authenticated encrypted transport (`QUIC+mTLS`) across hosts in addition to local `SO_PEERCRED` UDS.

#### Scenario: Unauthenticated or unauthorized peer rejected
- **WHEN** a client without a valid trusted client certificate attempts to connect to the remote broker listener
- **THEN** the mTLS handshake SHALL fail closed before any control or data stream is processed

### Requirement: Warpgate-Resident Egress Enforcement
`EgressProxy` SHALL remain inside Warpgate for both local and remote broker deployments.

#### Scenario: Guest egress routed back to Warpgate
- **WHEN** a guest inside a remote Kata microVM initiates an HTTP/CONNECT egress connection on `vsock:3129`
- **THEN** the remote broker SHALL open an `EgressTunnelBack` stream to Warpgate with `session_id` and Warpgate SHALL enforce `OriginAllowlist`, `ip_filter`, `tls_sni`, and `EgressProxy::handle_stream`

### Requirement: Remote Lease Heartbeat and Orphan Reaping
Remote sessions SHALL require periodic lease heartbeats from Warpgate.

#### Scenario: Warpgate crash or network partition
- **WHEN** a remote session's lease heartbeat is not renewed within `heartbeat_ttl` (default 90s)
- **THEN** the remote broker SHALL mark the lease `Destroying` and destroy the microVM, cgroup, and vsock routes
