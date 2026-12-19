# remote-browser-access Specification

## Purpose

Defines Warpgate's opt-in Remote Browser Isolation (`RemoteBrowser`) target capability, isolating interactive web sessions inside single-use Kata microVMs managed by a privilege-separated runtime broker (`warpgate-rbi-broker`) with zero guest network interfaces, vsock-only host egress/origin filtering, active session revocation, explicit transfer controls, and secret-free audit logging.

## Requirements

### Requirement: Explicit authorized session admission
The proposed capability SHALL admit a remote browser session only for an authenticated user authorized for the selected `RemoteBrowser` target, independently of target visibility, and SHALL NOT alter existing HTTP reverse proxy or desktop (`Vnc`/`Rdp`) targets.

#### Scenario: Authorized access
- **WHEN** an authenticated user authorized for a remote browser target requests a session
- **THEN** the system admits the session via `warpgate-web-clients-common` subject to broker capacity and configured policy

#### Scenario: Unauthorized access
- **WHEN** an unauthenticated or unauthorized user requests a session
- **THEN** the system denies access without invoking the runtime broker, creating a microVM, or contacting the target

### Requirement: Privilege-separated runtime isolation and lifecycle
The system SHALL isolate each remote browser session in a dedicated single-use Kata microVM managed by a privilege-separated local runtime broker (`warpgate-rbi-broker`) over a declarative, `SO_PEERCRED`-verified Unix socket, with per-session host cgroup v2 limits, atomic `cgroup.kill`, and startup/periodic orphan reconciliation.

#### Scenario: Other user attempts session access
- **WHEN** a different user attempts to access, view, or control an existing session without explicit authorization
- **THEN** the system denies HTTP and WebSocket access

#### Scenario: New session after termination or crash
- **WHEN** a session ends, is killed, or crashes and the user opens a new session
- **THEN** the broker destroys the prior microVM and cgroup (`cgroup.kill = 1`), reaps any orphans, and the new session starts in a fresh ephemeral environment without prior profile or cookies

### Requirement: Active session revocation
The system SHALL immediately terminate an active remote browser session—closing its WebSocket without waiting for the disconnect grace timer and destroying its microVM—upon user/role revocation, admin termination, timeout expiry, or live target-policy modification.

#### Scenario: Revocation during active session
- **WHEN** a user's authorization is revoked, an admin terminates the session, or the target policy is modified
- **THEN** the system immediately cancels the session, closes the client WebSocket without arming `DISCONNECT_GRACE`, and instructs the broker to destroy the microVM

### Requirement: Vsock-only controlled network access
The microVM SHALL boot with zero guest network interfaces (`internetworking_model = "none"`), routing all browser HTTP/CONNECT traffic through a `virtio-vsock` forwarder to a host-side Rust egress proxy in Warpgate that enforces `allowed_origins`, post-resolution IP validation, and TLS SNI consistency.

#### Scenario: Permitted application dependencies
- **WHEN** the application requests an origin explicitly permitted by `allowed_origins` whose resolved IP passes canonicalized `FORBIDDEN_NETS` checks
- **THEN** the host Rust proxy connects to the pinned validated `SocketAddr` and allows the request

#### Scenario: Blocked destination, DNS rebinding, or SNI mismatch
- **WHEN** navigation, a redirect, DNS resolution, or a CONNECT tunnel attempts to reach a non-allowlisted origin, a forbidden IP (including loopback, link-local/metadata, IPv4-mapped IPv6, or unpermitted private ranges), or a mismatched TLS SNI
- **THEN** the host Rust proxy blocks the connection before upstream connect and records an audit event without secrets

### Requirement: Scoped TLS and credential redaction
The system SHALL redact embedded URL credentials in `TargetRemoteBrowserOptions` snapshots/diffs and SHALL NOT disable TLS certificate verification globally across IdP or asset origins.

#### Scenario: Target URL credential redaction
- **WHEN** a `RemoteBrowser` target URL contains userinfo credentials and is serialized for session snapshots or GitOps diffs
- **THEN** `TargetOptions::redact()` strips the embedded credentials

### Requirement: Explicit data transfer policy
The capability SHALL enforce explicit policies for clipboard, file upload, file download, printing, DevTools, File System Access API, and external URL schemes; these SHALL be disabled by default via Chromium managed policies and CDP hooks, with unblocked paths (such as visual exfiltration) documented without claiming DLP.

#### Scenario: Transfer disabled
- **WHEN** a user or page attempts a transfer through a disabled channel (download, file chooser, clipboard API, print, or blocked URL scheme)
- **THEN** the runtime blocks the transfer on that channel and emits a secret-free audit event

### Requirement: Secret-free audit logging
The system SHALL emit structured audit events for session admission, egress blocks, transfer blocks, active revocation, closure, and orphan reaping without logging credentials, cookies, URL query tokens, or clipboard payloads.

#### Scenario: Audit event emission
- **WHEN** an auditable RBI lifecycle or policy event occurs
- **THEN** Warpgate records user, target, and session identifiers plus the non-secret event metadata

### Requirement: Existing proxy and desktop compatibility
Enabling `remote-browser-access` SHALL be opt-in and SHALL NOT alter existing reverse proxy (`TargetOptions::Http`) or web-desktop (`TargetOptions::Vnc`/`Rdp`) behavior.

#### Scenario: Existing proxy or desktop target
- **WHEN** a user accesses an existing `Http`, `Vnc`, or `Rdp` target
- **THEN** the existing access path and behavior remain unchanged
