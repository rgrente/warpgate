# rbi-egress-auth Specification

## Purpose

Defines target-origin-scoped host-side HTTP credential (`basic`, `bearer`, custom headers) and upstream mTLS client-certificate injection inside Warpgate's RBI `EgressProxy` over HTTPS/WSS, ensuring zero secret exposure to client browsers, runtime brokers, or guest microVMs while preserving upstream TLS verification and anti-smuggling invariants.

## Requirements

### Requirement: Target-origin-scoped host-side egress credential and mTLS injection
The system SHALL support opt-in host-side injection of HTTP authentication (`basic`, `bearer`, or custom headers) and/or an upstream mTLS client certificate inside Warpgate's `EgressProxy` (across both local UDS and remote QUIC+mTLS broker workers), strictly scoped to exact `origin == target_origin` over HTTPS (`https://`).

#### Scenario: Credential and mTLS injection on exact target origin
- **WHEN** an RBI target is configured with `egress_auth` (`basic`, `bearer`, `headers`, and/or `client_certificate`) on an `https://` `target_origin` and the guest browser sends an HTTPS or WSS request to `target_origin`
- **THEN** Warpgate's host-side `EgressProxy` SHALL present the configured mTLS client certificate on the upstream TLS handshake (if configured) and inject the configured HTTP headers on `target_origin` requests (forcing ALPN `http/1.1` symmetrically on downstream and upstream TLS handshakes when HTTP header injection is active), while verifying the upstream server certificate according to `target.tls`

#### Scenario: Non-target origins and cross-origin redirects never receive credentials
- **WHEN** the guest browser connects to any other allowlisted origin (such as an IdP, asset CDN, wildcard subdomain, or the target of a `302` redirect away from `target_origin`)
- **THEN** `EgressProxy` SHALL NOT terminate TLS for credential injection, SHALL NOT present the mTLS client certificate, and SHALL NOT inject any authentication headers

#### Scenario: Plaintext HTTP target with egress authentication rejected
- **WHEN** an administrator configures `egress_auth` on a `RemoteBrowser` target whose `url` uses `http://` instead of `https://` (or with `tls.mode` set to `disabled`)
- **THEN** target validation (Admin API and GitOps) and session admission SHALL reject the configuration fail-closed without injecting credentials over plaintext HTTP

### Requirement: Zero secret exposure to client browser, broker, or guest microVM
Resolved credential values and mTLS private keys SHALL remain exclusively inside Warpgate's host process memory (zeroized on drop) and SHALL NEVER be serialized into `GuestSessionConfig`, transmitted to `warpgate-rbi-broker` or the Kata guest microVM, returned in unprivileged API responses or `TargetSession` snapshots, or written to logs.

#### Scenario: Guest handshake contains only public ephemeral CA
- **WHEN** an RBI session with `egress_auth` enabled performs the single-shot handshake with `warpgate-rbi-guest`
- **THEN** `GuestSessionConfig` SHALL contain only the public ephemeral `SessionTlsCa` certificate (plus any configured target server CA) and zero passwords, bearer tokens, custom header values, or client private keys

#### Scenario: External secret reference resolution fails closed before VM spawn
- **WHEN** `egress_auth` references a `secret://` Vault/OpenBao path that cannot be resolved or holds malformed key/header data
- **THEN** session admission SHALL fail closed, emit a secret-free `rbi_egress_auth_failed` audit event, return a generic secret-free user-facing reason, and abort before calling `broker.spawn_session`

#### Scenario: Unauthorized or unapproved sessions never resolve egress secrets
- **WHEN** a user is denied by `TargetAuthorizer` (in `local` or `external` AuthZEN mode) or a session requiring admin approval is refused, expired, or fails post-approval revalidation
- **THEN** Warpgate SHALL NOT resolve any `egress_auth` `secret://` references and SHALL NOT initialize an egress proxy or spawn a microVM

#### Scenario: Target redaction, session snapshots, and GitOps safety
- **WHEN** a `RemoteBrowser` target with `egress_auth` is redacted via `TargetOptions::redact()` for `TargetSession` snapshots, read-only admin API reads (`!TargetsEdit`), or GitOps plan diffs
- **THEN** all inline secrets (`StoredSecret`), malformed references, and `client_certificate.certificate` PEM data SHALL be cleared, while `Basic.username`, custom header names, and external `SecretRef` identifiers (`secret://...`) SHALL be preserved

#### Scenario: Write-time validation rejects private keys in certificate field and preserves encrypted envelopes on edit
- **WHEN** an administrator saves a `RemoteBrowser` target with a PEM private key pasted in `client_certificate.certificate`
- **THEN** target validation SHALL reject the request with HTTP `400 Bad Request` on `options.egress_auth`, whereas updating unrelated fields on an existing target whose unchanged inline secrets arrive as encrypted `enc:v1:...` envelopes SHALL succeed transparently via `StoredSecret::reveal()`

### Requirement: Upstream TLS verification and HTTP anti-smuggling invariants
Enabling `egress_auth` SHALL NOT weaken upstream server certificate verification and SHALL prevent guest-controlled header smuggling, stripping, protocol-upgrade bypass, or collision on injected headers.

#### Scenario: Upstream server certificate verification preserved under mTLS or header injection
- **WHEN** `egress_auth` is enabled and `target.tls.verify` is `true`
- **THEN** `EgressProxy` SHALL validate the upstream server certificate against system roots and any configured `target.tls.ca` and SHALL fail closed on untrusted upstream certificates

#### Scenario: Guest-supplied duplicate, colliding, or smuggled headers rejected or overwritten
- **WHEN** a guest request inside the terminated `target_origin` tunnel includes a header matching a Warpgate-injected header name (case-insensitive), attempts `Connection: <injected-header>` header stripping, sends a chunked trailer colliding with an injected header, sends `Upgrade: h2c`, sends duplicate `Content-Length` or conflicting `Transfer-Encoding` + `Content-Length`, sends a nested `CONNECT`, or carries a `Host` header or absolute-URI that does not match `target_origin` (using HTTPS default port 443)
- **THEN** `EgressProxy` SHALL strip colliding guest headers and `Connection`-nominated headers BEFORE appending Warpgate-managed credentials, SHALL drop chunked request trailers, SHALL disallow non-WebSocket `Upgrade` protocols, and SHALL reject `Host`/origin mismatches and ambiguous framing with HTTP `400`/`403`

#### Scenario: Validated WebSocket upgrade injects credentials and upgrades only on 101
- **WHEN** a guest sends a `GET` request with no request body, `Connection: Upgrade`, `Upgrade: websocket`, `Sec-WebSocket-Key`, and `Sec-WebSocket-Version` to `target_origin`
- **THEN** `EgressProxy` SHALL inject the configured HTTP credentials on the upgrade request and switch to bidirectional tunneling ONLY if upstream responds with HTTP `101 Switching Protocols` and `Upgrade: websocket`

#### Scenario: Active revocation and approval invalidation on egress auth change
- **WHEN** an administrator modifies or removes `egress_auth` on a `RemoteBrowser` target (via Admin API or GitOps sync) while sessions are active or admin approvals are pending
- **THEN** Warpgate SHALL immediately revoke all active RBI sessions for that target, destroy their microVMs, and abandon/invalidate pending target approvals in both `local` and `external` authorization modes
