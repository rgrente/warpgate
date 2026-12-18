## ADDED Requirements

### Requirement: Target-origin-scoped host-side egress credential and mTLS injection
The system SHALL support opt-in host-side injection of HTTP authentication (`basic`, `bearer`, or custom headers) and/or an upstream mTLS client certificate inside Warpgate's `EgressProxy`, strictly scoped to exact `origin == target_origin` over HTTPS (`https://`).

#### Scenario: Credential and mTLS injection on exact target origin
- **WHEN** an RBI target is configured with `egress_auth` (`basic`, `bearer`, `headers`, and/or `client_certificate`) on an `https://` `target_origin` and the guest browser sends an HTTPS or WSS request to `target_origin`
- **THEN** Warpgate's host-side `EgressProxy` SHALL present the configured mTLS client certificate on the upstream TLS handshake (if configured) and inject the configured HTTP headers on `target_origin` requests (forcing ALPN `http/1.1` when HTTP header injection is active), while verifying the upstream server certificate according to `target.tls`

#### Scenario: Non-target origins and cross-origin redirects never receive credentials
- **WHEN** the guest browser connects to any other allowlisted origin (such as an IdP, asset CDN, subdomain, or the target of a `302` redirect away from `target_origin`)
- **THEN** `EgressProxy` SHALL NOT terminate TLS for credential injection, SHALL NOT present the mTLS client certificate, and SHALL NOT inject any authentication headers

#### Scenario: Plaintext HTTP target with egress authentication rejected
- **WHEN** an administrator configures `egress_auth` on a `RemoteBrowser` target whose `url` uses `http://` instead of `https://`
- **THEN** target validation and session admission SHALL reject the configuration fail-closed without injecting credentials over plaintext HTTP

### Requirement: Zero secret exposure to client browser, broker, or guest microVM
Resolved credential values and mTLS private keys SHALL remain exclusively inside Warpgate's host process memory and SHALL NEVER be serialized into `GuestSessionConfig`, transmitted to `warpgate-rbi-broker` or the Kata guest microVM, returned in API responses/snapshots, or written to logs.

#### Scenario: Guest handshake contains only public ephemeral CA
- **WHEN** an RBI session with `egress_auth` enabled performs the single-shot handshake with `warpgate-rbi-guest`
- **THEN** `GuestSessionConfig` SHALL contain only the public ephemeral `SessionTlsCa` certificate (plus any configured target server CA) and zero passwords, bearer tokens, custom header values, or client private keys

#### Scenario: External secret reference resolution fails closed before VM spawn
- **WHEN** `egress_auth` references a `secret://` Vault/OpenBao path that cannot be resolved or holds malformed key/header data
- **THEN** session admission SHALL fail closed, emit a secret-free `rbi_egress_auth_failed` audit event, and abort before calling `broker.spawn_session`

#### Scenario: Target redaction and GitOps safety
- **WHEN** a `RemoteBrowser` target with `egress_auth` is redacted via `TargetOptions::redact()` for session snapshots, admin API reads, or GitOps diffs
- **THEN** all inline secrets (`StoredSecret`) and sensitive credential slots SHALL be cleared while preserving external `SecretRef` identifiers

### Requirement: Upstream TLS verification and HTTP anti-smuggling invariants
Enabling `egress_auth` SHALL NOT weaken upstream server certificate verification and SHALL prevent guest-controlled header smuggling or collision on injected headers.

#### Scenario: Upstream server certificate verification preserved under mTLS or header injection
- **WHEN** `egress_auth` is enabled and `target.tls.verify` is `true`
- **THEN** `EgressProxy` SHALL validate the upstream server certificate against system roots and any configured `target.tls.ca` and SHALL fail closed on untrusted upstream certificates

#### Scenario: Guest-supplied duplicate or colliding headers overwritten
- **WHEN** a guest request to `target_origin` includes a header whose name matches a Warpgate-injected header (case-insensitive) or carries a `Host` header that does not match `target_origin`
- **THEN** `EgressProxy` SHALL strip the guest-supplied header before injecting the Warpgate credential and SHALL reject any `Host` mismatch or ambiguous framing (`Content-Length` / `Transfer-Encoding`) with HTTP `400`/`403`

#### Scenario: Active revocation on egress auth change
- **WHEN** an administrator modifies or removes `egress_auth` on a `RemoteBrowser` target while sessions are active
- **THEN** Warpgate SHALL immediately revoke all active RBI sessions for that target and destroy their microVMs without waiting for disconnect grace
