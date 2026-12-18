# Tasks: RBI Host-Side Egress Credential & mTLS Injection (`2.1`)

Only mark tasks `[x]` after execution with retained verification evidence.

## Tranche 2.1.a — Target schema, secret redaction, validation & Admin UI

- [ ] Add `RemoteBrowserEgressAuth`, `RemoteBrowserHttpAuth` (`None`, `Basic`, `Bearer`, `Headers`), `RemoteBrowserInjectedHeader`, and `RemoteBrowserMtlsAuth` to `TargetRemoteBrowserOptions` in `warpgate-common/src/config/target.rs` (default `None`, backward compatible).
- [ ] Wire `TargetSecrets` (`secrets_mut`) and `TargetRemoteBrowserOptions::redact_credentials()` for all inline secrets, `MaybeSecretRef` slots, and mTLS certificate/private-key fields; add unit tests covering DB encryption, redaction, and `secret_references()`.
- [ ] Add strict target validation (`warpgate-common` / `warpgate-admin` / GitOps): require `https://` `target_origin` when `egress_auth` is configured, block hop-by-hop/framing/routing header names, reject duplicate header names and CR/LF/NUL characters, and validate PEM structure.
- [ ] Update `warpgate-web/src/admin/config/targets/remote_browser/Options.svelte` with an Egress Authentication section and regenerate OpenAPI & TypeScript clients (`svelte-check` 0 errors, `vite build` clean).

## Tranche 2.1.b — Admission secret resolution & `EgressProxy` injection pipeline

- [ ] Resolve `egress_auth` `MaybeSecretRef` values via `Services::secret_backends` (`SecretResolver`) in `warpgate-rbi/src/manager.rs` at session admission; fail closed before `broker.spawn_session` on any resolution or PEM/key parse error.
- [ ] Update `warpgate-rbi/src/tls_ca.rs` and `policy.rs`:
  - Extend `EgressPolicy::should_terminate_tls` for `egress_auth` strictly on exact `origin == target_origin`.
  - Build upstream `rustls::ClientConfig` preserving `tls.verify` + `tls.ca` (never downgrading to `Skip` when `tls.verify == true`), attaching optional mTLS client cert via `warpgate_tls::set_client_certificate`, and setting ALPN `http/1.1` when HTTP header injection is active.
  - Add ALPN `http/1.1` option to `SessionTlsCa::server_config_for_host` when HTTP header injection is active.
- [ ] Implement terminated-TLS HTTP/1.1 + WebSocket `101 Upgrade` header-injection loop in `warpgate-rbi/src/proxy.rs`: exact `Host` == `target_origin` verification, origin-form enforcement, anti-smuggling framing checks (`Connection: close` for regular HTTP), case-insensitive stripping of guest collision headers before injection.
- [ ] Add secret-free audit events `rbi_egress_auth_configured` and `rbi_egress_auth_failed` in `warpgate-rbi/src/audit.rs`.

## Tranche 2.1.c — Security QA & E2E verification

- [ ] Add unit & integration tests (`warpgate-rbi`, `warpgate-protocol-http`) proving:
  - `Basic`, `Bearer`, custom `Headers`, standalone `mTLS`, and combined `mTLS + HTTP` succeed against `target_origin` (including HTTPS and WSS `101 Upgrade`).
  - Upstream untrusted cert fails closed when `tls.verify == true` even with `egress_auth` enabled.
  - IdP origin, asset origin, subdomain, and `302` cross-origin redirect receive **zero** injected headers and **no** client certificate.
  - Guest-supplied `Authorization` / colliding header is stripped and replaced; mismatched `Host`, cross-origin absolute-URI, and smuggled `Content-Length`/`Transfer-Encoding` return `400`/`403`.
  - `GuestSessionConfig` serialized payload contains zero secret substrings; audit log capture contains zero secret values.
  - Vault/OpenBao `secret://` resolution error aborts admission before broker spawn.
  - Live target `egress_auth` update immediately revokes active RBI sessions.
- [ ] Independent security review (`PASS`, 0 CRITICAL/HIGH/MEDIUM).
