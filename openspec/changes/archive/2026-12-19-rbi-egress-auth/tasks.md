# Tasks: RBI Host-Side Egress Credential & mTLS Injection (`2.1`)

Only mark tasks `[x]` after execution with retained verification evidence.

**Git baseline & branch rule**: Branch `feat/rbi-egress-auth` from `origin/integration/v032` (`698531e4`). Zero OpenSpec files (`openspec/`, `.openspec*`, `.gitignore` edits) in any code branch/commit/PR. Zero writes to `upstream` (`warp-tech/warpgate`) and zero changes to Draft PR #3090 (`origin/feat/authzen-native-admission`).

## Tranche 2.1.a — Target schema, secret redaction, validation, schemas & Admin UI

- [x] Add `RemoteBrowserEgressAuth`, `RemoteBrowserHttpAuth` (`None`, `Basic`, `Bearer`, `Headers`), `RemoteBrowserHttpNoneAuth`, `RemoteBrowserBasicAuth`, `RemoteBrowserBearerAuth`, `RemoteBrowserInjectedHeader`, `RemoteBrowserCustomHeadersAuth`, and `RemoteBrowserMtlsAuth` to `TargetRemoteBrowserOptions` in `warpgate-common/src/config/target.rs` (default `None`, backward compatible; no doc-comment/`#[oai(default)]` on `RemoteBrowserEgressAuth.http` `Union` field).
- [x] Update existing `TargetRemoteBrowserOptions` struct literals across test suites (`warpgate-common`, `warpgate-rbi`, `warpgate-protocol-http`) to include `egress_auth: Default::default()`.
- [x] Wire `TargetSecrets` (`secrets_mut`) for `Basic.password`, `Bearer.token`, `Headers[i].value`, and `client_certificate.private_key`, and update `TargetRemoteBrowserOptions::redact_credentials()` to clear `client_certificate.certificate` while preserving `Basic.username`, custom header names, and `secret://` references; extend `every_secret_field_is_a_slot` and add unit tests for DB encryption, `TargetSessionSnapshot` redaction, `secret_references()`, and GitOps diff credential masking.
- [x] Add shared egress-auth validator in `warpgate-common` + wire into `warpgate-core/src/resources/targets.rs::validate_remote_browser_options` (`ResourceError::InvalidEgressAuth`) and `warpgate-admin/src/api/targets.rs` (`400 Bad Request` on `options.egress_auth`): enforce `https://` `target_origin` + `tls.mode != Disabled`, RFC 7617 `Basic.username` (no `:`, CR/LF/NUL), non-empty `Bearer` token, `1..=16` unique RFC 9110 custom header names outside the forbidden blocklist, valid PEM cert without private key block (`<= 256 KiB`), inline PEM key + cert match, and transparent handling of encrypted `enc:v1:...` envelopes via `StoredSecret::reveal()` on target update.
- [x] Regenerate `gitops-schema.json` (`cargo run -p warpgate-gitops --bin gitops-schema > gitops-schema.json`), admin OpenAPI schema, and TypeScript client (verify `config-schema.json` untouched).
- [x] Add optional `multiline?: boolean` prop to `warpgate-web/src/common/SecretRefInput.svelte` and add the Egress Authentication section to `warpgate-web/src/admin/config/targets/remote_browser/Options.svelte` (`svelte-check` 0 errors, `vite build` clean).

## Tranche 2.1.b — Admission secret resolution & `EgressProxy` injection pipeline

- [x] Add `sha2.workspace = true` and `zeroize` (already in `Cargo.lock` `1.9.2`) to `warpgate-rbi/Cargo.toml`; implement `ResolvedEgressAuth` with `Zeroizing<String>`, leaf cert SHA-256 fingerprint, and secret-redacting custom `Debug`.
- [x] Wire `&services.secret_backends` into `drive_admitted_session` in `warpgate-rbi/src/manager.rs` (post-`TargetAuthorizer` & post-approval revalidation) to resolve `options.egress_auth` and pass `ResolvedEgressAuth` into `RbiSandboxLauncher` (serving both `BrokerPoolWorker::LocalUds` and `BrokerPoolWorker::RemoteQuic`); fail closed before `broker.spawn_session` with secret-free `rbi_egress_auth_failed` audit event and generic `UserFacingReason`.
- [x] Update `warpgate-rbi/src/{origin,policy,tls_ca}.rs`:
  - Add HTTPS `Host` parser (`OriginScheme::Https`, default port `443`) in `origin.rs`.
  - Extend `EgressPolicy::should_terminate_tls` (`origin.scheme == Https && *origin == target_origin && (!tls.verify || resolved_auth.requires_tls_termination())`) and generate `SessionTlsCa` in `EgressProxy` whenever `should_terminate_tls(&target_origin)` is `true`.
  - Replace `build_insecure_upstream_client_config` with `build_upstream_client_config` preserving `tls.verification()` (`tls.verify == true` + custom `tls.ca`), attaching mTLS client cert via `warpgate_tls::set_client_certificate`, and locking ALPN `http/1.1` when HTTP auth is active.
  - Add `force_http1: bool` (in cache key + ALPN `http/1.1`) to `SessionTlsCa::server_config_for_host`.
- [x] Implement terminated-TLS HTTPS/1.1 + WebSocket `101 Upgrade` header-injection pipeline in `warpgate-rbi/src/proxy.rs`: exact single HTTPS `Host == target_origin` verification, origin-form / same-origin absolute-URI enforcement, nested `CONNECT` & `Upgrade: h2c` rejection, strict anti-smuggling framing (reject any duplicate `Content-Length`, `TE`+`CL`, drop chunked trailers, strip `Expect`, `Connection: close` for regular HTTP, `HEAD`/`204`/`304` handling), strip hop-by-hop + `Connection`-nominated + colliding guest headers *before* appending Warpgate credentials, and emit `rbi_egress_auth_failed` (`upstream_mtls_handshake_failed`) on upstream mTLS failure.
- [x] Add secret-free audit events `rbi_egress_auth_configured` and `rbi_egress_auth_failed` in `warpgate-rbi/src/audit.rs`.

## Tranche 2.1.c — Security QA, AuthZEN/Revocation & E2E verification

- [x] Add unit & integration tests (`warpgate-common`, `warpgate-core`, `warpgate-rbi`, `warpgate-protocol-http`, `warpgate-resources`) proving:
  - `Basic`, `Bearer`, custom `Headers`, standalone `mTLS`, and combined `mTLS + HTTP` succeed against `target_origin` (HTTPS and WSS `101 Upgrade`).
  - Upstream untrusted cert fails closed when `tls.verify == true` even with `egress_auth` enabled; custom `tls.ca` succeeds.
  - IdP origin, asset origin, wildcard subdomain, and `302` cross-origin redirect receive **zero** injected headers and **no** client certificate.
  - Guest-supplied `Authorization` / colliding header is stripped and replaced; `Connection: authorization` stripping attack fails; `Upgrade: h2c`, nested `CONNECT`, chunked trailer collision, mismatched `Host`, cross-origin absolute-URI, duplicate `Content-Length`, and `TE`+`CL` return `400`/`403`.
  - `GuestSessionConfig` serialized payload, `TargetSessionSnapshot`, GitOps diff, and audit log captures contain zero secret values (and zero PEM cert blobs in snapshots/diffs).
  - Target update with unchanged encrypted inline secrets (`enc:v1:...`) succeeds; pasting private key in `certificate` returns `400`.
  - Vault/OpenBao `secret://` resolution error aborts admission before `broker.spawn_session` and emits `rbi_egress_auth_failed`.
  - AuthZEN (`mode: external`) + `require_approval`: denied/unapproved sessions never resolve `egress_auth` secrets; live target `egress_auth` update immediately revokes active RBI sessions and invalidates pending approvals in both `local` and `external` modes.
- [x] Independent security review by `paperclip-qa` (`PASS`, 0 CRITICAL/HIGH/MEDIUM) before converging `feat/rbi-egress-auth` onto `origin/integration/v032`. *(2026-12-19, MEA-75 independent QA security review `PASS` with 0 CRITICAL/HIGH/MEDIUM; converged onto `origin/integration/v032` @ `b6e07328` in MEA-92.)*
