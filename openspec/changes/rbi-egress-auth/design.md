# Design: RBI Host-Side Egress Credential & mTLS Injection (`2.1`)

## Baseline & Architectural Alignment

- **Codebase baseline**: `origin/integration/v032` (`698531e4`, post-AuthZEN Core Refactoring Slices 1–5).
- **Verified existing seams reused**:
  - `TargetRemoteBrowserOptions` & `TargetSecrets` / `StoredSecrets` (`warpgate-common/src/config/target.rs:354,1000-1072`) and `Tls::{verification, client_config, check_ca}` (`target.rs:442-465`).
  - `MaybeSecretRef` & `SecretResolver` / `SecretBackendRegistry` (`warpgate-common/src/secrets.rs:219,239`, `warpgate-core/src/secret_backend_registry.rs:15`, `Services::secret_backends` at `warpgate-core/src/services.rs:60`).
  - Target validation chokepoint for Admin API + GitOps (`warpgate-core/src/resources/targets.rs:119` `validate_remote_browser_options`, `warpgate-core/src/resources/mod.rs:24` `ResourceError`, `warpgate-admin/src/api/targets.rs:87,204`).
  - `warpgate_tls::{configure_tls_connector, set_client_certificate, ServerVerification}` (`warpgate-tls/src/rustls_helpers.rs:358,379,422`).
  - `EgressProxy`, `EgressPolicy`, `SessionTlsCa`, and the hardened HTTP/1.1 framing parser (`warpgate-rbi/src/{proxy,policy,tls_ca,origin,audit}.rs`).
  - Centralized authorization & post-approval revalidation (`TargetAuthorizer` in `warpgate-core/src/authorization/mod.rs`, `admit_target_session_with_revalidation` in `warpgate-core/src/approvals/gate.rs`, `run_web_client_lifecycle` in `warpgate-web-clients-common/src/lib.rs`).
  - Unconditional active revocation on RBI target update/delete (`Services::close_sessions_for_target` at `warpgate-core/src/services.rs:268`, invoked by `warpgate-admin/src/api/targets.rs:249-251,278-280` and GitOps `warpgate-core/src/resources/sync.rs:580-586` in both `local` and `external` authorization modes).
- **Zero broker/guest changes**: `warpgate-rbi-broker` and `warpgate-rbi-guest` remain completely unaware of `egress_auth`. The guest receives only the public PEM certificate of `SessionTlsCa` (plus any target `tls.ca`) through the existing `GuestSessionConfig.custom_ca_pem` field. Both `BrokerPoolWorker::LocalUds` and `BrokerPoolWorker::RemoteQuic` reuse the exact same Warpgate-resident `EgressProxy`.

## 1. Configuration Schema, Validation & Secret Storage (`warpgate-common`, `warpgate-core`, `warpgate-admin`)

Add `#[oai(default)] pub egress_auth: RemoteBrowserEgressAuth` to `TargetRemoteBrowserOptions` (which already carries `#[serde(default)]` at container level):

```rust
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserEgressAuth {
    // Plain comment and NO `#[oai(default)]`: either wraps the Union in allOf,
    // which typescript-fetch misgenerates (matching target.rs:296).
    pub http: RemoteBrowserHttpAuth,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_certificate: Option<RemoteBrowserMtlsAuth>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum RemoteBrowserHttpAuth {
    #[serde(rename = "none")]
    None(RemoteBrowserHttpNoneAuth),
    #[serde(rename = "basic")]
    Basic(RemoteBrowserBasicAuth),
    #[serde(rename = "bearer")]
    Bearer(RemoteBrowserBearerAuth),
    #[serde(rename = "headers")]
    Headers(RemoteBrowserCustomHeadersAuth),
}

impl Default for RemoteBrowserHttpAuth {
    fn default() -> Self {
        Self::None(RemoteBrowserHttpNoneAuth::default())
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
pub struct RemoteBrowserHttpNoneAuth {}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserBasicAuth {
    pub username: String,
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserBearerAuth {
    pub token: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserInjectedHeader {
    pub name: String,
    pub value: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserCustomHeadersAuth {
    pub headers: Vec<RemoteBrowserInjectedHeader>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct RemoteBrowserMtlsAuth {
    #[schemars(with = "String")]
    #[oai(validator(max_length = 262144))]
    pub certificate: Secret<String>,
    pub private_key: MaybeSecretRef,
}
```

> **OpenAPI vs Serde discriminator alignment**: Matching `VncTargetAuth`, `SSHTargetAuth`, and `KubernetesTargetAuth`, `poem-openapi` emits PascalCase discriminator values (`"None"`, `"Basic"`, `"Bearer"`, `"Headers"`) in the Admin REST API & generated TypeScript client, while `serde` / `schemars` emit lowercase values (`"none"`, `"basic"`, `"bearer"`, `"headers"`) in DB JSON and `gitops-schema.json`. Target options live in **`gitops-schema.json`** (`cargo run -p warpgate-gitops --bin gitops-schema > gitops-schema.json`) and admin OpenAPI (`warpgate-web/src/admin/lib/openapi-schema.json`), NOT `config-schema.json` (which models `WarpgateConfigStore` / `warpgate.yaml`).

### 1.1 Schema & Validation Invariants (Shared Helper + Write-Time Chokepoint)

Provide a shared validation method in `warpgate-common` (`TargetRemoteBrowserOptions::validate_egress_auth`) invoked by `warpgate-core/src/resources/targets.rs::validate_remote_browser_options` (returning a new `ResourceError::InvalidEgressAuth(String)`, mapped in `warpgate-admin/src/api/targets.rs` `api_create_target` & `api_update_target` to `400 Bad Request` with `invalid_field("options.egress_auth", ...)`) AND re-checked at admission time in `warpgate-rbi`:

1. **HTTPS-only enforcement**: If `egress_auth.is_configured()` (`!matches!(http, RemoteBrowserHttpAuth::None(_)) || client_certificate.is_some()`):
   - `options.url` MUST parse with `scheme == "https"`.
   - `options.tls.mode` MUST NOT be `TlsMode::Disabled`.
   - Plaintext `http://` targets with `egress_auth` are rejected at API/GitOps write-time AND fail-closed at session admission.
2. **Inline envelope transparency on target edit**: When validating inline `MaybeSecretRef` values (`Basic.password`, `Bearer.token`, `Headers[i].value`, `client_certificate.private_key`) at write-time, always call `StoredSecret::reveal()` (`idempotent_maybe_decrypt`) first so re-saving an existing target whose unchanged secrets arrive as `enc:v1:...` envelopes validates identically to newly submitted plaintext. Reject `MaybeSecretRef::Malformed(_)` fail-closed. For `MaybeSecretRef::Reference(_)`, validate `SecretRef` syntax (already enforced on parse) and defer live backend resolution to session admission.
3. **HTTP auth validation**:
   - `Basic`: reject `:`, `\r`, `\n`, `\0` in `username` (RFC 7617 delimiter & CRLF guard); reject `\r`, `\n`, `\0` in resolved inline `password`; require `!username.is_empty() || !inline_or_ref_empty` (reject completely empty credentials).
   - `Bearer`: reject empty/whitespace-only inline `token`, reject `\r`, `\n`, `\0`, and reject whitespace/CTL bytes (`!b.is_ascii_graphic()`).
   - `Headers`:
     - Enforce `1..=16` headers, case-insensitive uniqueness on `name` (reject duplicates).
     - `name` MUST parse as a valid RFC 9110 `HeaderName` (implicitly rejecting pseudo-headers starting with `:`, whitespace, and CTLs) and MUST NOT match framing, routing, hop-by-hop, WebSocket handshake, or proxy-control headers:
       `host`, `content-length`, `transfer-encoding`, `connection`, `keep-alive`, `proxy-connection`, `proxy-authorization`, `proxy-authenticate`, `te`, `trailer`, `trailers`, `upgrade`, `http2-settings`, `sec-websocket-key`, `sec-websocket-version`, `sec-websocket-accept`, `sec-websocket-extensions`, `sec-websocket-protocol`, `expect`, `x-forwarded-for`, `x-forwarded-host`, `x-forwarded-proto`, `forwarded`.
     - Inline `value` MUST be non-empty, contain no `\r`, `\n`, `\0`, and parse as a valid RFC 9110 `HeaderValue` (visible ASCII + SP/HTAB).
4. **mTLS validation (`RemoteBrowserMtlsAuth`)**:
   - `certificate` MUST be `<= 262_144` bytes, MUST parse ≥ 1 valid X.509 PEM certificate (`CertificateDer::pem_slice_iter`), and MUST NOT contain any PEM private key block (`PrivateKeyDer::from_pem_slice` must fail and no `-----BEGIN .*PRIVATE KEY-----` header may appear — preventing accidental storage of private keys in the unencrypted `certificate` field).
   - `private_key` MUST be non-empty (`Reference(_)` or non-empty `Inline(_)`). When `Inline`, validate after `reveal()` that `PrivateKeyDer::from_pem_slice` succeeds and matches `certificate` via `CertifiedKey::from_der` / `warpgate_tls::set_client_certificate`.

### 1.2 Locked Arbitration: Encryption, `TargetSecrets`, `redact_credentials()`, and `TargetSession` Snapshots

1. **`impl TargetSecrets for TargetRemoteBrowserOptions`** returns mutable refs to every `MaybeSecretRef` slot:
   - `RemoteBrowserHttpAuth::Basic(a)` -> `&mut a.password`
   - `RemoteBrowserHttpAuth::Bearer(a)` -> `&mut a.token`
   - `RemoteBrowserHttpAuth::Headers(a)` -> every `&mut header.value`
   - `client_certificate: Some(mtls)` -> `&mut mtls.private_key`
   This automatically wires DB at-rest encryption (`encrypt_all`), master-key rotation (`reencrypt_all`), secret backend usage tracking (`secret_references()`), GitOps credential path detection (`warpgate-resources/src/diff.rs`), and redaction of inline/malformed secrets via `StoredSecrets::redact()` while preserving `secret://...` references.
2. **`TargetRemoteBrowserOptions::redact_credentials(&mut self)` (locked decision)**:
   - Keeps existing `redact_url_userinfo` on `self.url` and every entry of `self.allowed_origins`.
   - **Preserves `Basic.username` and `Headers[i].name`**: non-secret operational metadata (matching `TargetSSHOptions.username`, `TargetMySqlOptions.username`, `TargetPostgresOptions.username`, `TargetRdpOptions.username`), allowing session lists and GitOps diffs to identify configured service accounts / header names without exposing any secret value.
   - **Clears `client_certificate.certificate`**: sets `mtls.certificate = Secret::new(String::new())` when `client_certificate` is `Some`.
     - Rationale: `TargetSession::open_or_lookup` (`warpgate-db-entities/src/TargetSession.rs:100`) and `TargetSessionSnapshot::from` (`warpgate-core/src/data.rs:94`) call `target.redacted()`, read-only admins (`!TargetsEdit`) receive `target.redact()`, and GitOps diffs call `options.redact()`. Blanking `certificate` in `redact_credentials()` guarantees **zero multi-KB PEM blobs or internal PKI subjects/SANs ever enter `TargetSession` snapshots or GitOps diff output**, while admins with `TargetsEdit` still receive the full `certificate` PEM in `GET /targets/:id` for viewing/editing, and `private_key` `SecretRef` identifiers (`secret://...`) stay visible everywhere.
   - Extend existing `every_secret_field_is_a_slot` unit test (`target.rs:1436`) to cover all `RemoteBrowserEgressAuth` variants (`Basic`, `Bearer`, `Headers`, `client_certificate`, and combined).

## 2. Admission-Time Secret Resolution & AuthZEN Alignment (`warpgate-rbi/src/manager.rs`)

- **Strict post-authorization ordering**: `RbiClientManager::create_session` -> `run_session` -> `run_web_client_lifecycle` -> `admit_target_session_with_revalidation` runs **first** (covering both `TargetAuthorizer` `local` and `external` AuthZEN modes, admin approval wait, and `M2`/`I2` target-equality revalidation where `&current_target == snapshot_target` now includes `egress_auth`). Only after `Admission::Admitted(admitted)` is returned does `drive_admitted_session` execute. Unauthorized or unapproved sessions **never** contact Vault/OpenBao.
- **Concrete wiring in `manager.rs`**:
  - Pass `secret_backends: &Arc<SecretBackendRegistry>` (or `&Services`) from `run_session` (`manager.rs:1050`) into `drive_admitted_session`.
  - Resolve `options.egress_auth` into an in-memory `ResolvedEgressAuth` inside `drive_admitted_session` **before** calling `launcher.launch_cancellable(...)`:
    1. Defense-in-depth check: if `options.egress_auth.is_configured()`, verify `target_origin.scheme == OriginScheme::Https` and `options.tls.mode != TlsMode::Disabled`; otherwise emit `rbi_egress_auth_failed` (`insecure_target_scheme`) and fail closed.
    2. Resolve each `MaybeSecretRef` via `maybe_ref.resolve(secret_backends.as_ref()).await` (which also emits `AuditEvent::SecretResolved` for `secret://` refs).
    3. For `Basic`: validate no `:`/`\r`/`\n`/`\0` in username and no `\r`/`\n`/`\0` in password; precompute `Authorization: Basic <base64(user:pass)>` wrapped in `Zeroizing<String>` (from `zeroize`, already in `Cargo.lock` `1.9.2`).
    4. For `Bearer`: validate non-empty token with ASCII graphic bytes only; precompute `Authorization: Bearer <token>` wrapped in `Zeroizing<String>`.
    5. For `Headers`: validate header count (`1..=16`), uniqueness, RFC 9110 `HeaderName`, forbidden blocklist, and RFC 9110 `HeaderValue` (no `\r`/`\n`/`\0`); store `Vec<(HeaderName, Zeroizing<String>)>`.
    6. For `client_certificate`: parse leaf + chain PEM (`CertificateDer::pem_slice_iter`), compute leaf SHA-256 hex digest using `sha2` (`sha2.workspace = true` added to `warpgate-rbi/Cargo.toml`) for `mtls_cert_sha256` audit metadata, build the upstream `Arc<rustls::ClientConfig>` once via `build_upstream_client_config(&options.tls, Some((cert_pem, key_pem)), has_http_auth)`, and immediately drop/zeroize the resolved private-key PEM buffer (`Zeroizing<String>`) before `broker.spawn_session`.
  - **Fail-closed on resolution/validation error**: Emit `rbi_egress_auth_failed` (reason code only, zero secret values) + `emit_session_closed(..., SessionCloseReason::Error, ...)`, return `Err(RbiError::EgressAuth(...))` with a generic secret-free `UserFacingReason` (`"Failed to initialize target egress authentication."`), and **abort before calling `launcher.launch_cancellable` / `broker.spawn_session`**.
  - **Pass `ResolvedEgressAuth` to `RbiSandboxLauncher`**: Extend `RbiSandboxLauncher::launch` / `launch_cancellable` (or a `SandboxLaunchInput` struct) to accept `resolved_auth: ResolvedEgressAuth`, and attach it to `EgressPolicy::with_resolved_auth(resolved_auth)`. Because `BrokerSandboxLauncher` constructs `EgressProxy::new(policy)` before branching on `BrokerPoolWorker::LocalUds` vs `BrokerPoolWorker::RemoteQuic`, **both local UDS and remote QUIC+mTLS broker workers share the exact same host-side injection & zero-guest-exposure guarantees**.
  - **Custom `Debug` & memory zeroization**: `ResolvedEgressAuth` implements a manual `Debug` printing only `http_mode`, sorted `header_names`, `mtls_enabled`, and `mtls_cert_sha256` (never values). All `Zeroizing<String>` buffers and the `Arc<rustls::ClientConfig>` are dropped when `UdsEgressHandle::shutdown()` or `client.unregister_session_egress(session_id)` completes.
  - **Active revocation on credential rotation/edit**: Modifying or deleting an RBI target invokes `Services::close_sessions_for_target(target_id)` and `Services::invalidate_target_approvals` via Admin API (`warpgate-admin/src/api/targets.rs:249-254,278-283`) and GitOps sync (`warpgate-core/src/resources/sync.rs:580-586`) unconditionally in both `local` and `external` AuthZEN modes, immediately revoking active sessions, destroying microVMs, and abandoning pending approvals.

## 3. Selective TLS Termination, Upstream Verification & Anti-Smuggling (`warpgate-rbi/src/{policy,tls_ca,proxy,origin}.rs`)

### 3.1 Critical Security Invariant: Preserve Upstream Server TLS Verification

Currently `EgressPolicy::should_terminate_tls` (`policy.rs:149`) checks `!self.tls.verify && *origin == self.target_origin`, `EgressProxy::with_resolver_and_connector` (`proxy.rs:109`) generates `SessionTlsCa` only when `!policy.tls.verify`, and `proxy.rs:289` unconditionally calls `build_insecure_upstream_client_config()`.

With `egress_auth`:
1. `EgressPolicy::should_terminate_tls(&self, origin: &NormalizedOrigin) -> bool`:
   ```rust
   pub fn should_terminate_tls(&self, origin: &NormalizedOrigin) -> bool {
       origin.scheme == OriginScheme::Https
           && *origin == self.target_origin
           && (!self.tls.verify || self.resolved_auth.requires_tls_termination())
   }
   ```
2. `EgressProxy::with_resolver_and_connector` generates `SessionTlsCa` whenever `policy.should_terminate_tls(&policy.target_origin)` is `true` (so `proxy.ca_cert_pem()` is automatically included in `GuestSessionConfig.custom_ca_pem` alongside any `options.tls.ca`).
3. Replace `build_insecure_upstream_client_config` in `warpgate-rbi/src/tls_ca.rs` with `build_upstream_client_config(tls: &Tls, client_cert: Option<(&[u8], &[u8])>, force_http1: bool) -> Result<Arc<ClientConfig>, EgressProxyError>`:
   - Always starts from `warpgate_tls::configure_tls_connector(tls.verification(), tls.crypto_level)?`:
     - `tls.verify == true` -> `ServerVerification::Roots { extra_roots: tls.ca.as_deref().map(str::as_bytes) }` (full system + custom CA chain & hostname verification).
     - `tls.verify == false` -> `ServerVerification::Skip` (ONLY on `target_origin`).
   - Attaches client certificate via `warpgate_tls::set_client_certificate(&mut cfg, cert_pem, key_pem)?` when configured.
   - Sets `cfg.alpn_protocols = vec![b"http/1.1".to_vec()]` when `force_http1 == true`.
4. Update `SessionTlsCa::server_config_for_host(&self, host: &str, crypto_level: TlsCryptoLevel, force_http1: bool)`:
   - Include `force_http1` in the `server_configs` cache key `(String, u8, bool)`.
   - When `force_http1 == true`, set `server_config.alpn_protocols = vec![b"http/1.1".to_vec()]` so downstream and upstream ALPN are symmetrically locked to `http/1.1` (preventing Chromium or upstream from upgrading to HTTP/2 and silently bypassing HTTP/1.1 header injection).
5. In `handle_connect`, when `TlsConnector::from(upstream_tls_config).connect(server_name, upstream_tcp)` fails and `self.policy.resolved_auth.has_mtls()` is `true`, emit `rbi_egress_auth_failed` with `reason = "upstream_mtls_handshake_failed"` before returning the error.

### 3.2 Request Pipeline Inside Terminated `target_origin` Tunnel

Two distinct modes inside `handle_connect` when `should_terminate_tls(&origin)` is `true`:

1. **mTLS-only or `tls.verify == false` without HTTP auth (`!resolved_auth.has_http_auth()`)**:
   - Perform upstream TLS handshake (with verified/skip server check + optional mTLS client cert) and downstream TLS handshake (`SessionTlsCa` leaf cert for `origin.host`, `force_http1 = false`).
   - Run `tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_tls)` (transparent HTTP/1.1, HTTP/2, WebSocket support).
2. **HTTP auth active (`Basic`, `Bearer`, or `Headers`), optionally combined with mTLS (`resolved_auth.has_http_auth()`)**:
   - Both downstream `ServerConfig` and upstream `ClientConfig` enforce ALPN `http/1.1`.
   - Run dedicated `handle_terminated_http_tunnel(client_tls, upstream_tls, &origin)` enforcing every invariant below:
     - **HTTPS-aware `Host` & request-target validation** (add `NormalizedOrigin::from_https_host_header` / `from_host_header_for_scheme(..., OriginScheme::Https)` — do **NOT** reuse `from_http_host_header`, which defaults bare hosts to port `80`!):
       - Reject `method == CONNECT` (nested CONNECT smuggling) with `400`/`403`.
       - Require **exact single `Host` header** (missing or duplicate `Host` -> `400 Bad Request`).
       - Parse `Host` under `OriginScheme::Https` (default port `443`); require `host_origin == self.policy.target_origin` (mismatch -> emit `rbi_egress_blocked`, reply `403 Forbidden`, close tunnel).
       - Validate `req.target`:
         - Origin-form (`/...`): accept after verifying no `\r`/`\n`/`\0`.
         - Absolute-URI (`https://...`): parse with `Url::parse`, reject embedded userinfo (`400`), verify `parsed_origin == self.policy.target_origin` (any `http://` or cross-origin URI -> `403 Forbidden`), and rewrite to origin-form (`path[?query]`).
         - Any other form (e.g. `*`, authority-form) -> `400 Bad Request`.
     - **Anti-smuggling framing**:
       - Reject **any** duplicate `Content-Length` header (even with identical values), `Transfer-Encoding` + `Content-Length` conflict, non-`chunked` or duplicate `Transfer-Encoding`, and bare `\r`/`\n` in chunk size/extensions.
       - For chunked request bodies, validate CRLF termination of optional chunk trailers and **drop chunk trailer headers** (forwarding only the final `\r\n`) so a compromised guest cannot override injected headers via HTTP trailers.
       - Strip `Expect` header upstream and handle any unexpected `1xx` interim response (other than validated `101`) cleanly.
     - **WebSocket Upgrade gate (RFC 6455) vs regular HTTP**:
       - Treat a request as a WebSocket Upgrade **only** if: `method == "GET"`, `framing == BodyFraming::None` (no body / no `CL` > 0 / no `TE`), `Connection` contains token `upgrade` (case-insensitive), `Upgrade` equals `websocket` (case-insensitive — explicitly rejecting `Upgrade: h2c` or arbitrary protocols!), and both `Sec-WebSocket-Key` and `Sec-WebSocket-Version` are present.
       - If any `Upgrade` header is present for a non-`websocket` protocol (e.g. `h2c`), strip it (regular `Connection: close` HTTP/1.1) or reject with `400` so HTTP/2 cleartext upgrade inside TLS can never bypass header injection.
     - **Deterministic header stripping & injection ordering**:
       - Collect `Connection`-nominated headers, strip all hop-by-hop headers (preserving `Sec-WebSocket-*` on validated WebSocket upgrades), strip `Expect`, and strip **all** guest-supplied headers matching any Warpgate-injected header name (case-insensitive).
       - **After** stripping, append Warpgate-managed credential headers (`Authorization` or configured custom headers) and emit `Connection: close` (regular HTTP) or `Connection: Upgrade\r\nUpgrade: websocket` (validated WebSocket Upgrade). Because Warpgate headers are appended *after* stripping, a malicious guest sending `Connection: authorization` or `Connection: x-api-key` can never suppress Warpgate's injected credentials.
     - **Response forwarding**:
       - On validated WebSocket Upgrade: read upstream response head; if status is `101` AND upstream confirms `Upgrade: websocket` (case-insensitive), forward response head + any `resp_leftover` bytes to `client_tls` and enter `tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_tls)`. On any non-`101` status, rewrite with `Connection: close`, stream body, and close both sides.
       - On regular HTTP: rewrite response head with `Connection: close` (validating no CR/LF/NUL in response headers without rejecting legacy Latin-1 response header bytes), skip body wait on `HEAD`/`204`/`304`, otherwise stream `resp_leftover` + `tokio::io::copy` under `http_body_timeout`, and shut down both streams cleanly (1 request per TLS tunnel — zero keep-alive desync/smuggling).
     - **Plaintext HTTP & Non-`target_origin` isolation**:
       - `handle_http` (plaintext HTTP) **never** reads or injects `resolved_auth`.
       - Every `CONNECT` to an IdP, CDN, asset origin, wildcard subdomain, or cross-origin `302 Location` target has `*origin != self.target_origin`, so `should_terminate_tls` returns `false`, the tunnel remains an end-to-end TLS pass-through, and **zero credentials or client certificates are ever sent**.

## 4. Secret-Free Audit Trail (`warpgate-rbi/src/audit.rs`)

Add structured audit events (`tracing::info!(target: "audit", ...)`):
- `rbi_egress_auth_configured` (emitted once at session admission when `egress_auth` is active and successfully resolved):
  - Fields: `_type = "rbi_egress_auth_configured"`, `event = "rbi_egress_auth_configured"`, `session_id`, `user_id`, `target_id`, `target_name`, `destination_host` (`sanitize_destination_host(&options.url)`), `http_auth_mode` (`"none" | "basic" | "bearer" | "headers"`), `injected_header_names` (sorted lowercase names only, e.g. `["authorization"]` or `["x-api-key"]`), `mtls_enabled` (`bool`), `mtls_cert_sha256` (optional lowercase hex SHA-256 of leaf DER cert).
  - Strictly excludes: passwords, tokens, header values, PEM certificates/private keys, cookies, URL paths/queries.
- `rbi_egress_auth_failed` (emitted on admission validation/secret-resolution error, invalid PEM/key, or upstream mTLS handshake failure):
  - Fields: `_type = "rbi_egress_auth_failed"`, `event = "rbi_egress_auth_failed"`, `session_id`, `user_id`, `target_id`, `target_name`, `destination_host`, `reason` (`"secret_resolution_failed" | "invalid_credential_format" | "invalid_client_certificate" | "insecure_target_scheme" | "upstream_mtls_handshake_failed"`).

## 5. Admin UI (`warpgate-web`)

- Extend `warpgate-web/src/common/SecretRefInput.svelte` with an optional `multiline?: boolean` prop (default `false`): when `multiline` is `true` and inline mode is active, render a monospace `<textarea>` instead of `<input type="password">`, while retaining the full Vault/OpenBao `secret://` picker modal and live `testSecretResolve` check.
- Extend `warpgate-web/src/admin/config/targets/remote_browser/Options.svelte` with an **Egress authentication** section:
  - Initialize `options.egressAuth ??= { http: { kind: 'None' } }` in `$effect`.
  - HTTP authentication selector (`None`, `Basic`, `Bearer`, `Custom headers`) using `SecretRefInput` for `password`, `token`, and each custom header's `value` (passing `intendedUsage={{ kind: 'Target', id, name }}` and `disabled={!$adminPermissions.targetsEdit}`).
  - Optional mTLS client certificate toggle (`clientCertificate`) with `<textarea>` for PEM `certificate` and `<SecretRefInput multiline={true} ... />` for `privateKey`.
  - Contextual warning banner if `options.url` does not start with `https://` when `egressAuth` is active.

## 6. Residual Risks & Honest Boundaries

- **Upstream credential reflection**: If the target web application itself echoes incoming `Authorization` / custom headers into an HTML or JSON response body readable by the guest page, Warpgate cannot prevent the application from disclosing its own received headers.
- **Post-authentication session cookies**: If the upstream target exchanges Basic/Bearer/mTLS auth for a browser session cookie (`Set-Cookie`), that cookie resides inside the ephemeral Kata microVM's Chromium profile for the session lifetime and is destroyed when the microVM is torn down (never accessible on the operator's workstation).
- **Single `target_origin` scope**: Subdomains (e.g. `api.app.internal` when `target_origin` is `https://app.internal`) do NOT receive credentials; wildcard injection is intentionally disallowed to prevent cross-subdomain credential leakage.
- **HTTP/1.1 fallback on `target_origin`**: When HTTP header injection is enabled, `target_origin` traffic uses HTTP/1.1 via symmetric ALPN negotiation; targets requiring HTTP/2-only are out of scope for Vague 2.1.

## 7. Git & Delivery Strategy (`paperclip-dev` & `paperclip-qa`)

1. Branch `feat/rbi-egress-auth` cleanly from `origin/integration/v032` (`698531e4`) in a dedicated worktree.
2. Deliver Tranches `2.1.a`, `2.1.b`, and `2.1.c` on `origin/feat/rbi-egress-auth` with zero OpenSpec artifacts (`openspec/`, `.openspec*`, `.gitignore` changes) in any commit.
3. Run full Rust test suite (`warpgate-common`, `warpgate-core`, `warpgate-admin`, `warpgate-rbi`, `warpgate-protocol-http`, `warpgate-resources`), OpenAPI + `gitops-schema.json` regeneration, `svelte-check`, and `vite build`.
4. Submit `origin/feat/rbi-egress-auth` for independent `paperclip-qa` security/architecture audit (`PASS`, 0 CRITICAL/HIGH/MEDIUM).
5. Converge `feat/rbi-egress-auth` onto `origin/integration/v032` only after `PASS`; never push to `upstream` (`warp-tech/warpgate`) and never modify Draft PR #3090 (`origin/feat/authzen-native-admission`).
