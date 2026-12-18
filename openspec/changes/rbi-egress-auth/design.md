# Design: RBI Host-Side Egress Credential & mTLS Injection (`2.1`)

## Baseline & Architectural Alignment

- **Codebase baseline**: `integration/v032` (`32c01176`).
- **Existing seams reused**:
  - `TargetRemoteBrowserOptions` & `TargetSecrets` / `StoredSecrets` (`warpgate-common/src/config/target.rs:354,1000-1072`).
  - `MaybeSecretRef` & `SecretResolver` / `SecretBackendRegistry` (`warpgate-common/src/secrets.rs`, `warpgate-core/src/secret_backend_registry.rs`).
  - `warpgate_tls::{configure_tls_connector, set_client_certificate}` (`warpgate-tls/src/rustls_helpers.rs:379,422`).
  - `EgressProxy`, `EgressPolicy`, `SessionTlsCa`, and the hardened HTTP/1.1 framing parser (`warpgate-rbi/src/{proxy,policy,tls_ca}.rs`).
  - Active target-change revocation (`Services::close_sessions_for_target` on target update/delete and GitOps sync).
- **Zero broker/guest changes**: `warpgate-rbi-broker` and `warpgate-rbi-guest` remain completely unaware of `egress_auth`. The guest receives only the public PEM certificate of `SessionTlsCa` through the existing `GuestSessionConfig.custom_ca_pem` field (identical to `tls.verify == false`).

## 1. Configuration Schema & Secret Storage (`warpgate-common`)

Add `#[serde(default)] pub egress_auth: RemoteBrowserEgressAuth` to `TargetRemoteBrowserOptions`:

```rust
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Default, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserEgressAuth {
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

pub struct RemoteBrowserBasicAuth {
    pub username: String,
    pub password: MaybeSecretRef,
}

pub struct RemoteBrowserBearerAuth {
    pub token: MaybeSecretRef,
}

pub struct RemoteBrowserInjectedHeader {
    pub name: String,
    pub value: MaybeSecretRef,
}

pub struct RemoteBrowserCustomHeadersAuth {
    pub headers: Vec<RemoteBrowserInjectedHeader>,
}

pub struct RemoteBrowserMtlsAuth {
    #[schemars(with = "String")]
    pub certificate: Secret<String>,
    pub private_key: MaybeSecretRef,
}
```

### Schema & Validation Invariants

1. **HTTPS-only enforcement**: If `egress_auth.is_configured()` (`http != None || client_certificate.is_some()`), target validation MUST require `options.url` to parse with `scheme == "https"`. Plaintext `http://` targets with `egress_auth` are rejected at config/API validation AND fail-closed at session admission.
2. **Forbidden header blocklist**: For `RemoteBrowserCustomHeadersAuth`:
   - Enforce `1..=16` headers, case-insensitive uniqueness (reject duplicate header names).
   - Header `name` MUST be a valid RFC 9110 token (`http::header::HeaderName`) and MUST NOT match framing, routing, hop-by-hop, or proxy control headers:
     `host`, `content-length`, `transfer-encoding`, `connection`, `keep-alive`, `proxy-connection`, `proxy-authorization`, `proxy-authenticate`, `te`, `trailer`, `upgrade`, `sec-websocket-key`, `sec-websocket-version`, `sec-websocket-accept`, `sec-websocket-extensions`, `expect`, `x-forwarded-for`, `x-forwarded-host`, `x-forwarded-proto`, `forwarded`.
   - Reject any CR (`\r`), LF (`\n`), or NUL (`\0`) in `username`, resolved password/token, or resolved header values (preventing CRLF header injection).
3. **mTLS validation**: `client_certificate.certificate` MUST contain at least one valid X.509 PEM certificate (validated via `rustls_pemfile` / `warpgate_tls`); `private_key` MUST be non-empty (inline PEM or valid `secret://` reference).
4. **Encryption & Redaction**:
   - `impl TargetSecrets for TargetRemoteBrowserOptions` returns mutable refs to all `MaybeSecretRef` fields (`password`, `token`, every `header.value`, `client_certificate.private_key`). This automatically integrates with DB at-rest encryption, Vault/OpenBao `secret_references()` inspection, and `StoredSecrets::redact()`.
   - `TargetRemoteBrowserOptions::redact_credentials()` clears `client_certificate.certificate` (replacing with empty `Secret::default()`) and `Basic.username`? Wait: keep `Basic.username` visible (matching `TargetSSHOptions.username` / `TargetMySqlOptions.username`), while ensuring `password`, `token`, custom header `value`s, and `private_key` are redacted by `StoredSecrets::redact()`, and `certificate` PEM is cleared/redacted only if considered sensitive or preserved as public cert while `private_key` is always redacted (matching `KubernetesTargetCertificateAuth`, where `certificate` is `Secret<String>` and `private_key` is `MaybeSecretRef`). Explicitly clear `Secret<String>` fields in `redact_credentials()` so no certificate or credential leaks into `TargetSession` snapshots.
   - OpenAPI note: avoid doc-comments or `#[oai(default)]` directly on enum/union fields where `typescript-fetch` wraps in `allOf` (per existing `target.rs:296` invariant).

## 2. Admission-Time Secret Resolution (`warpgate-rbi/src/manager.rs`)

- Inside `drive_admitted_session` (which has `&Services`, including `services.secret_backends`), resolve `options.egress_auth` into an in-memory `ResolvedEgressAuth` **before** spawning the microVM:
  - Resolve each `MaybeSecretRef` via `maybe_ref.resolve(&services.secret_backends).await`.
  - For `Basic`: validate no `\r`/`\n`/`\0` in username or password; precompute `Authorization: Basic <base64(user:pass)>` stored inside `Secret<String>`.
  - For `Bearer`: validate no `\r`/`\n`/`\0` and non-empty token; precompute `Authorization: Bearer <token>` stored inside `Secret<String>`.
  - For `Headers`: validate each resolved header value against RFC 9110 `HeaderValue` (no `\r`/`\n`/`\0`), store `(HeaderName, Secret<String>)`.
  - For `ClientCertificate`: parse PEM certificate chain + resolved private key via `warpgate_tls::set_client_certificate` into a ready-to-use upstream `Arc<rustls::ClientConfig>` (also computing the leaf cert SHA-256 fingerprint for audit metadata).
- **Fail-closed on resolution error**: If Vault/OpenBao is unreachable, path is denied, secret is missing, or PEM/key parsing fails, emit `rbi_egress_auth_failed` (reason code only, zero secret values), abort session admission with an error before calling `broker.spawn_session`, and never fall back to unauthenticated egress.
- **No persistence or guest transit**: `ResolvedEgressAuth` lives strictly inside the session's `EgressProxy` (`Arc<EgressPolicy>`) in Warpgate memory and is dropped (zeroized via `Secret` / `zeroize`) as soon as `UdsEgressHandle::shutdown()` or remote egress router cleanup completes.
- **Active revocation on credential rotation/edit**: Because editing a target calls `Services::close_sessions_for_target(target_id)` (Tranche 3.1), modifying or removing `egress_auth` immediately revokes all active RBI sessions for that target and destroys their microVMs.

## 3. Selective TLS Termination & Upstream Verification (`warpgate-rbi/src/{policy,tls_ca,proxy}.rs`)

### Critical Security Invariant: Do NOT weaken upstream server TLS verification

Currently, `EgressPolicy::should_terminate_tls(&origin)` is `!self.tls.verify && *origin == self.target_origin`, and `proxy.rs:289` unconditionally calls `build_insecure_upstream_client_config()`.
With `egress_auth`, TLS termination is now triggered in **two independent cases**, strictly when `*origin == self.target_origin` (exact scheme `https`, exact canonical host, exact port):

```rust
pub fn should_terminate_tls(&self, origin: &NormalizedOrigin) -> bool {
    *origin == self.target_origin
        && (!self.tls.verify || self.resolved_auth.requires_tls_termination())
}
```

Upstream `ClientConfig` construction MUST respect `self.tls.verify` and `self.tls.ca`:
- If `self.tls.verify == true`: use `ServerVerification::Roots { extra_roots: self.tls.ca.as_deref().map(str::as_bytes) }` via `warpgate_tls::configure_tls_connector`.
- If `self.tls.verify == false`: use `ServerVerification::Skip` (ONLY on `target_origin`, preserving the existing scoped-TLS invariant).
- If `client_certificate` is configured: attach the resolved certificate chain & private key using `warpgate_tls::set_client_certificate(...)`.
- If HTTP header injection is active: set `upstream_tls_config.alpn_protocols = vec![b"http/1.1".to_vec()]` AND `downstream_server_config.alpn_protocols = vec![b"http/1.1".to_vec()]` so neither Chromium nor upstream upgrades the terminated tunnel to HTTP/2 (avoiding silent bypass of HTTP/1.1 header injection).

### Request Pipeline Inside Terminated `target_origin` Tunnel

Two distinct modes inside `handle_connect` when `should_terminate_tls(&origin)` is `true`:

1. **mTLS-only or `tls.verify == false` without HTTP auth**:
   - Perform upstream TLS handshake (with optional mTLS client cert and proper server verification) and downstream TLS handshake (with `SessionTlsCa` leaf cert for `origin.host`).
   - Run `tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_tls)` (supports HTTP/1.1, HTTP/2, WebSockets transparently).
2. **HTTP auth active (`Basic`, `Bearer`, or `Headers`), optionally combined with mTLS**:
   - Force ALPN `http/1.1` on both `downstream_server_config` and `upstream_tls_config`.
   - Run a dedicated `handle_terminated_http_tunnel(client_tls, upstream_tls, &origin)` loop reusing `proxy.rs`'s hardened RFC 9112 HTTP/1.1 parser:
     - **Per-request origin verification**:
       - Require exactly one `Host` header whose normalized `host:port` matches `self.policy.target_origin` (reject mismatches with `403` + `rbi_egress_blocked`).
       - If request-target is an absolute-URI, verify its parsed origin equals `self.policy.target_origin` and rewrite to origin-form; reject any cross-origin request-target with `403`.
     - **Anti-smuggling framing checks**:
       - Reuse `determine_request_framing()` (reject duplicate `Content-Length`, `Transfer-Encoding` + `Content-Length` conflict, unknown transfer codings, bare `\r`/`\n` chunk extensions).
       - Force `Connection: close` on non-Upgrade requests (1 request per TLS tunnel, matching `handle_http` anti-smuggling posture) OR cleanly close after response completion so pipelined smuggling across requests is impossible.
     - **Deterministic header injection & collision overwrite**:
       - Strip ALL guest-supplied headers matching any injected header name (case-insensitive) BEFORE appending the Warpgate-managed header(s). A compromised guest can never smuggle a second `Authorization` header or override the injected secret.
     - **WebSocket Upgrade support (`Upgrade: websocket` + `Connection: ... upgrade ...`)**:
       - Inject configured credentials on the HTTP/1.1 Upgrade request to `target_origin`.
       - Read the upstream response head; if status is `101 Switching Protocols`, forward response headers to `client_tls` and switch directly to `tokio::io::copy_bidirectional(&mut client_tls, &mut upstream_tls)`.
       - Otherwise forward normal HTTP response and close.
     - **Non-`target_origin` isolation**:
       - Every CONNECT to an IdP, CDN, asset origin, or cross-origin `302 Location` target has `*origin != self.target_origin`. Therefore `should_terminate_tls` returns `false`, the tunnel remains an end-to-end pass-through TLS stream, and **zero credentials or client certificates are ever sent** to those origins.

## 4. Secret-Free Audit Trail (`warpgate-rbi/src/audit.rs`)

Add structured audit events (`tracing::info!(target: "audit", ...)`):
- `rbi_egress_auth_configured` (emitted once at session admission when `egress_auth` is active):
  - Fields: `session_id`, `user_id`, `target_id`, `target_name`, `destination_host` (sanitized `target_origin`), `http_auth_mode` (`"none" | "basic" | "bearer" | "headers"`), `injected_header_names` (sorted lowercase names only, e.g. `["authorization"]` or `["x-api-key"]`), `mtls_enabled` (`bool`), `mtls_cert_sha256` (optional hex fingerprint of client leaf cert).
  - Strictly excludes: passwords, tokens, header values, PEM private keys, cookies, URL paths/queries.
- `rbi_egress_auth_failed` (emitted on admission secret-resolution error, invalid PEM/key, or upstream mTLS handshake failure):
  - Fields: `session_id`, `user_id`, `target_id`, `target_name`, `destination_host`, `reason` (`"secret_resolution_failed" | "invalid_credential_format" | "invalid_client_certificate" | "insecure_target_scheme" | "upstream_mtls_handshake_failed"`).

## 5. Residual Risks & Honest Boundaries

- **Upstream credential reflection**: If the target web application itself echoes incoming `Authorization` / custom headers into an HTML or JSON response body readable by the guest page, Warpgate cannot prevent the application from disclosing its own received headers.
- **Post-authentication session cookies**: If the upstream target exchanges Basic/Bearer/mTLS auth for a browser session cookie (`Set-Cookie`), that cookie resides inside the ephemeral Kata microVM's Chromium profile for the session lifetime and is destroyed when the microVM is torn down (never accessible on the operator's workstation).
- **Single `target_origin` scope**: Subdomains (e.g. `api.app.internal` when `target_origin` is `https://app.internal`) do NOT receive credentials; wildcard injection is intentionally disallowed to prevent cross-subdomain credential leakage.
- **HTTP/1.1 fallback on `target_origin`**: When HTTP header injection is enabled, `target_origin` traffic uses HTTP/1.1 via ALPN negotiation; targets requiring HTTP/2-only (rare for browser web apps; gRPC-web typically supports HTTP/1.1) are documented as out of scope for Vague 2.1.
