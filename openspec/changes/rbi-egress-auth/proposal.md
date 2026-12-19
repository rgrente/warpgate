# Proposal: RBI Host-Side Egress Credential & mTLS Injection (`2.1`)

## Why

Privileged internal web consoles (admin portals, cloud/hypervisor UIs, network appliances, legacy Basic/API-key or mTLS-gated dashboards) often authenticate operators with shared break-glass credentials, static tokens, or client X.509 certificates. Exposing those secrets directly to the operator's browser or injecting them into the guest Chromium microVM violates core PAM "zero-secret-exposure" guarantees: a compromised guest renderer or malicious browser script could exfiltrate credentials, and operators could copy or reuse them outside Warpgate.

Because Warpgate's RBI architecture already routes all guest egress through the Warpgate-resident Rust `EgressProxy` (`warpgate-rbi`) — for both local UDS and remote QUIC+mTLS broker workers — and supports per-session selective TLS termination on `target_origin` via an ephemeral `SessionTlsCa`, Warpgate can inject HTTP credentials (`Basic`, `Bearer`, custom headers) and/or upstream mTLS client certificates strictly on the host side for `target_origin`, without ever delivering any secret material to the end-user browser, the runtime broker (`warpgate-rbi-broker`), or the Kata guest microVM.

## Target Stream & Git Lineage

- **Target stream**: `rgrente/warpgate` (`origin`) converged `v0.32.0+` integration lineage (`integration/v032`, baseline `698531e4`, post-AuthZEN Core Refactoring Slices 1–5), implemented on an isolated feature branch (`feat/rbi-egress-auth`) branched from `origin/integration/v032` and converged onto `origin/integration/v032` only after independent security QA `PASS`.
- **Upstream & PR #3090 boundary**: Strictly fork-only (`origin`). **Zero writes to `warp-tech/warpgate` (`upstream`)**, **zero OpenSpec artifacts in code repositories**, and **no modifications to Draft PR #3090** (`origin/feat/authzen-native-admission`).

## What Changes

- Extend `TargetRemoteBrowserOptions` (`warpgate-common/src/config/target.rs`) with an opt-in `egress_auth: RemoteBrowserEgressAuth` configuration supporting:
  - HTTP authentication (`none` | `basic` | `bearer` | `headers` in Serde/GitOps; `None` | `Basic` | `Bearer` | `Headers` in OpenAPI `Union` discriminator) backed by `MaybeSecretRef` (encrypted inline `StoredSecret` or external Vault/OpenBao `secret://` references via `SecretBackendRegistry`).
  - Optional upstream mTLS client certificate authentication (`client_certificate: Option<RemoteBrowserMtlsAuth>`, PEM certificate chain + `MaybeSecretRef` private key, mirroring `KubernetesTargetCertificateAuth`).
  - Both modes composable simultaneously (e.g. mTLS + Bearer/Basic/custom header on `target_origin`).
- Wire `TargetRemoteBrowserOptions` into `TargetSecrets` / `StoredSecrets::redact()` and `TargetRemoteBrowserOptions::redact_credentials()` so all inline secrets, malformed refs, and private keys are encrypted at rest and redacted, `client_certificate.certificate` PEM is cleared in redacted views/snapshots, `Basic.username`, custom header names, and `secret://` references remain visible, and zero secret material leaks into `TargetSession` snapshots, API responses, GitOps diffs, logs, or `GuestSessionConfig`.
- Enforce strict write-time validation (`warpgate-common` + `warpgate-core/src/resources/targets.rs` + `ResourceError::InvalidEgressAuth` -> `400 Bad Request` in `warpgate-admin/src/api/targets.rs`), handling unchanged encrypted envelopes (`enc:v1:...`) transparently on target edits via `StoredSecret::reveal()`.
- Resolve `egress_auth` secrets strictly inside Warpgate **after** `TargetAuthorizer` admission and any admin approval / post-approval revalidation succeed (in both `local` and `external` AuthZEN modes), passing `ResolvedEgressAuth` into `RbiSandboxLauncher` (covering both `LocalUds` and `RemoteQuic` broker workers), failing closed before `broker.spawn_session` if any secret reference fails to resolve or any PEM/key is malformed.
- Extend `EgressPolicy::should_terminate_tls`, `SessionTlsCa`, and `EgressProxy` (`warpgate-rbi/src/{policy,tls_ca,proxy}.rs`) so that **strictly for exact `origin == target_origin` over HTTPS**:
  - Upstream TLS preserves full server verification (`self.tls.verification()`, including custom `tls.ca`) unless `tls.verify == false`, and attaches the resolved mTLS client certificate via `warpgate_tls::set_client_certificate`.
  - When HTTP credential injection is configured, `EgressProxy` forces ALPN `http/1.1` symmetrically on both downstream and upstream TLS handshakes, validates every HTTPS/1.1 request against `target_origin` (exact single `Host == target_origin` with HTTPS default port 443, rejecting cross-origin absolute-URIs, nested `CONNECT`, `Upgrade: h2c`, duplicate `Content-Length`, `TE`+`CL`, and chunked trailer collisions), strips hop-by-hop/`Connection`-nominated and guest-supplied colliding headers before appending Warpgate-managed headers (including on validated `GET` `Upgrade: websocket` -> `101` handshakes), and never injects on any other allowlisted origin (IdP, assets, subdomains, or cross-origin redirects).
- Emit secret-free structured audit events (`rbi_egress_auth_configured`, `rbi_egress_auth_failed`) and extend the admin target UI (`warpgate-web/src/admin/config/targets/remote_browser/Options.svelte`, plus optional `multiline` mode on `SecretRefInput.svelte`), admin OpenAPI/TS schemas, and `gitops-schema.json`.

## Capabilities

### New Capabilities

- `rbi-egress-auth`: host-side HTTP credential and upstream mTLS client-certificate injection strictly scoped to an RBI target's exact `target_origin`, with zero secret material exposed to the user browser, runtime broker, or guest microVM.

### Modified Capabilities

- None promoted directly; builds on the active `remote-browser-access` capability (`EgressProxy`, `TargetRemoteBrowserOptions`, `SessionTlsCa`) and `TargetAuthorizer` (`local` and `external` AuthZEN modes) without altering existing `Http`, `Vnc`, `Rdp`, `Ssh`, `Kubernetes`, `MySql`, or `Postgres` targets.

## Out of Scope

- Automated HTML form-fill / DOM password autofill inside the guest browser (intentionally excluded because DOM injection places credentials inside the untrusted guest renderer).
- Dynamic OAuth2/OIDC token exchange, Kerberos/NTLM/SPNEGO negotiation, or multi-origin credential maps (only exact `target_origin` is eligible in Vague 2.1).
- Plaintext `http://` credential injection (rejected fail-closed; `egress_auth` requires an `https://` `target_origin` and `tls.mode != Disabled`).
- Protection against an upstream target application that intentionally echoes back incoming `Authorization` headers in its HTML/JSON response body (documented residual boundary).
- Any modification to `warp-tech/warpgate` (`upstream`) or Draft PR #3090.

## Impact

- `warpgate-common`: `RemoteBrowserEgressAuth`, `RemoteBrowserHttpAuth`, `RemoteBrowserMtlsAuth`, `TargetSecrets`, `StoredSecrets::redact()`, `TargetRemoteBrowserOptions::redact_credentials()`, shared egress-auth validator.
- `warpgate-core` & `warpgate-admin`: `ResourceError::InvalidEgressAuth`, `targets::validate_remote_browser_options`, `400 Bad Request` API mapping (`options.egress_auth`), `gitops-schema.json` regeneration (`config-schema.json` untouched).
- `warpgate-rbi`: admission-time secret resolution via `Services::secret_backends` (`manager.rs`), `ResolvedEgressAuth` with `zeroize` + `sha2` (`Cargo.toml`, `policy.rs`), upstream verified/mTLS `ClientConfig` and ALPN `http/1.1` `ServerConfig` (`tls_ca.rs`), terminated-TLS HTTPS/1.1 + WS `101 Upgrade` header-injection proxy (`proxy.rs`), secret-free audit events (`audit.rs`).
- `warpgate-web`: admin OpenAPI & TS client regeneration, `SecretRefInput.svelte` (`multiline` support for PEM private keys), `Options.svelte` egress authentication editor.
- `warpgate-rbi-broker` & guest OCI image: **zero changes required** (guest already installs `SessionTlsCa` via `GuestSessionConfig.custom_ca_pem`).
