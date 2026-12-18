## ADDED Requirements

### Requirement: Single YAML configuration source and zero process-global AuthZEN state
Warpgate SHALL configure external target authorization exclusively through `WarpgateConfigStore.authorization` in `warpgate.yaml`, validated fail-fast at startup (`load_config` / `warpgate check` and `Services::new`), and injected as an immutable service owned by `Services`. Hot-path authorization code SHALL NOT read AuthZEN environment variables or process-global mutable singletons.

#### Scenario: Startup constructs an immutable authorizer with an isolated HTTP pool
- **WHEN** `Services::new` initializes with a valid `authorization` section in `warpgate.yaml`
- **THEN** Warpgate SHALL validate endpoints, scheme rules, vocabulary, headers, credentials, and approval TTL once at startup, construct an immutable `Arc<TargetAuthorizer>` owning its dedicated `AuthzenClient` connection pool, and store it directly on `Services` without mutating any `static` global or calling `std::env::var_os` during request handling

#### Scenario: Legacy AuthZEN environment variables have no effect
- **WHEN** legacy environment variables such as `WARPGATE_AUTHZEN_*`, `WARPGATE_HTTP_AUTHZEN_*`, `WARPGATE_SSH_AUTHZEN_*`, `WARPGATE_AUTHZEN_DENY_UNCOVERED_PROTOCOLS`, or `WARPGATE_AUTHZEN_APPROVAL_TTL_SECS` are set in the process environment
- **THEN** target authorization SHALL ignore them completely (no `AuthzenEnvConfig`, `AuthzenEnvKeys`, or env-based fallback exists in the codebase)

#### Scenario: Parallel Rust tests run without global state interference
- **WHEN** multiple `Services` instances with different `AuthorizationConfig` values (`local` and `external`, distinct mock PDP URLs) execute concurrently in the same test process
- **THEN** each instance SHALL use only its own injected `Arc<TargetAuthorizer>` with zero cross-test pollution and without requiring any global reset helper

### Requirement: Binary authorization mode (`local` vs `external`) with fail-closed rejection of `hybrid`
`AuthorizationMode` SHALL support exactly two modes: `local` (default) and `external`. Legacy configurations specifying `mode: hybrid` SHALL be rejected fail-closed at configuration load and startup rather than silently falling back to `local`.

#### Scenario: Legacy `mode: hybrid` configuration fails closed at startup
- **WHEN** `warpgate.yaml` specifies `authorization.mode: hybrid`
- **THEN** `load_config`, `warpgate check`, and `Services::new` SHALL fail with an explicit error stating that `hybrid` mode has been removed and instructing the operator to choose `local` or `external`, and Warpgate SHALL NOT start or fall back to `local`

#### Scenario: Incomplete `mode: external` configuration fails fast at startup
- **WHEN** `warpgate.yaml` specifies `authorization.mode: external` without a valid `authorization.authzen` block (missing `evaluation_endpoint`, missing/empty credential, invalid URL scheme without `allow_insecure_http`, invalid vocabulary, out-of-range `native_approval_ttl_seconds`, or missing listing endpoint if required)
- **THEN** startup validation SHALL fail closed with an actionable configuration error before binding listeners

#### Scenario: Local mode preserves upstream RBAC with zero PDP calls
- **WHEN** `authorization` is omitted or `authorization.mode: local` is configured
- **THEN** Warpgate SHALL evaluate target listing and opening exclusively via local `ConfigProvider` roles and SHALL NOT instantiate an `AuthzenClient` or contact any external PDP

#### Scenario: External mode separates target access from bastion administration
- **WHEN** `authorization.mode: external` is configured
- **THEN** target listing and opening SHALL ignore local `target_roles`, `Services::close_sessions_without_role_access` SHALL be a no-op, bastion `admin_roles` SHALL remain strictly local, and `GET /@warpgate/api/info` SHALL report `authorization_mode: "external"` to authenticated admins so the Admin UI hides local access-role controls and displays the external-mode banner

### Requirement: Provider-agnostic custom headers and safe migration from OpenFGA-specific fields
`AuthzenYamlConfig` SHALL replace OpenFGA-specific `model_id` and `model_id_header` fields with a generic `headers` map validated at startup and redacted from debug output and logs. Legacy `model_id` or `model_id_header` keys SHALL be rejected fail-closed at startup.

#### Scenario: Custom provider headers transmitted and redacted
- **WHEN** `authorization.authzen.headers` configures custom HTTP headers (for example `Openfga-Authorization-Model-Id` or a tenant header)
- **THEN** `AuthzenClient` SHALL send those headers on every evaluation, resource-search, and batch-evaluations HTTP request, and SHALL redact header values in `Debug` formatting and structured logs

#### Scenario: Reserved HTTP headers rejected at startup
- **WHEN** `authorization.authzen.headers` contains a reserved header name (`authorization`, `content-type`, `host`, `content-length`, `transfer-encoding`, `connection`, `te`, `upgrade`, case-insensitive), an invalid HTTP header name/value, or an empty value
- **THEN** startup configuration validation SHALL fail closed before constructing `AuthzenClient`

#### Scenario: Legacy `model_id` or `model_id_header` rejected fail-closed
- **WHEN** an existing `warpgate.yaml` still contains `authorization.authzen.model_id` or `authorization.authzen.model_id_header`
- **THEN** configuration loading SHALL fail closed with a migration error pointing to `authorization.authzen.headers` rather than silently ignoring the keys and evaluating against an unpinned PDP model

### Requirement: Centralized `TargetAuthorizer` boundary in `warpgate-core` with compile-time anti fail-open guarantees
All eight Warpgate protocols (`Http`, `Ssh`, `MySql`, `Postgres`, `Kubernetes`, `Vnc`, `Rdp`, `RemoteBrowser`) and both target discovery entrypoints (`GET /@warpgate/api/targets` and the native SSH target menu) SHALL authorize through a single `TargetAuthorizer` component in `warpgate-core` owned by `Services`. Constructing a `TargetAuthorization` outside `warpgate-core::authorization` (and ticket admission) SHALL remain impossible at compile time.

#### Scenario: Protocol admission passes through one core boundary
- **WHEN** any protocol (`Http`, `Ssh`, `MySql`, `Postgres`, `Kubernetes`, `Vnc`, `Rdp`, or `RemoteBrowser`) admits a target connection or browser client session
- **THEN** it SHALL call `services.authorizer` with an explicit `AuthorizationProofSource` (`HttpSession`, `NativeTargetApproval`, or `NativeMenuApproval`), and `TargetAuthorizer` SHALL resolve `Local` RBAC or execute fail-closed `External` PDP evaluation with pre- and post-call identity binding checks before minting a `TargetAuthorization`

#### Scenario: Compile-time prevention of fail-open bypass
- **WHEN** a protocol entrypoint in `mode: external` fails to present a valid `AuthorizationProofSource` or receives a PDP denial or operational error
- **THEN** `TargetAuthorizer` SHALL NOT construct a `TargetAuthorization` (or promote any `PendingExternalAuthorization`), making it impossible at compile time to pass an unauthorized target into `admit_target_session` or `start_target_session`

#### Scenario: Removal of duplicated admission modules and cross-crate coupling
- **WHEN** the P1 centralization refactoring is complete
- **THEN** `warpgate-core/src/approvals/authzen.rs`, `warpgate-protocol-http/src/authzen_admission.rs`, and `warpgate-protocol-ssh/src/authzen_admission.rs` SHALL be replaced by `warpgate-core/src/authorization/`, `warpgate-web-ssh` SHALL NOT re-export any symbol from `warpgate-protocol-ssh`, and `Services::create_auth_state` SHALL NOT take an `allow_web_approval_bypass` boolean parameter

#### Scenario: Unified target discovery preserves gateway and portal error contracts
- **WHEN** `GET /@warpgate/api/targets` or the SSH interactive target menu lists targets in `mode: external`
- **THEN** `TargetAuthorizer::list_authorized_target_ids` SHALL query the complete inventory from `ConfigProvider::list_targets`, apply AuthZEN Resource Search or Batch Evaluations with bounded pagination (`page_limit`, `max_pages`, `max_results`) and pre-/post-call identity freshness verification, intersect with live inventory before fuzzy filtering, and map failures on HTTP to the exact contract `401` (expired/changed OIDC session), `403` (missing OIDC identity), or `503` (PDP unavailable) without ever disclosing an unfiltered list

### Requirement: Preservation of delayed admin-approval, same-origin logout, and RBI × AuthZEN security invariants
Centralizing authorization in `warpgate-core` and removing `hybrid` mode SHALL strictly preserve all security invariants established in `MEA-38` (`I1`–`I5`), `MEA-39` (`SO-01`–`SO-26`), and `integration/v032` RBI × AuthZEN integration.

#### Scenario: Revalidate-Before-Register holds across all protocols after delayed admin approval
- **WHEN** a session waits for administrator approval in `local` or `external` mode and during the wait the user is deleted/locked, a local role is revoked (`local`), the target is deleted or any target option mutates, `web_clients_enabled` is disabled, the parent HTTP session logs out, OIDC claims expire, or the PDP flips to `deny` / `503` (`external`)
- **THEN** `TargetAuthorizer::revalidate_target_authorization` (invoked before `register_approved_target_session` and `handle.confirm()`) SHALL deny the session, invalidate any remembered admin approval (`match_digest = NULL`, `scope = Once`), discard provisional `UserSession` rows via `discard_if_provisional`, leave zero `TargetSession` rows and zero `TargetSessionStarted` audit events, and drain `SessionPhase::Closed { reason: Error }` on attached web-client WebSockets

#### Scenario: Immediate web-client and RBI session termination on logout
- **WHEN** an authenticated browser user triggers local logout, SSO Single Logout, or OIDC Back-Channel Logout while Web-SSH, Web-Desktop, or Web-RBI sessions are active
- **THEN** Warpgate SHALL immediately close all associated child web-client sessions cluster-wide and destroy active RBI microVMs while leaving other users' concurrent sessions unaffected

#### Scenario: RBI targets use the central authorization boundary with zero ad-hoc wiring
- **WHEN** a user lists or launches a `RemoteBrowser` target via `GET /@warpgate/api/targets` or `POST /@warpgate/api/web-rbi/sessions`
- **THEN** both listing and session creation/post-approval revalidation SHALL route through `services.authorizer` identically to `Web-SSH` and `Web-Desktop`, with zero RBI-specific AuthZEN branching outside `warpgate-core::authorization`

### Requirement: Modular AuthZEN client layout and deterministic multi-OS CI verification
`warpgate-common/src/authzen` SHALL be decomposed into cohesive submodules (`mod.rs`, `types.rs`, `client.rs`, `tests/`) and all Rust and Python AuthZEN tests SHALL pass deterministically on Linux and Windows using `warpgate.yaml` configuration.

#### Scenario: Deterministic transport vs timeout classification on Windows and Linux
- **WHEN** `warpgate-common::authzen::tests::distinguishes_http_transport_and_timeout_failures` executes on `x86_64-windows` or Linux
- **THEN** the transport-error case SHALL trigger an immediate deterministic connection drop/reset (without relying on OS loopback SYN-retry timing) and assert `AuthzenClientError::Transport(_)` while the slow-listener case asserts `AuthzenClientError::Timeout`

#### Scenario: Python E2E suites drive AuthZEN exclusively via `warpgate.yaml`
- **WHEN** `tests/test_http_authzen.py` and `tests/test_ssh_authzen.py` execute
- **THEN** every test fixture SHALL configure `authorization` via `warpgate.yaml` (`config_patch`) with zero `WARPGATE_*AUTHZEN*` environment variables, verify absent `groups` claim (`[]`) vs malformed/missing OIDC claims cleanly, and verify SSH `native_approval_ttl_seconds` reuse with mandatory per-dial PDP re-evaluation
