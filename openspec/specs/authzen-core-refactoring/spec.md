# authzen-core-refactoring Specification

## Purpose

Defines Warpgate's centralized, YAML-only (`warpgate.yaml`), singleton-free binary (`local` vs `external`) target authorization architecture (`warpgate-core::authorization::TargetAuthorizer` and modular `warpgate-common::authzen`), enforcing compile-time fail-closed target admission, post-approval revalidation, bounded target discovery, strict ticket/API-token boundaries, and unified structured audit events across all protocols.

## Requirements

### Requirement: Single YAML configuration source, zero process-global AuthZEN state, and explicit reload warning
Warpgate SHALL configure external target authorization exclusively through `WarpgateConfigStore.authorization` in `warpgate.yaml` (zero AuthZEN env vars), validated fail-fast at startup and injected as an immutable `Arc<TargetAuthorizer>` on `Services`. Hot-path code SHALL NOT read env vars or process-global singletons, and `watch_config` SHALL warn explicitly when `authorization` changes on disk.

#### Scenario: Startup constructs an immutable authorizer with an isolated HTTP pool
- **WHEN** `Services::new` initializes with a valid `authorization` section in `warpgate.yaml`
- **THEN** Warpgate SHALL validate endpoints, scheme rules, listing endpoint presence, vocabulary, headers, `forward_claims`, credentials, and approval TTL once at startup, construct an immutable `Arc<TargetAuthorizer>` owning its dedicated `AuthzenClient` connection pool, and store it directly on `Services` without mutating any `static` global or calling `std::env::var_os` during request handling

#### Scenario: Legacy AuthZEN environment variables and `bearer_token_env` have no effect
- **WHEN** legacy environment variables such as `WARPGATE_AUTHZEN_*`, `WARPGATE_HTTP_AUTHZEN_*`, `WARPGATE_SSH_AUTHZEN_*`, `WARPGATE_AUTHZEN_DENY_UNCOVERED_PROTOCOLS`, or `WARPGATE_AUTHZEN_APPROVAL_TTL_SECS` are set in the process environment
- **THEN** target authorization SHALL ignore them completely (no `AuthzenEnvConfig`, `AuthzenEnvKeys`, `bearer_token_env`, or env-based fallback exists in the codebase)

#### Scenario: `watch_config` warns explicitly when `authorization` changes on disk
- **WHEN** `watch_config` reloads `warpgate.yaml` and detects `old.store.authorization != new.store.authorization`
- **THEN** `Services.authorizer` SHALL remain immutable with the startup configuration AND `watch_config` SHALL emit both a `warn!` log entry and `emit_runtime_warning` stating that a Warpgate restart is required for `authorization` changes to take effect

#### Scenario: Parallel Rust tests run without global state interference
- **WHEN** multiple `Services` instances with different `AuthorizationConfig` values (`local` and `external`, distinct mock PDP URLs) execute concurrently in the same test process
- **THEN** each instance SHALL use only its own injected `Arc<TargetAuthorizer>` with zero cross-test pollution and without requiring any global reset helper

### Requirement: Binary authorization mode (`local` vs `external`) with fail-closed startup validation
`AuthorizationMode` SHALL support only `local` (default) and `external`, rejecting `mode: hybrid` fail-closed at startup. In `mode: external`, startup validation SHALL require a non-empty `bearer_token` and at least one listing endpoint (`resource_search_endpoint` or `evaluations_endpoint`), while `deny_uncovered_protocols` SHALL be removed from `AuthzenYamlConfig`.

#### Scenario: Legacy `mode: hybrid` configuration fails closed at startup
- **WHEN** `warpgate.yaml` specifies `authorization.mode: hybrid`
- **THEN** `load_config`, `warpgate check`, and `Services::new` SHALL fail with an explicit error stating that `hybrid` mode has been removed and instructing the operator to choose `local` or `external`, and Warpgate SHALL NOT start or fall back to `local`

#### Scenario: Incomplete `mode: external` configuration fails fast at startup
- **WHEN** `warpgate.yaml` specifies `authorization.mode: external` without a valid `authorization.authzen` block (missing `evaluation_endpoint`, missing both `resource_search_endpoint` and `evaluations_endpoint`, missing/empty `bearer_token`, invalid URL scheme without `allow_insecure_http`, invalid vocabulary, invalid `forward_claims`, or out-of-range `native_approval_ttl_seconds`)
- **THEN** startup validation (`load_config`, `warpgate check`, and `Services::new`) SHALL fail closed with an actionable configuration error before binding listeners

#### Scenario: Local mode preserves upstream RBAC with zero PDP calls and warns on unused `authzen` block
- **WHEN** `authorization` is omitted or `authorization.mode: local` is configured
- **THEN** Warpgate SHALL evaluate target listing and opening exclusively via local `ConfigProvider` roles and SHALL NOT instantiate an `AuthzenClient` or contact any external PDP; if `authorization.authzen` is present under `mode: local` (or omitted `mode`), configuration loading SHALL emit an `emit_config_warning` visible in `warpgate check` and admin `config_warnings`

#### Scenario: External mode separates target access from bastion administration and gates admin info
- **WHEN** `authorization.mode: external` is configured
- **THEN** target listing and opening SHALL require verified OIDC claims and ignore local `target_roles`, `Services::close_sessions_without_role_access` SHALL be a no-op, bastion `admin_roles` SHALL remain strictly local, and `GET /@warpgate/api/info` SHALL report `authorization_mode: "external"` (`snake_case`) ONLY when `permission_set.is_some_and(AdminPermissionSet::is_admin)` (and `None` for non-admin users) so the Admin UI hides local access-role controls and displays the external-mode banner

### Requirement: Provider-agnostic custom headers, validated `forward_claims`, and safe migration from OpenFGA-specific fields
`AuthzenYamlConfig` SHALL replace OpenFGA-specific `model_id` and `model_id_header` fields with a generic `headers: BTreeMap<String, Secret<String>>` map (annotated with `#[schemars(with = "BTreeMap<String, String>")]`) validated at startup and redacted from debug output and logs. `forward_claims` SHALL be validated fail-closed at startup. Legacy `model_id` or `model_id_header` keys SHALL be rejected fail-closed at startup.

#### Scenario: Custom provider headers transmitted and redacted in `Debug`
- **WHEN** `authorization.authzen.headers` configures custom HTTP headers (for example `Openfga-Authorization-Model-Id` or a tenant header)
- **THEN** `AuthzenClient` SHALL send those headers on every evaluation, resource-search, and batch-evaluations HTTP request, and unit-tested `Debug` formatting on `AuthzenClient`, `AuthzenSettings`, and `AuthorizationConfig` SHALL redact `bearer_token` and all `headers` values

#### Scenario: Reserved HTTP headers and invalid `forward_claims` rejected fail-closed at startup
- **WHEN** `authorization.authzen.headers` contains a reserved header name (`authorization`, `proxy-authorization`, `cookie`, `content-type`, `host`, `content-length`, `transfer-encoding`, `connection`, `te`, `upgrade`, `accept-encoding`, `content-encoding`, case-insensitive), a case-insensitive duplicate, an invalid HTTP header name/value, an empty value, or more than 16 entries, OR `authorization.authzen.forward_claims` contains an empty name, a reserved subject claim, a duplicate, or more than 16 entries
- **THEN** startup configuration validation SHALL fail closed before constructing `AuthzenClient`

#### Scenario: Legacy `model_id` or `model_id_header` rejected fail-closed
- **WHEN** an existing `warpgate.yaml` still contains `authorization.authzen.model_id` or `authorization.authzen.model_id_header`
- **THEN** configuration loading SHALL fail closed with a migration error pointing to `authorization.authzen.headers` rather than silently ignoring the keys and evaluating against an unpinned PDP model

### Requirement: Centralized `TargetAuthorizer` boundary in `warpgate-core` with compile-time anti fail-open, ticket boundary, and unified audit
All eight protocols, both target discovery entrypoints, and all ticket and approval-claim paths SHALL route through `Services.authorizer` (`warpgate-core::authorization::TargetAuthorizer`). Constructing `TargetAuthorization` or `ExternalAuthorizationProof` outside `warpgate-core` SHALL remain impossible at compile time, and decisions/failures SHALL emit unified `TargetAuthorizationDecision1` and `TargetAuthorizationOperationalFailure1` audit events.

#### Scenario: Protocol admission and approval claim forwarding pass through one core boundary
- **WHEN** any protocol (`Http`, `Ssh`, `MySql`, `Postgres`, `Kubernetes`, `Vnc`, `Rdp`, or `RemoteBrowser`) admits a target connection or browser client session, or `warpgate-core/src/approvals/wait.rs` / `warpgate-admin/src/approvals.rs` records OIDC approval claims
- **THEN** protocols SHALL call `services.authorizer` with an explicit `'static` `AuthorizationProofSource` (`HttpSession`, `NativeTargetApproval`, or `NativeMenuApproval`), approval claim recording SHALL read `services.authorizer.forward_claims()`, `authorize_kubernetes_join` SHALL fail closed (`403`) in `mode: external`, and `TargetAuthorizer` SHALL emit `TargetAuthorizationDecision1` / `TargetAuthorizationOperationalFailure1` with `mode` and `protocol` before minting a `TargetAuthorization`

#### Scenario: Strict fail-closed ticket and API-token boundary in `mode: external`
- **WHEN** `authorization.mode: external` is active and a client presents a ticket (via `Services::validate_ticket` for Kubernetes or `Services::authorize_and_spend_ticket` for HTTP/DB/SSH/Desktop), uses a pre-existing HTTP `SessionAuthorization::Ticket` cookie (`catchall.rs` → `services.authorizer.authorize_ticket_session`), calls self-service ticket endpoints (`ticket_request_targets.rs`, `ticket_requests.rs`), or presents an API token (`RequestAuthorization::UserToken`) to target listing or web-clients
- **THEN** Warpgate SHALL refuse fail-closed before any ticket DB lookup or use-count decrement, return `403 Forbidden` on self-service ticket endpoints, report `ticket_self_service_enabled: false` in `GET /@warpgate/api/info`, and reject ticket cookies and API tokens without contacting local target roles or fabricating a `TargetAuthorization`

#### Scenario: Compile-time prevention of fail-open bypass
- **WHEN** a protocol entrypoint in `mode: external` fails to present a valid `AuthorizationProofSource` or receives a PDP denial or operational error
- **THEN** `TargetAuthorizer` SHALL NOT construct a `TargetAuthorization` (or promote any `PendingExternalAuthorization`), making it impossible at compile time to pass an unauthorized target into `admit_target_session` or `start_target_session`

#### Scenario: Removal of duplicated admission modules and cross-crate coupling
- **WHEN** the P1 centralization refactoring is complete
- **THEN** `warpgate-core/src/approvals/authzen.rs`, `warpgate-protocol-http/src/authzen_admission.rs`, and `warpgate-protocol-ssh/src/authzen_admission.rs` SHALL be replaced by `warpgate-core/src/authorization/`, `warpgate-web-ssh` SHALL NOT re-export any symbol from `warpgate-protocol-ssh`, and `Services::create_auth_state` / `AuthStateStore::create` SHALL NOT take an `allow_web_approval_bypass` boolean parameter

#### Scenario: OIDC-aware `try_web_approval_bypass` prevents lockout in `mode: external`
- **WHEN** a native protocol (`SSH`, `DB`, `Desktop`, `Kubernetes`) evaluates `try_web_approval_bypass` in `mode: external` and `web_approval_grace_period` exceeds `native_approval_ttl_seconds`, the stored OIDC claims snapshot has expired, or the prior approval lacked verified OIDC claims
- **THEN** `try_web_approval_bypass` (receiving `Arc<TargetAuthorizer>` via `ApprovalRequestSink`) SHALL return `Ok(false)` and advertise a fresh browser web-approval prompt rather than bypassing into a guaranteed PDP denial

#### Scenario: Unified target discovery preserves gateway and portal error contracts
- **WHEN** `GET /@warpgate/api/targets` or the SSH interactive target menu lists targets in `mode: external`
- **THEN** `TargetAuthorizer::list_authorized_target_ids` SHALL query the complete inventory from `ConfigProvider::list_targets`, apply AuthZEN Resource Search or Batch Evaluations with bounded pagination (`page_limit`, `max_pages`, `max_results`) and pre-/post-call identity freshness verification, intersect with live inventory before fuzzy filtering, and map failures on HTTP to the exact contract `401` (expired/changed OIDC session), `403` (missing OIDC identity or API token), or `503` (PDP unavailable) without ever disclosing an unfiltered list

### Requirement: Preservation of delayed admin-approval, same-origin logout, and RBI × AuthZEN security invariants
Centralizing authorization in `warpgate-core` and removing `hybrid` mode SHALL strictly preserve all security invariants established in `MEA-38` (`I1`–`I5`), `MEA-39` (`SO-01`–`SO-26`), and `integration/v032` RBI × AuthZEN integration, without duplicating post-approval PDP calls.

#### Scenario: Revalidate-Before-Register holds across all protocols using direct `'static` proof without double PDP calls
- **WHEN** a session waits for administrator approval (`waited_for_approval == true`) in `local` or `external` mode and during the wait the user is deleted/locked, a local role is revoked (`local`), the target is deleted or any target option mutates, `web_clients_enabled` is disabled, the parent HTTP session logs out, OIDC claims expire, or the PDP flips to `deny` / `503` (`external`)
- **THEN** `admit_target_session(_with_revalidation)` (receiving `'static` `Option<AuthorizationProofSource>` directly, invoked before `register_approved_target_session` and `handle.confirm()`) SHALL invoke `TargetAuthorizer::revalidate_target_authorization` once on `waited_for_approval` (executing zero duplicate PDP calls on grace-period hits or inside web-client `extra_revalidate`), deny the session on any failure, invalidate any remembered admin approval (`match_digest = NULL`, `scope = Once`), discard provisional `UserSession` rows via `discard_if_provisional`, leave zero `TargetSession` rows and zero `TargetSessionStarted` audit events, and drain `SessionPhase::Closed { reason: Error }` on attached web-client WebSockets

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

#### Scenario: Python E2E suites drive AuthZEN exclusively via `warpgate.yaml` without local roles in `mode: external`
- **WHEN** `tests/test_http_authzen.py`, `tests/test_ssh_authzen.py`, `tests/run_live_authzen_http.py`, and `tests/test_rbi_authzen_live.py` execute
- **THEN** every test fixture SHALL configure `authorization` via `warpgate.yaml` (`config_patch`) with zero `WARPGATE_*AUTHZEN*` environment variables, `tests/test_rbi_authzen_live.py` SHALL authorize in `mode: external` using `headers:` with zero local roles assigned to the user, absent `groups` (`[]`) vs malformed/missing OIDC claims SHALL be verified cleanly, and SSH `native_approval_ttl_seconds` reuse with mandatory per-dial PDP re-evaluation and post-TTL expiry SHALL pass deterministically
