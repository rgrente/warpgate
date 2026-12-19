# Implementation Tasks: AuthZEN Core Refactoring (P0/P1/P2/P3 & No `hybrid`)

> **Governance note**: Design (`MEA-60`), independent QA design review (`MEA-61`), Romain's arbitrations (`MEA-33`: `D1`–`D7` Option A + `M4a`), and OpenSpec consolidation (`MEA-65`) are complete (`R0.1`–`R0.2`). **All implementation tasks (`R1.1`–`R5.6`) MUST remain unchecked `[ ]`** until executed with retained verification evidence after the `MEA-66` QA verification gate (`R0.3`) confirms unconditional GO.
>
> **Target lineage & lot split**:
> - **Lot 1 (`MEA-67`, Slices 1–2)** and **Lot 2 (`MEA-68`, Slices 3–5)**: implement first on an isolated branch from `feat/authzen-v032-rebased` (`a82cf3b1`), porting the non-RBI core `MEA-38` foundation at the start of Slice 2 (`R2.0` / `M4b`), then converge cleanly onto `integration/v032` (`32c01176`) in `R5.4`.
> - **Zero writes** to `warp-tech/warpgate` (`upstream`) and **Draft PR #3090** (`bbe91c9b`) strictly untouched.
> - Use `/srv/data/projects/warpgate-rust-builder/wg-build.sh` for all local Rust checks/tests.

## Slice 0 — Design Sign-off, Reserves Integration & QA Gate

- [x] **R0.1** Complete independent architecture & security review of this OpenSpec change on `MEA-61` (*GO AVEC RÉSERVES*: `M1`–`M4`, `m1`–`m5`) and consolidate all reserves into `proposal.md`, `design.md`, `tasks.md`, and `specs/authzen-core-refactoring/spec.md` (`MEA-65`).
- [x] **R0.2** Record Romain's explicit validated decisions on `D1`–`D7` (all Option A) and `M4a` (immutable authorizer + explicit `watch_config` restart warning) in `design.md` (`MEA-33` / `MEA-65`).
- [x] **R0.3** Complete independent QA OpenSpec verification gate on `MEA-66` confirming all `M1`–`M4`, `m1`–`m5`, and `D1`–`D7` items are cleanly lifted (`GO`) before any code modification begins (`MEA-67` / `MEA-68`).

## Slice 1 (`MEA-67`) — P0 Config Cleanup, Binary `local`/`external` Model, P2 `warpgate-common` Split & P3 Windows Fix

- [x] **R1.1** Narrow `AuthorizationMode` in `warpgate-common/src/config/mod.rs` to `Local | External` (remove `Hybrid`). (`39d5b465`)
- [x] **R1.2** Refactor `AuthzenYamlConfig` in `warpgate-common/src/config/mod.rs`: (`39d5b465`)
  - Remove `bearer_token_env` (`D1` Option A — YAML-only `bearer_token: Option<Secret<String>>`, required non-empty in `mode: external`), remove `deny_uncovered_protocols` (`D4` Option A), and replace `model_id` / `model_id_header` with `headers: BTreeMap<String, Secret<String>>` annotated with `#[schemars(with = "BTreeMap<String, String>")]` and `#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]` (`m3`).
  - Enforce fail-fast validation in `AuthorizationConfig::validate()` / `AuthzenSettings::try_from(...)`: require at least one of `resource_search_endpoint` or `evaluations_endpoint` in `mode: external` (`D6` Option A), validate `forward_claims` at startup (non-empty, non-reserved `RESERVED_AUTHZEN_SUBJECT_CLAIMS`, no duplicates, `<= MAX_FORWARDED_CLAIMS`, `m3`), and validate endpoints, origin match, vocabulary, TTL `60..=3600`, and `headers`.
- [x] **R1.3** Update `warpgate/src/config.rs` (`load_config` / `check_and_migrate_config` / `watch_config`): (`39d5b465`)
  - Add explicit fail-closed startup errors when `authorization.mode == "hybrid"` or when legacy `authorization.authzen.model_id` / `model_id_header` keys are present in raw YAML (`D5` Option A); allow removed `deny_uncovered_protocols` to surface via standard `serde_ignored` warning (`D4`).
  - Emit `emit_config_warning(...)` (visible in `warpgate check` and `/@warpgate/api/info`) whenever `mode: local` (including omitted `mode` defaulting to `local`) has `authorization.authzen: Some(...)` (`m3`).
  - In `watch_config` (`warpgate/src/config.rs:151-203`), detect `old.store.authorization != new.store.authorization` on reload and emit both `warn!` and `emit_runtime_warning(...)` stating that a restart is required for `authorization` changes (`M4a`).
- [x] **R1.4** Split monolithic `warpgate-common/src/authzen.rs` (~2,650 LOC) into `warpgate-common/src/authzen/{mod.rs, types.rs, client.rs, tests/}` (P2). (`39d5b465`)
- [x] **R1.5** Delete all env-var configuration and process-global singletons from `warpgate-common/src/authzen/`: remove `AuthzenEnvConfig`, `AuthzenEnvKeys`, `AuthzenEnvConfigError`, `AUTHZEN_DENY_UNCOVERED_PROTOCOLS_ENV`, `RUNTIME_AUTHZ_CONFIG`, `CLIENT_POOL`, `set_runtime_authorization_config`, `runtime_authorization_config`, `runtime_native_approval_ttl`, `runtime_forward_claims`, `is_external_only_mode`, `deny_uncovered_protocols`, and `deny_uncovered_protocols_from`. (`39d5b465`)
- [x] **R1.6** Replace `AuthzenClient::with_model_id_header` with generic `AuthzenClient::with_headers`: (`39d5b465`)
  - Reject all reserved HTTP headers case-insensitively (`authorization`, `proxy-authorization`, `cookie`, `content-type`, `host`, `content-length`, `transfer-encoding`, `connection`, `te`, `upgrade`, `accept-encoding`, `content-encoding`, `m3`), enforce max header count (`16`), canonical duplicate check, and non-empty valid values.
  - Migrate `warpgate-common/tests/authzen_openfga.rs:60` from `.with_model_id_header(...)` to `.with_headers(...)` (`m1`).
  - Add unit tests verifying `Debug` formatting of `AuthzenClient`, `AuthzenSettings`, and `AuthorizationConfig` never leaks `bearer_token` or any `headers` value (`m4`).
- [x] **R1.7** Fix `warpgate-common::authzen::tests::distinguishes_http_transport_and_timeout_failures` (P3) so the transport-error assertion uses an immediate deterministic connection drop/reset rather than Windows loopback SYN-retry timing. (`39d5b465`)
- [x] **R1.8** Regenerate root `config-schema.json` and verify schema + `warpgate-common` tests pass (`wg-build.sh -w <wt> nextest --locked --offline -p warpgate-common` — `161/161` passed). (`39d5b465`)

## Slice 2 (`MEA-67`) — `MEA-38` Core Pre-Port (`M4b`) & P1 Centralized `TargetAuthorizer` in `warpgate-core`

- [x] **R2.0** (`M4b` prerequisite on `feat/authzen-v032-rebased`): Port the non-RBI core `MEA-38` foundation (`m00115_approval_target_id`, `discard_if_provisional`, *Revalidate-Before-Register* in `warpgate-core/src/approvals/gate.rs`) onto `feat/authzen-v032-rebased` prior to wiring `TargetAuthorizer` in `R2.5`, ensuring standalone `I1`–`I5` enforcement and conflict-free convergence onto `integration/v032` in `R5.4`. (`e5429fc9`, `warpgate-db-migrations --features sqlite` `30/30` passed)
- [x] **R2.1** Create `warpgate-core/src/authorization/{mod.rs, proof.rs, list.rs, audit.rs, tests.rs}` implementing: (`69e9cef8`)
  - Immutable `TargetAuthorizer` (`Local` | `External(ExternalAuthorizer)`), owning `Arc<AuthzenClient>`, `AuthzenTargetVocabulary`, guaranteed non-empty `AuthzenListingEndpoints` (`D6`), `forward_claims` (`forward_claims()` accessor, `m1`), and `native_approval_ttl`.
  - Owned `'static + Clone + Send + Sync` `AuthorizationProofSource` (`HttpSession { session_id, claims: Arc<dyn HttpOidcClaimsProvider> }`, `NativeTargetApproval`, `NativeMenuApproval`, `M2`).
  - `authorize_ticket_session(...)` (`M1.2`) and `has_fresh_native_oidc_proof(...)` (`M3`, explicitly filtered on `ApprovalKind::User`).
  - Unified canonical audit events `TargetAuthorizationDecision1` and `TargetAuthorizationOperationalFailure1` carrying `mode` and `protocol` (`D7` Option A).
- [x] **R2.2** Construct `Arc<TargetAuthorizer>` fail-fast inside `Services::new` from `config.store.authorization` (zero global mutation), expose `pub authorizer: Arc<TargetAuthorizer>` on `Services`, and provide a `#[cfg(feature = "test-utils")]` helper / `Services` fixture for out-of-crate tests and examples (`TargetAuthorization::new_for_test`, `M1.2`). (`69e9cef8`)
- [x] **R2.3** Restore `warpgate-core/src/config_providers/mod.rs` to pure local inventory & local RBAC: (`69e9cef8`)
  - Remove `is_external_only_mode()` lookup and seal `TargetAuthorization::new` and `ExternalAuthorizationProof` as `pub(crate)` (compile-time anti fail-open).
  - Encapsulate **both** `validate_ticket` (K8s) and `authorize_and_spend_ticket` behind `Services` / `TargetAuthorizer` with an immediate fail-closed guard (`!self.authorizer.allows_ticket_access()`) executed **before** any DB lookup or use-count decrement (`M1.1`, `D2`).
- [x] **R2.4** Restore clean core signatures & fix approval bypass / forward_claims plumbing (`M3`, `m1`): (`69e9cef8`)
  - Remove `allow_web_approval_bypass: bool` from `Services::create_auth_state` and `AuthStateStore::create`.
  - Inject `authorizer: Arc<TargetAuthorizer>` into `ApprovalRequestSink` and `try_web_approval_bypass` (`warpgate-core/src/approvals/self_approval.rs`) so that in `mode: external`, bypass is permitted **only** if a remembered approval within `min(web_approval_grace_period, native_approval_ttl)` carries a valid, unexpired `VerifiedOidcClaims` snapshot (`M3`).
  - Update `Services::close_sessions_without_role_access` to check `self.authorizer.is_external()`.
  - Replace `runtime_forward_claims()` calls in `warpgate-core/src/approvals/wait.rs` and `warpgate-admin/src/approvals.rs` with `services.authorizer.forward_claims()` (`m1`).
- [x] **R2.5** Integrate `proof: Option<AuthorizationProofSource>` directly into `admit_target_session` and `admit_target_session_with_revalidation` in `warpgate-core/src/approvals/gate.rs` (`M2`): (`69e9cef8`)
  - Trigger `services.authorizer.revalidate_target_authorization(..., proof.as_ref())` on `waited_for_approval` (strict *Revalidate-Before-Register* `I1`–`I5`, failing closed if `self.is_external() && proof.is_none()`, without doubling PDP calls on remembered admin-approval grace hits).
  - Keep `extra_revalidate` exclusively for non-AuthZEN protocol checks.
- [x] **R2.6** Migrate `warpgate-core/src/db_auth.rs` (MySQL & PostgreSQL) onto `services.authorizer` and `services.authorize_and_spend_ticket(...)`, and delete `warpgate-core/src/approvals/authzen.rs` (~711 LOC) plus all `WARPGATE_AUTHZEN_*` constants. (`69e9cef8`)
- [x] **R2.7** Verify `warpgate-core` (`wg-build.sh -w <wt> test-core`: `354/354` passed, 0 warnings), `warpgate-db-migrations --features sqlite` (`30/30` passed), and `cargo check` (`warpgate-core --features sqlite,test-utils`, `warpgate-common-http`, `warpgate-db-entities`, `warpgate-protocol-mysql`, `warpgate-protocol-postgres` green). Note: `warpgate-admin` depends on `warpgate-protocol-ssh` (which also retains 3 test-only `set_runtime_authorization_config` calls), so `warpgate-admin` test execution and workspace-wide `set_runtime_authorization_config` zero-grep finalize in `R4.1`/`R4.4`/`R4.5` (`MEA-68`). (`69e9cef8`)

## Slice 3 (`MEA-68`) — P1 HTTP Proxy, Tickets Self-Service, Web-Clients (Web-SSH / Web-Desktop / Web-RBI), API & Admin UI

- [x] **R3.1** Replace `warpgate-protocol-http/src/authzen_admission.rs` (~697 LOC) with a thin `'static` HTTP session claims adapter (`PoemHttpOidcClaimsProvider` behind `Arc<dyn HttpOidcClaimsProvider>`, `M2`) over `poem::session::Session` + `RequestAuthorization` (rejecting `UserToken` fail-closed, `D2`) and mapping `TargetListError` to the exact `GetTargetsResponse` (`401`/`403`/`503`) contract (`MEA-39`). (`d25048aa`)
- [x] **R3.2** Migrate HTTP proxy & web-client paths onto `services.authorizer` (`M1.2`, `M2`): (`d25048aa`, `698531e4`)
  - `warpgate-protocol-http/src/catchall.rs`: replace direct `TargetAuthorization::new` (`catchall.rs:229`) for `SessionAuthorization::Ticket` cookies with `ctx.services().authorizer.authorize_ticket_session(...)` (fail-closed in `mode: external`, `M1.2`); route user sessions through `services.authorizer.authorize_target`.
  - `approval_gate.rs`, `middleware/ticket.rs` (`services.authorize_and_spend_ticket`), and `api/targets_list.rs`.
  - `api/common.rs` (`authorize_web_client_target`, `web_client_post_approval_check`), `warpgate-web-clients-common/src/lib.rs`, `warpgate-web-ssh`, `warpgate-web-desktop`, and `warpgate-rbi`: pass `'static` `Option<AuthorizationProofSource>` directly into `admit_target_session_with_revalidation`; keep `web_client_post_approval_check` focused solely on parent HTTP session liveness, fresh `Parameters.web_clients_enabled`, and `web_reauth_required` with **zero** duplicate `revalidate_target_authorization` or PDP call (`M2`).
- [x] **R3.3** Disable self-service ticket endpoints in `mode: external` (`M1.3`, `D2`): return `403 Forbidden` in `warpgate-protocol-http/src/api/ticket_request_targets.rs` and `warpgate-protocol-http/src/api/ticket_requests.rs` whenever `!services.authorizer.allows_ticket_access()`. (`d25048aa`)
- [x] **R3.4** Remove `pub use warpgate_protocol_ssh::ssh_authzen_allows_browser_clients;` from `warpgate-web-ssh/src/lib.rs` and `warpgate-protocol-ssh/src/lib.rs`, breaking the artificial cross-crate coupling. (`d25048aa`, `0d365db5`)
- [x] **R3.5** Update `warpgate-protocol-http/src/api/info.rs` and Admin UI (`m2`, `M1.3`): (`d25048aa`, `698531e4`)
  - Gate `authorization_mode` on `permission_set.is_some_and(AdminPermissionSet::is_admin)` (fixing `api/info.rs:357`, `m2`), reading `services.authorizer.mode()` and serializing `Option<AuthorizationModeInfo>` in exact `snake_case` (`"local"` | `"external"`).
  - Set `ticket_self_service_enabled: parameters.ticket_self_service_enabled && services.authorizer.allows_ticket_access()` (`api/info.rs:438`, `M1.3`).
  - Remove the `hybrid` branch from `warpgate-web/src/admin/lib/AuthorizationModeBanner.svelte`, and regenerate `warpgate-web/src/gateway/lib/openapi-schema.json`, `warpgate-web/src/admin/lib/openapi-schema.json`, and TypeScript API clients (`npm run build` / `svelte-check` green).
- [x] **R3.6** Verify `warpgate-protocol-http`, `warpgate-web-clients-common`, and `warpgate-web` checks pass (`wg-build.sh` nextest + `npm run build` green on both `feat/authzen-v032-rebased` and `integration/v032`). (`d25048aa`, `698531e4`)

## Slice 4 (`MEA-68`) — P1 Native Protocols (SSH, Desktop RDP/VNC, Kubernetes)

- [x] **R4.1** Migrate `warpgate-protocol-ssh/src/server/{auth.rs, session/mod.rs, session/from_client.rs}` onto `services.authorizer` and `services.authorize_and_spend_ticket(...)` (`allows_ticket_access`, `allows_untargeted_ssh_login`, `list_authorized_target_ids`, `authorize_target_by_name`, `revalidate_target_authorization`) and delete `warpgate-protocol-ssh/src/authzen_admission.rs` (~1,193 LOC) plus all `WARPGATE_SSH_AUTHZEN_*` constants. (`0d365db5`)
- [x] **R4.2** Migrate `warpgate-desktop-auth/src/lib.rs` (RDP/VNC) onto `services.authorizer` and pass `Some(AuthorizationProofSource::NativeTargetApproval { session_id })` directly to `admit_target_session` (removing its ad-hoc AuthZEN callback, `M2`), keeping `discard_if_provisional` intact. (`0d365db5`)
- [x] **R4.3** Migrate `warpgate-protocol-kubernetes/src/{server/auth.rs, correlator.rs}` onto `services.authorizer`: (`0d365db5`)
  - Route ticket auth through `services.validate_ticket(...)` (pre-lookup fail-closed, `M1.1`).
  - Pass `Some(AuthorizationProofSource::NativeTargetApproval { session_id })` directly to `admit_target_session` in `correlator.rs` (removing its ad-hoc AuthZEN callback, `M2`).
  - Route `authorize_kubernetes_join` (`k8s/server/auth.rs`, `m1`) explicitly on `services.authorizer.is_external()` (fail-closed `403` in `mode: external`).
  - Route per-request correlated re-evaluation through `services.authorizer`.
- [x] **R4.4** Run global grep audit across the entire workspace verifying **zero** remaining references to `AuthzenEnvConfig`, `AuthzenEnvKeys`, `bearer_token_env`, `RUNTIME_AUTHZ_CONFIG`, `CLIENT_POOL`, `runtime_forward_claims`, `WARPGATE_*AUTHZEN*`, `AuthorizationMode::Hybrid`, `is_external_only_mode`, `deny_uncovered_protocols`, `model_id_header` (except intentional `D5` startup rejection in `warpgate/src/config.rs`), `allow_web_approval_bypass`, or `ssh_authzen_allows_browser_clients` on both `feat/authzen-v032-rebased` and `integration/v032`. (`0d365db5`, `698531e4`)
- [x] **R4.5** Verify workspace tests pass (`595/595` + `22/22` on `feat/authzen-v032-rebased`, `657/657` + `97/97` RBI = `754/754` on `integration/v032`). (`0d365db5`, `698531e4`)

## Slice 5 (`MEA-68`) — P3 Python E2E Migration, Convergence onto `integration/v032` & Full Security Regression Verification

- [x] **R5.1** Migrate `tests/test_http_authzen.py`, `tests/test_ssh_authzen.py`, `tests/run_live_authzen_http.py`, and `tests/test_rbi_authzen_live.py` to configure AuthZEN exclusively via `warpgate.yaml` (`config_patch`), removing all 31+ `WARPGATE_*AUTHZEN*` env vars and all `mode: hybrid` fixtures; in `tests/test_rbi_authzen_live.py`, explicitly run in `mode: external` with `headers:` and **zero local roles** assigned to the test user (`m5`). (`7beba0a8`, `698531e4`)
- [x] **R5.2** Fix the 3 stale `pytest` tests from PR #3090 CI and add startup/TTL coverage (`7beba0a8`):
  - Updated `test_target_list_pdp_error_and_missing_oidc_groups_fail_closed` to assert fail-closed on malformed `groups` claim (`[42]`) / non-OIDC session and explicitly test absent `groups` -> `[]` (direct per-user PDP grant path).
  - Updated `test_ssh_authzen_rechecks_fresh_approval_and_rejects_cached_approval[remembered-deny|remembered-allow]` to match `native_approval_ttl_seconds` reuse with mandatory per-dial PDP re-evaluation, plus added `test_ssh_authzen_prompts_fresh_approval_when_native_ttl_expires_before_grace` proving `M3` prompts for fresh web approval rather than locking out the user.
  - Added malformed `warpgate.yaml` startup tests verifying non-zero exit on `mode: hybrid`, legacy `model_id`/`model_id_header` (`D5`), missing listing endpoint (`D6`), mismatched origin, reserved `headers` (`m3`), and missing `bearer_token`.
  - Aligned `TargetAuthorizationDecision1` audit `protocol` field with canonical lowercase `protocol_name(protocol)`.
- [x] **R5.3** Verify clean linear history on `feat/authzen-v032-rebased` (`7beba0a8`: `cargo check --workspace --tests` green, `test-core` `354/354`, `nextest` `617/617`, `pytest` `46/46` including live OpenFGA HTTP, `config-schema.json` + OpenAPI + `warpgate-web` build green, zero merge commits). (`7beba0a8`)
- [x] **R5.4** Converge the refactored AuthZEN architecture onto `integration/v032` (`698531e4`), wiring `AuthorizationProofSource` through `warpgate-rbi` (`RbiClientManager`, `web_rbi.rs`, tests, `rbi_bench_1080p`), preserving RBI `Outbox` byte-cap (`droppable_bytes`), `MEA-38` (`I1`–`I5`), `MEA-39` (`L10`), `MEA-37`, and `MEA-40`, and regenerating schemas + `warpgate-web` build. (`698531e4`)
- [x] **R5.5** Re-run and verify all security regression matrices on `integration/v032` (`698531e4`):
  - `warpgate-protocol-http/tests/delayed_admin_approval_e2e.rs` (`DA-01`..`DA-17` adapted to `local` + `external`, asserting `pdp_calls == 2` on `DA-07` and `1` on `DA-10` immediate admission, plus `DA-02` fail-closed startup rejection for `mode: hybrid`) + `same_origin_l10_e2e.rs` (`SO-01`..`SO-26`): **`21/21` passed**.
  - `wg-build.sh -w .../integration-v032 test-rbi` (**`97/97` passed**), full 11-crate `nextest` (**`657/657` passed**; **`754/754` total**), `cargo check --workspace --tests --examples` green.
  - `pytest` on `integration/v032`: **`47/47` passed** (`45` mock HTTP/SSH + `1` live OpenFGA HTTP + `1` live OpenFGA RBI × AuthZEN with zero local roles).
  - `warpgate-portal` compatibility test suite (`npm test`): **`81/81` passed** against the preserved `200`/`401`/`403`/`503` contract.
- [x] **R5.6** Pre-push anti-leak check on both `feat/authzen-v032-rebased` (`7beba0a8`) and `integration/v032` (`698531e4`) (`git status --short` clean, `git diff --name-only origin/main..HEAD` confirms zero `openspec/` / `.openspec*` / `.gitignore` changes, `origin/feat/authzen-native-admission` strictly intact at `bbe91c9b`, 0 writes to `upstream`, branches pushed to `origin`). (`7beba0a8`, `698531e4`)
