# Implementation Tasks: AuthZEN Core Refactoring (P0/P1/P2/P3 & No `hybrid`)

> **Governance note**: This file is produced during design (`MEA-60`). **All tasks MUST remain unchecked `[ ]`** until executed with retained verification evidence after QA design review (`MEA-61`) and human approval of open decisions `D1`–`D7` in `design.md`.
>
> **Target lineage**: Implement Slices 1–5 first on an isolated branch from `feat/authzen-v032-rebased` (`a82cf3b1`), then converge cleanly onto `integration/v032` (`32c01176`). **Zero writes** to `warp-tech/warpgate` (`upstream`) and **Draft PR #3090** (`bbe91c9b`) strictly untouched. Use `/srv/data/projects/warpgate-rust-builder/wg-build.sh` for all local Rust checks/tests.

## Slice 0 — Design Sign-off & Preconditions

- [ ] **R0.1** Complete independent architecture & security review of this OpenSpec change on `MEA-61` (verdict GO / reserves resolved).
- [ ] **R0.2** Record Romain's explicit decisions on open design questions `D1`–`D7` in `design.md` (`bearer_token_env` / `headers` secret typing, tickets/API tokens in `external`, local identities without OIDC, `deny_uncovered_protocols` removal, fail-closed rejection of `hybrid`/`model_id`, startup listing-endpoint requirement, audit event names).

## Slice 1 — P0 Config Cleanup, Binary `local`/`external` Model, P2 `warpgate-common` Split & P3 Windows Fix

- [ ] **R1.1** Narrow `AuthorizationMode` in `warpgate-common/src/config/mod.rs` to `Local | External` (remove `Hybrid`).
- [ ] **R1.2** Refactor `AuthzenYamlConfig` in `warpgate-common/src/config/mod.rs`: replace `model_id` / `model_id_header` with `headers: BTreeMap<String, Secret<String>>` (or final `D1` choice), apply `D1` for `bearer_token` / `bearer_token_env`, apply `D4` for `deny_uncovered_protocols`, and validate all constraints in a dedicated `AuthorizationConfig::validate()` / `AuthzenSettings::try_from(...)` constructor.
- [ ] **R1.3** Add explicit fail-closed startup checks in `warpgate/src/config.rs` (`load_config` / `check_and_migrate_config`) that return a clear error (never a silent warning or fallback) when `authorization.mode == "hybrid"` or when legacy `authorization.authzen.model_id` / `model_id_header` keys are present (`D5`), plus explicit warning/error when `authorization.authzen` is present under `mode: local`.
- [ ] **R1.4** Split monolithic `warpgate-common/src/authzen.rs` (~2,650 LOC) into `warpgate-common/src/authzen/{mod.rs, types.rs, client.rs, tests/}` (P2).
- [ ] **R1.5** Delete all env-var configuration and process-global singletons from `warpgate-common/src/authzen/`: remove `AuthzenEnvConfig`, `AuthzenEnvKeys`, `AuthzenEnvConfigError`, `AUTHZEN_DENY_UNCOVERED_PROTOCOLS_ENV`, `RUNTIME_AUTHZ_CONFIG`, `CLIENT_POOL`, `set_runtime_authorization_config`, `runtime_authorization_config`, `runtime_native_approval_ttl`, `runtime_forward_claims`, `is_external_only_mode`, `deny_uncovered_protocols`, and `deny_uncovered_protocols_from`.
- [ ] **R1.6** Replace `AuthzenClient::with_model_id_header` with generic `AuthzenClient::with_headers` validating against reserved HTTP headers (`authorization`, `content-type`, `host`, `content-length`, `transfer-encoding`, `connection`, `te`, `upgrade`), enforcing max header count and non-empty values, and redacting header values in `Debug`.
- [ ] **R1.7** Fix `warpgate-common::authzen::tests::distinguishes_http_transport_and_timeout_failures` (P3) so the transport-error assertion uses an immediate deterministic connection drop/reset rather than Windows loopback SYN-retry timing.
- [ ] **R1.8** Regenerate root `config-schema.json` and verify schema check passes (`wg-build.sh -w <wt> nextest --locked --offline -p warpgate-common`).

## Slice 2 — P1 Centralized `TargetAuthorizer` in `warpgate-core`

- [ ] **R2.1** Create `warpgate-core/src/authorization/{mod.rs, proof.rs, list.rs, audit.rs, tests.rs}` implementing immutable `TargetAuthorizer` (with `Local` and `External(ExternalAuthorizer)` variants, owned `Arc<AuthzenClient>`, `AuthzenTargetVocabulary`, `forward_claims`, `native_approval_ttl`, optional search/batch endpoints).
- [ ] **R2.2** Construct `Arc<TargetAuthorizer>` fail-fast inside `Services::new` from `config.store.authorization` (zero global mutation) and expose `pub authorizer: Arc<TargetAuthorizer>` on `Services` (including test helpers `test_services` / `test_services_with_authorization`).
- [ ] **R2.3** Restore `warpgate-core/src/config_providers/mod.rs` to pure local inventory & local RBAC: remove `is_external_only_mode()` lookup, seal `TargetAuthorization` construction to `warpgate-core::authorization` (and `tickets`), and keep compile-time anti fail-open type-state (`PendingExternalAuthorization` / `ExternalAuthorizationProof` minted solely by `TargetAuthorizer`).
- [ ] **R2.4** Restore `Services::create_auth_state` and `AuthStateStore::create` to their clean upstream signatures by removing `allow_web_approval_bypass: bool`; update `Services::close_sessions_without_role_access` to check `self.authorizer.is_external()` instead of the deleted global function.
- [ ] **R2.5** Integrate `TargetAuthorizer::revalidate_target_authorization` into `warpgate-core/src/approvals/gate.rs` (`admit_target_session` / `admit_target_session_with_revalidation`) preserving strict *Revalidate-Before-Register* (`I1`–`I5`) for both `Local` and `External` modes.
- [ ] **R2.6** Migrate `warpgate-core/src/db_auth.rs` (MySQL & PostgreSQL) onto `services.authorizer` (`allows_ticket_access`, `authorize_target_by_name`, post-approval `revalidate_target_authorization`) and delete `warpgate-core/src/approvals/authzen.rs` (~711 LOC) plus all `WARPGATE_AUTHZEN_*` constants.
- [ ] **R2.7** Verify `warpgate-core` unit/integration tests pass in parallel (`wg-build.sh -w <wt> test-core`, zero `set_runtime_authorization_config` calls anywhere in the crate).

## Slice 3 — P1 HTTP Proxy, Web-Clients (Web-SSH / Web-Desktop / Web-RBI), API & Admin UI

- [ ] **R3.1** Replace `warpgate-protocol-http/src/authzen_admission.rs` (~697 LOC) with a thin HTTP session claims adapter (~50 LOC) implementing `HttpOidcClaimsProvider` over `poem::session::Session` + `RequestAuthorization` and mapping `TargetListError` to the exact `GetTargetsResponse` (`401`/`403`/`503`) contract (`MEA-39`).
- [ ] **R3.2** Migrate `warpgate-protocol-http/src/catchall.rs`, `approval_gate.rs`, `middleware/ticket.rs`, `api/targets_list.rs`, and `api/common.rs` (`authorize_web_client_target`, `web_client_post_approval_check`) to call `services.authorizer` directly (removing all `WARPGATE_HTTP_AUTHZEN_*` constants and `deny_uncovered_protocols` / `ssh_authzen_allows_browser_clients` checks).
- [ ] **R3.3** Remove `pub use warpgate_protocol_ssh::ssh_authzen_allows_browser_clients;` from `warpgate-web-ssh/src/lib.rs` and `warpgate-protocol-ssh/src/lib.rs`, breaking the artificial cross-crate coupling.
- [ ] **R3.4** Update `warpgate-protocol-http/src/api/info.rs` to read `services.authorizer.mode()` (returning typed `"local"` | `"external"` only), remove the `hybrid` branch from `warpgate-web/src/admin/lib/AuthorizationModeBanner.svelte`, and regenerate `warpgate-web/src/gateway/lib/openapi-schema.json` + TypeScript API client.
- [ ] **R3.5** Verify `warpgate-protocol-http` tests (`wg-build.sh -w <wt> test-http`) and `warpgate-web` frontend checks pass.

## Slice 4 — P1 Native Protocols (SSH, Desktop RDP/VNC, Kubernetes)

- [ ] **R4.1** Migrate `warpgate-protocol-ssh/src/server/{auth.rs, session/mod.rs, session/from_client.rs}` onto `services.authorizer` (`allows_ticket_access`, `allows_untargeted_ssh_login`, `list_authorized_target_ids`, `authorize_target_by_name`, `revalidate_target_authorization`) and delete `warpgate-protocol-ssh/src/authzen_admission.rs` (~1,194 LOC) plus all `WARPGATE_SSH_AUTHZEN_*` constants.
- [ ] **R4.2** Migrate `warpgate-desktop-auth/src/lib.rs` (RDP/VNC) onto `services.authorizer`, keeping `discard_if_provisional` and pre-/post-approval PDP evaluation intact.
- [ ] **R4.3** Migrate `warpgate-protocol-kubernetes/src/{server/auth.rs, correlator.rs}` onto `services.authorizer` (pre-spend ticket denial, session admission, and per-request correlated re-evaluation).
- [ ] **R4.4** Run global grep audit across the entire workspace verifying **zero** remaining references to `AuthzenEnvConfig`, `AuthzenEnvKeys`, `RUNTIME_AUTHZ_CONFIG`, `CLIENT_POOL`, `WARPGATE_*AUTHZEN*`, `AuthorizationMode::Hybrid`, `is_external_only_mode`, `model_id_header`, `allow_web_approval_bypass`, or `ssh_authzen_allows_browser_clients`.
- [ ] **R4.5** Verify workspace tests pass (`wg-build.sh -w <wt> nextest --locked --offline -p warpgate-protocol-ssh -p warpgate-desktop-auth -p warpgate-protocol-kubernetes -p warpgate-web-ssh`).

## Slice 5 — P3 Python E2E Migration, Convergence onto `integration/v032` & Full Security Regression Verification

- [ ] **R5.1** Migrate `tests/test_http_authzen.py` and `tests/test_ssh_authzen.py` (plus `tests/run_live_authzen_http.py` and `tests/test_rbi_authzen_live.py`) to configure AuthZEN exclusively via `warpgate.yaml` (`config_patch`), removing all 31+ `WARPGATE_*AUTHZEN*` env vars and all `mode: hybrid` fixtures.
- [ ] **R5.2** Fix the 3 stale `pytest` tests from PR #3090 CI:
  - Update `test_target_list_pdp_error_and_missing_oidc_groups_fail_closed` to assert fail-closed on malformed `groups` claim / non-OIDC session and explicitly test absent `groups` -> `[]` (direct per-user PDP grant path).
  - Update `test_ssh_authzen_rechecks_fresh_approval_and_rejects_cached_approval[remembered-deny|remembered-allow]` to match `native_approval_ttl_seconds` reuse with mandatory per-dial PDP re-evaluation, plus a post-TTL expiry rejection test.
- [ ] **R5.3** Verify clean linear history on `feat/authzen-v032-rebased` (all Rust tests + `pytest tests/test_http_authzen.py tests/test_ssh_authzen.py` + `config-schema.json` + OpenAPI check green), keeping commits modularly structured for potential future upstream split (< 1,500 LOC per slice, zero merge commits).
- [ ] **R5.4** Converge the refactored AuthZEN architecture onto `integration/v032` (`32c01176`), verifying RBI × AuthZEN routes cleanly through `services.authorizer` with zero RBI-specific AuthZEN boilerplate.
- [ ] **R5.5** Re-run and verify all security regression matrices on `integration/v032`:
  - `warpgate-protocol-http/tests/delayed_admin_approval_e2e.rs` (`DA-01`..`DA-17` adapted to `local` + `external` + startup rejection test for `mode: hybrid`).
  - `warpgate-protocol-http/tests/same_origin_l10_e2e.rs` (`SO-01`..`SO-26`, immediate Web-RBI/Web-SSH/Web-Desktop logout closure).
  - `wg-build.sh -w <wt> test-rbi` and `warpgate-portal` compatibility test suite (`npm test` against the preserved `200`/`401`/`403`/`503` contract).
- [ ] **R5.6** Pre-push anti-leak check on every code branch (`git status --short`, `git diff --name-only origin/main..HEAD` confirming zero `openspec/` / `.openspec*` / `.gitignore` changes, and verifying `origin/feat/authzen-native-admission` remains at `bbe91c9b`).
