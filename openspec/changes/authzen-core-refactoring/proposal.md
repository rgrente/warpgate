# Proposal: AuthZEN Core Refactoring (P0/P1/P2/P3 & Binary `local`/`external` Model)

## Why

Following the read-only maintainer audit (`MEA-55`) of upstream Draft [PR #3090](https://github.com/warp-tech/warpgate/pull/3090) (`bbe91c9b`) and Eugeny's review feedback (`#issuecomment-7715536173`), three structural architectural defects remain unaddressed across our `v0.32.0+` fork branches (`feat/authzen-v032-rebased` @ `a82cf3b1` and `integration/v032` @ `32c01176`), even though recent work strengthened security (type-state `PendingExternal`, security audit fixes, delayed admin-approval revalidation `MEA-38`, same-origin/logout hardening `MEA-39`):

1. **P0 — Sloppy environment-variable configuration & process-global singletons**: `AuthzenEnvConfig`, `AuthzenEnvKeys`, ~28 duplicated `WARPGATE_*_AUTHZEN_*` / `WARPGATE_HTTP_AUTHZEN_*` / `WARPGATE_SSH_AUTHZEN_*` env constants, hot-path `std::env::var_os` reads, and two process-global singletons (`RUNTIME_AUTHZ_CONFIG` and `CLIENT_POOL` in `warpgate-common/src/authzen.rs`) coexist alongside `warpgate.yaml`. Tests require global cleanup hacks (`set_runtime_authorization_config(None)`) and cannot run safely in parallel, Python E2E tests still drive AuthZEN via env vars, and `AuthzenYamlConfig` still exposes OpenFGA-specific `model_id` / `model_id_header` fields instead of generic `headers`.
2. **Complexity of `mode: hybrid`**: Maintaining three modes (`local`, `hybrid`, `external`) adds conditional branching across configuration, `ConfigProvider`, delayed admin-approval revalidation, target listing, admin UI banners, audit semantics, and test matrices without a compelling v1 need. Reducing authorization to a clean binary model (**`local` vs `external`**) eliminates hybrid state-space complexity while preserving strict separation between target access and local bastion administration (`admin_roles`).
3. **P1 — Scattered authorization checks across 12+ points in 7 crates**: Target authorization is duplicated across three admission modules (`warpgate-core/src/approvals/authzen.rs` ~711 LOC, `warpgate-protocol-http/src/authzen_admission.rs` ~697 LOC, `warpgate-protocol-ssh/src/authzen_admission.rs` ~1,194 LOC), relies on global checks (`is_external_only_mode()`, `deny_uncovered_protocols()`), injects cross-crate coupling (`warpgate-web-ssh` re-exporting `warpgate-protocol-ssh::ssh_authzen_allows_browser_clients`), and alters core signatures (`Services::create_auth_state(..., allow_web_approval_bypass: bool)`). Every new entrypoint or protocol (e.g., `RemoteBrowser`) has to manually rewire AuthZEN checks.
4. **P2 / P3 — Monolithic client file & remaining CI failures**: `warpgate-common/src/authzen.rs` is a single ~2,650-line file, and two CI failure classes from PR #3090 remain unaddressed (`distinguishes_http_transport_and_timeout_failures` on Windows loopback SYN retry timing, plus 3 stale `pytest` assertions in `tests/test_http_authzen.py` and `tests/test_ssh_authzen.py`).

Refactoring P0/P1 (with `hybrid` removed) plus P2/P3 now dramatically lowers ongoing maintenance and rebase cost on our `v0.32.0+` fork (`feat/authzen-v032-rebased` and `integration/v032`), eliminates the exact architectural debt called out by Warpgate's maintainer, and prepares a clean, modular foundation should upstream collaboration resume.

## Target Stream & Git Lineage

- **Primary implementation stream**: `rgrente/warpgate` (`origin`) `v0.32.0+` fork lineage:
  - Phase 1 (pure AuthZEN refactoring): `feat/authzen-v032-rebased` (baseline `a82cf3b1`, based on `origin/main` `4d0ccb5e`).
  - Phase 2 (unified stack convergence including RBI × AuthZEN, `MEA-38`, `MEA-39`, `MEA-40`): `integration/v032` (baseline `32c01176`).
- **Companion UI repository**: `/srv/data/projects/warpgate-portal` (`rgrente/warpgate-portal`, `master` @ `700b808`) — API error contract (`200`/`401`/`403`/`503`) preserved unchanged; zero `hybrid` dependency in portal code.
- **Upstream & PR #3090 boundary (strictly read-only)**:
  - **Zero writes** to `warp-tech/warpgate` (`upstream`).
  - **Draft PR #3090** (`origin/feat/authzen-native-admission` @ `bbe91c9b`) remains strictly frozen and untouched pending explicit human direction / maintainer response.
  - **Zero OpenSpec leakage**: all specification files live exclusively in `/srv/data/projects/warpgate-openspec` (`origin/docs/openspec`). No `openspec/` directory, `.openspec*` file, or `.gitignore` edit may enter any code branch.

## What Changes

- **P0 — Single YAML configuration source & zero global singletons**:
  - Remove `AuthzenEnvConfig`, `AuthzenEnvKeys`, `AuthzenEnvConfigError`, `AUTHZEN_DENY_UNCOVERED_PROTOCOLS_ENV`, all ~28 `WARPGATE_*_AUTHZEN_*` / `WARPGATE_HTTP_AUTHZEN_*` / `WARPGATE_SSH_AUTHZEN_*` / `WARPGATE_AUTHZEN_APPROVAL_TTL_SECS` env constants, all hot-path `std::env::var_os` reads, and both global singletons (`RUNTIME_AUTHZ_CONFIG`, `CLIENT_POOL`) with all global accessor functions (`set_runtime_authorization_config`, `runtime_authorization_config`, `runtime_native_approval_ttl`, `runtime_forward_claims`, `is_external_only_mode`, `deny_uncovered_protocols`, `deny_uncovered_protocols_from`).
  - Establish `WarpgateConfigStore.authorization` (`warpgate.yaml`) as the **sole source of truth**, validated fail-fast at startup (`load_config` / `warpgate check` and `Services::new`), constructing an immutable `Arc<TargetAuthorizer>` holding its dedicated pooled `AuthzenClient` (`reqwest::Client`) and injected directly into `Services`.
  - Replace OpenFGA-specific `model_id` / `model_id_header` fields with generic `headers: BTreeMap<String, Secret<String>>` (subject to open decision `D1`), rejecting reserved HTTP framing/auth headers and explicitly rejecting legacy `model_id`/`model_id_header` keys fail-closed at startup so migration cannot silently evaluate against an unpinned model (`D5`).
  - Migrate all Rust unit/integration tests and Python E2E tests (`tests/test_http_authzen.py`, `tests/test_ssh_authzen.py`, `tests/run_live_authzen_http.py`, `tests/test_rbi_authzen_live.py`) to `warpgate.yaml` (`config_patch`), eliminating all AuthZEN env vars and all `set_runtime_authorization_config(None)` hacks.
- **Removal of `mode: hybrid` (binary `local` vs `external`)**:
  - Narrow `AuthorizationMode` to `Local | External` (default `Local`) and regenerate `config-schema.json`, gateway `openapi-schema.json`, and TypeScript API clients.
  - Fail closed at startup (`load_config` / `warpgate check` / `Services::new`) if an existing config file specifies `authorization.mode: hybrid` (never silently falling back to `local`).
  - Remove `hybrid` branches across `ConfigProvider`, `Services`, delayed approval revalidation, `GET /@warpgate/api/targets`, `GET /@warpgate/api/info`, `warpgate-web` (`AuthorizationModeBanner.svelte`), audit metadata, and test suites (re-anchoring `DA-01..DA-17` coverage across `local` and `external`).
- **P1 — Centralized authorization boundary in `warpgate-core`**:
  - Introduce `warpgate-core/src/authorization/` with a single `TargetAuthorizer` owned by `Services` (`pub authorizer: Arc<TargetAuthorizer>`), implementing target authorization, post-approval revalidation, target discovery/listing (`Resource Search` and `Batch Evaluations`), ticket policy, and structured audit through one unified boundary.
  - Consolidate the three duplicated admission modules (`warpgate-core/src/approvals/authzen.rs`, `warpgate-protocol-http/src/authzen_admission.rs`, `warpgate-protocol-ssh/src/authzen_admission.rs`) into `warpgate-core/src/authorization/`, leaving only a thin HTTP session/error adapter in `warpgate-protocol-http`.
  - Remove cross-crate coupling (`warpgate-web-ssh` no longer re-exports from `warpgate-protocol-ssh`) and restore the clean upstream `Services::create_auth_state` / `AuthStateStore::create` signatures (dropping `allow_web_approval_bypass: bool`).
  - Preserve all acquired security invariants by construction: compile-time anti fail-open type-state (`TargetAuthorization` sealed to `warpgate-core::authorization` + tickets, `PendingExternalAuthorization` / `ExternalAuthorizationProof`), delayed admin-approval invariants `I1..I5` (`MEA-38`), same-origin & immediate logout revocation (`MEA-39`), and unified RBI × AuthZEN enforcement on `integration/v032`.
- **P2 / P3 — Modular client & CI hardening**:
  - Split `warpgate-common/src/authzen.rs` into `warpgate-common/src/authzen/{mod.rs, types.rs, client.rs, tests/}`.
  - Fix the Windows loopback SYN-retry flake in `distinguishes_http_transport_and_timeout_failures` and realign the 3 stale `pytest` tests in `tests/test_http_authzen.py` and `tests/test_ssh_authzen.py`.

## Capabilities

### New Capabilities

- `authzen-core-refactoring`: YAML-only, singleton-free, binary (`local` | `external`) centralized target authorization architecture in `warpgate-core` with modular AuthZEN client, strict compile-time fail-closed guarantees, and deterministic multi-OS CI test coverage.

### Modified Capabilities

- Builds on and supersedes the prototype architecture described in active change `authzen-target-authorization` (retiring `hybrid`, env-var configuration, global singletons, and per-protocol admission duplication) while preserving the `portal-ui` (`GET /@warpgate/api/targets` `200`/`401`/`403`/`503`) and `remote-browser-access` / `stack-kubernetes-integration` (`I1..I5`, `SO-01..SO-26`) security contracts.

## Out of Scope

- **No application code changes during this design task (`MEA-60`)**: implementation starts only after independent QA/security design review (`MEA-61`) and human sign-off on open decisions `D1..D7`.
- **No modifications to `warp-tech/warpgate` (`upstream`)** or Draft PR #3090 (`bbe91c9b`).
- **OIDC refresh-token flow / live IdP group re-fetch**: remains a separate OIDC architecture topic (question #1 on PR #3090).
- **Local-identity-to-external-principal mapping** (allowing SSH-key / password-only / MySQL non-OIDC logins to evaluate against AuthZEN without browser OIDC claims): explicitly deferred to a future design (question #3 on PR #3090; tracked as open decision `D3`).
- **Continuous PDP revocation of already-open long-lived connections** (SSH/DB/Desktop/Web-client active streams): admission-only vs per-request enforcement semantics remain as documented in `MEA-39` (`L11`).
- **PAM Vague 2 implementation** (`rbi-egress-auth`, `rbi-file-transfer-sas`, `rbi-session-recording`): intentionally paused until this AuthZEN refactoring is designed, reviewed, and landed.

## Impact

- `warpgate-common`: `AuthorizationMode` (`Local | External`), `AuthzenYamlConfig` (`headers`, no `model_id`/`model_id_header`, no env vars/singletons), modular `src/authzen/{mod,types,client,tests/}`, regenerated `config-schema.json`.
- `warpgate-core`: new `src/authorization/` (`TargetAuthorizer`, `AuthorizationProofSource`, `TargetListRequest`/`TargetListError`, unified audit), `Services.authorizer: Arc<TargetAuthorizer>`, pure-RBAC `ConfigProvider`, removal of `src/approvals/authzen.rs` and `allow_web_approval_bypass`, unified `admit_target_session` & `db_auth.rs`.
- `warpgate-protocol-http`: thin HTTP claims/error adapter, unified `catchall.rs`, `approval_gate.rs`, `middleware/ticket.rs`, `api/targets_list.rs`, `api/common.rs` (Web-SSH, Web-Desktop, Web-RBI), `api/info.rs`; removal of `src/authzen_admission.rs`; regenerated gateway `openapi-schema.json`.
- `warpgate-protocol-ssh` & `warpgate-web-ssh`: SSH uses `services.authorizer` directly; removal of `warpgate-protocol-ssh/src/authzen_admission.rs` (1,194 LOC) and cross-crate re-export in `warpgate-web-ssh/src/lib.rs`.
- `warpgate-desktop-auth` & `warpgate-protocol-kubernetes`: unified calls to `services.authorizer` without `protocol_authzen_active()` / `deny_uncovered_protocols()` boilerplate.
- `warpgate-web` & `warpgate-portal`: removal of `hybrid` branch in `AuthorizationModeBanner.svelte`, regenerated TS gateway API client; `warpgate-portal` API error handling preserved without breaking changes.
- `tests/`: `tests/test_http_authzen.py`, `tests/test_ssh_authzen.py`, `tests/run_live_authzen_http.py`, `tests/test_rbi_authzen_live.py`, and `warpgate-protocol-http/tests/delayed_admin_approval_e2e.rs` migrated to YAML-only binary mode.
