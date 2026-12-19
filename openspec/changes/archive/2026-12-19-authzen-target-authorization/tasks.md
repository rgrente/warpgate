# Work plan

> **Superseded on fork (2026-12-19, `MEA-95` / Arbitrage A2)**: All fork-side POC objectives below were completed and subsequently superseded on `v0.32.0+` (`feat/authzen-v032-rebased` @ `7beba0a8`, `integration/v032` @ `b6e07328`) by `2026-12-19-authzen-core-refactoring` → [`openspec/specs/authzen-core-refactoring/spec.md`](../../../specs/authzen-core-refactoring/spec.md). Passive upstream tracking of `warp-tech/warpgate#3022` and frozen Draft PR `#3090` (`bbe91c9b`) has been decoupled into [`UPSTREAM_AUTHZEN_TRACKING.md`](../../../../UPSTREAM_AUTHZEN_TRACKING.md).

Status uses checked boxes only for evidence already observed, not for implementation intentions.

## Proven experimental baseline

- [x] OpenFGA AuthZEN evaluation/search: ops allow and lecture deny in direct PDP tests.
- [x] Native SSH + Pocket ID approval + OpenFGA allowed to demo target.
- [x] SSH denied after removing test policy without restarting Warpgate; rule restored and checked.
- [x] SSH denied with isolated test PDP endpoint unreachable; endpoint restored and checked.
- [x] Local source library suites core, SSH and HTTP passed after latest non-deployed changes.

## Before extending coverage

- [x] Inventory every admission and list endpoint by protocol, native/browser, tickets and caching; identify enforcement gaps. Source-level matrix in `warpgate-authzen-source/docs/authzen-entrypoint-coverage.md`; live E2E allow, TTL/grace, and hot revocation verified 2026-12-10/11 across HTTP, Browser SSH (`403`), native SSH, PostgreSQL, Kubernetes, **native & browser VNC**, **native & browser RDP** (including fix in `warpgate-desktop-auth` so pure `["web"]` OIDC policies skip local password check), and MySQL fail-closed limitation documented.
- [x] Exercise actual browser SSH, ticket, menu and cached approval entrypoints; helper tests are insufficient. Temporary-instance tests cover browser SSH/desktop AuthZEN allow/deny/fail-closed (`tests/test_http_authzen.py`), uncovered-protocol guard (`WARPGATE_AUTHZEN_DENY_UNCOVERED_PROTOCOLS`), SSH ticket non-consumption, native menu and remembered approvals.
- [x] Review identity binding and verified claim provenance, including username reuse and session transitions. Same-browser OIDC user replacement is covered sequentially; concurrent storage and middleware rotation fixed to single-winner atomic rotation (`SharedSessionStorage::rotate_session` + `SharedServerSession`, PR 0). Audited 2026-12-11: both HTTP (`SsoLoginState.claims_user_id` + `claims_auth_session_id`, rechecked before & after PDP) and native approvals (`SessionApprovalRequest.user_id` UUID, stored in shared SQL DB with portable `timestamp_with_time_zone()`) are immune to `username` reuse and target-name reuse, and cluster-safe across multi-node DB backends (assuming standard NTP clock sync across nodes).
- [x] Decide session revocation and group freshness with user; keep unapproved assumptions explicit. Decision (2026-12-10): keep login-time OIDC groups in session for the POC; defer short-TTL claim expiry and back-channel `refresh_token` refresh to a separate OIDC refresh US (linked as a follow-up improvement).

## Common contract and search

- [x] Define typed mode and configurable subject/action/resource vocabulary, with compatibility plan for POC `ssh_target`. (Implemented via `AuthorizationMode::{Local, Hybrid, External}` and `AuthzenYamlConfig` `action` / `resource_type` in `warpgate-common/src/config/mod.rs` & `authzen.rs`; unified on `resource.type = "target"` + `properties.protocol`.)
- [x] Implement AuthZEN Resource Search client with strict parsing, bounded pagination and tests proving sent payloads; experimentally wired into the HTTP target list and native SSH menu. Neither latest integration is established as deployed in the running POC.
- [x] Exercise search against a PDP across multiple real pages where supported; single-page OpenFGA fixture passed. Real OpenFGA `v1.23.0` check (2026-12-11, 5 targets with `page.limit=2`) showed OpenFGA ignores `page.limit` and returns all 5 results in 1 page (`page: null`). **Fixed 2026-12-11**: `AuthzenClient::search_resources` now treats `page.limit` as an advisory pagination hint (keeping `max_results` + `MAX_RESPONSE_BODY_BYTES` as hard bounds), so OpenFGA deployments with >100 matching targets succeed cleanly (`poc/authzen` + PR 2–PR 4). Interoperability verified 2026-12-11 against **Topaz `v0.33.31`** (automated Warpgate HTTP E2E + live manual Web/SSH/Postgres/K8s + hot revocation + `auth_scheme: basic`) AND **Cerbos `v0.58.0`** (live ABAC via new `evaluations_endpoint` batch `/access/v1/evaluations` + Web UI/SSH menu + TTL/Postgres/K8s + live protocol-based revocation); documented in `docs/experimental-authzen-poc.md`.
- [x] Add inventory intersection and correct local/hybrid/external composition with error behavior. (Implemented and verified live in `local`, `hybrid`, and `external` modes across OpenFGA, Topaz, and Cerbos, with fail-closed behavior and `close_sessions_without_role_access` skipped in `external` mode; 585/585 tests passed on `upstream/main`.)
- [x] HTTP experimental path re-evaluates independently at opening; automated test denies after Search allows.
- [x] Apply and test independent opening evaluation across remaining protocols. (`warpgate-core/src/approvals/authzen.rs` + `warpgate-desktop-auth`, `warpgate-core/src/db_auth.rs`, `warpgate-protocol-kubernetes`, `warpgate-protocol-http/src/api/common.rs`; unit & HTTP integration tests passed).

## HTTP and other protocols

- [x] Exercise HTTP proxy and WebSocket allow/deny, identity binding and selected failure scenarios through temporary actual entrypoints, using a simulated IdP and PDP.
- [x] Exercise HTTP Search and Evaluation with a disposable real OpenFGA PDP and simulated IdP, including denial and fail-closed list/opening after stopping that disposable PDP; no claim of another PDP or Pocket ID coverage.
- [x] Run real Pocket ID → browser → OpenFGA → demo-web allow/deny/outage tests in isolated instance. (Live `allow`, dynamic `deny` after tuple removal without restart, and OpenFGA `outage` fail-closed `403`/list error all verified 2026-12-10 on `warpgate-authzen-poc` with Pocket ID + OpenFGA `01M9GN1Q6PPY938TZGCDJKENMB` + `demo-web`, plus live Browser SSH `403`.)
- [x] Cover SSH browser, SQL, Kubernetes and remaining protocols incrementally before claiming universal coverage. (Code + unit/HTTP integration tests green; live E2E per protocol remains open.)

## Upstream preparation

- [x] Agree contribution decomposition and human review; no PR or issue in third-party repository without explicit confirmation. (PR 0–PR 4 decomposition and `warpgate.yaml` schema drafted in `upstream-plan.md`.)

> **Upstream watch decoupled (2026-12-19, `MEA-95` / Arbitrage A2)**: Passive monitoring of maintainer responses on `warp-tech/warpgate#3022` / frozen Draft PR `#3090` (`bbe91c9b`) and any future upstream PR slicing from `feat/authzen-v032-rebased` (`7beba0a8`+) are tracked separately in [`UPSTREAM_AUTHZEN_TRACKING.md`](../../../../UPSTREAM_AUTHZEN_TRACKING.md).

## Hardening & UX alignment (decided 2026-12-10)

- [x] Consolidate AuthZEN configuration and `AuthzenClient` HTTP pool across `warpgate-core`, `warpgate-protocol-ssh`, and `warpgate-protocol-http` (remove per-request `Config::from_env()` + `reqwest::Client` reconstruction). (`AuthzenEnvConfig` + `CLIENT_POOL` in `warpgate-common/src/authzen.rs`; 452 Rust lib tests passed).
- [x] Unify `resource.type` on `"target"` (with protocol metadata) across all protocols and migrate the POC OpenFGA model, tuples, and tests from `ssh_target`/`http_target`. (Rust code, Python test assertions, `openfga-poc/model.json` + tuples + `verify.py` migrated to `01M9GN1Q6PPY938TZGCDJKENMB`, `warpgate` binary rebuilt and `warpgate-authzen-poc` restarted).
- [x] Extend `GET /api/targets` Resource Search intersection to all AuthZEN-governed protocols (SSH, RDP/VNC, DB, Kubernetes, in addition to HTTP). (`warpgate-protocol-http/src/api/targets_list.rs` + `authzen_admission.rs`; 83 HTTP lib tests passed).
- [x] Add short-TTL web approval binding (5–15 min) for native multi-connection protocols (DB, K8s, RDP/VNC) while keeping per-opening PDP re-evaluation. (`fresh_protocol_authzen_subject_with_ttl` + `WARPGATE_AUTHZEN_APPROVAL_TTL_SECS` default 600s, bounded 60..=3600s; `warpgate-core --features sqlite` 180 passed).
- [x] Execute live E2E verification on native protocols (Postgres, Kubernetes, SSH, VNC, RDP) after `demo-web` deny/outage. (Verified 2026-12-10/11 on `warpgate-authzen-poc` in pure `warpgate.yaml` `authorization.mode: external` with Pocket ID + OpenFGA: **PostgreSQL** `demo-pg`, **SSH** `demo-ssh`/`demo-ssh-2`, **Kubernetes** `demo-k8s`, **VNC** `demo-vnc`, **RDP** `demo-rdp` allow/TTL/hot revocation; **MySQL** `demo-mysql` fail-closed limitation documented; **Admin UI** read-only `authorization_mode` banner verified; **`forward_claims`** with optional `default` verified live with `role=admin`, `role=admini`, and `role` absent → `""`.)
- [x] Run `cargo fmt`, `cargo clippy --no-deps -- -D warnings`, `fmt-toml`, `config-schema`, and `warpgate-web` (`biome ci` + `svelte-check` + `vite build`) across upstream PR branches PR 1–PR 4 on `rgrente/warpgate` (587/587 Rust tests passed; zero secrets/lab data in diffs).
