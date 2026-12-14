# AuthZEN target-list inventory

## Scope and summary

This document inventories every target-list entry point in Warpgate—the browser gateway, user and admin HTTP APIs, the native SSH target-selection menu, and the self-service ticket-request target picker—and how each interacts with `authorization.mode` (`local` / `hybrid` / `external`) and `authorization.authzen` in `warpgate.yaml`.

Key security properties of the current implementation:

- **No target-connection authorization bypass**: target lists are advisory views. Every connection path (HTTP proxy, Browser SSH/Desktop, Native SSH, Native Desktop, Database, and Kubernetes) reloads and re-authorizes the target against the current database row and evaluates AuthZEN (including post-approval re-evaluation after delayed admin approval, and parent-session liveness checks on browser web clients) before dialing.
- **Unified AuthZEN target-list filtering**: `GET /@warpgate/api/targets` (and its `/_warpgate/api/targets` alias) filters **all governed protocols** (HTTP, SSH, MySQL, PostgreSQL, Kubernetes, VNC, RDP) via AuthZEN Resource Search (`resource_search_endpoint`) or Access Evaluations Batch (`evaluations_endpoint` / `evaluate_batch`), respecting `local`, `hybrid`, and `external` modes.
- **SSH menu pre-filtering**: the native SSH menu loads `list_targets()` once and filters to SSH targets (`TargetOptions::Ssh`) before building `candidate_ids` for Resource Search or `evaluate_batch`, so non-SSH targets are never sent to the PDP tagged as `Protocol::Ssh` and never count toward `MAX_BATCH_RESOURCES`.
- **Fail-closed defaults**: `authorization.authzen.deny_uncovered_protocols` defaults to `true`, tickets are blocked before `authorize_and_spend_ticket` across native protocols when AuthZEN is active, and any PDP/config/identity error during list evaluation fails closed for the request.

## Actual target-list surfaces and paths

| Surface | Actual path / entry point | Consumer and returned scope | Authorization and AuthZEN filtering |
|---|---|---|---|
| User target API | `GET /@warpgate/api/targets?search=...`; identical route mounted at `GET /_warpgate/api/targets?search=...` | Gateway SPA; returns ID, name, description, kind, external host, initial HTTP path, database name, and group metadata for all protocols | `AuthedSession`. Ticket session is restricted to its target; admin token gets an empty list; other identities apply `authorized_target_ids(user_id)` in `local`/`hybrid` mode (bypassed in `external` mode). When AuthZEN is enabled and any governed target is eligible, filters all governed protocols through Resource Search or `evaluate_batch` before fuzzy filtering (`warpgate-protocol-http/src/api/targets_list.rs`, `warpgate-protocol-http/src/authzen_admission.rs`). |
| Gateway browser list | `/@warpgate` (also served below `/_warpgate`) | `warpgate-web/src/gateway/TargetList.svelte`; calls `api.getTargets`, groups and searches results, then opens HTTP, web SSH, web desktop, instructions, or an admin edit link | Trusts the user API result for display only. Actual open paths re-authorize and evaluate AuthZEN (and post-approval re-evaluation) independently. |
| Ticket-request picker API | `GET /@warpgate/api/ticket-request-targets`; also `/_warpgate/api/ticket-request-targets` | Self-service ticket request UI/API; returns ID, name, kind, and target duration cap | Rejects ticket sessions; requires self-service enabled; excludes targets with ticket requests disabled. If `ticket_request_show_all_targets` is false, intersects local RBAC; if true, intentionally exposes all requestable targets (`warpgate-protocol-http/src/api/ticket_request_targets.rs`). Not filtered by AuthZEN (intentionally allows requesting access to targets the user cannot yet reach; note that issued tickets are blocked before spend on native protocols and cannot satisfy browser OIDC claims while AuthZEN is active). |
| Admin target API | `GET /@warpgate/admin/api/targets?search=...&group_id=...`; alias under `/_warpgate/admin/api/targets` | Admin SPA and API clients; full administrative target inventory | Requires `AdminContext` (at least one local bastion admin permission; `admin_roles` remain local even in `external` mode). Callers without `TargetsEdit` receive redacted target credentials (`warpgate-admin/src/api/targets.rs`, `warpgate-admin/src/api/admin_scheme.rs`). |
| Admin browser list | `/@warpgate/admin#/manage/targets` (also `/_warpgate/admin#/manage/targets`) | `warpgate-web/src/admin/config/targets/Targets.svelte`; calls admin `getTargets` | Uses admin API results; administrative inventory view, not a connectable-target list. |
| Native SSH menu | No HTTP path. Entered by an authenticated untargeted SSH login with a PTY (`TargetSelection::Menu`) | Terminal target picker containing SSH targets only | Loads `list_targets()` once, filters to `TargetOptions::Ssh` (and `authorized_target_ids(user_info.id)` unless in `external` mode), then calls `authorized_menu_target_ids` (Resource Search or `evaluate_batch` over the SSH-only `candidate_ids`), fills empty SSH usernames, and sorts by name (`warpgate-protocol-ssh/src/server/session.rs`, `warpgate-protocol-ssh/src/authzen_admission.rs`). |

Related administrative routes (not general user target lists):

- `GET /@warpgate/admin/api/role/{id}/targets` is a role-assignment detail list (`warpgate-admin/src/api/roles.rs`).
- Admin detail and mutation routes under `/@warpgate/admin/api/targets/{id}` and `/roles` are target management endpoints.
- `Services::config_provider.list_targets()` is the unfiltered storage enumeration used as internal input; it is not an authorization boundary.

## Data flow

### User HTTP API and browser (`GET /api/targets`)

1. The HTTP listener mounts the control-plane route tree under `/@warpgate` and `/_warpgate` behind `inject_request_authorization` (`warpgate-protocol-http/src/lib.rs`).
2. Middleware resolves a server-side browser session, user API token, admin token, or verified cluster-forwarded identity into `AuthenticatedRequestContext` (`warpgate-protocol-http/src/api/auth_scheme.rs`).
3. `targets_list` (`warpgate-protocol-http/src/api/targets_list.rs`) loads all target groups and all configured targets and establishes the complete eligible set **before** applying the attacker-controlled `search` query:
   - Ticket session: retains only `target_id`.
   - Admin token: clears the list.
   - Other identities: in `local` and `hybrid` modes, retains only IDs returned by `authorized_target_ids(user_id)`; in `external` mode (`is_external_only_mode()`), skips local `target_roles` filtering so AuthZEN is the sole authority.
4. When any governed target is present (all target protocols: HTTP, SSH, MySQL, PostgreSQL, Kubernetes, VNC, RDP), `targets_list` builds `AuthzenTargetResource` candidates `(target_id, protocol)` and invokes `authzen_admission::authorized_target_ids(session, &ctx, &candidates)`:
   - When AuthZEN is disabled (`Ok(None)`), the locally authorized list is unchanged.
   - When `resource_search_endpoint` is configured, executes bounded paginated Resource Search (`search_resources`) and parses returned UUIDs.
   - Otherwise when `evaluations_endpoint` is configured, executes bounded batch evaluation (`evaluate_batch`) over the candidate resources.
   - Re-reads and compares the verified OIDC subject after the PDP call completes to defeat expiry or session-claim mutation races.
   - Any missing identity, config error, PDP error, or malformed response fails the request closed before anything is returned.
5. Applies fuzzy filtering (`fuzzy_filter_targets`) and retains only `visible_ids`, projecting non-secret `TargetSnapshot` metadata.

### Native SSH menu

1. Untargeted SSH login under AuthZEN is allowed only when `resource_search_endpoint` or `evaluations_endpoint` is configured (`allows_untargeted_login()`).
2. `start_target_selection_menu` (`warpgate-protocol-ssh/src/server/session.rs`) calls `list_targets()` once and filters via `ssh_menu_candidates` to `TargetOptions::Ssh` (and `authorized_target_ids(user_info.id)` when not in `external` mode).
3. `candidate_ids` (containing only eligible SSH target IDs) are passed to `authorized_menu_target_ids`, which verifies the fresh untargeted approval OIDC snapshot, runs Resource Search or `evaluate_batch` (tagging each candidate as `Protocol::Ssh`), and re-verifies the approval snapshot afterward.
4. On menu selection, Warpgate does **not** trust the earlier menu snapshot: it reloads the target by ID, re-authorizes, evaluates AuthZEN at selection and near dial (including post-approval re-evaluation after delayed admin approval), and fails closed on any revocation or expiry.

### Admin list

1. `AdminContext` requires an authenticated caller with at least one local admin permission; resolution errors fail closed.
2. Queries all targets, optionally filters by group and fuzzy search, and redacts secret-bearing fields unless the caller has `TargetsEdit`.
3. Access roles and AuthZEN target policies do not filter this administrative inventory view.

## Identity provenance and authorization modes

### Authorization modes (`warpgate.yaml`)

- **`local`**: Warpgate's `active_role_assignment_query()` (`UserRoleAssignment.role_id = TargetRoleAssignment.role_id` with active/unrevoked/unexpired filter) governs both list filtering and connection authorization.
- **`hybrid`**: both local role assignments and AuthZEN must allow access (intersection).
- **`external`**: AuthZEN is the sole authority for target access and target listing; local `target_roles` are bypassed while bastion `admin_roles` remain local.

### AuthZEN identity

- **HTTP / Browser targets & `GET /api/targets`**: `authzen_admission::fresh_subject` requires a full user session (`SessionAuthorization::User`), the server-side HTTP session ID, SSO login state bound to that exact `(user_id, session_id)`, and unexpired `VerifiedOidcClaims` (issuer, subject, present groups claim, plus allowlisted `forward_claims`). Checked both before and after PDP evaluation. HTTP tickets, password-only sessions, API tokens, and admin tokens cannot manufacture this subject.
- **Native protocols (SSH, Desktop RDP/VNC, Database, Kubernetes)**: uses the verified OIDC claims projection captured on the consumed browser web approval (`warpgate-core/src/approvals/mod.rs`), bounded by `native_approval_ttl_seconds` (default 600s) and re-checked after PDP evaluation. Native protocol tickets are rejected before `authorize_and_spend_ticket`.

## Connection admission vs. list visibility

List membership never grants connection access:

- **HTTP proxy & WebSocket upgrade**: `warpgate-protocol-http/src/catchall.rs` re-authorizes and evaluates AuthZEN immediately before upstream dispatch.
- **Browser SSH & Browser Desktop**: `authorize_web_client_target` evaluates AuthZEN initially; `web_client_post_approval_check` (`warpgate-protocol-http/src/api/common.rs`) verifies the parent `UserSession` and backing `HttpSession` are still active (not logged out, revoked, or expired) and re-evaluates AuthZEN and OIDC claims freshness after delayed admin approval before dialing.
- **Native Desktop (RDP/VNC), Database (PostgreSQL/MySQL), and Native SSH**: evaluate AuthZEN before holding for admin approval and re-evaluate after delayed admin approval before connecting.
- **Kubernetes**: `authorize_kubernetes_target` (`warpgate-protocol-kubernetes/src/server/auth.rs`) evaluates AuthZEN on direct admission. In multi-node HA clusters, `authorize_kubernetes_join` returns `403 Forbidden` under AuthZEN (or `deny_uncovered_protocols`), so HA Kubernetes deployments under AuthZEN **require sticky sessions**.

## Intentional visibility boundaries

1. **Ticket-request picker (`ticket_request_show_all_targets=true`)**: intentionally exposes requestable targets the user cannot yet access so users can request temporary tickets. This is configuration-controlled and does not grant access (tickets themselves are blocked under AuthZEN).
2. **Admin inventory**: any user with at least one local admin permission can list target inventory (with secrets redacted unless `TargetsEdit` is held).
3. **Fuzzy-search execution order**: `GET /api/targets` resolves authorization and AuthZEN filtering *before* applying the user-supplied `search` string, preventing search queries from suppressing required PDP checks or acting as an existence oracle.
