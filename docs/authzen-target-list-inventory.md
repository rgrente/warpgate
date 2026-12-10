# AuthZEN target-list inventory

## Scope and conclusion

This is a read-only inventory of target-list entry points in this checkout, with particular attention to the experimental AuthZEN POC. It covers the browser gateway, user and admin HTTP APIs, the SSH target-selection menu, and the ticket-request target picker.

There is **no target-connection authorization bypass in the inspected paths**: the ordinary lists are locally RBAC-filtered, and selecting or naming a target is authorized again against the current database row before a connection is admitted. AuthZEN is also evaluated at the actual HTTP/SSH admission points where the POC supports it.

There **is an AuthZEN filter/visibility mismatch**: `GET /@warpgate/api/targets` (and its `/_warpgate` alias) intersects targets with local RBAC only. Consequently, a locally granted HTTP target can be returned even though AuthZEN will deny its proxy request. The same browser list can return SSH targets while SSH AuthZEN is enabled even though browser SSH and the untargeted native SSH menu are deliberately unavailable in the POC. This leaks target metadata already available under local RBAC; it does not grant access.

The smallest safe integration slice is therefore the browser/user `GET /targets` API, initially for **HTTP targets only**: when HTTP AuthZEN is enabled, intersect locally authorized HTTP target IDs with a bounded AuthZEN Resource Search for `connect` on `http_target`, using the same verified, session-bound OIDC subject as HTTP admission. Keep the existing per-request admission evaluation authoritative.

## Actual target-list surfaces and paths

| Surface | Actual path / entry point | Consumer and returned scope | Authorization/filtering |
|---|---|---|---|
| User target API | `GET /@warpgate/api/targets?search=...`; identical route also mounted at `GET /_warpgate/api/targets?search=...` | Gateway SPA; returns ID, name, description, kind, external host, initial HTTP path, database name, and group metadata for all protocols | `AuthedSession`; ticket session is restricted to its target; admin token gets an empty list; other identities are intersected with `authorized_target_ids(user_id)` after fuzzy search (`warpgate-protocol-http/src/api/targets_list.rs:48-115`, mounts in `warpgate-protocol-http/src/lib.rs:185-207,298-300`) |
| Gateway browser list | `/@warpgate` (also served below `/_warpgate`; canonical redirects/links generally use `/@warpgate`) | `warpgate-web/src/gateway/TargetList.svelte`; calls `api.getTargets`, groups and searches results, then opens HTTP, web SSH, web desktop, instructions, or an admin edit link | Trusts the user API result. The UI itself adds no authorization. Actual open paths authorize again (`TargetList.svelte:62-213,234-344`) |
| Ticket-request picker API | `GET /@warpgate/api/ticket-request-targets`; also `/_warpgate/api/ticket-request-targets` | Self-service ticket request UI/API; returns ID, name, kind and target duration cap | Rejects ticket sessions; requires self-service enabled; excludes targets with ticket requests disabled. If `ticket_request_show_all_targets` is false, intersects local RBAC; if true, intentionally exposes all requestable targets (`warpgate-protocol-http/src/api/ticket_request_targets.rs:35-90`) |
| Admin target API | `GET /@warpgate/admin/api/targets?search=...&group_id=...`; alias under `/_warpgate/admin/api/targets` | Admin SPA and API clients; full administrative target inventory | Requires `AdminContext`, meaning an authenticated user with at least one admin permission. It does not apply access-role target RBAC. Callers without `TargetsEdit` receive redacted target credentials; callers with it receive editable values (`warpgate-admin/src/api/targets.rs:20-76`; `warpgate-admin/src/api/admin_scheme.rs:43-132`) |
| Admin browser list | `/@warpgate/admin#/manage/targets` (the same embedded app is available through the `/_warpgate` mount) | `warpgate-web/src/admin/config/targets/Targets.svelte`; calls admin `getTargets`, with search/group selection | Uses admin API results; create/edit affordances use admin permission flags. It is an inventory view, not a connectable-target list (`Targets.svelte:1-119,154-228`) |
| Native SSH menu | No HTTP path. Entered by an authenticated SSH login with no named target, a PTY, and `TargetSelection::Menu` | Terminal target picker containing SSH targets only | Loads `authorized_target_ids(user_info.id)`, loads all targets, intersects IDs, keeps only SSH options, fills an empty target username from the authenticated username, and sorts by name (`warpgate-protocol-ssh/src/server/session.rs:1138-1196`) |

Related but not general lists:

- `GET /@warpgate/admin/api/role/{id}/targets` is a role-assignment/admin detail list, not the user target catalog (`warpgate-admin/src/api/roles.rs:207`).
- Admin detail and mutation routes under `/@warpgate/admin/api/targets/{id}` and `/roles` are target management, not list entry points.
- `Services::config_provider.list_targets()` is the common unfiltered storage enumeration used as input by several surfaces; it is not itself an authorization boundary.

## Data flow

### User HTTP API and browser

1. The HTTP listener mounts the same control-plane route tree under both `/@warpgate` and `/_warpgate` and runs `inject_request_authorization` around it (`warpgate-protocol-http/src/lib.rs:185-207,298-304`).
2. Middleware resolves a server-side browser session, user API token, admin token, or verified cluster-forwarded identity into `AuthenticatedRequestContext`. Merely sending a cookie, token-shaped value, or cluster header does not construct that context (`warpgate-protocol-http/src/api/auth_scheme.rs:8-74,200-273`).
3. `AuthedSession` extracts that context. `targets_list` loads all target groups and all configured targets, fuzzy-filters them, then applies the identity-specific ID filter.
4. For a normal user session or user API token, `authorized_target_ids` performs one database query joining active user-role assignments to target-role assignments and returns distinct target IDs.
5. The handler projects only list fields into `TargetSnapshot`; target credentials/options are not returned, although connection metadata such as `external_host`, database name, and group is intentionally visible.
6. The SPA sorts/groups the response and derives connection URLs. The list is advisory: web SSH/desktop creation and HTTP proxying go through their own current-row authorization and approval paths.

### Native SSH menu

1. SSH protocol authentication produces `AuthStateUserInfo`; only an accepted authentication state can produce the sealed `AuthorizedIdentity` capability (`warpgate-core/src/config_providers/mod.rs:122-176`).
2. An untargeted authenticated session with a PTY starts the menu. It queries active local grants and displays only matching SSH targets.
3. On selection, it does **not** trust the earlier menu snapshot. It reloads the target by ID, calls `authorize_for_target`, narrows to SSH, and then starts the target session/approval flow (`warpgate-protocol-ssh/src/server/session.rs:894-948`). This closes role revocation, deletion, protocol-change, and stale-options races.
4. When SSH AuthZEN is configured, required, or malformed, untargeted login is rejected before the menu because this POC requires a fresh approval bound to a named target (`warpgate-protocol-ssh/src/authzen_admission.rs:163-185`; `server/session.rs:2588-2600`).

### Admin list

1. The admin API is mounted below each control-plane alias.
2. `AdminContext` is created only when the authenticated caller resolves to a nonempty admin permission set; resolution errors fail closed.
3. The list queries every target, optionally filters by group and fuzzy search, and redacts secret-bearing fields unless the caller has `TargetsEdit`.
4. No access-role intersection is expected: this is administrative inventory. The current permission model intentionally lets an administrator with any admin permission see redacted target metadata.

## Identity provenance

### Local identity used for list RBAC

- Browser login session: `RequestAuthorization::Session(SessionAuthorization::User { user_id, username })`, recovered from server-side session state.
- Ticket session: `SessionAuthorization::Ticket { user_id, target_id, ... }`; the general user list uses the ticket's target ID directly.
- User API token: validated by the database config provider and represented as `RequestAuthorization::UserToken { user_id, username }`.
- Static admin token: `RequestAuthorization::AdminToken`, with no user identity; the user target list explicitly returns no targets.
- Cluster forwarding: accepted only after peer TLS identity and forwarded-user resolution have produced request context; a node header alone is insufficient.
- Native SSH: `AuthStateUserInfo` comes from an accepted protocol credential policy, then becomes `AuthorizedIdentity`.

`RequestAuthorization::user_id()` returns a nil UUID for admin-token and cluster-peer variants, but the general target-list handler special-cases only the admin token. A raw `ClusterPeer` is not a valid standalone user-list identity in the normal forwarding design; forwarded user requests are resolved to a user authorization before the security scheme fires. This invariant should be preserved or made explicit if the handler is refactored.

### AuthZEN identity

The HTTP POC does not derive its subject from the local user row, browser input, API token, or UserInfo. `authzen_admission::fresh_subject` requires:

- a full user authorization in the authenticated request context;
- the server-side HTTP session ID;
- the SSO login state bound to that same local user and session; and
- an unexpired `VerifiedOidcClaims` projection with issuer, subject, and a present groups claim.

The projection originates only from cryptographically verified OIDC ID-token claims and is checked again after an allow response (`warpgate-protocol-http/src/authzen_admission.rs:144-202`; `warpgate-sso/src/request.rs:103-155`). HTTP tickets, password sessions lacking the projection, API tokens, admin tokens, and browser-supplied values cannot manufacture this subject.

SSH AuthZEN uses a different, stricter provenance: the verified OIDC projection stored with the exact consumed web approval for the SSH session and named target (`warpgate-core/src/approvals/mod.rs:86-118`; `warpgate-protocol-ssh/src/authzen_admission.rs:188-230`). That is why the native untargeted menu and browser SSH are deliberately unsupported while SSH AuthZEN is active.

## Local RBAC semantics

`active_role_assignment_query()` is the shared basis for both single-target authorization and list authorization. It joins:

```text
UserRoleAssignment.role_id = TargetRoleAssignment.role_id
```

and applies `UserRoleAssignment::active_condition`, excluding revoked and expired user-role assignments. `has_role_access(user_id, target_id)` adds both IDs and performs an existence check. `authorized_target_ids(user_id)` adds the user ID and selects distinct target IDs (`warpgate-core/src/config_providers/db.rs:34-82,896-928`).

Thus the user API and SSH menu use the same local grant semantics as connection authorization. Target groups are presentation metadata only; they do not grant access. Admin roles are separate from access roles and do not implicitly add a target to the user list.

Connection admission is stronger than list membership:

- `authorize_for_target` checks the current target ID and returns a typed authorization capability only on success.
- HTTP proxying obtains local authorization, starts approval/session admission, then runs the HTTP AuthZEN evaluation immediately before upstream dispatch (`warpgate-protocol-http/src/catchall.rs:35-123`).
- Native SSH named selection and menu selection reauthorize before opening; SSH AuthZEN is an additional dial gate.

## Bypass and disclosure assessment

### No observed connection bypass

- A forged or stale list item cannot be used as authorization: connect paths reload/recheck the target.
- Search runs before the user API's authorization intersection, but unauthorized rows are removed before serialization; there is no response-body filter leak.
- Menu state is reauthorized at selection, closing the meaningful time-of-check/time-of-use gap.
- AuthZEN allows are additive to local RBAC and approval, not replacements.
- The existing AuthZEN Resource Search client is not wired to any list handler, so it currently cannot accidentally broaden local results.

### Actual or intentional visibility differences

1. **AuthZEN mismatch on the general user list.** Locally authorized targets are returned without an external-policy intersection. For HTTP this can reveal target name, description, kind, external host/path, database name, and group for a target whose actual proxy request will be denied by AuthZEN. Severity is metadata/UX, not admission bypass.
2. **SSH browser mismatch.** The same mixed-protocol list can show SSH targets while SSH AuthZEN makes browser SSH creation unavailable. The native SSH menu itself is not exposed under AuthZEN because untargeted SSH login is denied.
3. **Ticket-request policy disclosure.** With `ticket_request_show_all_targets=true`, the ticket picker intentionally reveals every requestable target, including ones the user cannot currently access. This is required for requesting new access and is configuration-controlled, not an accidental RBAC bypass. AuthZEN currently does not govern this catalog or ticket issuance.
4. **Admin inventory breadth.** Any caller with at least one admin permission can list every target and see non-secret metadata. Credential-bearing values are redacted without `TargetsEdit`. This is the current admin-RBAC design, not access-role leakage.
5. **Fuzzy-search ordering.** Both user and admin handlers search the full in-memory collection before authorization/redaction. Because only filtered/redacted rows are serialized, this does not directly disclose excluded rows. It could theoretically create a coarse timing side channel dependent on total inventory size/search matches; no practical target-existence oracle was found in the response semantics.

## Existing tests at the entry points

Direct coverage found:

- `warpgate-protocol-http/src/api/auth_scheme.rs`: rejects an arbitrary cookie, missing credentials, an unverified cluster header, and an unresolved token before guarded APIs.
- `tests/test_http_csrf.py:97`: unauthenticated/cross-origin use of `GET /@warpgate/api/targets` receives 401.
- `tests/test_user_api_token_restrictions.py:68-101`: endpoint allowlisting can deny token access to `GET /@warpgate/api/targets`, while a browser session still succeeds; admin API permission checks remain separate.
- `warpgate-protocol-http/src/api/targets_list.rs:130-157`: unit coverage for projecting the configured initial HTTP path.
- `tests/test_ticket_requests.py:82-114`: ticket-request picker returns the target-specific duration cap; nearby tests cover self-service policy behavior.
- `tests/test_api.py:2290-2337`: admin list, detail, and role-target lists include the target but redact HTTP header/URL credentials for an administrator without `TargetsEdit`; update is denied; an edit-capable admin round-trips the values.
- `warpgate-protocol-ssh/src/authzen_admission.rs:334-366`: unsupported untargeted/menu, ticket, and browser paths deny whenever SSH AuthZEN is enabled, required, or malformed.
- `warpgate-protocol-ssh/src/authzen_admission.rs:446+` and `warpgate-core/src/approvals/tests.rs:326+`: SSH admission accepts only the exact fresh target-bound verified approval projection.
- `warpgate-protocol-http/src/authzen_admission.rs:255-327`: HTTP subject expiry/groups and fail-closed configuration rules.
- `warpgate-common/src/authzen.rs:904-1278`: Evaluation/Resource Search wire shape, shared vocabulary, paging, deduplication, origin validation, content/status validation, response/page/result limits, pagination-loop rejection, and whole-operation deadline. `warpgate-common/tests/authzen_openfga.rs` is an environment-gated live evaluation test.

Important missing entry-point coverage:

- No direct handler/e2e test proves `GET /api/targets` returns exactly the active-role intersection, handles revoked/expired assignments, or restricts a ticket to one target.
- No direct SSH-menu test proves the displayed set is the active-role SSH-only intersection or that a revoked grant between render and selection is denied (the code does reauthorize).
- No test currently expects an AuthZEN Resource Search intersection at any list entry point, because no such wiring exists.
- No explicit test covers the configured `ticket_request_show_all_targets` disclosure boundary versus the default RBAC-filtered picker.
- No explicit admin-list test documents that a user with an unrelated admin permission may enumerate all redacted targets, although the credential-redaction test exercises that behavior.

## Smallest safe AuthZEN integration slice

Implement only the user/browser `GET /targets` HTTP-target filter first. Do not start with the admin inventory, ticket-request picker, or native SSH menu.

Recommended behavior:

1. Preserve the existing identity-specific local filter first. Local RBAC remains mandatory and bounds what can ever be returned.
2. Only when HTTP AuthZEN is wholly and validly enabled, derive a subject using the exact existing `fresh_subject` rules. The handler will need the Poem `Session` in addition to `AuthedSession`; the subject helper/config parsing should be shared rather than duplicated.
3. Call the already implemented bounded Resource Search with the same model header/client, action `connect`, resource type `http_target`, and a separately validated Resource Search endpoint.
4. Parse returned resource IDs as target UUIDs. Intersect them with the locally authorized HTTP IDs. Ignore well-formed unknown IDs because they cannot add a local target; treat malformed IDs, wrong resource types, paging errors, timeouts, invalid configuration, or missing/stale verified subject as fail-closed for the governed HTTP subset.
5. Re-read and compare the verified subject after Resource Search, matching the admission gate's expiry/replacement race defense.
6. Leave non-HTTP targets unchanged in this first slice. SSH Resource Search is not safely useful for the native menu under the current POC because the required identity is created by a fresh approval bound to one already named target. RDP/VNC and database protocols have no AuthZEN admission integration in this checkout.
7. Keep the existing per-request HTTP Evaluation gate. A list search is a visibility optimization, not an admission capability; policy, claims, local roles, approval requirements, and target configuration may change after the list loads.
8. Audit operational failure without secrets or group values. Prefer one request-level list/search event rather than one event per hidden target.

Why this slice is safest and smallest:

- It fixes the only supported protocol where the browser has both a suitable verified subject and a real AuthZEN admission gate.
- It changes one API consumed by one general browser list, without altering admin-management semantics or the deliberate ticket-request discovery policy.
- It cannot broaden access because the operation is an intersection of local IDs and PDP IDs.
- It does not pretend that Resource Search replaces the authoritative connection-time Evaluation.
- It avoids weakening SSH's exact, target-bound approval provenance merely to populate an untargeted list.

Suggested acceptance tests for that slice:

- AuthZEN unset: byte-for-byte-equivalent target set to current local-RBAC behavior.
- Valid OIDC browser session: locally allowed HTTP targets are intersected with search results; locally denied IDs returned by the PDP never appear.
- Missing/expired/replaced claims, password session, API token, ticket session, malformed config, timeout, invalid page/type/UUID, or pagination bound failure: no governed HTTP targets appear.
- Non-HTTP locally authorized targets remain unchanged in the first slice.
- A target allowed by Resource Search but denied by the later Evaluation is still denied at proxy time.
- Revoked/expired local roles remain excluded regardless of PDP results.
- Both `/@warpgate/api/targets` and `/_warpgate/api/targets` exhibit identical behavior.
