# Design: AuthZEN Core Refactoring (P0/P1/P2/P3 & Binary `local`/`external` Model)

- **Status**: Consolidated design — All `MEA-61` reserves (`M1`–`M4`, `m1`–`m5`) integrated and all Romain arbitrations (`D1`–`D7`, `M4a`) recorded (`MEA-65`). Ready for quick QA verification gate (`MEA-66`) prior to implementation (`MEA-67`, `MEA-68`).
- **Source audit & baselines**:
  - Maintainer audit: `MEA-55` (PR #3090 @ `bbe91c9b`, Eugeny's feedback `#issuecomment-7715536173`).
  - Independent QA design review: `MEA-61` (verdict *GO AVEC RÉSERVES* `M1`–`M4`, `m1`–`m5` on `MEA-60` @ `c0fbe386`).
  - Validated arbitrations: `MEA-33` (`D1`–`D7` Option A + `M4a` immutable authorizer with explicit `watch_config` warning).
  - Fork `v0.32.0+` AuthZEN branch: `feat/authzen-v032-rebased` @ `a82cf3b1` (`origin/main` @ `4d0ccb5e`).
  - Fork `v0.32.0+` unified convergence branch: `integration/v032` @ `32c01176` (AuthZEN + RBI + ECH `MEA-37` + delayed admin-approval `MEA-38` + same-origin/logout `MEA-39` + supply-chain `MEA-40`).
  - Companion external portal: `rgrente/warpgate-portal` (`master` @ `700b808`).
- **Scope**: Out-of-repo OpenSpec consolidation only (`0` code edits in Warpgate or `warpgate-portal`; PR #3090 strictly untouched).

---

## 1. Architectural Diagnosis (Before Refactoring)

The current `v0.32.0+` AuthZEN implementation (`a82cf3b1` / `32c01176`) is functionally hardened at the security level, yet suffers from four structural defects directly identified by Warpgate's maintainer plus concrete core-plumbing gaps exposed during `MEA-61`:

```mermaid
flowchart TD
    ENV["~28 WARPGATE_*AUTHZEN* Env Vars\n+ bearer_token_env\n(hot-path std::env::var_os)"]
    YAML["warpgate.yaml\nauthorization: local|hybrid|external\n+ model_id / model_id_header\n+ deny_uncovered_protocols"]
    G1["static RUNTIME_AUTHZ_CONFIG\n(OnceLock Mutex global)"]
    G2["static CLIENT_POOL\n(OnceLock Mutex global)"]

    YAML -->|"side-effect in Services::new"| G1
    ENV -->|"fallback on every request"| M1
    ENV -->|"fallback on every request"| M2
    ENV -->|"fallback on every request"| M3
    G1 --> M1["warpgate-core/src/approvals/authzen.rs\n(711 LOC)"]
    G1 --> M2["warpgate-protocol-http/src/authzen_admission.rs\n(697 LOC)"]
    G1 --> M3["warpgate-protocol-ssh/src/authzen_admission.rs\n(1,194 LOC)"]
    G1 -->|"is_external_only_mode()"| CP["ConfigProvider\nauthorize_for_target()\n+ unguarded validate_ticket()"]
    G1 -->|"runtime_forward_claims()"| WAIT["approvals/wait.rs\n+ warpgate-admin/approvals.rs"]
    G1 -->|"is_external_only_mode()"| SVC["Services\nclose_sessions_without_role_access()\ncreate_auth_state(..., allow_web_approval_bypass)"]
    M1 --> G2
    M2 --> G2
    M3 --> G2
    M3 -->|"ssh_authzen_allows_browser_clients"| WSSH["warpgate-web-ssh\n(cross-crate coupling)"]
    WSSH --> HTTP_WC["warpgate-protocol-http/api/common.rs"]
    M1 --> DB["db_auth / desktop-auth / k8s"]
    M2 --> HTTP["catchall (pub TargetAuthorization::new)\ntargets_list / ticket / web-rbi"]
    M3 --> SSH["ssh/auth / ssh/session / ssh/menu"]
```

### Concrete debt inventory (verified on `integration/v032` @ `32c01176`)
- **2 process-global singletons** in `warpgate-common/src/authzen.rs`: `RUNTIME_AUTHZ_CONFIG` and `CLIENT_POOL` (+ 7 global helper functions: `set_runtime_authorization_config`, `runtime_authorization_config`, `runtime_native_approval_ttl`, `runtime_forward_claims`, `is_external_only_mode`, `deny_uncovered_protocols`, `deny_uncovered_protocols_from`, including callers in `warpgate-core/src/approvals/wait.rs:366` and `warpgate-admin/src/approvals.rs:183`).
- **3 duplicated env-var key tables (~28 env constants)** across 4 crates + `bearer_token_env` + 31 env-var occurrences in `tests/test_{http,ssh}_authzen.py` and `tests/test_rbi_authzen_live.py`.
- **3 duplicated admission modules totaling 2,602 LOC**:
  - `warpgate-core/src/approvals/authzen.rs` (711 LOC)
  - `warpgate-protocol-http/src/authzen_admission.rs` (697 LOC)
  - `warpgate-protocol-ssh/src/authzen_admission.rs` (1,194 LOC)
- **Unsealed ticket / cookie-session paths**: `TargetAuthorization::new` is still `pub` (`config_providers/mod.rs:198`) and called directly from `catchall.rs:229`; `validate_ticket` (`config_providers/mod.rs:609`) bypasses `TargetAuthorizer`; self-service ticket endpoints (`ticket_request_targets.rs`, `ticket_requests.rs`) still consult local roles in `mode: external`.
- **Duplicated post-approval revalidation callbacks & lifetime friction**: `gate.rs` runs core revalidation without `proof` and delegates AuthZEN to ad-hoc protocol callbacks; `web_client_post_approval_check` duplicates revalidation inside a `tokio::spawn` task.
- **Scattered branching across 12+ files in 7 crates** + cross-crate re-export `warpgate-web-ssh` ← `warpgate-protocol-ssh::ssh_authzen_allows_browser_clients` + polluted core signature `Services::create_auth_state(..., allow_web_approval_bypass: bool)` + silent `watch_config` reload drift.
- **1 monolithic 2,646-LOC file** (`warpgate-common/src/authzen.rs`) mixing wire types, HTTP client, global pools, env parser, and tests.

---

## 2. Target Architecture (After Refactoring)

```mermaid
flowchart TD
    YAML["warpgate.yaml\nauthorization:\n  mode: local | external\n  authzen: { endpoints, bearer_token, headers, forward_claims, ... }"]
    VAL["Startup Validation (Fail-Fast)\nload_config / warpgate check + Services::new\n(rejects hybrid, model_id, reserved headers,\nmissing listing endpoint, invalid forward_claims)\nwatch_config: warn! + emit_runtime_warning on diff"]
    SVC["Services\n- config_provider: Arc ConfigProviderEnum (pure inventory + local RBAC)\n- authorizer: Arc TargetAuthorizer (immutable)\n- validate_ticket / authorize_and_spend_ticket (guarded pre-lookup)\n- auth_state_store (ApprovalRequestSink holds Arc TargetAuthorizer)"]

    AUTHZ["warpgate-core/src/authorization/\nTargetAuthorizer (enum Local | External)\nowns Arc AuthzenClient (isolated reqwest pool)\n+ unified audit (TargetAuthorizationDecision1 / OperationalFailure1)"]

    YAML --> VAL -->|"builds once, zero globals, zero env vars"| AUTHZ
    AUTHZ --> SVC

    subgraph CoreBoundary["Single Core Authorization Boundary (warpgate-core)"]
        AUTHZ -->|"authorize_target / authorize_target_by_name\nauthorize_ticket_session"| TA["TargetAuthorization O\n(pub(crate) constructor)"]
        TA -->|"admit_target_session(_with_revalidation)\n+ proof: Option AuthorizationProofSource ('static)\n+ revalidate_target_authorization on waited_for_approval"| AT["ApprovedTarget O\n(I1..I5 Revalidate-Before-Register)"]
        AT -->|"register_approved_target_session\n+ handle.confirm()"| ADM["AdmittedTarget O"]
        AUTHZ -->|"list_authorized_target_ids\n(guaranteed search or batch endpoint)"| LIST["Unified Target Discovery"]
    end

    HTTP["warpgate-protocol-http\n(thin 'static Arc HttpOidcClaimsProvider adapter)\ncatchall, approval_gate, ticket, ticket_requests,\ntargets_list, web-ssh/desktop/rbi, info"] --> AUTHZ
    WC["warpgate-web-clients-common\n(admit passes 'static proof directly)"] --> CoreBoundary
    SSH["warpgate-protocol-ssh\nauth, session, target_menu"] --> AUTHZ
    DB["warpgate-core::db_auth\nMySQL / Postgres"] --> AUTHZ
    DESK["warpgate-desktop-auth\nRDP / VNC"] --> AUTHZ
    K8S["warpgate-protocol-kubernetes\nauth, join, correlator"] --> AUTHZ
    ADM_CRATE["warpgate-admin & approvals/wait.rs\n(authorizer.forward_claims())"] --> AUTHZ
```

---

## 3. P0 — Configuration, Elimination of Env Vars & Global Singletons

### 3.1 Single Source of Truth (`warpgate.yaml`, `D1` / `D4` / `D5` / `D6`)

`WarpgateConfigStore.authorization` is the **only** configuration mechanism for AuthZEN (**0 AuthZEN environment variables**, per `D1` Option A). Secrets (`bearer_token` and `headers` values) live exclusively in `warpgate.yaml` (`0600`), consistent with `database_url` and `sso_providers.*.client_secret`.

```yaml
authorization:
  # Binary model only: "local" (default) | "external"
  mode: external
  authzen:
    evaluation_endpoint: https://pdp.example/access/v1/evaluation
    # At least one of resource_search_endpoint or evaluations_endpoint is REQUIRED in mode: external (D6)
    resource_search_endpoint: https://pdp.example/access/v1/search/resource
    # evaluations_endpoint: https://pdp.example/access/v1/evaluations
    auth_scheme: bearer # bearer (default) | basic
    bearer_token: "<secret>" # Option<Secret<String>>, required non-empty in mode: external (D1)
    allow_insecure_http: false
    action: connect
    resource_type: target
    native_approval_ttl_seconds: 600 # 60..=3600
    headers: # Generic provider headers replacing model_id / model_id_header (D5)
      Openfga-Authorization-Model-Id: "01HV..."
    forward_claims:
      - department
      - name: role
        default: ""
```

Exact field attributes on `AuthzenYamlConfig` (`warpgate-common/src/config/mod.rs`, `m3`):
- `bearer_token`: `#[serde(default, skip_serializing_if = "Option::is_none")] #[schemars(with = "Option<String>")] pub bearer_token: Option<Secret<String>>`
- `headers`: `#[serde(default, skip_serializing_if = "BTreeMap::is_empty")] #[schemars(with = "BTreeMap<String, String>")] pub headers: BTreeMap<String, Secret<String>>` (`Secret<String>` does not implement `schemars::JsonSchema`, so explicit `#[schemars(with = ...)]` is mandatory).
- **Removed fields**: `bearer_token_env` (`D1`), `deny_uncovered_protocols` (`D4`), `model_id` (`D5`), `model_id_header` (`D5`).

### 3.2 Complete Removal Inventory (P0 + `m1`)

| Removed symbol / artifact | Current location | Replacement |
|---|---|---|
| `bearer_token_env` field (`D1`) | `warpgate-common/src/config/mod.rs` | `bearer_token: Option<Secret<String>>` in `warpgate.yaml` (`0600`) |
| `deny_uncovered_protocols` field (`D4`) | `warpgate-common/src/config/mod.rs` | Removed — all 8 protocols unconditionally route through `TargetAuthorizer`; legacy YAML key triggers `serde_ignored` warning |
| `AuthzenEnvConfig`, `AuthzenEnvKeys`, `AuthzenEnvConfigError` | `warpgate-common/src/authzen.rs` | `AuthzenSettings::try_from(&AuthzenYamlConfig)` validated fail-fast at startup |
| `AUTHZEN_DENY_UNCOVERED_PROTOCOLS_ENV`, `deny_uncovered_protocols()`, `deny_uncovered_protocols_from()` | `warpgate-common/src/authzen.rs` | Removed (`D4`) |
| `RUNTIME_AUTHZ_CONFIG`, `set_runtime_authorization_config`, `runtime_authorization_config`, `runtime_native_approval_ttl`, `runtime_forward_claims`, `is_external_only_mode` | `warpgate-common/src/authzen.rs` + callers in `warpgate-core/src/approvals/wait.rs:366` and `warpgate-admin/src/approvals.rs:183` (`m1`) | `Services.authorizer: Arc<TargetAuthorizer>` (`authorizer.forward_claims()`, `authorizer.native_approval_ttl()`, `authorizer.is_external()`) |
| `CLIENT_POOL`, `ClientPoolKey` | `warpgate-common/src/authzen.rs` | `Arc<AuthzenClient>` owned inside `ExternalAuthorizer` (1 isolated `reqwest::Client` pool per `Services` instance) |
| `WARPGATE_AUTHZEN_*` (9 constants + `WARPGATE_AUTHZEN_APPROVAL_TTL_SECS`) | `warpgate-core/src/approvals/authzen.rs` | Module deleted |
| `WARPGATE_HTTP_AUTHZEN_*` (9 constants) | `warpgate-protocol-http/src/authzen_admission.rs` | Module deleted |
| `WARPGATE_SSH_AUTHZEN_*` (9 constants) | `warpgate-protocol-ssh/src/authzen_admission.rs` | Module deleted |
| `model_id`, `model_id_header`, `AuthzenClient::with_model_id_header` | `warpgate-common/src/config/mod.rs`, `authzen.rs`, `warpgate-common/tests/authzen_openfga.rs:60` (`m1`) | Generic `headers: BTreeMap<String, Secret<String>>` + `AuthzenClient::with_headers` |
| `set_runtime_authorization_config(None)` test cleanup hacks | `delayed_admin_approval_e2e.rs`, `api/common.rs`, `ssh/server/auth.rs` | Eliminated — each test constructs its own `Services` |

### 3.3 Generic `headers`, `forward_claims` Validation & Redaction Rules (`m3`, `m4`)

To decouple Warpgate from OpenFGA without weakening security:
- **Custom `headers` (`BTreeMap<String, Secret<String>>`)**:
  - Deterministic iteration order, plain YAML string syntax, automatic `<secret>` redaction in `Debug` via `Secret<String>` (`warpgate-common/src/types/secret.rs:64-68`), and explicit `#[schemars(with = "BTreeMap<String, String>")]`.
  - Validation at startup (`AuthzenSettings::try_from` & `AuthzenClient::with_headers`):
    - Max header entries: `MAX_AUTHZEN_CUSTOM_HEADERS = 16`.
    - Each key MUST parse as a valid HTTP `HeaderName`, MUST NOT be empty or contain whitespace/control chars.
    - **Reserved headers MUST be rejected case-insensitively** (`m3`): `authorization`, `proxy-authorization`, `cookie`, `content-type`, `host`, `content-length`, `transfer-encoding`, `connection`, `te`, `upgrade`, `accept-encoding`, `content-encoding`.
    - Duplicate header names differing only by ASCII case MUST be rejected (canonical lowercase collision check).
    - Each value MUST be non-empty, valid `HeaderValue` (no CR/LF/control bytes), and stored as sensitive (`HeaderValue::set_sensitive(true)`).
- **`forward_claims` startup validation (`m3`)**:
  - Validate `forward_claims` inside `AuthzenSettings::try_from` at startup rather than silently dropping bad entries at runtime:
    - Reject fail-closed if `forward_claims.len() > MAX_FORWARDED_CLAIMS` (`16`).
    - Reject fail-closed if any claim name is empty/whitespace, appears in `RESERVED_AUTHZEN_SUBJECT_CLAIMS` (`issuer`, `sub`, `groups`, `id`, `type`), or is duplicated.
- **Secret redaction invariant (`m4`)**:
  - `Secret<String>` masks as `<secret>` in `Debug` and serializes in plaintext only for `warpgate setup` config persistence. Maintain the strict invariant that **no admin or gateway HTTP endpoint ever serializes `WarpgateConfigStore`**.
  - `Debug` output for `AuthzenClient`, `AuthzenSettings`, and `AuthorizationConfig` prints header **names only** with `"[REDACTED]"` (or `<secret>`) values.
  - Add dedicated unit tests in `warpgate-common/src/authzen/tests/` asserting that `format!("{:?}", ...)` on `AuthzenClient`, `AuthzenSettings`, and `AuthorizationConfig` never contains `bearer_token` or any `headers` secret value.

### 3.4 Fail-Closed Startup Validation & `watch_config` Reload Policy (`D4`, `D5`, `D6`, `M4a`, `m3`)

In `warpgate/src/config.rs` (`load_config`, inspecting raw YAML before `deserialize_store_collecting_ignored`) **and** in `Services::new` / `TargetAuthorizer::from_config` (covering programmatic test configs that bypass `load_config`):
1. **Explicit `mode: hybrid` rejection**: If `authorization.mode` is `"hybrid"`, fail immediately with an explicit error:
   > `authorization.mode: hybrid has been removed; configure either "local" or "external"`
   (never falls back to `local`).
2. **Explicit `model_id` / `model_id_header` rejection (`D5` Option A)**: Because `WarpgateConfigStore` uses `serde_ignored` (which only warns on unknown keys), legacy `authorization.authzen.model_id` or `authorization.authzen.model_id_header` MUST be detected explicitly on the raw YAML mapping before deserialization and **rejected fail-closed** with a clear migration message pointing to `authorization.authzen.headers` (preventing silent evaluation against an unpinned OpenFGA model).
3. **Removed `deny_uncovered_protocols` (`D4` Option A)**: Removed from `AuthzenYamlConfig`; if present in an older YAML, existing `serde_ignored` warning suffices since all 8 protocols are unconditionally covered in `mode: external`.
4. **Mode/block coherence (`D1`, `D6`, `m3`)**:
   - `mode: external` + `authzen: None` → hard startup error.
   - `mode: external` + missing/empty `bearer_token` (`D1`) → hard startup error.
   - `mode: external` + **both** `resource_search_endpoint: None` and `evaluations_endpoint: None` (`D6` Option A) → hard startup error (fail-fast dès `warpgate check`, eliminating runtime `503` listing states).
   - `mode: external` + invalid URL / HTTP without `allow_insecure_http: true` / embedded credentials or fragment in URL / search/batch endpoint origin mismatch with `evaluation_endpoint` / invalid vocabulary / `native_approval_ttl_seconds` outside `60..=3600` / invalid or reserved `headers` / invalid `forward_claims` → hard startup error.
   - `mode: local` (including omitted `mode` defaulting to `local`) + `authzen: Some(...)` → call `emit_config_warning(...)` (`warpgate-common/src/config/warnings.rs:20`) so the warning is visible immediately in `warpgate check` and `GET /@warpgate/api/info` (`config_warnings`), without instantiating `AuthzenClient` (`m3`).
5. **`watch_config` hot-reload detection (`M4a` — `warpgate/src/config.rs:151-203`)**:
   - `Services.authorizer: Arc<TargetAuthorizer>` remains **immutable** for the lifetime of the Warpgate process.
   - Inside `watch_config` (`warpgate/src/config.rs:191-198`), before replacing `*(config.lock().await) = new_config.clone()`, compare `old_config.store.authorization != new_config.store.authorization`.
   - Whenever `authorization` changed on disk (e.g., `mode`, endpoints, `bearer_token` rotation, `headers`, `forward_claims`, `native_approval_ttl_seconds`), emit **both** `warn!(...)` and `warpgate_common::emit_runtime_warning(...)` explicitly notifying operators and admins (`config_warnings` in `GET /@warpgate/api/info`) that `authorization` changes require a Warpgate restart and that the startup `TargetAuthorizer` remains active until restart. Never silently log only `Reloaded config`.

---

## 4. Removal of `mode: hybrid` — Full Impact Matrix

Reducing `AuthorizationMode` from `{Local, Hybrid, External}` to `{Local, External}` yields a crisp binary invariant:
- **`Local`**: Warpgate's local DB RBAC (`user_roles` ↔ `target_roles`) is the sole target-authorization authority. Zero PDP code runs.
- **`External`**: The configured AuthZEN PDP is the sole target-authorization authority. Local `target_roles` are never consulted for target visibility, opening, revalidation, or role-loss session reaping. Bastion administration (`admin_roles`) remains 100% local (`D3` Option A).

| Layer / Component | Current behavior with `hybrid` | Target behavior (`local` vs `external` only) |
|---|---|---|
| `warpgate-common/src/config/mod.rs` & `config-schema.json` | `enum AuthorizationMode { Local, Hybrid, External }` | `enum AuthorizationMode { #[default] Local, External }`; schema regenerated |
| `warpgate/src/config.rs` (`load_config` / `warpgate check` / `watch_config`) | Accepts `hybrid`; silent `Reloaded config` on authz changes | Fail-closed error on `mode: hybrid` and `model_id`/`model_id_header`; `emit_config_warning` on `local` + `authzen`; `warn!` + `emit_runtime_warning` on `watch_config` authz diff (`M4a`) |
| `warpgate-core/src/config_providers/mod.rs` | `authorize_for_target` reads global `is_external_only_mode()`; free `validate_ticket`; `pub TargetAuthorization::new` | Pure inventory & local RBAC helper (`authorize_target_by_id`, `authorized_target_ids`, `list_targets`, `get_target_by_id`, `get_target_by_name`). Zero AuthZEN awareness; `TargetAuthorization::new` sealed `pub(crate)`; ticket entrypoints behind `Services`/`TargetAuthorizer` (`M1`). |
| `warpgate-core/src/services.rs` | `close_sessions_without_role_access` checks global `is_external_only_mode()` | Checks `self.authorizer.is_external()`: runs full local-role sweep + pending-approval abandonment in `Local`; immediate no-op in `External`. |
| `warpgate-core/src/approvals/gate.rs` | `revalidate_target_authorization` handles `Local`/`Hybrid` + separate protocol callback without `proof` | `admit_target_session(_with_revalidation)` accepts `proof: Option<AuthorizationProofSource>` directly and runs `services.authorizer.revalidate_target_authorization` on `waited_for_approval` (`M2`). |
| `GET /@warpgate/api/info` (`api/info.rs:357, 438`) & `openapi-schema.json` | `admin_permissions.is_some()` (leaked to non-admins!), `Option<String>` (`"local" \| "hybrid" \| "external"`), `ticket_self_service_enabled` ignores mode | `authorization_mode`: gated by `permission_set.is_some_and(AdminPermissionSet::is_admin)` (`m2`), typed `Option<AuthorizationModeInfo>` with `#[serde(rename_all = "snake_case")]` (`"local" \| "external"`). `ticket_self_service_enabled`: `parameters.ticket_self_service_enabled && services.authorizer.allows_ticket_access()` (`M1.3`). |
| `GET /@warpgate/api/ticket-request-targets` & `/ticket-requests*` | Consults local roles and allows self-service ticket creation in `mode: external` | Returns `403 Forbidden` whenever `!services.authorizer.allows_ticket_access()` (`M1.3`, `D2`). |
| `GET /@warpgate/api/targets` (`targets_list.rs`) | Intersects local roles in `Local`/`Hybrid`, skips local roles in `External`, then calls `authzen_admission::authorized_target_ids` | Single call `services.authorizer.list_authorized_target_ids(...)`: local roles in `Local`; complete inventory filtered by PDP in `External`. Preserves exact `200`/`401`/`403`/`503` contract. |
| `warpgate-web` Admin UI | `AuthorizationModeBanner.svelte` renders 2 banners (`external` and `hybrid`); `Manage.svelte`/`Target.svelte`/`User.svelte` hide local access roles when `external` | Remove `{:else if $serverInfo?.authorizationMode === 'hybrid'}` block. Only 1 clean external-mode banner; local access roles hidden/marked inactive in `external`, normal in `local`. |
| `warpgate-portal` | Audited (`src/`): **0 references to `hybrid`**. Handles `401`/`403`/`503` from `/targets` and OIDC login cues. | **Zero breaking change**; contract `200`/`401`/`403`/`503` preserved identically. |
| Audit logs (`D7` Option A) | 3 distinct event sets (`HttpAuthzen*`, `SshAuthzen*`, `ProtocolAuthzen*`) with no `mode` field | Two unified canonical events emitted from `warpgate-core::authorization::audit`: `TargetAuthorizationDecision1` and `TargetAuthorizationOperationalFailure1` carrying `mode` (`"local"` \| `"external"`), `protocol`, `user_id`, `target_id`, `target_name`, `decision`/`reason`. |
| All 8 protocols (`http`, `ssh`, `mysql`, `postgres`, `rdp`, `vnc`, `k8s`, `rbi`) | Each protocol checks `authorize_for_target`, then its own AuthZEN helper, then `deny_uncovered_protocols` | Each protocol calls `services.authorizer` directly with its `'static` `AuthorizationProofSource`. |
| `delayed_admin_approval_e2e.rs` (`DA-01..DA-17`) | `DA-02`, `DA-06`, `DA-10`, `DA-13a/b` used `AuthorizationMode::Hybrid` | `DA-06`, `DA-13a/b` exercised on both `Local` and `External`; `DA-10` on `Local` and `External`; `DA-02` replaced by fail-closed `hybrid` startup rejection + `DA-09` external local-role independence check. |

---

## 5. P1 — Centralized `TargetAuthorizer` in `warpgate-core`

### 5.1 Core Types & Exact API Contract (`warpgate-core/src/authorization/`)

```rust
// warpgate-core/src/authorization/mod.rs

pub struct TargetAuthorizer {
    backend: AuthorizationBackend,
}

enum AuthorizationBackend {
    Local,
    External(ExternalAuthorizer),
}

/// Guaranteed non-empty listing configuration validated at startup (D6 Option A).
pub enum AuthzenListingEndpoints {
    ResourceSearch {
        search: Url,
        evaluations: Option<Url>,
    },
    BatchEvaluations {
        evaluations: Url,
    },
}

struct ExternalAuthorizer {
    client: Arc<AuthzenClient>,
    vocabulary: AuthzenTargetVocabulary,
    listing: AuthzenListingEndpoints,
    native_approval_ttl: Duration,
    forward_claims: Vec<AuthzenForwardClaim>,
}
```

#### `'static` Typed Proof Sources (`warpgate-core/src/authorization/proof.rs`, `M2`)

To support both synchronous request contexts (HTTP proxy, `/targets`) and detached `tokio::spawn` tasks (`warpgate-web-clients-common::admit()` for Web-SSH, Web-Desktop, Web-RBI) without duplicating revalidation or fighting lifetimes, `AuthorizationProofSource` is **`Clone + Send + Sync + 'static`**:

```rust
/// Abstraction allowing `warpgate-protocol-http` to supply live verified OIDC
/// claims from a Poem `Session` without `warpgate-core` depending on `poem`.
/// Held behind `Arc<dyn HttpOidcClaimsProvider>` so `AuthorizationProofSource`
/// is `'static + Send + Sync` across `tokio::spawn` boundaries (M2).
pub trait HttpOidcClaimsProvider: Send + Sync + 'static {
    /// Reads the current verified OIDC claims bound to `(user_id, session_id)`
    /// at the exact call instant (called BOTH before and after PDP I/O).
    fn verified_claims(
        &self,
        user_id: UserId,
        session_id: UserSessionId,
    ) -> Result<VerifiedOidcClaims, SubjectLookupError>;
}

pub enum SubjectLookupError {
    Missing,
    Expired,
}

#[derive(Clone)]
pub enum AuthorizationProofSource {
    /// Browser-authenticated paths: HTTP proxy, Web-SSH, Web-Desktop, Web-RBI,
    /// and `GET /@warpgate/api/targets`.
    /// Rejects `RequestAuthorization::UserToken` (API tokens fail closed, D2).
    HttpSession {
        session_id: UserSessionId,
        claims: Arc<dyn HttpOidcClaimsProvider>,
    },
    /// Native target-bound paths: SSH named target, MySQL, PostgreSQL, RDP, VNC, Kubernetes.
    /// Reads and re-reads consumed `SessionApprovalRequest` rows bound to
    /// `(session_id, user_id, target_name, protocol)` within `native_approval_ttl`.
    NativeTargetApproval {
        session_id: UserSessionId,
    },
    /// Native SSH untargeted menu discovery and menu-selected target dial.
    /// Reads and re-reads consumed `SessionApprovalRequest` rows with `target == ""`
    /// within `native_approval_ttl`, preserving strict separation between
    /// `NamedTarget` and `UntargetedMenu` proofs.
    NativeMenuApproval {
        session_id: UserSessionId,
    },
}
```

#### Unified Entrypoints on `TargetAuthorizer`

```rust
impl TargetAuthorizer {
    /// Built once at startup in `Services::new`. Fails closed on any invalid config
    /// (hybrid, model_id, reserved headers, missing bearer_token, missing listing
    /// endpoint, invalid forward_claims).
    pub fn from_config(config: Option<&AuthorizationConfig>) -> Result<Self, AuthorizationConfigError>;

    /// Mode inspection (used by `Services::close_sessions_without_role_access` and `/api/info`).
    pub const fn mode(&self) -> AuthorizationMode;
    pub const fn is_external(&self) -> bool;

    /// Configuration accessors replacing deleted globals (`runtime_forward_claims`, `runtime_native_approval_ttl`).
    pub fn forward_claims(&self) -> &[AuthzenForwardClaim];
    pub fn native_approval_ttl(&self) -> Option<Duration>;

    /// Policy predicates (replacing scattered env/global checks).
    pub const fn allows_ticket_access(&self) -> bool { !self.is_external() }
    pub const fn allows_untargeted_ssh_login(&self) -> bool { true } // Listing endpoint guaranteed by D6

    /// Single admission entrypoint for a resolved `Target`.
    /// - In `Local`: checks `config_provider.authorize_target_by_id`.
    /// - In `External`: extracts fresh `AuthzenSubject` from `proof` (applying
    ///   `forward_claims`), evaluates PDP, re-reads `proof` to verify zero expiry
    ///   or identity mutation during the PDP RTT, emits unified audit (`D7`), and
    ///   mints `TargetAuthorization` ONLY on explicit allow.
    pub async fn authorize_target(
        &self,
        db: &DatabaseConnection,
        config_provider: &dyn ConfigProvider,
        identity: &AuthorizedIdentity,
        target: Target,
        proof: &AuthorizationProofSource,
    ) -> Result<Option<TargetAuthorization>, WarpgateError>;

    /// Resolve by name and authorize (no target-existence oracle).
    pub async fn authorize_target_by_name(
        &self,
        db: &DatabaseConnection,
        config_provider: &dyn ConfigProvider,
        identity: &AuthorizedIdentity,
        target_name: &str,
        proof: &AuthorizationProofSource,
    ) -> Result<Option<TargetAuthorization>, WarpgateError>;

    /// Central entrypoint for HTTP cookie sessions established via ticket (`M1.2`, `catchall.rs:229`).
    /// - In `External`: unconditionally returns `Ok(None)` fail-closed (neutralizes
    ///   residual ticket cookies surviving a restart from `local` to `external`).
    /// - In `Local`: resolves `target_id` via `config_provider`, validates target equality
    ///   and options conversion, and mints `TargetAuthorization` inside `warpgate-core`.
    pub async fn authorize_ticket_session<O: FromTargetOptions>(
        &self,
        config_provider: &dyn ConfigProvider,
        user_info: AuthStateUserInfo,
        target_id: TargetId,
        ticket_id: Uuid,
        protocol: Protocol,
    ) -> Result<Option<TargetAuthorization<O>>, WarpgateError>;

    /// Two-phase helper for protocols that resolve the target before holding/dialing
    /// (e.g. Desktop holding screen -> admit, or SSH menu selection -> dial):
    /// returns `TargetAuthorizationDecision::Authorized` in `Local` or
    /// `TargetAuthorizationDecision::PendingExternal` in `External`, which can ONLY
    /// be promoted via `self.complete_external_authorization(...)`.
    pub async fn prepare_target_authorization(
        &self,
        config_provider: &dyn ConfigProvider,
        identity: &AuthorizedIdentity,
        target: Target,
    ) -> Result<TargetAuthorizationDecision, WarpgateError>;

    pub async fn complete_external_authorization<O>(
        &self,
        db: &DatabaseConnection,
        decision: TargetAuthorizationDecision<O>,
        proof: &AuthorizationProofSource,
    ) -> Result<Option<TargetAuthorization<O>>, WarpgateError>;

    /// Checks whether a remembered `SessionApprovalRequest` row for `(user_id, target, protocol)`
    /// already carries a valid, unexpired `VerifiedOidcClaims` snapshot within `max_age` (`M3`).
    pub async fn has_fresh_native_oidc_proof(
        &self,
        db: &DatabaseConnection,
        user_id: UserId,
        target_name: &str,
        protocol: Protocol,
        max_age: Duration,
    ) -> Result<bool, WarpgateError>;

    /// Unified post-approval revalidation (MEA-38 Invariants I1..I4):
    /// 1. User exists and is not locked (`login_protection.check_user_locked`).
    /// 2. Target exists by ID and `&current_target == snapshot_target`.
    /// 3. If ticket-backed: fails closed in `External`; in `Local`, verifies ticket still valid and unexpired.
    /// 4. In `Local`: local RBAC still grants `(user_id, target.id)`.
    /// 5. In `External`: fails closed (`Ok(false)`) if `proof` is `None`; otherwise validates
    ///    fresh OIDC claims + fresh PDP `evaluate` + post-RTT re-check + unified audit (`D7`).
    pub async fn revalidate_target_authorization(
        &self,
        services: &Services,
        user_info: &AuthStateUserInfo,
        snapshot_target: &Target,
        protocol: Protocol,
        ticket_id: Option<Uuid>,
        proof: Option<&AuthorizationProofSource>,
    ) -> Result<bool, WarpgateError>;

    /// Unified target discovery for BOTH `GET /@warpgate/api/targets` and SSH menu.
    /// - In `Local`: returns `config_provider.authorized_target_ids(user_id)`.
    /// - In `External`: validates `proof`, calls `search_resources` (bounded by
    ///   page_limit=100, max_pages=10, max_results=1000) or `evaluate_batch`
    ///   against `candidates` (endpoint guaranteed by D6), re-verifies `proof`
    ///   post-pagination, intersects with live inventory, and returns typed `TargetListError` on failure.
    pub async fn list_authorized_target_ids(
        &self,
        db: &DatabaseConnection,
        config_provider: &dyn ConfigProvider,
        user_id: UserId,
        candidates: &[Target],
        proof: &AuthorizationProofSource,
    ) -> Result<HashSet<TargetId>, TargetListError>;
}
```

### 5.2 Compile-Time Anti Fail-Open Guarantee & Complete Ticket Boundary (`M1`, `D2`)

How the type system and `warpgate-core` boundary make fail-open impossible across all crates:
1. **`TargetAuthorization<O>::new` sealed to `pub(crate)`** (constructible ONLY inside `warpgate-core::authorization` and `warpgate-core::tickets`). External protocol crates (`http`, `ssh`, `desktop-auth`, `kubernetes`, `web-ssh`, `rbi`) can **never** fabricate a `TargetAuthorization`.
   - **Test/example ergonomics (`M1.2`)**: For out-of-crate test/benchmark fixtures currently constructing `TargetAuthorization::new` (`warpgate-desktop-auth/src/lib.rs:499`, `warpgate-rbi/tests/rbi_session_and_api.rs:150`, `warpgate-rbi/examples/rbi_bench_1080p.rs:426`), expose a dedicated `#[cfg(feature = "test-utils")]` helper (`TargetAuthorization::new_for_test(...)` or a `Services` local-mode fixture) never enabled in production builds.
2. **`ExternalAuthorizationProof` sealed to `pub(crate)`** (constructible ONLY inside `warpgate-core::authorization` after a verified PDP `allow` + post-RTT subject re-check). Protocol crates can no longer call `ExternalAuthorizationProof::from_verified_decision(...)` directly.
3. **`TargetAuthorizationDecision<O>`** (`Authorized` | `PendingExternal` | `Denied`) remains `#[must_use]` for two-phase flows (`Desktop`, `SSH`). Passing `PendingExternal` to `into_local_authorized()` returns `None` (fail-closed); promoting it requires `TargetAuthorizer::complete_external_authorization(...)`.
4. **All 3 Ticket Paths Closed Fail-Closed in `mode: external` (`M1`, `D2` Option A)**:
   - **`M1.1` — `validate_ticket` & `authorize_and_spend_ticket` encapsulated behind `Services` / `TargetAuthorizer`**: Remove public free ticket-authorization constructors from `config_providers/mod.rs:609`; expose **both** `Services::validate_ticket(...)` (used by Kubernetes) and `Services::authorize_and_spend_ticket(...)` (used by HTTP, DB, SSH, Desktop) inside `warpgate-core`. Both check `if !self.authorizer.allows_ticket_access() { return Ok(None); }` **before any DB lookup or use-count decrement**.
   - **`M1.2` — Residual HTTP cookie sessions `SessionAuthorization::Ticket` (`warpgate-protocol-http/src/catchall.rs:199-243`)**: Replace the direct `TargetAuthorization::new(...)` call in `catchall.rs:229` with `ctx.services().authorizer.authorize_ticket_session(...)` (keeping the host-binding check in `catchall.rs`). If a ticket cookie session was created in DB before a restart into `mode: external`, `authorize_ticket_session` immediately returns `Ok(None)` fail-closed.
   - **`M1.3` — Self-service ticket endpoints disabled in `mode: external`**:
     - `GET /@warpgate/api/ticket-request-targets` (`warpgate-protocol-http/src/api/ticket_request_targets.rs`) and all self-service ticket request endpoints (`warpgate-protocol-http/src/api/ticket_requests.rs`: create, list, activate, cancel) check `if !services.authorizer.allows_ticket_access()` and immediately return `403 Forbidden` (`"Self-service tickets are disabled in external authorization mode"`), preventing users from querying local roles or issuing unusable tickets.
     - `GET /@warpgate/api/info` (`warpgate-protocol-http/src/api/info.rs:438`) sets `ticket_self_service_enabled: parameters.ticket_self_service_enabled && services.authorizer.allows_ticket_access()`, hiding the self-service UI cleanly in `mode: external`.

### 5.3 `admit_target_session_with_revalidation`, `'static` Proofs & `waited_for_approval` Semantics (`M2`)

Resolving all 3 `M2` plumbing points cleanly in `warpgate-core/src/approvals/gate.rs`:

```rust
/// Core admission helper taking `proof: Option<AuthorizationProofSource>` directly.
/// Native protocols (Desktop, Kubernetes) call this directly with zero ad-hoc AuthZEN callbacks.
pub async fn admit_target_session<O, F, Fut>(
    services: &Services,
    handle: &Arc<Mutex<WarpgateServerHandle>>,
    authorization: TargetAuthorization<O>,
    connection: GatedConnection,
    proof: Option<AuthorizationProofSource>,
    notify_waiting: F,
) -> Result<Admission<O>, WarpgateError>

/// Extended admission helper adding a protocol-specific non-AuthZEN `extra_revalidate`
/// callback (used by `warpgate-web-clients-common` for parent HTTP session liveness,
/// fresh `Parameters.web_clients_enabled`, and `web_reauth_required`).
pub async fn admit_target_session_with_revalidation<O, F, Fut, R, RFut>(
    services: &Services,
    handle: &Arc<Mutex<WarpgateServerHandle>>,
    authorization: TargetAuthorization<O>,
    connection: GatedConnection,
    proof: Option<AuthorizationProofSource>,
    notify_waiting: F,
    extra_revalidate: R,
) -> Result<Admission<O>, WarpgateError>
```

Strict execution contract inside `admit_target_session_with_revalidation`:
1. **Before admin approval**: Stamp identity and evaluate `needs_approval` without inserting `TargetSession` or confirming the handle.
2. **Wait if `needs_approval`**: Call `services.require_admin_approval(...)`, tracking `waited_for_approval: bool` (`true` iff the session actually waited for an administrator decision; `false` if `!needs_approval` OR satisfied immediately by a remembered admin-approval grace period).
3. **Core + Authorizer post-approval revalidation gated on `if waited_for_approval`**:
   - When `waited_for_approval == true`, invoke `services.authorizer.revalidate_target_authorization(services, approved.user_info(), approved.target(), approved.protocol(), approved.ticket_id(), proof.as_ref()).await?`.
   - This checks user existence/lockout, reloaded target equality `&current == snapshot`, ticket validity (`Local`), local RBAC (`Local`), OR fresh OIDC claims + fresh PDP `evaluate` + post-RTT re-check (`External`, failing closed `Ok(false)` if `proof.is_none()`).
   - **Why `if waited_for_approval` (not `if needs_approval`)**: Every caller has just completed pre-gate `services.authorizer.authorize_target(...)` milliseconds earlier. Gating on `waited_for_approval` ensures:
     - Delayed admin approvals (`DA-07`, `DA-09`, `DA-12`) trigger **exactly 2 PDP calls** (1 pre-gate + 1 post-approval), strictly preserving `I1`–`I5`.
     - Remembered admin-approval grace-period hits (`waited_for_approval == false`) do **not** double PDP calls or add redundant RTT latency (matching `db_auth.rs`, `desktop-auth`, and `correlator.rs`).
4. **Protocol-specific non-AuthZEN `extra_revalidate(&approved, waited_for_approval)`**:
   - For **`warpgate-desktop-auth`** and **`warpgate-protocol-kubernetes/src/correlator.rs`**: call `admit_target_session(..., Some(AuthorizationProofSource::NativeTargetApproval { session_id }), ...)` directly — **deleting their ad-hoc AuthZEN callbacks completely**.
   - For **`warpgate-web-clients-common` (`Web-SSH`, `Web-Desktop`, `Web-RBI`)**:
     - `warpgate-protocol-http` constructs `AuthorizationProofSource::HttpSession { session_id, claims: Arc::new(PoemHttpOidcClaimsProvider::new(session.clone(), ctx.auth.clone())) }` (`'static + Send + Sync`) and passes it into `WebSession` / `admit()`.
     - `web_client_post_approval_check` ONLY checks HTTP-layer invariants when `waited_for_approval == true` (parent HTTP session liveness via `is_user_session_active`, fresh `Parameters.web_clients_enabled`, and `web_reauth_required`), and **no longer calls `revalidate_target_authorization_snapshot` or AuthZEN** — guaranteeing **zero duplicate revalidation and zero duplicate PDP calls**.
5. **Failure & Registration (`I1`–`I3`)**: On any denial (`!core_allowed || !extra_allowed`), call `services.invalidate_remembered_admin_approval(session_id, &approved.target().name)` (whenever `needs_approval`), leave the handle provisional (`discard_if_provisional` cleans up `UserSession`), and return `Ok(Admission::Denied)`. Only after all checks succeed, call `handle.register_approved_target_session(approved)` and `handle.confirm()`.

### 5.4 Clean Removal of `allow_web_approval_bypass` & OIDC-Aware `try_web_approval_bypass` (`M3`)

- **Public signature restored**: Remove `allow_web_approval_bypass: bool` from `Services::create_auth_state` and `AuthStateStore::create` (`warpgate-core/src/auth_state_store.rs:287`), restoring exact upstream signatures.
- **Inject `authorizer: Arc<TargetAuthorizer>` into `ApprovalRequestSink`** (`warpgate-core/src/auth_state_store.rs`) and pass `&sink.authorizer` into `crate::approvals::try_web_approval_bypass(&sink.db, &sink.cluster, &sink.authorizer, &watched)` (and any `Services::try_web_approval_bypass` wrapper).
- **Exact `mode: external` bypass invariant in `try_web_approval_bypass` (`warpgate-core/src/approvals/self_approval.rs:24-64`)**:
  - In `mode: local`: unchanged upstream behavior (`approval_is_remembered(db, &key, None, grace)`).
  - In `mode: external`:
    1. Compute `effective_grace = grace.min(authorizer.native_approval_ttl().unwrap_or(Duration::ZERO))` (i.e. `min(web_approval_grace_period, native_approval_ttl)`).
    2. Require BOTH `approval_is_remembered(db, &key, None, effective_grace)` **AND** `authorizer.has_fresh_native_oidc_proof(db, user_id, target_name, protocol, effective_grace)` (confirming that a remembered `SessionApprovalRequest` row for `(user_id, target, protocol)` within `effective_grace` carries a valid, non-expired `VerifiedOidcClaims` snapshot with `oidc_expires_at > now`).
    3. If either check fails (e.g., `web_approval_grace_period > native_approval_ttl`, OIDC token expired, or prior approval was completed via local password without OIDC claims), return `Ok(false)` so `advertise_user_request` prompts the user normally in the browser rather than silently bypassing into a guaranteed PDP denial lockout.

### 5.5 Protocol-by-Protocol Wiring (Before vs After)

| Protocol / Entrypoint | Before (`integration/v032`) | After (`TargetAuthorizer`) |
|---|---|---|
| **HTTP Proxy** (`catchall.rs`, `approval_gate.rs`) | `authorize_for_target` + `authzen_admission::evaluate_http` + `into_authorized_with_proof` + `TargetAuthorization::new` in `catchall.rs:229` + post-approval `revalidate_target_authorization` + `authzen_admission::allows` | User session pre-gate: `services.authorizer.authorize_target(..., &HttpSession)` (1 call). Ticket cookie session (`catchall.rs:229`): `services.authorizer.authorize_ticket_session(...)` (fail-closed in `external`, `M1.2`). Post-approval: `services.authorizer.revalidate_target_authorization(..., Some(&HttpSession))` on `waited_for_approval` (1 call). |
| **HTTP Tickets & Self-Service** (`middleware/ticket.rs`, `api/ticket_request_targets.rs`, `api/ticket_requests.rs`) | `middleware/ticket.rs` checks `authzen_admission::is_active()`; self-service endpoints still allow local-role ticket requests | `services.authorize_and_spend_ticket(...)` fails closed pre-lookup & pre-spend (`M1.1`). Self-service endpoints return `403` and `/api/info` sets `ticket_self_service_enabled: false` in `external` (`M1.3`). |
| **Gateway Target Listing** (`api/targets_list.rs`) | `if !is_external_only_mode()` + `authzen_admission::authorized_target_ids` + `authzen_error_response` | Single call `services.authorizer.list_authorized_target_ids(..., &HttpSession)` + thin `TargetListError` → `401`/`403`/`503` mapper. |
| **Web-SSH / Web-Desktop / Web-RBI** (`api/common.rs`, `warpgate-web-clients-common/src/lib.rs`, `web_rbi.rs`) | `authorize_for_target` + `allows_web_client` + `deny_uncovered_protocols()` + `warpgate_web_ssh::ssh_authzen_allows_browser_clients()` + double revalidation in `PostApprovalCheck` | Pre-gate: `services.authorizer.authorize_target(..., &HttpSession)`. Detached `admit()` passes `'static` `Some(HttpSession)` directly to `admit_target_session_with_revalidation`; `web_client_post_approval_check` validates only HTTP session liveness / fresh `Parameters` / `web_reauth_required` (`M2`). **Zero RBI-specific AuthZEN code; `warpgate-web-ssh` decoupled from `warpgate-protocol-ssh`.** |
| **Native SSH** (`ssh/server/{auth,session/mod,session/from_client}.rs`) | 1,194-LOC `ssh/authzen_admission.rs`, `allows_remembered_web_approval`, `allows_untargeted_login`, `allows_ticket_login`, `is_external_only_mode()`, `SessionProofKind`, `allow_web_approval_bypass` | Named target: `services.authorizer.authorize_target_by_name(..., &NativeTargetApproval)`. Menu list: `services.authorizer.list_authorized_target_ids(..., &NativeMenuApproval)`. Menu dial & post-admin-approval: `services.authorizer.revalidate_target_authorization(..., Some(&(NativeMenuApproval \| NativeTargetApproval)))`. `allow_web_approval_bypass` removed (`M3`). |
| **Native DB (MySQL / Postgres)** (`warpgate-core/src/db_auth.rs`) | `deny_uncovered_protocols()` + `protocol_authzen_active()` + `authorize_for_target_by_name` + `evaluate_protocol_authzen` + post-approval `revalidate` + `evaluate_protocol_authzen` | Ticket via `services.authorize_and_spend_ticket(...)` (`M1.1`). User via `services.authorizer.authorize_target_by_name(..., &NativeTargetApproval)` before admin approval, then `services.authorizer.revalidate_target_authorization(..., Some(&NativeTargetApproval))` when `waited_for_approval`. |
| **Native Desktop (RDP / VNC)** (`warpgate-desktop-auth/src/lib.rs`) | `deny_uncovered_protocols()` + `protocol_authzen_active()` + `authorize_for_target_by_name` + `evaluate_protocol_authzen` callback in `admit_desktop_session` | `services.authorizer.prepare_target_authorization` at auth + `complete_external_authorization(..., &NativeTargetApproval)` before admin gate + `admit_target_session(..., Some(NativeTargetApproval), ...)` (zero ad-hoc callback, `M2`) + `discard_if_provisional`. |
| **Kubernetes** (`warpgate-protocol-kubernetes/src/{server/auth,correlator}.rs`) | Unguarded free `validate_ticket` + `protocol_authzen_active()` + `deny_uncovered_protocols()` + `evaluate_protocol_authzen` in 5 places + ad-hoc callback | Ticket via `services.validate_ticket(...)` (pre-lookup fail-closed, `M1.1`). Opening via `authorize_target(..., &NativeTargetApproval)`. Post-approval via `admit_target_session(..., Some(NativeTargetApproval), ...)` (zero ad-hoc callback, `M2`). Cross-node `authorize_kubernetes_join` (`k8s/server/auth.rs:258`, `m1`): explicit fail-closed `403` whenever `services.authorizer.is_external()`. Per-request correlated re-check via `services.authorizer.recheck_active_session(..., &NativeTargetApproval)`. |
| **Approval Recording** (`warpgate-core/src/approvals/wait.rs:366`, `warpgate-admin/src/approvals.rs:183`) | Calls global `runtime_forward_claims()` (`m1`) | Passes `services.authorizer.forward_claims()` explicitly (`m1`). |

---

## 6. Security Invariants Preservation Matrix

| Invariant / Source | How preserved in the refactored architecture |
|---|---|
| **Compile-time anti fail-open & Ticket boundary** (`13a9b1d2`, `M1`, `D2`) | `TargetAuthorization<O>::new` and `ExternalAuthorizationProof` have `pub(crate)` constructors sealed inside `warpgate-core::authorization`. Both `validate_ticket` and `authorize_and_spend_ticket` live on `Services` and refuse pre-lookup/pre-spend in `external`. `SessionAuthorization::Ticket` cookies route through `authorize_ticket_session` (fail-closed in `external`). Self-service ticket endpoints return `403` in `external`. |
| **MEA-38 Invariant `I1`** (*Revalidate-Before-Register* + `discard_if_provisional` + WS close drain, `M2`, `M4b`) | Core `MEA-38` foundation pre-ported onto `feat/authzen-v032-rebased` in Slice 2 (`M4b`). `admit_target_session(_with_revalidation)` accepts `proof` directly and invokes `services.authorizer.revalidate_target_authorization` on `waited_for_approval` **before** `register_approved_target_session()` and `handle.confirm()`; `discard_if_provisional` cleans up provisional `UserSession` synchronously; WS drains `SessionPhase::Closed { reason: Error }`. |
| **MEA-38 Invariant `I2`** (Full revalidation + proactive abandonment) | `TargetAuthorizer::revalidate_target_authorization` reloads `User` (existence + lockout), reloads `Target` by ID (`&current == snapshot`), checks local RBAC (`Local`) or PDP + OIDC expiry (`External`), and web-clients additionally check fresh `Parameters` + parent HTTP session liveness without duplicating PDP calls (`M2`). `invalidate_target_approvals` and `close_sessions_without_role_access` (in `Local`) preserve proactive pending-approval abandonment. |
| **MEA-38 Invariant `I3`** (`target_id` binding & anti-reuse) | `m00115_approval_target_id` (and `m00114_approval_oidc_claims`) untouched; `invalidate_remembered_admin_approval` runs on every post-approval denial (`match_digest = NULL`, `scope = Once`). |
| **MEA-38 Invariants `I4` & `I5`** (Uniform multi-protocol + TOCTOU disclosure) | All 8 protocols share the exact same `TargetAuthorizer::revalidate_target_authorization` code path; residual TOCTOU window remains explicitly bounded and documented. |
| **MEA-38 Matrix `DA-01..DA-17`** | Adapted cleanly to binary mode: `DA-01, DA-03, DA-05, DA-11a/b, DA-15a/b, DA-16a/b, DA-17` (`Local`); `DA-04, DA-07, DA-08a/b, DA-09, DA-12, DA-14` (`External`, asserting `pdp_calls == 2` on delayed wait and `1` on immediate grace hit); `DA-06` and `DA-13a/b` expanded to test **both** `Local` and `External`; `DA-10` on `Local` & `External`; `DA-02` replaced by fail-closed `mode: hybrid` startup rejection test. |
| **OIDC-aware bypass safety (`M3`)** | `try_web_approval_bypass` checks `authorizer.has_fresh_native_oidc_proof` within `min(web_approval_grace_period, native_approval_ttl)` in `mode: external`, eliminating UX lockout on grace/TTL mismatch or non-OIDC approvals. |
| **Config integrity & secret hygiene (`M4a`, `m2`, `m3`, `m4`)** | `watch_config` emits `warn!` + `emit_runtime_warning` on `authorization` changes (`M4a`); `/api/info` gates `authorization_mode` strictly on `AdminPermissionSet::is_admin` (`m2`); reserved headers & `forward_claims` validated fail-closed at startup (`m3`); `Debug` redaction verified by unit tests (`m4`). |
| **MEA-39 `SO-01..SO-26`** (Same-origin, cookie hardening, immediate logout closure, `/targets` contract) | `cookie_host.rs`, `sso_provider_list.rs`, `web_client_session_ids()` tracking + cluster-wide closure on local logout / SSO SLO / back-channel logout remain untouched. `GET /@warpgate/api/targets` preserves byte-for-byte `401` / `403` / `503` responses consumed by `warpgate-portal/src/lib/api.ts`. |
| **RBI × AuthZEN (`integration/v032`)** | `RemoteBrowser` uses `create_web_client_session` → `authorize_web_client_target` / `admit_target_session_with_revalidation` → `services.authorizer`, and `TargetOptions::RemoteBrowser` is listed via `services.authorizer.list_authorized_target_ids`. Zero RBI-specific AuthZEN glue. `tests/test_rbi_authzen_live.py` proves `mode: external` access with zero local roles (`m5`). |

---

## 7. P2 & P3 — Modular Layout, Git Sequencing (`M4b`) & CI Hardening

### 7.1 P2: `warpgate-common/src/authzen/` Module Decomposition

Replace the 2,646-LOC `warpgate-common/src/authzen.rs` file with a focused directory module:

```text
warpgate-common/src/authzen/
├── mod.rs                          # Clean public re-exports & constants (MAX_FORWARDED_CLAIMS, MAX_AUTHZEN_CUSTOM_HEADERS, RESERVED_*)
├── types.rs                        # AuthzenSubject, AuthzenTimeouts, AuthzenAction, AuthzenResourceType,
│                                   # AuthzenTargetVocabulary, AuthzenTargetResource, request structs,
│                                   # AuthorizationDecisionService trait, AuthzenClientError,
│                                   # filter_forwarded_claims, protocol_name, URL, header & forward_claims validators
├── client.rs                       # AuthzenClient (reqwest::Client + with_headers + Debug redaction),
│                                   # private AuthZEN 1.0 wire DTOs, checked_json_body, evaluate/search/batch
└── tests/
    ├── mod.rs
    ├── client_tests.rs             # HTTP status, timeout, transport (Windows-safe), pagination, batch, header/secret Debug redaction (m4)
    ├── vocabulary_claims_tests.rs  # Vocabulary validation, forward_claims startup validation (m3) & reserved claim filtering
    └── config_validation_tests.rs  # Binary local/external validation, hybrid/model_id/missing-listing-endpoint/reserved-headers fail-closed rejection
```

### 7.2 Git Sequencing (`M4b`) & Upstream PR Stack Traceability

**Critical Git lineage sequencing (`M4b`)**:
`MEA-38` (`eb4dc491`, introducing `m00115_approval_target_id`, `discard_if_provisional`, and *Revalidate-Before-Register* in `gate.rs`) currently exists on `integration/v032` (`32c01176`) but **not** yet on `feat/authzen-v032-rebased` (`a82cf3b1`). Therefore, Slice 2 begins with explicit prerequisite **`R2.0`**: port the non-RBI core `MEA-38` foundation (`m00115_approval_target_id`, `discard_if_provisional`, `admit_target_session_with_revalidation` in `warpgate-core`) onto `feat/authzen-v032-rebased` **before** wiring `TargetAuthorizer` into `gate.rs` (`R2.5`). This ensures:
1. Standalone `feat/authzen-v032-rebased` enforces all `MEA-38` invariants `I1`–`I5`.
2. Slice 5 convergence onto `integration/v032` (`R5.4`) is clean and conflict-free on `gate.rs` and DB migrations.

Organizing commits linearly (0 merge commits) on `feat/authzen-v032-rebased` maps cleanly onto small (< 1,500 LOC) reviewable upstream PRs if collaboration resumes (while Draft PR #3090 stays frozen at `bbe91c9b`):

| Logical Upstream PR | Refactoring Slice | Paperclip Lot | Scope | Est. Size |
|---|---|---|---|---|
| **PR A** | *(already clean on fork)* | — | Verified OIDC claims snapshot (`warpgate-sso` + `m00114` + session/approval propagation) | ~900 LOC |
| **PR B** | **Slice 1** | `MEA-67` | `warpgate-common/src/authzen/` client + binary YAML config (`local`\|`external`, `headers`, `watch_config` `M4a`, `config-schema.json`) | ~1,300 LOC |
| **PR C** | **Slice 2** | `MEA-67` | `MEA-38` non-RBI core port (`M4b`) + `warpgate-core/src/authorization/` (`TargetAuthorizer`, `M1` tickets, `M2` gate, `M3` bypass, `db_auth`, `warpgate-admin`) | ~1,200 LOC |
| **PR D** | **Slice 3** | `MEA-68` | HTTP proxy (`authorize_ticket_session`), self-service ticket `403`, web-clients (`'static` proof), `GET /targets`, `GET /info` (`m2`), Admin UI banner & OpenAPI | ~750 LOC |
| **PR E** | **Slice 4 + 5** | `MEA-68` | Native protocols (SSH, Desktop, K8s + `authorize_kubernetes_join`) + YAML-based E2E `pytest` suites (`m5`) + `integration/v032` convergence | ~1,100 LOC |

### 7.3 P3: CI Reliability Fixes

1. **Windows `distinguishes_http_transport_and_timeout_failures` (`warpgate-common/src/authzen/tests/client_tests.rs`)**:
   - **Root cause**: After `drop(listener)`, Windows retries TCP SYN on a closed loopback port for ~1–2 s, exceeding `timeouts().connect` and returning `AuthzenClientError::Timeout` instead of `AuthzenClientError::Transport(_)`.
   - **Fix**: Bind an ephemeral loopback `TcpListener`, accept one connection in a spawned task, and immediately close/drop the `TcpStream` without writing any bytes (immediate EOF/RST after handshake). This deterministically yields `AuthzenClientError::Transport(_)` in < 5 ms on Linux, macOS, and Windows while the unaccepted/stalled listener case continues to prove `AuthzenClientError::Timeout`.
2. **Stale `pytest` #1 (`tests/test_http_authzen.py::test_target_list_pdp_error_and_missing_oidc_groups_fail_closed`)**:
   - **Root cause**: Commit `186db5b4` intentionally made an **absent** `groups` claim normalize to `Some([])` (enabling direct `user:<sub_id>` PDP grants without groups), while malformed `groups` or non-OIDC sessions fail closed. The old test passed `groups=()` expecting `!= 2xx`.
   - **Fix**: Keep a dedicated positive test proving absent `groups` sends `groups: []` (direct user grant allowed / group grant denied), and update the fail-closed test to assert `403` for a non-OIDC/local session and for a malformed `groups` claim (e.g. scalar/non-string).
3. **Stale `pytest` #2 & #3 (`tests/test_ssh_authzen.py::test_ssh_authzen_rechecks_fresh_approval_and_rejects_cached_approval[remembered-deny|remembered-allow]`)**:
   - **Root cause**: Commit `0383577c` intentionally aligned native SSH with `native_approval_ttl_seconds` so a second SSH connection within the grace window reuses the verified OIDC claims snapshot **without** prompting for a second web approval, while **still** re-evaluating the PDP on every dial. The old test blocked waiting for a second `WebAuthRequested` WebSocket event (`WebSocketTimeoutException`).
   - **Fix**: Update the `[remembered-deny]` and `[remembered-allow]` cases to verify that the second SSH login bypasses the second browser prompt, triggers a fresh PDP `evaluate` call (`len(pdp.requests) == 2`), denies on `remembered-deny` (0 backend dials) and allows on `remembered-allow` (backend dial succeeds), plus add a TTL-expiry test verifying that after `native_approval_ttl_seconds` elapses a fresh web approval is required again (exercising `M3`).
4. **Full YAML migration of Python E2E suites (`tests/test_http_authzen.py`, `tests/test_ssh_authzen.py`, `tests/run_live_authzen_http.py`, `tests/test_rbi_authzen_live.py`)**:
   - Replace every `env=_authzen_env(...)` / `authzen_env={...}` call with `config_patch={"authorization": {"mode": "external", "authzen": {...}}}` (0 `WARPGATE_*AUTHZEN*` env vars).
   - Convert malformed-env-var tests into malformed-`warpgate.yaml` startup fail-closed tests (verifying Warpgate exits non-zero on invalid `authorization` config, `mode: hybrid`, legacy `model_id`/`model_id_header`, missing listing endpoint, or reserved headers).
   - Update `tests/test_rbi_authzen_live.py` (`m5`) to test `mode: external` with `headers:` (for OpenFGA model ID) and **zero local roles** assigned to the test user (removing `api.create_role` / `api.add_user_role` / `api.add_target_role`).

---

## 8. Validated Design Decisions (`D1`–`D7` & `M4a`, Confirmed by Romain on `MEA-33`)

All 7 architectural arbitrations (`D1`–`D7`) plus `M4a` have been explicitly decided by Romain on `MEA-33` and are binding for implementation (`R0.2` complete):

| ID | Topic | Validated Decision | Binding Implementation Impact |
|---|---|---|---|
| **D1** | **Secrets in `authorization.authzen` (`bearer_token_env` & `headers` typing)** | **Option A — YAML-only, 0 env var** | Delete `bearer_token_env` completely. Store `bearer_token: Option<Secret<String>>` (required non-empty in `mode: external`) and `headers: BTreeMap<String, Secret<String>>` exclusively in `0600` `warpgate.yaml`. Defer `MaybeSecretRef` (`secret://`). |
| **M4a** | **Hot-reload (`watch_config`) vs immutable `Services.authorizer`** | **Immutable authorizer + explicit restart warning** | Keep `Services.authorizer: Arc<TargetAuthorizer>` immutable at startup. Detect `old.store.authorization != new.store.authorization` in `watch_config` (`warpgate/src/config.rs`) and emit `warn!` + `emit_runtime_warning` stating that a restart is required. |
| **D2** | **Tickets & API tokens in `mode: external`** | **Option A — Strict fail-closed denial** | Deny all tickets (pre-lookup & pre-spend) and API tokens (`403` on `/targets`, denied on web-clients/native) in `mode: external`, including all 3 `M1` paths (`validate_ticket` + `authorize_and_spend_ticket`, `SessionAuthorization::Ticket` cookie sessions via `authorize_ticket_session`, and `403` / disabled flag on self-service ticket endpoints). |
| **D3** | **Local identities without OIDC in `mode: external`** | **Option A — OIDC mandatory for target access** | Require verified OIDC claims for target access in `mode: external`; keep local bastion administration (`admin_roles`) intact; defer `local_user -> external_principal` mapping to a future dedicated spec. |
| **D4** | **Removal of `deny_uncovered_protocols` YAML field** | **Option A — Complete removal** | Remove `deny_uncovered_protocols` from `AuthzenYamlConfig`. Existing `serde_ignored` warning is sufficient if present in a legacy YAML (all 8 protocols route unconditionally through `TargetAuthorizer`). |
| **D5** | **Fail-closed rejection of removed `model_id` / `model_id_header` keys** | **Option A — Explicit fail-closed startup rejection** | Detect legacy `authorization.authzen.model_id` / `model_id_header` on raw YAML before `serde_ignored` and fail startup with a migration error pointing to `authorization.authzen.headers`. |
| **D6** | **Startup requirement for listing endpoint in `mode: external`** | **Option A — Fail-fast startup requirement** | Require at least one of `resource_search_endpoint` or `evaluations_endpoint` in `mode: external` (checked in `load_config` / `warpgate check` and `Services::new`). Represent via non-empty `AuthzenListingEndpoints` in `ExternalAuthorizer`. |
| **D7** | **Audit event schema naming** | **Option A — Unified canonical events** | Emit `TargetAuthorizationDecision1` and `TargetAuthorizationOperationalFailure1` from `warpgate-core::authorization::audit` carrying `mode` (`"local"` \| `"external"`), `protocol`, `user_id`, `target_id`, `target_name`, `decision`/`reason` (retiring legacy per-protocol `HttpAuthzen*`, `SshAuthzen*`, `ProtocolAuthzen*` names). |
