# Design: AuthZEN Core Refactoring (P0/P1/P2/P3 & Binary `local`/`external` Model)

- **Status**: Proposed design (awaiting independent review on `MEA-61` and human sign-off on open decisions `D1`–`D7`).
- **Source audit & baselines**:
  - Maintainer audit: `MEA-55` (PR #3090 @ `bbe91c9b`, Eugeny's feedback `#issuecomment-7715536173`).
  - Fork `v0.32.0+` AuthZEN branch: `feat/authzen-v032-rebased` @ `a82cf3b1` (`origin/main` @ `4d0ccb5e`).
  - Fork `v0.32.0+` unified convergence branch: `integration/v032` @ `32c01176` (AuthZEN + RBI + ECH `MEA-37` + delayed admin-approval `MEA-38` + same-origin/logout `MEA-39` + supply-chain `MEA-40`).
  - Companion external portal: `rgrente/warpgate-portal` (`master` @ `700b808`).
- **Scope**: Design & OpenSpec only (`0` code edits in Warpgate or `warpgate-portal`; PR #3090 strictly untouched).

---

## 1. Architectural Diagnosis (Before Refactoring)

The current `v0.32.0+` AuthZEN implementation (`a82cf3b1` / `32c01176`) is functionally hardened at the security level, yet suffers from four structural defects directly identified by Warpgate's maintainer:

```mermaid
flowchart TD
    ENV["~28 WARPGATE_*AUTHZEN* Env Vars\n(hot-path std::env::var_os)"]
    YAML["warpgate.yaml\nauthorization: local|hybrid|external\n+ model_id / model_id_header"]
    G1["static RUNTIME_AUTHZ_CONFIG\n(OnceLock Mutex global)"]
    G2["static CLIENT_POOL\n(OnceLock Mutex global)"]

    YAML -->|"side-effect in Services::new"| G1
    ENV -->|"fallback on every request"| M1
    ENV -->|"fallback on every request"| M2
    ENV -->|"fallback on every request"| M3
    G1 --> M1["warpgate-core/src/approvals/authzen.rs\n(711 LOC)"]
    G1 --> M2["warpgate-protocol-http/src/authzen_admission.rs\n(697 LOC)"]
    G1 --> M3["warpgate-protocol-ssh/src/authzen_admission.rs\n(1,194 LOC)"]
    G1 -->|"is_external_only_mode()"| CP["ConfigProvider\nauthorize_for_target()"]
    G1 -->|"is_external_only_mode()"| SVC["Services\nclose_sessions_without_role_access()\ncreate_auth_state(..., allow_web_approval_bypass)"]
    M1 --> G2
    M2 --> G2
    M3 --> G2
    M3 -->|"ssh_authzen_allows_browser_clients"| WSSH["warpgate-web-ssh\n(cross-crate coupling)"]
    WSSH --> HTTP_WC["warpgate-protocol-http/api/common.rs"]
    M1 --> DB["db_auth / desktop-auth / k8s"]
    M2 --> HTTP["catchall / targets_list / ticket / web-rbi"]
    M3 --> SSH["ssh/auth / ssh/session / ssh/menu"]
```

### Concrete debt inventory (verified on `integration/v032` @ `32c01176`)
- **2 process-global singletons** in `warpgate-common/src/authzen.rs`: `RUNTIME_AUTHZ_CONFIG` and `CLIENT_POOL` (+ 7 global helper functions: `set_runtime_authorization_config`, `runtime_authorization_config`, `runtime_native_approval_ttl`, `runtime_forward_claims`, `is_external_only_mode`, `deny_uncovered_protocols`, `deny_uncovered_protocols_from`).
- **3 duplicated env-var key tables (~28 env constants)** across 4 crates (`WARPGATE_AUTHZEN_*`, `WARPGATE_HTTP_AUTHZEN_*`, `WARPGATE_SSH_AUTHZEN_*`, `WARPGATE_AUTHZEN_DENY_UNCOVERED_PROTOCOLS`, `WARPGATE_AUTHZEN_APPROVAL_TTL_SECS`) + 31 env-var occurrences in `tests/test_{http,ssh}_authzen.py`.
- **3 duplicated admission modules totaling 2,602 LOC**:
  - `warpgate-core/src/approvals/authzen.rs` (711 LOC)
  - `warpgate-protocol-http/src/authzen_admission.rs` (697 LOC)
  - `warpgate-protocol-ssh/src/authzen_admission.rs` (1,194 LOC)
- **Scattered branching across 12+ files in 7 crates** + cross-crate re-export `warpgate-web-ssh` ← `warpgate-protocol-ssh::ssh_authzen_allows_browser_clients` + polluted core signature `Services::create_auth_state(..., allow_web_approval_bypass: bool)`.
- **1 monolithic 2,646-LOC file** (`warpgate-common/src/authzen.rs`) mixing wire types, HTTP client, global pools, env parser, and tests.

---

## 2. Target Architecture (After Refactoring)

```mermaid
flowchart TD
    YAML["warpgate.yaml\nauthorization:\n  mode: local | external\n  authzen: { endpoints, bearer_token, headers, ... }"]
    VAL["Startup Validation (Fail-Fast)\nload_config / warpgate check + Services::new\n(rejects hybrid, model_id, reserved headers)"]
    SVC["Services\n- config_provider: Arc ConfigProviderEnum (pure inventory + local RBAC)\n- authorizer: Arc TargetAuthorizer (immutable)\n- db, cluster, state, login_protection, ..."]

    AUTHZ["warpgate-core/src/authorization/\nTargetAuthorizer (enum Local | External)\nowns Arc AuthzenClient (isolated reqwest pool)"]

    YAML --> VAL -->|"builds once, zero globals"| AUTHZ
    AUTHZ --> SVC

    subgraph CoreBoundary["Single Core Authorization Boundary (warpgate-core)"]
        AUTHZ -->|"authorize_target / authorize_target_by_name"| TA["TargetAuthorization O\n(pub(crate) constructor)"]
        TA -->|"admit_target_session\n+ revalidate_target_authorization"| AT["ApprovedTarget O\n(I1..I5 Revalidate-Before-Register)"]
        AT -->|"register_approved_target_session\n+ handle.confirm()"| ADM["AdmittedTarget O"]
        AUTHZ -->|"list_authorized_target_ids"| LIST["Unified Target Discovery\n(Resource Search / Batch Eval)"]
    end

    HTTP["warpgate-protocol-http\n(thin 50-LOC Session claims adapter)\ncatchall, approval_gate, ticket,\ntargets_list, web-ssh/desktop/rbi"] --> AUTHZ
    SSH["warpgate-protocol-ssh\nauth, session, target_menu"] --> AUTHZ
    DB["warpgate-core::db_auth\nMySQL / Postgres"] --> AUTHZ
    DESK["warpgate-desktop-auth\nRDP / VNC"] --> AUTHZ
    K8S["warpgate-protocol-kubernetes\nauth, correlator"] --> AUTHZ
```

---

## 3. P0 — Configuration, Elimination of Env Vars & Global Singletons

### 3.1 Single Source of Truth (`warpgate.yaml`)

`WarpgateConfigStore.authorization` becomes the **only** configuration mechanism for AuthZEN.

```yaml
authorization:
  # Binary model only: "local" (default) | "external"
  mode: external
  authzen:
    evaluation_endpoint: https://pdp.example/access/v1/evaluation
    # At least one of resource_search_endpoint or evaluations_endpoint (see D6)
    resource_search_endpoint: https://pdp.example/access/v1/search/resource
    # evaluations_endpoint: https://pdp.example/access/v1/evaluations
    auth_scheme: bearer # bearer (default) | basic
    bearer_token: "<secret>" # Secret<String> (see D1 for bearer_token_env / SecretRef)
    allow_insecure_http: false
    action: connect
    resource_type: target
    native_approval_ttl_seconds: 600 # 60..=3600
    headers: # Generic provider headers replacing model_id / model_id_header
      Openfga-Authorization-Model-Id: "01HV..."
    forward_claims:
      - department
      - name: role
        default: ""
```

### 3.2 Complete Removal Inventory (P0)

| Removed symbol / artifact | Current location | Replacement |
|---|---|---|
| `AuthzenEnvConfig`, `AuthzenEnvKeys`, `AuthzenEnvConfigError` | `warpgate-common/src/authzen.rs` | `AuthzenSettings::try_from(&AuthzenYamlConfig)` validated at startup |
| `AUTHZEN_DENY_UNCOVERED_PROTOCOLS_ENV`, `deny_uncovered_protocols()`, `deny_uncovered_protocols_from()` | `warpgate-common/src/authzen.rs` | Removed — all 8 protocols route through `TargetAuthorizer` (`D4`) |
| `RUNTIME_AUTHZ_CONFIG`, `set_runtime_authorization_config`, `runtime_authorization_config`, `runtime_native_approval_ttl`, `runtime_forward_claims`, `is_external_only_mode` | `warpgate-common/src/authzen.rs` | `Services.authorizer: Arc<TargetAuthorizer>` |
| `CLIENT_POOL`, `ClientPoolKey` | `warpgate-common/src/authzen.rs` | `Arc<AuthzenClient>` owned inside `ExternalAuthorizer` (1 isolated `reqwest::Client` pool per `Services` instance) |
| `WARPGATE_AUTHZEN_*` (9 constants + `WARPGATE_AUTHZEN_APPROVAL_TTL_SECS`) | `warpgate-core/src/approvals/authzen.rs` | Module deleted |
| `WARPGATE_HTTP_AUTHZEN_*` (9 constants) | `warpgate-protocol-http/src/authzen_admission.rs` | Module deleted |
| `WARPGATE_SSH_AUTHZEN_*` (9 constants) | `warpgate-protocol-ssh/src/authzen_admission.rs` | Module deleted |
| `model_id`, `model_id_header`, `AuthzenClient::with_model_id_header` | `warpgate-common/src/config/mod.rs`, `authzen.rs` | Generic `headers: BTreeMap<String, Secret<String>>` + `AuthzenClient::with_headers` |
| `set_runtime_authorization_config(None)` test cleanup hacks | `delayed_admin_approval_e2e.rs`, `api/common.rs`, `ssh/server/auth.rs` | Eliminated — each test constructs its own `Services` |

### 3.3 Generic `headers` Validation & Redaction Rules

To decouple Warpgate from OpenFGA without weakening security:
- Type: `headers: BTreeMap<String, Secret<String>>` (deterministic iteration order, plain YAML string syntax, automatic redaction in `Debug` / tracing logs; see `D1` for `Secret<String>` vs `MaybeSecretRef`).
- Validation at startup (`AuthzenSettings::try_from` & `AuthzenClient::with_headers`):
  - Max header entries: `MAX_AUTHZEN_CUSTOM_HEADERS = 16`.
  - Each key MUST parse as a valid HTTP `HeaderName`, MUST NOT be empty or contain whitespace/control chars.
  - Reserved headers MUST be rejected case-insensitively: `authorization`, `content-type`, `host`, `content-length`, `transfer-encoding`, `connection`, `te`, `upgrade`.
  - Duplicate header names differing only by ASCII case MUST be rejected (canonical lowercase collision check).
  - Each value MUST be non-empty, valid `HeaderValue` (no CR/LF/control bytes), and stored as sensitive (`HeaderValue::set_sensitive(true)`).
  - `Debug` output for `AuthzenClient` and `AuthzenSettings` prints header **names only** with `"[REDACTED]"` values.

### 3.4 Fail-Closed Startup Validation & Migration Safety

In `warpgate/src/config.rs` (`load_config`, before `deserialize_store_collecting_ignored`) **and** in `Services::new` (covering programmatic test configs that bypass `load_config`):
1. **Explicit `mode: hybrid` rejection**: If `authorization.mode` is `"hybrid"`, fail immediately with an explicit error:
   > `authorization.mode: hybrid has been removed; configure either "local" or "external"`
   (never falls back to `local`).
2. **Explicit `model_id` / `model_id_header` rejection (`D5`)**: Because `WarpgateConfigStore` uses `serde_ignored` (which only warns on unknown keys), legacy `authorization.authzen.model_id` or `authorization.authzen.model_id_header` MUST be detected explicitly on the raw YAML mapping before deserialization and **rejected fail-closed** with a clear migration message pointing to `authorization.authzen.headers` (preventing silent evaluation against an unpinned OpenFGA model!).
3. **Mode/block coherence**:
   - `mode: external` + `authzen: None` → hard startup error.
   - `mode: external` + invalid URL / HTTP without `allow_insecure_http: true` / embedded credentials or fragment in URL / search/batch endpoint origin mismatch with `evaluation_endpoint` / invalid vocabulary / `native_approval_ttl_seconds` outside `60..=3600` / invalid `headers` / missing credential → hard startup error.
   - `mode: local` + `authzen: Some(...)` → emit explicit startup warning (`authorization.authzen is configured but ignored because authorization.mode is "local"`) without instantiating `AuthzenClient`.

---

## 4. Removal of `mode: hybrid` — Full Impact Matrix

Reducing `AuthorizationMode` from `{Local, Hybrid, External}` to `{Local, External}` yields a crisp binary invariant:
- **`Local`**: Warpgate's local DB RBAC (`user_roles` ↔ `target_roles`) is the sole target-authorization authority. Zero PDP code runs.
- **`External`**: The configured AuthZEN PDP is the sole target-authorization authority. Local `target_roles` are never consulted for target visibility, opening, revalidation, or role-loss session reaping. Bastion administration (`admin_roles`) remains 100% local.

| Layer / Component | Current behavior with `hybrid` | Target behavior (`local` vs `external` only) |
|---|---|---|
| `warpgate-common/src/config/mod.rs` & `config-schema.json` | `enum AuthorizationMode { Local, Hybrid, External }` | `enum AuthorizationMode { #[default] Local, External }`; schema regenerated |
| `warpgate/src/config.rs` (`load_config` / `warpgate check`) | Accepts `hybrid` | Fail-closed error on `mode: hybrid` (and on legacy `model_id`/`model_id_header`) |
| `warpgate-core/src/config_providers/mod.rs` | `authorize_for_target` reads global `is_external_only_mode()`; comment mentions `Local` & `Hybrid` | Pure inventory & local RBAC helper (`authorize_target_by_id`, `authorized_target_ids`, `list_targets`, `get_target_by_id`, `get_target_by_name`). Zero AuthZEN awareness! |
| `warpgate-core/src/services.rs` | `close_sessions_without_role_access` checks global `is_external_only_mode()` | Checks `self.authorizer.is_external()`: runs full local-role sweep + pending-approval abandonment in `Local`; immediate no-op in `External`. |
| `warpgate-core/src/approvals/gate.rs` | `revalidate_target_authorization` handles `Local`/`Hybrid` (`Authorized`) + `External` (`PendingExternal`) + separate protocol callback | Unified `services.authorizer.revalidate_target_authorization(approved, proof)`: checks user existence/lockout, `&current_target == snapshot_target`, ticket (if `Local`), then either local RBAC (`Local`) or PDP + OIDC freshness (`External`). |
| `GET /@warpgate/api/info` & `openapi-schema.json` | `authorization_mode: Option<String>` (`"local" \| "hybrid" \| "external"`) | `authorization_mode: Option<AuthorizationModeInfo>` (`"local" \| "external"`, exposed to authenticated admins only) |
| `GET /@warpgate/api/targets` (`targets_list.rs`) | Intersects local roles in `Local`/`Hybrid`, skips local roles in `External`, then calls `authzen_admission::authorized_target_ids` | Single call `services.authorizer.list_authorized_target_ids(...)`: local roles in `Local`; complete inventory filtered by PDP in `External`. Preserves exact `200`/`401`/`403`/`503` contract. |
| `warpgate-web` Admin UI | `AuthorizationModeBanner.svelte` renders 2 banners (`external` and `hybrid`); `Manage.svelte`/`Target.svelte`/`User.svelte` hide local access roles when `external` | Remove `{:else if $serverInfo?.authorizationMode === 'hybrid'}` block. Only 1 clean external-mode banner; local access roles hidden/marked inactive in `external`, normal in `local`. |
| `warpgate-portal` | Audited (`src/`): **0 references to `hybrid`**. Handles `401`/`403`/`503` from `/targets` and OIDC login cues. | **Zero breaking change**; contract `200`/`401`/`403`/`503` preserved identically. |
| Audit logs | 3 distinct event sets (`HttpAuthzen*`, `SshAuthzen*`, `ProtocolAuthzen*`) with no mode field | Unified structured audit from `warpgate-core::authorization::audit` carrying `mode`, `protocol`, `user_id`, `target_id`, `target_name`, `decision`/`reason` (see `D7`). |
| All 8 protocols (`http`, `ssh`, `mysql`, `postgres`, `rdp`, `vnc`, `k8s`, `rbi`) | Each protocol checks `authorize_for_target`, then its own AuthZEN helper, then `deny_uncovered_protocols` | Each protocol calls `services.authorizer` directly with its `AuthorizationProofSource`. |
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

struct ExternalAuthorizer {
    client: Arc<AuthzenClient>,
    vocabulary: AuthzenTargetVocabulary,
    search_endpoint: Option<Url>,
    evaluations_endpoint: Option<Url>,
    native_approval_ttl: Duration,
    forward_claims: Vec<AuthzenForwardClaim>,
}
```

#### Typed Proof Sources (`warpgate-core/src/authorization/proof.rs`)

Instead of 3 crates each implementing their own OIDC subject extraction and pre-/post-PDP re-checking, `warpgate-core::authorization` accepts a single sealed-semantics enum:

```rust
/// Abstraction allowing `warpgate-protocol-http` to supply live verified OIDC
/// claims from a Poem `Session` without `warpgate-core` depending on `poem`.
pub trait HttpOidcClaimsProvider: Send + Sync {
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

pub enum AuthorizationProofSource<'a> {
    /// Browser-authenticated paths: HTTP proxy, Web-SSH, Web-Desktop, Web-RBI,
    /// and `GET /@warpgate/api/targets`.
    HttpSession {
        session_id: UserSessionId,
        claims: &'a dyn HttpOidcClaimsProvider,
    },
    /// Native target-bound paths: SSH named target, MySQL, PostgreSQL, RDP, VNC, Kubernetes.
    /// Reads and re-reads consumed `SessionApprovalRequest` rows bound to
    /// `(session_id, user_id, target_name, protocol)` within `native_approval_ttl`.
    NativeTargetApproval {
        session_id: UserSessionId,
    },
    /// Native SSH untargeted menu discovery and menu-selected target dial.
    /// Reads and re-reads consumed `SessionApprovalRequest` rows with `target == ""`
    /// within `native_approval_ttl`, preserving the strict separation between
    /// `NamedTarget` and `UntargetedMenu` proofs.
    NativeMenuApproval {
        session_id: UserSessionId,
    },
}
```

#### Unified Entrypoints on `TargetAuthorizer`

```rust
impl TargetAuthorizer {
    /// Built once at startup in `Services::new`. Fails closed on any invalid config.
    pub fn from_config(config: Option<&AuthorizationConfig>) -> Result<Self, AuthorizationConfigError>;

    /// Mode inspection (used by `Services::close_sessions_without_role_access` and `/api/info`).
    pub const fn mode(&self) -> AuthorizationMode;
    pub const fn is_external(&self) -> bool;

    /// Policy predicates (replacing scattered env/global checks).
    pub const fn allows_ticket_access(&self) -> bool { !self.is_external() }
    pub fn allows_untargeted_ssh_login(&self) -> bool;

    /// Single admission entrypoint for a resolved `Target`.
    /// - In `Local`: checks `config_provider.authorize_target_by_id`.
    /// - In `External`: extracts fresh `AuthzenSubject` from `proof` (applying
    ///   `forward_claims`), evaluates PDP, re-reads `proof` to verify zero expiry
    ///   or identity mutation during the PDP RTT, emits structured audit, and
    ///   mints `TargetAuthorization` ONLY on explicit allow.
    pub async fn authorize_target(
        &self,
        db: &DatabaseConnection,
        config_provider: &dyn ConfigProvider,
        identity: &AuthorizedIdentity,
        target: Target,
        proof: AuthorizationProofSource<'_>,
    ) -> Result<Option<TargetAuthorization>, WarpgateError>;

    /// Resolve by name and authorize (no target-existence oracle).
    pub async fn authorize_target_by_name(
        &self,
        db: &DatabaseConnection,
        config_provider: &dyn ConfigProvider,
        identity: &AuthorizedIdentity,
        target_name: &str,
        proof: AuthorizationProofSource<'_>,
    ) -> Result<Option<TargetAuthorization>, WarpgateError>;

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
        proof: AuthorizationProofSource<'_>,
    ) -> Result<Option<TargetAuthorization<O>>, WarpgateError>;

    /// Unified post-approval revalidation (MEA-38 Invariants I1..I4):
    /// 1. User exists and is not locked (`login_protection.check_user_locked`).
    /// 2. Target exists by ID and `&current_target == snapshot_target`.
    /// 3. If ticket-backed (Local only): ticket still valid and unexpired.
    /// 4. In `Local`: local RBAC still grants `(user_id, target.id)`.
    /// 5. In `External`: fresh OIDC claims + fresh PDP `evaluate` + post-RTT re-check.
    pub async fn revalidate_target_authorization(
        &self,
        services: &Services,
        user_info: &AuthStateUserInfo,
        snapshot_target: &Target,
        protocol: Protocol,
        ticket_id: Option<Uuid>,
        proof: Option<AuthorizationProofSource<'_>>,
    ) -> Result<bool, WarpgateError>;

    /// Unified target discovery for BOTH `GET /@warpgate/api/targets` and SSH menu.
    /// - In `Local`: returns `config_provider.authorized_target_ids(user_id)`.
    /// - In `External`: validates `proof`, calls `search_resources` (bounded by
    ///   page_limit=100, max_pages=10, max_results=1000) or `evaluate_batch`
    ///   against `candidates`, re-verifies `proof` post-pagination, intersects
    ///   with live inventory, and returns typed `TargetListError` on failure.
    pub async fn list_authorized_target_ids(
        &self,
        db: &DatabaseConnection,
        config_provider: &dyn ConfigProvider,
        user_id: UserId,
        candidates: &[Target],
        proof: AuthorizationProofSource<'_>,
    ) -> Result<HashSet<TargetId>, TargetListError>;
}
```

### 5.2 Compile-Time Anti Fail-Open Guarantee

How the type system makes fail-open impossible across all crates:
1. **`TargetAuthorization<O>` has a `pub(crate)` constructor** (constructible ONLY inside `warpgate-core::authorization` and `warpgate-core::tickets`). External protocol crates (`http`, `ssh`, `desktop-auth`, `kubernetes`, `web-ssh`, `rbi`) can **never** fabricate a `TargetAuthorization`.
2. **`ExternalAuthorizationProof` has a `pub(crate)` constructor** (constructible ONLY inside `warpgate-core::authorization` after a verified PDP `allow` + post-RTT subject re-check). Protocol crates can no longer call `ExternalAuthorizationProof::from_verified_decision(...)` directly!
3. **`TargetAuthorizationDecision<O>`** (`Authorized` | `PendingExternal` | `Denied`) remains `#[must_use]` for two-phase flows (`Desktop`, `SSH`). Passing `PendingExternal` to `into_local_authorized()` returns `None` (fail-closed); promoting it requires `TargetAuthorizer::complete_external_authorization(...)`.
4. **`revalidate_target_authorization(..., proof: Option<AuthorizationProofSource<'_>>)`** fails closed (`Ok(false)`) whenever `self.is_external()` is `true` and `proof` is `None`. Every caller in `External` mode must pass its live `AuthorizationProofSource`.
5. **Ticket pre-spend guard**: `authorize_and_spend_ticket` can take `&TargetAuthorizer` (or `services.authorize_and_spend_ticket(...)`), checking `if !self.authorizer.allows_ticket_access() { return Ok(None); }` **inside `warpgate-core` before any DB write / use-count decrement** — eliminating the 4 duplicated ticket guards in `middleware/ticket.rs`, `db_auth.rs`, `desktop-auth/src/lib.rs`, `ssh/server/auth.rs`, and `k8s/server/auth.rs`!

### 5.3 Protocol-by-Protocol Wiring (Before vs After)

| Protocol / Entrypoint | Before (`integration/v032`) | After (`TargetAuthorizer`) |
|---|---|---|
| **HTTP Proxy** (`catchall.rs`, `approval_gate.rs`) | `authorize_for_target` + `authzen_admission::evaluate_http` + `into_authorized_with_proof` + post-approval `revalidate_target_authorization` + `authzen_admission::allows` | Pre-gate: `services.authorizer.authorize_target(..., HttpSession)` (1 call). Post-approval: `services.authorizer.revalidate_target_authorization(..., Some(HttpSession))` (1 call). |
| **HTTP Tickets** (`middleware/ticket.rs`) | Checks `authzen_admission::is_active()` before `authorize_and_spend_ticket` | Checks `services.authorizer.allows_ticket_access()` (and enforced again inside `Services::authorize_and_spend_ticket`). |
| **Gateway Target Listing** (`api/targets_list.rs`) | `if !is_external_only_mode()` + `authzen_admission::authorized_target_ids` + `authzen_error_response` | Single call `services.authorizer.list_authorized_target_ids(..., HttpSession)` + thin `TargetListError` → `401`/`403`/`503` mapper. |
| **Web-SSH / Web-Desktop / Web-RBI** (`api/common.rs`, `web_clients.rs`, `web_rbi.rs`) | `authorize_for_target` + `allows_web_client` + `deny_uncovered_protocols()` + `warpgate_web_ssh::ssh_authzen_allows_browser_clients()` | Pre-gate: `services.authorizer.authorize_target(..., HttpSession)`. Post-approval (`web_client_post_approval_check`): fresh `Parameters` + session liveness + `services.authorizer.revalidate_target_authorization(..., Some(HttpSession))`. **Zero RBI-specific AuthZEN code; `warpgate-web-ssh` decoupled from `warpgate-protocol-ssh`.** |
| **Native SSH** (`ssh/server/{auth,session/mod,session/from_client}.rs`) | 1,194-LOC `ssh/authzen_admission.rs`, `allows_remembered_web_approval`, `allows_untargeted_login`, `allows_ticket_login`, `is_external_only_mode()`, `SessionProofKind` | Named target: `services.authorizer.authorize_target_by_name(..., NativeTargetApproval)`. Menu list: `services.authorizer.list_authorized_target_ids(..., NativeMenuApproval)`. Menu dial & post-admin-approval: `services.authorizer.revalidate_target_authorization(..., Some(NativeMenuApproval \| NativeTargetApproval))`. `allow_web_approval_bypass` parameter deleted from `create_auth_state`. |
| **Native DB (MySQL / Postgres)** (`warpgate-core/src/db_auth.rs`) | `deny_uncovered_protocols()` + `protocol_authzen_active()` + `authorize_for_target_by_name` + `evaluate_protocol_authzen` + post-approval `revalidate` + `evaluate_protocol_authzen` | `services.authorizer.authorize_target_by_name(..., NativeTargetApproval)` before admin approval, then `services.authorizer.revalidate_target_authorization(..., Some(NativeTargetApproval))` after admin approval. |
| **Native Desktop (RDP / VNC)** (`warpgate-desktop-auth/src/lib.rs`) | `deny_uncovered_protocols()` + `protocol_authzen_active()` + `authorize_for_target_by_name` + `evaluate_protocol_authzen` inside `admit_desktop_session` | `services.authorizer.prepare_target_authorization` at auth + `complete_external_authorization(..., NativeTargetApproval)` before admin gate + `revalidate_target_authorization(..., Some(NativeTargetApproval))` inside `admit_target_session_with_revalidation` + `discard_if_provisional`. |
| **Kubernetes** (`warpgate-protocol-kubernetes/src/{server/auth,correlator}.rs`) | `protocol_authzen_active()` + `deny_uncovered_protocols()` + `evaluate_protocol_authzen` in 5 places | Pre-spend ticket guard via `allows_ticket_access()`; opening via `authorize_target(..., NativeTargetApproval)`; post-approval via `revalidate_target_authorization`; per-request correlated re-check via `services.authorizer.recheck_active_session(..., NativeTargetApproval)`. |

---

## 6. Security Invariants Preservation Matrix

| Invariant / Source | How preserved in the refactored architecture |
|---|---|
| **Compile-time anti fail-open** (`13a9b1d2`) | `TargetAuthorization<O>` and `ExternalAuthorizationProof` have `pub(crate)` constructors sealed inside `warpgate-core::authorization`. No protocol crate can bypass `TargetAuthorizer` or fabricate a proof. |
| **MEA-38 Invariant `I1`** (*Revalidate-Before-Register* + `discard_if_provisional` + WS close drain) | `admit_target_session_with_revalidation`, `resolve_admin_approval`, `db_auth`, `ssh/session/mod.rs`, `desktop-auth`, and `web_clients_common` keep the exact ordering: revalidation runs **before** `register_approved_target_session()` and `handle.confirm()`; `discard_if_provisional` cleans up provisional `UserSession` synchronously; WS drains `SessionPhase::Closed { reason: Error }`. |
| **MEA-38 Invariant `I2`** (Full revalidation + proactive abandonment) | `TargetAuthorizer::revalidate_target_authorization` reloads `User` (existence + lockout), reloads `Target` by ID (`&current == snapshot`), checks fresh `Parameters` for web-clients, checks local RBAC (`Local`) or PDP + OIDC expiry (`External`). `invalidate_target_approvals` and `close_sessions_without_role_access` (in `Local`) preserve proactive pending-approval abandonment. |
| **MEA-38 Invariant `I3`** (`target_id` binding & anti-reuse) | `m00115_approval_target_id` (and `m00114_approval_oidc_claims`) untouched; `invalidate_remembered_admin_approval` runs on every post-approval denial (`match_digest = NULL`, `scope = Once`). |
| **MEA-38 Invariants `I4` & `I5`** (Uniform multi-protocol + TOCTOU disclosure) | All 8 protocols share the exact same `TargetAuthorizer::revalidate_target_authorization` code path; residual TOCTOU window remains explicitly bounded and documented. |
| **MEA-38 Matrix `DA-01..DA-17`** | Adapted cleanly to binary mode: `DA-01, DA-03, DA-05, DA-11a/b, DA-15a/b, DA-16a/b, DA-17` (`Local`); `DA-04, DA-07, DA-08a/b, DA-09, DA-12, DA-14` (`External`); `DA-06` and `DA-13a/b` expanded to test **both** `Local` and `External`; `DA-10` on `Local` & `External`; `DA-02` replaced by fail-closed `mode: hybrid` startup rejection test. |
| **MEA-39 `SO-01..SO-26`** (Same-origin, cookie hardening, immediate logout closure, `/targets` contract) | `cookie_host.rs`, `sso_provider_list.rs`, `web_client_session_ids()` tracking + cluster-wide closure on local logout / SSO SLO / back-channel logout remain untouched. `GET /@warpgate/api/targets` preserves byte-for-byte `401` / `403` / `503` responses consumed by `warpgate-portal/src/lib/api.ts`. |
| **RBI × AuthZEN (`integration/v032`)** | `RemoteBrowser` uses `create_web_client_session` → `authorize_web_client_target` / `web_client_post_approval_check` → `services.authorizer`, and `TargetOptions::RemoteBrowser` is listed via `services.authorizer.list_authorized_target_ids`. Zero RBI-specific AuthZEN glue. |

---

## 7. P2 & P3 — Modular Layout, Upstream Split Traceability & CI Hardening

### 7.1 P2: `warpgate-common/src/authzen/` Module Decomposition

Replace the 2,646-LOC `warpgate-common/src/authzen.rs` file with a focused directory module:

```text
warpgate-common/src/authzen/
├── mod.rs                          # Clean public re-exports & constants (MAX_FORWARDED_CLAIMS, MAX_AUTHZEN_CUSTOM_HEADERS, RESERVED_*)
├── types.rs                        # AuthzenSubject, AuthzenTimeouts, AuthzenAction, AuthzenResourceType,
│                                   # AuthzenTargetVocabulary, AuthzenTargetResource, request structs,
│                                   # AuthorizationDecisionService trait, AuthzenClientError,
│                                   # filter_forwarded_claims, protocol_name, URL & header validators
├── client.rs                       # AuthzenClient (reqwest::Client + with_headers + Debug redaction),
│                                   # private AuthZEN 1.0 wire DTOs, checked_json_body, evaluate/search/batch
└── tests/
    ├── mod.rs
    ├── client_tests.rs             # HTTP status, timeout, transport (Windows-safe), pagination, batch, header redaction
    ├── vocabulary_claims_tests.rs  # Vocabulary validation, forward_claims allowlist & reserved claim filtering
    └── config_validation_tests.rs  # Binary local/external validation, hybrid & model_id fail-closed rejection
```

### 7.2 Traceability to Potential Future Upstream PR Stack

Even though Draft PR #3090 remains frozen pending Eugeny's direction, organizing our commits linearly (0 merge commits) on `feat/authzen-v032-rebased` maps cleanly onto small (< 1,500 LOC) reviewable upstream PRs if collaboration resumes:

| Logical Upstream PR | Refactoring Slice | Scope | Est. Size |
|---|---|---|---|
| **PR A** | *(already clean on fork)* | Verified OIDC claims snapshot (`warpgate-sso` + `m00114` + session/approval propagation) | ~900 LOC |
| **PR B** | **Slice 1** | `warpgate-common/src/authzen/` client + binary YAML config (`local`\|`external`, `headers`, `config-schema.json`) | ~1,300 LOC |
| **PR C** | **Slice 2** | `warpgate-core/src/authorization/` (`TargetAuthorizer`, `Services.authorizer`, `admit_target_session`, `db_auth`) | ~1,100 LOC |
| **PR D** | **Slice 3** | HTTP proxy, web-clients, `GET /targets`, `GET /info`, Admin UI banner & OpenAPI | ~700 LOC |
| **PR E** | **Slice 4 + 5** | Native protocols (SSH, Desktop, K8s) + YAML-based E2E `pytest` suites | ~1,100 LOC |

### 7.3 P3: CI Reliability Fixes

1. **Windows `distinguishes_http_transport_and_timeout_failures` (`warpgate-common/src/authzen/tests/client_tests.rs`)**:
   - **Root cause**: After `drop(listener)`, Windows retries TCP SYN on a closed loopback port for ~1–2 s, exceeding `timeouts().connect` and returning `AuthzenClientError::Timeout` instead of `AuthzenClientError::Transport(_)`.
   - **Fix**: Bind an ephemeral loopback `TcpListener`, accept one connection in a spawned task, and immediately close/drop the `TcpStream` without writing any bytes (immediate EOF/RST after handshake). This deterministically yields `AuthzenClientError::Transport(_)` in < 5 ms on Linux, macOS, and Windows while the unaccepted/stalled listener case continues to prove `AuthzenClientError::Timeout`.
2. **Stale `pytest` #1 (`tests/test_http_authzen.py::test_target_list_pdp_error_and_missing_oidc_groups_fail_closed`)**:
   - **Root cause**: Commit `186db5b4` intentionally made an **absent** `groups` claim normalize to `Some([])` (enabling direct `user:<sub_id>` PDP grants without groups), while malformed `groups` or non-OIDC sessions fail closed. The old test passed `groups=()` expecting `!= 2xx`.
   - **Fix**: Keep a dedicated positive test proving absent `groups` sends `groups: []` (direct user grant allowed / group grant denied), and update the fail-closed test to assert `403` for a non-OIDC/local session and for a malformed `groups` claim (e.g. scalar/non-string).
3. **Stale `pytest` #2 & #3 (`tests/test_ssh_authzen.py::test_ssh_authzen_rechecks_fresh_approval_and_rejects_cached_approval[remembered-deny|remembered-allow]`)**:
   - **Root cause**: Commit `0383577c` intentionally aligned native SSH with `native_approval_ttl_seconds` so a second SSH connection within the grace window reuses the verified OIDC claims snapshot **without** prompting for a second web approval, while **still** re-evaluating the PDP on every dial. The old test blocked waiting for a second `WebAuthRequested` WebSocket event (`WebSocketTimeoutException`).
   - **Fix**: Update the `[remembered-deny]` and `[remembered-allow]` cases to verify that the second SSH login bypasses the second browser prompt, triggers a fresh PDP `evaluate` call (`len(pdp.requests) == 2`), denies on `remembered-deny` (0 backend dials) and allows on `remembered-allow` (backend dial succeeds), plus add a TTL-expiry test verifying that after `native_approval_ttl_seconds` elapses a fresh web approval is required again.
4. **Full YAML migration of `tests/test_http_authzen.py` and `tests/test_ssh_authzen.py`**:
   - Replace every `env=_authzen_env(...)` / `authzen_env={...}` call with `config_patch={"authorization": {"mode": "external", "authzen": {...}}}` (0 `WARPGATE_*AUTHZEN*` env vars).
   - Convert malformed-env-var tests into malformed-`warpgate.yaml` startup fail-closed tests (verifying Warpgate exits non-zero on invalid `authorization` config, `mode: hybrid`, or legacy `model_id`).

---

## 8. Open Design Decisions Requiring Romain's Arbitration (`D1`–`D7`)

Before any code implementation begins, the following 7 decisions should be confirmed or adjusted by Romain:

| ID | Topic | Options | Recommendation & Rationale |
|---|---|---|---|
| **D1** | **Secrets in `authorization.authzen` (`bearer_token_env` & `headers` typing)** | **A)** Remove `bearer_token_env` completely (zero env vars for AuthZEN; use `bearer_token: Secret<String>` in `0600` `warpgate.yaml`, matching `database_url` and `sso_providers.*.client_secret`, and `headers: BTreeMap<String, Secret<String>>`).<br>**B)** Keep `bearer_token_env` read **once** at startup in `load_config`/`Services::new` (convenient for K8s `envFrom: secretRef`, still zero hot-path env reads) + `headers: BTreeMap<String, Secret<String>>`.<br>**C)** Support `MaybeSecretRef` (`secret://` Vault/OpenBao) on `bearer_token` and `headers` immediately. | **Option A** (strictest compliance with Eugeny's « no env var configuration » & Warpgate's existing `warpgate.yaml` convention for `database_url`/`client_secret`) **with `headers: BTreeMap<String, Secret<String>>`** so any API key or tenant token in `headers` is automatically redacted. If K8s secret injection without templated YAML is required immediately, **Option B** (startup-only, never hot-path) is acceptable. Defer **Option C** (`MaybeSecretRef`) because `SecretBackendRegistry` lives in DB/async after startup whereas `Services::new` builds an immutable synchronous authorizer. |
| **D2** | **Tickets & API tokens in `mode: external`** | **A)** Keep strict fail-closed denial for all tickets (pre-spend) and API tokens (`GET /targets` returns `403`, web-clients/native denied) in `mode: external`.<br>**B)** Allow admin-issued tickets to bypass AuthZEN (or carry a static ticket principal). | **Option A (Recommended)**. Tickets and API tokens cannot carry fresh `VerifiedOidcClaims`; allowing them to bypass `external` mode would create a policy-enforcement gap inconsistent with `external` being the single source of truth. |
| **D3** | **Local identities without OIDC in `mode: external`** | **A)** Keep OIDC mandatory for target access in `mode: external` (local admin accounts retain bastion administration via `admin_roles`), deferring `local_user -> external_principal` mapping to a later dedicated spec.<br>**B)** Design a local-identity mapping in this same refactoring. | **Option A (Recommended)**. Keeps refactoring scope focused on P0/P1/P2/P3 without inventing an unvetted identity-mapping model (still open question #3 with Eugeny on PR #3090). |
| **D4** | **Removal of `deny_uncovered_protocols` YAML field** | **A)** Remove `deny_uncovered_protocols` from `AuthzenYamlConfig` (all 8 protocols are unconditionally covered by `TargetAuthorizer` in `external` mode).<br>**B)** Keep `deny_uncovered_protocols` as a deprecated no-op boolean. | **Option A (Recommended)**. Eliminates a POC artifact that only made sense when protocols were opt-in via separate env-var sets. |
| **D5** | **Fail-closed rejection of removed `model_id` / `model_id_header` keys** | **A)** Explicitly fail closed at startup if `authorization.authzen.model_id` or `model_id_header` is present in `warpgate.yaml`, instructing migration to `headers:`.<br>**B)** Let `serde_ignored` emit a warning only. | **Option A (Strongly Recommended)**. Silently ignoring `model_id` via `serde_ignored` would silently evaluate OpenFGA against its latest/default model instead of the pinned authorization model — a security regression during upgrade. |
| **D6** | **Startup requirement for `resource_search_endpoint` or `evaluations_endpoint` in `mode: external`** | **A)** Require at least one of `resource_search_endpoint` or `evaluations_endpoint` at startup when `mode: external` (fail-fast).<br>**B)** Allow `evaluation_endpoint`-only configs at startup (leaving `GET /targets` and SSH menu to fail `503` at runtime). | **Option A (Recommended)**. Catches broken portal/menu deployments at `warpgate check` / startup rather than surfacing runtime `503` errors to end users. |
| **D7** | **Audit event schema naming** | **A)** Unify into two canonical events (`TargetAuthorizationDecision1`, `TargetAuthorizationOperationalFailure1`) carrying `mode`, `protocol`, `user_id`, `target_id`, `target_name`, `decision`/`reason`.<br>**B)** Preserve legacy per-protocol event names (`HttpAuthzenDecision1`, `SshAuthzenDecision1`, `ProtocolAuthzenDecision1`) dispatched by `protocol`. | **Option A (Recommended)** for clean architecture and upstream readiness (or **Option B** only if an existing downstream SIEM rule already depends on the POC event names). |
