# Design: Fine-Grained Fail-Closed RBI Actions & Obligations via AuthZEN (`1.1`)

- **Status**: Upstream OpenSpec architectural & security specification (`MEA-160` / `[KEEP-1]`, Warpgate `1.1`).
- **Pre-implementation security gate**: Must be reviewed and signed off (`PASS`) by `paperclip-sec` before `paperclip-dev` executes Lots `1.1-A`, `1.1-B`, and `1.1-C`.
- **Target Git lineage**: `rgrente/warpgate` (`origin`) `integration/v032` (post-`MEA-140` Lots A–E), plus `/srv/data/projects/warpgate-dev-preview/mvp`.
- **Strict boundaries**: Zero writes to `warp-tech/warpgate` (`upstream`); Draft PR `#3090` (`bbe91c9b`) untouched; zero OpenSpec artifacts (`openspec/`, `.openspec*`, `.gitignore`) in any code repository.

---

## 1. Architectural Overview & Trust Boundaries

```mermaid
flowchart TD
    YAML["warpgate.yaml\nauthorization:\n  mode: external\n  authzen:\n    evaluation_endpoint: ...\n    evaluations_endpoint: ...\n    rbi_obligations:\n      source: actions | evaluation_context"]

    STARTUP["Fail-Fast Startup Validation (AuthzenSettings)\n- Validate vocabulary / context_key\n- Require same-origin evaluations_endpoint when source=actions\n- Reject duplicate or colliding action names\n- Construct immutable Arc<TargetAuthorizer>"]

    REQ["POST /@warpgate/api/web-rbi/sessions\n(Verified OIDC HttpSession Proof)"]

    TA["warpgate-core::TargetAuthorizer\n1. Pre-RTT OIDC freshness check\n2a. source=actions: 1-RTT POST /access/v1/evaluations\n    [connect, copy, paste, upload, download, allow_private_egress]\n2b. source=evaluation_context: POST /access/v1/evaluation\n    + strict deny_unknown_fields boolean context[context_key]\n3. Post-RTT OIDC freshness & subject-binding check\n4. Mint TargetAuthorization sealing ResolvedRbiObligations"]

    REVAL["Post-Approval Revalidation (MEA-38, waited_for_approval)\n- Re-verify user unlocked & Target snapshot unchanged\n- Re-evaluate PDP -> (connect_t1, O_t1)\n- Require connect_t1 == true AND O_t1 == O_t0 (fail-closed)"]

    EFF["warpgate-rbi::resolve_effective_rbi_options\n- Override 5 booleans from ResolvedRbiObligations (default-deny false)\n- Preserve non-bypassable Target safety ceilings:\n  allowed_origins, FORBIDDEN_NETS, host_management_ips,\n  allowed_mime_types, max_file_size_bytes, session quotas, icap_profile, tls"]

    ENF["Defense-in-Depth Enforcement Layers\n- Host EgressProxy (allow_private_egress + ip_filter + allowed_origins)\n- Host SessionFileSas & HTTP /transfers/* (upload, download + MIME/size/ICAP)\n- Host CdpDriver & WebSocket (ClipboardPaste, Ctrl+C/X/V, TransferCapabilities)\n- Guest Managed Policy & vsock:3131 SAS RPC (DefaultClipboardSetting, DownloadRestrictions)"]

    YAML --> STARTUP --> TA
    REQ --> TA --> REVAL --> EFF --> ENF
```

---

## 2. Declarative YAML Schema & AuthZEN 1.0 Wire Contracts

### 2.1 Why Two Explicit AuthZEN 1.0 Obligation Sources (`actions` vs `evaluation_context`)?

In the OASIS AuthZEN 1.0 ecosystem, production PDPs express fine-grained capabilities through two distinct standard mechanisms:
1. **Relationship / Action-oriented PDPs (OpenFGA, Topaz/Aserto, Cerbos)**:
   - OpenFGA's native AuthZEN 1.0 endpoints (`/stores/{id}/access/v1/evaluation` and `/stores/{id}/access/v1/evaluations`, used in Warpgate's live MVP and `tests/test_rbi_authzen_live.py`) return `{ "decision": true }` with no custom obligation payload in `context`, and represent fine-grained rights as distinct **relations / AuthZEN actions** on `target:<uuid>`.
   - Evaluating `[connect, copy, paste, upload, download, allow_private_egress]` in a **single AuthZEN 1.0 `POST /access/v1/evaluations` batch** (`evaluations_semantic: "execute_all"`) resolves admission and all 5 fine-grained capabilities in **one atomic HTTP round-trip** with zero N+1 latency.
2. **Policy-Engine / ABAC PDPs (OPA/Rego, Axiomatics, PlainID)**:
   - Return obligations directly inside the standard AuthZEN 1.0 `EvaluationResponse.context` JSON object on `POST /access/v1/evaluation` (`{ "decision": true, "context": { "rbi_obligations": { "copy": true, ... } } }`) in a single evaluation call without requiring `/access/v1/evaluations`.

Supporting both via an explicit tagged enum `AuthzenRbiObligationsConfig` (`source: actions | evaluation_context`) eliminates heuristic guessing, avoids silent cross-mode fallback, and works natively with both OpenFGA and OPA.

### 2.2 `warpgate.yaml` Configuration Types (`warpgate-common/src/config/mod.rs`)

```rust
fn _default_rbi_action_copy() -> String {
    "copy".to_owned()
}
fn _default_rbi_action_paste() -> String {
    "paste".to_owned()
}
fn _default_rbi_action_upload() -> String {
    "upload".to_owned()
}
fn _default_rbi_action_download() -> String {
    "download".to_owned()
}
fn _default_rbi_action_allow_private_egress() -> String {
    "allow_private_egress".to_owned()
}
fn _default_rbi_context_key() -> String {
    "rbi_obligations".to_owned()
}

/// Customizable AuthZEN action names mapped to each fine-grained RBI capability
/// when `authorization.authzen.rbi_obligations.source: actions` is configured.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RbiObligationActionsConfig {
    #[serde(default = "_default_rbi_action_copy")]
    pub copy: String,
    #[serde(default = "_default_rbi_action_paste")]
    pub paste: String,
    #[serde(default = "_default_rbi_action_upload")]
    pub upload: String,
    #[serde(default = "_default_rbi_action_download")]
    pub download: String,
    #[serde(default = "_default_rbi_action_allow_private_egress")]
    pub allow_private_egress: String,
}

impl Default for RbiObligationActionsConfig {
    fn default() -> Self {
        Self {
            copy: _default_rbi_action_copy(),
            paste: _default_rbi_action_paste(),
            upload: _default_rbi_action_upload(),
            download: _default_rbi_action_download(),
            allow_private_egress: _default_rbi_action_allow_private_egress(),
        }
    }
}

/// Declarative AuthZEN fine-grained RBI capability evaluation contract.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthzenRbiObligationsConfig {
    /// Evaluate `connect` + 5 fine-grained RBI actions in one atomic AuthZEN 1.0
    /// `POST /access/v1/evaluations` batch request (`evaluations_endpoint` required).
    Actions {
        #[serde(default)]
        actions: RbiObligationActionsConfig,
    },
    /// Extract strict boolean RBI obligations from `EvaluationResponse.context[context_key]`
    /// on `POST /access/v1/evaluation`.
    EvaluationContext {
        #[serde(default = "_default_rbi_context_key")]
        context_key: String,
    },
}
```

Added field on `AuthzenYamlConfig`:
```rust
/// Optional fine-grained AuthZEN capability/obligation resolution for `RemoteBrowser` sessions.
/// When omitted, `RemoteBrowser` targets evaluate coarse `connect` via AuthZEN and derive
/// transfer/private-egress booleans from `TargetRemoteBrowserOptions`.
#[serde(default, skip_serializing_if = "Option::is_none")]
pub rbi_obligations: Option<AuthzenRbiObligationsConfig>,
```

### 2.3 Startup Fail-Fast Validation Rules (`AuthzenSettings::try_from`)

| Configuration Rule | Validation Check | Failure Mode |
|---|---|---|
| `source: actions` endpoint prerequisite | `authorization.authzen.evaluations_endpoint` MUST be `Some(...)` (already validated same-origin, scheme, no userinfo/fragment against `evaluation_endpoint`) | Hard startup error `AuthorizationConfigError::MissingEvaluationsEndpointForRbiActions` |
| `source: actions` action vocabulary | Each of `copy`, `paste`, `upload`, `download`, `allow_private_egress` passes `validate_vocabulary_value` (non-empty, trimmed, zero control chars, length `1..=64`) | Hard startup error `AuthorizationConfigError::InvalidRbiObligationsConfig` |
| `source: actions` uniqueness & anti-collision | All 5 RBI action names AND `authorization.authzen.action` (e.g. `"connect"`) MUST be pairwise distinct (6 distinct action names) so `connect` can never be aliased to a transfer action | Hard startup error `AuthorizationConfigError::DuplicateRbiActionVocabulary` |
| `source: evaluation_context` key | `context_key` non-empty, trimmed, zero control chars, length `1..=64` | Hard startup error `AuthorizationConfigError::InvalidRbiObligationsConfig` |
| `mode: local` with `authzen` present | Existing `WarpgateConfig::validate()` emits explicit unused-`authorization.authzen` config warning; zero external client constructed | Config warning in `warpgate check` / Admin UI |

### 2.4 Wire Payloads & Strict Deserialization Contracts (`warpgate-common::authzen`)

#### A. `ResolvedRbiObligations` (Default-Deny Core Value Type)
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResolvedRbiObligations {
    pub copy: bool,
    pub paste: bool,
    pub upload: bool,
    pub download: bool,
    pub allow_private_egress: bool,
}
```
Notice `#[serde(default, deny_unknown_fields)]` on strict `bool` fields:
- Every omitted field defaults deterministically to `false` (**Default-Deny**).
- Any **unknown/misspelled obligation key** (for example `"allow_egress": true`, `"clipboard": "bidirectional"`, or an unimplemented obligation `"watermark": true`) fails serde deserialization immediately (`AuthzenClientError::InvalidObligations`) -> **session denied fail-closed**.
- Any **non-boolean value** (`"true"`, `1`, `null`, `[]`, `{}`) fails serde deserialization immediately -> **session denied fail-closed** (zero truthy coercion).

#### B. `source: actions` — Single-RTT AuthZEN 1.0 Multi-Action Batch (`POST /access/v1/evaluations`)
For `Protocol::RemoteBrowser` when `source: actions` is configured, `AuthzenClient::evaluate_rbi_actions_batch` sends one bounded JSON request (subject to `AuthzenTimeouts` and `MAX_RESPONSE_BODY_BYTES = 64 KiB`):
```json
{
  "subject": {
    "type": "user",
    "id": "alice@corp.internal",
    "properties": {
      "issuer": "https://idp.corp.internal",
      "groups": ["sre-tier3"]
    }
  },
  "resource": {
    "type": "target",
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "properties": {
      "protocol": "remote_browser"
    }
  },
  "options": {
    "evaluations_semantic": "execute_all"
  },
  "evaluations": [
    { "action": { "name": "connect" } },
    { "action": { "name": "copy" } },
    { "action": { "name": "paste" } },
    { "action": { "name": "upload" } },
    { "action": { "name": "download" } },
    { "action": { "name": "allow_private_egress" } }
  ]
}
```
Response validation rules:
1. HTTP status MUST be `200 OK` with `Content-Type: application/json` and body `<= 64 KiB`.
2. `evaluations.len()` MUST equal **6** (`BatchCountMismatch { expected: 6, actual }` otherwise -> fail-closed).
3. Each entry's `decision` MUST be a JSON `bool`.
4. If `evaluations[0].decision == false` (`connect` denied): return `Allowed == false` immediately (discarding `evaluations[1..6]`, even if a misconfigured PDP rule returned `true` on `copy` without `connect`!).
5. If `evaluations[0].decision == true`: return `Allowed { obligations: ResolvedRbiObligations { copy: d[1], paste: d[2], upload: d[3], download: d[4], allow_private_egress: d[5] } }`.

*(OpenFGA 1.8+ / 1.23 compatibility note: OpenFGA's `/stores/{store_id}/access/v1/evaluations` natively accepts top-level `subject` + `resource` + `options.evaluations_semantic = "execute_all"` with per-item `action` and returns `evaluations: [{ "decision": bool }, ...]` in request order. Lot `1.1-C` verifies this against the live OpenFGA container in `tests/test_rbi_authzen_live.py`.)*

#### C. `source: evaluation_context` — Single-Evaluation Response `context` (`POST /access/v1/evaluation`)
```json
{
  "decision": true,
  "context": {
    "rbi_obligations": {
      "copy": false,
      "paste": true,
      "upload": true,
      "download": false,
      "allow_private_egress": false
    }
  }
}
```
Response validation rules when `decision == true`:
1. If `context` is absent (`None`) or `context.get(context_key)` is absent (`None`): resolves to `ResolvedRbiObligations::default()` (all 5 capabilities `false` — strict default-deny).
2. If `context.get(context_key)` is present: MUST deserialize cleanly into `ResolvedRbiObligations` (`deny_unknown_fields`, strict `bool` values, JSON object only; `null` or array/primitive at `context[context_key]` is rejected with `AuthzenClientError::InvalidObligations`!).
3. When `decision == false`: session is denied regardless of `context` contents.

---

## 3. Core Authorization Boundary, Revalidation & Runtime Policy Composition

### 3.1 Compile-Time Sealed Propagation (`warpgate-core`)

`TargetAuthorization<O>` (`warpgate-core/src/config_providers/mod.rs:195`) gains one private field:
```rust
pub struct TargetAuthorization<O = TargetOptions> {
    user_info: AuthStateUserInfo,
    target: SpecificTarget<O>,
    protocol: Protocol,
    ticket_id: Option<Uuid>,
    rbi_obligations: Option<ResolvedRbiObligations>,
}
```
- `TargetAuthorization::new` / `with_rbi_obligations` remain `pub(crate)` inside `warpgate-core` (and preserved across `.narrow::<TargetRemoteBrowserOptions>()`, `PendingExternalAuthorization::authorize_with_proof`, `ApprovedTarget`, and `AdmittedTarget::rbi_obligations(&self) -> Option<ResolvedRbiObligations>`).
- Non-`RemoteBrowser` protocols (`Http`, `Ssh`, `MySql`, `Postgres`, `Kubernetes`, `Vnc`, `Rdp`) ALWAYS call single `client.evaluate(&request)` (`connect` only) and set `rbi_obligations = None` with zero extra latency.
- `TargetAuthorizer::list_authorized_target_ids` (`GET /@warpgate/api/targets`) continues to evaluate ONLY `connect` (`vocabulary.action()`) so target discovery stays fast and unchanged.

### 3.2 Post-Approval Revalidation Invariant (`MEA-38` Preservation)

When a `RemoteBrowser` target has `require_approval: true` and waits for administrator approval (`waited_for_approval == true`):
1. At initial request time `t0`, `TargetAuthorizer::authorize_target_outcome` evaluates `(connect == true, O_t0)` and seals `O_t0` into `TargetAuthorization`.
2. At post-approval time `t1` (inside `admit_target_session_with_revalidation`, BEFORE registering `TargetSession` or launching `warpgate-rbi-broker`), `TargetAuthorizer::revalidate_target_authorization` receives `expected_rbi_obligations: Option<ResolvedRbiObligations>` (`O_t0`) alongside `snapshot_target`:
   - Re-verifies user exists & unlocked, `current_target == snapshot_target`, and OIDC identity is unexpired before AND after the PDP RTT.
   - Re-evaluates the PDP yielding `(connect_t1, O_t1)`.
   - Requires **`connect_t1 == true && O_t1 == O_t0`**.
   - If `connect_t1 == false`, if the PDP errors, OR if `O_t1 != O_t0` (any capability was revoked OR escalated while waiting for admin approval), revalidation returns `Ok(false)` fail-closed, invalidates any remembered approval, discards the provisional `UserSession`, and spawns **zero** microVM.
   - When `waited_for_approval == false` (no approval wait or valid grace-period hit without wait), zero duplicate PDP call is issued (`authzen-core-refactoring` invariant preserved).

### 3.3 Policy Composition Matrix (`TargetRemoteBrowserOptions` vs `ResolvedRbiObligations`)

`warpgate-rbi::policy::resolve_effective_rbi_options(target_options: &TargetRemoteBrowserOptions, obligations: Option<ResolvedRbiObligations>) -> TargetRemoteBrowserOptions`:

| Policy Attribute | `mode: local` (`obligations == None`) | `mode: external` without `rbi_obligations` (`obligations == None`) | `mode: external` with `rbi_obligations` (`obligations == Some(o)`) |
|---|---|---|---|
| `transfer_policy.clipboard` | `target.transfer_policy.clipboard` | `target.transfer_policy.clipboard` | Derived from `(o.copy, o.paste)`: `(F,F)->Disabled`, `(T,F)->CopyOnly`, `(F,T)->PasteOnly`, `(T,T)->Bidirectional` |
| `transfer_policy.upload` | `target.transfer_policy.upload` | `target.transfer_policy.upload` | **`o.upload`** (default-deny `false`) |
| `transfer_policy.download` | `target.transfer_policy.download` | `target.transfer_policy.download` | **`o.download`** (default-deny `false`) |
| `allow_private_egress` | `target.allow_private_egress` | `target.allow_private_egress` | **`o.allow_private_egress`** (default-deny `false`) |
| `allowed_origins` & `tls` | `target.{allowed_origins, tls}` | `target.{allowed_origins, tls}` | **Non-bypassable target boundary**: `target.{allowed_origins, tls}` |
| `FORBIDDEN_NETS` & `host_management_ips` | Always blocked | Always blocked | **Non-bypassable host boundary**: loopback, link-local/metadata (`169.254.0.0/16`), ECH (`0xfe0d`), SNI mismatch, and `host_management_ips` ALWAYS blocked even when `o.allow_private_egress == true` |
| `file_transfer.{allowed_mime_types, max_file_size_bytes, max_session_total_bytes, max_files_per_session, icap_profile}` | Enforced by `SessionFileSas` | Enforced by `SessionFileSas` | **Non-bypassable SAS ceiling**: enforced by `SessionFileSas` (if `allowed_mime_types` is empty `[]`, `SessionFileSas` STILL rejects every file fail-closed with `EmptyAllowlist` even if `o.upload == true`!) |
| `transfer_policy.print`, `session_limits`, `egress_auth` | `target.*` | `target.*` | **Non-bypassable target config**: `target.*` |

---

## 4. Upstream Security-by-Design Specification (for `paperclip-sec` Gate)

### 4.1 Attack Surface & Trust Boundaries
- **Untrusted / External Inputs**:
  1. Browser client HTTP/WebSocket traffic (`POST /@warpgate/api/web-rbi/sessions`, `/transfers/upload`, `/transfers/:id`, `RbiClientMessage::ClipboardPaste`, `Key` shortcuts `Ctrl+C`/`Ctrl+X`/`Ctrl+V`).
  2. External AuthZEN PDP HTTP responses (`POST /access/v1/evaluation` and `POST /access/v1/evaluations`) — treated as an authenticated external policy boundary subject to transport failures, schema drift, misconfiguration, or operator typos (bounded to `64 KiB`, `5s` timeout, zero redirects, TLS verified unless explicit lab `allow_insecure_http: true`).
  3. Isolated guest Chromium renderer (UID 1000, seccomp-BPF denying `AF_VSOCK`).
- **Privilege Boundaries**:
  - Only `warpgate-core::authorization::TargetAuthorizer` can mint `TargetAuthorization` carrying `ResolvedRbiObligations`.
  - `warpgate-rbi` applies `effective_options` uniformly before constructing `EgressPolicy`, `GuestSessionConfig`, `CdpDriver`, `RbiFileTransferHandle`, and `RbiServerMessage::TransferCapabilities`.
- **Data Classification**:
  - PDP `bearer_token` and `headers` remain wrapped in `Secret<String>` / sensitive `HeaderValue` (`[REDACTED]` in `Debug` and logs).
  - Obligation booleans (`copy`, `paste`, `upload`, `download`, `allow_private_egress`) contain zero PII or secret material and are safe for structured audit logging.

### 4.2 Top 7 Concrete Abuse Cases (Pragmatic STRIDE)

| ID | STRIDE Category | Concrete Abuse Scenario | Fail-Closed Mitigation |
|---|---|---|---|
| **AB-1** | **Elevation of Privilege / Tampering** | PDP policy bug returns `{ "decision": false, "context": { "rbi_obligations": { "upload": true } } }` or in batch `[connect=false, upload=true]`. | `connect` (`decision` / `evaluations[0].decision`) is the strict outer gate: when `false`, `TargetAuthorizer` denies admission (`403`) and discards all obligation fields before touching `warpgate-rbi`. |
| **AB-2** | **Elevation of Privilege (Schema Drift / Truthy Coercion)** | OPA Rego rule emits `"upload": "false"` (string), `"copy": null`, or a misspelled/unimplemented mandatory obligation `"must_watermark": true` inside `context.rbi_obligations`. | `ResolvedRbiObligations` uses strict `bool` fields with `#[serde(default, deny_unknown_fields)]`; any non-boolean type, `null` at object root, or unknown obligation key fails closed (`InvalidObligations` -> HTTP `403` + `TargetAuthorizationOperationalFailure1`). |
| **AB-3** | **Elevation of Privilege (Silent Fallback on PDP Failure)** | `evaluations_endpoint` returns HTTP `400` (e.g. undefined OpenFGA relation), `500`, timeout, or 5 batch items instead of 6 on a target whose static DB config had `upload: true`. | Zero fallback to static `TargetRemoteBrowserOptions` when `rbi_obligations` is configured: any PDP operational or count/schema error denies the entire RBI session admission fail-closed. |
| **AB-4** | **Race Condition / TOCTOU (`MEA-38`)** | User requests session while holding `upload: true` (`O_t0`); while request awaits admin approval, security revokes `upload` in PDP (`O_t1.upload == false`) — or attacker gains `allow_private_egress: true` after admin inspects request. | `revalidate_target_authorization` re-evaluates PDP on `waited_for_approval == true` and requires `connect_t1 == true && O_t1 == O_t0`; any obligation drift fails closed (`Ok(false)`) before microVM spawn. |
| **AB-5** | **Spoofing / Expired Identity Mid-RTT** | User's OIDC ID-token `exp` expires or HTTP session logs out during the AuthZEN batch HTTP round-trip. | Pre-RTT and post-RTT `extract_target_subject` equality check (`fresh == subject`) rejects expired (`401 ReauthRequired`) or mutated (`403`) identities before minting `TargetAuthorization`. |
| **AB-6** | **Bypass of File-Transfer SAS Guardrails** | PDP grants `upload: true` on a target whose administrator left `allowed_mime_types: []` or configured `icap_profile: "clamav"`. Attacker attempts to upload an ELF binary. | `resolve_effective_rbi_options` overrides ONLY the `upload`/`download` gate booleans; `SessionFileSas` still enforces `allowed_mime_types` (`EmptyAllowlist` fail-closed!), magic-byte MIME check, byte/file quotas, and fail-closed ICAP scanning. |
| **AB-7** | **SSRF via `allow_private_egress` Obligation** | PDP grants `allow_private_egress: true` to an internal engineer; compromised page/user attempts to reach `http://169.254.169.254/`, `https://127.0.0.1:8888/`, Warpgate's LAN NIC (`host_management_ips`), or a private IP not in `allowed_origins`. | `EgressProxy` still enforces `OriginAllowlist` (`allowed_origins`), TLS SNI / ECH checks, `FORBIDDEN_NETS` (loopback, link-local/metadata, multicast, unspecified), and `host_management_ips` unconditionally. |

### 4.3 Fail-Closed Invariants & Sharp-Edges Elimination
- **`I-OBL-01` (YAML-Only, Zero Env Vars)**: Configured exclusively via `authorization.authzen.rbi_obligations` in `warpgate.yaml`; zero environment variables or runtime hot-reload globals (`watch_config` already warns on `authorization` changes).
- **`I-OBL-02` (Default-Deny Capabilities)**: When `rbi_obligations` is active, all 5 capabilities (`copy`, `paste`, `upload`, `download`, `allow_private_egress`) start at `false` and become `true` ONLY upon an explicit boolean `true` decision from the PDP.
- **`I-OBL-03` (Fail-Closed on Unknown/Malformed Obligations)**: Unknown keys inside `context[context_key]`, non-boolean values, batch length mismatches (`!= 6`), or HTTP/transport timeouts deny session admission (`403`) and never degrade to static target booleans.
- **`I-OBL-04` (Vocabulary Anti-Collision)**: Startup validation rejects duplicate action names or collision between `authorization.authzen.action` (`connect`) and any of the 5 RBI action names.
- **`I-OBL-05` (Compile-Time Unforgeability)**: `ResolvedRbiObligations` on `TargetAuthorization` can only be populated inside `warpgate-core::authorization`.
- **`I-OBL-06` (`MEA-38` Revalidation Stability)**: Post-approval revalidation enforces `O_t1 == O_t0` before `TargetSession` creation or broker spawn.
- **`I-OBL-07` (Non-Bypassable Technical Ceilings)**: PDP obligations never weaken `allowed_origins`, `FORBIDDEN_NETS`, `host_management_ips`, `allowed_mime_types`, `max_file_size_bytes`, `max_session_total_bytes`, `max_files_per_session`, `icap_profile`, or `tls`.
- **`I-OBL-08` (Secret-Free Structured Audit)**: `rbi_session_admitted` records `policy_source` (`"target_static"` | `"authzen_actions"` | `"authzen_context"`), `eff_copy`, `eff_paste`, `eff_upload`, `eff_download`, and `eff_allow_private_egress` without logging tokens, headers, or OIDC raw claims.

### 4.4 Mandatory Negative Tests (`paperclip-dev` Must Implement & Prove)
1. **NT-OBL-01**: `source: actions` without `evaluations_endpoint` in `warpgate.yaml` -> startup `load_config` / `warpgate check` fails closed.
2. **NT-OBL-02**: Duplicate RBI action name (e.g. `copy: "connect"` or `upload: "download"`) or empty/control-char `context_key` -> startup `load_config` fails closed.
3. **NT-OBL-03**: `source: actions` batch returns `evaluations` with `connect: false` and `upload: true, copy: true` -> admission denied (`403`), zero microVM spawned.
4. **NT-OBL-04**: `source: actions` batch returns 5 or 7 items instead of 6, or HTTP `400`/`500`/timeout -> admission denied (`403`) + `TargetAuthorizationOperationalFailure1`, even when static target config has `upload: true`.
5. **NT-OBL-05**: `source: evaluation_context` returns unknown key `{"copy": true, "watermark": true}` or non-boolean `{"upload": "true"}` or `{"rbi_obligations": null}` -> admission denied (`403`) + `TargetAuthorizationOperationalFailure1`.
6. **NT-OBL-06**: `source: evaluation_context` returns `{"decision": true}` (omitted `context`) on a target whose static DB config has `upload: true, download: true, clipboard: Bidirectional, allow_private_egress: true` -> session admitted with **all 5 capabilities forced to `false`** (`TransferCapabilities { upload: false, download: false }`, `ClipboardPaste` blocked, `POST /transfers/upload` returns `403`, private IP egress blocked).
7. **NT-OBL-07**: OIDC claims expire before or mid-RTT during `evaluate_rbi_actions_batch` -> `POST /@warpgate/api/web-rbi/sessions` returns `401 Unauthorized` (`ReauthRequired`), zero microVM spawned.
8. **NT-OBL-08**: Delayed admin approval (`require_approval: true`): PDP grants `upload: true` at `t0`, then flips to `upload: false` (or `allow_private_egress: true`) before admin approves at `t1` -> `revalidate_target_authorization` fails closed (`O_t1 != O_t0`), zero `TargetSession`, zero microVM.
9. **NT-OBL-09**: PDP grants `paste: false, copy: true` -> `RbiClientMessage::ClipboardPaste` and `Ctrl+V` / `Shift+Insert` are blocked (`TransferBlocked(Clipboard)` + `rbi_transfer_blocked`), while `GuestClipboardMode::CopyOnly` is configured.
10. **NT-OBL-10**: PDP grants `upload: false, download: true` -> `POST /@warpgate/api/web-rbi/sessions/:id/transfers/upload` returns `403 policy_disabled`, `TransferCapabilities` reports `{ upload: false, download: true }`, and guest `StageUpload` RPC is disabled.
11. **NT-OBL-11**: PDP grants `upload: true` on a target with `allowed_mime_types: []` -> upload of any file fails closed with `415 empty_allowlist` (`rbi_file_transfer_blocked`).
12. **NT-OBL-12**: PDP grants `allow_private_egress: true` -> egress to an allowlisted RFC 1918 origin succeeds, while egress to `127.0.0.1`, `169.254.169.254`, any `host_management_ips` address, or a non-allowlisted RFC 1918 origin is blocked (`rbi_egress_blocked`).

### 4.5 Explicit Checkpoints to Submit to `paperclip-sec` Before Dev
1. Confirm agreement with **`I-OBL-03`** (`#[serde(deny_unknown_fields)]` fail-closed rejection on unknown keys in `context[context_key]`, treating unrecognized obligations as unfulfillable PEP obligations).
2. Confirm agreement with **`I-OBL-06`** (exact snapshot equality `O_t1 == O_t0` on `waited_for_approval == true`, rejecting both revocation and unapproved escalation across the admin-approval window).
3. Confirm agreement with the **Policy Composition Matrix (§3.3)**: PDP replaces the 5 static capability booleans (`copy`, `paste`, `upload`, `download`, `allow_private_egress`) with default-deny `false` when `rbi_obligations` is configured, while all target technical guardrails (`allowed_origins`, `FORBIDDEN_NETS`, `host_management_ips`, `allowed_mime_types`, quotas, `icap_profile`, `tls`) remain non-bypassable intersections.

---

## 5. Calibrated Dev Lot Breakdown (`< 45 min / < 60 turns` per run)

| Order | Lot ID | Owner | Scope & Target Files | Est. Budget | Verification Gate |
|---|---|---|---|---|---|
| **0** | **Gate `1.1-SEC`** | `paperclip-sec` | Upstream security review of `rbi-authzen-fine-grained-obligations` (`§4.1`–`§4.5`). | 1 review run | Binary `PASS` verdict on threat model & invariants `I-OBL-01..08`. |
| **1** | **Lot `1.1-A`** | `paperclip-dev` | **YAML Config & `AuthzenClient` Obligations/Batch Layer**: `warpgate-common/src/config/mod.rs`, `warpgate-common/src/authzen/{types.rs, client.rs, mod.rs, tests/*}`, `config-schema.json`. | **~35 min**<br>(< 45 turns) | `wg-build.sh test-core` (`warpgate-common` tests incl. `NT-OBL-01..05`), `just config-schema && git diff --exit-code config-schema.json`, `cargo cranky -p warpgate-common`. |
| **2** | **Lot `1.1-B`** | `paperclip-dev` | **Core `TargetAuthorizer` Sealing & `MEA-38` Revalidation**: `warpgate-core/src/config_providers/mod.rs`, `warpgate-core/src/authorization/{mod.rs, audit.rs, tests.rs}`, `AdmittedTarget` accessor. | **~35 min**<br>(< 45 turns) | `wg-build.sh test-core` (`warpgate-core` tests incl. `NT-OBL-06..08`, OIDC mid-RTT expiry `401`, delayed approval `O_t1 != O_t0`), `cargo cranky -p warpgate-core`. |
| **3** | **Lot `1.1-C`** | `paperclip-dev` | **RBI Runtime Enforcement, Admin Info/UI & Live OpenFGA E2E**: `warpgate-rbi/src/{policy.rs, manager.rs, audit.rs}`, `warpgate-protocol-http/src/api/info.rs`, `warpgate-web/src/admin/config/targets/remote_browser/Options.svelte`, OpenAPI schemas, `tests/test_rbi_authzen_live.py`, MVP `openfga/model.json` & `init-openfga.py`. | **~40 min**<br>(< 50 turns) | `wg-build.sh test-rbi`, `test-http` (`NT-OBL-09..12`), `biome ci`, OpenAPI diff check, live OpenFGA pytest `tests/test_rbi_authzen_live.py` + MVP `smoke-test.py` (`PASS`). |
| **4** | **Gate `1.1-QA/SEC`** | `paperclip-qa` / `paperclip-sec` | Independent downstream code & live E2E verification (`0` OpenSpec leakage, all 12 negative tests green). | 1 gate run | Binary `PASS` before merge/promotion. |
