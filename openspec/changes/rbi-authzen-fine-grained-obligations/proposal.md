# Proposal: Fine-Grained Fail-Closed RBI Actions & Obligations via AuthZEN (`1.1`)

## Why

On `integration/v032`, centralized external authorization (`warpgate-core::authorization::TargetAuthorizer`, `authorization.mode: external`) gates **coarse target admission** (`connect`) and target discovery (`list_authorized_target_ids`) for `RemoteBrowser` targets via an external AuthZEN 1.0 Policy Decision Point (PDP), ignoring local `target_roles`.

However, once `connect` is granted, every admitted session on a `RemoteBrowser` target still inherits **static, per-target boolean capabilities** from `TargetRemoteBrowserOptions` (`warpgate-common/src/config/target.rs:580`):
- `transfer_policy.clipboard` (`disabled` | `copy_only` | `paste_only` | `bidirectional`),
- `transfer_policy.upload` (`bool`),
- `transfer_policy.download` (`bool`),
- `allow_private_egress` (`bool`).

In PAM and Zero-Trust deployments, two users accessing the **same** web application target (for example, an internal tier-3 SRE vs. an external contractor or auditor) require **different per-session data-transfer and private-egress rights** without duplicating targets (`app-prod-admin` vs. `app-prod-readonly`) in Warpgate. Static target flags force operators either to over-privilege all users on a target or to maintain brittle target clones.

This change specifies **Warpgate `1.1` (`rbi-authzen-fine-grained-obligations`)**: declarative, YAML-only (`warpgate.yaml`), compile-time fail-closed evaluation of the five fine-grained RBI session capabilities (`copy`, `paste`, `upload`, `download`, `allow_private_egress`) through the external AuthZEN 1.0 PDP instead of static per-target capability booleans, while keeping target-level technical safety ceilings (`allowed_origins`, `FORBIDDEN_NETS`, `host_management_ips`, `allowed_mime_types`, `max_file_size_bytes`, `max_session_total_bytes`, `max_files_per_session`, `icap_profile`, and `tls`) strictly non-bypassable.

## Target Stream & Git Lineage

- **Primary implementation stream**: `rgrente/warpgate` (`origin`) `v0.32.0+` Trajectoire C convergence lineage on **`integration/v032`** (scheduled after completion of the `MEA-140` upstream compliance wave Lots A–E and mandatory `paperclip-sec` upstream design review).
- **Local preview environment**: `/srv/data/projects/warpgate-dev-preview/mvp` (`openfga/model.json` and `scripts/init-openfga.py` extended in Lot `1.1-C` to exercise per-user fine-grained RBI relations over OpenFGA's native AuthZEN 1.0 `/access/v1/evaluations` endpoint).
- **Companion repositories**: `/srv/data/projects/warpgate-portal` (`master` @ `db22aef`) — zero API breaking changes.
- **Upstream & PR #3090 boundary (strictly read-only)**:
  - **Zero writes** to `warp-tech/warpgate` (`upstream`).
  - **Frozen Draft PR #3090** (`origin/feat/authzen-native-admission` @ `bbe91c9b`) and standalone `feat/authzen-v032-rebased` (`7beba0a8`) remain untouched (`RemoteBrowser` does not exist on standalone AuthZEN branches).
  - **Zero OpenSpec leakage**: all specification files live exclusively in `/srv/data/projects/warpgate-openspec` (`origin/docs/openspec`). Zero `openspec/`, `.openspec*`, or `.gitignore` edits may ever enter any code branch, commit, or PR.

## What Changes

- **Declarative YAML-Only AuthZEN RBI Obligations Configuration (`warpgate-common`)**:
  - Extend `AuthzenYamlConfig` (`warpgate-common/src/config/mod.rs` + `config-schema.json`) with an optional `rbi_obligations: Option<AuthzenRbiObligationsConfig>` block (zero environment variables, validated fail-fast at startup in `AuthzenSettings::try_from`):
    - **`source: actions` (AuthZEN 1.0 Multi-Action Batch Evaluation — native OpenFGA / ReBAC / ABAC compatibility)**: evaluates `connect` plus the 5 fine-grained RBI actions (`copy`, `paste`, `upload`, `download`, `allow_private_egress`, with customizable validated action names) in **one atomic HTTP round-trip** via `POST /access/v1/evaluations` (`evaluations_endpoint`, required at startup when `source: actions` is selected).
    - **`source: evaluation_context` (AuthZEN 1.0 Single-Evaluation Response `context` Obligations — native OPA / Rego / Policy-Engine compatibility)**: extracts a strictly typed boolean obligation map (`#[serde(deny_unknown_fields)]`) from `EvaluationResponse.context[context_key]` (default `context_key: "rbi_obligations"`) returned by `POST /access/v1/evaluation`, failing closed on unknown obligation keys, non-boolean values, or malformed structure.
- **Compile-Time Sealed `ResolvedRbiObligations` on `TargetAuthorization` & `MEA-38` Revalidation (`warpgate-core`)**:
  - Mint an immutable `Option<ResolvedRbiObligations>` inside `TargetAuthorizer` (`None` when `mode: local` or when `rbi_obligations` is omitted; `Some(ResolvedRbiObligations)` when `mode: external` has `rbi_obligations` active) and carry it through `TargetAuthorization` → `ApprovedTarget` → `AdmittedTarget` with `pub(crate)` constructors so obligations cannot be forged outside `warpgate-core`.
  - Enforce pre-RTT and post-RTT verified OIDC identity freshness checks identically to coarse `connect` evaluation (`ExpiredIdentity` → HTTP `401` on web-client session creation; `Denied` / operational error → HTTP `403`, zero microVM spawned).
  - Preserve `MEA-38` delayed admin-approval security (`revalidate_target_authorization`): when `waited_for_approval == true`, re-evaluate both `connect` and `ResolvedRbiObligations` (`O_t1`) and require exact obligation snapshot stability (`O_t1 == O_t0`) before registering a `TargetSession` or spawning a microVM, preventing both revoked-capability TOCTOU and unapproved privilege drift during the approval wait.
- **Fail-Closed Runtime Enforcement & Non-Bypassable Target Guardrails (`warpgate-rbi`, `warpgate-protocol-http`, `warpgate-web`)**:
  - When `AdmittedTarget::rbi_obligations()` is `Some(obligations)`, override the 5 session capability booleans (`clipboard` derived from `(copy, paste)`, `upload`, `download`, `allow_private_egress`) with the PDP-resolved booleans (**100% default-deny `false`** for any capability not explicitly granted by the PDP) instead of `TargetRemoteBrowserOptions`'s static booleans.
  - Keep all target-level technical safety boundaries **strictly non-bypassable** regardless of PDP grants:
    - `upload: true` / `download: true` still pass through `SessionFileSas` enforcing `allowed_mime_types` (failing closed with `EmptyAllowlist` if `allowed_mime_types` is empty!), `max_file_size_bytes`, `max_session_total_bytes`, `max_files_per_session`, magic-byte verification, and `icap_profile` fail-closed scanning.
    - `allow_private_egress: true` still passes through `EgressProxy` enforcing `allowed_origins`, TLS SNI consistency, ECH (`0xfe0d`) rejection, loopback/link-local/metadata IP blocks, and `host_management_ips` protection.
  - Record secret-free effective obligations and authorization source (`local_target` vs `authzen_actions` vs `authzen_context`) in `rbi_session_admitted` audit logs, and expose an admin-gated `rbi_external_obligations_enabled: Option<bool>` indicator in `GET /@warpgate/api/info` so the Admin UI (`Options.svelte`) informs administrators when the 5 capability toggles are governed by the external PDP.

## Capabilities

### New Capabilities

- `rbi-authzen-fine-grained-obligations`: Declarative YAML-only AuthZEN 1.0 fine-grained RBI capability and obligation evaluation (`copy`, `paste`, `upload`, `download`, `allow_private_egress`), compile-time sealed propagation through `TargetAuthorizer` and post-approval revalidation, and fail-closed enforcement across host egress, file-transfer SAS, CDP, and guest managed policies.

### Modified Capabilities

- Extends `authzen-core-refactoring`, `remote-browser-access`, and `rbi-file-transfer-sas` for `Protocol::RemoteBrowser` when `authorization.authzen.rbi_obligations` is configured, while preserving 100% existing behavior in `authorization.mode: local` and in `authorization.mode: external` deployments that omit `rbi_obligations`.

## Out of Scope

- **Zero code implementation in `MEA-160`**: this OpenSpec change covers architectural and security specification only. Code implementation by `paperclip-dev` is gated on completion of `MEA-140` and an upstream `paperclip-sec` security review (`PASS`).
- **Guest-to-client clipboard egress transport (`1.2.1` `rbi-clipboard-control`)**: this change resolves, seals, audits, and enforces the `copy` obligation across `GuestClipboardMode` (`CopyOnly` / `Bidirectional`), Chromium `DefaultClipboardSetting`, CDP `Browser.setPermission`, and `Ctrl+C`/`Ctrl+X` shortcut filtering; the dedicated guest-to-client clipboard data channel and payload bounds belong to atomic change `1.2.1` (`rbi-clipboard-control`), which consumes the sealed `copy` capability produced here.
- **Mid-session push revocation from external PDPs**: AuthZEN 1.0 is a pull request/response protocol without push webhooks; active RBI sessions continue to enforce immediate termination on local/SSO/back-channel logout (`MEA-39`), admin termination, live target mutation, `max_duration_seconds`, and `idle_timeout_seconds`.
- **Non-RBI protocols (`Http`, `Ssh`, `MySql`, `Postgres`, `Kubernetes`, `Vnc`, `Rdp`)**: continue to evaluate coarse `connect` admission with zero extra PDP payload or round-trip overhead.

## Impact

- `warpgate-common`: `src/config/mod.rs` (`AuthzenYamlConfig::rbi_obligations`, `AuthzenRbiObligationsConfig`, `RbiObligationActionsConfig`), `src/authzen/{types.rs, client.rs, mod.rs, tests/*}` (`ResolvedRbiObligations`, `AuthzenRbiEvaluationOutcome`, single-resource multi-action `/access/v1/evaluations` batch & strict `EvaluationResponse.context` obligation parser), regenerated root `config-schema.json`.
- `warpgate-core`: `src/config_providers/mod.rs` (`TargetAuthorization`, `ApprovedTarget` carrying `Option<ResolvedRbiObligations>`), `src/services.rs` / session admission (`AdmittedTarget::rbi_obligations()`), `src/authorization/{mod.rs, audit.rs, tests.rs}` (`TargetAuthorizer` RBI obligation evaluation + `MEA-38` `revalidate_target_authorization` snapshot equality).
- `warpgate-rbi`: `src/policy.rs` (`resolve_effective_rbi_options`), `src/manager.rs` (`drive_admitted_session` applying effective options across `EgressPolicy`, `GuestSessionConfig`, `CdpDriver`, `RbiFileTransferHandle`, and `TransferCapabilities`), `src/audit.rs` (`emit_session_admitted` structured capability summary), `tests/*`.
- `warpgate-protocol-http` & `warpgate-web`: `src/api/info.rs` (`rbi_external_obligations_enabled` gated on `AdminPermissionSet::is_admin`), `warpgate-web/src/admin/config/targets/remote_browser/Options.svelte` (external PDP notice banner), regenerated OpenAPI schemas, `tests/test_rbi_authzen_live.py`.
- `/srv/data/projects/warpgate-dev-preview/mvp`: `openfga/model.json`, `scripts/init-openfga.py`, `scripts/seed-mvp.py` / `scripts/smoke-test.py`.
