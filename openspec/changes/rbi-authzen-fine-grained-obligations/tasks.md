# Implementation Tasks: Fine-Grained Fail-Closed RBI Actions & Obligations via AuthZEN (`1.1`)

> **Governance & execution rules**:
> - Execution starts **only after**: (1) `MEA-140` upstream compliance wave completes on `integration/v032`, and (2) `paperclip-sec` issues a `PASS` upstream review on `design.md` §4 (`Gate 1.1-SEC`).
> - All tasks target `rgrente/warpgate` (`origin`) on `integration/v032` (plus `/srv/data/projects/warpgate-dev-preview/mvp` in Lot `1.1-C`).
> - **Mark a task `[x]` ONLY when executed with retained verification evidence** (commit SHA + test output), never when merely specified.
> - **Strict PR isolation**: **ZERO OpenSpec artifacts** (`openspec/`, `.openspec*`, `.gitignore` edits) may ever enter any code repository or commit.
> - **Zero writes to `upstream` (`warp-tech/warpgate`)** and **Draft PR `#3090` (`bbe91c9b`) strictly untouched**.
> - Each Dev lot (`1.1-A`, `1.1-B`, `1.1-C`) is calibrated for **1 focused `paperclip-dev` run (< 45 min / < 60 turns)**.

---

## Gate `1.1-SEC` — Upstream Security Review (`paperclip-sec` Pre-Dev Gate)

- [ ] **SEC-1.1** Submit `openspec/changes/rbi-authzen-fine-grained-obligations/design.md` (§3–§4: policy composition matrix, STRIDE abuse cases `AB-1..AB-7`, fail-closed invariants `I-OBL-01..08`, and mandatory negative tests `NT-OBL-01..12`) to `paperclip-sec` and record `PASS` (or fold any additional invariants into this OpenSpec) prior to starting Lot `1.1-A`.

---

## Lot `1.1-A` — YAML Configuration, Fail-Fast Validation & `AuthzenClient` Obligations Layer (`warpgate-common`)

*Target budget: 1 `paperclip-dev` run (~35 min / < 45 turns). Base: `origin/integration/v032` post-`MEA-140`.*

- [ ] **A1.1** Extend `AuthzenYamlConfig` in `warpgate-common/src/config/mod.rs` with `rbi_obligations: Option<AuthzenRbiObligationsConfig>` (`AuthzenRbiObligationsConfig::{Actions, EvaluationContext}` and `RbiObligationActionsConfig` with `#[serde(deny_unknown_fields)]`, `JsonSchema`, and zero environment variables) and regenerate root `config-schema.json` (`just config-schema`).
- [ ] **A1.2** Extend `AuthzenSettings` and `AuthorizationConfigError` in `warpgate-common/src/authzen/types.rs` to validate `rbi_obligations` fail-fast at startup:
  - Require `evaluations_endpoint` when `source: actions` is configured (`NT-OBL-01`).
  - Validate all 5 RBI action names and `context_key` (`1..=64` non-whitespace/non-control chars) and reject any duplicate action name or collision with `authorization.authzen.action` (`NT-OBL-02`).
- [ ] **A1.3** Implement `ResolvedRbiObligations` (`#[serde(default, deny_unknown_fields)]` over strict `bool` fields `copy`, `paste`, `upload`, `download`, `allow_private_egress`) and `AuthzenClient` RBI evaluation methods in `warpgate-common/src/authzen/client.rs`:
  - `source: actions`: 1-RTT `POST /access/v1/evaluations` single-resource 6-action batch (`[connect, copy, paste, upload, download, allow_private_egress]` with `options.evaluations_semantic = "execute_all"`), failing closed on `evaluations.len() != 6`, non-200 status, timeout, or oversized response, and discarding `[1..6]` whenever `connect == false` (`NT-OBL-03`, `NT-OBL-04`).
  - `source: evaluation_context`: `POST /access/v1/evaluation` parsing `context[context_key]` strictly into `ResolvedRbiObligations` (defaulting omitted `context` / `context_key` to all-`false`, rejecting unknown keys, `null`, or non-booleans with `AuthzenClientError::InvalidObligations`, `NT-OBL-05`).
- [ ] **A1.4** Add unit and negative tests (`NT-OBL-01`..`NT-OBL-05`) in `warpgate-common/src/authzen/tests/` and verify `wg-build.sh test-core` (`-p warpgate-common`), `cargo cranky -p warpgate-common --all-features`, and `git diff --exit-code config-schema.json`.

---

## Lot `1.1-B` — Sealed `TargetAuthorizer` Propagation & `MEA-38` Post-Approval Revalidation (`warpgate-core`)

*Target budget: 1 `paperclip-dev` run (~35 min / < 45 turns). Base: `integration/v032` after Lot `1.1-A`.*

- [ ] **B1.1** Seal `rbi_obligations: Option<ResolvedRbiObligations>` on `TargetAuthorization<O>` (`pub(crate)` constructors only, preserved across `.narrow()`, `PendingExternalAuthorization`, `ApprovedTarget`, and `AdmittedTarget::rbi_obligations()`).
- [ ] **B1.2** Wire `TargetAuthorizer` (`warpgate-core/src/authorization/mod.rs`) to evaluate `AuthzenRbiObligationsConfig` exclusively for `Protocol::RemoteBrowser` when configured in `mode: external` (keeping single `evaluate` and `rbi_obligations = None` for all other protocols and when `rbi_obligations` is omitted), preserving pre-RTT and post-RTT OIDC freshness checks (`ExpiredIdentity` -> `401`, operational error -> `TargetAuthorizationOperationalFailure1` + `Denied` `403`).
- [ ] **B1.3** Enforce `MEA-38` obligation snapshot stability in `TargetAuthorizer::revalidate_target_authorization` (`waited_for_approval == true`): re-evaluate both `connect` and `ResolvedRbiObligations` (`O_t1`) and fail closed (`Ok(false)`) whenever `!connect_t1` or `O_t1 != O_t0`, with zero duplicate PDP calls when `waited_for_approval == false`.
- [ ] **B1.4** Add `warpgate-core` unit/integration tests covering `NT-OBL-06`, `NT-OBL-07`, and `NT-OBL-08` (default-deny override of permissive static DB target, mid-RTT OIDC expiry `401`, and delayed admin-approval obligation drift revocation/escalation denial) and verify `wg-build.sh test-core` + `cargo cranky -p warpgate-core --all-features`.

---

## Lot `1.1-C` — RBI Runtime Enforcement, Admin UI Banner & Live OpenFGA E2E (`warpgate-rbi`, `http`, `web`, `mvp`)

*Target budget: 1 `paperclip-dev` run (~40 min / < 50 turns). Base: `integration/v032` after Lot `1.1-B`.*

- [ ] **C1.1** Implement `resolve_effective_rbi_options(&TargetRemoteBrowserOptions, Option<ResolvedRbiObligations>)` in `warpgate-rbi/src/policy.rs` and apply it at the top of `drive_admitted_session` (`warpgate-rbi/src/manager.rs`) so `EgressPolicy`, `build_guest_session_config`, `CdpDriver`, `RbiFileTransferHandle`, and `RbiServerMessage::TransferCapabilities` all enforce the PDP-resolved capabilities while preserving non-bypassable target safety ceilings (`allowed_origins`, `FORBIDDEN_NETS`, `host_management_ips`, `allowed_mime_types`, quotas, `icap_profile`, `tls`, `print`).
- [ ] **C1.2** Extend `emit_session_admitted` in `warpgate-rbi/src/audit.rs` with secret-free `policy_source` and effective capability booleans (`eff_copy`, `eff_paste`, `eff_upload`, `eff_download`, `eff_allow_private_egress`).
- [ ] **C1.3** Expose `rbi_external_obligations_enabled: Option<bool>` (populated ONLY when `permission_set.is_some_and(AdminPermissionSet::is_admin)`, `None` otherwise) on `GET /@warpgate/api/info`, display an informational external-PDP notice in `warpgate-web/src/admin/config/targets/remote_browser/Options.svelte` when active, and regenerate OpenAPI schemas (`just openapi` / `biome ci`).
- [ ] **C1.4** Implement negative tests `NT-OBL-09`..`NT-OBL-12` in `warpgate-rbi` / `warpgate-protocol-http`, extend `tests/test_rbi_authzen_live.py` and `/srv/data/projects/warpgate-dev-preview/mvp` (`openfga/model.json` + `scripts/init-openfga.py`) to test per-user OpenFGA fine-grained RBI actions end-to-end, and verify `wg-build.sh test-rbi`, `test-http`, `cargo cranky --workspace --all-features`, `biome ci`, `tests/test_rbi_authzen_live.py`, and `mvp/scripts/smoke-test.py` (`0` OpenSpec artifacts in any code repo).
