# ADR: `authorization.mode: external` (`external-only`) in Warpgate

Status: **Implemented** (`authorization.mode: external` with type-state `TargetAuthorizationDecision` guard in `warpgate-core`).

## Context

In the current AuthZEN implementation (`PR 0–PR 4`), `authorization.mode` supports:
- `local` (default): existing Warpgate RBAC only.
- `hybrid`: **both** local Warpgate RBAC (`ConfigProvider::authorized_target_ids` / `authorize_for_target`) **and** AuthZEN PDP evaluation must allow.

In `hybrid` mode, administrators must still assign local Warpgate roles to users (or grant a broad catch-all role) before AuthZEN can admit a target. Some deployments want the external PDP to be the **single source of truth** for target access (`external` mode), while keeping Warpgate's bastion administration (`admin_roles`), authentication, target definitions, and recordings local.

## Proposed Boundary for `external` Mode

1. **Bastion administration stays local**: `admin_roles`, admin API, config/GitOps sync, and user/target lifecycle are never delegated to AuthZEN.
2. **Authentication stays local**: Warpgate still authenticates the user (OIDC/Pocket ID, certificates, etc.) and resolves a `User` (`UserId`) with verified OIDC claims (`issuer`, `sub`, `groups`).
3. **Target authorization (`authorize_for_target` / `authorized_target_ids`)**:
   - In `local` and `hybrid`: `ConfigProvider` checks local `user_roles` ↔ `target_roles` first.
   - In `external`: local `target_roles` are bypassed for target access; instead:
     - **Target list (`GET /api/targets`, SSH menu)**: `Resource Search` returns the authorized target IDs from the PDP, intersected with Warpgate's existing target inventory (`ConfigProvider::list_targets()`). Unknown/deleted IDs are ignored; any PDP error fails closed.
     - **Target opening (HTTP, SSH, Postgres, K8s, RDP, VNC)**: target existence, protocol narrowing, and approval gates still run, then `AuthzenClient::evaluate` is the sole authorization decision (fail-closed on error, missing claims, or deny).
4. **Tickets & non-OIDC paths**: remain denied in `external` mode (fail-closed) unless a future design defines how tickets carry external authorization proofs.

## Implementation Surface (if approved on `#3022`)

- `warpgate-common/src/config/mod.rs`: `AuthorizationMode::External` (implemented in POC + PR 2).
- `warpgate-core/src/config_providers/mod.rs` + `warpgate-core/src/services.rs`: bypass local `target_roles` in `authorize_for_target` and skip `close_sessions_without_role_access` when `mode == External` (while keeping `admin_roles` strictly local).
- `warpgate-protocol-http/src/api/targets_list.rs` & `warpgate-protocol-ssh`: start from `list_targets()` instead of `authorized_target_ids(user_id)` when `mode == External`, then intersect with AuthZEN Resource Search / Batch Evaluations.
- **Admin UI read-only indicator (`warpgate-admin` + `warpgate-web`, follow-up)**: expose read-only `authorization_mode: "local" | "hybrid" | "external"` on the admin info endpoint (additive, non-breaking OpenAPI change, no write/mutation endpoint) so the Admin UI clearly displays a banner when `mode == external` (and hides or marks local target-role access controls as inactive, avoiding operator confusion).

## Open Questions for Maintainers (`#3022`)

1. Should `external` mode be a global setting (`authorization.mode: external`), or per-target / per-protocol?
2. Should `authorize_for_target` keep enforcing local roles and introduce an explicit `ExternalTargetAuthorization` type (type-state safety so callers cannot accidentally skip AuthZEN)? (Recommended: yes, type-state enforcement prevents accidental bypasses.)
