# Warpgate OpenSpec Hub (`docs/openspec`)

Canonical, Git-versioned OpenSpec repository unifying all Warpgate fork streams on `rgrente/warpgate` (without polluting upstream PR branches on `warp-tech/warpgate`).

- **Local worktree**: `/srv/data/projects/warpgate-openspec`
- **Git branch**: `docs/openspec` on `origin` (`https://github.com/rgrente/warpgate.git`)
- **Validation command**: `npx -y @fission-ai/openspec validate --all --strict`

## Stream-to-Branch-to-Spec Mapping

| Stream | Capability (`openspec/specs/`) | Active Change (`openspec/changes/`) | Archived Changes (`openspec/changes/archive/`) | Code Branches (`rgrente/warpgate` / repos) |
|---|---|---|---|---|
| **AuthZEN** | *(pending PR #3090 / upstream alignment)* | `authzen-target-authorization`, `authzen-core-refactoring` | — | **Draft PR #3090 (frozen, untouched)**: `feat/oidc-claims-snapshot` → `feat/authzen-client-and-config` → `feat/authzen-http-admission` → `feat/authzen-native-admission` (`bbe91c9b`)<br>**Trajectoire C (`v0.32.0+` fork)**: `feat/authzen-v032-rebased` (`a82cf3b1`, migration `m00114_approval_oidc_claims`, audit commits `eb009f94`/`75914f92` ported; P0/P1/P2/P3 refactoring designed in `authzen-core-refactoring` / `MEA-60`) |
| **RBI (Remote Browser Isolation)** | `rbi-wrbi-v2`, `remote-rbi-broker` | `remote-browser-access` | `rbi-wrbi-v2`, `remote-rbi-broker` | **Lignée A (`v0.32.0+` on `origin/main` `4d0ccb5e`)**: `feat/remote-browser-access` (`f536122a`, migration `m00113_remote_browser_target_kind` + ECH MEA-37) → `feat/rbi-wrbi-v2` (`fa6b67ea`) → `feat/rbi-remote-broker` (`151c4abf`, + `3a.3` MEA-40) |
| **Stack & Kubernetes Integration** | *(feasibility & hardening active)* | `stack-kubernetes-integration` | — | **Convergence Trajectoire C (`v0.32.0+`)**: `integration/v032` (`32c01176`, migrations `m00112`..`m00115`, AuthZEN + RBI + ECH MEA-37 + delayed approval MEA-38 + same-origin L10 MEA-39 + `3a.3` MEA-40)<br>*Legacy `v0.31.1`*: `integration/stack` (`04b0c6d7`, retained solely while `/warpgate-rbi-integration` mounts it) |
| **External Portal** | `portal-ui` | — | `external-orange-portal`, `portal-web-clients` | `rgrente/warpgate-portal` (private) / `/srv/data/projects/warpgate-portal` (`master` @ `700b808` + `feat/portal-web-clients`) |
| **Gateway Orange Theme *(Archived)*** | *(superseded by `warpgate-portal`)* | — | — | Archived at tag `archive/gateway-orange-theme` (`5e248222`, branch `feat/gateway-orange-theme` on `rgrente/warpgate`; local worktree removed) |

## Active Local Worktrees (Post-MEA-42 Cleanup)

| Local Path | Branch | Role |
|---|---|---|
| `/srv/data/projects/warpgate-authzen-source` | `poc/authzen` | Main Git repository root & shared Rust/JDK/node caches (mounted by `warpgate-authzen-poc-warpgate-authzen-1`) |
| `/srv/data/projects/warpgate-authzen-source-worktrees/integration-v032` | `integration/v032` | Primary unified `v0.32.0+` Trajectoire C convergence worktree |
| `/srv/data/projects/warpgate-authzen-source-worktrees/integration-stack` | `integration/stack` | Legacy `v0.31.1` worktree kept temporarily because actively bind-mounted by `/warpgate-rbi-integration` |
| `/srv/data/projects/warpgate-openspec` | `docs/openspec` | Canonical OpenSpec Hub |

*(10 redundant linked worktrees — `authzen-sec-audit`, `authzen-v032-rebased`, `fix-delayed-admin-approval`, `fix-same-origin-hardening`, `rbi-authzen`, `rbi-ech-compat`, `rbi-live-deploy`, `rbi-remote-broker`, `rbi-wrbi-v2`, `remote-browser-access` — and 12.5 GiB of orphaned `warpgate-rust-builder/targets/*` were removed on 2026-12-18 after pushing all converged refs to `origin`.)*

## Workflow for Future Evolutions

1. **Create a new change** in `/srv/data/projects/warpgate-openspec/openspec/changes/<change-name>/` with `proposal.md`, `design.md`, `tasks.md`, and delta `specs/<capability>/spec.md`.
2. **Declare the target stream & Git lineage** in `proposal.md` (Lignée A `upstream/main`, Lignée B `integration/stack`, or `warpgate-portal`).
3. **Validate strictly** before committing:
   ```bash
   cd /srv/data/projects/warpgate-openspec
   npx -y @fission-ai/openspec validate --all --strict
   ```
4. **Archive completed changes** once all tasks are verified (`[x]`):
   ```bash
   cd /srv/data/projects/warpgate-openspec
   npx -y @fission-ai/openspec archive -y <change-name>
   npx -y @fission-ai/openspec validate --all --strict
   ```
5. **Commit and push** only to Romain's personal fork (`origin`):
   ```bash
   git -C /srv/data/projects/warpgate-openspec push origin docs/openspec
   ```

> **Note**: Historical standalone OpenSpec copies in `/srv/data/projects/warpgate-authzen-poc/openspec` and `/srv/data/projects/warpgate-rbi-poc/openspec` are preserved read-only for traceability; all new specification edits belong here.
