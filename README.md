# Warpgate OpenSpec Hub (`docs/openspec`)

Canonical, Git-versioned OpenSpec repository unifying all Warpgate fork streams on `rgrente/warpgate` (without polluting code or upstream PR branches on `warp-tech/warpgate`).

- **Local worktree**: `/srv/data/projects/warpgate-openspec`
- **Git branch**: `docs/openspec` on `origin` (`https://github.com/rgrente/warpgate.git`)
- **Validation command**: `npx -y @fission-ai/openspec validate --all --strict`
- **Decoupled RBI & Stack Roadmap**: [`ROADMAP.md`](ROADMAP.md)
- **Passive Upstream AuthZEN Watch (`#3022` / frozen PR `#3090`)**: [`UPSTREAM_AUTHZEN_TRACKING.md`](UPSTREAM_AUTHZEN_TRACKING.md)

## Stream-to-Branch-to-Spec Mapping

| Stream | Capability (`openspec/specs/`) | Active Change (`openspec/changes/`) | Archived Changes (`openspec/changes/archive/`) | Code Branches (`rgrente/warpgate` / repos) |
|---|---|---|---|---|
| **AuthZEN** | `authzen-core-refactoring` | *(passive upstream watch in [`UPSTREAM_AUTHZEN_TRACKING.md`](UPSTREAM_AUTHZEN_TRACKING.md))* | `authzen-core-refactoring`, `authzen-target-authorization` *(superseded `v0.31.1` POC)* | **Trajectoire C (`v0.32.0+` fork)**: `feat/authzen-v032-rebased` (`7beba0a8`, YAML-only binary `local`\|`external` centralized `TargetAuthorizer`, modular `warpgate-common::authzen`, zero env vars/singletons, `MEA-67`/`MEA-69`) & `integration/v032` (`ff339af4` → `f766ce75` Lot A `MEA-143`, + `ExpiredIdentity` `403→401` `MEA-127`/`MEA-137`)<br>**Draft PR #3090 (frozen, untouched)**: `feat/oidc-claims-snapshot` → `feat/authzen-client-and-config` → `feat/authzen-http-admission` → `feat/authzen-native-admission` (`bbe91c9b`) |
| **RBI (Remote Browser Isolation)** | `remote-browser-access`, `rbi-wrbi-v2`, `remote-rbi-broker`, `rbi-egress-auth`, `rbi-session-recording`, `rbi-file-transfer-sas` | `rbi-yaml-config-and-portability` *(Lots C & E — 100% YAML RBI config + Windows/macOS portability, `MEA-144`; Vague 1 `1.1`/`1.2` & `MEA-124` queued in [`ROADMAP.md`](ROADMAP.md))* | `remote-browser-access`, `rbi-wrbi-v2`, `remote-rbi-broker`, `rbi-egress-auth`, `rbi-session-recording`, `rbi-file-transfer-sas` | **Convergence Trajectoire C (`v0.32.0+`)**: `integration/v032` (`ff339af4` → `f766ce75` Lot A `MEA-143`) — Vague 3 + Vague 2 PAM complete (`2.1` `b6e07328`, `2.2` `5c845509`, `2.3` `0637c94d`, `TransferCapabilities` `ff339af4` `MEA-127`, `creat(2)` + canceled download `f766ce75` `MEA-139`)<br>**Lignée A (`v0.32.0+` on `origin/main` `4d0ccb5e`)**: `feat/remote-browser-access` (`f536122a`, `m00113` + ECH `MEA-37`) → `feat/rbi-wrbi-v2` (`fa6b67ea`) → `feat/rbi-remote-broker` (`151c4abf`, + `3a.3` `MEA-40`) |
| **Stack & Kubernetes Integration** | *(feasibility & topology measurements active)* | `stack-kubernetes-integration` | — | **Convergence Trajectoire C (`v0.32.0+`)**: `integration/v032` (`ff339af4` → `f766ce75` Lot A `MEA-143`, migrations `m00112`..`m00116`, `TargetAuthorizer` + RBI Vague 3 & Vague 2 PAM `2.1`–`2.3` + ECH `MEA-37` + delayed approval `MEA-38` + same-origin L10 `MEA-39` + `3a.3` `MEA-40`)<br>*Legacy `v0.31.1`*: `integration/stack` (`04b0c6d7`, retained solely while `/warpgate-rbi-integration` mounts it) |
| **External Portal** | `portal-ui` | — | `external-orange-portal`, `portal-web-clients` | `rgrente/warpgate-portal` (private) / `/srv/data/projects/warpgate-portal` (`master` @ `db22aef` — web-clients consolidated on `master`, historical `openspec/` purged in `MEA-98` and merged dead branches cleaned in Lot A `MEA-143`) |
| **Gateway Orange Theme *(Archived)*** | *(superseded by `warpgate-portal`)* | — | — | Archived at tag `archive/gateway-orange-theme` (`5e248222`, branch `feat/gateway-orange-theme` on `rgrente/warpgate`; local worktree removed) |

## Active Local Worktrees

| Local Path | Branch | Role |
|---|---|---|
| `/srv/data/projects/warpgate-authzen-source` | `poc/authzen` (`75914f92`) | Main Git repository root & shared Rust/JDK/node caches (`warpgate-authzen-poc-warpgate-authzen-1`; legacy POC branch) |
| `/srv/data/projects/warpgate-authzen-source-worktrees/integration-v032` | `integration/v032` (`ff339af4` → `f766ce75` Lot A `MEA-143`) | Primary unified `v0.32.0+` Trajectoire C convergence worktree (AuthZEN refactored + RBI Vague 3 + Vague 2 PAM `2.1`–`2.3` + `MEA-127`/`MEA-139`, live MVP `/srv/data/projects/warpgate-dev-preview/mvp`) |
| `/srv/data/projects/warpgate-authzen-source-worktrees/authzen-v032-rebased` | `feat/authzen-v032-rebased` (`7beba0a8`) | Standalone `v0.32.0+` AuthZEN core refactoring worktree (aligned with `origin/main` `4d0ccb5e`) |
| `/srv/data/projects/warpgate-authzen-source-worktrees/integration-stack` | `integration/stack` (`04b0c6d7`) | Legacy `v0.31.1` worktree kept temporarily while bind-mounted by `/warpgate-rbi-integration` |
| `/srv/data/projects/warpgate-openspec` | `docs/openspec` | Canonical out-of-repo OpenSpec Hub |

> **Retired single-lot worktrees**: Single-lot feature and hotfix worktrees already converged into `integration/v032` (`rbi-egress-auth` `b6e07328`, `rbi-session-recording` `5c845509`, `rbi-file-transfer-sas` `0637c94d`, `fix-rbi-oidc-expiry-401-and-toolbar-hint` `ff339af4`, `fix-rbi-seccomp-creat-and-canceled-dl` `f766ce75`) are retired and cleaned up as part of Lot A (`MEA-143`).

## Workflow for Future Evolutions

1. **Create a new change** in `/srv/data/projects/warpgate-openspec/openspec/changes/<change-name>/` with `proposal.md`, `design.md`, `tasks.md`, and delta `specs/<capability>/spec.md`.
2. **Declare the target stream & Git lineage** in `proposal.md` (`integration/v032`, `feat/authzen-v032-rebased`, or `warpgate-portal`) and enforce strict zero-leakage isolation (never place `openspec/`, `.openspec*`, or `.gitignore` edits in application code branches).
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

> **Note**: Historical standalone OpenSpec copies in `/srv/data/projects/warpgate-authzen-poc/openspec` and `/srv/data/projects/warpgate-rbi-poc/openspec` are preserved read-only for traceability; all specification edits belong exclusively in `/srv/data/projects/warpgate-openspec`.
