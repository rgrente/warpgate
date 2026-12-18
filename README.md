# Warpgate OpenSpec Hub (`docs/openspec`)

Canonical, Git-versioned OpenSpec repository unifying all Warpgate fork streams on `rgrente/warpgate` (without polluting upstream PR branches on `warp-tech/warpgate`).

- **Local worktree**: `/srv/data/projects/warpgate-openspec`
- **Git branch**: `docs/openspec` on `origin` (`https://github.com/rgrente/warpgate.git`)
- **Validation command**: `npx -y @fission-ai/openspec validate --all --strict`

## Stream-to-Branch-to-Spec Mapping

| Stream | Capability (`openspec/specs/`) | Active Change (`openspec/changes/`) | Archived Changes (`openspec/changes/archive/`) | Code Branches (`rgrente/warpgate` / repos) |
|---|---|---|---|---|
| **AuthZEN** | *(pending PR #3090 / upstream alignment)* | `authzen-target-authorization` | — | Lignée A: `feat/oidc-claims-snapshot` → `feat/authzen-client-and-config` → `feat/authzen-http-admission` → `feat/authzen-native-admission` (Draft PR #3090)<br>Lignée B: `poc/authzen` |
| **RBI (Remote Browser Isolation)** | `rbi-wrbi-v2`, `remote-rbi-broker` | `remote-browser-access` | `rbi-wrbi-v2`, `remote-rbi-broker` | Lignée A: `feat/remote-browser-access` → `feat/rbi-wrbi-v2` → `feat/rbi-remote-broker`<br>Lignée B: `feat/rbi-authzen`, `feat/rbi-live-deploy`, `fix/rbi-ech-compat` |
| **Stack & Kubernetes Integration** | *(feasibility & hardening active)* | `stack-kubernetes-integration` | — | Lignée B: `integration/stack` (and future convergence branch on `upstream/main`) |
| **External Portal** | `portal-ui` | — | `external-orange-portal`, `portal-web-clients` | `rgrente/warpgate-portal` (private) / `/srv/data/projects/warpgate-portal` (`master` + `feat/portal-web-clients`) |
| **Gateway Orange Theme *(Archived)*** | *(superseded by `warpgate-portal`)* | — | — | Archived at tag `archive/gateway-orange-theme` (`5e248222`, branch `feat/gateway-orange-theme` on `rgrente/warpgate`; local worktree removed) |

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
