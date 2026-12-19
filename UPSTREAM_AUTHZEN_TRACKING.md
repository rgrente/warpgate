# Passive Upstream Tracking: AuthZEN (`warp-tech/warpgate#3022` & Frozen Draft PR `#3090`)

Isolated passive tracking note extracted during `MEA-95` (Arbitrage A2) when archiving the superseded fork POC change (`openspec/changes/archive/2026-12-19-authzen-target-authorization/`).

## Governance & Strict Boundaries

1. **Read-only on `upstream` (`warp-tech/warpgate`)**: NEVER post comments, open PRs, push branches, or mutate Draft PR `#3090` (`origin/feat/authzen-native-admission` @ `bbe91c9b`) without explicit human confirmation from Romain.
2. **Zero OpenSpec artifacts in code branches**: No `openspec/`, `.openspec*`, or `.gitignore` changes may ever enter any code branch or upstream contribution.

## Upstream Status Snapshot

- **Upstream Issue**: [`warp-tech/warpgate#3022`](https://github.com/warp-tech/warpgate/issues/3022) (*Explore external target authorization using AuthZEN*) — open.
- **Frozen Reference Draft PR**: [`warp-tech/warpgate#3090`](https://github.com/warp-tech/warpgate/pull/3090) (`rgrente:feat/authzen-native-admission` @ `bbe91c9b`) — intentionally left frozen in Draft state so upstream CI and review notifications are not re-triggered prematurely.
- **Last Upstream Exchange (2026-12-15)**:
  - Maintainer (`Eugeny`, `#issuecomment-7715536173`) expressed interest in AuthZEN, noted objections to environment-variable configuration, scattered per-protocol checks, and diff size, and indicated he intended to review/work on the direction himself.
  - Romain (`#issuecomment-7726563172`) replied with three scoping questions (IdP claim freshness/refresh, value of binary `local`/`external` vs multi-mode composition, OIDC-only vs local identities) and documented optional IdP claim forwarding. No maintainer reply has been posted since 2026-12-15.

## Clean Fork Foundation (`v0.32.0+` Trajectoire C)

On `rgrente/warpgate`, all architectural feedback from `#issuecomment-7715536173` and internal security audits has already been addressed in the canonical specification [`openspec/specs/authzen-core-refactoring/spec.md`](openspec/specs/authzen-core-refactoring/spec.md) and delivered on:
- **Standalone AuthZEN `v0.32.0+` branch**: `origin/feat/authzen-v032-rebased` @ `7beba0a8` (based on `origin/main` `4d0ccb5e`).
- **Unified stack `v0.32.0+` branch**: `origin/integration/v032` @ `b6e07328` (AuthZEN + RBI + `rbi-egress-auth`).

Key clean invariants available for any future upstream contribution:
- **YAML-only configuration**: `WarpgateConfigStore.authorization` in `warpgate.yaml` (`mode: local | external`), fail-fast startup validation, provider-agnostic `authorization.authzen.headers` and `forward_claims`, immutable `Arc<TargetAuthorizer>` on `Services` owning its dedicated `AuthzenClient` connection pool (zero environment variables, zero process-global singletons).
- **Centralized core boundary**: `warpgate-core::authorization::TargetAuthorizer` enforces admission, post-approval revalidation (`Revalidate-Before-Register`), Resource Search / Batch Evaluations discovery, strict fail-closed ticket/token guards in `mode: external`, and unified `TargetAuthorizationDecision1` / `TargetAuthorizationOperationalFailure1` audit events across all protocols.
- **Modular client & multi-OS CI**: `warpgate-common/src/authzen/{mod,types,client,tests}` with deterministic Linux/Windows unit tests and YAML-only `pytest` E2E suites.

## Passive Follow-Up Checklist (Gated on Maintainer Reply & Human Confirmation)

- **Monitor upstream feedback**: Check maintainer responses on `warp-tech/warpgate#3022` / `PR #3090` strictly in read-only mode (no automated pings or comments).
- **Slice clean upstream PRs if requested**: Only if maintainers confirm scope and Romain explicitly authorizes upstream action, decompose fresh, self-contained PRs from `origin/feat/authzen-v032-rebased` (`7beba0a8`+) rebased onto latest `upstream/main`, run full workspace checks (`cargo test`, `clippy`, `config-schema`, `warpgate-web`, `pytest`), and audit diffs for zero secrets, zero lab fixtures, and zero OpenSpec files.
