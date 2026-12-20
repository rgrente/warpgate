# Passive Upstream Tracking: AuthZEN (`warp-tech/warpgate#3022` & Frozen Draft PR `#3090`)

Isolated passive tracking note extracted during `MEA-95` (Arbitrage A2) when archiving the superseded fork POC change (`openspec/changes/archive/2026-12-19-authzen-target-authorization/`), refreshed during the `2026-12-20` read-only upstream audit (`MEA-141` / `MEA-142`).

## Governance & Strict Boundaries

1. **Read-only on `upstream` (`warp-tech/warpgate`)**: NEVER post comments, open PRs, push branches, or mutate Draft PR `#3090` (`origin/feat/authzen-native-admission` @ `bbe91c9b`) without explicit human confirmation from Romain.
2. **Zero OpenSpec artifacts in code branches**: No `openspec/`, `.openspec*`, or `.gitignore` changes may ever enter any code branch or upstream contribution.
3. **Human-authored maintainer communication only**: Upstream enforces `.github/workflows/ai-comment-check.yml` (`claude-haiku-5.5`) and closes PRs with LLM-written maintainer replies without exception; any upstream comment or PR description MUST be authored directly by Romain.

## Upstream Status Snapshot (Verified `2026-12-20`)

- **Upstream `main`**: [`warp-tech/warpgate`](https://github.com/warp-tech/warpgate) @ `4d0ccb5e` (`2026-12-16`, post-tag `v0.32.0` @ `6e918843`). `rgrente/warpgate:main` (`origin/main`) is 100% aligned (`0` ahead / `0` behind).
- **Upstream Issue**: [`warp-tech/warpgate#3022`](https://github.com/warp-tech/warpgate/issues/3022) (*Explore external target authorization using AuthZEN*) — `OPEN`, no maintainer comment or upstream AuthZEN branch detected as of `2026-12-20`.
- **Frozen Reference Draft PR**: [`warp-tech/warpgate#3090`](https://github.com/warp-tech/warpgate/pull/3090) (`rgrente:feat/authzen-native-admission` @ `bbe91c9b`, base `325e395d`) — `OPEN` / `Draft` / `CONFLICTING`, intentionally left frozen so upstream CI and review notifications are not re-triggered prematurely.
- **Last Upstream Exchange (`2026-12-14` / `2026-12-15`)**:
  - Maintainer (`Eugeny`, `#issuecomment-7715536173`, `2026-12-14`) expressed interest in AuthZEN, noted objections to environment-variable configuration, scattered per-protocol checks, and diff size, and indicated he intended to review/work on the direction himself.
  - Romain (`#issuecomment-7726563172`, `2026-12-15`) replied with three scoping questions (IdP claim freshness/refresh, value of binary `local`/`external` vs multi-mode composition, OIDC-only vs local identities) and documented optional IdP claim forwarding. **Zero new maintainer comments or reviews have been posted since `2026-12-15`.**

## Clean Fork Foundation (`v0.32.0+` Trajectoire C)

On `rgrente/warpgate`, all architectural feedback from `#issuecomment-7715536173` and internal security audits has already been addressed in the canonical specification [`openspec/specs/authzen-core-refactoring/spec.md`](openspec/specs/authzen-core-refactoring/spec.md) and delivered on:
- **Standalone AuthZEN `v0.32.0+` branch**: `origin/feat/authzen-v032-rebased` @ `7beba0a8` (based on `origin/main` `4d0ccb5e`; `0` `Cranky.toml` violations, `biome ci` green, Windows loopback test fix included).
- **Unified stack `v0.32.0+` branch**: `origin/integration/v032` @ `ff339af4` → `f766ce75` (Lot A `MEA-143`: AuthZEN + RBI Vague 3 + Vague 2 PAM `2.1`–`2.3` + `TargetAuthorizationOutcome::ExpiredIdentity` `403→401` on web-client OIDC expiry `MEA-127`/`MEA-137` + `MEA-139`).

Key clean invariants available for any future upstream contribution:
- **YAML-only configuration**: `WarpgateConfigStore.authorization` in `warpgate.yaml` (`mode: local | external`), fail-fast startup validation, provider-agnostic `authorization.authzen.headers` and `forward_claims`, immutable `Arc<TargetAuthorizer>` on `Services` owning its dedicated `AuthzenClient` connection pool constructed via `warpgate_tls::http_client_builder` (zero environment variables, zero process-global singletons).
- **Centralized core boundary**: `warpgate-core::authorization::TargetAuthorizer` enforces admission, web-client `ExpiredIdentity` (`401`) vs `Denied` (`403`) separation, post-approval revalidation (`Revalidate-Before-Register`), Resource Search / Batch Evaluations discovery, strict fail-closed ticket/token guards in `mode: external`, and unified `TargetAuthorizationDecision1` / `TargetAuthorizationOperationalFailure1` audit events across all protocols.
- **Modular client & multi-OS CI**: `warpgate-common/src/authzen/{mod,types,client,tests}` with deterministic Linux/Windows unit tests and YAML-only `pytest` E2E suites.

## Lot F Prerequisites Before Any Future Upstream PR Slicing (Gated on Maintainer Reply & Human Go)

As audited in `MEA-141` and `MEA-142`, **only if** `Eugeny` invites an upstream contribution on `#3022` / `#3090` and Romain explicitly authorizes action:
1. **Renumber DB migrations sequentially without gaps**: On `feat/authzen-v032-rebased`, migrations currently jump from `m00112_ssh_timeouts` to `m00114_approval_oidc_claims` and `m00115_approval_target_id` (`m00113` was reserved for RBI on `integration/v032`). Standalone upstream PR branches MUST renumber sequentially right after the latest `upstream/main` migration.
2. **Decompose into 3–4 linear, atomic PRs (< 1,500–2,000 LOC each, `0` merge commits)**: Never submit the cumulative `+13,606 / -660` branch as a single PR (*"combination PRs will be closed"*). Slice fresh linear commits onto latest `upstream/main` (`1. OIDC claims snapshot` → `2. AuthZEN client + core TargetAuthorizer` → `3. HTTP & web-clients` → `4. SSH, DB, K8s & Desktop`).
3. **Strip all internal metadata & dev-only scripts**: Remove all `MEA-*` / `Slice *` comments, `Co-Authored-By: Paperclip` commit trailers, and standalone dev helper scripts (`tests/run_live_authzen_http.py`, stale `tests/test_ssh_authzen_vnc_isolation.py`), and verify `just clippy` (`cargo cranky`), `rustfmt`, `fmt-toml`, `biome ci`, `config-schema`, `oasdiff`, Windows build, `pytest`, and zero OpenSpec files before presenting branches to Romain.
