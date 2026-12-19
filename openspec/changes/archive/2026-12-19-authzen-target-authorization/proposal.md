# Proposal

> **Superseded on fork (2026-12-19, `MEA-95` / Arbitrage A2)**: This initial `v0.31.1` prototype change (`poc/authzen` / frozen Draft PR `#3090`, including three-mode `hybrid` composition, environment-variable configuration, global singletons, and per-protocol admission modules) is **superseded** on our `v0.32.0+` fork (`feat/authzen-v032-rebased` @ `7beba0a8`, `integration/v032` @ `b6e07328`) by canonical specification [`openspec/specs/authzen-core-refactoring/spec.md`](../../../specs/authzen-core-refactoring/spec.md) (archived from `2026-12-19-authzen-core-refactoring`). Passive read-only tracking of upstream issue `warp-tech/warpgate#3022` and frozen Draft PR `#3090` (`bbe91c9b`) is isolated in [`UPSTREAM_AUTHZEN_TRACKING.md`](../../../../UPSTREAM_AUTHZEN_TRACKING.md). Archived with `--skip-specs` for historical traceability.

## Why

Warpgate users may need centrally managed authorization for targets without coupling the bastion to a particular policy engine. Existing experimental work demonstrates a partial SSH flow but not general protocol coverage.

## What Changes

- Specify an optional AuthZEN-based target authorization contract for search and opening, with verified identity and configurable vocabulary.
- Define local, local AND external, and external target-authorization modes as design goals; keep bastion administration separate.
- Define fail-closed behavior, audit and coverage requirements across supported protocols and entrypoints.
- Treat OpenFGA only as a test PDP; no OpenFGA dependency is required by the generic contract.
- Roll out incrementally; preserve existing local behavior unless explicitly configured otherwise.

## Capabilities

### New Capabilities

- `target-authorization`: target visibility and admission using an explicit local or external authorization policy.

### Modified Capabilities

None in this standalone planning workspace; no claim is made about upstream specifications.

## Impact

Potential changes affect authorization core, verified OIDC claims, target listing and protocol entrypoints, configuration, audit and tests. UI/API design, migration and upstream acceptance remain open. No running instance changes as a result of this proposal.
