# Proposal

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
