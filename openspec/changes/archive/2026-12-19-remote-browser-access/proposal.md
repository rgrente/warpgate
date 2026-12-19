# Proposal

## Why

Some web applications are difficult to expose through a reverse proxy, while sensitive access also calls for isolation from the user's workstation. Explore both compatibility and isolation through a remote browser without replacing existing HTTP proxy behavior.

## What Changes

- Explore an opt-in remote browser access mode as a separate standalone capability (independent of AuthZEN in the initial spike and on standalone `feat/remote-browser-access`; in the integrated stack `integration/stack`, `RemoteBrowser` admission is coupled with AuthZEN while RBI's egress/origin filter remains an independent containment layer).
- First validate desktop integration, session isolation, network containment and usability in an isolated disposable spike.
- If the spike succeeds, design an authorized, auditable session lifecycle with a per-session ephemeral browser and explicit destination and data-transfer policies.
- Preserve the existing proxy and default behavior. This proposal is experimental, not a production security claim.

## Capabilities

### New Capabilities

- `remote-browser-access`: authorized interactive access to web targets through isolated remote browser sessions.

### Modified Capabilities

None in this standalone planning workspace; upstream has not adopted these specifications.

## Impact

Potentially affects target configuration, authorization, desktop/web-client session handling, deployment, audit and browser lifecycle. Exact integration and dependencies remain open. No running Warpgate instance is changed by this proposal. High availability, scaling, and comprehensive data-loss prevention are outside the initial spike; AuthZEN admission coupling is specified and tracked in the integrated stack change (`stack-kubernetes-integration`).
