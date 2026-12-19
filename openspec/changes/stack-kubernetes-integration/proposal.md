# Proposal: Integrated stack and Kubernetes feasibility

## Why
The AuthZEN gateway, remote browser isolation (RBI) and external portal have independent changes but share admission, browser session, target configuration and deployment boundaries. Record an integration contract and measure a Kubernetes topology before treating it as deployable. This is a feasibility proposal, not authorization to deploy, modify live systems or choose a hypervisor.

## Scope
Define cross-project trust boundaries, security invariants, unresolved decisions, a reproducible comparative measurement plan and release gates. Preserve AuthZEN as the provider-neutral contract; OpenFGA is one candidate PDP, not the gateway's internal model. RBI's target admission and its navigation/egress policy are distinct. Portal is a client, not an authorization authority.

## Non-goals
No production or HA certification, choice of Firecracker, change to runtime code, cloud deployment, performance claim, or assertion that a node taint alone provides isolation. Existing individual OpenSpecs remain authoritative for their own components; integration requirements supplement them and contradictions require explicit reconciliation.

## Baseline and dependencies
Initial static source inspection of legacy `integration/stack` (`25856a65` -> `04b0c6d7`), subsequently converged and hardened on the unified `v0.32.0+` fork baseline **`origin/integration/v032` (`b6e07328`)** alongside canonical OpenSpec specifications (`authzen-core-refactoring`, `remote-browser-access`, `rbi-wrbi-v2`, `remote-rbi-broker`, `rbi-egress-auth`, `portal-ui`). References and limitations are in `design.md`. These observations are not an end-to-end Kubernetes/HA certification; topology decisions remain conditional on the empirical isolation and measurement tasks tracked in `tasks.md`.
