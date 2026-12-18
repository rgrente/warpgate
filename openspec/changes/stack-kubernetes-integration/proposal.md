# Proposal: Integrated stack and Kubernetes feasibility

## Why
The AuthZEN gateway, remote browser isolation (RBI) and external portal have independent changes but share admission, browser session, target configuration and deployment boundaries. Record an integration contract and measure a Kubernetes topology before treating it as deployable. This is a feasibility proposal, not authorization to deploy, modify live systems or choose a hypervisor.

## Scope
Define cross-project trust boundaries, security invariants, unresolved decisions, a reproducible comparative measurement plan and release gates. Preserve AuthZEN as the provider-neutral contract; OpenFGA is one candidate PDP, not the gateway's internal model. RBI's target admission and its navigation/egress policy are distinct. Portal is a client, not an authorization authority.

## Non-goals
No production or HA certification, choice of Firecracker, change to runtime code, cloud deployment, performance claim, or assertion that a node taint alone provides isolation. Existing individual OpenSpecs remain authoritative for their own components; integration requirements supplement them and contradictions require explicit reconciliation.

## Baseline and dependencies
Static source inspection of `integration/stack` at 25856a65 plus its dirty working tree, and the RBI and portal OpenSpecs on 2026-12-15. References and limitations are in design.md. These observations are not an end-to-end certification. The design is conditional on the security investigation and independent review tracked in tasks.md.
