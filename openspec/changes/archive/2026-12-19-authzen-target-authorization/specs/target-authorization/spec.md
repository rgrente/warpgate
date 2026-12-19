# Target authorization

## ADDED Requirements

### Requirement: PDP-independent interoperability

Warpgate SHALL use the AuthZEN public protocol rather than require an OpenFGA model, relation, API or extension. Provider-specific options, if supported, SHALL be optional and isolated from the generic contract.

#### Scenario: alternative conforming PDP
- GIVEN a different PDP supports the required AuthZEN evaluation and resource-search capabilities and configured vocabulary
- WHEN the provider endpoint and credentials are changed
- THEN Warpgate SHALL NOT require OpenFGA-specific configuration or a particular internal policy graph.

### Requirement: configurable vocabulary

The enforcer SHALL apply an explicitly configured or documented-default action and resource type consistently to target search and opening, independent of PDP internal role graphs.

#### Scenario: alternate vocabulary
- GIVEN action `access` and resource type `asset` are configured
- WHEN listing and opening targets
- THEN both AuthZEN requests use those exact values, the same verified subject, and stable target IDs.

### Requirement: target discovery

The enforcer SHALL use AuthZEN Resource Search for externally governed target discovery, intersect results with the Warpgate inventory and handle all pages or fail without disclosing an unfiltered inventory.

#### Scenario: policy-restricted inventory
- GIVEN a PDP returns target A but not B
- WHEN an externally governed target list is requested
- THEN A may appear if it exists and is eligible; B and unknown target IDs do not appear.

#### Scenario: search failure
- GIVEN Resource Search times out or returns a malformed page
- WHEN an externally governed list is requested
- THEN externally governed targets are not disclosed as an unfiltered list and the user can distinguish an error from a successful empty result.

### Requirement: evaluate every opening

The enforcer SHALL independently evaluate each new externally governed target opening, including after delayed approval. A prior search or cached list SHALL NOT authorize opening.

#### Scenario: policy revoked after listing
- GIVEN target A was listed as accessible
- WHEN the policy is revoked before the user opens A
- THEN the new opening is denied and recorded.

### Requirement: mode composition

Local, local AND external, and external-only modes SHALL have explicit semantics. External-only target access SHALL NOT depend on a local target-role grant. Administrative permissions SHALL remain separately controlled.

#### Scenario: external-only without local role
- GIVEN the user has no local target grant but the PDP authorizes A
- WHEN external-only mode is active and the authenticated user opens A
- THEN local target RBAC alone does not deny A, subject to all other mandatory checks.

#### Scenario: external unavailable
- GIVEN external authorization is mandatory
- WHEN configuration, credentials, the PDP, or its response is unavailable or invalid
- THEN the opening is denied without silent local fallback and the operational failure is audited distinctly from a PDP denial.

### Requirement: verified identity and audit

The enforcer SHALL bind verified OIDC claims to the authenticated immutable user ID and relevant session, enforce expiry, and reject missing or malformed required claims without trusting browser-supplied values. Audit SHALL correlate human principal, target and outcome without storing tokens or unnecessary group data.

#### Scenario: another user’s approval
- GIVEN a pending approval belongs to user A
- WHEN user B attempts to settle it or attach B's claims
- THEN the operation is rejected, including when usernames are reused.

### Requirement: complete protocol coverage

Each protocol and native/browser entry path SHALL be inventoried and individually tested before being declared supported. Unsupported paths SHALL fail closed in a mode claiming to protect them, without consuming one-use credentials.

#### Scenario: no bypass via browser or ticket
- GIVEN external authorization is mandatory for a target
- WHEN access is attempted using browser SSH, a native ticket, menu or an approval cache
- THEN the path either performs the required fresh evaluation or refuses before opening and before spending a ticket.

### Requirement: long-lived connection semantics

The implementation SHALL document when policy, identity claims and active sessions are refreshed or revoked; admission-only behavior SHALL NOT be described as continuous enforcement.

#### Scenario: access policy changes after connection
- **WHEN** a policy is revoked while a connection is already open
- **THEN** the documented session behavior SHALL distinguish admission-only enforcement from any implemented active-session termination.
