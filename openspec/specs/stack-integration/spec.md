# stack-integration Specification

## Purpose

Defines the cross-component integration contract across Warpgate's centralized authorization (`local` / `external` AuthZEN modes), Remote Browser Isolation (RBI) navigation and egress enforcement, post-approval authorization revalidation, external portal session/error contracts, and evidence-based deployment gates for multi-node or Kubernetes topologies.

## Requirements

### Requirement: Independent authorization and navigation enforcement
The integrated gateway SHALL authorize each target admission using the configured `local` or `external` authorization mode, without relying on the portal or a specific PDP internal model, and SHALL independently enforce RBI navigation and egress restrictions.

#### Scenario: PDP rejects target admission
- **GIVEN** external authorization applies and a PDP rejects or is unavailable
- **WHEN** a user opens an RBI target
- **THEN** the gateway denies the opening without launching a sandbox or reaching the backend

#### Scenario: Target permitted but destination disallowed
- **GIVEN** target admission succeeds and an origin is outside the configured navigation policy
- **WHEN** the browser attempts to connect to that origin
- **THEN** the egress enforcement rejects it before upstream connection

### Requirement: Fresh authorization after delayed approval
The integration SHALL verify the same target identity, current target configuration and applicable local and external authorization after a delayed approval and before connecting or launching, failing closed when verification cannot be completed. This requirement does not assert atomicity after the last check.

#### Scenario: Role or target changes while waiting
- **GIVEN** an eligible user has a request awaiting administrator approval in `local` mode
- **WHEN** the local target grant is removed or the target is deleted before approval
- **THEN** the system denies connection and launches no sandbox

#### Scenario: Navigation policy changes while waiting
- **GIVEN** a request is awaiting approval
- **WHEN** the target URL or allowed origins change before approval
- **THEN** the system uses a freshly authorized and consistent current configuration or denies the request rather than launching with stale options

### Requirement: Evidence-based deployment gate
The deployment SHALL remain a feasibility proposal until its selected topology and runtime pass explicit security, operational and performance gates with reproducible evidence; no particular microVM implementation is mandated.

#### Scenario: Candidate topology is evaluated
- **GIVEN** a candidate CNI, runtime and hardware combination
- **WHEN** the topology is evaluated
- **THEN** the team records measured isolation, failure handling and latency/capacity outcomes against agreed thresholds before deciding go or no-go

### Requirement: Portal and network contract
The integrated deployment SHALL specify and test browser routes, identity/session handling, backend error mappings, trusted proxies, traffic paths, peer authentication and failure behavior for each selected topology.

#### Scenario: Expired identity or unavailable PDP
- **GIVEN** a user requests the target list
- **WHEN** identity expires or the PDP is unavailable
- **THEN** the portal handles the gateway's verified status and response without displaying unfiltered targets
