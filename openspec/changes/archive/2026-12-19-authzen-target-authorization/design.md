# Design and decision register

> **Superseded on fork (2026-12-19, `MEA-95` / Arbitrage A2)**: Historical `v0.31.1` POC design record (`poc/authzen`). Fork architecture on `v0.32.0+` (`feat/authzen-v032-rebased` @ `7beba0a8`, `integration/v032` @ `b6e07328`) is governed by [`openspec/specs/authzen-core-refactoring/spec.md`](../../../specs/authzen-core-refactoring/spec.md). Passive upstream tracking (`#3022` / frozen Draft PR `#3090`) lives in [`UPSTREAM_AUTHZEN_TRACKING.md`](../../../../UPSTREAM_AUTHZEN_TRACKING.md).

Status: historical POC working draft; superseded on fork by `2026-12-19-authzen-core-refactoring`.

## Decisions and constraints

1. Warpgate expresses a target-opening intention. Mapping to the AuthZEN action name and resource type is configurable; policy graph and group-to-target relationships stay in the PDP. Proposed defaults `connect` and `target` are not finalized. Do not derive policy graph, relation names, engine-specific request headers or engine model IDs in generic enforcement code. Any provider-specific options must be isolated, optional and disabled by default; their exact boundary remains open. OpenFGA is a test implementation, not the contract.
2. The same verified identity, vocabulary and relevant context must be used for Resource Search and Evaluation. The PDP cannot infer fresh groups from stale claims.
3. Search results are intersected with existing inventory; unknown/deleted IDs never become visible targets. Evaluation at opening is authoritative, regardless of earlier search or cache.
4. Local mode uses local policy; hybrid requires both local and external; external-only must not first filter the target list through local roles. No silent fallback when PDP is required. Bastion administration is separate.
5. Each supported protocol and entry path needs an explicit enforcement point and tests. Unsupported paths must not be presented as protected. Target-side privilege restrictions remain separate.
6. Authenticate PDP requests; do not send raw OIDC tokens, arbitrary caller context, or secrets to logs. Use HTTPS outside isolated laboratory setups.

## Open decisions

- Exact subject identifier encoding, issuer qualification, allowed claims and protocol resource vocabulary; migration from deployed experimental `ssh_target`.
- Common configuration schema, secret references and authorized/audited changes; API/UI and precedence if per-target overrides are later needed.
- Search pagination consistency, total/result limits, timeouts, missing endpoint/capability behavior, and whether bounded evaluation fallback is permitted. No unfiltered fallback.
- Group/token freshness, reauthentication, revocation latency and behavior for already-open SSH, database and websocket sessions. Suggested baseline: authorization at opening; no implied automatic termination until explicitly designed.
- Resource Search semantics when policy needs attributes unavailable to the PDP, or contextual predicates that cannot be enumerated.
- Tickets, browser SSH/desktop, menu and cached approval semantics; deny unsupported paths without spending one-use credentials.
- Inventory of all direct and API-mediated paths; visibility and admin APIs; policy for partial search failures and stale cache.
- Which upstream architecture and PR scope maintainers accept; no response yet when this draft was created.

## Current limitations

The POC uses per-protocol environment variables and `ssh_target`/`http_target`, local RBAC AND external, and a fresh exact SSH approval. Browser SSH, SSH menu and SSH tickets are blocked in latest local source in that mode; tests so far exercise helpers, not all actual endpoints. Other protocol coverage is not established. The deployed test instance is older than these local changes.

## Decided architecture direction (2026-12-10)

1. **Delivery sequence**: Harden the POC first (complete live E2E verification and pay down internal technical debt on `poc/authzen`) before splitting clean upstream PRs for issue `#3022` (including `warpgate.yaml` configuration).
2. **Shared config & unified vocabulary**: Consolidate the three duplicated AuthZEN configs/clients (`warpgate-protocol-ssh`, `warpgate-protocol-http`, `warpgate-core/approvals`) into one shared configuration and pooled `AuthzenClient`. Standardize `resource.type` on `"target"` (passing protocol in resource properties/context) and migrate the POC OpenFGA model/tuples away from `ssh_target`/`http_target`.
3. **HTTP proxy evaluation**: Keep strict per-request PDP evaluation at proxy/upgrade time (no micro-cache for now; revisit only if measured latency/load requires it).
4. **Native multi-connection UX (DB, K8s, RDP/VNC)**: Evolve from one-approval-per-connection to a short-TTL web approval binding (5–15 min) carrying the verified OIDC claims, while still re-evaluating the PDP on every new connection opening.
5. **Target list visibility (`GET /api/targets`)**: Extend Resource Search intersection to all AuthZEN-governed protocols so the web portal does not expose targets that will be denied on connect.
6. **Next live E2E milestones**: Complete live `demo-web` `deny` + OpenFGA `outage` checks, then execute live E2E on at least one native protocol (Postgres, Kubernetes, or RDP/VNC).

## PDP interoperability and modeling trade-offs (observed 2026-12-11)

Warpgate emits a single PDP-agnostic AuthZEN 1.0 contract (`subject.type="user"`, `subject.id=<oidc_sub>`, `subject.properties.groups` + `context.subject_groups`, `action.name="connect"`, `resource.type="target"`, `resource.id=<target_uuid>`, `resource.properties.protocol`), while each PDP brings distinct operational trade-offs depending on the deployment:

| PDP | IdP → PDP user/group sync | Target list (`GET /api/targets`) | Dynamic grants & modeling notes |
|---|---|---|---|
| **OpenFGA** | **None** (`user:* with in_group` evaluates `context.subject_groups` at request time) | **Native Resource Search** (`/access/v1/search/resource` via `ListObjects`; ignores `page.limit` in v1.23, so Warpgate bounds by `max_results`) | Supports both group-based (`user:* with in_group`) and direct per-user (`user:<sub_id>`) grants (`define connect: [user, user:* with in_group]`) with hot tuple writes. |
| **Cerbos** | **None** (stateless ABAC reads `P.attr.groups` directly) | **No resource inventory** (requires batch `POST /access/v1/evaluations` rather than Resource Search) | Strong GitOps/YAML workflow (`watchForChanges`), less suited for ad-hoc runtime tuple grants. |
| **Topaz** | **Required** for pure ReBAC (`manifest.yaml` materializes `user → group#member` in Directory) | **Native Resource Search** (Directory-backed) | Strong if an existing ReBAC Directory with nested groups (`group#member`) is already maintained; otherwise adds IdP sync overhead. |

### Absent `groups` claim & direct user grants
- Identity providers commonly omit the configured `groups` claim when a user belongs to no groups. `warpgate-sso` treats an **absent** `groups` claim on a verified ID token as `Some([])` (never matches `in_group`, while allowing direct `user:<sub_id> → connect → target:<uuid>` grants in the PDP), while keeping **malformed** claims fail-closed (`None`).
