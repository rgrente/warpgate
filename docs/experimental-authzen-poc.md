# AuthZEN External Target Authorization

Warpgate supports external target authorization via the OpenID AuthZEN 1.0
protocol (`POST /access/v1/evaluation`, `POST /access/v1/search/resource`, and
`POST /access/v1/evaluations`) in **hybrid (local RBAC AND external PDP)** mode.

When `authorization.mode` is `local` (default) and no legacy
`WARPGATE_*_AUTHZEN_*` environment variables are set, external authorization is
wholly disabled and Warpgate preserves its legacy behavior.

## Configuration (`warpgate.yaml`)

```yaml
authorization:
  mode: hybrid
  authzen:
    evaluation_endpoint: https://pdp.example/access/v1/evaluation
    # Configure either resource_search_endpoint (ReBAC PDPs: OpenFGA, Topaz)
    # OR evaluations_endpoint (stateless ABAC PDPs: Cerbos, OPA adapters):
    resource_search_endpoint: https://pdp.example/access/v1/search/resource
    # evaluations_endpoint: https://pdp.example/access/v1/evaluations
    auth_scheme: bearer # "bearer" (default) or "basic" (e.g. Topaz API keys)
    bearer_token_env: WARPGATE_AUTHZEN_BEARER_TOKEN # or inline bearer_token
    allow_insecure_http: false # set true only for local HTTP labs
    action: connect
    resource_type: target
    native_approval_ttl_seconds: 600 # 60..=3600
    deny_uncovered_protocols: true
    # Optional provider-specific model pinning (e.g. OpenFGA):
    # model_id_header: Openfga-Authorization-Model-Id
    # model_id: 01M9GN1Q6PPY938TZGCDJKENMB
```

- `evaluation_endpoint`, `resource_search_endpoint`, and `evaluations_endpoint`
  must share the same origin (scheme, host, effective port) and disallow
  userinfo, fragments, and redirects.
- For target listing (`GET /@warpgate/api/targets` and the interactive SSH
  menu):
  - If `resource_search_endpoint` is set, Warpgate calls AuthZEN Resource Search
    (`POST /access/v1/search/resource`) with bounded pagination and intersects
    the returned UUIDs with locally authorized targets.
  - Otherwise, if `evaluations_endpoint` is set, Warpgate calls AuthZEN Access
    Evaluations Batch (`POST /access/v1/evaluations`) in bounded chunks of 100
    candidate targets (carrying each target's `resource.properties.protocol`).
  - If neither is set, listing fails closed.

## Public Wire Contract

- **Subject:** `{ "type": "user", "id": "<oidc_sub>", "properties": { "issuer": "<oidc_iss>", "groups": ["..."] } }`
- **Action:** `{ "name": "connect" }` (configurable via `action`)
- **Resource (Evaluation & Batch Evaluations):** `{ "type": "target", "id": "<target_uuid>", "properties": { "protocol": "http|ssh|postgres|mysql|kubernetes|vnc|rdp" } }`
- **Resource (Resource Search):** `{ "type": "target" }` (configurable via `resource_type`)

## Security Constraints

- **Hybrid AND:** Warpgate local target RBAC **and** the external AuthZEN PDP
  must both allow access. AuthZEN never grants access to a target denied by
  local RBAC.
- **Verified OIDC provenance:** Subject `issuer`, `sub`, `groups`, and expiry
  come exclusively from the cryptographically verified ID token captured at
  OIDC login (browser sessions) or in-browser web approval (native protocols).
  Passwords, SSH keys alone, tickets, API tokens, and arbitrary headers never
  supply AuthZEN claims.
- **Fail-closed:** Transport errors, timeouts, non-200 responses, non-JSON
  bodies, invalid decisions, missing/expired claims, or malformed config always
  deny.
- **Per-opening PDP re-evaluation:**
  - **HTTP & WebSocket:** every proxied HTTP request and WebSocket upgrade is
    evaluated before dispatch.
  - **SSH (named target & interactive menu):** reuses web approvals within
    `native_approval_ttl_seconds` (600s default) and re-evaluates the PDP on
    every target dial and menu listing.
  - **PostgreSQL, Kubernetes, VNC, RDP:** use `native_approval_ttl_seconds`
    bound to `(user_id, target, protocol)` with per-opening PDP evaluation.
    Correlated Kubernetes sessions also re-evaluate AuthZEN on every incoming
    `kubectl` request.
  - **MySQL:** Warpgate's MySQL wire protocol does not support in-band web
    approval (`SUPPORTS_WEB_APPROVAL = false`), so MySQL fails closed when
    AuthZEN is enabled.
- **Audit events:**
  - HTTP: `HttpAuthzenDecision1`, `HttpAuthzenOperationalFailure1`,
    `HttpAuthzenTargetListOperationalFailure1`
  - SSH: `SshAuthzenDecision1`, `SshAuthzenOperationalFailure1`
  - Native protocols (PostgreSQL, MySQL, Kubernetes, VNC, RDP):
    `ProtocolAuthzenDecision1`, `ProtocolAuthzenOperationalFailure1`
  - Secrets, bearer tokens, raw ID tokens, and group lists are never logged.

## Verified PDP Interoperability Matrix

All three open-source AuthZEN 1.0 PDPs below have been exercised end-to-end
against live Warpgate instances (Pocket ID OIDC + real HTTP, SSH, PostgreSQL,
and Kubernetes targets, plus dynamic policy revocation without restarting
Warpgate):

| PDP | Version | Evaluation (`/access/v1/evaluation`) | Listing endpoint | `subject.properties` / `resource.properties` | HTTP Auth | Verified E2E |
| --- | --- | --- | --- | --- | --- | --- |
| **OpenFGA** | `v1.23.0` | Native ReBAC + CEL conditions | `resource_search_endpoint` (`/access/v1/search/resource`) | Supported via CEL condition context (`subject_groups`, etc.) | `auth_scheme: bearer` + optional `model_id_header` | HTTP, SSH, Postgres, K8s, dynamic revoke, outage |
| **Topaz (Aserto)** | `v0.33.31` | Native Edge Directory ReBAC | `resource_search_endpoint` (`/access/v1/search/resource`) | Accepted on wire; Directory evaluates `subject.id`/`resource.id` graph | `auth_scheme: basic` (API key) or anonymous loopback | HTTP, SSH, Postgres, K8s, dynamic revoke, automated pytest E2E |
| **Cerbos** | `v0.58.0` | Native ABAC YAML/CEL | `evaluations_endpoint` (`/access/v1/evaluations` batch; no Resource Search) | Full native ABAC (`P.attr.groups`, `P.attr.issuer`, `R.attr.protocol`, `R.id`) | Anonymous loopback or proxy auth | Web UI batch listing, HTTP, SSH menu + TTL, Postgres, K8s, live protocol-based revoke |

## Legacy Environment Variables

Legacy per-protocol `WARPGATE_SSH_AUTHZEN_*`, `WARPGATE_HTTP_AUTHZEN_*`, and
`WARPGATE_AUTHZEN_*` environment variables remain supported as a fallback when
`authorization` is omitted from `warpgate.yaml`.
