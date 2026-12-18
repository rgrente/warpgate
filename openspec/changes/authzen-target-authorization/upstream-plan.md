# Upstream Contribution Plan (Issue #3022)

Status as of 2026-12-10:
- Upstream issue: `warp-tech/warpgate#3022` ("Explore external target authorization using AuthZEN") — `open`, 0 maintainer comments.
- Fork: `rgrente/warpgate` (POC branch: `poc/authzen` on `v0.31.1`, ~9,584 insertions across 43 files).
- Rule: Do not open PRs or post on `warp-tech/warpgate` without explicit human confirmation.

## Proposed `warpgate.yaml` Configuration Schema (Replacing POC Env Vars)

The POC uses `WARPGATE_AUTHZEN_*`, `WARPGATE_HTTP_AUTHZEN_*`, and `WARPGATE_SSH_AUTHZEN_*` environment variables. For upstream, configuration belongs in `warpgate.yaml` (`WarpgateConfig`) with secret-safe bearer resolution:

```yaml
authorization:
  # local (default) | hybrid (local RBAC AND external PDP)
  mode: local
  authzen:
    evaluation_endpoint: https://pdp.example/access/v1/evaluation
    resource_search_endpoint: https://pdp.example/access/v1/search/resource
    bearer_token_env: WARPGATE_AUTHZEN_BEARER_TOKEN # or secret ref
    allow_insecure_http: false
    action: connect
    resource_type: target
    native_approval_ttl_seconds: 600 # 60..=3600 for DB/K8s/RDP/VNC
    deny_uncovered_protocols: true
    headers: {} # optional provider headers (e.g. Openfga-Authorization-Model-Id)
```

## PR Decomposition

### PR 0 — Standalone bugfix: Atomic single-winner HTTP session rotation
- **Files**: `warpgate-protocol-http/src/session_storage.rs`, `warpgate-protocol-http/src/lib.rs`
- **Value**: Fixes concurrent cookie rotation race in Poem `ServerSession` independently of AuthZEN.
- **Tests**: `session_storage::tests::*` (included in `cargo test -p warpgate-protocol-http --lib`).

### PR 1 — Verified OIDC claims snapshot & approval propagation
- **Files**: `warpgate-sso/src/{request,response,sso}.rs`, `warpgate-db-entities/src/SessionApprovalRequest.rs`, `warpgate-db-migrations/src/m00106_approval_oidc_claims.rs`, `warpgate-admin/src/approvals.rs`, `warpgate-core/src/approvals/{mod,wait,tests}.rs`, `warpgate-protocol-http/src/{common,api/auth}.rs`
- **Value**: Captures verified OIDC `issuer`, `sub`, `groups`, `expires_at` from ID tokens into HTTP sessions and native browser approvals; zero behavior change when external authorization is disabled.

### PR 2 — Generic AuthZEN client & `warpgate.yaml` config
- **Files**: `warpgate-common/src/authzen.rs`, `warpgate-common/src/config/mod.rs`, `warpgate-common/tests/authzen_openfga.rs`
- **Value**: Introduces `AuthorizationDecisionService`, `AuthzenClient` (evaluation + bounded Resource Search pagination + pooled HTTP client), and YAML configuration without coupling core to OpenFGA.

### PR 3 — HTTP proxy, WebSocket, browser clients & target list filtering
- **Files**: `warpgate-protocol-http/src/{authzen_admission,catchall,api/common,api/targets_list}.rs`, `tests/test_http_authzen.py`
- **Value**: Enforces AuthZEN evaluation on HTTP/WS/browser-SSH/browser-desktop and Resource Search intersection on `GET /@warpgate/api/targets`.

### PR 4 — Native protocol admission (SSH, DB, Kubernetes, RDP/VNC)
- **Files**: `warpgate-protocol-ssh/src/{authzen_admission,server/session,server/target_menu}.rs`, `warpgate-core/src/{approvals/authzen,db_auth,auth_state_store}.rs`, `warpgate-desktop-auth/src/lib.rs`, `warpgate-protocol-kubernetes/src/server/auth.rs`, `tests/test_ssh_authzen.py`
- **Value**: Enforces per-opening PDP evaluation across SSH (strict one-shot + menu search) and DB/K8s/desktop (with short-TTL approval binding).

## Next Actions Before Opening PRs
1. Wait for or gently ping maintainers on `warp-tech/warpgate#3022` to confirm appetite for `authorization:` YAML schema + PR 0/PR 1 split.
2. Implement `WarpgateConfig` YAML parsing (`PR 2`) on a clean branch from `main` once schema direction is agreed.
3. Rebase/cherry-pick from `poc/authzen` into `PR 0`–`PR 4` and run full CI (`cargo test --workspace`, `pytest`).
