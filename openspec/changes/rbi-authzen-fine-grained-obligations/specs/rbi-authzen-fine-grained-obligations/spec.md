## ADDED Requirements

### Requirement: Declarative YAML-only AuthZEN fine-grained RBI obligation configuration
Warpgate SHALL configure external fine-grained Remote Browser Isolation capability evaluation exclusively through `authorization.authzen.rbi_obligations` in `warpgate.yaml` (zero environment variables), supporting both AuthZEN 1.0 multi-action batch evaluation (`source: actions`) and AuthZEN 1.0 single-evaluation response context obligations (`source: evaluation_context`), validated fail-fast at startup.

#### Scenario: Omitted `rbi_obligations` preserves coarse AuthZEN `connect` compatibility
- **WHEN** `warpgate.yaml` configures `authorization.mode: external` without an `authorization.authzen.rbi_obligations` block (or configures `authorization.mode: local`)
- **THEN** `TargetAuthorizer` SHALL evaluate only coarse target `connect` admission and `warpgate-rbi` SHALL derive session transfer and private-egress capabilities from `TargetRemoteBrowserOptions`

#### Scenario: Invalid `rbi_obligations` vocabulary or missing `evaluations_endpoint` fails fast at startup
- **WHEN** `authorization.mode: external` configures `rbi_obligations` with `source: actions` without `authorization.authzen.evaluations_endpoint`, defines an empty or control-character action name or `context_key`, or defines duplicate action names or an action colliding with `authorization.authzen.action`
- **THEN** `load_config`, `warpgate check`, and `Services::new` SHALL fail closed at startup with an explicit configuration error before binding listeners

### Requirement: Fail-closed AuthZEN evaluation of `copy`, `paste`, `upload`, `download`, and `allow_private_egress`
When `authorization.authzen.rbi_obligations` is active in `mode: external`, `TargetAuthorizer` SHALL resolve `copy`, `paste`, `upload`, `download`, and `allow_private_egress` for `Protocol::RemoteBrowser` sessions from the external AuthZEN PDP with strict default-deny (`false`) semantics, pre- and post-roundtrip OIDC freshness verification, and zero fallback to static target booleans on PDP failure.

#### Scenario: Single-roundtrip multi-action batch resolves `connect` and five RBI capabilities
- **WHEN** `rbi_obligations.source: actions` is active and an authenticated OIDC user requests a `RemoteBrowser` session
- **THEN** `TargetAuthorizer` SHALL evaluate `connect` and the five configured RBI actions in one atomic `POST /access/v1/evaluations` request (`evaluations_semantic: "execute_all"`), verify OIDC subject freshness before and after the PDP round trip, deny the session (`403`) without spawning a microVM if `connect` is `false`, and seal the five boolean decisions into `TargetAuthorization` only when `connect` is `true`

#### Scenario: Response `context` obligations enforce strict boolean typing and reject unknown obligations
- **WHEN** `rbi_obligations.source: evaluation_context` is active and the PDP returns `decision: true` on `POST /access/v1/evaluation`
- **THEN** `AuthzenClient` SHALL default omitted capability fields (or an omitted `context` / `context_key`) to `false`, and SHALL fail closed (`403` + `TargetAuthorizationOperationalFailure1`) if `context[context_key]` is `null`, not a JSON object, contains any non-boolean value, or contains any unknown obligation key

#### Scenario: PDP transport, HTTP, batch-count, or OIDC-expiry failure never falls back to static target configuration
- **WHEN** `rbi_obligations` is active on a `RemoteBrowser` target (even if the stored `TargetRemoteBrowserOptions` has `upload: true`, `download: true`, `clipboard: bidirectional`, or `allow_private_egress: true`) and the PDP times out, returns a non-`200` HTTP status, returns a mismatched batch length, or the user's OIDC claims expire before or during evaluation
- **THEN** Warpgate SHALL deny session admission fail-closed (`401` on expired OIDC identity, `403` on PDP/policy failure), emit `TargetAuthorizationOperationalFailure1`, and spawn zero microVMs

### Requirement: Post-approval revalidation of fine-grained RBI obligations
Delayed administrator approval (`require_approval: true`) SHALL re-verify fine-grained RBI obligations before registering a `TargetSession` or launching a sandbox, rejecting any capability drift across the approval wait window.

#### Scenario: Capability revocation or escalation during admin-approval wait fails closed
- **WHEN** a `RemoteBrowser` session waits for administrator approval (`waited_for_approval == true`) under `rbi_obligations` and any of `connect`, `copy`, `paste`, `upload`, `download`, or `allow_private_egress` changes in the PDP between initial request time and post-approval revalidation
- **THEN** `TargetAuthorizer::revalidate_target_authorization` SHALL return `Ok(false)` fail-closed, invalidate any remembered approval, discard the provisional `UserSession`, register zero `TargetSession` rows, and launch zero microVMs

### Requirement: Defense-in-depth runtime enforcement with non-bypassable target safety ceilings
When `AdmittedTarget` carries sealed `ResolvedRbiObligations`, `warpgate-rbi` SHALL enforce the PDP-resolved `copy`, `paste`, `upload`, `download`, and `allow_private_egress` booleans across host egress, file-transfer SAS, CDP, WebSocket capability advertisement, and guest managed policy, while preserving all target-level technical safety ceilings and emitting secret-free capability audit metadata.

#### Scenario: PDP obligations override static target booleans across host and guest layers
- **WHEN** a `RemoteBrowser` session is admitted with `ResolvedRbiObligations { copy, paste, upload, download, allow_private_egress }`
- **THEN** `warpgate-rbi` SHALL map `(copy, paste)` to `RemoteBrowserClipboardMode`, enforce `upload` and `download` across `SessionFileSas`, `/transfers/*` HTTP routes, `RbiServerMessage::TransferCapabilities`, CDP hooks, and `GuestSessionConfig`, apply `allow_private_egress` in `EgressPolicy`, and record secret-free effective capability flags and `policy_source` in `rbi_session_admitted`

#### Scenario: PDP grants cannot bypass SAS MIME/ICAP inspection or forbidden network boundaries
- **WHEN** the PDP grants `upload: true` or `download: true` on a target with empty `allowed_mime_types` or an active `icap_profile`, OR grants `allow_private_egress: true` while a request targets loopback, link-local/cloud metadata (`169.254.0.0/16`), `host_management_ips`, ECH (`0xfe0d`), or an origin outside `allowed_origins`
- **THEN** `SessionFileSas` and `EgressProxy` SHALL continue to enforce every target MIME, size, quota, ICAP, origin-allowlist, TLS SNI, and forbidden-IP boundary fail-closed
