# Experimental SSH and HTTP AuthZEN POC

This integration is an experimental proof of concept, not a general AuthZEN
deployment mode. It is disabled when `WARPGATE_SSH_AUTHZEN_REQUIRED` and all
other `WARPGATE_SSH_AUTHZEN_*` variables are unset, preserving existing SSH
behavior.

For a fail-closed deployment, set `WARPGATE_SSH_AUTHZEN_REQUIRED=true` together
with `WARPGATE_SSH_AUTHZEN_ENDPOINT` and
`WARPGATE_SSH_AUTHZEN_BEARER_TOKEN`. Missing, incomplete, or invalid
configuration then denies the connection. The only accepted required-mode
values are `true` and `false`; malformed values deny. HTTPS is mandatory unless
the exact development-only opt-in
`WARPGATE_SSH_AUTHZEN_ALLOW_INSECURE_HTTP=true` is set. Optional model selection
requires both `WARPGATE_SSH_AUTHZEN_MODEL_ID_HEADER` and
`WARPGATE_SSH_AUTHZEN_MODEL_ID`.

The next, deliberately unwired SSH-menu layer can be configured with
`WARPGATE_SSH_AUTHZEN_RESOURCE_SEARCH_ENDPOINT`. It must be explicitly set and
have the same origin as `WARPGATE_SSH_AUTHZEN_ENDPOINT`; it reuses the bearer,
model header, client deadlines, and bounded common pagination. Its action and
resource type default to `connect` and `ssh_target`, and may be changed with
`WARPGATE_SSH_AUTHZEN_ACTION` and `WARPGATE_SSH_AUTHZEN_RESOURCE_TYPE`.
Existing named-target SSH evaluation does not require the search endpoint.
The helper is not connected to the SSH menu or admission in this layer.

## Security constraints

- Warpgate local target RBAC **and** the external AuthZEN decision must allow
  access. AuthZEN does not replace local RBAC.
- The SSH login must name a target directly. The untargeted target-selection
  menu is denied while AuthZEN is configured or required.
- In-browser SSH session creation is denied while SSH AuthZEN is configured or
  required. Browser SSH uses a separate session lifecycle and this POC does not
  yet support carrying the exact consumed SSH approval proof into it. The
  denial occurs before a provisional browser-client session is registered.
  SSH AuthZEN does not govern or disable the independent browser RDP/VNC paths.
- SSH tickets are unsupported while SSH AuthZEN is configured or required.
  They are rejected before ticket authorization spends a use.
- A fresh in-browser user approval for this exact SSH session and target is
  mandatory. Remembered approvals, tickets, administrator approvals, and
  approvals for another target are not accepted by this POC.
- Authorization identity, issuer, expiry, and groups come only from the
  cryptographically verified ID token captured by that approval. A missing or
  malformed configured groups claim produces no authorization snapshot and
  therefore denies. UserInfo and provider directory/API group data are not
  trusted for this decision because they are not bound to the verified ID token
  in this POC.
- The verified token is checked again after the PDP response so expiry or a
  changed approval snapshot during the request denies.

PocketID must be configured to include its groups claim in the **ID token**.
Request the corresponding groups scope/claim in the PocketID OIDC client; a
groups value available only from UserInfo is intentionally insufficient and
will fail closed.

Audit events use Warpgate's existing `audit` tracing target. Allowed and denied
PDP/admission results are recorded as `SshAuthzenDecision1`; configuration,
database, client, transport, timeout, and invalid-response failures are recorded
separately as `SshAuthzenOperationalFailure1`. Events include the human
username/user ID, Warpgate session, and target name/ID. Bearer tokens, model
values, ID-token contents, and group membership are never logged.

## HTTP enforcement

HTTP enforcement is a separate experimental opt-in. When every
`WARPGATE_HTTP_AUTHZEN_*` variable is unset, proxied HTTP behaves exactly as it
did before this POC. `WARPGATE_SSH_AUTHZEN_*` does not enable HTTP enforcement
and `WARPGATE_HTTP_AUTHZEN_*` does not change SSH enforcement.

For fail-closed HTTP enforcement, set:

- `WARPGATE_HTTP_AUTHZEN_REQUIRED=true`
- `WARPGATE_HTTP_AUTHZEN_ENDPOINT=https://pdp.example/access/v1/evaluation`
- `WARPGATE_HTTP_AUTHZEN_BEARER_TOKEN=...`
- `WARPGATE_HTTP_AUTHZEN_RESOURCE_SEARCH_ENDPOINT=https://pdp.example/access/v1/search/resource`

Optional immutable-model selection requires both
`WARPGATE_HTTP_AUTHZEN_MODEL_ID_HEADER` and
`WARPGATE_HTTP_AUTHZEN_MODEL_ID`. HTTPS is mandatory. Plain HTTP is accepted
only with the exact development-only setting
`WARPGATE_HTTP_AUTHZEN_ALLOW_INSECURE_HTTP=true`. Only lowercase `true` and
`false` are valid for required mode, and only lowercase `true` enables the
insecure transport exception. Partial or malformed configuration denies every
proxied request.

The user/browser target list also intersects locally authorized HTTP targets
with bounded AuthZEN Resource Search results. Search uses the same verified,
session-bound OIDC claims, bearer/model selection, and configurable vocabulary
as HTTP admission. `WARPGATE_HTTP_AUTHZEN_ACTION` defaults to `connect`, and
`WARPGATE_HTTP_AUTHZEN_RESOURCE_TYPE` defaults to `http_target`. The Resource
Search endpoint must have the same origin as the Evaluation endpoint. A search,
configuration, or identity failure makes the list API fail; it is never treated
as an empty authorized result and never falls back to local-only HTTP results.
The list skips Resource Search when local authorization leaves no eligible HTTP
target, so empty, admin-token, and SSH-only results keep their existing behavior.
If an eligible HTTP target is mixed with non-HTTP targets, any search failure
still fails the complete list API request; Warpgate does not return the
non-HTTP subset because that partial response could disclose inventory while
external visibility enforcement is unavailable.
The connection-time Evaluation remains separate and authoritative.

Non-HTTP entries in this general list retain their existing local authorization
behavior. They are **not yet externally authorized by this list integration**;
SSH has its separate target-bound admission design, while the other protocols
have no AuthZEN admission integration in this experimental POC.

The gate runs after Warpgate's existing target RBAC and approval checks and
immediately before proxy dispatch. Consequently local RBAC **and** the external
decision must allow. Every actual proxied HTTP request is evaluated separately;
a websocket upgrade is evaluated before Warpgate opens either side of the
websocket. An allowed upgrade authorizes that connection, not each later frame.
Warpgate control-plane/API routes are not target proxy traffic and are outside
this experimental gate. An HTTP-target AuthZEN allow applies only to proxied
HTTP requests for that HTTP target. It does not authorize or enforce browser
SSH, browser RDP, or browser VNC sessions; those are separate direct-protocol
paths and do not pass through the HTTP target gate.

HTTP identity is accepted only from the verified OIDC ID-token projection in
the exact authenticated server-side browser session. Its bound local user and
Warpgate session IDs must match the request, its expiry must still be in the
future, and its verified groups claim must be present. The projection is read
again after an allow response, so expiry or replacement while the PDP request
is in flight denies. Browser headers, query parameters, upstream headers,
UserInfo, directory/API data, API tokens, passwords, tickets, and administrator
claims never supply AuthZEN subject attributes. Those authentication modes
therefore cannot proxy a target while HTTP AuthZEN is enabled.

HTTP decisions use resource type `http_target`, the target UUID as the resource
ID, and action `connect` by default (or the shared configured vocabulary above).
Decision events are
`HttpAuthzenDecision1`; malformed configuration, client, transport, timeout,
and response failures are `HttpAuthzenOperationalFailure1`. No bearer, model
value, ID-token contents, or groups are logged.
