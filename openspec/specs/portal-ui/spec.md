# portal-ui Specification

## Purpose

Defines the external OUDS Web Orange Warpgate user portal (`/portal/`) contract: same-origin static asset isolation, OIDC SSO login/logout, AuthZEN-aware target catalog, real-time out-of-band web approvals, advertised-port gating for native connection instructions, and native Warpgate browser client launch links.

## Requirements

### Requirement: Same-origin mounting and static asset isolation
The portal MUST be built with `base: '/portal/'` and MUST NOT make outbound CDN or telemetry requests (e.g. `assets.orange.com` font/pixel URLs MUST be suppressed).

#### Scenario: Production bundle built
- **WHEN** `npm run build` completes
- **THEN** all assets are referenced under `/portal/assets/` and `dist/assets/*.css` contains no `.woff2` references to `assets.orange.com`

### Requirement: OIDC SSO authentication flow
Unauthenticated users MUST be presented with an OUDS Web login view that initiates Warpgate's SSO flow (`GET /@warpgate/api/sso/providers/{name}/start?next=/portal/`, navigating to the returned `{ url }`) and returns to `/portal/`. Logout MUST support both local logout (`POST /@warpgate/api/auth/logout`) and SSO single logout (`POST /@warpgate/api/sso/logout`) when `local_logout_disabled` or `authorized_via_sso_with_single_logout` is set.

#### Scenario: User is unauthenticated
- **WHEN** `GET /@warpgate/api/info` returns `username: null`
- **THEN** the portal displays the Orange-branded login card with SSO provider buttons from `GET /@warpgate/api/sso/providers`
- **AND** clicking an SSO provider fetches `/@warpgate/api/sso/providers/{name}/start?next=/portal/` and redirects to the returned `url`

### Requirement: Target catalog with AuthZEN-aware error handling
Authenticated users MUST see their authorized targets grouped/filterable by protocol and group, with explicit handling of versioned session and AuthZEN target-list errors (`401` expired/changed OIDC session or unauthenticated, `403` missing OIDC SSO identity vs ordinary policy denial, `503` AuthZEN PDP/search/config unavailable, and `500` defensive fallback for unexpected internal/DB gateway errors only).

#### Scenario: Targets loaded successfully
- **WHEN** `GET /@warpgate/api/targets` returns `200 OK`
- **THEN** targets are rendered in OUDS cards with search, protocol filter chips, group badges, and local favorites (`wgPortalFavorites`)

#### Scenario: AuthZEN or session error returned
- **WHEN** `GET /@warpgate/api/targets` returns `401` (`"OIDC session expired; please sign in again via SSO"`), `403` (`"OIDC SSO authentication is required to list AuthZEN-governed targets"` or ordinary policy denial), `503` (`"Authorization PDP is unavailable"`), or defensive `500` (internal/DB error)
- **THEN** the portal displays an OUDS alert explaining the failure (expired/missing OIDC session with re-login CTA for `401` and OIDC-requirement `403`, policy denial without re-login CTA for ordinary `403`, or AuthZEN/PDP/gateway unavailability alert for `503`/`500`) instead of crashing or showing a blank screen

### Requirement: Protocol-appropriate target launch
The portal MUST launch each target according to its protocol without bypassing Warpgate admission or RBI isolation.

#### Scenario: HTTP or RemoteBrowser target clicked
- **WHEN** the user clicks Connect on an `Http` target
- **THEN** it opens `/?warpgate-target={name}` (or `https://{external_host}{default_http_path}`) in a new tab (`noopener`)
- **WHEN** the user clicks Connect on a `RemoteBrowser` (RBI) target and `web_clients_enabled` is true
- **THEN** it opens `/@warpgate/#/web-rbi/start/{id}` in a new tab (`noopener`, never inside an `<iframe>`)

#### Scenario: Native protocol target clicked (SSH, Postgres, MySQL, Kubernetes, RDP, VNC)
- **WHEN** the user selects a native target
- **THEN** a modal/drawer displays copyable connection instructions using the advertised `ports`, `external_hosts`/`external_host`, and `default_database_name` (or an explicit unavailable explanation when the protocol port is `null`/omitted, without inventing fallback ports; for Kubernetes, presents the Kubernetes API server endpoint and directs users to native Warpgate target instructions at `/@warpgate/` to obtain kubeconfig credentials) and a link to Warpgate's web approval/session view if needed

### Requirement: Light and Dark theme support
The portal MUST support toggling between Light and Dark OUDS Orange themes via `data-bs-theme` on `<html>`, persisted in `wgPortalTheme`.

#### Scenario: User toggles theme
- **WHEN** the user clicks the Light/Dark theme toggle in the header
- **THEN** `document.documentElement.setAttribute('data-bs-theme', ...)` updates immediately and persists to `localStorage` under `wgPortalTheme`

### Requirement: Real-time Out-of-Band Web Approval
Authenticated users MUST receive real-time pending Out-of-Band web approval requests from Warpgate (`GET /@warpgate/api/auth/web-auth-requests` backed by WebSocket updates on `/@warpgate/api/auth/web-auth-requests/stream` with clean reconnect backoff and teardown on logout/unmount) and be able to approve or reject them directly above the target catalog.

#### Scenario: Pending web approval request arrives in real time
- **WHEN** the user is authenticated and Warpgate emits a message on `/@warpgate/api/auth/web-auth-requests/stream`
- **THEN** the portal reloads `GET /@warpgate/api/auth/web-auth-requests`
- **AND** renders a prominent OUDS-styled approval banner/card list above the target catalog displaying the protocol badge, `identification_string`, client `address`, and relative/formatted `started` timestamp

#### Scenario: User approves or rejects a web approval request
- **WHEN** the user clicks **Approve once** (`"Once"`), **Approve for target** (`"Target"`), **Approve all** (`"AllTargets"`), or **Reject** on a pending request
- **THEN** the portal disables that request's action buttons while submitting to `POST /@warpgate/api/auth/state/{id}/approve` (with JSON `{ scope }`) or `POST /@warpgate/api/auth/state/{id}/reject`
- **AND** **Approve for target** and **Approve all** (with the caching grace window hint) are shown only when `web_approval_caching_grace_seconds > 0`
- **AND** HTTP `404` responses (already resolved/expired requests) are handled gracefully by refreshing the list, while other errors display an OUDS negative alert

### Requirement: Native Warpgate browser client launch links in connection modal
When `info.web_clients_enabled` is true, the connection modal MUST present an explicit same-origin Warpgate browser launch link for `Ssh` (`/@warpgate/#/web-ssh/start/{encoded id}`) and `Rdp`/`Vnc` (`/@warpgate/#/web-desktop/start/{encoded id}`) targets in a safe new tab (`target="_blank" rel="noopener noreferrer"`), while retaining native instructions. No link SHALL be rendered when disabled or for other protocols.

#### Scenario: SSH target opened with web clients enabled
- **WHEN** `info.web_clients_enabled` is `true` and the user opens the connection modal for an `Ssh` target with id `ssh/prod#42`
- **THEN** the modal displays an explicit **Launch Web SSH** link with `href="/@warpgate/#/web-ssh/start/ssh%2Fprod%2342"`, `target="_blank"`, and `rel="noopener noreferrer"`
- **AND** the native SSH and SFTP copyable instructions remain visible in the modal

#### Scenario: RDP or VNC target opened with web clients enabled
- **WHEN** `info.web_clients_enabled` is `true` and the user opens the connection modal for an `Rdp` or `Vnc` target with id `desk/box#7`
- **THEN** the modal displays an explicit **Launch Web Desktop** link with `href="/@warpgate/#/web-desktop/start/desk%2Fbox%237"`, `target="_blank"`, and `rel="noopener noreferrer"`
- **AND** the native RDP or VNC connection instructions remain visible in the modal

#### Scenario: Web clients disabled or unsupported protocol opened
- **WHEN** `info.web_clients_enabled` is `false` (or omitted) for an `Ssh`/`Rdp`/`Vnc` target, OR the user opens a `Postgres`, `MySql`, or `Kubernetes` target
- **THEN** the modal does not render any `/@warpgate/#/web-ssh/start/` or `/@warpgate/#/web-desktop/start/` link
- **AND** the native client instructions (or unavailable listener explanation if the protocol port is disabled) remain visible

### Requirement: Advertised port gating for native connection instructions
The connection modal MUST treat `null`, omitted, or invalid entries in `GatewayInfo.ports` as disabled or unadvertised native protocol listeners: it MUST NEVER invent fallback ports or render runnable commands for disabled protocols, and MUST display an unavailable explanation while preserving browser client launches when `info.web_clients_enabled` is true.

#### Scenario: Native protocol port is advertised in GatewayInfo
- **WHEN** `GatewayInfo.ports` advertises a valid port for `Ssh`, `Postgres`, `MySql`, `Kubernetes`, `Rdp`, or `Vnc` (including non-default ports)
- **THEN** the connection modal renders copyable instructions using the exact advertised port and gateway host without substituting hardcoded fallback ports

#### Scenario: Native protocol port is null or omitted in GatewayInfo
- **WHEN** `GatewayInfo.ports` has `null`, omitted, or invalid port values for `Ssh`, `Postgres`, `MySql`, `Kubernetes`, `Rdp`, or `Vnc`
- **THEN** the connection modal displays a protocol-specific unavailable explanation and renders no runnable CLI commands, code blocks, or invented fallback ports (`2222`, `55432`, `33306`, `8443`, `33389`, `55900`)
- **AND** when `info.web_clients_enabled` is `true` for `Ssh`, `Rdp`, or `Vnc`, the modal preserves the **Launch Web SSH** or **Launch Web Desktop** browser launch link

### Requirement: Gateway host precedence and POSIX shell quoting for native commands
Native protocol instructions MUST resolve the gateway host from `info.external_hosts[protocol]`, then `info.external_host`, then the browser hostname fallback, and MUST NEVER use `target.external_host`. Generated SSH/SFTP, PostgreSQL, MySQL, and FreeRDP commands MUST POSIX shell-quote every untrusted dynamic argument while preserving intended semantics.

#### Scenario: Target external_host differs while gateway host is advertised
- **WHEN** a native target (`Ssh`, `Postgres`, `MySql`, `Kubernetes`, `Rdp`, or `Vnc`) carries `target.external_host` pointing to a different HTTP target host and `GatewayInfo` advertises `external_hosts[protocol]` or `external_host`
- **THEN** the connection modal uses `info.external_hosts[protocol]` if present, otherwise `info.external_host`, and otherwise the browser hostname fallback
- **AND** never substitutes `target.external_host` into any native protocol endpoint or command

#### Scenario: Untrusted dynamic inputs contain shell metacharacters or leading dashes
- **WHEN** username, target name, gateway hostname, or database name contains quotes, command substitutions (`$(...)` or backticks), variable expansions, separators, newlines, or leading dashes
- **THEN** generated SSH/SFTP, PostgreSQL (`psql`), MySQL (`mysql`), and FreeRDP (`xfreerdp`) commands POSIX single-quote every untrusted dynamic argument and separate positional destinations or database flags safely
- **AND** executing the generated command in POSIX `/bin/sh` preserves exact intended client arguments without executing injected syntax

### Requirement: Kubernetes API endpoint and kubeconfig guidance
For `Kubernetes` targets with an advertised port, the connection modal MUST present the URL strictly as the Kubernetes API server endpoint (never a downloadable kubeconfig), MUST NOT claim a bare `kubectl` command works, MUST state that OIDC or approved configured credentials are required without claiming non-OIDC certificate/ticket guarantees under external AuthZEN, and MUST direct users to native Warpgate target instructions (`/@warpgate/`).

#### Scenario: Kubernetes target opened with advertised Kubernetes port
- **WHEN** `GatewayInfo.ports.kubernetes` advertises a valid port and the user opens a `Kubernetes` target
- **THEN** the connection modal displays the copyable `https://{host}:{port}/{encodedName}` value strictly labeled as the **Kubernetes API server endpoint** (not as a clickable download link or downloadable kubeconfig)
- **AND** it omits any bare `kubectl --server=...` command
- **AND** it explains that `kubectl` requires authentication credentials in a kubeconfig using OIDC (for example via `kubelogin`) or other approved credentials configured for the gateway policy, avoids claiming non-OIDC client certificate or access ticket guarantees under external AuthZEN, and directs the user to native Warpgate target instructions (`/@warpgate/` in a safe new tab) to obtain a kubeconfig

### Requirement: Native-matching OOB approval scope selection and concurrency
For each pending OOB approval request, when `web_approval_caching_grace_seconds` is at least 1 whole second (`>= 1`, floored), the portal MUST default absent selections to `Target` with `Once`/`Target`/`AllTargets` choices, explain cached scopes, and warn on `AllTargets`; invalid runtime selections or grace `< 1` whole second MUST fail closed to `Once`. Per-request selections, concurrency locks, and API scopes MUST be preserved.

#### Scenario: Pending approval request has caching grace window of at least 1 whole second
- **WHEN** a pending approval request has `web_approval_caching_grace_seconds: 300` (or a fractional value `>= 1` such as `1.9`, normalized via `Math.floor` to `1` whole second)
- **THEN** the request displays an explicit per-request scope selector offering `Once`, `Target`, and `AllTargets`, with an explanation of cached approval behavior using the floored whole-second grace window
- **AND** `Target` is selected by default when no selection is set so submitting without changing scope sends `POST /@warpgate/api/auth/state/{id}/approve` with `{ "scope": "Target" }`
- **AND** selecting `AllTargets` displays a clear warning alert explaining broad automatic approval across all targets for the grace window before sending `{ "scope": "AllTargets" }`
- **AND** selecting `Once` sends `{ "scope": "Once" }`

#### Scenario: Pending approval request has invalid runtime selection or sub-second/zero/absent grace window
- **WHEN** a pending approval request has `web_approval_caching_grace_seconds` less than 1 whole second (`0`, negative, sub-second fractional `< 1` such as `0.5` or `0.99`, `null`, omitted, or non-finite), OR receives an unrecognized non-`undefined` runtime scope selection
- **THEN** approval fails closed to `Once` and sends `POST /@warpgate/api/auth/state/{id}/approve` with `{ "scope": "Once" }`
- **AND** when grace is less than 1 whole second or absent, the portal does not present `Target` or `AllTargets` choices or `0s` grace labels

#### Scenario: Multiple pending approval requests handled concurrently
- **WHEN** two pending approval requests are displayed simultaneously
- **THEN** each request maintains its own independent scope selection across list refreshes
- **AND** submitting one request disables only that request's controls while the other request remains interactive

### Requirement: Accurate AuthZEN 403 OIDC SSO re-login classification
HTTP `403` responses whose extracted server message string (from plain text, JSON string, or JSON object message fields) conservatively matches known missing, expired, or required OIDC SSO authentication errors MUST set `requiresRelogin: true` so the portal offers SSO re-login. Ordinary HTTP `403` authorization policy denials MUST remain `requiresRelogin: false`.

#### Scenario: Backend returns 403 requiring OIDC SSO authentication
- **WHEN** `GET /@warpgate/api/targets` returns HTTP `403` with plain-text, JSON string, or JSON object body `"OIDC SSO authentication is required to list AuthZEN-governed targets"`
- **THEN** the API client extracts the message string cleanly and maps it to `GatewayApiError` with `status: 403`, `kind: 'forbidden'`, `requiresRelogin: true`, and preserves the backend message in `detail`
- **AND** the UI offers the **Sign in again** SSO re-login action

#### Scenario: Backend returns an ordinary 403 authorization policy denial
- **WHEN** `GET /@warpgate/api/targets` returns HTTP `403` with an ordinary policy denial body such as `"Access denied by AuthZEN policy"`, `"Access denied: policy requires OIDC group admins"`, `{"message":"Access denied","requires_oidc":false}`, `"Permission denied for OIDC user alice@example.com"`, or `"OIDC user alice@example.com does not have required role admin"`
- **THEN** the API client maps it to `GatewayApiError` with `status: 403`, `kind: 'forbidden'`, and `requiresRelogin: false`
- **AND** the UI displays the authorization policy denial without offering an erroneous SSO re-login prompt
