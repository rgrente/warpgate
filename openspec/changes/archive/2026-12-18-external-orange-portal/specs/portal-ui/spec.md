# Portal UI Specification

## ADDED Requirements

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
Authenticated users MUST see their authorized targets grouped/filterable by protocol and group, with explicit handling of session/AuthZEN errors (`401`, `403`, `500`, `503`).

#### Scenario: Targets loaded successfully
- **WHEN** `GET /@warpgate/api/targets` returns `200 OK`
- **THEN** targets are rendered in OUDS cards with search, protocol filter chips, group badges, and local favorites (`wgPortalFavorites`)

#### Scenario: AuthZEN or session error returned
- **WHEN** `GET /@warpgate/api/targets` returns `401`, `403`, `500`, or `503`
- **THEN** the portal displays an OUDS alert explaining the failure (expired/missing OIDC session with re-login CTA, or AuthZEN/PDP error) instead of crashing or showing a blank screen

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
