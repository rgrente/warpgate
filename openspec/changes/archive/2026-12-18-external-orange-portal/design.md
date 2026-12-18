# Design: External Orange Portal (`warpgate-portal`)

## Architecture Overview

```text
Browser (HTTPS same-origin)
  ├── /portal/*          ──▶ Reverse Proxy ──▶ Static OUDS Web SPA (warpgate-portal/dist)
  ├── /@warpgate/*       ──▶ Reverse Proxy ──▶ Warpgate (API, SSO, WebRbi, WebSSH, Admin)
  ├── /_warpgate/*       ──▶ Reverse Proxy ──▶ Warpgate (control-plane alias)
  └── /* (targets)       ──▶ Reverse Proxy ──▶ Warpgate HTTP target proxy (catchall)
```

### Why `/portal/` on the same origin (instead of `/` or a separate domain)
1. **No collision with Warpgate HTTP target proxy**: Warpgate's `catchall.rs` uses `/` for proxied HTTP targets (`?warpgate-target=...` or subdomain host). Mounting the portal at `/portal/` (Vite `base: '/portal/'`) leaves `/` completely free for Warpgate. (Subdomain `external_host` is recommended for HTTP targets whose upstream apps themselves use `/portal/*`.)
2. **AuthZEN OIDC session compatibility**: `warpgate-protocol-http/src/authzen_admission.rs` requires a server-side browser session cookie bound to `VerifiedOidcClaims` (API tokens and cross-origin requests are rejected). Same-origin `/portal/` + `/@warpgate/` shares the `HttpOnly` session cookie natively with zero CORS/CSRF/`SameSite` friction.
3. **RBI isolation**: RemoteBrowser (`RemoteBrowser`) sessions require recent web authentication and an authenticated WebSocket upgrade (`/@warpgate/api/web-rbi/sessions/{id}/stream`). The portal opens RBI targets in a new tab (`noopener`) pointing to `/@warpgate/#/web-rbi/start/{id}` (gated on `info.web_clients_enabled`), never inside an `<iframe>`.

## Frontend Stack & OUDS Web Integration
- **Framework**: Svelte 5 + TypeScript + Vite (matching Warpgate's ecosystem, lightweight bundle).
- **Design System**: `@ouds/web-common@1.6.0` + `@ouds/web-orange@1.6.0`.
- **Self-hosted privacy**: Set `$custom-font-cdn-urls: ();` before importing `@ouds/web-orange/scss/ouds-web-bootstrap` and override `#{$ouds-root-selector}::after { content: none; background-image: none; }` so no outbound requests are made to `assets.orange.com`.
- **Theme**: `data-bs-theme="light" | "dark"` on `document.documentElement`, persisted in `localStorage` under `wgPortalTheme` (avoiding collision with proxied apps' `theme` keys).

## API Contract (Warpgate Gateway API)
- `GET /@warpgate/api/info` → `{ username, admin_permissions, external_host, ports, web_clients_enabled, local_logout_disabled, authorized_via_sso_with_single_logout, authorized_via_ticket, needs_mfa_setup, ... }`
- `GET /@warpgate/api/sso/providers` → list of SSO providers (`name`, `label`, `kind`)
- `GET /@warpgate/api/sso/providers/{name}/start?next=/portal/` → returns `200 JSON { url }`; portal navigates via `window.location.assign(url)`
- Logout: if `local_logout_disabled || authorized_via_sso_with_single_logout`, call `POST /@warpgate/api/sso/logout` and redirect to returned `{ url }`; otherwise `POST /@warpgate/api/auth/logout`
- `GET /@warpgate/api/targets?search=...` → list of `{ id, name, description, kind, external_host, default_http_path, default_database_name, group }`. Note: on `feat/rbi-authzen`, AuthZEN `ConfigError` (`MissingIdentity`, expired OIDC, `SearchFailed`) currently returns HTTP `500` (while `401` is unauthenticated session and `403`/`503` may be returned defensively).
- `GET /@warpgate/api/auth/web-auth-requests` → list of pending Out-of-Band web approval requests (`{ id, protocol, address, started, state, identification_string, web_approval_caching_grace_seconds }`), where `identification_string` is the out-of-band security key / verification code. Gated on `username && !authorized_via_ticket && !needs_mfa_setup`; HTTP `401` triggers re-login and HTTP `403`/`404` are treated as terminal unsupported/forbidden states for the session.
- `WS /@warpgate/api/auth/web-auth-requests/stream` → WebSocket notification stream that triggers a refresh of `GET /@warpgate/api/auth/web-auth-requests`, with exponential backoff reconnect and teardown on unmount, logout, or terminal `401`/`403`/`404`.
- `POST /@warpgate/api/auth/state/{id}/approve` → approve a pending web auth request with JSON body `{ scope: "Once" | "Target" | "AllTargets" }` (`"Target"` and `"AllTargets"` offered only when `web_approval_caching_grace_seconds > 0`).
- `POST /@warpgate/api/auth/state/{id}/reject` → reject a pending web auth request (HTTP `404` on approve/reject indicates an already-resolved/expired request and refreshes the pending list).

## Reverse Proxy Requirements (`deploy/Caddyfile` + `warpgate.yaml`)
- `warpgate.yaml`: `http.trust_x_forwarded_headers: true`, `http.external_host`, `http.external_port`, and bind Warpgate to loopback (`127.0.0.1:18890`) so client-supplied `X-Forwarded-*` headers cannot bypass the proxy.
- `deploy/Caddyfile`:
  - `/portal/*`: serve static SPA with scoped fallback (`try_files {path} /portal/index.html`) and explicit security headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`).
  - `/@warpgate/*`, `/_warpgate/*`, `/*`: reverse proxy to `https://127.0.0.1:18890` (`tls_insecure_skip_verify` for self-signed loopback cert or CA trust), preserving `Host`, stripping/overwriting untrusted `X-Forwarded-*`, and supporting WebSockets without short idle timeouts.
