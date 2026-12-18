# Proposal: External Orange Portal UI for Warpgate (`warpgate-portal`)

## Why
Theming `warpgate-web` in-place constrains the user experience to Sveltestrap's generic bastion layout and creates rebase debt on every Warpgate upstream update. Building a standalone, user-facing portal from scratch with **OUDS Web** (`@ouds/web-common` + `@ouds/web-orange`) behind a reverse proxy delivers a native Orange enterprise portal UX while keeping Warpgate's AuthZEN enforcement, OIDC session provenance (`VerifiedOidcClaims`), RBI isolation, and Admin UI untouched.

## What Changes
- Create a standalone **Svelte 5 + Vite + TypeScript + OUDS Web** frontend project (`warpgate-portal`) mounted at `/portal/`.
- Provide a **reverse-proxy configuration** (Caddyfile + Vite dev proxy) that serves `/portal/*` statically and proxies `/@warpgate/*`, `/_warpgate/*`, and `/*` (HTTP target proxy + WebSockets) to Warpgate (`https://127.0.0.1:18890`) under the same HTTPS origin.
- Implement the user portal flows against Warpgate's Gateway HTTP API:
  - Session & SSO discovery (`/api/info`, `/api/sso/providers`) with OIDC redirect (`next=/portal/`).
  - Target catalog (`/api/targets`) with search, protocol/group filters, local favorites, and AuthZEN-aware error states (401/403/503).
  - Target launching: HTTP proxy in new tab, RBI (`RemoteBrowser`) in dedicated Warpgate tab (`/@warpgate/#/web-rbi/start/<id>`), and native connection instructions (SSH/K8s/Postgres/MySQL/RDP/VNC) with OOB web approval awareness.
  - Light/dark theme switcher (`data-bs-theme`) and clean logout (`/api/auth/logout`).

## Impact
- **Zero Rust / `warpgate-web` fork**: Warpgate (`feat/rbi-authzen`) runs unmodified behind the reverse proxy.
- **AuthZEN & RBI preserved**: Same-origin cookie ensures `VerifiedOidcClaims` and CSRF protections remain intact; RBI sessions still run in Warpgate's dedicated tab with strict WebSocket/CSP isolation.
