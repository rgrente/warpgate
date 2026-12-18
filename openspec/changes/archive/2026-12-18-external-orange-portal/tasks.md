# Tasks: External Orange Portal (`warpgate-portal`)

## 1. Project & Reverse Proxy Setup
- [x] 1.1 Scaffold Vite + Svelte 5 + TypeScript project in `/srv/data/projects/warpgate-portal/` with `base: '/portal/'` and Vite dev proxy scoped to `/@warpgate` and `/_warpgate`.
- [x] 1.2 Install `@ouds/web-common@1.6.0` and `@ouds/web-orange@1.6.0`, configure SCSS with `$custom-font-cdn-urls: ();` and suppress `:root::after` pixel tracker.
- [x] 1.3 Add `deploy/Caddyfile` (SPA fallback scoped to `/portal/*`, security headers, loopback TLS upstream `https://127.0.0.1:18890`, WebSocket support) and `README.md` documenting `warpgate.yaml` (`trust_x_forwarded_headers: true`, `external_host`, `external_port`).

## 2. Gateway API Client & Auth Flow
- [x] 2.1 Implement typed Gateway API wrapper (`src/lib/api.ts`) for `/@warpgate/api/info`, `/api/sso/providers`, `/api/sso/providers/{name}/start`, `/api/auth/logout`, `/api/sso/logout`, `/api/targets`, and real-time Web Approval endpoints (`/api/auth/web-auth-requests`, `/api/auth/state/{id}/approve`, `/api/auth/state/{id}/reject`, and WS stream URL) with structured error mapping (`401`, `403`, `500`, `503`).
- [x] 2.2 Implement OUDS-branded Login view (`src/components/LoginView.svelte`) supporting SSO login (`GET .../start?next=/portal/` -> `location.assign(url)`).

## 3. Portal Catalog, Launchers & Theme
- [x] 3.1 Implement OUDS header (`src/components/Header.svelte`) with Orange brand, user badge, Admin link (when `admin_permissions` present), Light/Dark toggle (`wgPortalTheme`), and Logout (local + SSO single logout).
- [x] 3.2 Implement Target Catalog (`src/components/TargetCatalog.svelte`) with search, protocol filter pills, favorites (`wgPortalFavorites`), HTTP (`default_http_path`) / RBI (`/@warpgate/#/web-rbi/start/{id}` gated on `web_clients_enabled`) launchers, and native target connection instructions modal (`src/components/ConnectionModal.svelte`).
- [x] 3.3 Implement real-time Web Approval banner/card list (`src/components/ApprovalRequests.svelte`) wired into `src/App.svelte` for authenticated sessions, using `/@warpgate/api/auth/web-auth-requests/stream` with reconnect backoff, `Once`/`Target`/`AllTargets` approval actions (grace window gated on `web_approval_caching_grace_seconds > 0`), Reject action, graceful 404 refresh, and OUDS error feedback.
- [x] 3.4 Verify `npm run check`, `npm run build`, and `openspec validate --strict external-orange-portal` pass with 0 errors and no outbound `assets.orange.com` font URLs in `dist/`.
