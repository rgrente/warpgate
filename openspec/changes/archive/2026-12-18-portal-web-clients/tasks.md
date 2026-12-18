# Tasks: Native Web Clients, OOB Approval Scope Selection, and AuthZEN 403 Resync Classification

## 1. Native Warpgate Browser Client Launch Links & Truthful Native Instructions
- [x] 1.1 Implement pure web-client launch resolver (`src/lib/webClients.ts`) mapping `Ssh` to `/@warpgate/#/web-ssh/start/{encoded id}` and `Rdp`/`Vnc` to `/@warpgate/#/web-desktop/start/{encoded id}`, gated on `info.web_clients_enabled`.
- [x] 1.2 Implement pure native connection instruction resolver (`src/lib/connectionInstructions.ts`) aligned with Warpgate `PortsInfo` and native `ConnectionInstructions`: resolve gateway hosts strictly via `info.external_hosts[protocol]` -> `info.external_host` -> browser fallback (never `target.external_host`), POSIX shell-quote untrusted dynamic arguments in SSH/SFTP, PostgreSQL, MySQL, and FreeRDP commands, treat `null`/omitted/invalid ports as disabled/not advertised without fallback ports or runnable commands, preserve Web SSH / Web Desktop launches, and for Kubernetes show only the Kubernetes API server endpoint with OIDC/configured-credential guidance (avoiding non-OIDC certificate/ticket guarantees under external AuthZEN) linking to native Warpgate target instructions (`/@warpgate/`).
- [x] 1.3 Render explicit safe new-tab (`target="_blank" rel="noopener noreferrer"`) browser launch callout, unavailable native listener alerts, and Kubernetes kubeconfig guidance in `src/components/ConnectionModal.svelte` (styled in `src/styles/main.scss`).

## 2. Native-Matching OOB Approval Scope Selection
- [x] 2.1 Extract pure approval scope helpers (`src/lib/approvals.ts`) defaulting absent selections to `Target` when `web_approval_caching_grace_seconds` is at least 1 whole second (`>= 1`, flooring fractional values), failing closed to `Once` on invalid runtime selections or `< 1` whole second / absent grace, explaining cached scopes, and pruning per-request selections.
- [x] 2.2 Update `src/components/ApprovalRequests.svelte` with per-request scope radio selection (`Target` default when grace `>= 1` whole second; `Once`-only when `< 1` or absent), cached scope explanation, a clear warning alert for `AllTargets`, and preserved per-request concurrency locks and API scopes (`Once`, `Target`, `AllTargets`).

## 3. AuthZEN 403 Resync Error Classification
- [x] 3.1 Update `extractServerMessage`, `indicatesMissingOrExpiredOidcIdentity`, and `mapHttpError` in `src/lib/api.ts` to parse JSON string responses cleanly and match known backend OIDC SSO requirement messages conservatively against the extracted string only so ordinary policy denials (including `"Access denied: policy requires OIDC group admins"` and `{"message":"Access denied","requires_oidc":false}`) remain `requiresRelogin: false`.

## 4. Automated Tests, Docs & Validation
- [x] 4.1 Add automated unit and Svelte SSR component tests (`tests/web-clients.test.ts`, `tests/connection-instructions.test.ts`, `tests/approvals.test.ts`, `tests/approval-requests.test.ts`, `tests/error-classification.test.ts`) and wire `npm test` in `package.json` without modifying shared `node_modules`.
- [x] 4.2 Update `README.md` and OpenSpec change artifacts (`openspec/changes/portal-web-clients/`, `openspec/changes/external-orange-portal/`).
- [x] 4.3 Run `npm test`, `npm run check`, `npm run build`, and `npx -y @fission-ai/openspec validate --all --strict` with zero errors.
