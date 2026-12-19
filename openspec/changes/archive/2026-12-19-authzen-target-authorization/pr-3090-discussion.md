# Upstream discussion: AuthZEN draft PR #3090

Snapshot checked 2026-12-15. This is a local discussion note, not an upstream decision or an instruction to change the prototype. The separate Kubernetes/RBI challenge and delayed-approval security signal are recorded in `/srv/data/projects/warpgate-rbi-poc/openspec/changes/stack-kubernetes-integration/`; defer those topics for this discussion, not their eventual investigation.

## What was actually said
- [PR #3090](https://github.com/warp-tech/warpgate/pull/3090) remains open and draft, headed by `bbe91c9b7ad9564f46cfffe1054eef32c2a09ae8` at the time checked. It is an AI-assisted reference for issue #3022, not an accepted upstream design.
- [Eugeny's comment](https://github.com/warp-tech/warpgate/pull/3090#issuecomment-7715536173) expresses interest in AuthZEN but criticizes environment-variable configuration, placement of checks and the size of the diff. He says he intends to review it and then work on it himself. He did not choose a design or commit to a delivery date.
- [Romain's reply](https://github.com/warp-tech/warpgate/pull/3090#issuecomment-7726563172) already asks all three questions: freshness of IdP claims and refresh, value of hybrid mode, and whether AuthZEN should require OIDC rather than allow local identities. It also explains the need for optional IdP attribute forwarding. No further upstream reply was present when checked. Do not repost the same questions without a reason or explicit approval.

## Design questions, not decisions

### Identity, attributes and freshness
- A relationship-backed PDP *can* decide from a stable, correctly mapped principal if relationships are synchronized on the PDP side; that does not make synchronization, caching, deletion/offboarding, session lifetime or revocation instantaneous. Stateless/attribute policies and contextual relations may instead require verified current attributes from Warpgate. These are policy/deployment choices, not a strict one-to-one classification of products as stateful or stateless; OpenFGA can also evaluate contextual information.
- `iss` + `sub` disambiguation, multi-tenant namespace and the mapping into the PDP's actual subject key require an explicit contract. `sub` alone can collide between issuers; a username alone can be renamed or reused.
- The PR branch's `warpgate-sso/src/sso.rs` performs code exchange and calls UserInfo during login; `warpgate-sso/src/request.rs` builds its `VerifiedOidcClaims` from verified ID-token claims, explicitly not UserInfo. Source inspection is not proof of a later refresh path or of real IdP behavior. The user already noted refresh is not handled by the prototype.
- Refresh-token issuance, offline access, ID-token claims on refresh and UserInfo claims vary by provider, scopes and configuration; neither refresh nor UserInfo alone guarantees updated groups. A fresh UserInfo response must be bound to the authenticated subject and suitable authorization context before trusting its attributes. Storage, rotation, revocation and failure handling of refresh credentials introduce security and operational work and might be separate scope.
- Keep distinct policy freshness, identity/claim freshness, authentication session freshness, and revocation of already-open sessions.

### Local identity and protocol coverage
- A persisted mapping from a local account to an external principal is a possible design, not proof that SSH keys, MySQL or other non-browser clients can safely bypass web approval. Define authentication strength, account linking and provisioning, collision/reuse protection, offboarding and per-protocol entrypoints; test the actual resulting flow. Distinguish the PDP's authorization from authentication and MFA requirements. A newly proposed non-OIDC path has not been accepted by maintainers or tested here.

### Local / hybrid / external
- In the prototype, `local` uses Warpgate target roles, `hybrid` requires local AND PDP authorization, `external` delegates target access to the PDP while bastion administration remains separate. Hybrid adds policy-source, listing, diagnostics, administration and revocation complexity; it can also serve explicit defense-in-depth or migration requirements. The choice of v1 scope belongs to the maintainer; `local` versus `external` is a possible simplification, not a settled outcome. Adding hybrid later would still require design, code, migration and tests; do not call it trivial.
- Never infer that external target authorization delegates management of Warpgate itself, or silently fall back to local allows when the PDP fails.

## Follow-up
- Wait for Eugeny's response and offer concrete use cases or targeted evidence if requested. No new comment, PR, code change or production configuration change is authorized by this note.
- If asked for examples, distinguish PDP-held entitlements with a verified mapped principal from forwarded IdP attributes, and state actual freshness/revocation needs for each.
- This note supersedes old status statements in `upstream-plan.md` saying no PR or maintainer response existed; those lines are historical, not current status.

## Status Snapshot (2026-12-18 — MEA-29)
- **PR #3090** (`rgrente:feat/authzen-native-admission` @ `bbe91c9b` → `warp-tech:main` @ `4d0ccb5e`) remains `OPEN` (Draft) with no new comment since Romain's reply on 2026-12-15.
- **Merge status**: `CONFLICTING` (`DIRTY`) — 7 commits behind `upstream/main`:
  1. `warpgate-db-migrations/src/lib.rs` (migration number collision: PR #3090's `m00112_approval_oidc_claims` vs upstream PR #3043's `m00112_ssh_timeouts`).
  2. `warpgate-web/src/gateway/lib/openapi-schema.json`.
- **Security audit lag**: PR #3090 predates the 2 security audit commits on `poc/authzen` (`eb009f94`, `75914f92`, 2026-12-14).
- **CI checks**: 16 passed, 2 skipped, 4 failed (`Build / Config schema check` — missing `config-schema.json` regeneration; `Cargo Deny`; `Test / Tests`; `Build / Build (x86_64-windows)`).
- **Decision**: Intentionally left untouched on `origin/feat/authzen-native-admission` to avoid mutating upstream PR #3090 / re-triggering upstream CI while awaiting Eugeny's reply and explicit human confirmation.
