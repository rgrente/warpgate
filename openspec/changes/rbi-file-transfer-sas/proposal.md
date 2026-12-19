# Proposal: RBI Controlled File Transfer Staging Sas (`2.3`)

## Why

Today on `integration/v032`, `RemoteBrowserTransferPolicy` exposes boolean `upload` and `download` flags (both `false` by default) that toggle Chromium managed policies and CDP hooks, but provides no controlled staging path between the operator's workstation and the isolated Kata microVM:
- Because Kata microVMs boot with **zero host bind mounts** (`shared_fs = "none"`, immutable read-only rootfs), enabling `upload: true` leaves Chromium unable to access workstation files, and enabling `download: true` traps files inside the guest's ephemeral tmpfs.
- Privileged administration frequently requires tightly governed file exchanges (uploading TLS certificates, firmware/config bundles, or license files; downloading diagnostic archives, CSV exports, or audit PDFs) with mandatory size limits, content-based MIME allowlisting, cryptographic SHA-256 audit trails, and optional antivirus/DLP scanning via ICAP (RFC 3507) before any bytes cross the trust boundary.

This proposal specifies a **Warpgate-resident controlled file transfer staging area ("sas")** that preserves Kata's zero-host-bind-mount and zero-guest-NIC isolation by transferring staged files exclusively over an authenticated `vsock:3131` (or remote QUIC `0x05`) stream after passing Warpgate's streaming inspection pipeline.

## Target Stream & Git Lineage

- **Target stream**: `rgrente/warpgate` (`origin`) converged `v0.32.0+` integration lineage (`integration/v032`, baseline `b6e07328` including Lot `2.1` `rbi-egress-auth`), implemented on an isolated feature branch (`feat/rbi-file-transfer-sas`) branched from `integration/v032` (after `2.2` so transfer SHA-256 events integrate into RBI session recordings).
- **Upstream & PR #3090 boundary**: Strictly fork-only (`origin`). **Zero writes to `warp-tech/warpgate` (`upstream`)** and **no modifications to Draft PR #3090** (`origin/feat/authzen-native-admission`).

## What Changes

- Extend `RemoteBrowserTransferPolicy` (`warpgate-common/src/config/target.rs`) with `file_transfer: RemoteBrowserFileTransferPolicy` (per-target `max_file_size_bytes`, `max_session_total_bytes`, `max_files_per_session`, explicit `allowed_mime_types` allowlist with no `*/*` wildcard, and optional named `icap_profile: Option<String>`).
- Add operator-managed global ICAP scanner profiles (`IcapScannerConfig` in Warpgate server config, not arbitrary per-target URLs, preventing target editors from abusing ICAP as an SSRF primitive), supporting `icap://` and `icaps://` (TLS + custom CA) with strict fail-closed defaults.
- Implement a **Warpgate-resident File Transfer Sas** (`warpgate-rbi/src/file_transfer.rs`) with disk-backed session-scoped staging (`0700` dir / `0600` files, wiped unconditionally on transfer completion, rejection, session close, revocation, and startup orphan sweep):
  - **Streaming hard size cap** + cumulative session byte/file count quotas (enforced on actual streamed bytes, never trusting `Content-Length`).
  - **Streaming SHA-256 digest** (`sha2::Sha256`) computed over the exact verified bytes.
  - **Content-based MIME sniffing + allowlist enforcement** (magic bytes + strict UTF-8/text validation; rejects spoofed extensions, executable binaries disguised as text/images, and unlisted MIME types; empty allowlist fails closed).
  - **Optional RFC 3507 ICAP scan** (`warpgate-rbi/src/icap.rs`, `RESPMOD` with synthetic HTTP encapsulation, bounded timeouts, fail-closed on infection, unexpected modification, or scanner unavailability).
- Add a privilege-separated guest-to-host file transfer stream (`vsock:3131` local / `RemoteStreamKind::FileTransferTunnel = 0x05` on remote QUIC+mTLS brokers) in `warpgate-rbi-broker` and `warpgate-rbi-guest`, using guest-internal tmpfs staging (`/run/warpgate-rbi-guest/sas/{in,out}`) with `O_NOFOLLOW`, flat UUID paths, and immediate unlink—keeping Chromium UID 1000 with `AF_VSOCK` denied and **zero host bind mounts**.
- Wire CDP upload/download flows (`warpgate-rbi/src/cdp.rs`, `manager.rs`):
  - **Upload**: Keep `Page.setInterceptFileChooserDialog(true)` enabled even when `upload: true` so native guest dialogs never open; forward `FileChooserRequested` to `WebRbi.svelte`, inspect the uploaded file in Warpgate's sas, stream verified bytes into `/run/warpgate-rbi-guest/sas/in/<transfer_id>/<safe_name>` (`0444`), and attach via `DOM.setFileInputFiles`.
  - **Download**: Configure `Browser.setDownloadBehavior { behavior: "allowAndName", downloadPath: "/run/warpgate-rbi-guest/sas/out", eventsEnabled: true }` when `download: true`; on `Browser.downloadProgress(completed)`, pull via `vsock:3131` (and unlink in guest), inspect in Warpgate's sas, notify `WebRbi.svelte` (`DownloadReady`), and serve via an owner-authenticated endpoint with hardened anti-XSS/sniffing headers (`Content-Disposition: attachment`, `Content-Type: application/octet-stream`, `X-Content-Type-Options: nosniff`, `CSP: default-src 'none'; sandbox`, `Cache-Control: no-store`).
- Emit secret-free audit events (`rbi_file_transfer_allowed`, `rbi_file_transfer_blocked` carrying `direction`, `transfer_id`, `sha256`, `size_bytes`, `detected_mime`, `icap_status`, `reason`) and emit matching `PolicyEvent` entries into `2.2` RBI Session Recordings when active.

## Capabilities

### New Capabilities

- `rbi-file-transfer-sas`: controlled bidirectional file-transfer staging area between operator workstations and isolated RBI microVMs with streaming size/quota enforcement, content-based MIME allowlisting, SHA-256 auditing, and optional fail-closed ICAP scanning.

### Modified Capabilities

- None promoted directly; builds on canonical `remote-browser-access`, `remote-rbi-broker`, and `rbi-egress-auth` plus active `rbi-session-recording` while keeping `upload: false` and `download: false` disabled by default.

## Out of Scope

- Content Disarm & Reconstruction (CDR / PDF/Office flattening/rewriting) or built-in embedded antivirus engines inside the Warpgate process.
- Drag-and-drop filesystem access (`FileSystemReadBlockedForUrls`/`FileSystemWriteBlockedForUrls` remain `["*"]`).
- Archive recursive inspection / nested zip bomb decompression inside Warpgate (delegated to external ICAP AV/DLP scanners when archives are allowlisted; operators should not allowlist `application/zip` without an ICAP profile).
- Comprehensive DLP claims (visual exfiltration, copy-paste if enabled, or exfiltration through allowlisted origins remain documented residual risks).
- Any modification to `warp-tech/warpgate` (`upstream`) or Draft PR #3090.

## Impact

- `warpgate-common`: `RemoteBrowserFileTransferPolicy`, global `IcapScannerConfig` / profile definitions, validation, config JSON schema.
- `warpgate-rbi`: `file_transfer.rs` (staging area, quotas, SHA-256, magic-byte MIME sniffer), `icap.rs` (RFC 3507 client), `protocol.rs` (`FileChooserRequested`, `DownloadReady`, `FileTransferError`), `cdp.rs` (`DOM.setFileInputFiles`, `Browser.downloadProgress`), `manager.rs`, `audit.rs`.
- `warpgate-rbi-broker`: `vsock:3131` bridge, `RemoteStreamKind::FileTransferTunnel = 0x05`, `warpgate-rbi-guest` `/run/warpgate-rbi-guest/sas/{in,out}` handler, guest OCI supply-chain rebuild.
- `warpgate-protocol-http`: `/@warpgate/api/web-rbi/sessions/:session_id/transfers/upload` (`POST`) and `/@warpgate/api/web-rbi/sessions/:session_id/transfers/:transfer_id` (`GET`), with owner check, CSRF/control-plane host check, and cross-node `proxy_or_serve`.
- `warpgate-web`: `WebRbi.svelte` file chooser upload modal & download tray, `Options.svelte` file transfer policy editor, OpenAPI & TS client regeneration.
