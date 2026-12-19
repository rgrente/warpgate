# Tasks: RBI Controlled File Transfer Staging Sas (`2.3`)

Only mark tasks `[x]` after execution with retained verification evidence.

## Tranche 2.3.a — Config schema, global ICAP profiles & Warpgate-side Sas inspection engine

- [x] Extend `RemoteBrowserTransferPolicy` with `RemoteBrowserFileTransferPolicy` (`max_file_size_bytes`, `max_session_total_bytes`, `max_files_per_session`, `allowed_mime_types`, `icap_profile`) in `warpgate-common/src/config/target.rs`, plus global `IcapScannerConfig` registry in server config, with strict validation (no wildcard MIME, `max_file_size_bytes <= max_session_total_bytes`, profile name regex).
- [x] Implement `warpgate-rbi/src/file_transfer.rs` (`SessionFileSas`, streaming size/quota enforcement, `sha2::Sha256` digest, magic-byte + UTF-8/OOXML MIME sniffer rejecting disguised executables and dangerous extension mismatches, `0700`/`0600` private staging dir, unconditional Drop/close cleanup, and startup orphan sweep).
- [x] Add `rbi_file_transfer_allowed` and `rbi_file_transfer_blocked` secret-free audit events in `warpgate-rbi/src/audit.rs`.
- [x] Add comprehensive unit tests for size-bomb abort, session quota enforcement, spoofed MIME/polyglot/executable rejection, SHA-256 verification, and staging cleanup.

## Tranche 2.3.b — Guest/Broker `vsock:3131` (QUIC `0x05`) channel & CDP wiring

- [x] Add `DEFAULT_FILE_TRANSFER_VSOCK_PORT = 3131` (`vsock.rs`), `RemoteStreamKind::FileTransferTunnel = 0x05` (`protocol.rs`), and local UDS + remote QUIC+mTLS broker bridges in `warpgate-rbi-broker/src/{broker,remote}.rs`.
- [x] Implement host-initiated `StageUpload`, `PullDownload`, and `CleanupUpload` RPCs in `warpgate-rbi-broker/src/guest.rs` (`peer_cid == VMADDR_CID_HOST`, `/run/warpgate-rbi-guest/sas/{in,out}`, `O_NOFOLLOW`, `fstat` `S_ISREG`, flat UUID paths, `0444` upload files, immediate unlink after download pull); update `build_chromium_managed_policy` (`PromptForDownloadLocation: false` when download enabled).
- [x] Wire CDP flows in `warpgate-rbi/src/{cdp,manager,protocol}.rs`:
  - Keep `Page.setInterceptFileChooserDialog(true)` active in both modes; emit `FileChooserRequested` when `upload == true` and attach staged guest path via `DOM.setFileInputFiles`.
  - Configure `Browser.setDownloadBehavior("allowAndName", "/run/warpgate-rbi-guest/sas/out")` when `download == true`; handle `Browser.downloadWillBegin` / `Browser.downloadProgress` (including early `Browser.cancelDownload` on oversized `totalBytes`) and pull completed files via `vsock:3131`.
- [x] Rebuild and supply-chain verify the guest OCI image (`warpgate-rbi-broker/deploy/supply-chain.sh`: 0 fixable CVEs, `seccomp-container.json` / `seccomp-chromium.json` invariants intact).

## Tranche 2.3.c — HTTP Transfer API, `WebRbi.svelte` UI & Recording Integration

- [x] Add `POST /@warpgate/api/web-rbi/sessions/:session_id/transfers/upload` and `GET /@warpgate/api/web-rbi/sessions/:session_id/transfers/:transfer_id` in `warpgate-protocol-http/src/api/web_rbi.rs` with `AuthedSession`, control-plane host/CSRF guard, owner lookup, cross-node `proxy_or_serve`, and hardened anti-XSS download headers (`Content-Disposition: attachment`, `application/octet-stream`, `nosniff`, `CSP: default-src 'none'; sandbox`, `no-store`).
- [x] Emit `RemoteBrowserRecordingItem::PolicyEvent` (direction, SHA-256, size, detected MIME, verdict) into `RemoteBrowserRecorder` (`2.2`) whenever recording is active.
- [x] Update `warpgate-web/src/gateway/WebRbi.svelte` (file-chooser upload prompt + download tray showing SHA-256/size/status) and `warpgate-web/src/admin/config/targets/remote_browser/Options.svelte` (size caps, MIME allowlist editor, ICAP profile selector); regenerate OpenAPI & TS clients (`svelte-check` 0 errors, `vite build` clean).

## Tranche 2.3.d — Optional RFC 3507 ICAP Client & Full Security QA

- [x] Implement `warpgate-rbi/src/icap.rs` (RFC 3507 `RESPMOD` with `Preview` + `100 Continue`, `icap://` and `icaps://` TLS + custom CA, connect/scan timeouts, strict fail-closed verdict parsing rejecting `X-Infection-Found`, `403`, modified responses, and transport/timeout errors).
- [x] Add full E2E security test suite (`warpgate-rbi`, `warpgate-rbi-broker`, `warpgate-protocol-http`) covering:
  - End-to-end upload & download with SHA-256 parity and immediate guest/host staging cleanup.
  - Size-cap streaming abort (lying `Content-Length`), session quota exhaustion, and early `Browser.cancelDownload`.
  - Disguised ELF/PE/HTML/SVG MIME spoofing rejected fail-closed; empty allowlist rejected fail-closed.
  - Guest symlink/path-traversal attack on `/run/warpgate-rbi-guest/sas/out/<guid>` rejected via `O_NOFOLLOW` + filename validation.
  - ICAP EICAR detection blocked (`icap_infected`) and ICAP timeout/outage blocked fail-closed (`icap_unavailable`).
  - Cross-user upload/download requests return `404`; session revocation immediately wipes staged files and cancels in-flight transfers.
- [x] Independent security review (`PASS`, 0 CRITICAL/HIGH/MEDIUM). *(2026-12-19, delivered in MEA-99 @ `0637c94d`, independent QA security review `PASS` in MEA-100 with 0 CRITICAL/HIGH/MEDIUM, and converged `--ff-only` onto `origin/integration/v032` @ `0637c94d` with live Kata guest `sha256:c42fe5d9...` & MVP smoke verification in MEA-112.)*
