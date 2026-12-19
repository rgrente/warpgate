# Design: RBI Controlled File Transfer Staging Sas (`2.3`)

## Baseline & Architectural Alignment

- **Codebase baseline**: `integration/v032` (`b6e07328`, which already includes Lot `2.1` `rbi-egress-auth`), designed to layer cleanly after `2.2` (`rbi-session-recording`).
- **Preserved isolation invariants**:
  - **Zero host bind mounts**: Kata (`kata-configuration.toml`, `kata-clh-configuration.toml` with `shared_fs = "none"`) continues booting with read-only rootfs and no virtiofs/9p host directory shares.
  - **Zero guest NIC / zero Chromium `AF_VSOCK`**: Chromium (UID 1000) still has `AF_VSOCK` and `io_uring_setup` blocked by seccomp-BPF. Only UID 0 `warpgate-rbi-guest` opens `vsock:3131` (verifying `peer_cid == VMADDR_CID_HOST`).
  - **Fail-closed defaults**: `transfer_policy.upload` and `transfer_policy.download` remain `false` by default. Even when enabled, an empty `allowed_mime_types` list rejects every transfer.

## 1. Configuration & Anti-SSRF ICAP Profile Model (`warpgate-common`)

### Target Options (`RemoteBrowserTransferPolicy`)

Extend `RemoteBrowserTransferPolicy` (`warpgate-common/src/config/target.rs:295`) with `#[serde(default)] pub file_transfer: RemoteBrowserFileTransferPolicy`:

```rust
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
#[serde(default)]
pub struct RemoteBrowserFileTransferPolicy {
    /// Maximum size of a single uploaded or downloaded file in bytes (default: 25 MiB, max: 256 MiB).
    #[oai(validator(minimum(value = "1"), maximum(value = "268435456")))]
    #[schemars(range(min = 1, max = 268435456))]
    pub max_file_size_bytes: u64,

    /// Cumulative byte budget across all uploads and downloads in one session (default: 100 MiB, max: 1 GiB).
    #[oai(validator(minimum(value = "1"), maximum(value = "1073741824")))]
    #[schemars(range(min = 1, max = 1073741824))]
    pub max_session_total_bytes: u64,

    /// Maximum number of file transfers per session (default: 20, max: 200).
    #[oai(validator(minimum(value = "1"), maximum(value = "200")))]
    #[schemars(range(min = 1, max = 200))]
    pub max_files_per_session: u32,

    /// Explicit canonical MIME type allowlist (e.g. "application/pdf", "image/png", "text/plain").
    /// Wildcards ("*/*", "image/*") are rejected. Empty list fails closed when upload/download is enabled.
    pub allowed_mime_types: Vec<String>,

    /// Optional reference to an operator-configured global ICAP scanner profile name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icap_profile: Option<String>,
}
```

### Global ICAP Scanner Profiles (Anti-SSRF Boundary)

To prevent target-level administrators from pointing ICAP at internal cloud metadata or arbitrary TCP ports (SSRF), ICAP server endpoints are **NOT** configurable as free-form URLs on targets. Instead, server operators define named profiles in Warpgate's server configuration (`rbi.icap_scanners: HashMap<String, IcapScannerConfig>`):

```rust
pub struct IcapScannerConfig {
    /// `icap://host:1344/service` or `icaps://host:11344/service`
    pub url: String,
    /// TLS verification & custom CA when using `icaps://` (default `verify = true`)
    pub tls: Tls,
    /// Connect timeout (default 3s) and full scan timeout (default 30s)
    pub connect_timeout_seconds: u32,
    pub scan_timeout_seconds: u32,
    /// Preview bytes advertised in ICAP `Preview:` header (default 4096)
    pub preview_bytes: usize,
    /// Always `FailClosed` in Vague 2.3 (reject transfer if ICAP errors/times out)
    pub fail_mode: IcapFailMode,
}
```

Target validation checks that:
- Every entry in `allowed_mime_types` is a canonical lowercase `type/subtype` without `*` wildcards or parameters.
- `max_file_size_bytes <= max_session_total_bytes`.
- If `icap_profile` is set, the profile name matches `[A-Za-z0-9._-]{1,64}` (and runtime admission verifies the profile exists, failing closed if missing).

## 2. Guest-Host File Transfer Protocol (`vsock:3131` / QUIC `0x05`)

### Transport Extension (`warpgate-rbi-broker`)

- Add `DEFAULT_FILE_TRANSFER_VSOCK_PORT: u32 = 3131` in `warpgate-rbi-broker/src/vsock.rs`.
- Add `STREAM_KIND_FILE_TRANSFER_TUNNEL: u8 = 0x05` (`RemoteStreamKind::FileTransferTunnel`) in `warpgate-rbi-broker/src/protocol.rs`, bridged symmetrically for both local UDS (`file_transfer_uds_path` in `SessionInfo`) and remote QUIC+mTLS workers (just like `0x04` Media).
- Add bounded guest tmpfs staging paths under `/run/warpgate-rbi-guest/sas/`:
  - `in/`: host-to-guest uploads (created `0755` by UID 0; uploaded files written atomically to `<transfer_id>/<sanitized_basename>` with mode `0444` so Chromium UID 1000 can read for `DOM.setFileInputFiles` but cannot modify).
  - `out/`: guest-to-host downloads (created `0770` owned `0:1000` so Chromium UID 1000 can write downloads configured by `Browser.setDownloadBehavior { behavior: "allowAndName", downloadPath: "/run/warpgate-rbi-guest/sas/out", eventsEnabled: true }`).
  - Guest tmpfs size MUST remain bounded (e.g. `/run/warpgate-rbi-guest/sas` capped by existing container tmpfs limit and `max_file_size_bytes`), preventing guest memory exhaustion.

### Framing Over `vsock:3131` (Strictly Host-Initiated RPC)

Warpgate (host) initiates every RPC on `vsock:3131` (the guest NEVER pushes unsolicited files to the host):
1. `StageUpload { transfer_id: Uuid, filename: String, size_bytes: u64 }` followed by exact `size_bytes` raw stream → guest validates `size_bytes <= max_file_size_bytes`, sanitizes `filename` to a flat basename (strips `/`, `\`, `..`, control chars, truncates to 128 bytes), writes to `/run/warpgate-rbi-guest/sas/in/<transfer_id>/<safe_name>` (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0444`), and replies `UploadStaged { guest_path }`.
2. `PullDownload { guid: String, max_bytes: u64 }` → guest validates `guid` is a strict UUID/alphanumeric filename without path separators, opens `/run/warpgate-rbi-guest/sas/out/<guid>` using `openat` + `O_NOFOLLOW`, verifies `fstat` `S_ISREG` and `st_size <= max_bytes`, streams header `{ size_bytes }` + exact `st_size` bytes to host, and **immediately unlinks** the file from `/run/warpgate-rbi-guest/sas/out/<guid>` (eliminating residual files inside guest tmpfs).
3. `CleanupUpload { transfer_id: Uuid }` → guest unlinks `/run/warpgate-rbi-guest/sas/in/<transfer_id>/` once Chromium has submitted/released or on timeout.

## 3. Warpgate-Side Sas Inspection Pipeline (`warpgate-rbi/src/file_transfer.rs`, `icap.rs`)

### Disk-Backed Session Sas & Zero-TOCTOU Staging

- Each active RBI session with `upload || download` allocates an isolated private directory `<warpgate_data_dir>/rbi-sas/<session_id>/` (`0700` dir, `0600` files).
- On Warpgate startup, sweep and remove any leftover `<warpgate_data_dir>/rbi-sas/*` directories from prior crashes.
- On session close, revocation, or `Drop`, recursively delete `<warpgate_data_dir>/rbi-sas/<session_id>/` unconditionally.

### Mandatory 4-Stage Pipeline (Applied Identically to Uploads AND Downloads)

Every file entering the sas is streamed chunk-by-chunk (64 KiB buffer) into a temporary file `<sas_dir>/<transfer_id>.staging`:

1. **Stage 1 — Streaming Size & Session Quota Enforcement**:
   - Check `session_file_count < max_files_per_session` BEFORE staging.
   - Count actual streamed bytes; abort immediately on the first chunk that exceeds `max_file_size_bytes` OR `session_total_bytes + streamed > max_session_total_bytes`, close stream, unlink `.staging`, emit `rbi_file_transfer_blocked(size_limit_exceeded | session_quota_exceeded)`.
   - Reject zero-byte files? Allow 0-byte only if `text/plain`? Better: explicitly handle 0-byte files (`application/x-empty` or reject unless configured — fail-closed if MIME cannot be verified against `allowed_mime_types`).
2. **Stage 2 — Streaming SHA-256 Digest**:
   - Feed every accepted chunk through `sha2::Sha256` simultaneously during Stage 1 (zero extra read pass). Produce lowercase hex `sha256`.
3. **Stage 3 — Content-Based MIME Sniffing & Allowlist Verification**:
   - Read the first 8 KiB (and ZIP central directory entries for OOXML formats `docx`/`xlsx`/`pptx` when ZIP magic `PK\x03\x04` is detected) directly from the staged file.
   - Determine canonical MIME strictly from file content magic bytes (never trusting client `Content-Type` header or filename extension):
     - Recognized binary signatures: PDF (`%PDF-`), PNG, JPEG, GIF, WebP, ZIP, GZIP, TAR, OOXML (`application/vnd.openxmlformats-officedocument.*`), ELF/PE/Mach-O/Shebang (explicitly classified as `application/x-executable` / `application/x-dosexec` / `application/x-mach-binary` / `text/x-shellscript` so they NEVER pass as `text/plain` or `application/octet-stream`!).
     - Text formats (`text/plain`, `text/csv`, `application/json`, `application/xml`): validate strict UTF-8, zero NUL bytes, no executable magic header, and structural sanity (e.g. JSON parse prefix / no HTML/SVG script tag disguised as `text/plain` if undesired).
   - Verify `detected_mime` is present in `file_transfer.allowed_mime_types` (exact lowercase match). Also reject dangerous extension mismatches (e.g. `.exe`/`.sh`/`.html`/`.svg` filename paired with `text/plain` when `text/html` is not allowlisted).
   - On mismatch or unlisted MIME: unlink `.staging`, emit `rbi_file_transfer_blocked(mime_not_allowed | mime_mismatch, sha256, detected_mime)`.
4. **Stage 4 — Optional RFC 3507 ICAP Scan (`warpgate-rbi/src/icap.rs`)**:
   - If `file_transfer.icap_profile` is `Some(profile_name)`:
     - Look up `IcapScannerConfig` in Warpgate's global registry; if missing, fail closed (`icap_unavailable`).
     - Connect via TCP or `tokio-rustls` (`icaps://` respecting `tls.verify` & `tls.ca`) within `connect_timeout_seconds`.
     - Send ICAP `RESPMOD` encapsulating a synthetic HTTP response (`HTTP/1.1 200 OK\r\nContent-Type: <detected_mime>\r\nContent-Disposition: attachment; filename="<safe_name>"\r\nContent-Length: <size>\r\n\r\n`) + chunked file body (supporting `Preview: <preview_bytes>` + `100 Continue` handshake, bounded by `scan_timeout_seconds`).
     - **Strict Verdict Parsing (Fail-Closed)**:
       - `ICAP/1.0 204 No Modifications` AND absence of `X-Infection-Found` / `X-Virus-ID` / `X-Violations-Found` → **Clean**.
       - Any `X-Infection-Found` / `X-Virus-ID` / `X-Violations-Found`, `403`, or `200 OK` with modified/replaced body → **Blocked (`icap_infected`)**, extract sanitized threat name (ASCII printable, max 128 chars) for audit, unlink `.staging`.
       - Any timeout, I/O error, TLS error, or malformed ICAP response → **Blocked (`icap_unavailable`)**, unlink `.staging`.
   - On pass: atomically rename `.staging` to `<transfer_id>.verified` and hand off!

## 4. End-to-End Upload & Download Flows

### Upload Flow (Workstation → Warpgate Sas → Guest Chromium)

1. `CdpDriver` ALWAYS enables `Page.setInterceptFileChooserDialog(true)` (both when `upload == false` AND when `upload == true`) so native guest OS file dialogs never open.
2. When `upload == false`, `Page.fileChooserOpened` immediately emits `TransferBlocked(Upload)` (preserving existing behavior).
3. When `upload == true`:
   - `CdpDriver` stores the pending chooser `{ request_id: Uuid, cdp_session_id, backend_node_id, multiple }` (max 1 active pending chooser per session, 5-minute TTL) and emits `RbiServerMessage::FileChooserRequested { request_id, multiple, accept, max_file_size_bytes, allowed_mime_types }`.
   - `WebRbi.svelte` presents a file-selection dialog to the operator; operator picks file(s) (or cancels -> sends `RbiClientMessage::CancelFileChooser { request_id }`).
   - `WebRbi.svelte` uploads via `POST /@warpgate/api/web-rbi/sessions/:session_id/transfers/upload?request_id=<uuid>` (`multipart/form-data` or `application/octet-stream` with `X-Filename` header).
   - Route enforces `AuthedSession`, control-plane host, CSRF/Origin validation, session ownership (`lookup_user_session`), and cross-node `proxy_or_serve`.
   - Warpgate runs the 4-stage Sas pipeline on the uploaded file(s).
   - If approved: streams verified bytes via `vsock:3131` `StageUpload`, receives `guest_path`, calls CDP `DOM.setFileInputFiles { backendNodeId, files: [guest_path] }` on `cdp_session_id`, deletes Warpgate's `.verified` copy immediately, emits `rbi_file_transfer_allowed(upload)` + Recording `PolicyEvent`, and returns `200 OK { transfer_id, sha256, size_bytes, detected_mime }`.
   - If rejected: deletes `.staging`, emits `rbi_file_transfer_blocked(upload)` + Recording `PolicyEvent`, and returns `413` (size), `415` (MIME), `422` (infected/validation), or `503` (ICAP unavailable).

### Download Flow (Guest Chromium → Warpgate Sas → Workstation)

1. When `download == true`, `GuestSessionConfig` sets `DownloadRestrictions: 0` and `PromptForDownloadLocation: false` in `rbi.json`, and `CdpDriver::apply_initial_policies` calls `Browser.setDownloadBehavior { behavior: "allowAndName", downloadPath: "/run/warpgate-rbi-guest/sas/out", eventsEnabled: true }`.
2. `CdpDriver` listens for `Browser.downloadWillBegin { guid, suggestedFilename }` (recording sanitized suggested filename in a bounded map, max 32 in-flight downloads) and `Browser.downloadProgress { guid, state, totalBytes }`:
   - If `totalBytes > max_file_size_bytes` during `inProgress`, Warpgate immediately sends `Browser.cancelDownload { guid }`, emits `rbi_file_transfer_blocked(download, size_limit_exceeded)`, and notifies the user without waiting for download completion!
   - On `state == "completed"`, Warpgate calls `vsock:3131` `PullDownload { guid, max_bytes: max_file_size_bytes }`, streaming into Warpgate's sas while the guest immediately unlinks `/run/warpgate-rbi-guest/sas/out/<guid>`.
3. Warpgate runs the 4-stage Sas pipeline:
   - If approved: retains `<transfer_id>.verified` in the session sas (capped by `max_session_total_bytes`), emits `rbi_file_transfer_allowed(download)` + Recording `PolicyEvent`, and pushes `RbiServerMessage::DownloadReady { transfer_id, filename, size_bytes, mime_type, sha256 }` to `WebRbi.svelte`.
   - `WebRbi.svelte` displays a Download Ready toast/tray item; clicking triggers `GET /@warpgate/api/web-rbi/sessions/:session_id/transfers/:transfer_id`.
   - The `GET` endpoint verifies session ownership + cross-node `proxy_or_serve` and streams the file with hardened anti-XSS headers:
     - `Content-Type: application/octet-stream`
     - `Content-Disposition: attachment; filename="<rfc6266_sanitized>"`
     - `X-Content-Type-Options: nosniff`
     - `Content-Security-Policy: default-src 'none'; sandbox`
     - `Cache-Control: no-store`
   - Staged download files are deleted upon explicit dismissal, one-shot consumption (or session end), and ALWAYS on session close/revocation.
   - If rejected: unlinks `.staging`, emits `rbi_file_transfer_blocked(download)` + Recording `PolicyEvent`, and pushes `RbiServerMessage::TransferBlocked { channel: Download }` (plus sanitized rejection reason).

## 5. Audit Trail & Recording Integration

- `warpgate-rbi/src/audit.rs`:
  - `rbi_file_transfer_allowed`: `session_id`, `user_id`, `target_id`, `target_name`, `direction`, `transfer_id`, `sha256`, `size_bytes`, `detected_mime`, `sanitized_filename`, `icap_status` (`"skipped" | "clean"`), `icap_profile`.
  - `rbi_file_transfer_blocked`: same fields + `reason` + optional sanitized `icap_threat`.
  - Strictly excludes file contents, raw guest paths, and full URLs/queries.
- When `2.2` (`RemoteBrowserRecorder`) is active, every `allowed`/`blocked` transfer also appends a `RemoteBrowserRecordingItem::PolicyEvent` carrying `direction`, `sha256`, `size_bytes`, `detected_mime`, and verdict.
