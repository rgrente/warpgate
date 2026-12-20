# rbi-file-transfer-sas Specification

## Purpose

Defines a Warpgate-resident controlled file transfer staging area ("sas") for bidirectional uploads and downloads between operator workstations and isolated RBI microVMs over a privilege-separated `vsock:3131` (or remote QUIC `0x05`) channel with zero host bind mounts, enforcing streaming byte/quota limits, content-based magic-byte MIME allowlisting, SHA-256 audit and recording timeline events, hardened download responses, fail-closed WebSocket capability advertisement, and optional fail-closed RFC 3507 ICAP scanning.

## Requirements

### Requirement: Controlled Warpgate-resident file transfer sas without host bind mounts
When `transfer_policy.upload` or `transfer_policy.download` is explicitly enabled on a `RemoteBrowser` target, all transferred files SHALL traverse a Warpgate-resident staging area ("sas") and a privilege-separated `vsock:3131` (or remote QUIC `0x05`) stream without host bind mounts or Chromium `AF_VSOCK` access, while advertising effective session transfer capabilities and guest download cancellations over the RBI control WebSocket.

#### Scenario: Controlled upload via intercepted file chooser
- **WHEN** `transfer_policy.upload` is `true`, the operator triggers `<input type="file">`, and uploads a file that satisfies size, quota, MIME allowlist, and optional ICAP policy
- **THEN** Warpgate SHALL inspect the file in its session-scoped sas, stream the verified bytes over `vsock:3131` to `warpgate-rbi-guest` into a read-only (`0444`) flat UUID path under `/run/warpgate-rbi-guest/sas/in/`, attach it via CDP `DOM.setFileInputFiles`, wipe the host staging copy, and emit an `rbi_file_transfer_allowed` audit event with SHA-256

#### Scenario: Controlled download pulled from guest and served with hardened headers
- **WHEN** `transfer_policy.download` is `true` and a guest download completes in `/run/warpgate-rbi-guest/sas/out/` (written by UID-1000 Chromium under the container seccomp allowlist permitting `creat(2)`)
- **THEN** `warpgate-rbi-guest` SHALL stream the regular file (`O_NOFOLLOW`) to Warpgate over `vsock:3131` and immediately unlink it in the guest, Warpgate SHALL run the sas inspection pipeline, notify `WebRbi.svelte` via `DownloadReady`, and serve the verified file exclusively to the owning user with `Content-Disposition: attachment`, `Content-Type: application/octet-stream`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and `Cache-Control: no-store`

#### Scenario: Effective transfer capabilities advertised fail-closed on WebSocket attach and cleared on teardown
- **WHEN** an RBI session initializes its host file-transfer sas (`file_transfer_handle.is_some()`), a client attaches or reconnects to the RBI WebSocket, or `clear_file_transfer()` runs during session teardown
- **THEN** Warpgate SHALL cache and replay a non-droppable `RbiServerMessage::TransferCapabilities { upload, download }` message reflecting only initialized effective capabilities (defaulting to `{ upload: false, download: false }` prior to sas initialization and resetting to `false` upon cleanup), and `WebRbi.svelte` SHALL display a passive toolbar indicator (`Upload SAS`, `Download SAS`, or `Transfer SAS`) only while connected with at least one capability active

#### Scenario: Guest-canceled Chromium download is logged and surfaced to the operator without duplicate alerts
- **WHEN** CDP `Browser.downloadProgress` reports `state == "canceled"` or `"cancelled"` for an in-flight guest download
- **THEN** Warpgate SHALL log a `warn!` diagnostic and emit `RbiServerMessage::FileTransferError { channel: Download, reason: "guest_transfer_failed", filename }` to `WebRbi.svelte` if the download `guid` is still actively tracked, and SHALL suppress duplicate UI error emission if Warpgate already aborted and untracked that `guid` (such as after `size_limit_exceeded`)

#### Scenario: Cross-user transfer access and session teardown cleanup
- **WHEN** a different user requests a staged download or upload endpoint for another user's session, or when an RBI session closes or is revoked
- **THEN** Warpgate SHALL reject cross-user requests with HTTP `404` and SHALL unconditionally delete all session-scoped staged files upon session close, revocation, or startup orphan sweep

### Requirement: Streaming size limits, content-based MIME allowlisting, and SHA-256 audit
Every uploaded and downloaded file SHALL be subject to streaming byte limits, cumulative session quotas, content-based magic-byte MIME verification against an explicit non-wildcard allowlist, and SHA-256 cryptographic auditing.

#### Scenario: Oversized file aborted while streaming
- **WHEN** an uploaded or downloaded file exceeds `max_file_size_bytes` or the session's `max_session_total_bytes` / `max_files_per_session` quota (regardless of declared `Content-Length`)
- **THEN** Warpgate SHALL abort streaming immediately, unlink the partial staging file, cancel any in-progress guest download via CDP `Browser.cancelDownload`, and emit an `rbi_file_transfer_blocked` audit event

#### Scenario: Spoofed MIME type or empty allowlist fails closed
- **WHEN** a file's magic-byte content does not match an entry in `allowed_mime_types` (such as an ELF/PE binary renamed `.txt` or `.pdf`), or `allowed_mime_types` is empty
- **THEN** Warpgate SHALL reject the transfer, delete the staged file, and emit `rbi_file_transfer_blocked` carrying the computed `sha256`, `size_bytes`, and `detected_mime` without exposing file contents

### Requirement: Optional fail-closed ICAP scanning with anti-SSRF profile governance
When a target references an operator-configured global ICAP scanner profile (`icap_profile`), Warpgate SHALL scan staged files before crossing the workstation/guest boundary and SHALL enforce strict fail-closed semantics on malware detections, unexpected modifications, or scanner unavailability.

#### Scenario: ICAP detects threat or scanner is unreachable
- **WHEN** `icap_profile` is configured and the ICAP server returns `X-Infection-Found` / `403` / modified response, times out, or cannot be reached
- **THEN** Warpgate SHALL reject the transfer fail-closed, immediately delete the staged file, never deliver the file to the guest or workstation, and emit `rbi_file_transfer_blocked` with `sha256` and `icap_infected` or `icap_unavailable`

#### Scenario: Target configuration cannot specify arbitrary ICAP URLs
- **WHEN** a target administrator configures `file_transfer.icap_profile`
- **THEN** Warpgate SHALL accept only a profile name referencing the server operator's global ICAP scanner registry and SHALL fail closed if the referenced profile is not defined
