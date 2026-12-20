//! Warpgate-resident Controlled File Transfer Staging Area ("sas").
//!
//! All files crossing between the operator's workstation and the isolated Kata microVM traverse
//! a private session-scoped directory (`0700` dir, `0600` files) and pass the mandatory 4-stage
//! pipeline before crossing any trust boundary:
//! 1. Streaming hard size cap & cumulative session byte/file count quotas (never trusting `Content-Length`).
//! 2. Simultaneous streaming SHA-256 digest.
//! 3. Content-based magic-byte / OOXML / strict UTF-8 MIME sniffing + explicit non-wildcard
//!    allowlist + anti-extension-spoofing checks.
//! 4. Optional RFC 3507 ICAP scan (strict fail-closed).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use uuid::Uuid;
use warpgate_common::RemoteBrowserFileTransferPolicy;

use crate::audit::{
    FileTransferAuditDetails, FileTransferBlockReason, FileTransferDirection, IcapAuditStatus,
    emit_file_transfer_allowed, emit_file_transfer_blocked,
};
use crate::icap::{IcapScanner, IcapVerdict};
use crate::policy::SessionMetadata;

/// Default directory for Warpgate-resident RBI file-transfer staging dirs.
pub const DEFAULT_SAS_ROOT_DIR: &str = "/run/warpgate-rbi/sas";

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const CHUNK_READ_TIMEOUT: Duration = Duration::from_secs(30);
const SNIFF_PREFIX_BYTES: usize = 8192;
const MAX_ZIP_CD_READ_BYTES: usize = 1024 * 1024;
const MAX_JSON_VALIDATE_BYTES: u64 = 1024 * 1024;
const MAX_TRANSFER_FILENAME_LEN: usize = 128;

const DANGEROUS_EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "msi", "bat", "cmd", "ps1", "sh", "bash", "zsh", "com", "scr", "vbs", "vbe",
    "js", "jse", "mjs", "cjs", "elf", "so", "dylib", "app", "jar", "hta", "pif", "reg",
];
const ACTIVE_MARKUP_EXTENSIONS: &[&str] = &["html", "htm", "xhtml", "shtml", "svg", "svgz"];

/// Outcome of a rejected file transfer through the sas inspection pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransferRejection {
    pub transfer_id: Uuid,
    pub reason: FileTransferBlockReason,
    pub sha256: String,
    pub size_bytes: u64,
    pub detected_mime: String,
    pub filename: String,
    pub icap_status: IcapAuditStatus,
    pub icap_threat: Option<String>,
    pub detail: String,
}

/// Verified staged file produced by the 4-stage pipeline.
///
/// Unless consumed or persisted via [`Self::into_persisted_download`], dropping this handle
/// unconditionally unlinks the underlying `.verified` file on disk.
pub struct VerifiedTransfer {
    pub transfer_id: Uuid,
    pub direction: FileTransferDirection,
    pub path: PathBuf,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub detected_mime: String,
    pub icap_status: IcapAuditStatus,
    pub icap_profile: Option<String>,
    delete_on_drop: bool,
}

impl VerifiedTransfer {
    /// Converts this verified transfer into a [`StagedDownload`] entry whose file lifetime is
    /// managed by [`SessionFileSas`].
    pub fn into_staged_download(mut self) -> StagedDownload {
        self.delete_on_drop = false;
        StagedDownload {
            transfer_id: self.transfer_id,
            path: self.path.clone(),
            filename: self.filename.clone(),
            sha256: self.sha256.clone(),
            size_bytes: self.size_bytes,
            detected_mime: self.detected_mime.clone(),
            icap_status: self.icap_status,
            icap_profile: self.icap_profile.clone(),
        }
    }

    /// Unlinks the verified staging file immediately and disarms `Drop`.
    pub fn delete_now(mut self) {
        self.delete_on_drop = false;
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for VerifiedTransfer {
    fn drop(&mut self) {
        if self.delete_on_drop {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Verified download waiting for one-shot owner retrieval.
#[derive(Debug, Clone)]
pub struct StagedDownload {
    pub transfer_id: Uuid,
    pub path: PathBuf,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub detected_mime: String,
    pub icap_status: IcapAuditStatus,
    pub icap_profile: Option<String>,
}

/// One-shot file handle handed to the HTTP download endpoint; unlinks on `Drop`.
pub struct ConsumedDownload {
    pub meta: StagedDownload,
    pub file: tokio::fs::File,
}

impl Drop for ConsumedDownload {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.meta.path);
    }
}

/// Sanitizes an untrusted upload/download filename into a safe flat basename.
///
/// Strips directory components (`/`, `\`), removes control characters, quotes, semicolons, and
/// path-traversal segments, and truncates to `128` bytes while preserving the extension when safe.
pub fn sanitize_transfer_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or_default();
    let trimmed = base.trim();
    let mut cleaned = String::with_capacity(trimmed.len().min(MAX_TRANSFER_FILENAME_LEN));
    for ch in trimmed.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '/' | '\\' | '"' | '\'' | ';' | '\0' | ':' | '*' | '?' | '<' | '>' | '|'
            )
        {
            continue;
        }
        if ch.is_ascii()
            && (ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ' ' | '(' | ')'))
        {
            if cleaned.len() >= MAX_TRANSFER_FILENAME_LEN {
                break;
            }
            cleaned.push(ch);
        }
    }
    let cleaned = cleaned.trim().trim_matches('.').to_owned();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "file.bin".to_owned()
    } else {
        cleaned
    }
}

/// Formats an RFC 6266 `Content-Disposition: attachment` header value safely.
pub fn rfc6266_content_disposition(filename: &str) -> String {
    let safe = sanitize_transfer_filename(filename);
    let ascii_quoted: String = safe
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .filter(|c| !matches!(c, '"' | '\\' | ';'))
        .collect();
    let fallback = if ascii_quoted.is_empty() {
        "file.bin"
    } else {
        &ascii_quoted
    };
    format!("attachment; filename=\"{fallback}\"")
}

/// Sweeps and removes any leftover session staging directories under `sas_root` on startup.
///
/// Enforces mode `0700` on `sas_root` and removes children without following symlinks.
pub fn sweep_orphan_sas_dirs(sas_root: &Path) -> io::Result<usize> {
    fs::create_dir_all(sas_root)?;
    #[cfg(unix)]
    fs::set_permissions(sas_root, fs::Permissions::from_mode(0o700))?;

    let mut removed = 0usize;
    for entry in fs::read_dir(sas_root)? {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                warn!(path = %sas_root.display(), error = %err, "Failed reading sas root entry");
                continue;
            }
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let res = if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            fs::remove_dir_all(&path)
        } else {
            fs::remove_file(&path)
        };
        match res {
            Ok(()) => removed += 1,
            Err(err) => {
                warn!(path = %path.display(), error = %err, "Failed removing orphan sas entry");
            }
        }
    }
    if removed > 0 {
        debug!(path = %sas_root.display(), removed, "Swept orphan RBI file-transfer staging entries");
    }
    Ok(removed)
}

#[derive(Default)]
struct SasState {
    files_transferred: u32,
    cumulative_bytes: u64,
    staged_downloads: HashMap<Uuid, StagedDownload>,
    closed: bool,
}

/// Session-scoped disk-backed staging area ("sas") enforcing quotas, SHA-256, content-based MIME
/// sniffing, optional ICAP scanning, and unconditional cleanup on close/revocation/`Drop`.
pub struct SessionFileSas {
    session_dir: PathBuf,
    policy: RemoteBrowserFileTransferPolicy,
    metadata: SessionMetadata,
    /// Resolved ICAP scanner (`Some`) when `policy.icap_profile` is set and found in the global
    /// registry. When `policy.icap_profile` is `Some` and `icap_scanner` is `None`, every transfer
    /// fails closed with `IcapUnavailable`.
    icap_scanner: Option<Arc<dyn IcapScanner>>,
    state: Mutex<SasState>,
}

impl SessionFileSas {
    /// Creates an isolated private staging directory `<sas_root>/<session_id>/` with mode `0700`.
    pub fn new(
        sas_root: &Path,
        policy: RemoteBrowserFileTransferPolicy,
        metadata: SessionMetadata,
        icap_scanner: Option<Arc<dyn IcapScanner>>,
    ) -> io::Result<Self> {
        fs::create_dir_all(sas_root)?;
        #[cfg(unix)]
        fs::set_permissions(sas_root, fs::Permissions::from_mode(0o700))?;

        let session_dir = sas_root.join(metadata.session_id.0.to_string());
        if session_dir.exists() {
            let meta = fs::symlink_metadata(&session_dir)?;
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                let _ = fs::remove_dir_all(&session_dir);
            } else {
                let _ = fs::remove_file(&session_dir);
            }
        }
        fs::create_dir(&session_dir)?;
        #[cfg(unix)]
        fs::set_permissions(&session_dir, fs::Permissions::from_mode(0o700))?;

        Ok(Self {
            session_dir,
            policy,
            metadata,
            icap_scanner,
            state: Mutex::new(SasState::default()),
        })
    }

    pub fn session_dir(&self) -> &Path {
        &self.session_dir
    }

    pub const fn policy(&self) -> &RemoteBrowserFileTransferPolicy {
        &self.policy
    }

    pub async fn is_closed(&self) -> bool {
        self.state.lock().await.closed
    }

    /// Streams an upload or download through the mandatory 4-stage inspection pipeline.
    pub async fn inspect_stream<R>(
        &self,
        direction: FileTransferDirection,
        raw_filename: &str,
        mut reader: R,
        cancel: &CancellationToken,
    ) -> Result<VerifiedTransfer, FileTransferRejection>
    where
        R: AsyncRead + Unpin,
    {
        let transfer_id = Uuid::new_v4();
        let filename = sanitize_transfer_filename(raw_filename);
        let icap_profile = self.policy.icap_profile.as_deref();

        // Pre-flight fail-closed checks BEFORE staging any bytes on disk.
        {
            let state = self.state.lock().await;
            if state.closed || cancel.is_cancelled() {
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    "",
                    0,
                    "",
                    IcapAuditStatus::Skipped,
                    None,
                    FileTransferBlockReason::SessionRevoked,
                    "session is closed or revoked",
                ));
            }
            if self.policy.allowed_mime_types.is_empty() {
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    "",
                    0,
                    "",
                    IcapAuditStatus::Skipped,
                    None,
                    FileTransferBlockReason::EmptyAllowlist,
                    "allowed_mime_types is empty (fail-closed)",
                ));
            }
            if icap_profile.is_some() && self.icap_scanner.is_none() {
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    "",
                    0,
                    "",
                    IcapAuditStatus::Unavailable,
                    None,
                    FileTransferBlockReason::IcapUnavailable,
                    "configured ICAP scanner profile is not registered",
                ));
            }
            if state.files_transferred >= self.policy.max_files_per_session {
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    "",
                    0,
                    "",
                    IcapAuditStatus::Skipped,
                    None,
                    FileTransferBlockReason::FileCountExceeded,
                    "maximum files per session reached",
                ));
            }
        }

        let staging_path = self.session_dir.join(format!("{transfer_id}.staging"));
        let verified_path = self.session_dir.join(format!("{transfer_id}.verified"));

        let mut staging_file = match create_private_staging_file(&staging_path) {
            Ok(f) => f,
            Err(err) => {
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    "",
                    0,
                    "",
                    IcapAuditStatus::Skipped,
                    None,
                    FileTransferBlockReason::InvalidRequest,
                    &format!("failed to allocate staging file: {err}"),
                ));
            }
        };

        // Ensure partial staging file is unconditionally unlinked unless promoted.
        let mut staging_cleanup = StagingCleanupGuard::new(staging_path.clone());

        // Stages 1 + 2: streaming size/quota enforcement + simultaneous SHA-256 digest.
        let mut hasher = Sha256::new();
        let mut streamed: u64 = 0;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];

        loop {
            let read_res = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    drop(staging_file);
                    return Err(self.reject_and_audit(
                        transfer_id,
                        direction,
                        &filename,
                        &HEXLOWER.encode(&hasher.finalize()),
                        streamed,
                        "",
                        IcapAuditStatus::Skipped,
                        None,
                        FileTransferBlockReason::SessionRevoked,
                        "transfer cancelled due to session revocation",
                    ));
                }
                res = tokio::time::timeout(CHUNK_READ_TIMEOUT, reader.read(&mut buf)) => res,
            };

            let n = match read_res {
                Ok(Ok(n)) => n,
                Ok(Err(err)) => {
                    drop(staging_file);
                    return Err(self.reject_and_audit(
                        transfer_id,
                        direction,
                        &filename,
                        &HEXLOWER.encode(&hasher.finalize()),
                        streamed,
                        "",
                        IcapAuditStatus::Skipped,
                        None,
                        FileTransferBlockReason::InvalidRequest,
                        &format!("stream read error: {err}"),
                    ));
                }
                Err(_) => {
                    drop(staging_file);
                    return Err(self.reject_and_audit(
                        transfer_id,
                        direction,
                        &filename,
                        &HEXLOWER.encode(&hasher.finalize()),
                        streamed,
                        "",
                        IcapAuditStatus::Skipped,
                        None,
                        FileTransferBlockReason::InvalidRequest,
                        "stream read timed out",
                    ));
                }
            };

            if n == 0 {
                break;
            }
            let Some(chunk) = buf.get(..n) else {
                break;
            };

            let next_total = streamed.saturating_add(n as u64);
            if next_total > self.policy.max_file_size_bytes {
                hasher.update(chunk);
                drop(staging_file);
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    &HEXLOWER.encode(&hasher.finalize()),
                    next_total,
                    "",
                    IcapAuditStatus::Skipped,
                    None,
                    FileTransferBlockReason::SizeLimitExceeded,
                    "file exceeds max_file_size_bytes",
                ));
            }

            let cumulative_now = self.state.lock().await.cumulative_bytes;
            if cumulative_now.saturating_add(next_total) > self.policy.max_session_total_bytes {
                hasher.update(chunk);
                drop(staging_file);
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    &HEXLOWER.encode(&hasher.finalize()),
                    next_total,
                    "",
                    IcapAuditStatus::Skipped,
                    None,
                    FileTransferBlockReason::SessionQuotaExceeded,
                    "transfer exceeds max_session_total_bytes",
                ));
            }

            if let Err(err) = staging_file.write_all(chunk).await {
                drop(staging_file);
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    &HEXLOWER.encode(&hasher.finalize()),
                    streamed,
                    "",
                    IcapAuditStatus::Skipped,
                    None,
                    FileTransferBlockReason::InvalidRequest,
                    &format!("staging write failed: {err}"),
                ));
            }
            hasher.update(chunk);
            streamed = next_total;
        }

        if let Err(err) = staging_file.flush().await {
            drop(staging_file);
            return Err(self.reject_and_audit(
                transfer_id,
                direction,
                &filename,
                &HEXLOWER.encode(&hasher.finalize()),
                streamed,
                "",
                IcapAuditStatus::Skipped,
                None,
                FileTransferBlockReason::InvalidRequest,
                &format!("staging flush failed: {err}"),
            ));
        }
        drop(staging_file);

        let sha256 = HEXLOWER.encode(&hasher.finalize());

        if streamed == 0 {
            return Err(self.reject_and_audit(
                transfer_id,
                direction,
                &filename,
                &sha256,
                0,
                "application/x-empty",
                IcapAuditStatus::Skipped,
                None,
                FileTransferBlockReason::EmptyFile,
                "empty (zero-byte) files are rejected",
            ));
        }

        // Stage 3: content-based MIME sniffing + extension spoofing + explicit allowlist.
        let detected_mime = match detect_mime_from_file(&staging_path, &filename, streamed) {
            Ok(m) => m,
            Err(err) => {
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    &sha256,
                    streamed,
                    "",
                    IcapAuditStatus::Skipped,
                    None,
                    FileTransferBlockReason::InvalidRequest,
                    &format!("failed inspecting staged file content: {err}"),
                ));
            }
        };

        if let Some(reason) =
            check_extension_spoofing(&filename, detected_mime, &self.policy.allowed_mime_types)
        {
            return Err(self.reject_and_audit(
                transfer_id,
                direction,
                &filename,
                &sha256,
                streamed,
                detected_mime,
                IcapAuditStatus::Skipped,
                None,
                reason,
                "filename extension conflicts with detected content type",
            ));
        }

        if !self
            .policy
            .allowed_mime_types
            .iter()
            .any(|allowed| allowed == detected_mime)
        {
            return Err(self.reject_and_audit(
                transfer_id,
                direction,
                &filename,
                &sha256,
                streamed,
                detected_mime,
                IcapAuditStatus::Skipped,
                None,
                FileTransferBlockReason::MimeNotAllowed,
                &format!("detected MIME type {detected_mime} is not in allowed_mime_types"),
            ));
        }

        // Stage 4: optional fail-closed RFC 3507 ICAP scan.
        let icap_status = if let Some(scanner) = &self.icap_scanner {
            let verdict = tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    return Err(self.reject_and_audit(
                        transfer_id,
                        direction,
                        &filename,
                        &sha256,
                        streamed,
                        detected_mime,
                        IcapAuditStatus::Unavailable,
                        None,
                        FileTransferBlockReason::SessionRevoked,
                        "transfer cancelled during ICAP scan",
                    ));
                }
                v = scanner.scan_file(&staging_path, streamed, detected_mime, &filename) => v,
            };
            match verdict {
                IcapVerdict::Clean => IcapAuditStatus::Clean,
                IcapVerdict::Infected { threat } => {
                    return Err(self.reject_and_audit(
                        transfer_id,
                        direction,
                        &filename,
                        &sha256,
                        streamed,
                        detected_mime,
                        IcapAuditStatus::Infected,
                        Some(threat.clone()),
                        FileTransferBlockReason::IcapInfected,
                        &format!("ICAP scanner rejected file ({threat})"),
                    ));
                }
                IcapVerdict::Unavailable { reason } => {
                    return Err(self.reject_and_audit(
                        transfer_id,
                        direction,
                        &filename,
                        &sha256,
                        streamed,
                        detected_mime,
                        IcapAuditStatus::Unavailable,
                        None,
                        FileTransferBlockReason::IcapUnavailable,
                        &format!("ICAP scanner unavailable: {reason}"),
                    ));
                }
            }
        } else {
            IcapAuditStatus::Skipped
        };

        // Atomically commit quotas and promote `.staging` -> `.verified` under lock so concurrent
        // transfers or session revocation cannot overshoot quotas or leave stale files behind.
        {
            let mut state = self.state.lock().await;
            if state.closed || cancel.is_cancelled() {
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    &sha256,
                    streamed,
                    detected_mime,
                    icap_status,
                    None,
                    FileTransferBlockReason::SessionRevoked,
                    "session closed before transfer commit",
                ));
            }
            if state.files_transferred >= self.policy.max_files_per_session {
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    &sha256,
                    streamed,
                    detected_mime,
                    icap_status,
                    None,
                    FileTransferBlockReason::FileCountExceeded,
                    "maximum files per session reached",
                ));
            }
            if state.cumulative_bytes.saturating_add(streamed) > self.policy.max_session_total_bytes
            {
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    &sha256,
                    streamed,
                    detected_mime,
                    icap_status,
                    None,
                    FileTransferBlockReason::SessionQuotaExceeded,
                    "transfer exceeds max_session_total_bytes",
                ));
            }
            if let Err(err) = fs::rename(&staging_path, &verified_path) {
                return Err(self.reject_and_audit(
                    transfer_id,
                    direction,
                    &filename,
                    &sha256,
                    streamed,
                    detected_mime,
                    icap_status,
                    None,
                    FileTransferBlockReason::InvalidRequest,
                    &format!("failed promoting staged file: {err}"),
                ));
            }
            staging_cleanup.disarm();
            state.files_transferred = state.files_transferred.saturating_add(1);
            state.cumulative_bytes = state.cumulative_bytes.saturating_add(streamed);
        }

        emit_file_transfer_allowed(
            &self.metadata,
            &FileTransferAuditDetails {
                direction,
                transfer_id,
                sha256: &sha256,
                size_bytes: streamed,
                detected_mime,
                filename: &filename,
                icap_status,
                icap_profile,
            },
        );

        Ok(VerifiedTransfer {
            transfer_id,
            direction,
            path: verified_path,
            filename,
            sha256,
            size_bytes: streamed,
            detected_mime: detected_mime.to_owned(),
            icap_status,
            icap_profile: icap_profile.map(ToOwned::to_owned),
            delete_on_drop: true,
        })
    }

    /// Registers a verified download for one-shot owner retrieval.
    pub async fn store_download(&self, verified: VerifiedTransfer) -> Result<StagedDownload, ()> {
        let mut state = self.state.lock().await;
        if state.closed {
            verified.delete_now();
            return Err(());
        }
        let meta = verified.into_staged_download();
        state
            .staged_downloads
            .insert(meta.transfer_id, meta.clone());
        Ok(meta)
    }

    /// Atomically removes a staged download and opens it with `O_NOFOLLOW` for one-shot streaming.
    pub async fn take_download_for_serve(&self, transfer_id: Uuid) -> Option<ConsumedDownload> {
        let meta = {
            let mut state = self.state.lock().await;
            if state.closed {
                return None;
            }
            state.staged_downloads.remove(&transfer_id)?
        };
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let Ok(std_file) = opts.open(&meta.path) else {
            let _ = fs::remove_file(&meta.path);
            return None;
        };
        if !std_file
            .metadata()
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
        {
            let _ = fs::remove_file(&meta.path);
            return None;
        }
        Some(ConsumedDownload {
            meta,
            file: tokio::fs::File::from_std(std_file),
        })
    }

    /// Dismisses and immediately deletes a staged download if it exists.
    pub async fn dismiss_download(&self, transfer_id: Uuid) -> bool {
        let removed = self
            .state
            .lock()
            .await
            .staged_downloads
            .remove(&transfer_id);
        if let Some(meta) = removed {
            let _ = fs::remove_file(&meta.path);
            true
        } else {
            false
        }
    }

    /// Marks the sas closed, clears all pending downloads, and unconditionally deletes the session
    /// staging directory and every file inside it.
    pub async fn close_and_wipe(&self) {
        let mut state = self.state.lock().await;
        state.closed = true;
        state.staged_downloads.clear();
        drop(state);
        let _ = fs::remove_dir_all(&self.session_dir);
    }

    #[allow(clippy::too_many_arguments)]
    fn reject_and_audit(
        &self,
        transfer_id: Uuid,
        direction: FileTransferDirection,
        filename: &str,
        sha256: &str,
        size_bytes: u64,
        detected_mime: &str,
        icap_status: IcapAuditStatus,
        icap_threat: Option<String>,
        reason: FileTransferBlockReason,
        detail: &str,
    ) -> FileTransferRejection {
        emit_file_transfer_blocked(
            &self.metadata,
            &FileTransferAuditDetails {
                direction,
                transfer_id,
                sha256,
                size_bytes,
                detected_mime,
                filename,
                icap_status,
                icap_profile: self.policy.icap_profile.as_deref(),
            },
            reason,
            icap_threat.as_deref(),
        );
        FileTransferRejection {
            transfer_id,
            reason,
            sha256: sha256.to_owned(),
            size_bytes,
            detected_mime: detected_mime.to_owned(),
            filename: filename.to_owned(),
            icap_status,
            icap_threat,
            detail: detail.to_owned(),
        }
    }
}

impl Drop for SessionFileSas {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.session_dir);
    }
}

struct StagingCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingCleanupGuard {
    const fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_private_staging_file(path: &Path) -> io::Result<tokio::fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let std_file = opts.open(path)?;
    Ok(tokio::fs::File::from_std(std_file))
}

fn file_extension_lower(filename: &str) -> Option<String> {
    let (_, ext) = filename.rsplit_once('.')?;
    let trimmed = ext.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

fn check_extension_spoofing(
    filename: &str,
    detected_mime: &str,
    allowlist: &[String],
) -> Option<FileTransferBlockReason> {
    let ext = file_extension_lower(filename)?;
    if DANGEROUS_EXECUTABLE_EXTENSIONS.contains(&ext.as_str()) {
        // Never allow executable/script extensions masquerading as benign text/documents.
        let is_exec_mime = matches!(
            detected_mime,
            "application/x-executable"
                | "application/x-dosexec"
                | "application/x-mach-binary"
                | "application/wasm"
                | "text/x-shellscript"
        );
        if !is_exec_mime
            && !allowlist
                .iter()
                .any(|a| a == detected_mime && a == "application/octet-stream")
        {
            return Some(FileTransferBlockReason::MimeMismatch);
        }
    }
    if ACTIVE_MARKUP_EXTENSIONS.contains(&ext.as_str()) {
        let active_allowed = matches!(detected_mime, "text/html" | "image/svg+xml")
            && allowlist.iter().any(|a| a == detected_mime);
        if !active_allowed {
            return Some(FileTransferBlockReason::MimeMismatch);
        }
    }
    None
}

fn looks_like_dos_or_pe(prefix: &[u8]) -> bool {
    if !prefix.starts_with(b"MZ") {
        return false;
    }
    if prefix.starts_with(b"MZ\x90\x00") || prefix.contains(&0) {
        return true;
    }
    if let Some(raw_lfanew) = prefix
        .get(0x3c..0x40)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
    {
        let e_lfanew = u32::from_le_bytes(raw_lfanew) as usize;
        if let Some(sig) = prefix.get(e_lfanew..e_lfanew.saturating_add(4))
            && sig == b"PE\0\0"
        {
            return true;
        }
    }
    false
}

/// Content-based magic-byte + OOXML + strict UTF-8 MIME sniffer.
///
/// Executable formats are checked FIRST so disguised binaries can never be classified as text or
/// benign document types.
pub fn detect_mime_from_file(
    path: &Path,
    filename: &str,
    size_bytes: u64,
) -> io::Result<&'static str> {
    let mut file = fs::File::open(path)?;
    let mut prefix = vec![
        0u8;
        usize::try_from(size_bytes)
            .unwrap_or(SNIFF_PREFIX_BYTES)
            .min(SNIFF_PREFIX_BYTES)
    ];
    let read_len = file.read(&mut prefix)?;
    prefix.truncate(read_len);

    // 1. Executable / script headers FIRST (fail-closed classification).
    if prefix.starts_with(b"\x7fELF") {
        return Ok("application/x-executable");
    }
    if looks_like_dos_or_pe(&prefix) {
        return Ok("application/x-dosexec");
    }
    if prefix.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || prefix.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || prefix.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || prefix.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || prefix.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
    {
        return Ok("application/x-mach-binary");
    }
    if prefix.starts_with(b"\x00asm") {
        return Ok("application/wasm");
    }
    if prefix.starts_with(b"#!") {
        return Ok("text/x-shellscript");
    }

    // 2. Recognized binary formats.
    if prefix.starts_with(b"%PDF-") {
        return Ok("application/pdf");
    }
    if prefix.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Ok("image/png");
    }
    if prefix.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Ok("image/jpeg");
    }
    if prefix.starts_with(b"GIF87a") || prefix.starts_with(b"GIF89a") {
        return Ok("image/gif");
    }
    if prefix.starts_with(b"RIFF") && prefix.get(8..12) == Some(b"WEBP".as_slice()) {
        return Ok("image/webp");
    }
    if prefix.starts_with(&[0x1F, 0x8B]) {
        return Ok("application/gzip");
    }
    if prefix.starts_with(b"BZh") {
        return Ok("application/x-bzip2");
    }
    if prefix.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
        return Ok("application/x-xz");
    }
    if prefix.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Ok("application/x-7z-compressed");
    }
    if prefix.len() >= 262 && prefix.get(257..262) == Some(b"ustar".as_slice()) {
        return Ok("application/x-tar");
    }
    if prefix.starts_with(b"PK\x03\x04")
        || prefix.starts_with(b"PK\x05\x06")
        || prefix.starts_with(b"PK\x07\x08")
    {
        if let Ok(Some(ooxml)) = sniff_ooxml_from_zip(&mut file, size_bytes) {
            return Ok(ooxml);
        }
        return Ok("application/zip");
    }

    // 3. Strict UTF-8 text validation (zero NUL bytes, no disallowed control characters).
    if prefix.contains(&0) {
        return Ok("application/octet-stream");
    }
    // Check UTF-8 on the prefix (ignoring a trailing split multi-byte sequence if truncated).
    let valid_prefix = match std::str::from_utf8(&prefix) {
        Ok(s) => s,
        Err(err) => {
            if err.error_len().is_some() {
                return Ok("application/octet-stream");
            }
            let Some(valid_bytes) = prefix.get(..err.valid_up_to()) else {
                return Ok("application/octet-stream");
            };
            match std::str::from_utf8(valid_bytes) {
                Ok(s) => s,
                Err(_) => return Ok("application/octet-stream"),
            }
        }
    };
    if valid_prefix
        .bytes()
        .any(|b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
    {
        return Ok("application/octet-stream");
    }

    // Validate the remainder of small/medium files too so binary payloads appended after an 8 KiB
    // text header cannot slip through as `text/plain`!
    if size_bytes > prefix.len() as u64 {
        file.seek(SeekFrom::Start(0))?;
        let mut chunk = [0u8; STREAM_CHUNK_BYTES];
        let mut carry: Vec<u8> = Vec::with_capacity(4);
        loop {
            let n = file.read(&mut chunk)?;
            if n == 0 {
                if !carry.is_empty() {
                    return Ok("application/octet-stream");
                }
                break;
            }
            let Some(read_chunk) = chunk.get(..n) else {
                return Ok("application/octet-stream");
            };
            if read_chunk
                .iter()
                .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')))
            {
                return Ok("application/octet-stream");
            }
            let combined;
            let slice = if carry.is_empty() {
                read_chunk
            } else {
                let mut v = Vec::with_capacity(carry.len() + n);
                v.extend_from_slice(&carry);
                v.extend_from_slice(read_chunk);
                carry.clear();
                combined = v;
                &combined
            };
            if let Err(err) = std::str::from_utf8(slice) {
                if err.error_len().is_some() {
                    return Ok("application/octet-stream");
                }
                if let Some(rem) = slice.get(err.valid_up_to()..) {
                    carry.extend_from_slice(rem);
                }
            }
        }
    }

    let trimmed = valid_prefix.trim_start_matches('\u{feff}').trim_start();
    let lower = trimmed.to_ascii_lowercase();

    // Active markup / polyglot XSS guards checked BEFORE generic text/plain or XML.
    if lower.starts_with("<!doctype html")
        || lower.starts_with("<html")
        || lower.starts_with("<script")
        || lower.starts_with("<head")
        || lower.starts_with("<body")
        || lower.starts_with("<iframe")
        || lower.contains("<script")
    {
        return Ok("text/html");
    }
    if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
        return Ok("image/svg+xml");
    }
    if lower.starts_with("<?xml") {
        return Ok("application/xml");
    }

    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && size_bytes <= MAX_JSON_VALIDATE_BYTES
    {
        file.seek(SeekFrom::Start(0))?;
        let mut all = Vec::with_capacity(usize::try_from(size_bytes).unwrap_or(0));
        file.read_to_end(&mut all)?;
        if serde_json::from_slice::<serde_json::Value>(&all).is_ok() {
            return Ok("application/json");
        }
    }

    if file_extension_lower(filename).as_deref() == Some("csv") {
        return Ok("text/csv");
    }

    Ok("text/plain")
}

/// Inspects ZIP central directory entries (strictly bounded, zero decompression) to distinguish
/// Office Open XML documents (`docx`, `xlsx`, `pptx`) from generic ZIP archives.
fn sniff_ooxml_from_zip(file: &mut fs::File, size_bytes: u64) -> io::Result<Option<&'static str>> {
    // End of Central Directory (EOCD) sits within the last 65,557 bytes of a ZIP file.
    let tail_len = size_bytes.min(65_557);
    let tail_start = size_bytes.saturating_sub(tail_len);
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = Vec::with_capacity(usize::try_from(tail_len).unwrap_or(0));
    file.read_to_end(&mut tail)?;

    let eocd_pos = tail.windows(4).rposition(|w| w == b"PK\x05\x06");
    let Some(pos) = eocd_pos else {
        return Ok(None);
    };
    if pos + 22 > tail.len() {
        return Ok(None);
    }
    let Some(cd_size_bytes) = tail
        .get(pos + 12..pos + 16)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
    else {
        return Ok(None);
    };
    let Some(cd_offset_bytes) = tail
        .get(pos + 16..pos + 20)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
    else {
        return Ok(None);
    };
    let cd_size = u64::from(u32::from_le_bytes(cd_size_bytes));
    let cd_offset = u64::from(u32::from_le_bytes(cd_offset_bytes));
    if cd_offset.saturating_add(cd_size) > size_bytes || cd_size as usize > MAX_ZIP_CD_READ_BYTES {
        return Ok(None);
    }

    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd)?;

    let mut has_content_types = false;
    let mut has_word = false;
    let mut has_xl = false;
    let mut has_ppt = false;

    let mut idx = 0usize;
    while idx + 46 <= cd.len() {
        if cd.get(idx..idx + 4) != Some(b"PK\x01\x02".as_slice()) {
            break;
        }
        let Some(name_len_bytes) = cd
            .get(idx + 28..idx + 30)
            .and_then(|s| <[u8; 2]>::try_from(s).ok())
        else {
            break;
        };
        let Some(extra_len_bytes) = cd
            .get(idx + 30..idx + 32)
            .and_then(|s| <[u8; 2]>::try_from(s).ok())
        else {
            break;
        };
        let Some(comment_len_bytes) = cd
            .get(idx + 32..idx + 34)
            .and_then(|s| <[u8; 2]>::try_from(s).ok())
        else {
            break;
        };
        let name_len = usize::from(u16::from_le_bytes(name_len_bytes));
        let extra_len = usize::from(u16::from_le_bytes(extra_len_bytes));
        let comment_len = usize::from(u16::from_le_bytes(comment_len_bytes));
        let name_start = idx + 46;
        let name_end = name_start.saturating_add(name_len);
        let Some(name_bytes) = cd.get(name_start..name_end) else {
            break;
        };
        if let Ok(entry_name) = std::str::from_utf8(name_bytes) {
            if entry_name == "[Content_Types].xml" {
                has_content_types = true;
            } else if entry_name.starts_with("word/") {
                has_word = true;
            } else if entry_name.starts_with("xl/") {
                has_xl = true;
            } else if entry_name.starts_with("ppt/") {
                has_ppt = true;
            }
        }
        idx = name_end
            .saturating_add(extra_len)
            .saturating_add(comment_len);
    }

    if !has_content_types {
        return Ok(None);
    }
    if has_word {
        Ok(Some(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ))
    } else if has_xl {
        Ok(Some(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ))
    } else if has_ppt {
        Ok(Some(
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        ))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use async_trait::async_trait;
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;
    use warpgate_common::{RemoteBrowserFileTransferPolicy, TargetId, TargetSessionId, UserId};

    use super::*;
    use crate::icap::{IcapScanner, IcapVerdict};

    fn meta() -> SessionMetadata {
        SessionMetadata {
            session_id: TargetSessionId(Uuid::new_v4()),
            user_id: UserId(Uuid::new_v4()),
            target_id: TargetId(Uuid::new_v4()),
            target_name: "rbi-test".into(),
        }
    }

    struct StubIcap {
        profile: &'static str,
        verdict: IcapVerdict,
    }

    #[async_trait]
    impl IcapScanner for StubIcap {
        fn profile_name(&self) -> &str {
            self.profile
        }

        async fn scan_file(&self, _: &Path, _: u64, _: &str, _: &str) -> IcapVerdict {
            self.verdict.clone()
        }
    }

    fn make_minimal_ooxml_zip(entry_name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for name in ["[Content_Types].xml", entry_name] {
            let offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let data = b"x";
            // Local file header
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[tokio::test]
    async fn sas_verifies_sha256_permissions_and_cleanup_on_drop() {
        let root = tempdir().unwrap();
        let policy = RemoteBrowserFileTransferPolicy {
            max_file_size_bytes: 1024,
            max_session_total_bytes: 2048,
            max_files_per_session: 5,
            allowed_mime_types: vec!["application/pdf".into()],
            icap_profile: None,
        };
        let sas = SessionFileSas::new(root.path(), policy, meta(), None).unwrap();
        let session_dir = sas.session_dir().to_path_buf();
        #[cfg(unix)]
        {
            let mode = fs::metadata(&session_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        let content = b"%PDF-1.7\nhello secure pdf";
        let expected_sha = HEXLOWER.encode(&Sha256::digest(content));
        let cancel = CancellationToken::new();
        let verified = sas
            .inspect_stream(
                FileTransferDirection::Upload,
                "../../evil/report.pdf",
                Cursor::new(content),
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(verified.sha256, expected_sha);
        assert_eq!(verified.size_bytes, content.len() as u64);
        assert_eq!(verified.detected_mime, "application/pdf");
        assert_eq!(verified.filename, "report.pdf");
        #[cfg(unix)]
        {
            let mode = fs::metadata(&verified.path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let vpath = verified.path.clone();
        drop(verified);
        assert!(!vpath.exists(), "VerifiedTransfer Drop must unlink file");

        drop(sas);
        assert!(
            !session_dir.exists(),
            "SessionFileSas Drop must remove session dir"
        );
    }

    #[tokio::test]
    async fn sas_enforces_size_limit_session_quota_file_count_and_empty_allowlist() {
        let root = tempdir().unwrap();
        let cancel = CancellationToken::new();

        // Empty allowlist fails closed
        let empty_sas = SessionFileSas::new(
            root.path(),
            RemoteBrowserFileTransferPolicy::default(),
            meta(),
            None,
        )
        .unwrap();
        let err = empty_sas
            .inspect_stream(
                FileTransferDirection::Upload,
                "a.txt",
                Cursor::new(b"hello"),
                &cancel,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err.reason, FileTransferBlockReason::EmptyAllowlist);

        // Size bomb & quotas
        let policy = RemoteBrowserFileTransferPolicy {
            max_file_size_bytes: 16,
            max_session_total_bytes: 24,
            max_files_per_session: 2,
            allowed_mime_types: vec!["text/plain".into()],
            icap_profile: None,
        };
        let sas = SessionFileSas::new(root.path(), policy, meta(), None).unwrap();

        let err_size = sas
            .inspect_stream(
                FileTransferDirection::Upload,
                "big.txt",
                Cursor::new(vec![b'a'; 17]),
                &cancel,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err_size.reason, FileTransferBlockReason::SizeLimitExceeded);

        // First valid file (12 bytes)
        let _ok1 = sas
            .inspect_stream(
                FileTransferDirection::Upload,
                "one.txt",
                Cursor::new(vec![b'a'; 12]),
                &cancel,
            )
            .await
            .unwrap();

        // Second file (13 bytes) pushes cumulative 12+13=25 > 24
        let err_quota = sas
            .inspect_stream(
                FileTransferDirection::Upload,
                "two.txt",
                Cursor::new(vec![b'b'; 13]),
                &cancel,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(
            err_quota.reason,
            FileTransferBlockReason::SessionQuotaExceeded
        );

        // Second valid file (10 bytes -> cumulative 22, count 2)
        let _ok2 = sas
            .inspect_stream(
                FileTransferDirection::Upload,
                "two.txt",
                Cursor::new(vec![b'b'; 10]),
                &cancel,
            )
            .await
            .unwrap();

        // Third file hits max_files_per_session = 2
        let err_count = sas
            .inspect_stream(
                FileTransferDirection::Upload,
                "three.txt",
                Cursor::new(b"x"),
                &cancel,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err_count.reason, FileTransferBlockReason::FileCountExceeded);
    }

    #[tokio::test]
    async fn sas_rejects_disguised_executables_polyglots_and_allows_ooxml() {
        let root = tempdir().unwrap();
        let cancel = CancellationToken::new();
        let policy = RemoteBrowserFileTransferPolicy {
            max_file_size_bytes: 1024 * 1024,
            max_session_total_bytes: 4 * 1024 * 1024,
            max_files_per_session: 20,
            allowed_mime_types: vec![
                "text/plain".into(),
                "application/pdf".into(),
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document".into(),
            ],
            icap_profile: None,
        };
        let sas = SessionFileSas::new(root.path(), policy, meta(), None).unwrap();

        for (name, payload, expected_mime) in [
            (
                "notes.txt",
                b"\x7fELF\x02\x01\x01\x00".as_slice(),
                "application/x-executable",
            ),
            (
                "invoice.pdf",
                b"MZ\x90\x00\x03\x00\x00\x00".as_slice(),
                "application/x-dosexec",
            ),
            (
                "readme.txt",
                b"\xCF\xFA\xED\xFE\x07\x00\x00\x01".as_slice(),
                "application/x-mach-binary",
            ),
            (
                "script.txt",
                b"#!/bin/sh\necho hi".as_slice(),
                "text/x-shellscript",
            ),
            (
                "xss.txt",
                b"<!DOCTYPE html><script>alert(1)</script>".as_slice(),
                "text/html",
            ),
            (
                "icon.txt",
                b"<svg xmlns='http://www.w3.org/2000/svg'></svg>".as_slice(),
                "image/svg+xml",
            ),
        ] {
            let err = sas
                .inspect_stream(
                    FileTransferDirection::Upload,
                    name,
                    Cursor::new(payload),
                    &cancel,
                )
                .await
                .err()
                .unwrap();
            assert_eq!(
                err.reason,
                FileTransferBlockReason::MimeNotAllowed,
                "{name}"
            );
            assert_eq!(err.detected_mime, expected_mime, "{name}");
            assert!(!err.sha256.is_empty());
        }

        // Dangerous extension spoofing (plain text named .exe or .html)
        for bad_name in ["payload.exe", "page.html", "vector.svg", "run.sh"] {
            let err = sas
                .inspect_stream(
                    FileTransferDirection::Upload,
                    bad_name,
                    Cursor::new(b"plain harmless text"),
                    &cancel,
                )
                .await
                .err()
                .unwrap();
            assert_eq!(
                err.reason,
                FileTransferBlockReason::MimeMismatch,
                "{bad_name}"
            );
        }

        // Binary appended past 8 KiB prefix must not pass as text/plain.
        let mut polyglot = vec![b'A'; SNIFF_PREFIX_BYTES + 100];
        polyglot.push(0x00);
        polyglot.extend_from_slice(b"\x7fELF");
        let err_poly = sas
            .inspect_stream(
                FileTransferDirection::Upload,
                "polyglot.txt",
                Cursor::new(polyglot),
                &cancel,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err_poly.reason, FileTransferBlockReason::MimeNotAllowed);
        assert_eq!(err_poly.detected_mime, "application/octet-stream");

        // Plain ASCII text starting with "MZ" must NOT false-positive as PE/DOS executable.
        let ok_mz_text = sas
            .inspect_stream(
                FileTransferDirection::Upload,
                "mz-report.txt",
                Cursor::new(b"MZ-100 quarterly report\n"),
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(ok_mz_text.detected_mime, "text/plain");

        // OOXML .docx detected from central directory without decompression
        let docx = make_minimal_ooxml_zip("word/document.xml");
        let ok = sas
            .inspect_stream(
                FileTransferDirection::Download,
                "report.docx",
                Cursor::new(docx),
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(
            ok.detected_mime,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );
    }

    #[tokio::test]
    async fn sas_icap_fail_closed_and_orphan_sweep() {
        let root = tempdir().unwrap();
        let cancel = CancellationToken::new();

        // Seed orphan dir and orphan file before sweep
        let stale_dir = root.path().join(Uuid::new_v4().to_string());
        fs::create_dir(&stale_dir).unwrap();
        fs::write(stale_dir.join("stale.staging"), b"secret").unwrap();
        let stale_file = root.path().join("orphan.tmp");
        fs::write(&stale_file, b"leftover").unwrap();
        assert_eq!(sweep_orphan_sas_dirs(root.path()).unwrap(), 2);
        assert!(!stale_dir.exists());
        assert!(!stale_file.exists());

        let policy = RemoteBrowserFileTransferPolicy {
            max_file_size_bytes: 1024,
            max_session_total_bytes: 2048,
            max_files_per_session: 5,
            allowed_mime_types: vec!["text/plain".into()],
            icap_profile: Some("av-1".into()),
        };

        // Missing registered scanner fails closed
        let sas_missing = SessionFileSas::new(root.path(), policy.clone(), meta(), None).unwrap();
        let err = sas_missing
            .inspect_stream(
                FileTransferDirection::Upload,
                "a.txt",
                Cursor::new(b"hi"),
                &cancel,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err.reason, FileTransferBlockReason::IcapUnavailable);

        // Infected verdict fails closed & deletes staging file
        let infected_stub = Arc::new(StubIcap {
            profile: "av-1",
            verdict: IcapVerdict::Infected {
                threat: "Eicar-Test".into(),
            },
        });
        let sas_inf =
            SessionFileSas::new(root.path(), policy.clone(), meta(), Some(infected_stub)).unwrap();
        let err_inf = sas_inf
            .inspect_stream(
                FileTransferDirection::Upload,
                "eicar.txt",
                Cursor::new(b"hi"),
                &cancel,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(err_inf.reason, FileTransferBlockReason::IcapInfected);
        assert_eq!(err_inf.icap_status, IcapAuditStatus::Infected);
        assert_eq!(fs::read_dir(sas_inf.session_dir()).unwrap().count(), 0);

        // Clean verdict succeeds
        let clean_stub = Arc::new(StubIcap {
            profile: "av-1",
            verdict: IcapVerdict::Clean,
        });
        let sas_clean = SessionFileSas::new(root.path(), policy, meta(), Some(clean_stub)).unwrap();
        let ok = sas_clean
            .inspect_stream(
                FileTransferDirection::Upload,
                "clean.txt",
                Cursor::new(b"hi"),
                &cancel,
            )
            .await
            .unwrap();
        assert_eq!(ok.icap_status, IcapAuditStatus::Clean);
    }
}
