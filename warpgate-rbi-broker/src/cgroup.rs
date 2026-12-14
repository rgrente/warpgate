use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use uuid::Uuid;

use crate::error::BrokerError;

/// Prefix for per-session host cgroup v2 directory names.
pub const SESSION_CGROUP_PREFIX: &str = "rbi-session-";

/// Resource limits enforced on a per-session host cgroup v2 directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupLimits {
    /// CPU quota in microseconds per `cpu_period_us` (written as first token of `cpu.max`).
    pub cpu_quota_us: u64,
    /// CPU period in microseconds (written as second token of `cpu.max`).
    pub cpu_period_us: u64,
    /// Hard memory limit in bytes (written to `memory.max`).
    pub memory_max_bytes: u64,
    /// Maximum number of processes/threads in the cgroup (written to `pids.max`).
    pub pids_max: u64,
}

impl CgroupLimits {
    /// Formats the cgroup v2 `cpu.max` value (`"<quota> <period>"`).
    pub fn cpu_max_value(&self) -> String {
        format!("{} {}", self.cpu_quota_us, self.cpu_period_us)
    }
}

/// Method used to terminate processes inside a session cgroup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupKillMethod {
    /// Wrote `1` to `cgroup.kill`.
    CgroupKillFile,
    /// Fell back to reading `cgroup.procs` and sending `SIGKILL` to each PID.
    ProcsFallback { signaled_pids: usize },
}

/// Manages per-session host cgroup v2 directories under a configurable parent root.
///
/// Parameterized over `root` so tests can exercise real filesystem operations against a
/// temporary directory while production points at e.g. `/sys/fs/cgroup/warpgate-rbi.slice`.
#[derive(Debug, Clone)]
pub struct CgroupManager {
    root: PathBuf,
}

impl CgroupManager {
    /// Creates a cgroup manager rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Returns the configured cgroup parent root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Formats the deterministic cgroup directory name for `session_id`.
    pub fn session_dir_name(session_id: Uuid) -> String {
        format!("{SESSION_CGROUP_PREFIX}{session_id}")
    }

    /// Parses a session `Uuid` from a cgroup directory name if it matches `rbi-session-{uuid}`.
    pub fn parse_session_dir_name(name: &str) -> Option<Uuid> {
        let raw_uuid = name.strip_prefix(SESSION_CGROUP_PREFIX)?;
        Uuid::parse_str(raw_uuid).ok()
    }

    /// Returns the full host filesystem path for a session's cgroup directory.
    pub fn session_path(&self, session_id: Uuid) -> PathBuf {
        self.root.join(Self::session_dir_name(session_id))
    }

    /// Returns the cgroup path formatted for `ctr --cgroup` (stripped of `/sys/fs/cgroup` prefix
    /// when rooted under `/sys/fs/cgroup`, otherwise the full path).
    pub fn ctr_cgroup_path(&self, session_id: Uuid) -> String {
        let full = self.session_path(session_id);
        full.strip_prefix("/sys/fs/cgroup").map_or_else(
            |_| full.to_string_lossy().into_owned(),
            |rel| format!("/{}", rel.to_string_lossy()),
        )
    }

    /// Creates the per-session cgroup directory and writes `cpu.max`, `memory.max`, and `pids.max`.
    pub fn create_session_cgroup(
        &self,
        session_id: Uuid,
        limits: &CgroupLimits,
    ) -> Result<PathBuf, BrokerError> {
        if limits.cpu_quota_us == 0 || limits.cpu_period_us == 0 {
            return Err(BrokerError::Cgroup(
                "cpu_quota_us and cpu_period_us must be non-zero".to_owned(),
            ));
        }
        if limits.memory_max_bytes == 0 || limits.pids_max == 0 {
            return Err(BrokerError::Cgroup(
                "memory_max_bytes and pids_max must be non-zero".to_owned(),
            ));
        }

        fs::create_dir_all(&self.root).map_err(|err| {
            BrokerError::Cgroup(format!(
                "failed to create cgroup parent {}: {err}",
                self.root.display()
            ))
        })?;

        let dir = self.session_path(session_id);
        fs::create_dir(&dir).map_err(|err| {
            BrokerError::Cgroup(format!(
                "failed to create session cgroup {}: {err}",
                dir.display()
            ))
        })?;

        let write_result = (|| -> Result<(), BrokerError> {
            fs::write(dir.join("cpu.max"), limits.cpu_max_value()).map_err(|err| {
                BrokerError::Cgroup(format!("failed to write cpu.max in {}: {err}", dir.display()))
            })?;
            fs::write(dir.join("memory.max"), limits.memory_max_bytes.to_string()).map_err(
                |err| {
                    BrokerError::Cgroup(format!(
                        "failed to write memory.max in {}: {err}",
                        dir.display()
                    ))
                },
            )?;
            fs::write(dir.join("pids.max"), limits.pids_max.to_string()).map_err(|err| {
                BrokerError::Cgroup(format!(
                    "failed to write pids.max in {}: {err}",
                    dir.display()
                ))
            })?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = self.remove_session_dir(&dir);
            return Err(err);
        }

        Ok(dir)
    }

    /// Terminates all processes in the session cgroup by writing `1` to `cgroup.kill`,
    /// falling back to sending `SIGKILL` to every PID listed in `cgroup.procs`.
    pub fn kill_session_cgroup(&self, session_id: Uuid) -> Result<CgroupKillMethod, BrokerError> {
        let dir = self.session_path(session_id);
        if !dir.exists() {
            return Ok(CgroupKillMethod::CgroupKillFile);
        }

        let kill_file = dir.join("cgroup.kill");
        if fs::write(&kill_file, "1").is_ok() {
            return Ok(CgroupKillMethod::CgroupKillFile);
        }

        // Fallback for older kernels or restricted environments without writable `cgroup.kill`:
        // read `cgroup.procs` and send SIGKILL to each PID.
        let procs_file = dir.join("cgroup.procs");
        let signaled_pids = match fs::read_to_string(&procs_file) {
            Ok(contents) => Self::kill_pids_from_procs(&contents),
            Err(err) if err.kind() == ErrorKind::NotFound => 0,
            Err(err) => {
                return Err(BrokerError::Cgroup(format!(
                    "failed to write {} and failed to read {}: {err}",
                    kill_file.display(),
                    procs_file.display()
                )));
            }
        };

        Ok(CgroupKillMethod::ProcsFallback { signaled_pids })
    }

    /// Kills all processes in the session cgroup and removes the session cgroup directory.
    ///
    /// Idempotent: returns `Ok(())` if the session cgroup directory does not exist.
    pub fn destroy_session_cgroup(&self, session_id: Uuid) -> Result<(), BrokerError> {
        let dir = self.session_path(session_id);
        if !dir.exists() {
            return Ok(());
        }

        let _ = self.kill_session_cgroup(session_id)?;
        self.remove_session_dir(&dir)
    }

    /// Scans `self.root` for per-session cgroup directories (`rbi-session-{uuid}`).
    pub fn list_session_cgroups(&self) -> Result<Vec<Uuid>, BrokerError> {
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(BrokerError::Cgroup(format!(
                    "failed to read cgroup parent {}: {err}",
                    self.root.display()
                )));
            }
        };

        let mut sessions = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| {
                BrokerError::Cgroup(format!(
                    "failed to inspect cgroup entry in {}: {err}",
                    self.root.display()
                ))
            })?;
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str()
                && let Some(session_id) = Self::parse_session_dir_name(name)
            {
                sessions.push(session_id);
            }
        }

        sessions.sort_unstable();
        Ok(sessions)
    }

    fn kill_pids_from_procs(contents: &str) -> usize {
        let mut signaled = 0usize;
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(raw_pid) = trimmed.parse::<i32>() else {
                continue;
            };
            // Never signal PID <= 1 (PID 0 = own process group, PID -1 = all processes, PID 1 = init).
            if raw_pid <= 1 {
                continue;
            }
            match kill(Pid::from_raw(raw_pid), Signal::SIGKILL) {
                Ok(()) => {
                    signaled += 1;
                }
                Err(nix::errno::Errno::ESRCH) => {
                    // Process already exited.
                }
                Err(err) => {
                    tracing::warn!(
                        pid = raw_pid,
                        error = %err,
                        "Failed to SIGKILL process from cgroup.procs"
                    );
                }
            }
        }
        signaled
    }

    fn remove_session_dir(&self, dir: &Path) -> Result<(), BrokerError> {
        // Defensive guard: only ever remove direct `rbi-session-{uuid}` children of `self.root`.
        let is_valid_child = dir.parent() == Some(self.root.as_path())
            && dir
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(Self::parse_session_dir_name)
                .is_some();
        if !is_valid_child {
            return Err(BrokerError::Cgroup(format!(
                "refusing to remove unexpected cgroup path {}",
                dir.display()
            )));
        }

        match Self::rmdir_with_retry(dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::DirectoryNotEmpty => {
                // On real cgroupfs, kernel control files cannot be unlinked (`EPERM`) and
                // vanish automatically when `rmdir` succeeds. First remove nested child
                // sub-cgroup directories depth-first using `rmdir` only.
                let _ = Self::remove_child_dirs_only(dir).map_err(|rm_err| {
                    BrokerError::Cgroup(format!(
                        "failed to remove nested cgroup directories under {}: {rm_err}",
                        dir.display()
                    ))
                })?;

                match Self::rmdir_with_retry(dir) {
                    Ok(()) => Ok(()),
                    Err(retry_err) if retry_err.kind() == ErrorKind::DirectoryNotEmpty => {
                        // On real cgroupfs, `rmdir(dir)` succeeds once all child sub-cgroups are
                        // gone. Reaching `DirectoryNotEmpty` again indicates regular non-directory
                        // entries exist (e.g. unit-test tempdirs on tmpfs/ext4).
                        if Self::has_non_dir_entries(dir) {
                            fs::remove_dir_all(dir).map_err(|rm_err| {
                                BrokerError::Cgroup(format!(
                                    "failed to remove session cgroup directory {}: {rm_err}",
                                    dir.display()
                                ))
                            })?;
                            return Ok(());
                        }
                        Err(BrokerError::Cgroup(format!(
                            "failed to remove session cgroup {}: {retry_err}",
                            dir.display()
                        )))
                    }
                    Err(retry_err) => Err(BrokerError::Cgroup(format!(
                        "failed to remove session cgroup {}: {retry_err}",
                        dir.display()
                    ))),
                }
            }
            Err(err) => Err(BrokerError::Cgroup(format!(
                "failed to remove session cgroup {}: {err}",
                dir.display()
            ))),
        }
    }

    fn rmdir_with_retry(dir: &Path) -> Result<(), std::io::Error> {
        let mut last_err = None;
        for attempt in 0..5u8 {
            match fs::remove_dir(dir) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
                Err(err) if err.kind() == ErrorKind::ResourceBusy && attempt < 4 => {
                    last_err = Some(err);
                    thread::sleep(Duration::from_millis(20));
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(ErrorKind::ResourceBusy, "cgroup directory remained busy")
        }))
    }

    /// Recursively removes child directories using `rmdir` only (never unlinking files).
    ///
    /// Returns `Ok(true)` if every child directory was removed via `rmdir`, or `Ok(false)`
    /// if a child directory still returned `DirectoryNotEmpty` (regular files on a non-cgroupfs
    /// filesystem such as unit-test tempdirs).
    fn remove_child_dirs_only(dir: &Path) -> Result<bool, std::io::Error> {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(true),
            Err(err) => return Err(err),
        };

        let mut all_dirs_removed = true;
        for entry in entries {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if !file_type.is_dir() {
                continue;
            }
            let child = entry.path();
            if !Self::remove_child_dirs_only(&child)? {
                all_dirs_removed = false;
                continue;
            }
            match Self::rmdir_with_retry(&child) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::DirectoryNotEmpty => {
                    all_dirs_removed = false;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(all_dirs_removed)
    }

    fn has_non_dir_entries(dir: &Path) -> bool {
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                return true;
            }
            if Self::has_non_dir_entries(&entry.path()) {
                return true;
            }
        }
        false
    }
}
