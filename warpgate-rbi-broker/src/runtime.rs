use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::process::Command;
use uuid::Uuid;

use crate::error::BrokerError;
use crate::protocol::SessionProfile;

/// Deterministic containerd container ID prefix for broker-managed RBI sandboxes.
pub const CONTAINER_ID_PREFIX: &str = "warpgate-rbi-";

/// Default host directory where Kata Containers exposes per-VM hybrid vsock sockets
/// (`/run/vc/vm/<container_id>/kata.hvsock`).
pub const KATA_VM_RUN_ROOT: &str = "/run/vc/vm";

/// Maximum number of bounded readiness polls for Kata's `kata.hvsock` socket after `ctr run --detach`.
pub const VSOCK_POLL_MAX_ATTEMPTS: usize = 10;

/// Interval between `kata.hvsock` materialization polls (10 x 50ms = 500ms total bound).
pub const VSOCK_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Default placeholder immutable image digest used when no operator digest is configured.
pub const DEFAULT_IMAGE_REF_PLACEHOLDER: &str =
    "ghcr.io/warp-tech/warpgate-rbi-guest@sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Returns the expected host Kata hybrid vsock UDS path for `container_id`.
pub fn kata_hvsock_path(container_id: &str) -> PathBuf {
    PathBuf::from(KATA_VM_RUN_ROOT)
        .join(container_id)
        .join("kata.hvsock")
}

/// Formats the deterministic containerd container ID for `session_id`.
pub fn container_id_for_session(session_id: Uuid) -> String {
    format!("{CONTAINER_ID_PREFIX}{session_id}")
}

/// Parses a session `Uuid` from a containerd container ID if it matches `warpgate-rbi-{uuid}`.
pub fn parse_session_from_container_id(container_id: &str) -> Option<Uuid> {
    let raw = container_id.strip_prefix(CONTAINER_ID_PREFIX)?;
    Uuid::parse_str(raw).ok()
}

/// Broker-assembled spawn parameters passed to a `ContainerRuntime`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSpawnSpec {
    pub session_id: Uuid,
    pub container_id: String,
    pub profile: SessionProfile,
    /// Cgroup path formatted for the container runtime (`ctr --cgroup`).
    pub cgroup_path: String,
    /// Host vsock UDS path exposed for the session.
    pub vsock_uds_path: PathBuf,
}

/// Information returned by a `ContainerRuntime` after spawning a sandbox task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeTaskInfo {
    pub session_id: Uuid,
    pub container_id: String,
    pub vsock_uds_path: PathBuf,
}

/// Abstraction over the containerd / Kata sandbox runtime.
#[async_trait]
pub trait ContainerRuntime: Send + Sync {
    /// Spawns a new isolated sandbox container/VM for the given session spec.
    async fn spawn(&self, spec: &RuntimeSpawnSpec) -> Result<RuntimeTaskInfo, BrokerError>;

    /// Force-kills and removes the sandbox task and container for `session_id`.
    ///
    /// Must be idempotent when the task or container is already gone.
    async fn destroy(&self, session_id: Uuid) -> Result<(), BrokerError>;

    /// Lists all session IDs currently known to the container runtime.
    async fn list_tasks(&self) -> Result<Vec<Uuid>, BrokerError>;
}

/// Configuration for `CtrKataRuntime`.
///
/// All fields here are owned exclusively by the privileged broker process (CLI / host config)
/// and are NEVER supplied over the UDS protocol by Warpgate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtrKataConfig {
    pub ctr_binary: PathBuf,
    pub namespace: String,
    pub runtime: String,
    pub runtime_config_path: PathBuf,
    pub image_ref: String,
    /// Optional container-level seccomp profile JSON passed to `ctr run --seccomp --seccomp-profile`.
    ///
    /// Security scope note:
    /// - The container's PID 1 supervisor (`warpgate-rbi-guest`) communicates with the host over
    ///   Kata's hybrid vsock transport and therefore requires `socket(AF_VSOCK)` (address family 40)
    ///   to remain allowed at the container level.
    /// - `deploy/seccomp-chromium.json` is the **Chromium-level** seccomp profile that explicitly
    ///   denies `socket(AF_VSOCK)`, `io_uring_*`, `ptrace`, and `process_vm_*`; it is intended to
    ///   be applied to the Chromium child process after privilege drop (Tranche 3.4 / Chromium
    ///   wrapper) rather than blocking PID 1 from opening host vsock channels.
    pub seccomp_profile_path: Option<PathBuf>,
}

impl Default for CtrKataConfig {
    fn default() -> Self {
        Self {
            ctr_binary: PathBuf::from("ctr"),
            namespace: "warpgate-rbi".to_owned(),
            runtime: "io.containerd.kata.v2".to_owned(),
            runtime_config_path: PathBuf::from("/etc/warpgate-rbi/kata-configuration.toml"),
            image_ref: DEFAULT_IMAGE_REF_PLACEHOLDER.to_owned(),
            seccomp_profile_path: Some(PathBuf::from("/etc/warpgate-rbi/seccomp-container.json")),
        }
    }
}

/// Containerd CLI (`ctr`) runtime adapter configured for Kata Containers (`io.containerd.kata.v2`).
#[derive(Debug, Clone)]
pub struct CtrKataRuntime {
    config: CtrKataConfig,
}

impl CtrKataRuntime {
    /// Creates a new `CtrKataRuntime` with the given broker-owned configuration.
    pub const fn new(config: CtrKataConfig) -> Self {
        Self { config }
    }

    /// Returns the runtime configuration.
    pub const fn config(&self) -> &CtrKataConfig {
        &self.config
    }

    /// Builds the `ctr` argument list for launching a detached read-only Kata sandbox container.
    ///
    /// Mounts writable tmpfs filesystems only for:
    /// - `/etc/chromium/policies/managed` (`noexec`, UID-0-only managed policy JSON)
    /// - `/run/warpgate-rbi-guest` (UID-0-only single-shot control/egress runtime sockets)
    /// - `/tmp` (256 MiB ephemeral tmpfs for UID 1000 Chromium profile)
    ///
    /// `/etc/ssl/certs` is intentionally NOT overlaid with tmpfs so the read-only rootfs system
    /// root CAs remain intact; optional custom CAs are supplied via Chromium's `CACertificates`
    /// enterprise policy in `/etc/chromium/policies/managed/rbi.json`.
    ///
    /// Propagates `spec.profile.default_cgroup_limits()` via `--memory-limit`, `--cpu-quota`, and
    /// `--cpu-period` so Kata/containerd VM sizing aligns with the host cgroup v2 limits.
    ///
    /// Passes `--seccomp --seccomp-profile <path>` only when `seccomp_profile_path` is configured
    /// for container-level enforcement (note that PID 1 requires `AF_VSOCK` for host vsock, while
    /// `seccomp-chromium.json` denies `AF_VSOCK` for Chromium processes).
    pub fn build_run_args(&self, spec: &RuntimeSpawnSpec) -> Vec<String> {
        let limits = spec.profile.default_cgroup_limits();
        let mut args = vec![
            "-n".to_owned(),
            self.config.namespace.clone(),
            "run".to_owned(),
            "--detach".to_owned(),
            "--read-only".to_owned(),
            "--runtime".to_owned(),
            self.config.runtime.clone(),
            "--runtime-config-path".to_owned(),
            self.config
                .runtime_config_path
                .to_string_lossy()
                .into_owned(),
            "--cgroup".to_owned(),
            spec.cgroup_path.clone(),
            "--memory-limit".to_owned(),
            limits.memory_max_bytes.to_string(),
            "--cpu-quota".to_owned(),
            limits.cpu_quota_us.to_string(),
            "--cpu-period".to_owned(),
            limits.cpu_period_us.to_string(),
            "--mount".to_owned(),
            "type=tmpfs,dst=/etc/chromium/policies/managed,options=rw:nosuid:nodev:noexec:mode=0755"
                .to_owned(),
            "--mount".to_owned(),
            "type=tmpfs,dst=/run/warpgate-rbi-guest,options=rw:nosuid:nodev:mode=0700".to_owned(),
            "--mount".to_owned(),
            "type=tmpfs,dst=/tmp,options=rw:nosuid:nodev:mode=1777:size=268435456".to_owned(),
            "--label".to_owned(),
            format!("warpgate.rbi.session_id={}", spec.session_id),
            "--label".to_owned(),
            format!(
                "warpgate.rbi.vsock_uds_path={}",
                spec.vsock_uds_path.display()
            ),
        ];

        // Container-level seccomp profile (if configured). Note: container PID 1 supervisor uses
        // AF_VSOCK for host communication, whereas `seccomp-chromium.json` denies AF_VSOCK and is
        // scoped to the Chromium process (Tranche 3.4 / Chromium wrapper).
        if let Some(seccomp_path) = &self.config.seccomp_profile_path {
            args.push("--seccomp".to_owned());
            args.push("--seccomp-profile".to_owned());
            args.push(seccomp_path.to_string_lossy().into_owned());
        }

        args.push(self.config.image_ref.clone());
        args.push(spec.container_id.clone());
        args
    }

    /// Resolves the host vsock UDS path for a spawned Kata sandbox, polling briefly (10x 50ms =
    /// 500ms) for Kata/QEMU to materialize `/run/vc/vm/<container_id>/kata.hvsock` after
    /// `ctr run --detach`.
    ///
    /// With Kata Containers hybrid vsock (`use_vsock = true`), QEMU creates the host UDS at
    /// `/run/vc/vm/<container_id>/kata.hvsock`. When that socket appears, the broker links it
    /// into its configured `spec.vsock_uds_path` staging path so Warpgate connects to a stable,
    /// broker-owned path (falling back to the raw Kata socket path if symlinking fails, or to
    /// `spec.vsock_uds_path` when the Kata socket does not materialize within the bounded poll).
    pub async fn resolve_vsock_uds_path(&self, spec: &RuntimeSpawnSpec) -> PathBuf {
        self.resolve_vsock_uds_path_in_root(
            Path::new(KATA_VM_RUN_ROOT),
            spec,
            VSOCK_POLL_MAX_ATTEMPTS,
            VSOCK_POLL_INTERVAL,
        )
        .await
    }

    /// Resolves and links `kata.hvsock` under an explicit `kata_vm_root` directory with a bounded
    /// readiness poll (`max_attempts` retries separated by `poll_interval`).
    pub async fn resolve_vsock_uds_path_in_root(
        &self,
        kata_vm_root: &Path,
        spec: &RuntimeSpawnSpec,
        max_attempts: usize,
        poll_interval: Duration,
    ) -> PathBuf {
        let kata_sock = kata_vm_root.join(&spec.container_id).join("kata.hvsock");
        for attempt in 0..=max_attempts {
            if kata_sock.exists() {
                if let Some(parent) = spec.vsock_uds_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::remove_file(&spec.vsock_uds_path);
                if std::os::unix::fs::symlink(&kata_sock, &spec.vsock_uds_path).is_ok() {
                    return spec.vsock_uds_path.clone();
                }
                return kata_sock;
            }
            if attempt < max_attempts {
                tokio::time::sleep(poll_interval).await;
            }
        }
        tracing::warn!(
            container_id = %spec.container_id,
            kata_sock = %kata_sock.display(),
            fallback_path = %spec.vsock_uds_path.display(),
            attempts = max_attempts.saturating_add(1),
            "Kata hvsock socket did not materialize before poll timeout; returning staging path"
        );
        spec.vsock_uds_path.clone()
    }

    /// Builds the `ctr` argument list for force-killing a running task.
    pub fn build_task_kill_args(&self, container_id: &str) -> Vec<String> {
        vec![
            "-n".to_owned(),
            self.config.namespace.clone(),
            "tasks".to_owned(),
            "kill".to_owned(),
            "--signal".to_owned(),
            "SIGKILL".to_owned(),
            container_id.to_owned(),
        ]
    }

    /// Builds the `ctr` argument list for removing a task.
    pub fn build_task_rm_args(&self, container_id: &str) -> Vec<String> {
        vec![
            "-n".to_owned(),
            self.config.namespace.clone(),
            "tasks".to_owned(),
            "rm".to_owned(),
            "--force".to_owned(),
            container_id.to_owned(),
        ]
    }

    /// Builds the `ctr` argument list for removing a container record.
    pub fn build_container_rm_args(&self, container_id: &str) -> Vec<String> {
        vec![
            "-n".to_owned(),
            self.config.namespace.clone(),
            "containers".to_owned(),
            "rm".to_owned(),
            container_id.to_owned(),
        ]
    }

    /// Builds the `ctr` argument list for listing container IDs in the RBI namespace.
    pub fn build_containers_ls_args(&self) -> Vec<String> {
        vec![
            "-n".to_owned(),
            self.config.namespace.clone(),
            "containers".to_owned(),
            "ls".to_owned(),
            "-q".to_owned(),
        ]
    }

    /// Parses newline-delimited container IDs from `ctr containers ls -q` into session `Uuid`s.
    pub fn parse_container_list(stdout: &str) -> Vec<Uuid> {
        let mut sessions: Vec<Uuid> = stdout
            .lines()
            .filter_map(|line| parse_session_from_container_id(line.trim()))
            .collect();
        sessions.sort_unstable();
        sessions.dedup();
        sessions
    }

    async fn run_ctr(&self, args: &[String]) -> Result<String, BrokerError> {
        let output = Command::new(&self.config.ctr_binary)
            .args(args)
            .output()
            .await
            .map_err(|err| {
                BrokerError::Runtime(format!(
                    "failed to execute {}: {err}",
                    self.config.ctr_binary.display()
                ))
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(BrokerError::Runtime(format!(
                "ctr {:?} exited with {}: {}",
                args,
                output.status,
                stderr.trim()
            )));
        }

        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

#[async_trait]
impl ContainerRuntime for CtrKataRuntime {
    async fn spawn(&self, spec: &RuntimeSpawnSpec) -> Result<RuntimeTaskInfo, BrokerError> {
        let args = self.build_run_args(spec);
        let _ = self.run_ctr(&args).await?;
        let vsock_uds_path = self.resolve_vsock_uds_path(spec).await;
        Ok(RuntimeTaskInfo {
            session_id: spec.session_id,
            container_id: spec.container_id.clone(),
            vsock_uds_path,
        })
    }

    async fn destroy(&self, session_id: Uuid) -> Result<(), BrokerError> {
        let container_id = container_id_for_session(session_id);

        // Best-effort SIGKILL and task removal; container may already be stopped or absent.
        let _ = self.run_ctr(&self.build_task_kill_args(&container_id)).await;
        let _ = self.run_ctr(&self.build_task_rm_args(&container_id)).await;

        if let Err(err) = self
            .run_ctr(&self.build_container_rm_args(&container_id))
            .await
        {
            let msg = err.to_string().to_ascii_lowercase();
            if !msg.contains("not found") {
                return Err(err);
            }
        }
        Ok(())
    }

    async fn list_tasks(&self) -> Result<Vec<Uuid>, BrokerError> {
        let stdout = self.run_ctr(&self.build_containers_ls_args()).await?;
        Ok(Self::parse_container_list(&stdout))
    }
}

/// Recorded state inside `MockContainerRuntime` for deterministic testing.
#[derive(Debug, Default)]
struct MockRuntimeState {
    active: BTreeMap<Uuid, RuntimeSpawnSpec>,
    destroyed: Vec<Uuid>,
    fail_next_spawn: Option<String>,
    fail_next_destroy: Option<String>,
}

/// In-memory mock `ContainerRuntime` for unit and integration tests.
#[derive(Debug, Default, Clone)]
pub struct MockContainerRuntime {
    state: Arc<Mutex<MockRuntimeState>>,
}

impl MockContainerRuntime {
    /// Creates an empty mock container runtime.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pre-seeds an orphaned task directly in the mock runtime (without a broker lease).
    pub fn insert_orphan_task(&self, session_id: Uuid) {
        if let Ok(mut guard) = self.state.lock() {
            guard.active.insert(
                session_id,
                RuntimeSpawnSpec {
                    session_id,
                    container_id: container_id_for_session(session_id),
                    profile: SessionProfile::Standard,
                    cgroup_path: format!("/warpgate-rbi.slice/rbi-session-{session_id}"),
                    vsock_uds_path: PathBuf::from(format!("/run/warpgate-rbi/{session_id}.vsock")),
                },
            );
        }
    }

    /// Configures the next `spawn` call to fail with `message`.
    pub fn fail_next_spawn(&self, message: impl Into<String>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next_spawn = Some(message.into());
        }
    }

    /// Configures the next `destroy` call to fail with `message`.
    pub fn fail_next_destroy(&self, message: impl Into<String>) {
        if let Ok(mut guard) = self.state.lock() {
            guard.fail_next_destroy = Some(message.into());
        }
    }

    /// Returns a snapshot of currently active spawn specs.
    pub fn active_specs(&self) -> Vec<RuntimeSpawnSpec> {
        self.state
            .lock()
            .map(|guard| guard.active.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns all session IDs passed to `destroy` in call order.
    pub fn destroyed_sessions(&self) -> Vec<Uuid> {
        self.state
            .lock()
            .map(|guard| guard.destroyed.clone())
            .unwrap_or_default()
    }

    /// Returns the set of currently active session IDs.
    pub fn active_session_ids(&self) -> HashSet<Uuid> {
        self.state
            .lock()
            .map(|guard| guard.active.keys().copied().collect())
            .unwrap_or_default()
    }
}

#[async_trait]
impl ContainerRuntime for MockContainerRuntime {
    async fn spawn(&self, spec: &RuntimeSpawnSpec) -> Result<RuntimeTaskInfo, BrokerError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| BrokerError::Runtime("mock runtime mutex poisoned".to_owned()))?;

        if let Some(msg) = guard.fail_next_spawn.take() {
            return Err(BrokerError::Runtime(msg));
        }

        if guard.active.contains_key(&spec.session_id) {
            return Err(BrokerError::Runtime(format!(
                "container already exists for session {}",
                spec.session_id
            )));
        }

        guard.active.insert(spec.session_id, spec.clone());
        Ok(RuntimeTaskInfo {
            session_id: spec.session_id,
            container_id: spec.container_id.clone(),
            vsock_uds_path: spec.vsock_uds_path.clone(),
        })
    }

    async fn destroy(&self, session_id: Uuid) -> Result<(), BrokerError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| BrokerError::Runtime("mock runtime mutex poisoned".to_owned()))?;

        if let Some(msg) = guard.fail_next_destroy.take() {
            return Err(BrokerError::Runtime(msg));
        }

        guard.active.remove(&session_id);
        guard.destroyed.push(session_id);
        Ok(())
    }

    async fn list_tasks(&self) -> Result<Vec<Uuid>, BrokerError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| BrokerError::Runtime("mock runtime mutex poisoned".to_owned()))?;
        Ok(guard.active.keys().copied().collect())
    }
}
