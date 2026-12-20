#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!(
        "warpgate-rbi-broker is only supported on Linux hosts (requires KVM / Kata Containers / AF_VSOCK / cgroups v2)."
    );
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux_main::run()
}

#[cfg(target_os = "linux")]
mod linux_main {
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::Arc;
    use std::time::Duration;

    use clap::Parser;
    use tracing_subscriber::EnvFilter;
    use warpgate_rbi_broker::{
        BrokerConfig, BrokerService, CgroupManager, CtrKataConfig, CtrKataRuntime,
        DEFAULT_EGRESS_SOCKET_DIR, DEFAULT_HEARTBEAT_TTL, DEFAULT_IMAGE_REF_PLACEHOLDER,
        DEFAULT_MAX_SESSIONS, DEFAULT_SOCKET_MODE, PeerAuthPolicy, RemoteQuicBrokerListener,
        RemoteQuicTlsConfig,
    };

    #[derive(Debug, Parser)]
    #[command(
        name = "warpgate-rbi-broker",
        about = "Privilege-separated Kata/containerd runtime broker for Warpgate RBI"
    )]
    struct Cli {
        /// Unix domain socket path where the broker accepts declarative Warpgate requests.
        #[arg(long, default_value = "/run/warpgate-rbi/broker.sock")]
        socket: PathBuf,

        /// Octal permissions for the broker Unix domain socket (default: 0660).
        #[arg(long, value_parser = parse_octal_mode, default_value = "0660")]
        socket_mode: u32,

        /// Host cgroup v2 parent directory for per-session RBI cgroups.
        #[arg(long, default_value = "/sys/fs/cgroup/warpgate-rbi.slice")]
        cgroup_parent: PathBuf,

        /// Peer UID(s) authorized via SO_PEERCRED (repeatable; empty list fails closed).
        #[arg(long = "allowed-uid", required_unless_present = "listen_quic")]
        allowed_uid: Vec<u32>,

        /// Optional peer GID(s) additionally required via SO_PEERCRED (repeatable).
        #[arg(long = "allowed-gid")]
        allowed_gid: Vec<u32>,

        /// Path to the broker-owned Kata Containers configuration TOML.
        #[arg(long, default_value = "/etc/warpgate-rbi/kata-configuration.toml")]
        kata_config: PathBuf,

        /// Broker-owned OCI image reference for the hardened RBI guest container.
        ///
        /// Production deployments MUST pin an immutable digest
        /// (e.g. `ghcr.io/warp-tech/warpgate-rbi-guest@sha256:<64-hex-digest>`).
        #[arg(
        long,
        value_name = "IMAGE@sha256:DIGEST",
        default_value = DEFAULT_IMAGE_REF_PLACEHOLDER
    )]
        image_ref: String,

        /// Broker-owned container-level seccomp profile JSON path (fail-closed default:
        /// `/etc/warpgate-rbi/seccomp-container.json`).
        ///
        /// Note: `seccomp-container.json` allows `AF_VSOCK` for container PID 1 supervisor
        /// (`warpgate-rbi-guest`) while denying `io_uring_*`, `ptrace`, and `process_vm_*`.
        /// `seccomp-chromium.json` additionally denies `AF_VSOCK` for Chromium child processes.
        #[arg(long, default_value = "/etc/warpgate-rbi/seccomp-container.json")]
        seccomp_profile: PathBuf,

        /// Require `--seccomp-profile` to exist at startup and fail closed if missing
        /// (this is the default behavior; pass `--allow-missing-seccomp` only for dev/test).
        #[arg(long, conflicts_with = "allow_missing_seccomp")]
        require_seccomp: bool,

        /// Allow starting without a seccomp profile when `--seccomp-profile` does not exist
        /// (logs a warning and disables container-level `--seccomp-profile`; for dev/test only).
        #[arg(long, conflicts_with = "require_seccomp")]
        allow_missing_seccomp: bool,

        /// Path to the containerd `ctr` CLI binary.
        #[arg(long, default_value = "ctr")]
        ctr_binary: PathBuf,

        /// Containerd namespace dedicated to Warpgate RBI sandboxes.
        #[arg(long, default_value = "warpgate-rbi")]
        containerd_namespace: String,

        /// Containerd runtime shim name (default: io.containerd.kata.v2).
        #[arg(long, default_value = "io.containerd.kata.v2")]
        runtime: String,

        /// Host directory holding per-session vsock Unix domain sockets.
        #[arg(long, default_value = "/run/warpgate-rbi/vsock")]
        vsock_dir: PathBuf,

        /// Host directory where Warpgate binds per-session egress Unix domain sockets.
        #[arg(long, default_value = DEFAULT_EGRESS_SOCKET_DIR)]
        egress_dir: PathBuf,

        /// Maximum session lease TTL in seconds before orphan reconciliation reaps the session.
        #[arg(long, default_value_t = 14_400)]
        max_lease_ttl_secs: u64,

        /// Remote session lease heartbeat TTL in seconds before orphan reconciliation reaps the session.
        #[arg(long, default_value_t = DEFAULT_HEARTBEAT_TTL.as_secs())]
        heartbeat_ttl_secs: u64,

        /// Periodic orphan reconciliation interval in seconds.
        #[arg(long, default_value_t = 30)]
        reconcile_interval_secs: u64,

        /// Maximum concurrent RBI sessions managed by this broker instance.
        #[arg(long, default_value_t = DEFAULT_MAX_SESSIONS)]
        max_sessions: usize,

        /// Number of secret-free pre-booted standby sandboxes to keep warm (default: 0, max: 8).
        #[arg(long, default_value_t = 0)]
        warm_pool_size: usize,

        /// Optional UDP socket address for the remote QUIC+mTLS broker listener (e.g., `0.0.0.0:8443`).
        #[arg(long)]
        listen_quic: Option<SocketAddr>,

        /// Path to PEM-encoded TLS server certificate chain (required when `--listen-quic` is set).
        #[arg(long)]
        tls_cert: Option<PathBuf>,

        /// Path to PEM-encoded TLS server private key (required when `--listen-quic` is set).
        #[arg(long)]
        tls_key: Option<PathBuf>,

        /// Path to PEM-encoded client CA bundle for strict mTLS verification (required when `--listen-quic` is set).
        #[arg(long)]
        tls_client_ca: Option<PathBuf>,
    }

    fn parse_octal_mode(raw: &str) -> Result<u32, String> {
        let trimmed = raw.trim().trim_start_matches("0o").trim_start_matches("0O");
        u32::from_str_radix(trimmed, 8)
            .map_err(|err| format!("invalid octal socket mode '{raw}': {err}"))
    }

    #[tokio::main]
    pub async fn run() -> ExitCode {
        tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
            )
            .init();

        let cli = Cli::parse();

        if !cli.image_ref.contains("@sha256:") || cli.image_ref == DEFAULT_IMAGE_REF_PLACEHOLDER {
            tracing::warn!(
                image_ref = %cli.image_ref,
                "Guest image reference is not pinned to a real immutable @sha256:<digest>; pin an immutable digest before production use"
            );
        }

        let seccomp_profile_path = if cli.seccomp_profile.is_file() {
            Some(cli.seccomp_profile)
        } else if cli.require_seccomp || !cli.allow_missing_seccomp {
            tracing::error!(
                path = %cli.seccomp_profile.display(),
                "Configured --seccomp-profile path does not exist; failing closed (pass --allow-missing-seccomp only for dev/test)"
            );
            return ExitCode::FAILURE;
        } else {
            tracing::warn!(
                path = %cli.seccomp_profile.display(),
                "Configured --seccomp-profile path does not exist; continuing without container-level seccomp (--allow-missing-seccomp)"
            );
            None
        };

        let peer_auth = if cli.allowed_gid.is_empty() {
            PeerAuthPolicy::allow_uids(cli.allowed_uid)
        } else {
            PeerAuthPolicy::allow_uids_and_gids(cli.allowed_uid, cli.allowed_gid)
        };

        let broker_config = BrokerConfig {
            socket_path: cli.socket,
            socket_mode: if cli.socket_mode == 0 {
                DEFAULT_SOCKET_MODE
            } else {
                cli.socket_mode
            },
            peer_auth,
            vsock_dir: cli.vsock_dir,
            egress_dir: cli.egress_dir,
            max_lease_ttl: Duration::from_secs(cli.max_lease_ttl_secs),
            heartbeat_ttl: Duration::from_secs(cli.heartbeat_ttl_secs.max(1)),
            reconcile_interval: Duration::from_secs(cli.reconcile_interval_secs.max(1)),
            max_sessions: cli.max_sessions,
            warm_pool_size: cli.warm_pool_size.min(8),
        };

        let remote_quic_tls = if cli.listen_quic.is_some() {
            let (Some(cert), Some(key), Some(client_ca)) = (
                cli.tls_cert.as_deref(),
                cli.tls_key.as_deref(),
                cli.tls_client_ca.as_deref(),
            ) else {
                tracing::error!(
                    "--listen-quic requires --tls-cert, --tls-key, and --tls-client-ca; failing closed"
                );
                return ExitCode::FAILURE;
            };
            match RemoteQuicTlsConfig::from_pem_files(cert, key, client_ca) {
                Ok(cfg) => Some(cfg),
                Err(err) => {
                    tracing::error!(error = %err, "Failed to load remote QUIC+mTLS PEM files");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            None
        };

        let runtime_config = CtrKataConfig {
            ctr_binary: cli.ctr_binary,
            namespace: cli.containerd_namespace,
            runtime: cli.runtime,
            runtime_config_path: cli.kata_config,
            image_ref: cli.image_ref,
            seccomp_profile_path,
        };

        let cgroup = CgroupManager::new(cli.cgroup_parent);
        let runtime = Arc::new(CtrKataRuntime::new(runtime_config));
        let service = Arc::new(BrokerService::new(broker_config, cgroup, runtime));

        let handle = match Arc::clone(&service).start_background().await {
            Ok(handle) => handle,
            Err(err) => {
                tracing::error!(error = %err, "Failed to start warpgate-rbi-broker");
                return ExitCode::FAILURE;
            }
        };

        let remote_handle =
            if let (Some(bind_addr), Some(tls_cfg)) = (cli.listen_quic, remote_quic_tls) {
                match RemoteQuicBrokerListener::bind(bind_addr, &tls_cfg, Arc::clone(&service)) {
                    Ok(listener) => {
                        let rh = listener.start_background();
                        tracing::info!(
                            quic_addr = %rh.local_addr(),
                            "warpgate-rbi-broker remote QUIC+mTLS listener active"
                        );
                        Some(rh)
                    }
                    Err(err) => {
                        tracing::error!(
                            addr = %bind_addr,
                            error = %err,
                            "Failed to bind remote QUIC+mTLS listener; shutting down"
                        );
                        handle.shutdown().await;
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                None
            };

        tracing::info!(
            socket = %handle.socket_path().display(),
            "warpgate-rbi-broker listening"
        );

        if let Err(err) = wait_for_shutdown_signal().await {
            tracing::warn!(error = %err, "Error waiting for shutdown signal");
        }

        tracing::info!("Shutting down warpgate-rbi-broker");
        if let Some(rh) = remote_handle {
            rh.shutdown().await;
        }
        handle.shutdown().await;
        ExitCode::SUCCESS
    }

    async fn wait_for_shutdown_signal() -> std::io::Result<()> {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn cli_egress_dir_defaults_to_standard_path() {
            let cli = Cli::try_parse_from(["warpgate-rbi-broker", "--allowed-uid", "1000"])
                .expect("CLI should parse with required --allowed-uid");
            assert_eq!(cli.egress_dir, PathBuf::from(DEFAULT_EGRESS_SOCKET_DIR));
        }

        #[test]
        fn cli_egress_dir_accepts_explicit_override() {
            let cli = Cli::try_parse_from([
                "warpgate-rbi-broker",
                "--allowed-uid",
                "1000",
                "--egress-dir",
                "/run/wg-rbi/egress",
            ])
            .expect("CLI should parse explicit --egress-dir");
            assert_eq!(cli.egress_dir, PathBuf::from("/run/wg-rbi/egress"));
        }
    }
}
