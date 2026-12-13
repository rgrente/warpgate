use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tracing_subscriber::EnvFilter;
use warpgate_rbi_broker::{
    ChromiumLaunchConfig, DEFAULT_CA_CERT_PATH, DEFAULT_CHROMIUM_GID, DEFAULT_CHROMIUM_UID,
    DEFAULT_GUEST_PROXY_ADDR, DEFAULT_POLICY_DIR, GuestFsPaths, LoopbackProxyForwarder,
    UdsEgressDialer, accept_single_shot_handshake_uds, build_chromium_launch_spec,
};

#[derive(Debug, Parser)]
#[command(
    name = "warpgate-rbi-guest",
    about = "In-guest RBI supervisor for Kata microVMs (UID 0 handshake + loopback proxy + UID 1000 Chromium)"
)]
struct Cli {
    /// Control-plane UDS path for the single-shot host-to-guest session handshake.
    #[arg(long, default_value = "/run/warpgate-rbi-guest/control.sock")]
    control_socket: PathBuf,

    /// Host egress UDS/vsock bridge path that loopback 127.0.0.1:3128 streams are forwarded to.
    #[arg(long, default_value = "/run/warpgate-rbi-guest/egress.sock")]
    egress_socket: PathBuf,

    /// Loopback proxy bind address (must be 127.0.0.1:<port>, default 127.0.0.1:3128).
    #[arg(long, default_value_t = DEFAULT_GUEST_PROXY_ADDR)]
    proxy_addr: SocketAddr,

    /// Managed Chromium policy directory (UID-0-only tmpfs).
    #[arg(long, default_value = DEFAULT_POLICY_DIR)]
    policy_dir: PathBuf,

    /// Custom CA PEM destination path inside the guest trust store (UID-0-only tmpfs).
    #[arg(long, default_value = DEFAULT_CA_CERT_PATH)]
    ca_cert_path: PathBuf,

    /// Path to the Chromium executable inside the immutable rootfs.
    #[arg(long, default_value = "/usr/bin/chromium")]
    chromium_binary: PathBuf,

    /// Ephemeral Chromium user-data-dir on tmpfs writable by the Chromium UID.
    #[arg(long, default_value = "/tmp/chromium-profile")]
    user_data_dir: PathBuf,

    /// Non-root UID that Chromium drops privileges to.
    #[arg(long, default_value_t = DEFAULT_CHROMIUM_UID)]
    chromium_uid: u32,

    /// Non-root GID that Chromium drops privileges to.
    #[arg(long, default_value_t = DEFAULT_CHROMIUM_GID)]
    chromium_gid: u32,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let fs_paths = GuestFsPaths {
        policy_dir: cli.policy_dir,
        ca_cert_path: cli.ca_cert_path,
    };

    // 1. Single-shot control-plane handshake as UID 0 (writes 0755/0644 policy + trust store).
    let (session_cfg, ack) = match accept_single_shot_handshake_uds(
        &cli.control_socket,
        &fs_paths,
        cli.proxy_addr,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            tracing::error!(error = %err, "Single-shot guest control handshake failed");
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(
        session_id = %ack.session_id,
        policy_path = %ack.policy_path.display(),
        has_custom_ca = ack.ca_cert_path.is_some(),
        "Completed single-shot guest handshake"
    );

    // 2. Bind loopback 127.0.0.1:3128 proxy forwarder to the host egress channel.
    let dialer = Arc::new(UdsEgressDialer::new(cli.egress_socket));
    let forwarder = match LoopbackProxyForwarder::new(cli.proxy_addr, dialer) {
        Ok(fwd) => fwd,
        Err(err) => {
            tracing::error!(error = %err, "Invalid loopback proxy address");
            return ExitCode::FAILURE;
        }
    };

    let proxy_handle = match forwarder.start().await {
        Ok(handle) => handle,
        Err(err) => {
            tracing::error!(error = %err, "Failed to bind loopback proxy forwarder");
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(
        proxy_addr = %proxy_handle.local_addr(),
        "Guest loopback HTTP/CONNECT forwarder listening"
    );

    // 3. Build hardened Chromium launch command dropping privileges to UID/GID 1000.
    let mut launch_cfg = ChromiumLaunchConfig::hardened(session_cfg.target_url);
    launch_cfg.chromium_binary = cli.chromium_binary;
    launch_cfg.user_data_dir = cli.user_data_dir;
    launch_cfg.proxy_addr = proxy_handle.local_addr();
    launch_cfg.uid = cli.chromium_uid;
    launch_cfg.gid = cli.chromium_gid;
    if let Some(w) = session_cfg.viewport_width {
        launch_cfg.viewport_width = w;
    }
    if let Some(h) = session_cfg.viewport_height {
        launch_cfg.viewport_height = h;
    }

    let launch_spec = match build_chromium_launch_spec(&launch_cfg) {
        Ok(spec) => spec,
        Err(err) => {
            tracing::error!(error = %err, "Failed to build Chromium launch command");
            proxy_handle.shutdown().await;
            return ExitCode::FAILURE;
        }
    };

    let std_cmd = launch_spec.to_std_command();
    let mut child = match tokio::process::Command::from(std_cmd).spawn() {
        Ok(child) => child,
        Err(err) => {
            tracing::error!(error = %err, "Failed to spawn Chromium");
            proxy_handle.shutdown().await;
            return ExitCode::FAILURE;
        }
    };

    let exit_code = match child.wait().await {
        Ok(status) => {
            tracing::info!(status = %status, "Chromium exited");
            if status.success() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            tracing::error!(error = %err, "Error waiting for Chromium child process");
            ExitCode::FAILURE
        }
    };

    proxy_handle.shutdown().await;
    exit_code
}
