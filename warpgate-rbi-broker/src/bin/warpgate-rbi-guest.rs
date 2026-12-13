use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tracing_subscriber::EnvFilter;
use warpgate_rbi_broker::{
    AsyncByteStream, CdpBridgeOutcome, ChromiumLaunchConfig, DEFAULT_CA_CERT_PATH,
    DEFAULT_CHROMIUM_GID, DEFAULT_CHROMIUM_UID, DEFAULT_GUEST_PROXY_ADDR, DEFAULT_POLICY_DIR,
    EgressDialer, GuestFsPaths, LoopbackProxyForwarder, UdsEgressDialer, VsockEgressDialer,
    accept_single_shot_handshake_uds_with_stream,
    accept_single_shot_handshake_vsock_with_stream, bridge_stream_to_cdp_pipe,
    build_chromium_launch_spec, terminate_child_gracefully,
};

const CHILD_TERMINATE_GRACE: Duration = Duration::from_secs(2);
const BRIDGE_DRAIN_AFTER_CHILD_EXIT: Duration = Duration::from_millis(200);

#[derive(Debug, Parser)]
#[command(
    name = "warpgate-rbi-guest",
    about = "In-guest RBI supervisor for Kata microVMs (UID 0 handshake + loopback proxy + UID 1000 Chromium)"
)]
struct Cli {
    /// Control-plane UDS path or `vsock:<port>` for the single-shot host-to-guest session handshake.
    #[arg(long, default_value = "/run/warpgate-rbi-guest/control.sock")]
    control_socket: String,

    /// Host egress UDS path or `vsock:<port>` that loopback 127.0.0.1:3128 streams are forwarded to.
    #[arg(long, default_value = "/run/warpgate-rbi-guest/egress.sock")]
    egress_socket: String,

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

    // 1. Single-shot control-plane handshake as UID 0 (writes 0755/0644 policy + trust store),
    //    keeping the accepted control stream open for the Chromium `--remote-debugging-pipe` bridge.
    let handshake_res = tokio::select! {
        res = async {
            if let Some(raw_port) = cli.control_socket.strip_prefix("vsock:") {
                let port: u32 = raw_port.parse().map_err(|e| {
                    warpgate_rbi_broker::BrokerError::GuestConfig(format!(
                        "invalid vsock control port '{raw_port}': {e}"
                    ))
                })?;
                let (cfg, ack, stream) = accept_single_shot_handshake_vsock_with_stream(
                    port,
                    &fs_paths,
                    cli.proxy_addr,
                )
                .await?;
                Ok::<_, warpgate_rbi_broker::BrokerError>((
                    cfg,
                    ack,
                    Box::new(stream) as Box<dyn AsyncByteStream>,
                ))
            } else {
                let (cfg, ack, stream) = accept_single_shot_handshake_uds_with_stream(
                    PathBuf::from(&cli.control_socket).as_path(),
                    &fs_paths,
                    cli.proxy_addr,
                )
                .await?;
                Ok((cfg, ack, Box::new(stream) as Box<dyn AsyncByteStream>))
            }
        } => res,
        sig_res = wait_for_termination_signal() => {
            match sig_res {
                Ok(()) => {
                    tracing::info!("Received shutdown signal during guest control handshake");
                    return ExitCode::SUCCESS;
                }
                Err(err) => {
                    tracing::error!(error = %err, "Failed to listen for termination signal");
                    return ExitCode::FAILURE;
                }
            }
        }
    };
    let (session_cfg, ack, control_stream) = match handshake_res {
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
    let dialer: Arc<dyn EgressDialer> = if let Some(raw_port) = cli.egress_socket.strip_prefix("vsock:") {
        let port: u32 = match raw_port.parse() {
            Ok(port) => port,
            Err(err) => {
                tracing::error!(error = %err, "Invalid vsock egress port");
                return ExitCode::FAILURE;
            }
        };
        Arc::new(VsockEgressDialer::new(port))
    } else {
        Arc::new(UdsEgressDialer::new(PathBuf::from(&cli.egress_socket)))
    };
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

    let spawned = match launch_spec.spawn_with_cdp_pipe() {
        Ok(child) => child,
        Err(err) => {
            tracing::error!(error = %err, "Failed to spawn Chromium with CDP pipe FDs 3/4");
            proxy_handle.shutdown().await;
            return ExitCode::FAILURE;
        }
    };

    let mut child = spawned.child;
    let to_chromium = spawned.to_chromium;
    let from_chromium = spawned.from_chromium;

    // 4. Bridge the open host control/vsock stream bidirectionally to Chromium's
    //    `--remote-debugging-pipe` FDs 3 and 4 until Chromium exits, the control stream closes,
    //    or the guest supervisor receives SIGTERM/SIGINT.
    let mut bridge_task = tokio::spawn(async move {
        bridge_stream_to_cdp_pipe(control_stream, to_chromium, from_chromium).await
    });

    let exit_code = tokio::select! {
        status_res = child.wait() => {
            // Allow any buffered FD 4 bytes to finish draining before tearing down the bridge.
            if tokio::time::timeout(BRIDGE_DRAIN_AFTER_CHILD_EXIT, &mut bridge_task)
                .await
                .is_err()
            {
                bridge_task.abort();
            }
            match status_res {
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
            }
        }
        bridge_join = &mut bridge_task => {
            let outcome = match bridge_join {
                Ok(Ok(outcome)) => {
                    tracing::info!(?outcome, "CDP pipe bridge closed");
                    Some(outcome)
                }
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "CDP pipe bridge terminated with error");
                    None
                }
                Err(err) => {
                    tracing::error!(error = %err, "CDP pipe bridge task panicked");
                    None
                }
            };
            // Give a child that just closed FD 4 a brief moment to exit cleanly on its own
            // before sending SIGTERM -> SIGKILL.
            let status_res = match tokio::time::timeout(BRIDGE_DRAIN_AFTER_CHILD_EXIT, child.wait())
                .await
            {
                Ok(res) => res,
                Err(_) => terminate_child_gracefully(&mut child, CHILD_TERMINATE_GRACE).await,
            };
            match status_res {
                Ok(status) => {
                    tracing::info!(status = %status, "Chromium terminated after bridge close");
                    if matches!(outcome, Some(CdpBridgeOutcome::ControlStreamClosed))
                        || status.success()
                    {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(err) => {
                    tracing::error!(error = %err, "Failed to reap Chromium child after bridge close");
                    ExitCode::FAILURE
                }
            }
        }
        sig_res = wait_for_termination_signal() => {
            match sig_res {
                Ok(()) => tracing::info!("Received termination signal; shutting down Chromium"),
                Err(err) => tracing::warn!(error = %err, "Signal handler error; shutting down Chromium"),
            }
            bridge_task.abort();
            if let Err(err) = terminate_child_gracefully(&mut child, CHILD_TERMINATE_GRACE).await {
                tracing::error!(error = %err, "Failed to reap Chromium child on shutdown signal");
            }
            ExitCode::SUCCESS
        }
    };

    proxy_handle.shutdown().await;
    exit_code
}

async fn wait_for_termination_signal() -> std::io::Result<()> {
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        res = tokio::signal::ctrl_c() => res,
        _ = sigterm.recv() => Ok(()),
    }
}
