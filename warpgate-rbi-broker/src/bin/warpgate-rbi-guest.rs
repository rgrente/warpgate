#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!(
        "warpgate-rbi-guest is only supported inside Linux Kata microVM guests (requires Linux / AF_VSOCK / seccomp-BPF)."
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
    use tokio::io::AsyncReadExt;
    use tracing_subscriber::EnvFilter;
    use warpgate_rbi_broker::{
        AsyncByteStream, CdpBridgeOutcome, ChromiumLaunchConfig, DEFAULT_CA_CERT_PATH,
        DEFAULT_CHROMIUM_GID, DEFAULT_CHROMIUM_UID, DEFAULT_GUEST_PROXY_ADDR,
        DEFAULT_GUEST_SAS_DIR, DEFAULT_POLICY_DIR, EgressDialer, GuestFileTransferConfig,
        GuestFsPaths, H264CaptureConfig, LoopbackProxyForwarder, MIN_GUEST_VIEWPORT_HEIGHT,
        MIN_GUEST_VIEWPORT_WIDTH, UdsEgressDialer, VsockEgressDialer, accept_host_media_vsock,
        accept_single_shot_handshake_uds_with_stream,
        accept_single_shot_handshake_vsock_with_stream, align_even_dimension,
        bridge_stream_to_cdp_pipe, build_chromium_launch_spec, build_ffmpeg_command,
        build_xvfb_command, cleanup_guest_sas_dirs, is_h264_capture_available,
        prepare_guest_sas_dirs, serve_file_transfer_uds, serve_file_transfer_vsock,
        serve_flv_h264_stream, terminate_child_gracefully,
    };

    const CHILD_TERMINATE_GRACE: Duration = Duration::from_secs(2);
    const BRIDGE_DRAIN_AFTER_CHILD_EXIT: Duration = Duration::from_millis(200);
    const FFMPEG_STDERR_MAX_BYTES: u64 = 4096;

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

        /// Media UDS path or `vsock:<port>` serving framed H.264 Access Units (default `vsock:3130`).
        #[arg(long, default_value = "vsock:3130")]
        media_socket: String,

        /// Path or binary name for Xvfb (used when H.264 mode is requested and available).
        #[arg(long, default_value = "Xvfb")]
        xvfb_binary: PathBuf,

        /// Path or binary name for ffmpeg (used when H.264 mode is requested and available).
        #[arg(long, default_value = "ffmpeg")]
        ffmpeg_binary: PathBuf,

        /// Enables H.264 capture mode even when `GuestSessionConfig.h264_capture` is false.
        #[arg(long, default_value_t = false)]
        enable_h264: bool,

        /// File-transfer UDS path or `vsock:<port>` for host-initiated SAS RPCs (default `vsock:3131`).
        #[arg(long, default_value = "vsock:3131")]
        file_transfer_socket: String,

        /// Guest tmpfs staging root containing `in/` and `out/` subdirectories.
        #[arg(long, default_value = DEFAULT_GUEST_SAS_DIR)]
        sas_dir: PathBuf,
    }

    #[tokio::main]
    pub async fn run() -> ExitCode {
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
        let dialer: Arc<dyn EgressDialer> =
            if let Some(raw_port) = cli.egress_socket.strip_prefix("vsock:") {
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

        // 3. Optionally start Xvfb (UID 1000 + seccomp-BPF blocking AF_VSOCK) when H.264 mode is
        //    requested AND both Xvfb + ffmpeg are installed; otherwise fall back cleanly to headless
        //    CDP screencast (`--headless=new`).
        let viewport_w = align_even_dimension(
            session_cfg.viewport_width.unwrap_or(1920),
            MIN_GUEST_VIEWPORT_WIDTH,
        );
        let viewport_h = align_even_dimension(
            session_cfg.viewport_height.unwrap_or(1080),
            MIN_GUEST_VIEWPORT_HEIGHT,
        );
        let h264_requested = cli.enable_h264 || session_cfg.h264_capture;
        let mut xvfb_child: Option<tokio::process::Child> = None;
        let mut h264_capture_cfg: Option<H264CaptureConfig> = None;

        if h264_requested && is_h264_capture_available(&cli.xvfb_binary, &cli.ffmpeg_binary) {
            let mut cap_cfg = H264CaptureConfig::new(viewport_w, viewport_h);
            cap_cfg.xvfb_binary = cli.xvfb_binary.clone();
            cap_cfg.ffmpeg_binary = cli.ffmpeg_binary.clone();
            cap_cfg.uid = cli.chromium_uid;
            cap_cfg.gid = cli.chromium_gid;
            match build_xvfb_command(&cap_cfg).and_then(|cmd| {
                tokio::process::Command::from(cmd)
                    .kill_on_drop(true)
                    .spawn()
                    .map_err(Into::into)
            }) {
                Ok(mut proc) => {
                    if wait_for_xvfb_ready(&cap_cfg.display, &mut proc).await {
                        tracing::info!(
                            display = %cap_cfg.display,
                            width = cap_cfg.width,
                            height = cap_cfg.height,
                            "Xvfb display ready for optional WRBI v2 H.264 capture"
                        );
                        xvfb_child = Some(proc);
                        h264_capture_cfg = Some(cap_cfg);
                    } else {
                        tracing::warn!(
                            display = %cap_cfg.display,
                            "Xvfb did not become ready; falling back to headless CDP screencast"
                        );
                        let _ = terminate_child_gracefully(&mut proc, CHILD_TERMINATE_GRACE).await;
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Failed to spawn Xvfb; falling back to headless CDP screencast"
                    );
                }
            }
        } else if h264_requested {
            tracing::info!(
                "Xvfb or ffmpeg unavailable in guest image; using headless WRBI v1 CDP screencast"
            );
        }

        // 4. Build hardened Chromium launch command dropping privileges to UID/GID 1000.
        let mut launch_cfg = ChromiumLaunchConfig::hardened(session_cfg.target_url);
        launch_cfg.chromium_binary = cli.chromium_binary;
        launch_cfg.user_data_dir = cli.user_data_dir;
        launch_cfg.proxy_addr = proxy_handle.local_addr();
        launch_cfg.uid = cli.chromium_uid;
        launch_cfg.gid = cli.chromium_gid;
        launch_cfg.viewport_width = viewport_w;
        launch_cfg.viewport_height = viewport_h;
        launch_cfg.x11_display = h264_capture_cfg.as_ref().map(|c| c.display.clone());

        let launch_spec = match build_chromium_launch_spec(&launch_cfg) {
            Ok(spec) => spec,
            Err(err) => {
                tracing::error!(error = %err, "Failed to build Chromium launch command");
                if let Some(mut xvfb) = xvfb_child {
                    let _ = terminate_child_gracefully(&mut xvfb, CHILD_TERMINATE_GRACE).await;
                }
                proxy_handle.shutdown().await;
                return ExitCode::FAILURE;
            }
        };

        let mut spawned = match launch_spec.spawn_with_cdp_pipe() {
            Ok(child) => child,
            Err(err) => {
                tracing::error!(error = %err, "Failed to spawn Chromium with CDP pipe FDs 3/4");
                if let Some(mut xvfb) = xvfb_child {
                    let _ = terminate_child_gracefully(&mut xvfb, CHILD_TERMINATE_GRACE).await;
                }
                proxy_handle.shutdown().await;
                return ExitCode::FAILURE;
            }
        };

        let (media_shutdown_tx, media_shutdown_rx) = tokio::sync::watch::channel(false);
        let media_task = h264_capture_cfg.map(|cap_cfg| {
            let media_socket = cli.media_socket.clone();
            tokio::spawn(async move {
                run_media_server(media_socket, cap_cfg, media_shutdown_rx).await;
            })
        });

        let sas_enabled =
            session_cfg.transfer_policy.upload || session_cfg.transfer_policy.download;
        let ft_shutdown_rx = media_shutdown_tx.subscribe();
        let file_transfer_task = if sas_enabled {
            if let Err(err) = prepare_guest_sas_dirs(&cli.sas_dir, cli.chromium_gid) {
                tracing::error!(error = %err, "Failed to prepare guest file-transfer staging directories");
                let _ = media_shutdown_tx.send(true);
                let _ = terminate_child_gracefully(&mut spawned.child, CHILD_TERMINATE_GRACE).await;
                if let Some(mut xvfb) = xvfb_child {
                    let _ = terminate_child_gracefully(&mut xvfb, CHILD_TERMINATE_GRACE).await;
                }
                proxy_handle.shutdown().await;
                return ExitCode::FAILURE;
            }
            let ft_cfg = GuestFileTransferConfig::from_session(
                cli.sas_dir.clone(),
                &session_cfg.transfer_policy,
                cli.chromium_gid,
            );
            let ft_socket = cli.file_transfer_socket.clone();
            Some(tokio::spawn(async move {
                let res = if let Some(raw_port) = ft_socket.strip_prefix("vsock:") {
                    match raw_port.parse::<u32>() {
                        Ok(port) => serve_file_transfer_vsock(port, ft_cfg, ft_shutdown_rx).await,
                        Err(err) => Err(warpgate_rbi_broker::BrokerError::GuestConfig(format!(
                            "invalid vsock file-transfer port '{raw_port}': {err}"
                        ))),
                    }
                } else {
                    serve_file_transfer_uds(
                        PathBuf::from(&ft_socket).as_path(),
                        ft_cfg,
                        ft_shutdown_rx,
                    )
                    .await
                };
                if let Err(err) = res {
                    tracing::warn!(error = %err, "Guest file-transfer RPC server exited with error");
                }
            }))
        } else {
            None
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

        let _ = media_shutdown_tx.send(true);
        if let Some(mut handle) = media_task
            && tokio::time::timeout(CHILD_TERMINATE_GRACE + Duration::from_secs(1), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
        }
        if let Some(mut handle) = file_transfer_task
            && tokio::time::timeout(CHILD_TERMINATE_GRACE + Duration::from_secs(1), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
        }
        if sas_enabled {
            cleanup_guest_sas_dirs(&cli.sas_dir);
        }
        if let Some(mut xvfb) = xvfb_child {
            let _ = terminate_child_gracefully(&mut xvfb, CHILD_TERMINATE_GRACE).await;
        }
        proxy_handle.shutdown().await;
        exit_code
    }

    async fn wait_for_xvfb_ready(display: &str, proc: &mut tokio::process::Child) -> bool {
        let display_num = display.strip_prefix(':').unwrap_or("99");
        let x11_sock = PathBuf::from(format!("/tmp/.X11-unix/X{display_num}"));
        for _ in 0..40 {
            if x11_sock.exists() {
                return true;
            }
            if matches!(proc.try_wait(), Ok(Some(_))) {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        x11_sock.exists()
    }

    async fn run_media_server(
        media_socket: String,
        cap_cfg: H264CaptureConfig,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        let stream_res: Result<Box<dyn AsyncByteStream>, warpgate_rbi_broker::BrokerError> = tokio::select! {
            res = async {
                if let Some(raw_port) = media_socket.strip_prefix("vsock:") {
                    let port: u32 = raw_port.parse().map_err(|e| {
                        warpgate_rbi_broker::BrokerError::GuestConfig(format!(
                            "invalid vsock media port '{raw_port}': {e}"
                        ))
                    })?;
                    let stream = accept_host_media_vsock(port).await?;
                    Ok(Box::new(stream) as Box<dyn AsyncByteStream>)
                } else {
                    let path = PathBuf::from(&media_socket);
                    if let Some(parent) = path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::remove_file(&path);
                    let listener = tokio::net::UnixListener::bind(&path)?;
                    let (stream, _) = listener.accept().await?;
                    drop(listener);
                    let _ = std::fs::remove_file(&path);
                    Ok(Box::new(stream) as Box<dyn AsyncByteStream>)
                }
            } => res,
            _ = shutdown_rx.changed() => return,
        };

        let media_stream = match stream_res {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(error = %err, "Guest WRBI v2 media listener failed");
                return;
            }
        };

        let ffmpeg_cmd = match build_ffmpeg_command(&cap_cfg) {
            Ok(cmd) => cmd,
            Err(err) => {
                tracing::warn!(error = %err, "Failed to build ffmpeg capture command");
                return;
            }
        };
        let mut ffmpeg_child = match tokio::process::Command::from(ffmpeg_cmd)
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                tracing::warn!(error = %err, "Failed to spawn ffmpeg libx264 capture process");
                return;
            }
        };
        let Some(stdout) = ffmpeg_child.stdout.take() else {
            let _ = terminate_child_gracefully(&mut ffmpeg_child, CHILD_TERMINATE_GRACE).await;
            return;
        };
        let stderr_task = ffmpeg_child.stderr.take().map(|stderr| {
            tokio::spawn(async move {
                let mut captured = Vec::new();
                let _ = stderr
                    .take(FFMPEG_STDERR_MAX_BYTES)
                    .read_to_end(&mut captured)
                    .await;
                captured
            })
        });

        let mut ended_before_shutdown = false;
        let mut stream_err: Option<warpgate_rbi_broker::BrokerError> = None;

        tokio::select! {
            res = serve_flv_h264_stream(stdout, media_stream, cap_cfg.width, cap_cfg.height) => {
                ended_before_shutdown = true;
                if let Err(err) = res {
                    tracing::debug!(error = %err, "Guest FLV H.264 media stream ended with error");
                    stream_err = Some(err);
                }
            }
            _ = shutdown_rx.changed() => {}
        }

        let exit_status =
            terminate_child_gracefully(&mut ffmpeg_child, CHILD_TERMINATE_GRACE).await;
        let stderr_bytes = if let Some(mut handle) = stderr_task {
            match tokio::time::timeout(Duration::from_millis(500), &mut handle).await {
                Ok(Ok(bytes)) => bytes,
                _ => {
                    handle.abort();
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        if ended_before_shutdown {
            let exit_failed = match &exit_status {
                Ok(status) => !status.success(),
                Err(_) => true,
            };
            if exit_failed || stream_err.is_some() || !stderr_bytes.is_empty() {
                let stderr_text = String::from_utf8_lossy(&stderr_bytes);
                tracing::warn!(
                    status = ?exit_status.ok(),
                    error = ?stream_err,
                    stderr = %stderr_text.trim(),
                    "Guest ffmpeg capture exited unexpectedly"
                );
            }
        }
    }

    async fn wait_for_termination_signal() -> std::io::Result<()> {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }
}
