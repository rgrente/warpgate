## ADDED Requirements

### Requirement: Declarative YAML-only server RBI configuration
All server-side Remote Browser Isolation runtime settings in Warpgate SHALL be configured exclusively through the typed `rbi` section (`WarpgateConfigStore.rbi: Option<RbiServerConfig>`) of `warpgate.yaml` (backed by `config-schema.json`), and `warpgate-rbi` SHALL NOT read any `WARPGATE_RBI_*` environment variable or expose `from_env` constructors.

#### Scenario: Default RBI configuration when `rbi` section is omitted
- **WHEN** `warpgate.yaml` omits the optional `rbi` section
- **THEN** Warpgate SHALL derive deterministic defaults (`broker_socket_path = "/run/warpgate-rbi/broker.sock"`, `egress_socket_dir = "/run/warpgate-rbi/egress"`, `sas_root_dir = <paths_relative_to>/rbi-sas`, `enable_h264_capture = true`, `profile = "standard"`, `max_sessions_per_user = 4`, `max_total_sessions = 32`, `max_buffered_frames = 16`, `max_buffered_frame_bytes = 16777216`, empty `broker_transports`, empty `icap_scanners`, and auto-detected local `host_management_ips`) without consulting any environment variable

#### Scenario: Explicit YAML configuration overrides paths, limits, management IPs, transports, and ICAP profiles
- **WHEN** an operator configures `rbi` in `warpgate.yaml` with custom paths (resolved relative to `GlobalParams::paths_relative_to()` when relative), session/frame limits, `enable_h264_capture`, `profile`, additional `host_management_ips`, `broker_transports` (`local_uds` or `remote_quic_mtls`), and `icap_scanners`
- **THEN** `RbiClientManager` SHALL apply those exact typed settings, SHALL merge configured `host_management_ips` and remote worker IPs with auto-detected local interface IPs rather than replacing local interface protection, and `WARPGATE_RBI_*` environment variables present in the process environment SHALL have zero effect

#### Scenario: Disk reload of `rbi` section emits an explicit restart warning
- **WHEN** `watch_config` reloads `warpgate.yaml` on disk and detects `old_config.store.rbi != new_config.store.rbi`
- **THEN** Warpgate SHALL emit both a `warn!` log entry and `emit_runtime_warning` stating that the active RBI manager is bound at startup and Warpgate must be restarted for `rbi` configuration changes to take effect

### Requirement: Fail-fast startup validation of RBI and ICAP configuration
Warpgate SHALL validate `WarpgateConfigStore.rbi` fail-fast during configuration loading (`load_config`, `warpgate check`, and HTTP server initialization), rejecting invalid RBI paths, out-of-range session/buffer limits, malformed `broker_transports`, unreadable or invalid `remote_quic_mtls` PEM files, and invalid `icap_scanners` profiles before accepting traffic.

#### Scenario: Invalid `rbi.icap_scanners` profile aborts startup fail-fast
- **WHEN** `warpgate.yaml` defines an `rbi.icap_scanners.<name>` entry with an invalid profile name, non-`icap`/`icaps` URL scheme, embedded URL credentials, fragment, control characters, out-of-range timeouts/preview size, or invalid TLS CA PEM
- **THEN** `load_config` (including `warpgate check` and `warpgate run`) SHALL return a fatal configuration error and abort startup rather than logging a non-fatal warning

#### Scenario: Out-of-bounds session limits or inconsistent `broker_transports` abort startup
- **WHEN** `warpgate.yaml` specifies `max_sessions_per_user == 0`, `max_total_sessions == 0`, `max_sessions_per_user > max_total_sessions`, zero/oversized frame buffers, empty socket/staging paths, an unspecified `host_management_ips` address (`0.0.0.0` or `::`), duplicate `remote_quic_mtls` worker names, or unreadable/invalid `remote_quic_mtls` mTLS PEM files
- **THEN** Warpgate SHALL fail fast during `load_config`, `warpgate check`, or `HTTPProtocolServer::bind` with an explicit diagnostic error

### Requirement: Explicit CLI-only configuration for `warpgate-rbi-broker`
The standalone privilege-separated runtime broker daemon (`warpgate-rbi-broker`) SHALL accept its host egress bridge directory exclusively through an explicit `--egress-dir` CLI option (default `/run/warpgate-rbi/egress`) and `BrokerConfig::egress_dir`, with zero `std::env::var` lookups in `warpgate-rbi-broker`.

#### Scenario: Broker uses `--egress-dir` CLI option and ignores `WARPGATE_RBI_EGRESS_DIR`
- **WHEN** `warpgate-rbi-broker` starts with `--egress-dir /run/wg-rbi/egress` (or its default `/run/warpgate-rbi/egress`)
- **THEN** `BrokerService` SHALL bind and bridge per-session hybrid-vsock egress sockets in that configured directory and SHALL ignore any `WARPGATE_RBI_EGRESS_DIR` environment variable

### Requirement: Multi-OS compilation portability across Linux, macOS, and Windows
The workspace crates `warpgate-protocol-http`, `warpgate-rbi`, and `warpgate-rbi-broker` SHALL compile cleanly with `--all-features` on Linux, Windows, and macOS by gating Unix APIs behind `#[cfg(unix)]`, Linux kernel/Kata primitives behind `#[cfg(target_os = "linux")]`, and Unix/Linux test dependencies behind target-scoped Cargo tables while keeping all generated JSON and OpenAPI schemas platform-invariant.

#### Scenario: Windows and macOS builds succeed without Unix or Linux kernel symbols
- **WHEN** `cargo build --all-features` (or `cargo check --workspace --all-features`) runs for a Windows (`x86_64-pc-windows-*`) or macOS (`x86_64/aarch64-apple-darwin`) target and `cargo deny check` evaluates all configured platform graphs
- **THEN** compilation and dependency resolution SHALL succeed with zero unguarded `std::os::unix`, `std::os::fd`, `tokio::net::Unix*`, `nix` (scoped to `[target.'cfg(unix)'.dev-dependencies]`), `libc::AF_VSOCK`, `libc::sockaddr_vm`, `libc::prctl`, or `#![feature(setgroups)]` errors and zero diffs in `config-schema.json`, `gitops-schema.json`, or `openapi-schema.json`

### Requirement: Deterministic fail-closed non-Linux runtime stub
On non-Linux host operating systems (`#[cfg(not(target_os = "linux"))]`, including Windows and macOS), Warpgate SHALL start normally and serve all supported bastion protocols and admin/gateway APIs, while failing closed deterministically whenever a local-broker `RemoteBrowser` sandbox launch is requested and causing standalone `warpgate-rbi-broker` / `warpgate-rbi-guest` binaries to exit immediately with a non-zero status.

#### Scenario: Non-Linux Warpgate host rejects local-broker RBI session launch fail-closed without server crash
- **WHEN** Warpgate runs on Windows or macOS and an authenticated, authorized user requests a `RemoteBrowser` session backed by the default or configured local microVM broker
- **THEN** Warpgate SHALL remain healthy, reject the sandbox launch fail-closed with an explicit unsupported-platform diagnostic (`RbiError::UnsupportedPlatform`), discard any provisional session handle without resource leaks or panics, and never attempt local UDS or microVM operations
