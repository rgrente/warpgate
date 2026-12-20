# Design: Unified YAML-Only RBI Configuration & Multi-OS Portability (Lots C & E)

- **Status**: Complete OpenSpec architectural specification (`MEA-144`, delegated from `MEA-140`).
- **Source audits**:
  - Architecture & upstream standards audit: `MEA-141` (Section 3.2 items #2 & #3, Section 5 Lots C & E).
  - Independent QA & security audit: `MEA-142` (`B-03` Windows CI build failure, `N-02` `rbi.icap_scanners` startup fail-fast validation).
- **Target Git lineage**: `rgrente/warpgate` (`origin`) `integration/v032` (`f766ce75` + Lot B `MEA-143`), plus local MVP `/srv/data/projects/warpgate-dev-preview/mvp`.
- **Strict boundaries**: Zero writes to `warp-tech/warpgate` (`upstream`); Draft PR `#3090` (`bbe91c9b`) untouched; zero OpenSpec artifacts (`openspec/`, `.openspec*`, `.gitignore`) in any code repository.

---

## 1. Architectural Overview

```mermaid
flowchart TD
    YAML["warpgate.yaml\nrbi:\n  broker_socket_path, egress_socket_dir, sas_root_dir,\n  host_management_ips, enable_h264_capture, profile,\n  max_sessions_per_user, max_total_sessions,\n  max_buffered_frames, max_buffered_frame_bytes,\n  broker_transports: [local_uds | remote_quic_mtls],\n  icap_scanners: { <name>: IcapScannerConfig }"]

    VAL["Fail-Fast Startup Validation\n1. load_config (warpgate/src/config.rs): RbiServerConfig::validate() (incl. N-02 icap_scanners)\n2. warpgate check (commands/check.rs): verify remote_quic_mtls PEM files\n3. watch_config: check_rbi_reload_drift -> warn! + emit_runtime_warning\n4. HTTPProtocolServer::bind: RbiClientManager::try_from_services(&services)?"]

    YAML --> VAL

    VAL -->|"cfg(target_os = linux)\nLocalUds or RemoteQuicMtls"| LINUX["Linux Host Runtime\nBrokerSandboxLauncher\n- LocalUds -> warpgate-rbi-broker (--socket, --egress-dir)\n- RemoteQuicMtls -> Quinn TLS 1.3 mTLS worker pool\n- UdsEgressListener + SessionFileSas (O_NOFOLLOW)"]

    VAL -->|"cfg(not(target_os = linux))\nWindows & macOS"| NONLINUX["Non-Linux Host Runtime (Windows / macOS)\n100% identical YAML / GitOps / OpenAPI schemas\n- LocalUds / default -> FailClosedSandboxLauncher\n  returns RbiError::UnsupportedPlatform (0 panic, provisional handle discarded)\n- Standalone broker/guest bins -> ExitCode::FAILURE stub"]

    CLI["warpgate-rbi-broker CLI (clap, 0 env vars)\n--socket /run/warpgate-rbi/broker.sock\n--egress-dir /run/warpgate-rbi/egress\n--vsock-dir /run/warpgate-rbi/vsock ..."] --> LINUX
```

---

## 2. Lot C — Declarative `warpgate.yaml` RBI Configuration & Zero Env Vars

### 2.1 Complete `RbiServerConfig` Contract (`warpgate-common/src/config/mod.rs`)

`WarpgateConfigStore.rbi: Option<RbiServerConfig>` becomes the **single source of truth** for all server-side RBI parameters. All fields use `#[serde(default)]` so omitting `rbi:` (or omitting individual fields inside `rbi:`) remains 100% backward-compatible while generating a complete, self-documenting JSON Schema in `config-schema.json`.

```rust
// warpgate-common/src/config/mod.rs

pub const DEFAULT_RBI_BROKER_SOCKET_PATH: &str = "/run/warpgate-rbi/broker.sock";
pub const DEFAULT_RBI_EGRESS_SOCKET_DIR: &str = "/run/warpgate-rbi/egress";
pub const DEFAULT_RBI_MAX_SESSIONS_PER_USER: usize = 4;
pub const DEFAULT_RBI_MAX_TOTAL_SESSIONS: usize = 32;
pub const DEFAULT_RBI_MAX_BUFFERED_FRAMES: usize = 16;
pub const DEFAULT_RBI_MAX_BUFFERED_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
pub const MAX_RBI_SESSIONS_PER_USER_CAP: usize = 1024;
pub const MAX_RBI_TOTAL_SESSIONS_CAP: usize = 4096;
pub const MAX_RBI_BUFFERED_FRAMES_CAP: usize = 256;
pub const MIN_RBI_BUFFERED_FRAME_BYTES: usize = 64 * 1024; // 64 KiB
pub const MAX_RBI_BUFFERED_FRAME_BYTES_CAP: usize = 256 * 1024 * 1024; // 256 MiB
pub const MAX_RBI_BROKER_TRANSPORTS: usize = 64;

fn _default_rbi_broker_socket_path() -> PathBuf {
    PathBuf::from(DEFAULT_RBI_BROKER_SOCKET_PATH)
}

fn _default_rbi_egress_socket_dir() -> PathBuf {
    PathBuf::from(DEFAULT_RBI_EGRESS_SOCKET_DIR)
}

const fn _default_rbi_enable_h264_capture() -> bool {
    true
}

const fn _default_rbi_max_sessions_per_user() -> usize {
    DEFAULT_RBI_MAX_SESSIONS_PER_USER
}

const fn _default_rbi_max_total_sessions() -> usize {
    DEFAULT_RBI_MAX_TOTAL_SESSIONS
}

const fn _default_rbi_max_buffered_frames() -> usize {
    DEFAULT_RBI_MAX_BUFFERED_FRAMES
}

const fn _default_rbi_max_buffered_frame_bytes() -> usize {
    DEFAULT_RBI_MAX_BUFFERED_FRAME_BYTES
}

/// Declarative resource profile requested from `warpgate-rbi-broker` (1:1 with `SessionProfile`).
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Hash, Default, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RbiSessionProfileConfig {
    /// Standard isolated Chromium sandbox (2 vCPU, 1536 MiB RAM, 512 PIDs).
    #[default]
    Standard,
    /// Higher-memory profile for heavy web applications (2 vCPU, 3072 MiB RAM, 768 PIDs).
    HighMemory,
    /// Minimal resource profile for lightweight targets (1 vCPU, 1024 MiB RAM, 256 PIDs).
    Compact,
}

/// Declarative broker worker transport entry in `rbi.broker_transports`.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RbiBrokerTransportConfig {
    /// Co-located `warpgate-rbi-broker` over `SO_PEERCRED`-verified Unix domain sockets (Linux only).
    LocalUds {
        /// Optional override; defaults to `rbi.broker_socket_path` when omitted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        socket_path: Option<PathBuf>,
        /// Optional override; defaults to `rbi.egress_socket_dir` when omitted.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        egress_socket_dir: Option<PathBuf>,
    },
    /// Remote KVM worker running `warpgate-rbi-broker --listen-quic` over TLS 1.3 QUIC+mTLS.
    RemoteQuicMtls {
        /// Unique worker identifier (`1..=64` ASCII `[A-Za-z0-9._-]`) for logs and scheduling.
        name: String,
        /// UDP socket address (`IP:port`) of the remote broker's QUIC+mTLS listener.
        address: SocketAddr,
        /// TLS SNI / DNS name verified against the remote broker's server certificate.
        server_name: String,
        /// Path to PEM-encoded CA certificate(s) verifying the remote broker's server certificate.
        ca_certificate: PathBuf,
        /// Path to PEM-encoded client certificate chain presented by Warpgate for mTLS.
        client_certificate: PathBuf,
        /// Path to PEM-encoded client private key matching `client_certificate`.
        client_key: PathBuf,
        /// Additional worker management/control-plane IPs to block in `ip_filter`
        /// (`address.ip()` is always blocked automatically).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        management_ips: Vec<IpAddr>,
    },
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, JsonSchema)]
pub struct RbiServerConfig {
    /// Unix domain socket path for a co-located `warpgate-rbi-broker`
    /// (default `/run/warpgate-rbi/broker.sock`). Relative paths resolve against `paths_relative_to`.
    #[serde(default = "_default_rbi_broker_socket_path")]
    pub broker_socket_path: PathBuf,

    /// Host directory where Warpgate binds per-session egress UDS sockets
    /// (default `/run/warpgate-rbi/egress`). Relative paths resolve against `paths_relative_to`.
    #[serde(default = "_default_rbi_egress_socket_dir")]
    pub egress_socket_dir: PathBuf,

    /// Optional directory for Warpgate-resident file-transfer staging directories (`0700`/`0600`).
    /// When omitted (`None`), defaults to `<paths_relative_to>/rbi-sas` (e.g. `/data/rbi-sas`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_root_dir: Option<PathBuf>,

    /// Additional host management/control-plane IPs merged with auto-detected local NIC IPs
    /// and remote broker worker IPs in `EgressPolicy` (`ip_filter`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host_management_ips: Vec<IpAddr>,

    /// Requests optional guest `Xvfb + ffmpeg` WRBI v2 H.264 capture (default `true`;
    /// falls back automatically to WRBI v1 JPEG/WebP when unsupported).
    #[serde(default = "_default_rbi_enable_h264_capture")]
    pub enable_h264_capture: bool,

    /// Declarative sandbox resource profile requested from the broker (default `standard`).
    #[serde(default)]
    pub profile: RbiSessionProfileConfig,

    /// Maximum concurrent RBI sessions per user on this node (default `4`, range `1..=1024`).
    #[serde(default = "_default_rbi_max_sessions_per_user")]
    #[schemars(range(min = 1, max = 1024))]
    pub max_sessions_per_user: usize,

    /// Maximum concurrent RBI sessions across all users on this node (default `32`, range `1..=4096`).
    #[serde(default = "_default_rbi_max_total_sessions")]
    #[schemars(range(min = 1, max = 4096))]
    pub max_total_sessions: usize,

    /// Maximum buffered media frames per session outbox before GOP/frame shedding (default `16`, range `1..=256`).
    #[serde(default = "_default_rbi_max_buffered_frames")]
    #[schemars(range(min = 1, max = 256))]
    pub max_buffered_frames: usize,

    /// Maximum buffered media frame bytes per session outbox (default `16777216` / 16 MiB, range `65536..=268435456`).
    #[serde(default = "_default_rbi_max_buffered_frame_bytes")]
    #[schemars(range(min = 65536, max = 268435456))]
    pub max_buffered_frame_bytes: usize,

    /// Optional explicit multi-worker broker pool (`local_uds` and/or `remote_quic_mtls`).
    /// When empty, defaults to a single `local_uds` worker using `broker_socket_path` and `egress_socket_dir`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub broker_transports: Vec<RbiBrokerTransportConfig>,

    /// Operator-managed named ICAP scanner profiles referenced by target `file_transfer.icap_profile`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub icap_scanners: BTreeMap<String, IcapScannerConfig>,
}
```

`Default` for `RbiServerConfig` MUST use those exact default functions, and `WarpgateConfigStore::rbi` keeps `#[serde(default, skip_serializing_if = "Option::is_none")]` so `WarpgateConfigStore::default()` continues to omit `"rbi"` when unconfigured (preserving existing `default_config_store_omits_recordings` test invariant).

### 2.2 Path Resolution & `host_management_ips` Merge Rules

1. **Relative path resolution (`GlobalParams::paths_relative_to()`)**:
   - Consistent with `http.certificate`, `http.key`, and `database_url`, relative `PathBuf` values in `rbi` (`broker_socket_path`, `egress_socket_dir`, `sas_root_dir`, `LocalUds.{socket_path, egress_socket_dir}`, and `RemoteQuicMtls.{ca_certificate, client_certificate, client_key}`) are resolved via `base_dir.join(path)` where `base_dir = params.paths_relative_to()`; absolute paths are used unchanged.
   - When `rbi.sas_root_dir` is `None` (including when `rbi:` itself is `None`), `RbiManagerConfig::try_from_server_config` sets `sas_root_dir = base_dir.join("rbi-sas")`, preserving the existing `/data/rbi-sas` behavior in containerized deployments running as non-root UID `1000`. (`RbiManagerConfig::default()` keeps `PathBuf::from(DEFAULT_SAS_ROOT_DIR)` for standalone in-memory unit tests.)
2. **Additive `host_management_ips` protection (anti-footgun invariant)**:
   - `rbi.host_management_ips` is **merged** (`merge_host_management_ips(&collect_local_host_management_ips(), &rbi.host_management_ips)`) rather than overwriting `collect_local_host_management_ips()`. Adding an external bastion VIP or NAT address in `warpgate.yaml` can never disable automatic blocking of the host's own local NIC addresses when `allow_private_egress = true`.

### 2.3 Fail-Fast Validation Matrix (Lifting `N-02`) & `watch_config` Reload Drift

`RbiServerConfig::validate(&self) -> Result<(), RbiConfigError>` (where `RbiConfigError` implements `std::error::Error + Display` via `thiserror::Error`) enforces all structural invariants platform-independently:

| Field / Scope | Validation Rule | Failure Mode |
|---|---|---|
| `broker_socket_path`, `egress_socket_dir`, `sas_root_dir` (`Some`), `LocalUds` path overrides, `RemoteQuicMtls` PEM paths | Non-empty after trimming whitespace, contains no `\0` byte | Hard error in `load_config` (`warpgate check` & `warpgate run`) |
| `max_sessions_per_user` | `1..=1024` (`MAX_RBI_SESSIONS_PER_USER_CAP`) | Hard error in `load_config` |
| `max_total_sessions` | `1..=4096` (`MAX_RBI_TOTAL_SESSIONS_CAP`) **and** `max_sessions_per_user <= max_total_sessions` | Hard error in `load_config` |
| `max_buffered_frames` | `1..=256` (`MAX_RBI_BUFFERED_FRAMES_CAP`) | Hard error in `load_config` |
| `max_buffered_frame_bytes` | `65_536..=268_435_456` (`64 KiB..=256 MiB`) | Hard error in `load_config` |
| `host_management_ips` & `RemoteQuicMtls.management_ips` | Reject unspecified addresses (`0.0.0.0`, `::`) | Hard error in `load_config` |
| `broker_transports` | Length `<= 64`; for each `RemoteQuicMtls`: `name` `1..=64` ASCII `[A-Za-z0-9._-]` and unique across transports; `!address.ip().is_unspecified() && address.port() > 0`; `server_name` non-empty without control chars/scheme/port and valid `rustls_pki_types::ServerName::try_from` | Hard error in `load_config` |
| `RemoteQuicMtls` PEM files (`ca_certificate`, `client_certificate`, `client_key`) | Readable on disk and valid PEM (`RemoteBrokerEndpointConfig::from_pem_files` + `build_client_config()`) | Checked fail-fast in `warpgate check` (`warpgate/src/commands/check.rs`) **and** in `RbiClientManager::try_from_services(&services)` during `HTTPProtocolServer::bind` |
| `icap_scanners` (**QA `N-02`**) | Every `(name, scanner)` in `rbi.icap_scanners` passes `scanner.validate(name)` | **Promoted to fail-fast hard error** in `load_config` (warning-only loop in `WarpgateConfig::validate()` removed!) |

**Hot-reload drift detection (`warpgate/src/config.rs`)**:
- Mirror `check_authorization_reload_drift` (`M4a`) with `check_rbi_reload_drift(old_config: &WarpgateConfig, new_config: &WarpgateConfig) -> bool`:
  ```rust
  const RBI_RELOAD_RESTART_WARNING: &str = "`rbi` configuration changed on disk, but the active RBI session manager is initialized at startup; restart Warpgate for `rbi` changes to take effect";
  ```
- When `old_config.store.rbi != new_config.store.rbi` inside `watch_config`, emit both `warn!("{RBI_RELOAD_RESTART_WARNING}")` and `emit_runtime_warning(RBI_RELOAD_RESTART_WARNING.to_owned())`.

### 2.4 Complete Env-Var Deletion Inventory (`warpgate-rbi` & `warpgate-rbi-broker`)

Every RBI runtime environment variable and `from_env` constructor is removed completely:

| Crate & File | Symbol / Line to Remove | Replacement |
|---|---|---|
| `warpgate-rbi/src/manager.rs:81` | `pub const ENV_BROKER_SOCKET_PATH: &str = "WARPGATE_RBI_BROKER_SOCKET";` | `RbiServerConfig::broker_socket_path` in `warpgate.yaml` |
| `warpgate-rbi/src/manager.rs:83` | `pub const ENV_EGRESS_SOCKET_DIR: &str = "WARPGATE_RBI_EGRESS_DIR";` | `RbiServerConfig::egress_socket_dir` in `warpgate.yaml` |
| `warpgate-rbi/src/manager.rs:85` | `pub const ENV_MANAGEMENT_IPS: &str = "WARPGATE_RBI_MANAGEMENT_IPS";` | `RbiServerConfig::host_management_ips` in `warpgate.yaml` |
| `warpgate-rbi/src/manager.rs:87` | `pub const ENV_ENABLE_H264_CAPTURE: &str = "WARPGATE_RBI_H264";` | `RbiServerConfig::enable_h264_capture` in `warpgate.yaml` |
| `warpgate-rbi/src/file_transfer.rs:40` (+ import in `manager.rs:48`) | `pub const ENV_SAS_ROOT_DIR: &str = "WARPGATE_RBI_SAS_DIR";` | `RbiServerConfig::sas_root_dir` in `warpgate.yaml` |
| `warpgate-rbi/src/lib.rs:45,59-60` | Re-exports `ENV_SAS_ROOT_DIR`, `ENV_BROKER_SOCKET_PATH`, `ENV_EGRESS_SOCKET_DIR` | Deleted |
| `warpgate-rbi/src/manager.rs:183-219` | `RbiManagerConfig::from_env()` | `RbiManagerConfig::try_from_server_config(rbi: Option<&RbiServerConfig>, base_dir: &Path) -> Result<Self, RbiConfigError>` |
| `warpgate-rbi/src/manager.rs:973-999` | `RbiClientManager::from_env()` & env-backed `from_services` | `RbiClientManager::try_from_services(services: &Services) -> Result<Self, RbiError>` (wired with `?` in `warpgate-protocol-http/src/lib.rs:410`) |
| `warpgate-rbi-broker/src/broker.rs:332-336` | `std::env::var("WARPGATE_RBI_EGRESS_DIR")` inside `BrokerService::new` | `BrokerConfig::egress_dir: PathBuf` (default `PathBuf::from(DEFAULT_EGRESS_SOCKET_DIR)`) + `--egress-dir` CLI flag in `warpgate-rbi-broker/src/main.rs` (keeping `BrokerService::with_egress_socket_dir` builder for tests) |
| `warpgate-rbi-broker/Cargo.toml:20` | `"env"` feature on `clap` | Removed so `clap` carries zero implicit env support |
| `warpgate-rbi-broker/deploy/bench-1080p.sh:117` | `env "WARPGATE_RBI_EGRESS_DIR=${RUN_DIR}/egress"` | `--egress-dir "${RUN_DIR}/egress"` passed directly to `${BROKER_BIN}` |

### 2.5 Concrete MVP Stack Migration Plan (`/srv/data/projects/warpgate-dev-preview/mvp`)

1. **`mvp/scripts/init-openfga.py` (`render_warpgate_yaml`)** — append the declarative `rbi:` block to `/data/warpgate.yaml`:
   ```yaml
   rbi:
     broker_socket_path: /run/wg-rbi/broker.sock
     egress_socket_dir: /run/wg-rbi/egress
     sas_root_dir: /data/rbi-sas
     enable_h264_capture: true
   ```
2. **`mvp/compose.yaml`**:
   - Service `rbi-broker`:
     - Add `--egress-dir /run/wg-rbi/egress` to `exec /app/warpgate-rbi-broker ...`;
     - Remove `WARPGATE_RBI_EGRESS_DIR: /run/wg-rbi/egress` from `rbi-broker.environment` (note: `WARPGATE_RBI_GUEST_IMAGE` in `.env` is solely a Compose variable interpolated into `--image-ref "${WARPGATE_RBI_GUEST_IMAGE}"` by `/bin/bash` and is never read by any Rust process).
   - Service `warpgate`:
     - Remove `WARPGATE_RBI_BROKER_SOCKET`, `WARPGATE_RBI_EGRESS_DIR`, and `WARPGATE_RBI_H264` from `warpgate.environment` (leaving only `RUST_LOG: info`).
3. **Verification**: Recompile `warpgate` and `warpgate-rbi-broker` via `wg-build.sh`, re-run `openfga-init`, recreate `rbi-broker` and `warpgate`, verify `docker inspect` shows zero `WARPGATE_RBI_BROKER_SOCKET` / `WARPGATE_RBI_EGRESS_DIR` / `WARPGATE_RBI_H264` env vars, and run `python3 scripts/smoke-test.py` end-to-end (`PASS`, `0` cgroup orphans).

---

## 3. Lot E — Multi-OS Portability (Windows & macOS) & Fail-Closed Non-Linux Stub

### 3.1 Platform Tier Matrix

| Target OS Tier | `cfg` Predicate | `warpgate` Bastion + `RbiServerConfig` + Schemas | Local MicroVM Broker (`LocalUds` / `warpgate-rbi-broker` / `warpgate-rbi-guest`) | Remote QUIC+mTLS Worker (`RemoteQuicMtls`) |
|---|---|---|---|---|
| **Linux** (`x86_64`, `aarch64`) | `cfg(target_os = "linux")` | Full support (`100%`) | Full Kata Containers / KVM / cgroups v2 / `AF_VSOCK` / seccomp-BPF / `SO_PEERCRED` UDS support | Full Quinn TLS 1.3 mTLS client & listener support |
| **macOS** (`x86_64/aarch64-apple-darwin`) | `cfg(all(unix, not(target_os = "linux")))` | Compiles & boots cleanly; 100% identical YAML, GitOps & OpenAPI schemas | **Fail-closed stub**: `RbiClientManager` rejects `LocalUds` session launch with `RbiError::UnsupportedPlatform`; broker/guest binaries exit `ExitCode::FAILURE` | Quinn TLS 1.3 mTLS client compiles & runs cleanly (`EgressProxy` + `SessionFileSas` portable) |
| **Windows** (`x86_64-pc-windows-*`) | `cfg(not(unix))` (`windows-2025` CI) | Compiles & boots cleanly; passes `build-windows` (`cargo build --all-features` + core tests); 100% identical schemas | **Fail-closed stub**: `RbiClientManager` rejects `LocalUds` session launch with `RbiError::UnsupportedPlatform`; broker/guest binaries exit `ExitCode::FAILURE` | Quinn TLS 1.3 mTLS client compiles & runs cleanly (`EgressProxy` + `SessionFileSas` portable) |

### 3.2 Crate-by-Crate Portability Architecture

#### A. `warpgate-rbi-broker`
1. **Conditional nightly feature (`src/lib.rs:1`)**:
   - Replace `#![feature(setgroups)]` with `#![cfg_attr(target_os = "linux", feature(setgroups))]` (`std::os::unix::process::CommandExt::groups` does not exist on Windows).
2. **Clean split between cross-platform wire/protocol types and Linux runtime modules**:
   - **Unconditional (compiled on Linux, macOS, and Windows)**:
     - `pub mod audit;` (`OrphanReapReason`, `OrphanReapSource`, secret-free tracing helpers)
     - `pub mod error;` (`BrokerError`, adding `BrokerError::UnsupportedPlatform(String)`)
     - `pub mod protocol;` — holds all pure wire/framing/limit/QUIC types imported by `warpgate-rbi`:
       - `BrokerRequest`, `BrokerResponse`, `BrokerCapacity`, `ErrorCode`, `SessionInfo`, `SessionProfile`, `SessionState`, `CgroupLimits` (pure struct `{ cpu_quota_us, cpu_period_us, memory_max_bytes, pids_max }`), `MAX_FRAME_BYTES`, `read_frame`, `write_frame`;
       - `REMOTE_BROKER_ALPN`, `REMOTE_CONTROL_READ_TIMEOUT`, `RemoteStreamKind`, `STREAM_KIND_*`, `QuicBiStream` (`quinn::SendStream` + `quinn::RecvStream` `AsyncRead`/`AsyncWrite` wrapper — 100% cross-platform);
       - `DEFAULT_CONTROL_VSOCK_PORT` (`3127`), `DEFAULT_EGRESS_VSOCK_PORT` (`3129`), `DEFAULT_MEDIA_VSOCK_PORT` (`3130`), `DEFAULT_FILE_TRANSFER_VSOCK_PORT` (`3131`), `DEFAULT_EGRESS_SOCKET_DIR` (`"/run/warpgate-rbi/egress"`);
       - `DEFAULT_GUEST_SAS_DIR`, `GUEST_SAS_IN_SUBDIR`, `GUEST_SAS_OUT_SUBDIR`, `GuestClipboardMode`, `GuestTransferPolicy`, `GuestSessionConfig`, `GuestHandshakeAck`, `GuestMediaAuFrame`, `MAX_MEDIA_AU_BYTES`, `GuestFileTransferRequest`, `GuestFileTransferResponse`, `GuestFileTransferErrorCode`, `AsyncByteStream`, `read_media_au_frame`, `write_media_au_frame`.
   - **Linux-only (`#[cfg(target_os = "linux")]`)**:
     - `pub mod broker;`, `pub mod cgroup;`, `pub mod guest;`, `pub mod peer_cred;`, `pub mod remote;`, `pub mod runtime;`, `pub mod vsock;` (and matching `#[cfg(target_os = "linux")] pub use ...` in `src/lib.rs`).
     - `#![cfg(target_os = "linux")]` at top of `warpgate-rbi-broker/tests/broker_and_guest.rs`.
   - **Binary entrypoints (`src/main.rs` and `src/bin/warpgate-rbi-guest.rs`)**:
     - Wrap the Linux daemon/supervisor implementation in `#[cfg(target_os = "linux")] mod linux_main { ... }` and provide on `#[cfg(not(target_os = "linux"))]`:
       ```rust
       #[cfg(not(target_os = "linux"))]
       fn main() -> std::process::ExitCode {
           eprintln!("warpgate-rbi-broker is only supported on Linux hosts (requires KVM / Kata Containers / AF_VSOCK / cgroups v2).");
           std::process::ExitCode::FAILURE
       }
       ```
       (and equivalent message for `warpgate-rbi-guest`).

#### B. `warpgate-rbi`
1. **Typed platform error (`src/error.rs`)**:
   - Add `#[error("RBI runtime unsupported on this platform: {0}")] UnsupportedPlatform(String)` to `RbiError`.
2. **Surgical `#[cfg(unix)]` & `#[cfg(target_os = "linux")]` guards**:
   - `src/file_transfer.rs`: already guards `OpenOptionsExt`/`PermissionsExt` and `libc::O_NOFOLLOW | libc::O_CLOEXEC` with `#[cfg(unix)]` (lines 16, 776, 892); verify zero remaining unguarded Unix calls.
   - `src/proxy.rs`: keep `pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 128;` unconditional; guard `use std::os::unix::fs::{FileTypeExt, PermissionsExt};`, `use tokio::net::UnixListener;`, `UdsEgressListener`, and `UdsEgressHandle` with `#[cfg(unix)]` (matching `src/lib.rs:79`).
   - `src/session.rs` & `src/lib.rs`: guard `LocalUdsFileTransferConnector` (and its `pub use` in `src/lib.rs`) with `#[cfg(unix)]`. (`GuestFileTransferConnector` and `RemoteQuicFileTransferConnector` remain unconditional.)
   - `src/remote_broker.rs` & `src/manager.rs`:
     - Keep `BrokerTransport::LocalUds { socket_path, egress_socket_dir }` enum variant present on all platforms so config translation and tests share one uniform type.
     - Guard `BrokerClient` / `UnixStream` local UDS execution (`BrokerPoolWorker::LocalUds` live socket client, `perform_guest_handshake` UDS path, `spawn_media_uds_reader` UDS path) with `#[cfg(target_os = "linux")]`.
     - On `#[cfg(not(target_os = "linux"))]`:
       - `BrokerPoolWorker::LocalUds` is a lightweight fail-closed stub variant `{ socket_path: PathBuf }`: probing it or launching a session against it returns `Err(RbiError::UnsupportedPlatform("Remote Browser Isolation local microVM broker requires a Linux host (Kata Containers / KVM / AF_VSOCK)".to_owned()))` without panicking at startup and without touching `UnixStream`.
       - `RbiClientManager::try_from_services(&services)` succeeds at Warpgate startup on Windows/macOS when `rbi:` is omitted or uses default/local settings (so HTTP/SSH/DB/Admin/OpenAPI run normally!), while any actual `POST /@warpgate/api/web-rbi/sessions` launch attempt against a local broker fails closed cleanly via `RbiError::UnsupportedPlatform`, emitting standard operational logs and discarding the provisional `UserSession` handle.
   - `tests/*` & `examples/rbi_bench_1080p.rs`:
     - Gate Linux-broker / UDS integration tests (`egress_proxy.rs` UDS tests with `#[cfg(unix)]`, `file_transfer_sas.rs` `libc::getegid` / UDS helpers with `#[cfg(unix)]` or `#![cfg(target_os = "linux")]`, `rbi_session_and_api.rs` local `BrokerService` / `UnixListener` tests with `#[cfg(target_os = "linux")]`, and `examples/rbi_bench_1080p.rs` on `#[cfg(target_os = "linux")]` with non-Linux `main()` stub).
     - Add an explicit cross-platform unit test `non_linux_local_uds_launch_fails_closed_cleanly` verifying `FailClosedSandboxLauncher` / `UnsupportedPlatform` behavior and provisional session teardown.

#### C. `warpgate-protocol-http`
1. **`Cargo.toml` target-scoped `dev-dependencies` (kept strictly alphabetical for `cargo fmt-toml --check`)**:
   - Remove `nix` and `warpgate-rbi-broker` from global `[dev-dependencies]`.
   - Place `nix` under `[target.'cfg(unix)'.dev-dependencies]` and `warpgate-rbi-broker` under `[target.'cfg(target_os = "linux")'.dev-dependencies]`:
     ```toml
     [target.'cfg(target_os = "linux")'.dev-dependencies]
     warpgate-rbi-broker = { path = "../warpgate-rbi-broker" }

     [target.'cfg(unix)'.dev-dependencies]
     nix = { version = "0.31", default-features = false, features = ["user"] }
     ```
2. **Linux UDS E2E test guards**:
   - Add `#![cfg(target_os = "linux")]` to `warpgate-protocol-http/tests/{web_rbi_e2e.rs, web_rbi_file_transfer_e2e.rs, same_origin_l10_e2e.rs}` (which spin up local UDS mock brokers and call `nix::unistd::getuid` / `Gid::effective`), and guard the RBI local-broker UDS test module/helpers inside `warpgate-protocol-http/tests/delayed_admin_approval_e2e.rs` with `#[cfg(target_os = "linux")]` while keeping non-RBI core/HTTP approval tests cross-platform.
3. **Zero OpenAPI / HTTP route divergence**:
   - `warpgate-protocol-http/src/lib.rs` and `src/api/web_rbi.rs` compile unconditionally against `warpgate-rbi` on all platforms, guaranteeing zero `#[cfg]` divergence in `warpgate-web/src/gateway/lib/openapi-schema.json` or `warpgate-web/src/admin/lib/openapi-schema.json`.

### 3.3 Cross-Compilation Note for `wg-build.sh`

`wg-build.sh` sets `RUSTFLAGS="--cfg tokio_unstable -Zthreads=2 -C link-arg=-fuse-ld=mold"` by default (`wg-build.sh:97`). Because `-fuse-ld=mold` is an ELF linker flag, running a cross-target check for Windows or macOS inside `warpgate-rust-builder` MUST override `RUSTFLAGS` without `-fuse-ld=mold`:
```bash
/srv/data/projects/warpgate-rust-builder/wg-build.sh -w <worktree> exec \
  env RUSTFLAGS="--cfg tokio_unstable" \
  cargo check --workspace --all-features --target x86_64-pc-windows-gnu
```
(If `x86_64-pc-windows-gnu` std sysroot or `mingw-w64` C toolchain for `aws-lc-sys` is not yet baked into the `warpgate-rust-builder` image, `paperclip-dev` can add the `rustup target add x86_64-pc-windows-gnu` + `gcc-mingw-w64-x86-64` layer to `/srv/data/projects/warpgate-rust-builder` or run `cargo check -p warpgate-common -p warpgate-rbi-broker -p warpgate-rbi --target x86_64-pc-windows-gnu` + `cargo deny check` across all 4 `deny.toml` targets.)

---

## 4. Actionable Dev Lot Breakdown & Merge Order (`< 45 min / < 60 turns` per run)

To prevent long monolithic agent runs and eliminate merge conflicts across overlapping files (`warpgate-rbi/src/manager.rs`, `warpgate-rbi-broker/src/lib.rs`), implementation is partitioned into **3 bounded Dev lots** executed sequentially on `integration/v032` immediately after **`MEA-143` (Lots A & B)**, followed by **Lot D (`Cranky.toml`)** and a single independent **QA gate**:

| Order | Lot ID | Scope & Target Files | Est. Effort | Mandatory Verification Gates |
|---|---|---|---|---|
| **1** | **Prerequisite: Lots A & B** (`MEA-143`, in progress) | Convergence `f766ce75`, MVP rebuild + script logout, `biome ci`, `warpgate-gitops` fixture, `fmt-toml`, `justfile`, `/rbi/icap-profiles` `AdminPermission`. | In progress | `origin/integration/v032` green on Lot A+B checks. |
| **2** | **Lot C1 — Server YAML Schema, Fail-Fast Validation (`N-02`) & `warpgate-rbi` Env Removal** | `warpgate-common/src/{config/mod.rs, lib.rs}`, `config-schema.json`, `warpgate/src/{config.rs, commands/check.rs}`, `warpgate-rbi/src/{lib.rs, error.rs, file_transfer.rs, manager.rs}`, `warpgate-protocol-http/src/lib.rs`. | **1 run**<br>(~35 min / < 45 turns) | 1. `git grep -n "ENV_.*RBI\|WARPGATE_RBI_\|from_env\|env::var" warpgate-rbi/` = `0`<br>2. `just config-schema && git diff --exit-code config-schema.json` = `0`<br>3. `wg-build.sh test-core`, `test-rbi`, `test-http` = `100% PASS` (incl. `N-02` fail-fast ICAP startup rejection & `watch_config` `rbi` drift warning). |
| **3** | **Lot C2 — Broker `--egress-dir` CLI (`0` Env Var) & Live MVP Stack Migration** | `warpgate-rbi-broker/{Cargo.toml, src/broker.rs, src/main.rs, deploy/bench-1080p.sh, deploy/README.md}`, `/srv/data/projects/warpgate-dev-preview/mvp/{scripts/init-openfga.py, compose.yaml}`. | **1 run**<br>(~25 min / < 35 turns) | 1. `git grep -n "env::var\|WARPGATE_RBI_" warpgate-rbi/ warpgate-rbi-broker/` = `0`<br>2. `wg-build.sh test-rbi` + release binary build (`warpgate`, `warpgate-rbi-broker`) = `PASS`<br>3. MVP redeployed with `rbi:` in `/data/warpgate.yaml` & `--egress-dir` on `rbi-broker`, `0` `WARPGATE_RBI_*` runtime env vars in `docker inspect`, `mvp/scripts/smoke-test.py` = `PASS` (`0` orphans). |
| **4** | **Lot E — Multi-OS Portability (Windows & macOS) & Fail-Closed Non-Linux Stub** | `warpgate-rbi-broker/src/{lib.rs, protocol.rs, main.rs, bin/warpgate-rbi-guest.rs}`, `warpgate-rbi-broker/tests/broker_and_guest.rs`, `warpgate-rbi/src/{lib.rs, error.rs, proxy.rs, session.rs, remote_broker.rs, manager.rs}`, `warpgate-rbi/{tests/*, examples/rbi_bench_1080p.rs}`, `warpgate-protocol-http/{Cargo.toml, tests/*}` (+ optional `mingw-w64` / `x86_64-pc-windows-gnu` target in `warpgate-rust-builder`). | **1 run**<br>(~40 min / < 50 turns) | 1. Linux suites `test-core`, `test-rbi`, `test-http`, `web_rbi_e2e`, `web_rbi_file_transfer_e2e`, `delayed_admin_approval_e2e` = `100% PASS`<br>2. Non-Linux cross-check `RUSTFLAGS="--cfg tokio_unstable" cargo check --all-features --target x86_64-pc-windows-gnu` (and `-p warpgate-rbi -p warpgate-rbi-broker`) = `0` errors<br>3. `cargo deny check` (4 targets incl. `x86_64/aarch64-apple-darwin`) & `cargo fmt-toml --check` = `PASS`<br>4. `0` diff on `config-schema.json`, `gitops-schema.json`, and `openapi-schema.json`. |
| **5** | **Follow-up: Lot D (`Cranky.toml` Sweep) & Independent QA Gate** | Workspace-wide `cargo cranky --workspace --all-features` (`0` `indexing_slicing`, `0` unannotated `unsafe`, `nix::ifaddrs::getifaddrs` under `#[cfg(unix)]`) + `wg-build.sh` lint gates → independent `paperclip-qa` verification. | Separate run | `just clippy`, `rustfmt --check`, `biome ci`, `fmt-toml`, multi-OS checks, `pytest`, MVP smoke, and `0` OpenSpec leakage verified by QA. |

### Why This Exact Merge Order?
1. **`C1` before `C2`**: `C1` finalizes `DEFAULT_RBI_EGRESS_SOCKET_DIR` and server-side YAML paths before `C2` rebuilds both MVP binaries (`warpgate` + `warpgate-rbi-broker`) and migrates `mvp/compose.yaml` + `init-openfga.py` in a single atomic MVP redeployment.
2. **`C1/C2` before `E`**: `C1` and `C2` delete dead `from_env` / `ENV_*` code in `warpgate-rbi/src/manager.rs` and `warpgate-rbi-broker/src/broker.rs` first, so `Lot E` applies `#[cfg(unix)]` / `#[cfg(target_os = "linux")]` guards cleanly without conflicts.
3. **`E` before `Lot D` (`Cranky.toml`)**: `Lot E` establishes the final `#[cfg(unix)]` / `#[cfg(target_os = "linux")]` module boundaries so `Lot D`'s `cargo cranky --workspace --all-features` and `nix::ifaddrs` refactoring validate the definitive code structure once.
