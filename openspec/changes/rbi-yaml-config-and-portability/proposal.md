# Proposal: Unified YAML-Only RBI Configuration & Multi-OS Portability (Lots C & E)

## Why

The full upstream architecture and independent QA/security audits conducted on `MEA-140` (`MEA-141` and `MEA-142`) confirmed that while the security model of RBI Vague 3 and Vague 2 PAM (`rbi-egress-auth`, `rbi-session-recording`, `rbi-file-transfer-sas`) is sound, two structural defects on `integration/v032` (`f766ce75`) violate core `warp-tech/warpgate` maintainer standards and upstream GitHub Actions CI gates:

1. **Lot C — Hybrid YAML + Environment-Variable RBI Configuration (Maintainer Blocker + `N-02`)**:
   - On upstream Draft PR `#3090`, Warpgate's maintainer explicitly rejected environment-variable runtime configuration (*"sloppy env var configuration"*) in favor of typed, schema-checked `warpgate.yaml` structs (`WarpgateConfigStore`).
   - While AuthZEN was refactored to 100% YAML in `authzen-core-refactoring` (`MEA-67` / `MEA-68`), RBI currently splits its server configuration across two incompatible mechanisms:
     - `WarpgateConfigStore.rbi: Option<RbiServerConfig>` (`warpgate-common/src/config/mod.rs:1114`) only defines `icap_scanners`, and invalid `icap_scanners` entries only emit a non-fatal `emit_config_warning` at boot (`N-02`) instead of failing fast like `authorization.authzen`.
     - `RbiClientManager::from_services` (`warpgate-rbi/src/manager.rs:979-993`) still calls `RbiManagerConfig::from_env()` (`warpgate-rbi/src/manager.rs:183-219`), reading **5 environment variables** (`WARPGATE_RBI_BROKER_SOCKET`, `WARPGATE_RBI_EGRESS_DIR`, `WARPGATE_RBI_MANAGEMENT_IPS`, `WARPGATE_RBI_H264` in `manager.rs` + `WARPGATE_RBI_SAS_DIR` imported from `file_transfer.rs:40`), while session limits and `broker_transports` (`LocalUds` / `RemoteQuicMtls`) have no `warpgate.yaml` representation at all.
     - Separately, the standalone privilege-separated daemon `warpgate-rbi-broker` parses 17 options via `clap` CLI flags in `src/main.rs`, yet reads a hidden `WARPGATE_RBI_EGRESS_DIR` environment variable inside `BrokerService::new` (`warpgate-rbi-broker/src/broker.rs:332`).
2. **Lot E — Broken Multi-OS Compilation on Windows (`windows-2025` CI `B-03`) and macOS (`apple-darwin`)**:
   - Upstream `.github/workflows/build.yml` runs `cargo build --all-features` and core crate tests on `windows-2025` (`Build (x86_64-windows)`), and `.github/workflows/cargo-deny.yml` (`deny.toml`) evaluates the full `--all-features` workspace dependency graph across `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, and `aarch64-apple-darwin`.
   - Currently, `warpgate` → `warpgate-protocol-http` (`warpgate-protocol-http/Cargo.toml:44`) unconditionally depends on `warpgate-rbi` → `warpgate-rbi-broker` (`warpgate-rbi/Cargo.toml:42`).
   - `warpgate-rbi-broker/src/lib.rs:1` declares an unguarded `#![feature(setgroups)]` (Unix-only nightly std feature), imports Linux-only kernel symbols (`libc::AF_VSOCK`, `libc::sockaddr_vm`, `libc::VMADDR_CID_*`, `libc::prctl`) without `#[cfg(target_os = "linux")]` in `vsock.rs` and `guest.rs` (breaking both Windows and macOS), and imports Unix primitives (`std::os::unix`, `std::os::fd`, `tokio::net::{UnixListener, UnixStream}`) without `#[cfg(unix)]`.
   - `warpgate-rbi` imports `std::os::unix::fs` and `tokio::net::{UnixListener, UnixStream}` without `#[cfg(unix)]` in `proxy.rs`, `session.rs`, and `manager.rs`.
   - `warpgate-protocol-http/Cargo.toml:53,67` places `nix` and `warpgate-rbi-broker` in global `[dev-dependencies]` rather than target-scoped `[target.'cfg(unix)'.dev-dependencies]` / `[target.'cfg(target_os = "linux")'.dev-dependencies]`.

Unifying RBI runtime configuration 100% in `warpgate.yaml` (with explicit CLI flags on `warpgate-rbi-broker` and zero `std::env::var` across both crates) and restoring clean multi-OS compilation with a deterministic fail-closed non-Linux runtime stub eliminates both upstream blockers in a single coherent architectural specification.

## Target Stream & Git Lineage

- **Primary implementation stream**: `rgrente/warpgate` (`origin`) `v0.32.0+` Trajectoire C convergence lineage on **`integration/v032`** (baseline `f766ce75` + Lot B CI/RBAC quick-fixes from `MEA-143`).
- **Local preview environment**: `/srv/data/projects/warpgate-dev-preview/mvp` (`scripts/init-openfga.py` and `compose.yaml` migrated off `WARPGATE_RBI_*` runtime environment variables onto `warpgate.yaml` `rbi:` and `warpgate-rbi-broker --egress-dir`).
- **Companion repositories**: `/srv/data/projects/warpgate-portal` (`master` @ `db22aef`) — zero API breaking changes (`/@warpgate/api/web-rbi/*` and `openapi-schema.json` preserved identically across all target OSes).
- **Upstream & PR #3090 boundary (strictly read-only)**:
  - **Zero writes** to `warp-tech/warpgate` (`upstream`).
  - **Draft PR #3090** (`origin/feat/authzen-native-admission` @ `bbe91c9b`) and standalone `feat/authzen-v032-rebased` (`7beba0a8`) remain untouched by this RBI change.
  - **Zero OpenSpec leakage**: all specification files live exclusively in `/srv/data/projects/warpgate-openspec` (`origin/docs/openspec`). Zero `openspec/`, `.openspec*`, or `.gitignore` edits may ever enter any code branch, commit, or PR.

## What Changes

- **Lot C — 100% `warpgate.yaml` RBI Configuration & Zero Environment Variables**:
  - Extend `RbiServerConfig` in `warpgate-common/src/config/mod.rs` (and regenerate root `config-schema.json`) to cover the entire server-side RBI runtime configuration: `broker_socket_path`, `egress_socket_dir`, `sas_root_dir`, `host_management_ips`, `enable_h264_capture`, `profile` (`standard` | `high_memory` | `compact`), session & frame buffer limits (`max_sessions_per_user`, `max_total_sessions`, `max_buffered_frames`, `max_buffered_frame_bytes`), `broker_transports` (`local_uds` and `remote_quic_mtls` worker pool definitions), and `icap_scanners`.
  - Enforce **fail-fast startup validation** (`RbiServerConfig::validate()`) in `warpgate/src/config.rs` (`load_config`), `warpgate check` (`warpgate/src/commands/check.rs` including `remote_quic_mtls` PEM file verification), and `RbiClientManager::try_from_services` (`warpgate-protocol-http/src/lib.rs`), promoting invalid `rbi.icap_scanners` entries from a passive warning to a hard startup error (**lifting `N-02`**) and emitting a runtime restart warning in `watch_config` when `store.rbi` changes on disk (`check_rbi_reload_drift`, mirroring `M4a` for `authorization`).
  - Completely delete `RbiManagerConfig::from_env()`, `RbiClientManager::from_env()`, all 5 `ENV_*` constants (`ENV_BROKER_SOCKET_PATH`, `ENV_EGRESS_SOCKET_DIR`, `ENV_MANAGEMENT_IPS`, `ENV_ENABLE_H264_CAPTURE` in `warpgate-rbi/src/manager.rs` and `ENV_SAS_ROOT_DIR` in `warpgate-rbi/src/file_transfer.rs`, plus their `warpgate-rbi/src/lib.rs` re-exports).
  - Replace `std::env::var("WARPGATE_RBI_EGRESS_DIR")` in `warpgate-rbi-broker/src/broker.rs:332` with an explicit `BrokerConfig::egress_dir` field populated by a new `--egress-dir` `clap` CLI flag in `warpgate-rbi-broker/src/main.rs` (default `/run/warpgate-rbi/egress`), drop unused `"env"` feature from `clap` in `warpgate-rbi-broker/Cargo.toml`, and update `warpgate-rbi-broker/deploy/bench-1080p.sh`.
  - Migrate `/srv/data/projects/warpgate-dev-preview/mvp` (`scripts/init-openfga.py` and `compose.yaml`) to configure Warpgate RBI exclusively via `warpgate.yaml` (`rbi:`) and `warpgate-rbi-broker --egress-dir`.
- **Lot E — Multi-OS Portability (Windows & macOS) & Fail-Closed Non-Linux Runtime Stub**:
  - Gate `#![cfg_attr(target_os = "linux", feature(setgroups))]` in `warpgate-rbi-broker/src/lib.rs:1`, separate pure cross-platform wire/framing/limit/QUIC types (`protocol`, `error`, `audit`) from Linux-only kernel/microVM runtime modules (`#[cfg(target_os = "linux")]` on `broker`, `cgroup`, `guest`, `peer_cred`, `remote` listener, `runtime`, `vsock`), and provide non-Linux fail-closed `ExitCode::FAILURE` `main()` stubs for the `warpgate-rbi-broker` and `warpgate-rbi-guest` binaries.
  - Add `#[cfg(unix)]` / `#[cfg(target_os = "linux")]` guards across `warpgate-rbi` (`proxy.rs`, `session.rs`, `manager.rs`, `remote_broker.rs`, `lib.rs`) and establish an explicit **non-Linux fail-closed runtime contract**: on Windows and macOS, `warpgate` compiles and boots normally with 100% identical YAML/GitOps/OpenAPI schemas, while any attempt to launch a local-broker `RemoteBrowser` sandbox fails closed deterministically (`RbiError::UnsupportedPlatform`) and cleans up its provisional session handle without panicking.
  - Move `nix` under `[target.'cfg(unix)'.dev-dependencies]` and `warpgate-rbi-broker` under `[target.'cfg(target_os = "linux")'.dev-dependencies]` in `warpgate-protocol-http/Cargo.toml` (preserving `cargo fmt-toml --check` alphabetical order) and gate Linux UDS integration tests in `warpgate-protocol-http/tests/` and `warpgate-rbi/tests/`.

## Capabilities

### New Capabilities

- `rbi-yaml-config-and-portability`: Declarative YAML-only server configuration (`WarpgateConfigStore.rbi`), fail-fast startup validation, zero-env-var RBI daemon CLI contract, and multi-OS compilation portability (Linux, macOS, Windows) with a deterministic fail-closed non-Linux runtime stub.

### Modified Capabilities

- Refines operational configuration and host-platform boundaries of `remote-browser-access`, `remote-rbi-broker`, and `rbi-file-transfer-sas` without altering any end-user HTTP/WebSocket wire protocol, target GitOps schema (`TargetRemoteBrowserOptions`), or security enforcement invariant on Linux hosts.

## Out of Scope

- **No code edits during this OpenSpec specification phase (`MEA-144`)**: implementation belongs exclusively to `paperclip-dev` across calibrated Lots `C1`, `C2`, and `E`.
- **Lot D (`Cranky.toml` workspace-wide lint remediation)**: `clippy::indexing_slicing`, `clippy::unwrap_used` in `examples/rbi_bench_1080p.rs`, `nix::ifaddrs::getifaddrs` replacement in `collect_local_host_management_ips`, and `#[allow(unsafe_code)]` + `// SAFETY:` annotations on Linux `vsock.rs`/`guest.rs` are tracked separately in Lot D (scheduled right after Lot E so `cargo cranky --workspace --all-features` runs against the final multi-OS module tree).
- **Live hot-reload of `RbiClientManager` / `BrokerPool`**: like `Services.authorizer` (`M4a`), `RbiClientManager` is constructed once when binding the HTTP listener; disk edits to `rbi:` emit an explicit `watch_config` runtime warning instructing the operator to restart Warpgate.
- **Native hypervisor sandboxing on Windows (Hyper-V/WHPX) or macOS (Virtualization.framework)**: local microVM execution intentionally targets Linux KVM/Kata Containers (`#[cfg(target_os = "linux")]`); non-Linux hosts enforce a clean fail-closed local-broker stub.
- **Functional backlog items**: `MEA-124` (dynamic RBI viewport resize) and `MEA-128` Volet B (HTTP RP explicit user disconnect UX) remain queued in `ROADMAP.md` for post-remediation waves.

## Impact

- `warpgate-common`: `src/config/mod.rs` (`RbiServerConfig`, `RbiSessionProfileConfig`, `RbiBrokerTransportConfig`, `RbiConfigError`, `RbiServerConfig::validate()`), `src/lib.rs` re-exports, regenerated root `config-schema.json`.
- `warpgate`: `src/config.rs` (`load_config` fail-fast `store.rbi.validate()`, `watch_config` `check_rbi_reload_drift`), `src/commands/check.rs` (`remote_quic_mtls` PEM file validation in `warpgate check`).
- `warpgate-rbi`: `src/lib.rs`, `src/error.rs` (`RbiError::UnsupportedPlatform`), `src/manager.rs` (deletion of `from_env` & 4 `ENV_*` constants, `RbiManagerConfig::try_from_server_config`, `RbiClientManager::try_from_services`, `#[cfg(unix)]` / `#[cfg(target_os = "linux")]` guards & non-Linux fail-closed stub), `src/file_transfer.rs` (deletion of `ENV_SAS_ROOT_DIR`), `src/proxy.rs` (`#[cfg(unix)]` on `UdsEgressListener`/`UdsEgressHandle`), `src/session.rs` (`#[cfg(unix)]` on `LocalUdsFileTransferConnector`), `src/remote_broker.rs` (`#[cfg(target_os = "linux")]` on `LocalUds` worker path), `tests/*` & `examples/rbi_bench_1080p.rs`.
- `warpgate-rbi-broker`: `Cargo.toml` (remove `clap` `"env"` feature), `src/lib.rs` (`#![cfg_attr(target_os = "linux", feature(setgroups))]`, cross-platform `protocol`/`error`/`audit` exports vs `#[cfg(target_os = "linux")]` runtime modules), `src/protocol.rs`, `src/broker.rs` (`BrokerConfig::egress_dir`, deletion of `WARPGATE_RBI_EGRESS_DIR`), `src/main.rs` (`--egress-dir` CLI flag + non-Linux fail-closed stub), `src/bin/warpgate-rbi-guest.rs` (non-Linux fail-closed stub), `tests/broker_and_guest.rs` (`#![cfg(target_os = "linux")]`), `deploy/{bench-1080p.sh, README.md, OPS_AND_SECURITY.md}`.
- `warpgate-protocol-http`: `Cargo.toml` (`nix` under `[target.'cfg(unix)'.dev-dependencies]`, `warpgate-rbi-broker` under `[target.'cfg(target_os = "linux")'.dev-dependencies]`, sorted for `cargo fmt-toml`), `src/lib.rs` (fail-fast `RbiClientManager::try_from_services(&self.services).await?`), `tests/{web_rbi_e2e.rs, web_rbi_file_transfer_e2e.rs, same_origin_l10_e2e.rs, delayed_admin_approval_e2e.rs}` (`#[cfg(target_os = "linux")]` guards on local-broker UDS harnesses).
- `/srv/data/projects/warpgate-dev-preview/mvp`: `scripts/init-openfga.py` (`rbi:` block in generated `warpgate.yaml`) and `compose.yaml` (`--egress-dir /run/wg-rbi/egress`, removal of `WARPGATE_RBI_*` runtime env vars).
