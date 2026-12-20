# Implementation Tasks: Unified YAML-Only RBI Configuration & Multi-OS Portability (Lots C & E)

> **Governance & execution rules**:
> - All tasks in **Lots C1, C2, and E** target `rgrente/warpgate` (`origin`) on the `integration/v032` lineage (post-`MEA-143` Lots A & B), plus `/srv/data/projects/warpgate-dev-preview/mvp` in `C2`.
> - **Mark a task `[x]` ONLY when executed with retained verification evidence** (commit SHA + command output), never when merely specified.
> - **Strict PR isolation**: **ZERO OpenSpec artifacts** (`openspec/`, `.openspec*`, `.gitignore` edits, or `docs/openspec` branch on third-party repos) may ever enter any code branch, commit, or PR.
> - **Zero writes to `upstream` (`warp-tech/warpgate`)** and **Draft PR `#3090` (`bbe91c9b`) strictly untouched**.
> - **Merge order**: `MEA-143 (Lots A & B)` → **`Lot C1`** → **`Lot C2`** → **`Lot E`** → `Lot D (Cranky.toml)` → `QA Gate`. Each Dev lot is calibrated for **1 focused run (< 45 min / < 60 turns)**.

---

## Slice 0 — Out-of-Repo OpenSpec Specification & Hub Sync (`MEA-144`)

- [x] **C0.1** Refresh out-of-repo OpenSpec hub documentation (`README.md`, `ROADMAP.md` integrating `MEA-124` and splitting `MEA-128` Volet A/B, `UPSTREAM_AUTHZEN_TRACKING.md`, `openspec/config.yaml`, and `openspec/specs/rbi-file-transfer-sas/spec.md` covering `TransferCapabilities` `MEA-127` + `creat(2)` / `canceled` download `MEA-139`), author complete `rbi-yaml-config-and-portability` OpenSpec (`proposal.md`, `design.md`, `tasks.md`, `specs/rbi-yaml-config-and-portability/spec.md`), and pass `npx -y @fission-ai/openspec validate --all --strict` with `0` errors (`MEA-144`).

---

## Lot C1 — Server YAML Schema (`RbiServerConfig`), Fail-Fast Validation (`N-02`) & `warpgate-rbi` Zero-Env Refactor

*Target budget: 1 `paperclip-dev` run (< 40 min / < 45 turns). Base: `origin/integration/v032` post-`MEA-143`.*

- [x] **C1.1** (`eb52925b`, `MEA-145`) Extend `RbiServerConfig` in `warpgate-common/src/config/mod.rs` (and re-export new config types in `warpgate-common/src/lib.rs`):
  - Add `RbiSessionProfileConfig` (`standard` default, `high_memory`, `compact`), `RbiBrokerTransportConfig` (`#[serde(tag = "type", rename_all = "snake_case")]` with `LocalUds` and `RemoteQuicMtls`), `RbiConfigError`, and all `RbiServerConfig` fields (`broker_socket_path`, `egress_socket_dir`, `sas_root_dir`, `host_management_ips`, `enable_h264_capture`, `profile`, `max_sessions_per_user`, `max_total_sessions`, `max_buffered_frames`, `max_buffered_frame_bytes`, `broker_transports`, `icap_scanners`) with `JsonSchema` range/default annotations.
  - Implement `RbiServerConfig::validate(&self) -> Result<(), RbiConfigError>` covering non-empty/non-NUL paths, `max_sessions_per_user` (`1..=1024`), `max_total_sessions` (`1..=4096` and `>= max_sessions_per_user`), `max_buffered_frames` (`1..=256`), `max_buffered_frame_bytes` (`65_536..=268_435_456`), non-unspecified `host_management_ips`, `broker_transports` uniqueness/address/SNI rules, and **every `(name, scanner)` in `icap_scanners`** (`N-02`).
- [x] **C1.2** (`eb52925b`, `MEA-145`) Wire fail-fast startup validation and reload-drift warning in `warpgate`:
  - In `warpgate/src/config.rs` (`load_config`): call `rbi.validate().context("Invalid `rbi` configuration")?` fail-fast when `store.rbi` is `Some`; remove the passive warning-only `rbi.icap_scanners` loop from `WarpgateConfig::validate()` (`warpgate-common/src/config/mod.rs:1337-1345`).
  - In `warpgate/src/config.rs` (`watch_config`): add `check_rbi_reload_drift(&guard, &new_config)` emitting `warn!` + `emit_runtime_warning` whenever `old.store.rbi != new.store.rbi`.
  - In `warpgate/src/commands/check.rs` (`warpgate check`): verify readable & valid PEM files (`ca_certificate`, `client_certificate`, `client_key`, resolved against `params.paths_relative_to()`) for every `RemoteQuicMtls` entry in `config.store.rbi`.
- [x] **C1.3** (`eb52925b`, `MEA-145`) Regenerate root `config-schema.json` (`just config-schema`) and verify `git diff --exit-code config-schema.json` after regeneration.
- [x] **C1.4** (`eb52925b`, `MEA-145`) Remove all environment-variable configuration from `warpgate-rbi` and wire `RbiClientManager` 100% from `WarpgateConfigStore.rbi`:
  - Delete `ENV_BROKER_SOCKET_PATH`, `ENV_EGRESS_SOCKET_DIR`, `ENV_MANAGEMENT_IPS`, `ENV_ENABLE_H264_CAPTURE` (`warpgate-rbi/src/manager.rs:81-87`), `ENV_SAS_ROOT_DIR` (`warpgate-rbi/src/file_transfer.rs:40`), their `warpgate-rbi/src/lib.rs` re-exports, `RbiManagerConfig::from_env()`, and `RbiClientManager::from_env()`.
  - Implement `RbiManagerConfig::try_from_server_config(rbi: Option<&RbiServerConfig>, base_dir: &Path) -> Result<Self, RbiError>` (resolving relative paths against `base_dir`, defaulting `sas_root_dir` to `base_dir.join("rbi-sas")` when `None`, and merging `rbi.host_management_ips` additively with `collect_local_host_management_ips()`).
  - Implement `RbiClientManager::try_from_services(services: &Services) -> Result<Self, RbiError>` (failing fast on invalid `broker_transports` PEMs via `try_with_config`) and call it with `.context("Invalid `rbi` configuration")?` in `warpgate-protocol-http/src/lib.rs:410`.
- [x] **C1.5** (`eb52925b`, `MEA-145`) Add unit tests in `warpgate-common`, `warpgate`, and `warpgate-rbi` covering YAML defaults, custom YAML overrides (including relative path resolution, additive `host_management_ips`, `broker_transports`), fail-fast rejection of invalid `rbi.icap_scanners` (`N-02`) and out-of-range limits, `watch_config` `rbi` drift warning, and zero effect of `WARPGATE_RBI_*` env vars; verify `wg-build.sh test-core`, `test-rbi`, `test-http`, and `git grep -n "ENV_.*RBI\|WARPGATE_RBI_\|from_env\|env::var" warpgate-rbi/` (`0` matches).

---

## Lot C2 — Explicit `--egress-dir` CLI on `warpgate-rbi-broker` (`0` Env Var) & Live MVP Migration

*Target budget: 1 `paperclip-dev` run (< 30 min / < 35 turns). Base: `integration/v032` after Lot C1.*

- [x] **C2.1** (`ae86ce10`, `MEA-146`) Replace `WARPGATE_RBI_EGRESS_DIR` with explicit CLI configuration in `warpgate-rbi-broker`:
  - Add `pub egress_dir: PathBuf` to `BrokerConfig` (`warpgate-rbi-broker/src/broker.rs`, defaulting to `PathBuf::from("/run/warpgate-rbi/egress")` / `DEFAULT_EGRESS_SOCKET_DIR`) and initialize `BrokerService::egress_socket_dir` from `config.egress_dir.clone()` (retaining `.with_egress_socket_dir(...)` for existing test helpers).
  - Delete `std::env::var("WARPGATE_RBI_EGRESS_DIR")` at `warpgate-rbi-broker/src/broker.rs:332`.
  - Add `#[arg(long, default_value = "/run/warpgate-rbi/egress")] egress_dir: PathBuf` to `Cli` in `warpgate-rbi-broker/src/main.rs` and wire it into `BrokerConfig`.
  - Remove the unused `"env"` feature from `clap` in `warpgate-rbi-broker/Cargo.toml:20` (keeping `cargo fmt-toml --check` clean).
  - Update `warpgate-rbi-broker/deploy/bench-1080p.sh:117` (and `deploy/README.md` if referenced) to pass `--egress-dir "${RUN_DIR}/egress"` instead of `WARPGATE_RBI_EGRESS_DIR`.
- [x] **C2.2** (`ae86ce10`, `MEA-146`) Verify zero env-var reads across both RBI crates and run broker/RBI tests:
  - Assert `git grep -n "std::env::var\|env::var\|WARPGATE_RBI_" warpgate-rbi/ warpgate-rbi-broker/` returns `0` matches.
  - Run `wg-build.sh test-rbi` (`100% PASS`) and build release binaries (`warpgate`, `warpgate-rbi-broker`) for `integration/v032`.
- [x] **C2.3** (`ae86ce10`, `MEA-146`) Migrate `/srv/data/projects/warpgate-dev-preview/mvp` to 100% YAML + broker CLI and verify E2E:
  - Update `mvp/scripts/init-openfga.py` (`render_warpgate_yaml`) to emit the `rbi:` block (`broker_socket_path: /run/wg-rbi/broker.sock`, `egress_socket_dir: /run/wg-rbi/egress`, `sas_root_dir: /data/rbi-sas`, `enable_h264_capture: true`).
  - Update `mvp/compose.yaml`: add `--egress-dir /run/wg-rbi/egress` to `rbi-broker` command, remove `WARPGATE_RBI_EGRESS_DIR` from `rbi-broker.environment`, and remove `WARPGATE_RBI_BROKER_SOCKET`, `WARPGATE_RBI_EGRESS_DIR`, and `WARPGATE_RBI_H264` from `warpgate.environment`.
  - Re-run `openfga-init`, recreate `rbi-broker` and `warpgate` containers (preserving `db.sqlite3`), verify `docker inspect` confirms zero `WARPGATE_RBI_BROKER_SOCKET` / `WARPGATE_RBI_EGRESS_DIR` / `WARPGATE_RBI_H264` env vars, and run `python3 /srv/data/projects/warpgate-dev-preview/mvp/scripts/smoke-test.py` (`PASS`, `0` cgroup orphans).

---

## Lot E — Multi-OS Portability (Windows & macOS) & Fail-Closed Non-Linux Runtime Stub

*Target budget: 1 `paperclip-dev` run (< 45 min / < 50 turns). Base: `integration/v032` after Lot C2.*

- [x] **E1.1** (`c80b8240`, `MEA-147`) Make `warpgate-rbi-broker` compile cleanly across Linux, macOS, and Windows:
  - Change line 1 of `warpgate-rbi-broker/src/lib.rs` to `#![cfg_attr(target_os = "linux", feature(setgroups))]`.
  - Consolidate all pure cross-platform wire/framing/limit/QUIC types (`BrokerRequest`, `BrokerResponse`, `BrokerCapacity`, `ErrorCode`, `SessionInfo`, `SessionProfile`, `SessionState`, `CgroupLimits`, `GuestSessionConfig`, `GuestHandshakeAck`, `GuestTransferPolicy`, `GuestClipboardMode`, `GuestMediaAuFrame`, `MAX_MEDIA_AU_BYTES`, `GuestFileTransferRequest`, `GuestFileTransferResponse`, `GuestFileTransferErrorCode`, `AsyncByteStream`, `read_frame`, `write_frame`, `read_media_au_frame`, `write_media_au_frame`, `DEFAULT_*_VSOCK_PORT`, `DEFAULT_EGRESS_SOCKET_DIR`, `DEFAULT_GUEST_SAS_DIR`, `GUEST_SAS_*_SUBDIR`, `REMOTE_BROKER_ALPN`, `REMOTE_CONTROL_READ_TIMEOUT`, `RemoteStreamKind`, `STREAM_KIND_*`, `QuicBiStream`) into unconditional `protocol` / `error` / `audit` exports.
  - Gate Linux kernel/microVM runtime modules (`broker`, `cgroup`, `guest`, `peer_cred`, `remote`, `runtime`, `vsock`) with `#[cfg(target_os = "linux")]` in `src/lib.rs`, add `#![cfg(target_os = "linux")]` to `warpgate-rbi-broker/tests/broker_and_guest.rs`, and provide `#[cfg(not(target_os = "linux"))]` fail-closed `ExitCode::FAILURE` `main()` stubs in `src/main.rs` and `src/bin/warpgate-rbi-guest.rs`.
- [x] **E1.2** (`c80b8240`, `MEA-147`) Add `#[cfg(unix)]` / `#[cfg(target_os = "linux")]` guards and the non-Linux fail-closed runtime stub in `warpgate-rbi`:
  - Add `RbiError::UnsupportedPlatform(String)` in `warpgate-rbi/src/error.rs`.
  - Guard `UdsEgressListener`, `UdsEgressHandle`, and Unix socket/fs imports in `warpgate-rbi/src/proxy.rs` with `#[cfg(unix)]` (keeping `DEFAULT_MAX_CONCURRENT_CONNECTIONS` unconditional).
  - Guard `LocalUdsFileTransferConnector` in `warpgate-rbi/src/session.rs` (and its `src/lib.rs` re-export) with `#[cfg(unix)]`.
  - Guard local Linux broker UDS execution (`BrokerPoolWorker::LocalUds` live `BrokerClient` + UDS handshake/media helpers in `remote_broker.rs` and `manager.rs`) with `#[cfg(target_os = "linux")]`, providing on `#[cfg(not(target_os = "linux"))]` a clean fail-closed local-worker stub returning `Err(RbiError::UnsupportedPlatform(...))` on launch while allowing Warpgate to boot normally at startup.
  - Guard Linux/Unix-only integration tests in `warpgate-rbi/tests/*` and `examples/rbi_bench_1080p.rs`, and add a cross-platform unit test verifying fail-closed `RbiError::UnsupportedPlatform` session denial and provisional handle cleanup.
- [x] **E1.3** (`c80b8240`, `MEA-147`) Fix `warpgate-protocol-http` target-scoped dev-dependencies and Linux UDS E2E test guards:
  - In `warpgate-protocol-http/Cargo.toml`, move `nix` under `[target.'cfg(unix)'.dev-dependencies]` and `warpgate-rbi-broker` under `[target.'cfg(target_os = "linux")'.dev-dependencies]` (verified with `cargo fmt-toml --check`).
  - Add `#![cfg(target_os = "linux")]` to `warpgate-protocol-http/tests/{web_rbi_e2e.rs, web_rbi_file_transfer_e2e.rs, same_origin_l10_e2e.rs}` and `#[cfg(target_os = "linux")]` around RBI local-broker UDS test helpers/cases in `tests/delayed_admin_approval_e2e.rs`.
- [x] **E1.4** (`c80b8240`, `MEA-147`) Verify Linux regression suites, cross-OS compilation, `cargo deny`, and schema invariance:
  - Run Linux suites via `wg-build.sh`: `test-core`, `test-rbi`, `test-http`, and `nextest --locked --offline -p warpgate-protocol-http --test web_rbi_e2e --test web_rbi_file_transfer_e2e --test same_origin_l10_e2e --test delayed_admin_approval_e2e` (`100% PASS`).
  - Verify Windows cross-compilation check (with `RUSTFLAGS="--cfg tokio_unstable"` omitting `-fuse-ld=mold`): `cargo check --all-features --target x86_64-pc-windows-gnu` (including `-p warpgate-rbi -p warpgate-rbi-broker -p warpgate-protocol-http`) passes with `0` errors.
  - Run `cargo deny check` (verifying all 4 targets in `deny.toml`, including `x86_64-apple-darwin` and `aarch64-apple-darwin`) and `cargo fmt-toml --check` (`0` errors).
  - Verify `git diff --exit-code config-schema.json gitops-schema.json warpgate-web/src/gateway/lib/openapi-schema.json warpgate-web/src/admin/lib/openapi-schema.json` (`0` diff) and zero OpenSpec artifacts in the code worktree.
