# Warpgate Remote Browser Isolation (RBI) — Operations & Security Guide

## 1. Privilege-Separated Deployment Architecture

`warpgate-rbi` runs inside the unprivileged `warpgate` process and never holds host containerd/cgroup privileges.
Runtime lifecycle is delegated to a separate daemon, `warpgate-rbi-broker`, over a permissioned Unix domain socket (`--socket`, default mode `0660`) inside a `0750` group-shared directory (`Group=warpgate-rbi`, with the `warpgate` service user in `warpgate-rbi`):

- **Peer authentication (`SO_PEERCRED`)**: `warpgate-rbi-broker` verifies the kernel-enforced `uid` (and optional `gid`) of every connecting peer before reading any request frame (`peer_cred.rs`). Configure `--allowed-uid <warpgate_uid>` (and `--allowed-gid` if applicable).
- **Declarative UDS API**: `SpawnSession`, `DestroySession`, `ListSessions` (`#[serde(deny_unknown_fields)]`). `warpgate` cannot pass OCI specs, image references, bind mounts, or arbitrary environment variables.
- **Per-session cgroup v2 & orphan reaping**: Each session runs in `rbi-session-<uuid>` with `cpu.max`, `memory.max`, `pids.max`, and atomic teardown via `cgroup.kill = 1` (+ `cgroup.procs` `SIGKILL` fallback). The broker runs startup, periodic (`--reconcile-interval-secs`), and reconnect orphan reconciliation, emitting `rbi_orphan_reaped` audit events.

### Systemd Unit Sketch (`warpgate-rbi-broker.service`)

```ini
[Unit]
Description=Warpgate RBI Runtime Broker
After=containerd.service
Requires=containerd.service

[Service]
Group=warpgate-rbi
ExecStart=/usr/local/bin/warpgate-rbi-broker \
  --socket /run/warpgate-rbi/broker.sock \
  --socket-mode 0660 \
  --allowed-uid <WARPGATE_UID> \
  --cgroup-parent /sys/fs/cgroup/warpgate-rbi.slice \
  --kata-config /etc/warpgate-rbi/kata-configuration.toml \
  --seccomp-profile /etc/warpgate-rbi/seccomp-container.json \
  --image-ref <REGISTRY>/warpgate-rbi-guest@sha256:<DIGEST>
RuntimeDirectory=warpgate-rbi
RuntimeDirectoryMode=0750
Delegate=yes
Restart=always

[Install]
WantedBy=multi-user.target
```

## 2. Hardening Controls

- **Zero guest NIC (`kata-configuration.toml`)**: `internetworking_model = "none"`, `disable_vhost_net = true`, `shared_fs = "none"`, `use_vsock = true`, `sandbox_cgroup_only = true`, `default_vcpus = 2`, `rootless = true` (or dedicated VMM confinement).
- **Cloud Hypervisor density & hardening (`kata-clh-configuration.toml`)**:
  - `shared_fs = "none"` and `virtio_fs_daemon = ""` (with `disable_block_device_use = false`, `vm_rootfs_driver = "virtio-blk-pci"`, and containerd `devmapper` snapshotter): eliminates the per-VM `virtiofsd` host process, reducing per-session host RSS/PID overhead and removing a host filesystem-sharing attack surface.
  - `rootless = true`, `internetworking_model = "none"`, `use_vsock = true`, `sandbox_cgroup_only = true`, `enable_debug = false`: runs Cloud Hypervisor unprivileged with `/dev/kvm`, `/dev/vhost-vsock`, and systemd `Delegate=yes` (zero guest NICs, no `CAP_NET_ADMIN` or TAP devices).
  - `enable_template` is **QEMU-only** (`[hypervisor.qemu.factory]`) and is intentionally omitted from `kata-clh-configuration.toml`; Cloud Hypervisor does not support Kata's QEMU VM factory templating and instead relies on fast native microVM boot, `devmapper` block snapshots, and broker warm pooling.
  - **`[INFO-2]` Rootless vsock datapath**: When `rootless = true` is enabled, `use_vsock = true` (kernel `vhost-vsock` via `/dev/vhost-vsock`) is the supported host-guest datapath. Kata `hybrid-vsock` (`use_vsock = false` / `ch-vm.sock`) restricts `SO_PEERCRED` on the broker's egress bridge to UID 0 and `broker_uid`, so an unprivileged rootless VMM UID cannot use the hybrid-vsock UDS path.
- **Two-tier seccomp (container + Chromium child active)**:
  - `seccomp-container.json`: Enforced at container launch (`ctr run --seccomp --seccomp-profile`). Allows `AF_VSOCK` (40) for the PID 1 guest supervisor (`warpgate-rbi-guest`) while denying `io_uring_setup`/`enter`/`register`, `ptrace`, `process_vm_readv`, and `process_vm_writev`.
  - `seccomp-chromium.json` / `build_chromium_seccomp_bpf`: `warpgate-rbi-guest` installs `PR_SET_NO_NEW_PRIVS` + `SECCOMP_MODE_FILTER` in `pre_exec` on the Chromium child process after dropping to UID/GID `1000`, denying `socket(AF_VSOCK == 40)`, `io_uring_*`, `ptrace`, `process_vm_readv`, and `process_vm_writev` (`Containerfile` also bundles `seccomp-chromium.json`).
- **Immutable rootfs (`Containerfile`)**: `--read-only` rootfs with `tmpfs` only on `/etc/chromium/policies/managed` (`noexec`, `mode=0755`), `/run/warpgate-rbi-guest` (`mode=0700`), and `/tmp` (`mode=1777`, `256 MiB`). `/etc/ssl/certs` is never overlaid so system roots remain intact; custom CAs are injected via Chromium `CACertificates` enterprise policy.
- **Guest privilege drop (`warpgate-rbi-guest`)**: Drops to UID/GID `1000`, clears supplementary groups (`cmd.groups(&[])`), sets dedicated `HOME`, enforces `EncryptedClientHelloEnabled: false` and `DnsOverHttpsMode: "off"` in `/etc/chromium/policies/managed/rbi.json` (suppressing both real ECH and Chromium 135+/156 ECH GREASE `0xfe0d`), launches Chromium with `--remote-debugging-pipe` (bridged over the control stream, zero loopback CDP listeners), `--proxy-server=http://127.0.0.1:3128`, `--disable-features=EncryptedClientHello`, and never passes `--ignore-certificate-errors`.
- **Host Rust egress proxy (`warpgate-rbi`)**: Enforces `allowed_origins`, `Connection: close` on plain HTTP, host-side DNS resolution with `IpAddr::to_canonical()` + `UNCONDITIONALLY_FORBIDDEN_NETS` (including `127.0.0.0/8`, `::1`, `169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254/128`, `100.100.100.200/32`, `64:ff9b::/96`, multicast, `host_management_ips`) vs `allow_private_egress` for RFC1918/ULA/CGNAT, pinned `SocketAddr` connect, and `ClientHello` `SNI == host` verification on `CONNECT` with strict fail-closed rejection of TLS ECH (`0xfe0d`).
- **Active revocation**: Role revocation, admin termination, timeout expiry (`max_duration`/`idle_timeout`), and live target-policy edits (Admin API + GitOps sync) cancel the session immediately and bypass the 60s `DISCONNECT_GRACE` timer in `warpgate-web-clients-common`.

## 3. Binary Provenance, Supply-Chain CI/CD & Patching

- **Base-image reconciliation & immutable `@sha256:` pinning (`deploy/Containerfile`)**:
  - Both stages are reconciled on **Debian 13 (`trixie`)** (replacing legacy `bookworm-slim` to align glibc 2.41 ABI, Chromium 156, and WRBI v2 `xvfb` + `ffmpeg`/libx264 packages with the verified Kata 4.4.0 runtime).
  - Builder stage: `rust:trixie@sha256:197e079cca950a0a98a9f397bc58ba4a2f5880904437a92cd43c02bf42245401` (multi-arch OCI index).
  - Runtime stage: `debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` (multi-arch OCI index), with `apt-get upgrade -y --no-install-recommends` applied during build to pick up Debian `trixie-security` fixes.
  - `deploy_seccomp_and_kata_config_enforce_required_hardening` asserts in CI that every `FROM` line in `Containerfile` uses a valid 64-hex `@sha256:` digest, never references `bookworm`, declares no `VOLUME`, and installs `chromium`, `ffmpeg`, `xvfb`, `ca-certificates`, and `libnss3`.
- **Automated build, SBOM & CVE scan**:
  - **GitHub Actions** (`.github/workflows/rbi-guest.yml`): runs on PRs, pushes to RBI/main/integration branches, weekly schedule (Monday 04:15 UTC), and `workflow_dispatch`. Publishes to `ghcr.io/${{ github.repository_owner }}/warpgate-rbi-guest` (fork-safe), smoke-tests under `--read-only`, generates CycloneDX SBOM (`anchore/sbom-action`), scans CVEs with pinned `aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36` (JSON/table/SARIF + fixable-CRITICAL gate), and signs/attests with keyless Cosign + SLSA build provenance + SBOM attestation on non-PR builds.
  - **Local reproducible script** (`deploy/supply-chain.sh`): runs the exact same pipeline locally (`--tag`, `--out-dir`, `--fail-on-fixable-critical`), using pinned `anchore/syft@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03` and `aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36`.
  - **Baseline scan (2026-12-18, `warpgate-rbi-guest:trixie-3a3`, containerd manifest `sha256:eaf13f75f17305eb98fd56d995a7859c1cdb029cfd37d9154fc82c848a8407de`, Docker image ID `sha256:c25f51cf9cec6d3c54b70c07ea04159a9727472a0eb055aa60c4a81b71297305`, 994.2 MiB)**:
    - Packages: Debian GNU/Linux 13.8 (`trixie`), `Chromium 156.0.8078.149`, `ffmpeg 7.1.6-0+deb13u1`, `Xvfb`, `seccomp-chromium.json` (`0644`), user `chromium` (`1000:1000`).
    - SBOM: CycloneDX 1.7 (6,046 components) + SPDX JSON.
    - Trivy CVE scan: **0 fixable CVEs across all severities** (0 fixable CRITICAL, 0 fixable HIGH, 0 fixable MEDIUM, 0 fixable LOW). Residual unfixed upstream Debian 13 CVEs: 5 CRITICAL (`CVE-2026-153128` on `chromium`/`chromium-common`, `CVE-2026-115490` & `CVE-2026-116375` on `libmbedcrypto16`, `CVE-2026-6653` on `libxml2`), 125 HIGH, 520 MEDIUM, 263 LOW, 273 UNKNOWN — tracked via weekly scheduled rebuilds.
- Pin the guest image strictly by immutable `@sha256:<digest>` (`warpgate-rbi-broker` warns on unpinned/placeholder refs and fails closed if `--seccomp-profile` is missing unless `--allow-missing-seccomp` is passed).
- Record and track SBOM/checksums and security patch cadence for:
  1. Host Linux kernel & `containerd`
  2. Kata Containers runtime (`containerd-shim-kata-v2`), guest kernel, initrd/rootfs, and hypervisor (`qemu-system-x86_64` or `cloud-hypervisor`)
  3. Guest Chromium build inside `warpgate-rbi-guest` image
- If QEMU-only Kata `[hypervisor.qemu.factory] enable_template` is enabled after benchmarking (not applicable to Cloud Hypervisor / `kata-clh-configuration.toml`), the template snapshot MUST be taken strictly before any per-session vsock handshake (zero session config, CA, or profile state) and MUST re-seed `virtio-rng` entropy post-clone.

## 4. Residual Risks & Non-DLP Boundaries

`remote-browser-access` is an isolation and policy-enforcement boundary, **not** a comprehensive Data Loss Prevention (DLP) solution:

1. **Visual exfiltration**: Anything rendered to the remote viewport can be photographed, screen-recorded, or OCR'd on the user's workstation.
2. **Allowlisted-origin exfiltration**: If an allowlisted origin (e.g., an app or IdP) permits user-supplied uploads, form posts, or text storage, data visible in that session can be sent to that allowlisted origin.
3. **Transfer-control edge cases**: Clipboard, download, file-chooser, printing, DevTools, File System Access API, and blocked URL schemes (`file://`, `chrome://`, `mailto:`) are disabled by default via Chromium managed policies and CDP hooks, but drag-and-drop or browser-internal edge cases may exist across Chromium versions.
4. **Encrypted `CONNECT` tunnel boundary**: Without TLS MITM, the host egress proxy validates `CONNECT host:port` and TLS `ClientHello` `SNI == host`. Once a tunnel is established to an allowlisted host, HTTP/2 `:authority` coalescing / domain-fronting inside the encrypted tunnel cannot be inspected without TLS termination.
5. **`tls.verify = false` trade-off**: When explicitly enabled on a target, TLS termination with an ephemeral per-session CA is scoped strictly to `target_origin`; IdP and asset origins remain end-to-end pass-through tunnels.
6. **Chromium-level `AF_VSOCK` seccomp**: Enforced in `warpgate-rbi-guest` via `PR_SET_NO_NEW_PRIVS` + `SECCOMP_MODE_FILTER` in `pre_exec` on the Chromium child process (`build_chromium_seccomp_bpf`), denying `socket(AF_VSOCK == 40)`, `io_uring_*`, `ptrace`, `process_vm_readv`, and `process_vm_writev`.

## 5. Performance Baseline (`--release`, 1080p, 2 vCPU, Kata 4.4.0)

Captured on **2026-12-18** using the reproducible harness `warpgate-rbi/examples/rbi_bench_1080p.rs` and `deploy/bench-1080p.sh` driving the full `--release` production datapath (`warpgate-rbi` `RbiClientManager` + `EgressProxy` + `warpgate-rbi-broker` + hardened Kata 4.4.0 microVM + pinned `warpgate-rbi-guest@sha256:eaf13f75…`).

### Test Environment & Provenance

- **Host**: `Intel(R) Xeon(R) CPU E5-2640 v3 @ 2.60GHz` (8 cores, KVM), 15 GiB RAM, Debian GNU/Linux 13 (`trixie`), Linux `6.12.101+deb13-amd64`
- **Containerd & Kata**: `containerd 1.7.24~ds1-6+deb13u1`, Kata Containers `runtime-rs` `4.4.0` (`3fa2b14eec026be731b345ca955eed4cdc74db26`), `QEMU 11.1.3 (kata-static)`
  - `containerd-shim-kata-v2`: `sha256:6ef23ba7894a272106454e76efffad7eabfce32f85f918ef58c98351b136547c`
  - `qemu-system-x86_64`: `sha256:6e13ce1d046211bb2d9208e09503fc7280014be8924223f2ffd56d2a9607454d`
  - `vmlinux.container`: `sha256:011100a36d401b7eff9c4ab132bd570c9a4f9bd7a70550d32b0aaa6cb1455027`
  - `kata-containers.img`: `sha256:fc35c58f5cb1be3a4ea96a7695306fffd81ab7878a8efdb4bbea204963af9726`
- **Session Profile & Hardening**: `SessionProfile::Standard` (`default_vcpus = 2`, `default_memory = 1536 MiB`, cgroup v2 `cpu.max = 200000 100000`, `memory.max = 1536 MiB`, `--read-only`, `internetworking_model = "none"`, `disable_vhost_net = true`, `use_vsock = true`, `seccomp-container.json` + Chromium seccomp-BPF)
- **Guest Image**: `docker.io/library/warpgate-rbi-guest@sha256:eaf13f75f17305eb98fd56d995a7859c1cdb029cfd37d9154fc82c848a8407de` (Chromium `156.0.8078.149`, FFmpeg `7.1.6-0+deb13u1`, Xvfb)
- **Rust Build**: `nightly-2026-11-09`, `--release --locked --offline` (`warpgate-rbi-broker` `sha256:0586718ce8d298941227020a7f1b43cdda14bd682804fdf104f7a06778e3bc70`, `rbi_bench_1080p` `sha256:6b7198fd53f3078e2023308ef73c1d54036c85228ad601b482ec8e970b000a9f`)
- **Workload**: `deploy/bench-fixture-1080p.html` (`1920x1080` animated scrolling dashboard, 50 ms DOM/scroll tick, served over real `EgressProxy`), 3 cold-start trials per mode, 3 s warmup + 10 s steady-state measurement window.

### Results Summary (Median [min–max] across 3 Cold-Start Trials)

| Metric | WRBI v2 (`Xvfb + libx264` H.264) | WRBI v1 (`CDP Page.startScreencast` JPEG) |
| :--- | ---: | ---: |
| **Cold start `spawn_ms`** | 5,638 ms [4,917–5,742] | 5,426 ms [5,042–5,517] |
| **Handshake `handshake_ms`** (`vsock:3127`) | 54 ms [53–54] | 55 ms [53–106] |
| **CDP `target_attach_ms`** | *(parallel with H.264 stream)* | 3,259 ms [3,250–3,379] |
| **TTFF `first_frame_ms`** | **7,684 ms** [7,467–8,698] | 9,855 ms [9,667–10,301] |
| **Teardown `teardown_ms`** (0 orphans) | 411 ms [409–463] | 357 ms [307–409] |
| **Sustained FPS (1920x1080)** | **23.97 fps** [23.95–23.98] | 19.88 fps [19.80–19.99] |
| **Wire bitrate (kbps)** | **2,256.0 kbps** [2,156.9–2,490.4] | 38,351.2 kbps [38,207.4–38,539.2] |
| **Avg frame / AU size (KiB)** | **11.50 KiB** [10.98–12.68] | 235.49 KiB [235.37–235.50] |
| **Inter-frame pacing p50 / p95 / p99 (ms)** | **40.75 / 53.60 / 80.60 ms** | 49.62 / 64.43 / 81.81 ms |
| **Outbox drops** | 0 | 0 |
| **Kata VM cgroup CPU% (of 1 CPU; cap 200%)** | **142.2%** [139.2–153.2%] | 152.8% [149.7–154.9%] |
| **Kata VM cgroup `memory.peak` (cap 1,536 MiB)** | **863.3 MiB** [843.2–868.0] | 739.2 MiB [737.9–753.6] |
| **Host `warpgate-rbi` RSS (`VmHWM`)** | 23.1 MiB [22.8–23.3] | 25.3 MiB [24.1–25.3] |

### Key Findings

- **WRBI v2 vs WRBI v1 at 1080p on 2 vCPUs**: WRBI v2 achieves **23.97 fps** (+20.6%) at **2.26 Mbps** (**17.0× lower bandwidth** than WRBI v1's 38.35 Mbps), **2.17 s faster cold-start TTFF** (7.68 s vs 9.86 s), **10.6 pts lower microVM CPU** (142.2% vs 152.8% of the 200% 2-vCPU cap), and **0 outbox drops**, while staying comfortably within the 1,536 MiB cgroup memory limit (863.3 MiB peak, 56% utilization).
- **Seccomp fix verified**: Adding `link` and `linkat` to `deploy/seccomp-container.json` resolved `Xvfb`'s `/tmp/.X99-lock` hardlink failure under `--read-only`, enabling real H.264 capture inside hardened Kata microVMs without fallback.
- **Zero-orphan teardown**: All 6 sequential Kata microVM trials tore down in 307–463 ms with 0 leftover containers and 0 leftover cgroups.
