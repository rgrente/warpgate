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

## 3. Binary Provenance & Patching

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
