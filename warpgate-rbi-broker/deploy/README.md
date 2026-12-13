# Warpgate RBI — Kata Containers & Hardening Deployment Guide

This directory contains the broker-owned Kata Containers configuration, Chromium seccomp profile,
and immutable guest OCI `Containerfile` for Warpgate Remote Browser Isolation (RBI).

## 1. Kata / QEMU / Guest Kernel Provenance Checklist

Before promoting a host image or Kata release to production, verify and pin EVERY artifact below
by cryptographic digest (never float mutable tags or unverified upstream binaries):

- [ ] **Kata Containers runtime & shim (`containerd-shim-kata-v2`)**
  - Pin exact release version (e.g., Kata Containers 3.x) and verify the signed release tarball /
    cosign signature against the Kata Containers release key.
  - Record SHA-256 of `/opt/kata/bin/containerd-shim-kata-v2` and verify `kata-configuration.toml`
    is owned by `root:root` mode `0644` outside any Warpgate-writable path.
- [ ] **Hypervisor (`qemu-system-x86_64` / `qemu-system-aarch64`)**
  - Pin exact QEMU build shipped with Kata or distro security-supported package; verify package
    GPG signature and binary SHA-256.
  - Verify KVM host permissions (`/dev/kvm` accessible to the rootless hypervisor UID only) and
    confirm `rootless = true` launches QEMU without host `CAP_SYS_ADMIN` or `CAP_NET_ADMIN`.
- [ ] **Guest Kernel (`vmlinux.container`) & Initrd (`kata-containers-initrd.img`)**
  - Pin exact kernel version & SHA-256; verify build provenance (reproducible build or signed
    Kata artifact).
  - Verify guest kernel config (`zcat /proc/config.gz` or build `.config`):
    - `CONFIG_VIRTIO_VSOCKETS=y` (sole host-guest transport)
    - `CONFIG_HW_RANDOM_VIRTIO=y` (required for `virtio-rng` guest entropy & template re-seeding)
    - `CONFIG_SECCOMP=y` and `CONFIG_SECCOMP_FILTER=y`
    - `CONFIG_CGROUPS=y`
    - No host network pass-through drivers needed (`internetworking_model = "none"`,
      `disable_vhost_net = true`).
- [ ] **Guest OCI Image (`warpgate-rbi-guest`)**
  - Pin by immutable `@sha256:...` digest in `warpgate-rbi-broker --image-ref`.
  - Verify Chromium security patch level, SBOM, and image signature (cosign/Sigstore).
  - Verify container runs with `--read-only`, zero host bind mounts, and tmpfs mounts strictly for
    `/etc/chromium/policies/managed` (`noexec`), `/run/warpgate-rbi-guest`, and `/tmp` (256 MiB).
  - Verify `/etc/ssl/certs` is NOT overlaid with tmpfs so system root CAs on the read-only rootfs
    remain intact while optional session custom CAs are injected via Chromium's `CACertificates`
    managed policy.
- [ ] **Seccomp Scope (Container PID 1 vs. Chromium Child Process)**
  - `deploy/seccomp-chromium.json` is the **Chromium-level** seccomp profile (to be applied to the
    Chromium child process after UID 1000 privilege drop in Tranche 3.4 or via a Chromium wrapper).
    It explicitly denies `socket(AF_VSOCK)` (address family 40), `io_uring_*`, `ptrace`, and
    `process_vm_*`.
  - The container-level PID 1 supervisor (`warpgate-rbi-guest`) communicates with the host over
    Kata's hybrid vsock channel and MUST retain `AF_VSOCK` access. Accordingly, any container-level
    seccomp profile passed to `ctr run --seccomp-profile` MUST allow `AF_VSOCK`, while Chromium
    remains denied `AF_VSOCK`.
- [ ] **Kata Hybrid-Vsock UDS Path Resolution**
  - With `use_vsock = true` in `kata-configuration.toml`, Kata/QEMU creates the per-sandbox host
    hybrid-vsock socket at `/run/vc/vm/<container_id>/kata.hvsock`.
  - `CtrKataRuntime` labels each container with `warpgate.rbi.session_id` and
    `warpgate.rbi.vsock_uds_path` and resolves/links the Kata socket into the broker's
    `--vsock-dir` staging path (`rbi-<session_id>.vsock`) so Warpgate connects via a single
    broker-owned path.
- [ ] **Broker & Host cgroup v2 Isolation**
  - Verify `warpgate-rbi-broker` runs under a dedicated service account distinct from `warpgate`.
  - Verify `--allowed-uid` (and optionally `--allowed-gid`) restricts the broker UDS (`0660`)
    strictly to the `warpgate` daemon UID via kernel `SO_PEERCRED`.
  - Verify host kernel supports cgroup v2 `cgroup.kill` (Linux >= 5.14) under `--cgroup-parent`.

## 2. Cold-Start Profiling Protocol

Measure end-to-end session startup latency across at least 30 cold iterations on target hardware
(with host page cache warmed for kernel/initrd/OCI image, as in steady-state production) and
record p50, p95, and p99 for each phase:

1. **Broker cgroup + `ctr run` dispatch** (`t0` -> `t1`): time for `warpgate-rbi-broker` to create
   `rbi-session-{uuid}` cgroup and return from `ctr run --detach`.
2. **Kata microVM boot & guest agent ready** (`t1` -> `t2`): QEMU start -> guest kernel boot ->
   `warpgate-rbi-guest` listening on the vsock control channel.
3. **Single-shot control handshake** (`t2` -> `t3`): host sends `GuestSessionConfig`, guest writes
   `/etc/chromium/policies/managed/rbi.json` + optional custom CA PEM and returns `GuestHandshakeAck`.
4. **Chromium cold launch to first painted frame** (`t3` -> `t4`): UID 1000 drop -> Chromium
   startup -> `--remote-debugging-pipe` ready -> first frame over loopback `127.0.0.1:3128` ->
   host egress proxy.
5. **Teardown latency** (`t5` -> `t6`): `DestroySession` -> `ctr` kill/rm + `cgroup.kill = 1` +
   cgroup directory removal, verifying zero leftover QEMU processes or cgroups.

Record host CPU model, KVM nesting status, `default_vcpus`, `default_memory`, and concurrent
session density (1, 10, 25, 50 sessions) alongside RSS memory per microVM.

## 3. `enable_template` Evaluation Protocol

`kata-configuration.toml` ships with `enable_template = false` by default. Only enable Kata VM
templating (`enable_template = true`) after passing BOTH mandatory security invariants below:

### Invariant A — Pre-Handshake Snapshot Only (Zero Cross-Session Leakage)

- The Kata VM template snapshot MUST be captured strictly **before** the single-shot
  control-plane handshake executes.
- Specifically, at snapshot time:
  - `warpgate-rbi-guest` has NOT received any `session_id`, `target_url`, `transfer_policy`, or
    `custom_ca_pem`.
  - `/etc/chromium/policies/managed/rbi.json` does NOT exist yet.
  - No custom CA PEM is installed in the guest trust store.
  - Chromium has NOT been launched (zero profile state, cookies, DNS cache, TLS session tickets,
    or GPU/font caches from any user).
- **Verification**: Inspect template VM memory/rootfs state before cloning and assert that two
  sequential sessions cloned from the same template with distinct `target_url`, `transfer_policy`,
  and `custom_ca_pem` never observe each other's policy files, CA certs, or Chromium profile data.

### Invariant B — `virtio-rng` Entropy Re-Seeding After Clone

- Cloning a VM from a memory snapshot duplicates guest kernel CRNG state at snapshot time.
  Without immediate post-clone entropy injection, two sessions cloned from the same template could
  derive identical TLS client randoms, ephemeral keypairs, or browser CSPRNG outputs.
- **Required mechanism**:
  - `kata-configuration.toml` keeps `entropy_source = "/dev/urandom"` so QEMU exposes a
    `virtio-rng` device backed by the host kernel CSPRNG.
  - Guest kernel includes `CONFIG_HW_RANDOM_VIRTIO=y` and re-seeds the kernel CRNG via
    `virtio-rng` / `RNDRESEEDCRNG` immediately upon VM resume (and before `warpgate-rbi-guest`
    launches Chromium).
- **Verification**:
  1. Clone N >= 10 microVMs in parallel from the same template snapshot.
  2. Immediately after resume (before handshake), read 32 bytes from `getrandom(2)` inside each
     cloned VM.
  3. Assert all N outputs are pairwise distinct (0 collisions) and confirm `virtio_rng` is active
     in `/sys/devices/virtual/misc/hw_random/rng_current` inside the guest.
  4. Only if BOTH Invariant A and Invariant B pass on the pinned kernel/QEMU release may
     `enable_template = true` be enabled in production.
