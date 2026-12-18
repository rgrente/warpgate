# Design

## Status and baseline

- **Phase 1–2 (Discovery & Disposable Kata PoC): COMPLETED — GO verdict** (challenged by `gemini-4-neon`, Rounds 1 & 2).
- **Phase 3 (Product design and implementation): DESIGN CONSOLIDATED — READY FOR TRANCHE 1** (challenged by `gemini-4-neon`, Rounds 1 & 2, GO with 5 architectural invariants folded below).
- Source baseline: upstream `main` commit `325e395d23d4e90a1a8a5c5afe6f7d1cffc819c1`.
- Local planning workspace (`/srv/data/projects/warpgate-rbi-poc`) remains separate from the upstream Warpgate repository until incremental implementation begins in an isolated worktree.

## Goals

Compatibility with representative multi-origin web applications and meaningful isolation are equally necessary. Keep existing HTTP reverse proxy (`TargetOptions::Http`) and desktop (`TargetOptions::Vnc` / `TargetOptions::Rdp`) behavior completely unchanged. Keep the standalone `remote-browser-access` capability (`feat/remote-browser-access`) decoupled from AuthZEN and keep RBI's browser sandbox and egress/origin allowlist (`allowed_origins`, `allow_private_egress`) as a distinct defense layer from target admission; in the integrated stack (`integration/stack`), `RemoteBrowser` target listing and session admission are coupled with AuthZEN as specified in `stack-kubernetes-integration`.

## PoC Evidence & P0/P1 Drivers for Section 3

The Kata E2E PoC (`spikes/kata-e2e/`) established feasibility and surfaced the following P0/P1 requirements for production design:
- **Cold start & media**: `first_useful_idp_frame = 13782 ms`, `click_to_visible_frame_decoded = 2092 ms` under load (`55 ms` low-load), steady-state MJPEG scroll `9.13 fps` / `4217.6 kbps` at `800x600` q=70 on `1 vCPU` / `1024 MiB`.
- **Host cgroup & cleanup**: `memory_peak = 734.8 MB` in `1.5 GiB` host cgroup; host `SIGKILL` of all 4 VM cgroup PIDs left zero orphans when cleaned up explicitly, requiring atomic `cgroup.kill = 1` + orphan reconciliation in production.
- **Hardening gaps in PoC**: PoC ran with `rootless = false`, `disable_vhost_net = false`, `internetworking_model = "tcfilter"`, Python egress proxy (`gw_servers.py`), and host bind mounts. Section 3 closes every one of these gaps.

## Section 3 Architecture

### 1. Target Model & Opt-in Integration
- Add `Protocol::RemoteBrowser` and `TargetOptions::RemoteBrowser(TargetRemoteBrowserOptions)` (with `SpecificTarget` / `TargetKind::RemoteBrowser`), leaving `TargetOptions::Http`, `Vnc`, and `Rdp` untouched.
- `TargetRemoteBrowserOptions` fields:
  - `url`: initial target URL (must implement `redact_credentials()` in `TargetOptions::redact()` matching `TargetHTTPOptions::redact_credentials` so userinfo never leaks into session snapshots or GitOps diffs).
  - `allowed_origins`: explicit allowlist of permitted origins (`scheme://host[:port]`) covering the target app, IdP, and required asset origins.
  - `allow_private_egress`: boolean (default `false`), explicitly gating whether private/RFC1918/ULA/CGNAT ranges are reachable for internal web apps.
  - `tls`: `Tls` (`verify`, custom CA PEM, or SPKI pin).
  - `transfer_policy`: `clipboard` (default `disabled`), `upload` (default `false`), `download` (default `false`), `print` (default `false`).
  - `session_limits`: `max_duration`, `idle_timeout`, `viewport_max`.
- Dedicated crate `warpgate-rbi` + HTTP/WS API endpoints (`/warpgate/api/web-rbi/sessions`, `/warpgate/api/web-rbi/sessions/:session_id`, WS stream), reusing `warpgate-web-clients-common` admission and ownership checks without modifying `warpgate-web-desktop`.

### 2. Privilege-Separated Runtime Broker (`warpgate-rbi-broker`)
- **Unprivileged Warpgate**: `warpgate-rbi` inside the `warpgate` process remains unprivileged. It owns user authentication, target authorization, `ClientManager`, WS frame/input streaming, audit logging, and the **Rust egress proxy**.
- **Minimal local broker**: A separate `warpgate-rbi-broker` daemon (or systemd-managed unit) owns `containerd`/Kata lifecycle, host cgroup v2 quotas (`cpu.max`, `memory.max`, `pids.max`), atomic `cgroup.kill = 1`, and startup/periodic orphan reaping.
- **Declarative UDS API**: Warpgate communicates with the broker over a permissioned Unix domain socket with `SO_PEERCRED` verification. The API is strictly declarative: `SpawnSession(session_id, profile)` returning `vsock_uds_path`, `DestroySession(session_id)`, and `ListSessions` (for lease/orphan reconciliation on Warpgate reconnect). Warpgate never passes raw OCI specs, image refs, mounts, or arbitrary env vars to the broker.

### 3. Vsock-Only Egress & Host Rust Egress Proxy
- **Zero guest NIC**: Kata microVMs boot with `internetworking_model = "none"`, `disable_vhost_net = true`, zero `virtio-net` devices, zero `netns`/`veth`, and zero guest `iptables`. This physically eliminates UDP, QUIC, WebRTC/STUN, mDNS, raw IPv4/IPv6, DoH, `vhost-net` ring-0 surface, and `CAP_NET_ADMIN` / `netns` orphan cleanup.
- **Guest-to-host egress path**: Inside the guest, the UID 0 supervisor listens exclusively on `127.0.0.1:3128` and forwards HTTP/CONNECT streams over a dedicated `virtio-vsock` port to the per-VM host `vsock_uds_path`, which Warpgate's embedded Rust egress proxy serves. Chromium (UID 1000) launches with `--proxy-server=http://127.0.0.1:3128`.
- **Guest control-plane isolation**: Chromium launches with `--remote-debugging-pipe` (inherited FDs, zero loopback CDP listeners; `127.0.0.1` has only `:3128`). Chromium's seccomp profile explicitly denies `socket(AF_VSOCK, ...)` and `io_uring_setup` (preventing `IORING_OP_SOCKET` bypass), in addition to `ptrace`, `process_vm_readv`, and `process_vm_writev`. Arbitrary `Runtime.evaluate` is never exposed over the Warpgate WS protocol.
- **Host Rust egress proxy enforcement**:
  - Resolves DNS on the host, canonicalizes all returned A/AAAA addresses (`IpAddr::to_canonical()`), and fails closed if any resolved IP hits unconditionally forbidden ranges (`127.0.0.0/8`, `::1`, `169.254.0.0/16`, `fe80::/10`, `0.0.0.0/8`, `::`, `64:ff9b::/96`, multicast, host management IPs) or private ranges (`RFC1918`, `fc00::/7`, `100.64.0.0/10`) unless `allow_private_egress` is explicitly enabled on the target. Connects directly to the pinned validated `SocketAddr` (anti-DNS-rebinding).
  - Enforces `allowed_origins` on plain HTTP (with `Connection: close` or per-request re-validation) and `host:port` + TLS ClientHello `SNI == CONNECT host` on HTTPS CONNECT tunnels (peeking ClientHello before forwarding upstream and rejecting non-TLS or missing SNI; TLS ECH is disabled in Chromium flags/policy). Residual domain-fronting inside encrypted HTTP/2 `:authority` tunnels is documented honestly as a non-MITM CONNECT boundary.

### 4. Immutable Image, Custom CA & TLS Scoping
- **Zero host bind mounts**: Kata runs a signed immutable read-only OCI rootfs with `rootless = true` QEMU (or strict seccomp/AppArmor VMM confinement) and documented Kata/QEMU/kernel provenance.
- **Single-shot vsock handshake**: Before launching UID 1000 Chromium, the UID 0 guest supervisor receives per-session config (`target_url`, `transfer_policy`, optional custom CA PEM) over the control-plane vsock and writes `/etc/chromium/policies/managed/rbi.json` and trust store entries onto a UID-0-only writable tmpfs (`0755` dir, `0644` files).
- **Scoped `tls.verify`**: Global `--ignore-certificate-errors` is forbidden. Targets requiring private/untrusted certs use a custom CA PEM or SPKI pin (`--ignore-certificate-errors-spki-list`). If `tls.verify = false` is explicitly required for rotating self-signed internal certs, the host egress proxy selectively terminates TLS only for that target origin using an ephemeral per-session CA pushed in the vsock handshake, while pass-through tunneling IdP and asset origins.

### 5. Media Transport, Startup Profiling & Warm Pool Gate
- **WebRTC deferred**: Direct WebRTC inside the guest violates the zero-UDP/proxy-only invariant, and host-side C/C++ video encoding on untrusted guest pixel buffers expands host attack surface. Instead, Section 3 uses **adaptive WebSocket streaming** over the single authenticated Warpgate WS (frame-paced JPEG/WebP or WebCodecs elementary H.264) on `2+ vCPUs` with a **bounded drop-oldest outbound frame queue** so slow clients cannot OOM Warpgate or starve input/control messages.
- **Profile before pooling**: Before building a custom warm-VM pool, profile the `13.8s` cold-start breakdown (VM boot vs. Chromium launch vs. first paint) and benchmark `2 vCPUs` + Kata's native `[hypervisor.qemu.factory] enable_template`. If `enable_template` is used, the snapshot MUST occur strictly before the vsock handshake (zero session config/CA/profile data) with `virtio-rng` entropy re-seeding post-clone. Any custom warm pool must enforce strict pool caps, admission-before-claim, and single-use VM destruction (never recycled).

### 6. Lifecycle, Active Revocation, Transfer Controls & Audit
- **Immediate active revocation**: Patch `warpgate-web-clients-common/src/lib.rs` (`run_stream_loop`) to `tokio::select!` on `session.cancellation().cancelled()` and **skip the 60s `DISCONNECT_GRACE` timer** when cancelled. Trigger immediate cancellation on role/user revocation (`close_sessions_without_role_access`), admin termination, `max_duration` / `idle_timeout`, and **live target-policy edits** (e.g., tightening `allowed_origins` or disabling transfers).
- **Transfer policy enforcement (non-DLP)**: Map transfer policy to Chromium managed policies (`DownloadRestrictions: 3`, `PrintingEnabled: false`, `DevToolsAvailability: 2`, `FileSystemReadBlockedForUrls: ["*"]`, `FileSystemWriteBlockedForUrls: ["*"]`, `URLBlocklist: ["file://*", "chrome://*", "chrome-extension://*", "mailto:*", "tel:*"]`) plus CDP hooks (`Page.setInterceptFileChooserDialog(true)`, `Browser.setDownloadBehavior(deny)`, `Browser.setPermission(denied)`). Document residual bypasses (visual exfiltration, allowlisted-origin exfiltration, drag-and-drop edge cases) without claiming DLP.
- **Audit without secrets**: Emit structured Warpgate audit events (`rbi_session_admitted`, `rbi_egress_blocked`, `rbi_transfer_blocked`, `rbi_session_revoked`, `rbi_session_closed`, `rbi_orphan_reaped`) containing user/target/session IDs and destination host/reason, strictly excluding credentials, cookies, URL query tokens, and clipboard payloads.

### 7. Implementation Alignments & Roadmap (Kata 4.4.0, UX, Fluidity)
- **Kata 4.4.0 `runtime-rs` kernel `vhost-vsock`**: In addition to `kata.hvsock` hybrid-vsock UDS, `warpgate-rbi-broker` supports Kata 4.4.0 `runtime-rs` + QEMU kernel `vhost-vsock` (`guest-cid` resolved via cgroup-scoped `/proc` inspection, `SO_PEERCRED`-verified single-shot control UDS, and shared `AF_VSOCK` port `3129` egress router).
- **Chromium 143 hardening adjustments**: `seccomp-container.json` allows `fork`, `vfork`, and `capset` for Debian Trixie glibc/Chromium Zygote; Chromium runs with `--no-sandbox` inside the Kata KVM + read-only rootfs + `seccomp-container.json` + stack-allocated Chromium seccomp-BPF (`AF_VSOCK`/`io_uring`/`ptrace` denied); `DeveloperToolsAvailability: 1` enables `--remote-debugging-pipe` `Target.attachToTarget` while `devtools://*` in `URLBlocklist` and uniform `key`/`code`/`VK` blocking in `cdp.rs` block DevTools UI access.
- **UX & Multi-Origin Navigation**: `WebRbi.svelte` provides Back/Forward/Reload controls, an `allowed_origins`-validated URL bar (with `about:blank` history guard and `NavigationState` replay on reconnect), and isolated-world (`warpgate_rbi_cursor`) CSS cursor synchronization (`CursorChanged`). `OriginAllowlist` supports explicit wildcard subdomains (`https://*.domain`) while keeping exact matching by default and rejecting public/multi-tenant suffixes.
- **Fluidity & Next Milestones**: Frame delivery uses binary WebSocket payloads (`WRBI` v1 header + raw JPEG/WebP bytes decoded via `createImageBitmap` on a `desynchronized` 2D canvas, plus `WRBI` v2 H.264 WebCodecs) and `--release` builds. Note on AuthZEN coupling: `RemoteBrowser` AuthZEN admission (`targets_list.rs`, `api/common.rs`, `authzen_admission.rs`) is integrated on `integration/stack` (`04b0c6d7`, with delayed-approval revalidation candidate on `fix/delayed-admin-approval-revalidation` @ `25bf0415`) and governed by `stack-kubernetes-integration`. Remaining standalone RBI roadmap items: comprehensive security audit, optional warm-VM pool / `enable_template = true`, and bidirectional clipboard (`Ctrl+C`/`Ctrl+V`).
