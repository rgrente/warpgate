#!/usr/bin/env bash
# End-to-end `--release` 1080p 2-vCPU Kata Containers benchmark runner for Warpgate RBI.
# Exercises the real `warpgate-rbi-broker` + Kata 4.4.0 microVM (2 vCPU / 1536 MiB) +
# pinned `warpgate-rbi-guest@sha256:...` + `warpgate-rbi` (`rbi_bench_1080p`) in both
# WRBI v1 (CDP JPEG) and WRBI v2 (Xvfb + ffmpeg libx264 H.264) modes.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

BROKER_BIN=""
BENCH_BIN=""
KATA_CONFIG=""
KATA_RUNTIME="io.containerd.kata.v2"
SECCOMP_PROFILE="${SCRIPT_DIR}/seccomp-container.json"
IMAGE_REF=""
OUT_DIR=""
BIND_IP="172.17.0.1"
HTTP_PORT="18789"
TRIALS="3"
WARMUP_SECS="3"
WINDOW_SECS="10"
CGROUP_PARENT="/sys/fs/cgroup/warpgate-rbi.slice"
CONTAINERD_NS="warpgate-rbi"

usage() {
    cat <<EOF
Usage: $(basename "$0") --broker-bin <path> --bench-bin <path> --kata-config <path> --image-ref <ref@sha256:...> --out-dir <path> [options]

Options:
  --kata-runtime <name-or-path>   Containerd runtime shim (default: ${KATA_RUNTIME})
  --seccomp-profile <path>        Container seccomp JSON (default: ${SECCOMP_PROFILE})
  --bind-ip <ip>                  Non-loopback host IP for fixture HTTP server (default: ${BIND_IP})
  --http-port <port>              Fixture HTTP server port (default: ${HTTP_PORT})
  --trials <n>                    Cold-start trials per mode (default: ${TRIALS})
  --warmup-secs <n>               Warmup seconds before steady-state window (default: ${WARMUP_SECS})
  --window-secs <n>               Steady-state measurement window seconds (default: ${WINDOW_SECS})
  --cgroup-parent <path>          Host cgroup v2 parent slice (default: ${CGROUP_PARENT})
  --containerd-ns <ns>            Containerd namespace (default: ${CONTAINERD_NS})
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --broker-bin) BROKER_BIN="$2"; shift 2 ;;
        --bench-bin) BENCH_BIN="$2"; shift 2 ;;
        --kata-config) KATA_CONFIG="$2"; shift 2 ;;
        --kata-runtime) KATA_RUNTIME="$2"; shift 2 ;;
        --seccomp-profile) SECCOMP_PROFILE="$2"; shift 2 ;;
        --image-ref) IMAGE_REF="$2"; shift 2 ;;
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --bind-ip) BIND_IP="$2"; shift 2 ;;
        --http-port) HTTP_PORT="$2"; shift 2 ;;
        --trials) TRIALS="$2"; shift 2 ;;
        --warmup-secs) WARMUP_SECS="$2"; shift 2 ;;
        --window-secs) WINDOW_SECS="$2"; shift 2 ;;
        --cgroup-parent) CGROUP_PARENT="$2"; shift 2 ;;
        --containerd-ns) CONTAINERD_NS="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown arg: $1" >&2; usage >&2; exit 2 ;;
    esac
done

for req in BROKER_BIN BENCH_BIN KATA_CONFIG IMAGE_REF OUT_DIR; do
    if [ -z "${!req}" ]; then
        echo "Missing required option for ${req}" >&2
        usage >&2
        exit 2
    fi
done

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"
RUN_DIR="${OUT_DIR}/run"
mkdir -p "${RUN_DIR}/vsock" "${RUN_DIR}/egress"
chmod 0755 "${RUN_DIR}" "${RUN_DIR}/vsock"
chmod 0700 "${RUN_DIR}/egress"

BROKER_PID=""
HTTP_PID=""
BENCH_UID="$(id -u)"
BENCH_GID="$(id -g)"

cleanup() {
    set +e
    if [ -n "${BROKER_PID}" ]; then
        sudo -n kill -TERM "${BROKER_PID}" 2>/dev/null || true
        sleep 1
        sudo -n kill -KILL "${BROKER_PID}" 2>/dev/null || true
    fi
    if [ -n "${HTTP_PID}" ]; then
        kill -TERM "${HTTP_PID}" 2>/dev/null || true
    fi
    # Clean up benchmark parent cgroup if empty
    sudo -n rmdir "${CGROUP_PARENT}" 2>/dev/null || true
}
trap cleanup EXIT

echo "==> Starting local 1080p fixture HTTP server on http://${BIND_IP}:${HTTP_PORT}/bench-fixture-1080p.html"
PYTHONUNBUFFERED=1 python3 -u -m http.server "${HTTP_PORT}" --bind "${BIND_IP}" --directory "${SCRIPT_DIR}" \
    >"${OUT_DIR}/fixture-http.log" 2>&1 &
HTTP_PID=$!
sleep 0.5
curl -fsS "http://${BIND_IP}:${HTTP_PORT}/bench-fixture-1080p.html" >/dev/null

echo "==> Preparing host cgroup v2 parent ${CGROUP_PARENT}"
sudo -n mkdir -p "${CGROUP_PARENT}"
sudo -n chmod 0755 "${CGROUP_PARENT}"
echo "+cpu +memory +pids" | sudo -n tee /sys/fs/cgroup/cgroup.subtree_control >/dev/null 2>&1 || true
echo "+cpu +memory +pids" | sudo -n tee "${CGROUP_PARENT}/cgroup.subtree_control" >/dev/null 2>&1 || true

BROKER_SOCK="${RUN_DIR}/broker.sock"
rm -f "${BROKER_SOCK}"

echo "==> Starting --release warpgate-rbi-broker (image=${IMAGE_REF})"
(
    umask 0022
    exec sudo -n env "WARPGATE_RBI_EGRESS_DIR=${RUN_DIR}/egress" "${BROKER_BIN}" \
        --socket "${BROKER_SOCK}" \
        --socket-mode 0666 \
        --allowed-uid "${BENCH_UID}" \
        --cgroup-parent "${CGROUP_PARENT}" \
        --kata-config "${KATA_CONFIG}" \
        --runtime "${KATA_RUNTIME}" \
        --seccomp-profile "${SECCOMP_PROFILE}" \
        --image-ref "${IMAGE_REF}" \
        --containerd-namespace "${CONTAINERD_NS}" \
        --vsock-dir "${RUN_DIR}/vsock" \
        --max-sessions 4
) >"${OUT_DIR}/broker.log" 2>&1 &
BROKER_PID=$!

for _ in $(seq 1 50); do
    if [ -S "${BROKER_SOCK}" ]; then
        break
    fi
    sleep 0.1
done
if [ ! -S "${BROKER_SOCK}" ]; then
    echo "Broker socket did not appear; log:" >&2
    cat "${OUT_DIR}/broker.log" >&2
    exit 1
fi

TARGET_URL="http://${BIND_IP}:${HTTP_PORT}/bench-fixture-1080p.html"

echo "==> Running WRBI v2 (H.264 Xvfb+libx264) 1080p 2-vCPU benchmark (${TRIALS} trials)"
"${BENCH_BIN}" \
    --broker-socket "${BROKER_SOCK}" \
    --egress-dir "${RUN_DIR}/egress" \
    --cgroup-parent "${CGROUP_PARENT}" \
    --target-url "${TARGET_URL}" \
    --mode wrbi-v2 \
    --width 1920 --height 1080 \
    --warmup-secs "${WARMUP_SECS}" \
    --window-secs "${WINDOW_SECS}" \
    --trials "${TRIALS}" \
    >"${OUT_DIR}/bench-wrbi-v2.json" \
    2>"${OUT_DIR}/bench-wrbi-v2.log"

echo "==> Running WRBI v1 (CDP JPEG) 1080p 2-vCPU benchmark (${TRIALS} trials)"
"${BENCH_BIN}" \
    --broker-socket "${BROKER_SOCK}" \
    --egress-dir "${RUN_DIR}/egress" \
    --cgroup-parent "${CGROUP_PARENT}" \
    --target-url "${TARGET_URL}" \
    --mode wrbi-v1 \
    --width 1920 --height 1080 \
    --warmup-secs "${WARMUP_SECS}" \
    --window-secs "${WINDOW_SECS}" \
    --trials "${TRIALS}" \
    >"${OUT_DIR}/bench-wrbi-v1.json" \
    2>"${OUT_DIR}/bench-wrbi-v1.log"

echo "==> Verifying zero orphan containers & cgroups"
sleep 1
ORPHAN_CONTAINERS="$(sudo -n ctr -n "${CONTAINERD_NS}" containers ls -q | wc -l || echo 0)"
ORPHAN_CGROUPS="$(sudo -n find "${CGROUP_PARENT}" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l || echo 0)"
echo "Orphan containers: ${ORPHAN_CONTAINERS}, orphan cgroups: ${ORPHAN_CGROUPS}"
echo "==> Benchmark artifacts written to ${OUT_DIR}"
