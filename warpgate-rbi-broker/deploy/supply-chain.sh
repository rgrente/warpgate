#!/usr/bin/env bash
# Reproducible supply-chain pipeline for `warpgate-rbi-guest`:
#   1. Verifies pinned `@sha256:` base images and Debian Trixie reconciliation in Containerfile
#   2. Builds the immutable OCI image via BuildKit
#   3. Smoke-checks guest binaries, UID/GID 1000 user, seccomp artifact, and OS release
#   4. Generates CycloneDX + SPDX SBOMs with pinned `anchore/syft`
#   5. Runs OS + binary CVE scan (JSON, table, SARIF) with pinned `aquasec/trivy`
#   6. Emits `supply-chain-summary.json` with exact digests and vulnerability counts
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
CONTAINERFILE="${SCRIPT_DIR}/Containerfile"

# Pinned multi-arch OCI index digests for supply-chain scanners (reconciled 2026-12-18)
SYFT_IMAGE="anchore/syft@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03"
TRIVY_IMAGE="aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"

IMAGE_TAG="warpgate-rbi-guest:local"
OUT_DIR=""
PLATFORM="linux/amd64"
SKIP_BUILD=0
FAIL_ON_FIXABLE_CRITICAL=0
KEEP_TAR=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Options:
  --tag <name:tag>               Target Docker image tag (default: ${IMAGE_TAG})
  --out-dir <path>               Output directory for SBOM/CVE artifacts (required)
  --platform <os/arch>           Target OCI platform (default: ${PLATFORM})
  --skip-build                   Skip docker build and scan existing --tag image
  --fail-on-fixable-critical     Exit non-zero if fixable CRITICAL CVEs are found
  --keep-tar                     Keep exported image.tar in --out-dir
  -h, --help                     Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --tag) IMAGE_TAG="$2"; shift 2 ;;
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --platform) PLATFORM="$2"; shift 2 ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        --fail-on-fixable-critical) FAIL_ON_FIXABLE_CRITICAL=1; shift ;;
        --keep-tar) KEEP_TAR=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [ -z "${OUT_DIR}" ]; then
    echo "Error: --out-dir is required" >&2
    usage >&2
    exit 2
fi

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

echo "==> [1/6] Verifying Containerfile base image digest pins"
python3 - "${CONTAINERFILE}" <<'PY'
import re, sys
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    lines = [l.strip() for l in f if l.strip().startswith("FROM ")]
if len(lines) != 2:
    raise SystemExit(f"Expected 2 FROM stages in {path}, found {len(lines)}")
for line in lines:
    ref = line.split()[1]
    if "@sha256:" not in ref:
        raise SystemExit(f"Unpinned base image in Containerfile: {line}")
    _, digest = ref.split("@sha256:", 1)
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise SystemExit(f"Invalid sha256 digest in Containerfile: {line}")
    if "bookworm" in ref:
        raise SystemExit(f"Legacy bookworm base image forbidden: {line}")
print("Verified pinned FROM stages:")
for line in lines:
    print("  -", line)
PY

VCS_REF="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"
BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

if [ "${SKIP_BUILD}" -eq 0 ]; then
    echo "==> [2/6] Building ${IMAGE_TAG} (${PLATFORM}) from ${CONTAINERFILE}"
    DOCKER_BUILDKIT=1 docker build \
        --platform "${PLATFORM}" \
        --file "${CONTAINERFILE}" \
        --build-arg "VCS_REF=${VCS_REF}" \
        --build-arg "BUILD_DATE=${BUILD_DATE}" \
        --tag "${IMAGE_TAG}" \
        "${REPO_ROOT}"
else
    echo "==> [2/6] Skipping docker build (--skip-build); using existing ${IMAGE_TAG}"
fi

IMAGE_ID="$(docker image inspect --format '{{.Id}}' "${IMAGE_TAG}")"
IMAGE_SIZE_BYTES="$(docker image inspect --format '{{.Size}}' "${IMAGE_TAG}")"

echo "==> [3/6] Smoke-checking guest runtime image (${IMAGE_ID})"
SMOKE_OUT="${OUT_DIR}/smoke-check.txt"
docker run --rm --read-only \
    --tmpfs /etc/chromium/policies/managed:rw,noexec,nosuid,nodev,size=4m,mode=0755 \
    --tmpfs /run/warpgate-rbi-guest:rw,nosuid,nodev,size=16m,mode=0711 \
    --tmpfs /run/warpgate-rbi-guest/sas:rw,nosuid,nodev,noexec,size=256m,mode=0755 \
    --tmpfs /tmp:rw,nosuid,nodev,size=256m,mode=1777 \
    --entrypoint /bin/sh "${IMAGE_TAG}" -eu -c '
echo "OS_RELEASE=$(grep PRETTY_NAME /etc/os-release)"
echo "GUEST_HELP=$(/usr/local/bin/warpgate-rbi-guest --help | head -n 1)"
/usr/local/bin/warpgate-rbi-guest --help | grep -q -- "--file-transfer-socket"
echo "GUEST_FT_FLAG=present"
echo "CHROMIUM_VERSION=$(/usr/bin/chromium --version)"
echo "FFMPEG_VERSION=$(ffmpeg -version | head -n 1)"
echo "XVFB_PATH=$(command -v Xvfb)"
echo "CHROMIUM_ID=$(id chromium)"
echo "SECCOMP_STAT=$(stat -c "%a %u:%g %s" /etc/warpgate-rbi/seccomp-chromium.json)"
' | tee "${SMOKE_OUT}"

echo "==> [4/6] Exporting OCI archive for reproducible SBOM & CVE scanning"
IMAGE_TAR="${OUT_DIR}/image.tar"
docker save "${IMAGE_TAG}" -o "${IMAGE_TAR}"
IMAGE_TAR_SHA256="$(sha256sum "${IMAGE_TAR}" | awk '{print $1}')"

echo "==> [5/6] Generating CycloneDX & SPDX SBOMs via ${SYFT_IMAGE}"
SYFT_TMP="${OUT_DIR}/.syft-tmp"
SYFT_CACHE="${OUT_DIR}/.syft-cache"
mkdir -p "${SYFT_TMP}" "${SYFT_CACHE}"
docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e TMPDIR=/out/.syft-tmp \
    -e XDG_CACHE_HOME=/out/.syft-cache \
    -v "${OUT_DIR}:/out" \
    "${SYFT_IMAGE}" \
    "docker-archive:/out/image.tar" \
    -o "cyclonedx-json=/out/sbom.cdx.json" \
    -o "spdx-json=/out/sbom.spdx.json"

echo "==> [6/6] Scanning CVEs via ${TRIVY_IMAGE}"
TRIVY_CACHE="${OUT_DIR}/.trivy-cache"
TRIVY_TMP="${OUT_DIR}/.trivy-tmp"
mkdir -p "${TRIVY_CACHE}" "${TRIVY_TMP}"
docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/out/.trivy-tmp \
    -e TMPDIR=/out/.trivy-tmp \
    -v "${OUT_DIR}:/out" \
    -v "${TRIVY_CACHE}:/cache" \
    "${TRIVY_IMAGE}" \
    image \
    --cache-dir /cache \
    --input /out/image.tar \
    --scanners vuln \
    --format json \
    --output /out/trivy-report.json

docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/out/.trivy-tmp \
    -e TMPDIR=/out/.trivy-tmp \
    -v "${OUT_DIR}:/out" \
    -v "${TRIVY_CACHE}:/cache" \
    "${TRIVY_IMAGE}" \
    image \
    --cache-dir /cache \
    --skip-db-update \
    --input /out/image.tar \
    --scanners vuln \
    --format table \
    --output /out/trivy-table.txt

docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/out/.trivy-tmp \
    -e TMPDIR=/out/.trivy-tmp \
    -v "${OUT_DIR}:/out" \
    -v "${TRIVY_CACHE}:/cache" \
    "${TRIVY_IMAGE}" \
    image \
    --cache-dir /cache \
    --skip-db-update \
    --input /out/image.tar \
    --scanners vuln \
    --format sarif \
    --output /out/trivy.sarif

if [ "${KEEP_TAR}" -eq 0 ]; then
    rm -f "${IMAGE_TAR}"
fi
rm -rf "${TRIVY_CACHE}" "${TRIVY_TMP}" "${SYFT_TMP}" "${SYFT_CACHE}"

python3 - "${OUT_DIR}" "${IMAGE_TAG}" "${IMAGE_ID}" "${IMAGE_SIZE_BYTES}" "${IMAGE_TAR_SHA256}" "${VCS_REF}" "${BUILD_DATE}" "${SYFT_IMAGE}" "${TRIVY_IMAGE}" "${FAIL_ON_FIXABLE_CRITICAL}" <<'PY'
import collections, json, os, sys

out_dir, image_tag, image_id, size_bytes, tar_sha256, vcs_ref, build_date, syft_img, trivy_img, fail_crit = sys.argv[1:]
fail_crit = int(fail_crit)

with open(os.path.join(out_dir, "sbom.cdx.json"), "r", encoding="utf-8") as f:
    sbom = json.load(f)
with open(os.path.join(out_dir, "trivy-report.json"), "r", encoding="utf-8") as f:
    trivy = json.load(f)
with open(os.path.join(out_dir, "smoke-check.txt"), "r", encoding="utf-8") as f:
    smoke = {}
    for line in f:
        if "=" in line:
            k, v = line.strip().split("=", 1)
            smoke[k] = v

sev_total = collections.Counter()
sev_fixable = collections.Counter()
fixable_criticals = []
fixable_highs = []

for res in trivy.get("Results") or []:
    for v in res.get("Vulnerabilities") or []:
        sev = v.get("Severity", "UNKNOWN")
        sev_total[sev] += 1
        fixed = v.get("FixedVersion") or ""
        if fixed:
            sev_fixable[sev] += 1
            entry = {
                "id": v.get("VulnerabilityID"),
                "pkg": v.get("PkgName"),
                "installed": v.get("InstalledVersion"),
                "fixed": fixed,
                "target": res.get("Target"),
            }
            if sev == "CRITICAL":
                fixable_criticals.append(entry)
            elif sev == "HIGH":
                fixable_highs.append(entry)

summary = {
    "image_tag": image_tag,
    "image_id": image_id,
    "image_size_bytes": int(size_bytes),
    "image_tar_sha256": f"sha256:{tar_sha256}",
    "vcs_ref": vcs_ref,
    "build_date": build_date,
    "scanners": {"syft": syft_img, "trivy": trivy_img},
    "smoke_check": smoke,
    "sbom": {
        "cyclonedx_spec_version": sbom.get("specVersion"),
        "component_count": len(sbom.get("components") or []),
    },
    "vulnerabilities": {
        "total_by_severity": dict(sev_total),
        "fixable_by_severity": dict(sev_fixable),
        "fixable_critical_details": fixable_criticals,
        "fixable_high_count": len(fixable_highs),
    },
}

summary_path = os.path.join(out_dir, "supply-chain-summary.json")
with open(summary_path, "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)

print(json.dumps(summary, indent=2))
if fail_crit and fixable_criticals:
    print(f"ERROR: {len(fixable_criticals)} fixable CRITICAL CVE(s) found!", file=sys.stderr)
    sys.exit(1)
PY
