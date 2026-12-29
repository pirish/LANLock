#!/usr/bin/env bash
# Build a bootable RHEL 9 / Rocky 9 / AlmaLinux 9 / Fedora Anaconda updates.img overlay
# bundling the org_lanlock_enrollment modular D-Bus addon and optional compiled client payload.
#
# Usage:
#   ./deploy/anaconda/build-updates-img.sh --out ./lanlock-anaconda-updates.img
#   ./deploy/anaconda/build-updates-img.sh --out /tmp/lanlock-updates.img --no-binaries

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

OUT_IMG="${REPO_ROOT}/lanlock-anaconda-updates.img"
BIN_DIR="${REPO_ROOT}/target/release"
INCLUDE_BINARIES=1

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out)
            OUT_IMG="$2"
            shift 2
            ;;
        --bin-dir)
            BIN_DIR="$2"
            shift 2
            ;;
        --no-binaries)
            INCLUDE_BINARIES=0
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--out <updates.img>] [--bin-dir <target/release>] [--no-binaries]"
            exit 0
            ;;
        *)
            echo "ERROR: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if ! command -v cpio >/dev/null 2>&1; then
    echo "ERROR: 'cpio' is required to build Anaconda updates.img" >&2
    exit 1
fi
if ! command -v gzip >/dev/null 2>&1; then
    echo "ERROR: 'gzip' is required to build Anaconda updates.img" >&2
    exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

ADDON_DST="${STAGE}/usr/share/anaconda/addons/org_lanlock_enrollment"
DBUS_SVC_DST="${STAGE}/usr/share/anaconda/dbus/services"
DBUS_CONF_DST="${STAGE}/usr/share/anaconda/dbus/confs"

mkdir -p "${ADDON_DST}" "${DBUS_SVC_DST}" "${DBUS_CONF_DST}"

# Copy Python modular addon (excluding __pycache__ / tests)
cp -a "${REPO_ROOT}/anaconda/org_lanlock_enrollment/." "${ADDON_DST}/"
find "${ADDON_DST}" -name '__pycache__' -type d -exec rm -rf {} +
find "${ADDON_DST}" -name '*.py[cod]' -type f -delete

# Copy D-Bus service activation and policy files
install -m 0644 \
    "${REPO_ROOT}/anaconda/dbus/org.fedoraproject.Anaconda.Addons.LanLock.service" \
    "${DBUS_SVC_DST}/org.fedoraproject.Anaconda.Addons.LanLock.service"
install -m 0644 \
    "${REPO_ROOT}/anaconda/dbus/org.fedoraproject.Anaconda.Addons.LanLock.conf" \
    "${DBUS_CONF_DST}/org.fedoraproject.Anaconda.Addons.LanLock.conf"

if [[ "${INCLUDE_BINARIES}" -eq 1 ]]; then
    if [[ ! -x "${BIN_DIR}/lanlock" || ! -x "${BIN_DIR}/lanlock-client" ]]; then
        echo "ERROR: compiled binaries not found in ${BIN_DIR}; run 'cargo build --workspace --release' or pass --no-binaries" >&2
        exit 1
    fi
    PAYLOAD_DST="${ADDON_DST}/payload"
    mkdir -p "${PAYLOAD_DST}/bin" "${PAYLOAD_DST}/dracut/90lanlock"
    install -m 0755 "${BIN_DIR}/lanlock" "${PAYLOAD_DST}/bin/lanlock"
    install -m 0755 "${BIN_DIR}/lanlock-client" "${PAYLOAD_DST}/bin/lanlock-client"
    cp -a "${REPO_ROOT}/dracut/90lanlock/." "${PAYLOAD_DST}/dracut/90lanlock/"
    chmod 0755 "${PAYLOAD_DST}/dracut/90lanlock/module-setup.sh"

    # Generate SHA-256 manifest verified by payload.py during target sysroot provisioning
    python3 - "${PAYLOAD_DST}" <<'PY'
import hashlib, json, sys
from pathlib import Path

root = Path(sys.argv[1])
manifest = {}
for p in sorted(root.rglob("*")):
    if p.is_file() and p.name != "sha256-manifest.json":
        rel = p.relative_to(root).as_posix()
        manifest[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
(root / "sha256-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
fi

mkdir -p "$(dirname "${OUT_IMG}")"
OUT_IMG="$(cd "$(dirname "${OUT_IMG}")" && pwd)/$(basename "${OUT_IMG}")"
(
    cd "${STAGE}"
    find . -print0 | cpio --null --quiet -o -H newc | gzip -9 > "${OUT_IMG}"
)

echo "Built Anaconda updates image: ${OUT_IMG} ($(du -h "${OUT_IMG}" | awk '{print $1}'))"
