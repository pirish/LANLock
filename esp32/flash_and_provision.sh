#!/usr/bin/env bash
# Helper script to flash MicroPython firmware onto an ESP32/ESP32-S3/ESP32-C3,
# upload LAN Lock companion modules, and push an encrypted LANLOCK_ESP32_V1 bundle.
# See docs/esp32-companion.md for ESP32 Flash Encryption & Secure Boot v2 fuse guidance.
set -euo pipefail

PORT="${1:-/dev/ttyUSB0}"
BUNDLE_PATH="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "${BUNDLE_PATH}" ]]; then
  echo "Usage: $0 <serial-port> <bundle.llesp32>" >&2
  echo "Example: $0 /dev/ttyUSB0 /tmp/home.llesp32" >&2
  exit 2
fi

if ! command -v mpremote >/dev/null 2>&1; then
  echo "Error: mpremote is required to upload MicroPython modules (pip install mpremote)." >&2
  exit 1
fi

echo "[1/3] Uploading LAN Lock MicroPython companion modules to ${PORT}..."
for mod in lanlock_crypto.py lanlock_cbor.py lanlock_bundle.py lanlock_policy.py lanlock_server.py boot.py main.py; do
  mpremote connect "${PORT}" fs cp "${SCRIPT_DIR}/${mod}" ":${mod}"
done

echo "[2/3] Pushing encrypted LANLOCK_ESP32_V1 bundle over USB/serial..."
python3 "${SCRIPT_DIR}/provision.py" push --port "${PORT}" --bundle "${BUNDLE_PATH}"

echo "[3/3] Done. For physical seizure resistance, enable ESP32 Flash Encryption + Secure Boot v2 (see docs/esp32-companion.md)."
