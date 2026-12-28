#!/usr/bin/env bash
# Helper to bind a LUKS2 volume to the Clevis `lanlock` pin (standalone or 2-of-2 SSS with `tpm2`)
# while preserving existing manual administrator recovery keyslots (`FR-049`, `FR-050`, Principle 6).
set -euo pipefail

DEVICE="${1:-}"
VOLUME_UUID="${2:-}"
MODE="${3:-standalone}" # standalone | sss-tpm2
CONFIG_PATH="${LANLOCK_CONFIG:-/etc/lanlock/client.json}"

if [[ -z "${DEVICE}" || -z "${VOLUME_UUID}" ]]; then
  echo "Usage: $0 <luks2-device> <volume-uuid> [standalone|sss-tpm2]" >&2
  exit 2
fi

if ! command -v clevis >/dev/null 2>&1; then
  echo "Error: clevis CLI is required on the target host." >&2
  exit 1
fi

if [[ "${MODE}" == "sss-tpm2" ]]; then
  POLICY="$(printf '{"t":2,"pins":{"tpm2":[{}],"lanlock":[{"config":"%s","volume":"%s"}]}}' "${CONFIG_PATH}" "${VOLUME_UUID}")"
  echo "Binding ${DEVICE} with 2-of-2 Clevis SSS policy (tpm2 + lanlock)..."
  clevis luks bind -d "${DEVICE}" sss "${POLICY}"
else
  POLICY="$(printf '{"config":"%s","volume":"%s"}' "${CONFIG_PATH}" "${VOLUME_UUID}")"
  echo "Binding ${DEVICE} with standalone Clevis lanlock pin..."
  clevis luks bind -d "${DEVICE}" lanlock "${POLICY}"
fi

echo "Done. Existing manual recovery passphrase keyslot preserved. Verify break-glass recovery package before rebooting."
