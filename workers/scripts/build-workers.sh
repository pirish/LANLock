#!/usr/bin/env bash
# Build the shared pure-Rust Cloudflare Workers WebAssembly engine (`lanlock-workers-wasm`)
# and stage `lanlock_workers_wasm.wasm` into both `workers/beacon/src/` and `workers/watchdog/src/`.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if [[ -f "${HOME}/.cargo/env" ]]; then
    # shellcheck disable=SC1091
    source "${HOME}/.cargo/env"
fi

echo "Building lanlock-workers-wasm for wasm32-unknown-unknown (--release)..."
cargo build \
    --manifest-path "${REPO_ROOT}/crates/lanlock-workers-wasm/Cargo.toml" \
    --target wasm32-unknown-unknown \
    --release

WASM_OUT="${REPO_ROOT}/crates/lanlock-workers-wasm/target/wasm32-unknown-unknown/release/lanlock_workers_wasm.wasm"
if [[ ! -f "${WASM_OUT}" ]]; then
    echo "ERROR: expected WASM artifact not found at ${WASM_OUT}" >&2
    exit 1
fi

install -m 0644 "${WASM_OUT}" "${REPO_ROOT}/workers/beacon/src/lanlock_workers_wasm.wasm"
install -m 0644 "${WASM_OUT}" "${REPO_ROOT}/workers/watchdog/src/lanlock_workers_wasm.wasm"

echo "Staged WASM binary ($(du -h "${WASM_OUT}" | awk '{print $1}')) into workers/beacon/src/ and workers/watchdog/src/."
