#!/usr/bin/env bash
set -euo pipefail

# Raspberry Pi Zero / Linux installer for LAN Lock Server Appliance (FR-024, FR-025).
BIN_SRC="${1:-./lanlock-server}"
INSTALL_BIN="/usr/local/bin/lanlock-server"
DATA_DIR="/var/lib/lanlock-server"
ENV_DIR="/etc/lanlock-server"
UNIT_DST="/etc/systemd/system/lanlock-server.service"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: install-pi-zero.sh must be run as root" >&2
    exit 1
fi

if [[ ! -x "${BIN_SRC}" ]]; then
    echo "error: lanlock-server binary not found or not executable at '${BIN_SRC}'" >&2
    echo "usage: sudo $0 /path/to/lanlock-server" >&2
    exit 1
fi

if ! id -u lanlock >/dev/null 2>&1; then
    useradd --system --home-dir "${DATA_DIR}" --shell /usr/sbin/nologin --comment "LAN Lock Server" lanlock
fi

install -m 0755 "${BIN_SRC}" "${INSTALL_BIN}"
install -d -o lanlock -g lanlock -m 0700 "${DATA_DIR}"
install -d -o root -g lanlock -m 0750 "${ENV_DIR}"

if [[ ! -f "${ENV_DIR}/lanlock-server.env" ]]; then
    cat > "${ENV_DIR}/lanlock-server.env" <<'EOF'
# Restrict the HTTPS Web UI strictly to your trusted LAN / management VLAN IP:
LANLOCK_WEBUI_BIND=127.0.0.1:8443
RUST_LOG=info
EOF
    chown root:lanlock "${ENV_DIR}/lanlock-server.env"
    chmod 0640 "${ENV_DIR}/lanlock-server.env"
fi

install -m 0644 "${SCRIPT_DIR}/lanlock-server.service" "${UNIT_DST}"
systemctl daemon-reload
systemctl enable lanlock-server.service

echo ""
echo "Installed LAN Lock Server Appliance!"
echo "Next steps (required before first start — zero default passwords):"
echo "  1. Edit ${ENV_DIR}/lanlock-server.env to set LANLOCK_WEBUI_BIND=<your-pi-lan-ip>:8443"
echo "  2. Initialize securely:"
echo "       sudo -u lanlock ${INSTALL_BIN} init --data-dir ${DATA_DIR} --tls-san <your-pi-lan-ip>"
echo "  3. Start service:"
echo "       sudo systemctl start lanlock-server.service"
