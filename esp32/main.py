"""ESP32 MicroPython main.py — starts the CORE_UNLOCK_V1 TCP responder after station link-up."""

import json
import sys
import time

from boot import connect_station
from lanlock_server import Esp32CompanionServer, serve_tcp


def run_device():
    connect_station()
    try:
        with open("/lanlock_device.json", "r") as f:
            dev_cfg = json.load(f)
    except OSError:
        print("lanlock-esp32: /lanlock_device.json not found; entering USB/serial RPC mode")
        srv = Esp32CompanionServer("/lanlock.llesp32", "")
        for line in sys.stdin:
            print(srv.handle_serial_rpc_line(line.strip()))
        return

    srv = Esp32CompanionServer(
        bundle_path=dev_cfg.get("bundle_path", "/lanlock.llesp32"),
        passphrase=dev_cfg["bundle_passphrase"],
        max_concurrent_sessions=int(dev_cfg.get("max_concurrent_sessions", 4)),
    )
    bind_host = dev_cfg.get("host", "0.0.0.0")  # noqa: S104 - ESP32 LAN unlock listener
    while True:
        try:
            serve_tcp(srv, host=bind_host, port=int(dev_cfg.get("port", 7443)))
        except Exception as exc:
            print("lanlock-esp32: listener error, restarting:", exc)
            time.sleep(2)


if __name__ == "__main__":
    run_device()
