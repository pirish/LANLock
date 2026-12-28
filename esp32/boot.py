"""ESP32 MicroPython boot.py — station Wi-Fi/Ethernet bring-up with bounded exponential backoff.

No unauthenticated Wi-Fi captive portal is ever started (`FR-046`, Principle 2).
Network credentials are read from `/lanlock_net.json` on LittleFS (protected by ESP32 Flash Encryption).
"""

import json
import time


def connect_station(config_path: str = "/lanlock_net.json"):
    try:
        import network  # type: ignore[import-not-found]
    except ImportError:
        return None

    try:
        with open(config_path, "r") as f:
            net_cfg = json.load(f)
    except OSError:
        print("lanlock-esp32: /lanlock_net.json missing; waiting for USB/serial provisioning")
        return None

    wlan = network.WLAN(network.STA_IF)
    wlan.active(True)
    if "static_ip" in net_cfg:
        wlan.ifconfig(
            (
                net_cfg["static_ip"],
                net_cfg.get("netmask", "255.255.255.0"),
                net_cfg["gateway"],
                net_cfg.get("dns", net_cfg["gateway"]),
            )
        )

    ssid = net_cfg.get("ssid", "")
    psk = net_cfg.get("psk", "")
    if not ssid:
        return wlan

    backoff = 1
    while not wlan.isconnected():
        print("lanlock-esp32: connecting to station WLAN...")
        wlan.connect(ssid, psk)
        for _ in range(10):
            if wlan.isconnected():
                break
            time.sleep(0.5)
        if not wlan.isconnected():
            time.sleep(backoff)
            backoff = min(backoff * 2, 30)
    print("lanlock-esp32: network ready:", wlan.ifconfig()[0])
    return wlan


if __name__ == "__main__":
    connect_station()
