#!/usr/bin/env python3
"""USB/Serial Provisioning CLI for the LAN Lock ESP32 MicroPython Companion (`FR-046`).

Supports pushing/pulling encrypted `LANLOCK_ESP32_V1` bundles, checking status,
retrieving/verifying signed ring-buffered audit logs, and wiping device flash.
Uses standard POSIX UART/TTY devices (`/dev/ttyUSB0`, `/dev/ttyACM0`) with zero
third-party Python packages, plus a `mock://<bundle_path>` loopback transport for CI.
"""

import argparse
import base64
import hashlib
import json
import os
import sys

# Allow running both as `python3 esp32/provision.py` and as imported module
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from lanlock_policy import SignedRingAuditLog  # noqa: E402
from lanlock_server import Esp32CompanionServer  # noqa: E402


class SerialRpcClient:
    """Line-delimited JSON-RPC transport over UART/USB TTY or in-process mock server."""

    def __init__(self, port: str, mock_passphrase: str = ""):
        self.port = port
        self._mock_server = None
        if port.startswith("mock://"):
            bundle_path = port[len("mock://") :]
            self._mock_server = Esp32CompanionServer(
                bundle_path=bundle_path, passphrase=mock_passphrase
            )

    def call(self, payload: dict) -> dict:
        line = json.dumps(payload) + "\n"
        if self._mock_server is not None:
            resp = self._mock_server.handle_serial_rpc_line(line.strip())
            return json.loads(resp)
        with open(self.port, "r+b", buffering=0) as tty:
            tty.write(line.encode("utf-8"))
            buf = bytearray()
            while True:
                ch = tty.read(1)
                if not ch or ch == b"\n":
                    break
                buf.extend(ch)
            return json.loads(buf.decode("utf-8"))


def cmd_push(client: SerialRpcClient, bundle_path: str) -> int:
    with open(bundle_path, "rb") as f:
        raw = f.read()
    digest = hashlib.sha256(raw).hexdigest()
    resp = client.call(
        {
            "cmd": "PUT_BUNDLE",
            "bundle_b64": base64.b64encode(raw).decode("ascii"),
            "sha256_hex": digest,
        }
    )
    if not resp.get("ok"):
        print(f"push failed: {resp.get('error')}", file=sys.stderr)
        return 1
    print(
        f"Provisioned ESP32 companion server_id={resp.get('server_id')} "
        f"clients={resp.get('client_count')} sha256={resp.get('sha256_hex')}"
    )
    return 0


def cmd_pull(client: SerialRpcClient, output_path: str) -> int:
    resp = client.call({"cmd": "GET_BUNDLE"})
    if not resp.get("ok"):
        print(f"pull failed: {resp.get('error')}", file=sys.stderr)
        return 1
    raw = base64.b64decode(resp["bundle_b64"].encode("ascii"))
    actual = hashlib.sha256(raw).hexdigest()
    if actual != resp.get("sha256_hex"):
        print("pull failed: sha256 verification mismatch", file=sys.stderr)
        return 1
    tmp = output_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(raw)
    os.chmod(tmp, 0o600)
    os.rename(tmp, output_path)
    print(f"Exported encrypted ESP32 bundle ({len(raw)} bytes) to {output_path}")
    return 0


def cmd_status(client: SerialRpcClient) -> int:
    resp = client.call({"cmd": "GET_STATUS"})
    print(json.dumps(resp, indent=2))
    return 0 if resp.get("ok") else 1


def cmd_audit(client: SerialRpcClient, verify_pk_hex: str) -> int:
    resp = client.call({"cmd": "GET_AUDIT"})
    if not resp.get("ok"):
        print(f"audit fetch failed: {resp.get('error')}", file=sys.stderr)
        return 1
    entries = resp.get("entries", [])
    pk_hex = verify_pk_hex or resp.get("server_ed25519_pk_hex", "")
    verified = False
    if pk_hex:
        verified = SignedRingAuditLog.verify_chain(entries, bytes.fromhex(pk_hex))
    print(
        json.dumps(
            {
                "entry_count": len(entries),
                "chain_verified": verified,
                "entries": entries,
            },
            indent=2,
        )
    )
    return 0 if (not pk_hex or verified) else 1


def cmd_wipe(client: SerialRpcClient) -> int:
    resp = client.call({"cmd": "WIPE_BUNDLE"})
    print(json.dumps(resp, indent=2))
    return 0 if resp.get("ok") else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="LAN Lock ESP32 USB/Serial Provisioning CLI (FR-046)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_push = sub.add_parser("push", help="Push encrypted .llesp32 bundle to ESP32 over USB/serial")
    p_push.add_argument("--port", required=True)
    p_push.add_argument("--bundle", required=True)
    p_push.add_argument("--mock-passphrase-env", default="LANLOCK_ESP32_PASSPHRASE")

    p_pull = sub.add_parser("pull", help="Pull encrypted .llesp32 bundle from ESP32")
    p_pull.add_argument("--port", required=True)
    p_pull.add_argument("--output", required=True)
    p_pull.add_argument("--mock-passphrase-env", default="LANLOCK_ESP32_PASSPHRASE")

    p_status = sub.add_parser("status", help="Query ESP32 companion status")
    p_status.add_argument("--port", required=True)
    p_status.add_argument("--mock-passphrase-env", default="LANLOCK_ESP32_PASSPHRASE")

    p_audit = sub.add_parser("audit", help="Fetch and verify ESP32 signed ring-buffered audit log")
    p_audit.add_argument("--port", required=True)
    p_audit.add_argument("--verify-pk", default="")
    p_audit.add_argument("--mock-passphrase-env", default="LANLOCK_ESP32_PASSPHRASE")

    p_wipe = sub.add_parser("wipe", help="Erase encrypted companion bundle from ESP32 flash")
    p_wipe.add_argument("--port", required=True)
    p_wipe.add_argument("--mock-passphrase-env", default="LANLOCK_ESP32_PASSPHRASE")

    args = parser.parse_args(argv)
    mock_pw = os.environ.get(args.mock_passphrase_env, "")
    client = SerialRpcClient(args.port, mock_passphrase=mock_pw)

    if args.command == "push":
        return cmd_push(client, args.bundle)
    if args.command == "pull":
        return cmd_pull(client, args.output)
    if args.command == "status":
        return cmd_status(client)
    if args.command == "audit":
        return cmd_audit(client, args.verify_pk)
    if args.command == "wipe":
        return cmd_wipe(client)
    return 1


if __name__ == "__main__":
    sys.exit(main())
