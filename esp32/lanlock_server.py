#!/usr/bin/env python3
"""Bounded-concurrency `CORE_UNLOCK_V1` TCP server and framed USB/serial RPC handler for ESP32.

Runs identically on MicroPython 1.22+ (ESP32/ESP32-S3/ESP32-C3) and CPython 3.11+ for
deterministic Rust <-> ESP32 integration testing without hardware.
"""

import argparse
import base64
import hashlib
import json
import os
import socket
import sys
import threading

from lanlock_bundle import (
    atomic_write_bytes,
    decrypt_bundle_bytes,
    load_bundle_file,
    save_bundle_file,
)
from lanlock_cbor import (
    CAP_CORE_UNLOCK_V1,
    CAP_DURESS_TOKENS,
    FLAG_ENCRYPTED,
    MSG_ATTESTATION_SUBMIT,
    MSG_CLIENT_HELLO,
    MSG_PROTOCOL_ERROR,
    MSG_SERVER_CHALLENGE,
    MSG_UNLOCK_DECISION,
    PROTO_VER_MAJ,
    REASON_CAPABILITY_MISMATCH,
    REASON_MALFORMED_FRAME,
    REASON_RATE_LIMITED,
    REASON_VERSION_INCOMPATIBLE,
    cbor_decode,
    cbor_encode,
    open_encrypted_frame,
    pack_encrypted_frame,
    pack_plain_frame,
    read_frame,
)
from lanlock_crypto import (
    ed25519_sign,
    hkdf_expand,
    hkdf_extract,
    x25519_public_from_secret,
    x25519_scalarmult,
)
from lanlock_policy import Esp32CompanionEngine


class Esp32CompanionServer:
    """Bounded-concurrency `CORE_UNLOCK_V1` responder + serial provisioning RPC endpoint."""

    def __init__(
        self,
        bundle_path: str,
        passphrase: str,
        max_concurrent_sessions: int = 4,
        kdf_iterations: int = 100000,
    ):
        self.bundle_path = bundle_path
        self.passphrase = passphrase
        self.max_concurrent_sessions = max(1, int(max_concurrent_sessions))
        self.kdf_iterations = kdf_iterations
        self._active_sessions = 0
        self._lock = threading.Lock()
        self.engine = None
        if os.path.exists(bundle_path):
            self.reload_bundle()

    def reload_bundle(self):
        payload, iterations = load_bundle_file(self.bundle_path, self.passphrase)
        self.kdf_iterations = iterations
        self.engine = Esp32CompanionEngine(payload, on_durable_change=self._save_payload)

    def _save_payload(self, payload: dict):
        save_bundle_file(self.bundle_path, payload, self.passphrase, self.kdf_iterations)

    def handle_tcp_connection(self, conn: socket.socket):
        if self.engine is None:
            err = cbor_encode({1: REASON_RATE_LIMITED, 2: "companion not provisioned"})
            conn.sendall(pack_plain_frame(MSG_PROTOCOL_ERROR, err))
            return

        with self._lock:
            if self._active_sessions >= self.max_concurrent_sessions:
                err = cbor_encode(
                    {1: REASON_RATE_LIMITED, 2: "ESP32 concurrent session limit reached"}
                )
                conn.sendall(pack_plain_frame(MSG_PROTOCOL_ERROR, err))
                return
            self._active_sessions += 1

        try:
            self._run_handshake(conn)
        except Exception as exc:
            print(f"lanlock-esp32: session error: {exc}", file=sys.stderr)
        finally:
            with self._lock:
                self._active_sessions = max(0, self._active_sessions - 1)

    def _run_handshake(self, conn: socket.socket):
        ver_maj, _ver_min, msg_type, flags, hdr, payload = read_frame(conn)
        if ver_maj != PROTO_VER_MAJ:
            err = cbor_encode({1: REASON_VERSION_INCOMPATIBLE, 2: "unsupported major version"})
            conn.sendall(pack_plain_frame(MSG_PROTOCOL_ERROR, err))
            return
        if msg_type != MSG_CLIENT_HELLO or (flags & FLAG_ENCRYPTED):
            err = cbor_encode({1: REASON_MALFORMED_FRAME, 2: "expected plaintext CLIENT_HELLO"})
            conn.sendall(pack_plain_frame(MSG_PROTOCOL_ERROR, err))
            return

        raw_hello = hdr + payload
        hello = cbor_decode(payload)
        client_id_bytes = hello[1]
        client_eph_pk = hello[2]
        client_nonce = hello[3]
        requested_caps = int(hello[4])
        share_epoch = int(hello[5])

        # Advertise ONLY CORE_UNLOCK_V1 (+ optional DURESS_TOKENS); NEVER BEACON_RELAY (`FR-045`)
        supported_caps = CAP_CORE_UNLOCK_V1 | CAP_DURESS_TOKENS
        negotiated_caps = requested_caps & supported_caps
        if (negotiated_caps & CAP_CORE_UNLOCK_V1) == 0:
            err = cbor_encode({1: REASON_CAPABILITY_MISMATCH, 2: "CORE_UNLOCK_V1 required"})
            conn.sendall(pack_plain_frame(MSG_PROTOCOL_ERROR, err))
            return

        s_eph_sk = os.urandom(32)
        s_eph_pk = x25519_public_from_secret(s_eph_sk)
        server_nonce = os.urandom(32)

        unsigned_chal = cbor_encode(
            {
                1: self.engine.server_id,
                2: s_eph_pk,
                3: server_nonce,
                4: negotiated_caps,
            }
        )
        chal_digest = hashlib.sha256(b"lanlock-v1-s-chal" + raw_hello + unsigned_chal).digest()
        server_sig = ed25519_sign(self.engine.server_seed, chal_digest)
        chal_cbor = cbor_encode(
            {
                1: self.engine.server_id,
                2: s_eph_pk,
                3: server_nonce,
                4: negotiated_caps,
                5: server_sig,
            }
        )
        raw_chal = pack_plain_frame(MSG_SERVER_CHALLENGE, chal_cbor)
        conn.sendall(raw_chal)

        shared = x25519_scalarmult(s_eph_sk, client_eph_pk)
        if shared == bytes(32):
            return
        transcript_1 = hashlib.sha256(raw_hello + raw_chal).digest()
        prk = hkdf_extract(transcript_1, shared)
        k_c2s = hkdf_expand(prk, b"lanlock-v1-c2s", 32)
        k_s2c = hkdf_expand(prk, b"lanlock-v1-s2c", 32)

        self.engine.challenges.insert(
            server_nonce,
            {
                "client_id": client_id_bytes,
                "client_nonce": client_nonce,
                "transcript_1": transcript_1,
            },
        )

        ver_maj2, _vm2, msg_type2, flags2, hdr2, payload2 = read_frame(conn)
        if (
            ver_maj2 != PROTO_VER_MAJ
            or msg_type2 != MSG_ATTESTATION_SUBMIT
            or not (flags2 & FLAG_ENCRYPTED)
        ):
            return

        pt = open_encrypted_frame(k_c2s, 0, hdr2, payload2)
        if pt is None:
            return
        submit = cbor_decode(pt)

        decision = self.engine.evaluate_attestation(
            client_id_bytes,
            client_nonce,
            server_nonce,
            share_epoch,
            negotiated_caps,
            submit,
        )
        dec_cbor = cbor_encode(decision)
        conn.sendall(pack_encrypted_frame(MSG_UNLOCK_DECISION, k_s2c, 0, dec_cbor))

    # -------------------- Framed USB/Serial Provisioning RPC (`FR-046`) --------------------

    def handle_serial_rpc_line(self, line: str) -> str:
        """Process a single line-delimited JSON-RPC command from USB/serial provisioning CLI."""
        try:
            req = json.loads(line)
        except Exception as e:
            return json.dumps({"ok": False, "error": f"invalid JSON: {e}"})

        cmd = req.get("cmd", "")
        if cmd == "PUT_BUNDLE":
            try:
                raw = base64.b64decode(req["bundle_b64"].encode("ascii"))
                expected_sha = req.get("sha256_hex", "").lower()
                actual_sha = hashlib.sha256(raw).hexdigest().lower()
                if expected_sha and actual_sha != expected_sha:
                    return json.dumps({"ok": False, "error": "sha256 mismatch"})
                # Validate decryptability BEFORE overwriting flash (`FR-046`)
                decrypt_bundle_bytes(raw, self.passphrase)
                atomic_write_bytes(self.bundle_path, raw)
                self.reload_bundle()
                return json.dumps(
                    {
                        "ok": True,
                        "sha256_hex": actual_sha,
                        "server_id": self.engine.server_id,
                        "client_count": len(self.engine.clients),
                    }
                )
            except Exception as e:
                return json.dumps({"ok": False, "error": str(e)})

        if cmd == "GET_BUNDLE":
            if not os.path.exists(self.bundle_path):
                return json.dumps({"ok": False, "error": "no bundle stored"})
            with open(self.bundle_path, "rb") as f:
                raw = f.read()
            return json.dumps(
                {
                    "ok": True,
                    "bundle_b64": base64.b64encode(raw).decode("ascii"),
                    "sha256_hex": hashlib.sha256(raw).hexdigest(),
                }
            )

        if cmd == "GET_STATUS":
            if self.engine is None:
                return json.dumps({"ok": True, "provisioned": False})
            return json.dumps(
                {
                    "ok": True,
                    "provisioned": True,
                    "server_id": self.engine.server_id,
                    "server_ed25519_pk_hex": self.engine.server_pk.hex(),
                    "client_count": len(self.engine.clients),
                    "beacon_count": len(self.engine.beacons),
                    "audit_entries": len(self.engine.audit.entries()),
                }
            )

        if cmd == "GET_AUDIT":
            if self.engine is None:
                return json.dumps({"ok": True, "entries": []})
            return json.dumps(
                {
                    "ok": True,
                    "server_ed25519_pk_hex": self.engine.server_pk.hex(),
                    "entries": self.engine.audit.entries(),
                }
            )

        if cmd == "WIPE_BUNDLE":
            if os.path.exists(self.bundle_path):
                os.remove(self.bundle_path)
            self.engine = None
            return json.dumps({"ok": True, "provisioned": False})

        return json.dumps({"ok": False, "error": f"unknown command: {cmd}"})


def serve_tcp(
    server: Esp32CompanionServer,
    host: str = "127.0.0.1",
    port: int = 7443,
    port_file=None,
    max_connections: int = 0,
):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(8)
    actual_port = srv.getsockname()[1]

    if port_file:
        with open(port_file, "w", encoding="utf-8") as pf:
            pf.write(str(actual_port))
    print(f"ESP32_READY {actual_port}", flush=True)

    handled = 0
    try:
        while True:
            conn, _ = srv.accept()
            conn.settimeout(5.0)

            def _worker(c):
                with c:
                    server.handle_tcp_connection(c)

            t = threading.Thread(target=_worker, args=(conn,), daemon=True)
            t.start()
            handled += 1
            if max_connections > 0 and handled >= max_connections:
                t.join(timeout=5.0)
                break
    finally:
        srv.close()


def main():
    parser = argparse.ArgumentParser(description="LAN Lock ESP32 MicroPython Companion Server")
    parser.add_argument("--bundle", required=True, help="Path to encrypted .llesp32 bundle")
    parser.add_argument(
        "--passphrase-env",
        default="LANLOCK_ESP32_PASSPHRASE",
        help="Environment variable containing bundle passphrase",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7443)
    parser.add_argument("--port-file", default=None)
    parser.add_argument("--max-concurrent", type=int, default=4)
    parser.add_argument("--max-connections", type=int, default=0)
    args = parser.parse_args()

    passphrase = os.environ.get(args.passphrase_env, "")
    if not passphrase:
        print(f"error: {args.passphrase_env} is not set", file=sys.stderr)
        sys.exit(2)

    srv = Esp32CompanionServer(
        bundle_path=args.bundle,
        passphrase=passphrase,
        max_concurrent_sessions=args.max_concurrent,
    )
    serve_tcp(
        srv,
        host=args.host,
        port=args.port,
        port_file=args.port_file,
        max_connections=args.max_connections,
    )


if __name__ == "__main__":
    main()
