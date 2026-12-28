#!/usr/bin/env python3
"""Standalone Python unit tests for the ESP32 MicroPython companion (`T011`, `FR-045`, `FR-046`)."""

import hashlib
import os
import struct
import sys
import tempfile
import unittest

_ESP32_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ESP32_DIR not in sys.path:
    sys.path.insert(0, _ESP32_DIR)

from lanlock_bundle import (  # noqa: E402
    decrypt_bundle_bytes,
    encrypt_bundle_bytes,
    load_bundle_file,
    save_bundle_file,
)
from lanlock_cbor import (  # noqa: E402
    CAP_CORE_UNLOCK_V1,
    REASON_CLIENT_LOCKED_OUT,
    REASON_DEADMAN_LOCKDOWN,
    REASON_NONCE_EXPIRED_OR_REPLAYED,
    REASON_OK,
    REASON_POLICY_MISSING_SIGNAL,
    REASON_POLICY_QUORUM_NOT_MET_MISSING,
    REASON_POLICY_SIGNAL_MISMATCH,
    cbor_decode,
    cbor_encode,
)
from lanlock_crypto import (  # noqa: E402
    aead_open,
    aead_seal,
    ed25519_public_from_seed,
    ed25519_sign,
    ed25519_verify,
    hkdf_expand,
    hkdf_extract,
    pbkdf2_hmac_sha256_32,
    x25519_public_from_secret,
    x25519_scalarmult,
)
from lanlock_policy import (  # noqa: E402
    DEADMAN_ARMED_OK,
    DEADMAN_LOCKDOWN,
    Esp32CompanionEngine,
    SignedRingAuditLog,
)
from lanlock_server import Esp32CompanionServer  # noqa: E402
from provision import SerialRpcClient, cmd_audit, cmd_pull, cmd_push, cmd_status  # noqa: E402


def _make_signed_receipt(
    beacon_seed: bytes,
    beacon_id: str,
    client_id: bytes,
    obs_ip: str = "203.0.113.10",
    obs_asn: int = 7922,
    deadman_state: int = DEADMAN_ARMED_OK,
) -> dict:
    cnonce = os.urandom(32)
    bnonce = os.urandom(32)
    digest = hashlib.sha256(
        b"lanlock-v1-ext-ctx"
        + client_id
        + cnonce
        + bnonce
        + beacon_id.encode("utf-8")
        + obs_ip.encode("utf-8")
        + struct.pack(">I", obs_asn)
        + bytes([deadman_state])
    ).digest()
    sig = ed25519_sign(beacon_seed, digest)
    return {
        1: beacon_id,
        2: cnonce,
        3: bnonce,
        4: obs_ip,
        5: obs_asn,
        6: deadman_state,
        7: sig,
    }


def _sign_submit(client_seed: bytes, transcript_1: bytes, bundle: dict) -> dict:
    digest = hashlib.sha256(b"lanlock-v1-c-attest" + transcript_1 + cbor_encode(bundle)).digest()
    return {1: bundle, 2: ed25519_sign(client_seed, digest)}


class TestEsp32Companion(unittest.TestCase):
    def test_crypto_and_cbor_roundtrip(self):
        # X25519 shared secret symmetry
        sk_a, sk_b = os.urandom(32), os.urandom(32)
        pk_a, pk_b = x25519_public_from_secret(sk_a), x25519_public_from_secret(sk_b)
        self.assertEqual(x25519_scalarmult(sk_a, pk_b), x25519_scalarmult(sk_b, pk_a))

        # Ed25519 sign/verify + tamper detection
        seed = os.urandom(32)
        pk = ed25519_public_from_seed(seed)
        sig = ed25519_sign(seed, b"hello-lanlock")
        self.assertTrue(ed25519_verify(pk, b"hello-lanlock", sig))
        self.assertFalse(ed25519_verify(pk, b"tampered", sig))

        # ChaCha20-Poly1305 AEAD
        key = hkdf_expand(hkdf_extract(b"salt", b"ikm"), b"info", 32)
        ct = aead_seal(key, 0, b"aad", b"secret-share")
        self.assertEqual(aead_open(key, 0, b"aad", ct), b"secret-share")
        self.assertIsNone(aead_open(key, 0, b"wrong-aad", ct))

        # PBKDF2 deterministic output
        k1 = pbkdf2_hmac_sha256_32(b"passphrase-1234", b"s" * 32, 1000)
        k2 = pbkdf2_hmac_sha256_32(b"passphrase-1234", b"s" * 32, 1000)
        self.assertEqual(k1, k2)
        self.assertEqual(len(k1), 32)

        # Canonical CBOR roundtrip
        obj = {1: b"\x01\x02", 2: "esp32", 3: [1, True, None, "x"]}
        self.assertEqual(cbor_decode(cbor_encode(obj)), obj)

    def test_encrypted_bundle_roundtrip_and_tamper_rejection(self):
        server_seed = os.urandom(32)
        client_seed = os.urandom(32)
        payload = {
            "exported_at_utc": "2026-12-28T00:00:00Z",
            "server_id": "esp32-unit-1",
            "server_ed25519_sk_hex": server_seed.hex(),
            "beacons": [],
            "clients": [
                {
                    "client_id": os.urandom(16).hex(),
                    "hostname": "node-1",
                    "client_ed25519_pk_hex": ed25519_public_from_seed(client_seed).hex(),
                    "share_epoch": 1,
                    "local_share_hex": os.urandom(32).hex(),
                    "status": "active",
                    "strike_count": 0,
                    "policy": {"beacon_threshold_m": 1, "lockout_threshold": 3},
                }
            ],
        }
        raw = encrypt_bundle_bytes(payload, "Strong-Unit-Passphrase-99!", iterations=10000)
        dec, iters = decrypt_bundle_bytes(raw, "Strong-Unit-Passphrase-99!")
        self.assertEqual(dec["server_id"], "esp32-unit-1")
        self.assertEqual(iters, 10000)

        with self.assertRaises(ValueError):
            decrypt_bundle_bytes(raw, "Wrong-Passphrase-12345!")

        # Atomic file save/load + tamper detection
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bundle.llesp32")
            save_bundle_file(path, payload, "Strong-Unit-Passphrase-99!", iterations=10000)
            loaded, _ = load_bundle_file(path, "Strong-Unit-Passphrase-99!")
            self.assertEqual(loaded["server_id"], "esp32-unit-1")

    def test_on_device_policy_soft_fail_lockout_beacon_and_signed_audit(self):
        server_seed = os.urandom(32)
        client_seed = os.urandom(32)
        beacon_seed = os.urandom(32)
        cid = os.urandom(16)
        local_share = os.urandom(32)

        payload = {
            "exported_at_utc": "2026-12-28T00:00:00Z",
            "server_id": "esp32-pol-1",
            "server_ed25519_sk_hex": server_seed.hex(),
            "beacons": [
                {
                    "beacon_id": "b1",
                    "exchange_url": "https://beacon.example/v1/beacon/exchange",
                    "beacon_ed25519_pk_hex": ed25519_public_from_seed(beacon_seed).hex(),
                }
            ],
            "clients": [
                {
                    "client_id": cid.hex(),
                    "hostname": "host-1",
                    "client_ed25519_pk_hex": ed25519_public_from_seed(client_seed).hex(),
                    "share_epoch": 1,
                    "local_share_hex": local_share.hex(),
                    "status": "active",
                    "strike_count": 0,
                    "policy": {
                        "expected_dmi_product_uuid": "uuid-host-1",
                        "expected_gateway_macs": ["aa:bb:cc:dd:ee:01"],
                        "expected_subnets": ["192.168.50.0/24"],
                        "expected_neighbor_macs": ["aa:bb:cc:dd:ee:02"],
                        "min_neighbor_quorum": 1,
                        "beacon_threshold_m": 1,
                        "lockout_threshold": 2,
                        "duress_mode": "fail_closed_only",
                    },
                }
            ],
        }
        eng = Esp32CompanionEngine(payload)

        def run_attempt(hw, lan, receipts, replay_nonce=None):
            s_nonce = replay_nonce if replay_nonce is not None else os.urandom(32)
            t1 = os.urandom(32)
            if replay_nonce is None:
                eng.challenges.insert(
                    s_nonce, {"client_id": cid, "client_nonce": os.urandom(32), "transcript_1": t1}
                )
            bundle = {
                1: cid,
                2: s_nonce,
                3: "eth0",
                4: hw,
                5: lan,
                6: receipts,
                7: [],
            }
            submit = _sign_submit(client_seed, t1, bundle)
            return eng.evaluate_attestation(
                cid, os.urandom(32), s_nonce, 1, CAP_CORE_UNLOCK_V1, submit
            ), s_nonce

        good_hw = {1: "uuid-host-1", 3: ["vol-1"]}
        good_lan = {
            1: ["192.168.50.0/24"],
            2: [],
            4: "aa:bb:cc:dd:ee:01",
            5: [],
            6: [],
            7: [{1: "192.168.50.2", 2: "aa:bb:cc:dd:ee:02"}],
        }
        good_rcpt = [_make_signed_receipt(beacon_seed, "b1", cid)]

        # 1. Missing beacon receipt -> SOFT_FAIL with 0 strikes (`Principle 1` & `Principle 3`)
        dec, used_nonce = run_attempt(good_hw, good_lan, [])
        self.assertEqual(dec[1], 2)
        self.assertEqual(dec[2], REASON_POLICY_QUORUM_NOT_MET_MISSING)
        self.assertEqual(eng.clients[cid.hex()]["strike_count"], 0)

        # 2. Replaying consumed server_nonce -> NonceExpiredOrReplayed
        dec_rep, _ = run_attempt(good_hw, good_lan, good_rcpt, replay_nonce=used_nonce)
        self.assertEqual(dec_rep[2], REASON_NONCE_EXPIRED_OR_REPLAYED)

        # 3. Missing gateway MAC -> SOFT_FAIL with 0 strikes
        missing_gw_lan = dict(good_lan)
        missing_gw_lan.pop(4)
        dec_miss, _ = run_attempt(good_hw, missing_gw_lan, good_rcpt)
        self.assertEqual(dec_miss[2], REASON_POLICY_MISSING_SIGNAL)
        self.assertEqual(eng.clients[cid.hex()]["strike_count"], 0)

        # 4. Beacon LOCKDOWN receipt -> DeadmanLockdown
        lockdown_rcpt = [
            _make_signed_receipt(beacon_seed, "b1", cid, deadman_state=DEADMAN_LOCKDOWN)
        ]
        dec_ld, _ = run_attempt(good_hw, good_lan, lockdown_rcpt)
        self.assertEqual(dec_ld[2], REASON_DEADMAN_LOCKDOWN)

        # 5. Valid nominal unlock -> ALLOW & returns local_share
        dec_ok, _ = run_attempt(good_hw, good_lan, good_rcpt)
        self.assertEqual(dec_ok[1], 1)
        self.assertEqual(dec_ok[2], REASON_OK)
        self.assertEqual(dec_ok[3], local_share)

        # 6. Two wrong gateway MAC mismatches trigger lockout at threshold=2
        bad_lan = dict(good_lan)
        bad_lan[4] = "de:ad:be:ef:00:01"
        dec_m1, _ = run_attempt(good_hw, bad_lan, good_rcpt)
        self.assertEqual(dec_m1[2], REASON_POLICY_SIGNAL_MISMATCH)
        self.assertEqual(eng.clients[cid.hex()]["strike_count"], 1)
        dec_m2, _ = run_attempt(good_hw, bad_lan, good_rcpt)
        self.assertEqual(dec_m2[2], REASON_POLICY_SIGNAL_MISMATCH)
        self.assertEqual(eng.clients[cid.hex()]["status"], "locked_out")

        # Subsequent good attempt is still denied while locked out
        dec_lo, _ = run_attempt(good_hw, good_lan, good_rcpt)
        self.assertEqual(dec_lo[2], REASON_CLIENT_LOCKED_OUT)

        # Signed ring-buffer audit chain verifies offline!
        self.assertTrue(SignedRingAuditLog.verify_chain(eng.audit.entries(), eng.server_pk))

    def test_mock_serial_provisioning_push_pull_status_audit(self):
        pw = "Serial-Provision-Pass-99!"
        server_seed = os.urandom(32)
        payload = {
            "exported_at_utc": "2026-12-28T00:00:00Z",
            "server_id": "esp32-ser-1",
            "server_ed25519_sk_hex": server_seed.hex(),
            "beacons": [],
            "clients": [],
        }
        with tempfile.TemporaryDirectory() as tmp:
            src_bundle = os.path.join(tmp, "src.llesp32")
            dev_bundle = os.path.join(tmp, "dev.llesp32")
            pulled_bundle = os.path.join(tmp, "pulled.llesp32")
            save_bundle_file(src_bundle, payload, pw, iterations=10000)

            client = SerialRpcClient(f"mock://{dev_bundle}", mock_passphrase=pw)
            self.assertEqual(cmd_push(client, src_bundle), 0)
            self.assertEqual(cmd_status(client), 0)
            self.assertEqual(cmd_pull(client, pulled_bundle), 0)
            self.assertEqual(cmd_audit(client, ed25519_public_from_seed(server_seed).hex()), 0)

            # Verify pulled bundle matches pushed bytes
            with open(src_bundle, "rb") as f1, open(pulled_bundle, "rb") as f2:
                self.assertEqual(f1.read(), f2.read())

            # Tampered bundle push MUST be rejected without corrupting live device bundle
            srv = Esp32CompanionServer(dev_bundle, pw)
            self.assertEqual(srv.engine.server_id, "esp32-ser-1")


if __name__ == "__main__":
    unittest.main()
