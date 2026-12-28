"""On-device ESP32 core policy evaluator, bounded anti-replay challenge cache,
tiered lockout strikes, and Ed25519-signed ring-buffered audit log (`FR-045`).

Enforces Constitution Principles 1-3:
- Never stores standalone full LUKS keys (releases ONLY `local_share`)
- Missing/transient signals return SOFT_FAIL (zero strike increment, zero duress)
- Mismatches increment `strike_count` and latch `locked_out` at `lockout_threshold`
- Verified signed off-site beacon receipts are required (`>= beacon_threshold_m`)
- Replay-protected duress directives only execute if explicitly opted in
"""

import hashlib
import json
import struct
import time

from lanlock_cbor import (
    REASON_ADMIN_PANIC_ACTIVE,
    REASON_AUTH_FAILED,
    REASON_CLIENT_LOCKED_OUT,
    REASON_CLIENT_REVOKED,
    REASON_DEADMAN_LOCKDOWN,
    REASON_EPOCH_MISMATCH,
    REASON_HOSTILE_INDICATOR_CONFIRMED,
    REASON_NONCE_EXPIRED_OR_REPLAYED,
    REASON_OK,
    REASON_POLICY_MISSING_SIGNAL,
    REASON_POLICY_QUORUM_NOT_MET_MISMATCH,
    REASON_POLICY_QUORUM_NOT_MET_MISSING,
    REASON_POLICY_SIGNAL_MISMATCH,
    REASON_UNKNOWN_CLIENT,
    cbor_encode,
)
from lanlock_crypto import ed25519_public_from_seed, ed25519_sign, ed25519_verify

DEADMAN_ARMED_OK = 1
DEADMAN_LOCKDOWN = 2
DEADMAN_PANIC_DURESS = 3


def _monotonic_ms() -> int:
    if hasattr(time, "ticks_ms"):
        return int(time.ticks_ms())
    return int(time.monotonic() * 1000)


class BoundedChallengeCache:
    """Single-use monotonic challenge store bounded for ESP32 SRAM."""

    def __init__(self, max_entries: int = 16, ttl_ms: int = 30000):
        self.max_entries = max_entries
        self.ttl_ms = ttl_ms
        self._items = {}  # server_nonce_bytes -> (created_ms, record)

    def _prune(self, now_ms: int):
        expired = [k for k, (ts, _) in self._items.items() if now_ms - ts > self.ttl_ms]
        for k in expired:
            del self._items[k]

    def insert(self, nonce: bytes, record: dict):
        now_ms = _monotonic_ms()
        self._prune(now_ms)
        if len(self._items) >= self.max_entries:
            oldest_key = min(self._items.items(), key=lambda kv: kv[1][0])[0]
            del self._items[oldest_key]
        self._items[nonce] = (now_ms, record)

    def consume(self, nonce: bytes):
        now_ms = _monotonic_ms()
        self._prune(now_ms)
        entry = self._items.pop(nonce, None)
        if entry is None:
            return None
        ts, rec = entry
        if now_ms - ts > self.ttl_ms:
            return None
        return rec


class SignedRingAuditLog:
    """Bounded in-RAM hash-chained + Ed25519-signed audit ring buffer (flash-wear friendly)."""

    def __init__(self, server_seed: bytes, capacity: int = 64):
        self._seed = server_seed
        self._pk = ed25519_public_from_seed(server_seed)
        self.capacity = capacity
        self._seq = 0
        self._prev_hash = "00" * 32
        self._entries = []

    def record(self, client_id_hex, outcome: str, reason_code: int, detail: str = ""):
        self._seq += 1
        entry = {
            "seq": self._seq,
            "client_id": client_id_hex,
            "outcome": outcome,
            "reason_code": int(reason_code),
            "monotonic_ms": _monotonic_ms(),
            "detail": detail,
            "prev_hash_hex": self._prev_hash,
        }
        canonical = json.dumps(entry, sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(b"lanlock-esp32-audit-v1:" + canonical).digest()
        entry["entry_hash_hex"] = digest.hex()
        entry["sig_hex"] = ed25519_sign(self._seed, digest).hex()
        self._prev_hash = entry["entry_hash_hex"]
        self._entries.append(entry)
        if len(self._entries) > self.capacity:
            self._entries.pop(0)
        return entry

    def entries(self) -> list:
        return list(self._entries)

    @staticmethod
    def verify_chain(entries: list, server_pk: bytes) -> bool:
        prev = None
        for ev in entries:
            if prev is not None and ev["prev_hash_hex"] != prev:
                return False
            body = {
                "seq": ev["seq"],
                "client_id": ev["client_id"],
                "outcome": ev["outcome"],
                "reason_code": ev["reason_code"],
                "monotonic_ms": ev["monotonic_ms"],
                "detail": ev["detail"],
                "prev_hash_hex": ev["prev_hash_hex"],
            }
            canonical = json.dumps(body, sort_keys=True).encode("utf-8")
            digest = hashlib.sha256(b"lanlock-esp32-audit-v1:" + canonical).digest()
            if digest.hex() != ev["entry_hash_hex"]:
                return False
            if not ed25519_verify(server_pk, digest, bytes.fromhex(ev["sig_hex"])):
                return False
            prev = ev["entry_hash_hex"]
        return True


def verify_beacon_context_receipt(beacon_pk: bytes, client_id_bytes: bytes, receipt: dict) -> bool:
    """Verify `SignedBeaconContextReceipt` matching `lanlock-proto::handshake::ext_context_digest`."""
    beacon_id = receipt.get(1, "")
    client_nonce = receipt.get(2, b"")
    beacon_nonce = receipt.get(3, b"")
    obs_ip = receipt.get(4, "")
    obs_asn = int(receipt.get(5, 0))
    deadman_state = int(receipt.get(6, 0))
    sig = receipt.get(7, b"")
    if len(client_nonce) != 32 or len(beacon_nonce) != 32 or len(sig) != 64:
        return False
    digest = hashlib.sha256(
        b"lanlock-v1-ext-ctx"
        + client_id_bytes
        + client_nonce
        + beacon_nonce
        + beacon_id.encode("utf-8")
        + obs_ip.encode("utf-8")
        + struct.pack(">I", obs_asn)
        + bytes([deadman_state])
    ).digest()
    return ed25519_verify(beacon_pk, digest, sig)


def sign_duress_token(
    server_seed: bytes,
    action_code: int,
    client_id_bytes: bytes,
    client_nonce: bytes,
    server_nonce: bytes,
    token_epoch: int,
) -> dict:
    unsigned = cbor_encode(
        {
            1: action_code,
            2: client_id_bytes,
            3: client_nonce,
            4: server_nonce,
            5: token_epoch,
        }
    )
    digest = hashlib.sha256(b"lanlock-v1-duress" + unsigned).digest()
    sig = ed25519_sign(server_seed, digest)
    return {
        1: action_code,
        2: client_id_bytes,
        3: client_nonce,
        4: server_nonce,
        5: token_epoch,
        6: sig,
    }


def _norm(s):
    return s.strip().lower() if isinstance(s, str) else ""


class Esp32CompanionEngine:
    """Stateful on-device `CORE_UNLOCK_V1` policy evaluator (`FR-045`)."""

    def __init__(self, payload: dict, on_durable_change=None):
        self.payload = payload
        self.server_id = payload["server_id"]
        self.server_seed = bytes.fromhex(payload["server_ed25519_sk_hex"])
        self.server_pk = ed25519_public_from_seed(self.server_seed)
        self.beacons = {
            b["beacon_id"]: bytes.fromhex(b["beacon_ed25519_pk_hex"])
            for b in payload.get("beacons", [])
        }
        self.clients = {c["client_id"].lower(): c for c in payload.get("clients", [])}
        self.challenges = BoundedChallengeCache()
        self.audit = SignedRingAuditLog(self.server_seed)
        self._on_durable_change = on_durable_change
        self._token_epoch = 1

    def _persist_durable(self):
        if self._on_durable_change is not None:
            self._on_durable_change(self.payload)

    def _record_mismatch_strike(self, client_rec: dict) -> bool:
        threshold = max(1, int(client_rec.get("policy", {}).get("lockout_threshold", 5)))
        client_rec["strike_count"] = int(client_rec.get("strike_count", 0)) + 1
        locked = False
        if client_rec["strike_count"] >= threshold and client_rec.get("status") != "revoked":
            client_rec["status"] = "locked_out"
            locked = True
        self._persist_durable()
        return locked

    def evaluate_attestation(
        self,
        client_id_bytes: bytes,
        client_nonce: bytes,
        expected_server_nonce: bytes,
        share_epoch: int,
        negotiated_caps: int,
        submit: dict,
    ) -> dict:
        cid_hex = client_id_bytes.hex().lower()
        bundle = submit.get(1)
        client_sig = submit.get(2, b"")
        if not isinstance(bundle, dict):
            self.audit.record(cid_hex, "deny_malformed", REASON_AUTH_FAILED)
            return {1: 2, 2: REASON_AUTH_FAILED}

        pending = self.challenges.consume(bundle.get(2, b""))
        if (
            pending is None
            or bundle.get(2) != expected_server_nonce
            or pending["client_id"] != client_id_bytes
            or bundle.get(1) != client_id_bytes
        ):
            self.audit.record(cid_hex, "deny_replay", REASON_NONCE_EXPIRED_OR_REPLAYED)
            return {1: 2, 2: REASON_NONCE_EXPIRED_OR_REPLAYED, 5: 1}

        client_rec = self.clients.get(cid_hex)
        if client_rec is None:
            self.audit.record(cid_hex, "deny_unknown_client", REASON_UNKNOWN_CLIENT)
            return {1: 2, 2: REASON_UNKNOWN_CLIENT}

        # Verify client Ed25519 signature over transcript_1 || attestation_bundle
        client_pk = bytes.fromhex(client_rec["client_ed25519_pk_hex"])
        bundle_cbor = cbor_encode(bundle)
        attest_digest = hashlib.sha256(
            b"lanlock-v1-c-attest" + pending["transcript_1"] + bundle_cbor
        ).digest()
        if not ed25519_verify(client_pk, attest_digest, client_sig):
            self._record_mismatch_strike(client_rec)
            self.audit.record(cid_hex, "deny_auth_failed", REASON_AUTH_FAILED)
            return {1: 2, 2: REASON_AUTH_FAILED}

        status = client_rec.get("status", "active")
        if status == "revoked":
            self.audit.record(cid_hex, "deny_revoked", REASON_CLIENT_REVOKED)
            return {1: 2, 2: REASON_CLIENT_REVOKED}
        if status == "locked_out":
            self.audit.record(cid_hex, "deny_locked_out", REASON_CLIENT_LOCKED_OUT)
            return {1: 2, 2: REASON_CLIENT_LOCKED_OUT}

        if int(share_epoch) != int(client_rec["share_epoch"]):
            self.audit.record(cid_hex, "deny_epoch", REASON_EPOCH_MISMATCH)
            return {1: 2, 2: REASON_EPOCH_MISMATCH}

        pol = client_rec.get("policy", {})
        hw = bundle.get(4, {}) if isinstance(bundle.get(4), dict) else {}
        lan = bundle.get(5, {}) if isinstance(bundle.get(5), dict) else {}
        receipts = bundle.get(6, []) if isinstance(bundle.get(6), list) else []

        # 1. Hardware identity verification
        exp_dmi = pol.get("expected_dmi_product_uuid")
        if exp_dmi:
            obs_dmi = hw.get(1)
            if not obs_dmi:
                self.audit.record(cid_hex, "soft_fail_hw_missing", REASON_POLICY_MISSING_SIGNAL)
                return {1: 2, 2: REASON_POLICY_MISSING_SIGNAL, 5: 3, 6: [1]}
            if _norm(obs_dmi) != _norm(exp_dmi):
                self._record_mismatch_strike(client_rec)
                self.audit.record(cid_hex, "deny_hw_mismatch", REASON_POLICY_SIGNAL_MISMATCH)
                return {1: 2, 2: REASON_POLICY_SIGNAL_MISMATCH, 6: [1]}

        exp_board = pol.get("expected_dmi_board_serial")
        if exp_board:
            obs_board = hw.get(2)
            if not obs_board:
                self.audit.record(cid_hex, "soft_fail_board_missing", REASON_POLICY_MISSING_SIGNAL)
                return {1: 2, 2: REASON_POLICY_MISSING_SIGNAL, 5: 3, 6: [1]}
            if _norm(obs_board) != _norm(exp_board):
                self._record_mismatch_strike(client_rec)
                self.audit.record(cid_hex, "deny_board_mismatch", REASON_POLICY_SIGNAL_MISMATCH)
                return {1: 2, 2: REASON_POLICY_SIGNAL_MISMATCH, 6: [1]}

        exp_nics = [_norm(m) for m in pol.get("expected_nic_macs", []) if m]
        if exp_nics:
            obs_nic = _norm(hw.get(4))
            if not obs_nic:
                self.audit.record(cid_hex, "soft_fail_nic_missing", REASON_POLICY_MISSING_SIGNAL)
                return {1: 2, 2: REASON_POLICY_MISSING_SIGNAL, 5: 3, 6: [1]}
            if obs_nic not in exp_nics:
                self._record_mismatch_strike(client_rec)
                self.audit.record(cid_hex, "deny_nic_mismatch", REASON_POLICY_SIGNAL_MISMATCH)
                return {1: 2, 2: REASON_POLICY_SIGNAL_MISMATCH, 6: [1]}

        # 2. Check explicit hostile indicators (only escalate to duress if explicitly opted in!)
        obs_gw_mac = _norm(lan.get(4))
        obs_subnets = [_norm(s) for s in (lan.get(1, []) + lan.get(2, []))]
        hostile_hits = 0
        if obs_gw_mac and obs_gw_mac in [_norm(x) for x in pol.get("hostile_gateway_macs", [])]:
            hostile_hits += 1
        hostile_subs = [_norm(x) for x in pol.get("hostile_subnets", [])]
        if any(s in hostile_subs for s in obs_subnets):
            hostile_hits += 1

        # 3. Signed off-site beacon receipt verification (Principle 1 + FR-045)
        valid_receipts = 0
        beacon_lockdown = False
        beacon_panic = False
        hostile_asns = [str(a).strip() for a in pol.get("hostile_asns", [])]
        for r in receipts:
            if not isinstance(r, dict):
                continue
            bid = r.get(1, "")
            bpk = self.beacons.get(bid)
            if bpk is None:
                continue
            if not verify_beacon_context_receipt(bpk, client_id_bytes, r):
                continue
            if str(r.get(5, "")) in hostile_asns:
                hostile_hits += 1
            dstate = int(r.get(6, 0))
            if dstate == DEADMAN_PANIC_DURESS:
                beacon_panic = True
            elif dstate == DEADMAN_LOCKDOWN:
                beacon_lockdown = True
            elif dstate == DEADMAN_ARMED_OK:
                valid_receipts += 1

        if beacon_panic:
            self.audit.record(cid_hex, "deny_beacon_panic", REASON_ADMIN_PANIC_ACTIVE)
            return self._duress_or_deny(
                client_rec,
                client_id_bytes,
                client_nonce,
                expected_server_nonce,
                negotiated_caps,
                REASON_ADMIN_PANIC_ACTIVE,
                explicit_panic=True,
            )
        if beacon_lockdown:
            self.audit.record(cid_hex, "deny_deadman_lockdown", REASON_DEADMAN_LOCKDOWN)
            return {1: 2, 2: REASON_DEADMAN_LOCKDOWN, 6: [4]}

        if hostile_hits > 0:
            self._record_mismatch_strike(client_rec)
            self.audit.record(cid_hex, "deny_hostile", REASON_HOSTILE_INDICATOR_CONFIRMED)
            return self._duress_or_deny(
                client_rec,
                client_id_bytes,
                client_nonce,
                expected_server_nonce,
                negotiated_caps,
                REASON_HOSTILE_INDICATOR_CONFIRMED,
                explicit_panic=False,
                hostile_hits=hostile_hits,
            )

        # 4. LAN gateway / subnet / neighbor quorum checks
        exp_gws = [_norm(g) for g in pol.get("expected_gateway_macs", []) if g]
        if exp_gws:
            if not obs_gw_mac:
                self.audit.record(cid_hex, "soft_fail_gw_missing", REASON_POLICY_MISSING_SIGNAL)
                return {1: 2, 2: REASON_POLICY_MISSING_SIGNAL, 5: 3, 6: [2]}
            if obs_gw_mac not in exp_gws:
                self._record_mismatch_strike(client_rec)
                self.audit.record(cid_hex, "deny_gw_mismatch", REASON_POLICY_SIGNAL_MISMATCH)
                return {1: 2, 2: REASON_POLICY_SIGNAL_MISMATCH, 6: [2]}

        exp_subs = [_norm(s) for s in pol.get("expected_subnets", []) if s]
        if exp_subs:
            if not obs_subnets:
                self.audit.record(cid_hex, "soft_fail_subnet_missing", REASON_POLICY_MISSING_SIGNAL)
                return {1: 2, 2: REASON_POLICY_MISSING_SIGNAL, 5: 3, 6: [2]}
            if not any(s in exp_subs for s in obs_subnets):
                self._record_mismatch_strike(client_rec)
                self.audit.record(cid_hex, "deny_subnet_mismatch", REASON_POLICY_SIGNAL_MISMATCH)
                return {1: 2, 2: REASON_POLICY_SIGNAL_MISMATCH, 6: [2]}

        min_neighbors = int(pol.get("min_neighbor_quorum", 0))
        exp_neighbors = [_norm(m) for m in pol.get("expected_neighbor_macs", []) if m]
        if min_neighbors > 0 and exp_neighbors:
            peers = lan.get(7, []) if isinstance(lan.get(7), list) else []
            if not peers:
                self.audit.record(
                    cid_hex, "soft_fail_neighbors_missing", REASON_POLICY_QUORUM_NOT_MET_MISSING
                )
                return {1: 2, 2: REASON_POLICY_QUORUM_NOT_MET_MISSING, 5: 3, 6: [2]}
            matched = sum(
                1 for p in peers if isinstance(p, dict) and _norm(p.get(2)) in exp_neighbors
            )
            if matched < min_neighbors:
                self._record_mismatch_strike(client_rec)
                self.audit.record(
                    cid_hex, "deny_neighbors_mismatch", REASON_POLICY_QUORUM_NOT_MET_MISMATCH
                )
                return {1: 2, 2: REASON_POLICY_QUORUM_NOT_MET_MISMATCH, 6: [2]}

        # 5. Require off-site beacon receipt threshold (Principle 1: never unlock on LAN alone!)
        req_beacons = max(1, int(pol.get("beacon_threshold_m", 1)))
        if valid_receipts < req_beacons:
            self.audit.record(
                cid_hex, "soft_fail_beacon_missing", REASON_POLICY_QUORUM_NOT_MET_MISSING
            )
            return {1: 2, 2: REASON_POLICY_QUORUM_NOT_MET_MISSING, 5: 3, 6: [3]}

        # 6. ALLOW — reset strikes if needed and release ONLY local_share
        if int(client_rec.get("strike_count", 0)) > 0:
            client_rec["strike_count"] = 0
            self._persist_durable()
        self.audit.record(cid_hex, "allow_release_share", REASON_OK)
        local_share = bytes.fromhex(client_rec["local_share_hex"])
        return {1: 1, 2: REASON_OK, 3: local_share, 4: int(share_epoch)}

    def _duress_or_deny(
        self,
        client_rec: dict,
        client_id_bytes: bytes,
        client_nonce: bytes,
        server_nonce: bytes,
        negotiated_caps: int,
        reason_code: int,
        explicit_panic: bool,
        hostile_hits: int = 0,
    ) -> dict:
        mode = client_rec.get("policy", {}).get("duress_mode", "fail_closed_only")
        if mode == "fail_closed_only":
            return {1: 2, 2: reason_code, 6: [3]}
        if mode == "wipe_all_slots" and not explicit_panic and hostile_hits < 2:
            # Multi-factor confirmed hostile gate (Principle 3)
            return {1: 2, 2: reason_code, 6: [3]}
        action_code = 2 if mode == "wipe_all_slots" else 1
        self._token_epoch += 1
        tok = sign_duress_token(
            self.server_seed,
            action_code,
            client_id_bytes,
            client_nonce,
            server_nonce,
            self._token_epoch,
        )
        client_rec["status"] = "revoked"
        self._persist_durable()
        return {1: 3, 2: reason_code, 7: tok}
