"""Deterministic canonical CBOR (RFC 8949 §4.2) and 8-byte `LL` wire framing for ESP32."""

import struct

from lanlock_crypto import aead_open, aead_seal

FRAME_MAGIC = b"LL"
PROTO_VER_MAJ = 1
PROTO_VER_MIN = 0
HEADER_LEN = 8
MAX_PAYLOAD_LEN = 16384
FLAG_ENCRYPTED = 0x01

MSG_CLIENT_HELLO = 0x01
MSG_SERVER_CHALLENGE = 0x02
MSG_ATTESTATION_SUBMIT = 0x03
MSG_UNLOCK_DECISION = 0x04
MSG_PROTOCOL_ERROR = 0x7F

CAP_CORE_UNLOCK_V1 = 0x00000001
CAP_DURESS_TOKENS = 0x00000004

REASON_OK = 0
REASON_VERSION_INCOMPATIBLE = 100
REASON_CAPABILITY_MISMATCH = 101
REASON_MALFORMED_FRAME = 102
REASON_AUTH_FAILED = 200
REASON_NONCE_EXPIRED_OR_REPLAYED = 201
REASON_UNKNOWN_CLIENT = 202
REASON_EPOCH_MISMATCH = 203
REASON_POLICY_MISSING_SIGNAL = 300
REASON_POLICY_SIGNAL_MISMATCH = 301
REASON_POLICY_QUORUM_NOT_MET_MISSING = 302
REASON_POLICY_QUORUM_NOT_MET_MISMATCH = 303
REASON_CLIENT_LOCKED_OUT = 310
REASON_CLIENT_REVOKED = 311
REASON_RATE_LIMITED = 312
REASON_DEADMAN_LOCKDOWN = 320
REASON_HOSTILE_INDICATOR_CONFIRMED = 330
REASON_ADMIN_PANIC_ACTIVE = 331


def _cbor_head(major: int, val: int) -> bytes:
    m = major << 5
    if val < 24:
        return bytes([m | val])
    if val < 0x100:
        return bytes([m | 24, val])
    if val < 0x10000:
        return bytes([m | 25]) + struct.pack(">H", val)
    if val < 0x100000000:
        return bytes([m | 26]) + struct.pack(">I", val)
    return bytes([m | 27]) + struct.pack(">Q", val)


def cbor_encode(obj) -> bytes:
    if obj is None:
        return b"\xf6"
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        if obj < 0:
            raise ValueError("negative integers unused in LAN Lock v1")
        return _cbor_head(0, obj)
    if isinstance(obj, (bytes, bytearray)):
        b = bytes(obj)
        return _cbor_head(2, len(b)) + b
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        return _cbor_head(3, len(b)) + b
    if isinstance(obj, list):
        return _cbor_head(4, len(obj)) + b"".join(cbor_encode(x) for x in obj)
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0])
        return _cbor_head(5, len(items)) + b"".join(
            cbor_encode(k) + cbor_encode(v) for k, v in items
        )
    raise TypeError("unsupported CBOR type")


def _cbor_read_arg(buf: bytes, pos: int, ai: int):
    if ai < 24:
        return ai, pos
    if ai == 24:
        return buf[pos], pos + 1
    if ai == 25:
        return struct.unpack(">H", buf[pos : pos + 2])[0], pos + 2
    if ai == 26:
        return struct.unpack(">I", buf[pos : pos + 4])[0], pos + 4
    if ai == 27:
        return struct.unpack(">Q", buf[pos : pos + 8])[0], pos + 8
    raise ValueError("unsupported CBOR additional info")


def _cbor_decode_at(buf: bytes, pos: int):
    b = buf[pos]
    pos += 1
    major = b >> 5
    ai = b & 0x1F
    if major == 0:
        return _cbor_read_arg(buf, pos, ai)
    if major == 2:
        n, pos = _cbor_read_arg(buf, pos, ai)
        return buf[pos : pos + n], pos + n
    if major == 3:
        n, pos = _cbor_read_arg(buf, pos, ai)
        return buf[pos : pos + n].decode("utf-8"), pos + n
    if major == 4:
        n, pos = _cbor_read_arg(buf, pos, ai)
        arr = []
        for _ in range(n):
            v, pos = _cbor_decode_at(buf, pos)
            arr.append(v)
        return arr, pos
    if major == 5:
        n, pos = _cbor_read_arg(buf, pos, ai)
        d = {}
        for _ in range(n):
            k, pos = _cbor_decode_at(buf, pos)
            v, pos = _cbor_decode_at(buf, pos)
            d[k] = v
        return d, pos
    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai == 22:
            return None, pos
    raise ValueError("unsupported CBOR major/ai")


def cbor_decode(buf: bytes):
    val, pos = _cbor_decode_at(buf, 0)
    if pos != len(buf):
        raise ValueError("trailing bytes in CBOR")
    return val


def recv_exact(conn, n: int) -> bytes:
    chunks = []
    rem = n
    while rem > 0:
        chunk = conn.recv(rem)
        if not chunk:
            raise EOFError("unexpected EOF")
        chunks.append(chunk)
        rem -= len(chunk)
    return b"".join(chunks)


def read_frame(conn):
    hdr = recv_exact(conn, HEADER_LEN)
    if hdr[:2] != FRAME_MAGIC:
        raise ValueError("invalid frame magic")
    ver_maj, ver_min, msg_type, flags, plen = struct.unpack(">BBBBH", hdr[2:])
    if plen > MAX_PAYLOAD_LEN:
        raise ValueError("frame payload exceeds 16 KiB")
    payload = recv_exact(conn, plen) if plen else b""
    return (ver_maj, ver_min, msg_type, flags, hdr, payload)


def pack_plain_frame(msg_type: int, cbor_payload: bytes, ver_maj: int = PROTO_VER_MAJ) -> bytes:
    if len(cbor_payload) > MAX_PAYLOAD_LEN:
        raise ValueError("payload exceeds 16 KiB")
    hdr = FRAME_MAGIC + struct.pack(
        ">BBBBH", ver_maj, PROTO_VER_MIN, msg_type, 0, len(cbor_payload)
    )
    return hdr + cbor_payload


def pack_encrypted_frame(msg_type: int, key: bytes, seq: int, plaintext: bytes) -> bytes:
    ct_len = len(plaintext) + 16
    if ct_len > MAX_PAYLOAD_LEN:
        raise ValueError("encrypted payload exceeds 16 KiB")
    hdr = FRAME_MAGIC + struct.pack(
        ">BBBBH", PROTO_VER_MAJ, PROTO_VER_MIN, msg_type, FLAG_ENCRYPTED, ct_len
    )
    ct = aead_seal(key, seq, hdr, plaintext)
    return hdr + ct


def open_encrypted_frame(key: bytes, seq: int, hdr: bytes, payload: bytes):
    return aead_open(key, seq, hdr, payload)
