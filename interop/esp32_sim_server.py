#!/usr/bin/env python3
"""Minimal zero-dependency pure-Python LAN Lock v1 constrained-server reference responder.

Implements ONLY the mandatory `CORE_UNLOCK_V1` (0x0001) profile over TCP:
- Fixed 8-byte binary frame header (`magic="LL"`, version 1.0, max 16 KiB payload)
- Deterministic canonical CBOR (RFC 8949 Section 4.2) with integer map keys
- Self-contained RFC 8032 (Ed25519), RFC 7748 (X25519), RFC 8439 (ChaCha20-Poly1305),
  and RFC 5869 (HKDF-SHA256) using only Python standard library (`hashlib`, `hmac`,
  `struct`, `socket`, `os`, `json`) so the exact protocol logic is MicroPython/ESP32-portable.
- Zero Web UI, zero management endpoints, and zero `BEACON_RELAY`.
"""

import argparse
import hashlib
import hmac
import json
import os
import socket
import struct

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

REASON_OK = 0
REASON_VERSION_INCOMPATIBLE = 100
REASON_CAPABILITY_MISMATCH = 101
REASON_MALFORMED_FRAME = 102
REASON_AUTH_FAILED = 200
REASON_UNKNOWN_CLIENT = 202
REASON_EPOCH_MISMATCH = 203


# ==================== Pure-Python RFC 7748 X25519 ====================

P25519 = (1 << 255) - 19


def _cswap(swap, x2, x3):
    dummy = swap * (x2 ^ x3)
    return x2 ^ dummy, x3 ^ dummy


def x25519_scalarmult(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    k_arr = bytearray(scalar_bytes)
    k_arr[0] &= 248
    k_arr[31] &= 127
    k_arr[31] |= 64
    k = int.from_bytes(k_arr, "little")

    u_arr = bytearray(u_bytes)
    u_arr[31] &= 127
    x1 = int.from_bytes(u_arr, "little") % P25519

    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt

        a = (x2 + z2) % P25519
        aa = (a * a) % P25519
        b = (x2 - z2) % P25519
        bb = (b * b) % P25519
        e = (aa - bb) % P25519
        c = (x3 + z3) % P25519
        d = (x3 - z3) % P25519
        da = (d * a) % P25519
        cb = (c * b) % P25519
        x3 = pow((da + cb) % P25519, 2, P25519)
        z3 = (x1 * pow((da - cb) % P25519, 2, P25519)) % P25519
        x2 = (aa * bb) % P25519
        z2 = (e * (aa + 121665 * e)) % P25519

    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    res = (x2 * pow(z2, P25519 - 2, P25519)) % P25519
    return res.to_bytes(32, "little")


def x25519_public_from_secret(sk: bytes) -> bytes:
    base = bytes([9]) + bytes(31)
    return x25519_scalarmult(sk, base)


# ==================== Pure-Python RFC 8032 Ed25519 ====================

ED_L = (1 << 252) + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, P25519 - 2, P25519)) % P25519
ED_I = pow(2, (P25519 - 1) // 4, P25519)


def _ed_recover_x(y: int, sign: int):
    if y >= P25519:
        return None
    x2 = ((y * y - 1) * pow(ED_D * y * y + 1, P25519 - 2, P25519)) % P25519
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P25519 + 3) // 8, P25519)
    if (x * x - x2) % P25519 != 0:
        x = (x * ED_I) % P25519
    if (x * x - x2) % P25519 != 0:
        return None
    if (x & 1) != sign:
        x = P25519 - x
    return x


ED_BY = (4 * pow(5, P25519 - 2, P25519)) % P25519
ED_BX = _ed_recover_x(ED_BY, 0)
ED_B = (ED_BX, ED_BY, 1, (ED_BX * ED_BY) % P25519)
ED_ZERO = (0, 1, 1, 0)


def _ed_point_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % P25519
    b = ((y1 + x1) * (y2 + x2)) % P25519
    c = (2 * ED_D * t1 * t2) % P25519
    d = (2 * z1 * z2) % P25519
    e = (b - a) % P25519
    f = (d - c) % P25519
    g = (d + c) % P25519
    h = (b + a) % P25519
    return (
        (e * f) % P25519,
        (g * h) % P25519,
        (f * g) % P25519,
        (e * h) % P25519,
    )


def _ed_point_mul(s: int, p):
    q = ED_ZERO
    while s > 0:
        if s & 1:
            q = _ed_point_add(q, p)
        p = _ed_point_add(p, p)
        s >>= 1
    return q


def _ed_point_eq(p, q) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return ((x1 * z2 - x2 * z1) % P25519 == 0) and ((y1 * z2 - y2 * z1) % P25519 == 0)


def _ed_encode_point(p) -> bytes:
    x, y, z, _ = p
    zi = pow(z, P25519 - 2, P25519)
    x = (x * zi) % P25519
    y = (y * zi) % P25519
    out = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        out[31] |= 0x80
    return bytes(out)


def _ed_decode_point(b: bytes):
    if len(b) != 32:
        return None
    y_bytes = bytearray(b)
    sign = (y_bytes[31] >> 7) & 1
    y_bytes[31] &= 0x7F
    y = int.from_bytes(y_bytes, "little")
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % P25519)


def ed25519_public_from_seed(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a_arr = bytearray(h[:32])
    a_arr[0] &= 248
    a_arr[31] &= 127
    a_arr[31] |= 64
    a = int.from_bytes(a_arr, "little")
    return _ed_encode_point(_ed_point_mul(a, ED_B))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a_arr = bytearray(h[:32])
    a_arr[0] &= 248
    a_arr[31] &= 127
    a_arr[31] |= 64
    a = int.from_bytes(a_arr, "little")
    prefix = h[32:]
    pk = _ed_encode_point(_ed_point_mul(a, ED_B))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % ED_L
    r_enc = _ed_encode_point(_ed_point_mul(r, ED_B))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + msg).digest(), "little") % ED_L
    s = (r + k * a) % ED_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != 32 or len(sig) != 64:
        return False
    a_pt = _ed_decode_point(pk)
    r_pt = _ed_decode_point(sig[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % ED_L
    lhs = _ed_point_mul(s, ED_B)
    rhs = _ed_point_add(r_pt, _ed_point_mul(k, a_pt))
    return _ed_point_eq(lhs, rhs)


# ==================== Pure-Python RFC 8439 ChaCha20-Poly1305 ====================


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qround(st, a, b, c, d):
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF
    st[d] = _rotl32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF
    st[b] = _rotl32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF
    st[d] = _rotl32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF
    st[b] = _rotl32(st[b] ^ st[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = list(
        struct.unpack("<4I8II3I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce)
    )
    working = state[:]
    for _ in range(10):
        _qround(working, 0, 4, 8, 12)
        _qround(working, 1, 5, 9, 13)
        _qround(working, 2, 6, 10, 14)
        _qround(working, 3, 7, 11, 15)
        _qround(working, 0, 5, 10, 15)
        _qround(working, 1, 6, 11, 12)
        _qround(working, 2, 7, 8, 13)
        _qround(working, 3, 4, 9, 14)
    out = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    blk_idx = 0
    for off in range(0, len(data), 64):
        ks = _chacha20_block(key, counter + blk_idx, nonce)
        chunk = data[off : off + 64]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
        blk_idx += 1
    return bytes(out)


def _poly1305_mac(otk: bytes, data: bytes) -> bytes:
    r = int.from_bytes(otk[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(otk[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(data), 16):
        block = data[i : i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    rem = len(b) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def aead_seal(key: bytes, seq: int, aad: bytes, plaintext: bytes) -> bytes:
    nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    tag = _poly1305_mac(otk, mac_data)
    return ct + tag


def aead_open(key: bytes, seq: int, aad: bytes, ciphertext_with_tag: bytes):
    if len(ciphertext_with_tag) < 16:
        return None
    ct, tag = ciphertext_with_tag[:-16], ciphertext_with_tag[-16:]
    nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    expected = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(tag, expected):
        return None
    return _chacha20_xor(key, 1, nonce, ct)


# ==================== RFC 5869 HKDF-SHA256 ====================


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    ctr = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([ctr]), hashlib.sha256).digest()
        out += t
        ctr += 1
    return out[:length]


# ==================== Minimal Canonical CBOR Codec ====================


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
            raise ValueError("negative ints unused in LAN Lock v1")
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
    raise TypeError(f"unsupported CBOR type: {type(obj)}")


def cbor_decode(buf: bytes):
    val, pos = _cbor_decode_at(buf, 0)
    if pos != len(buf):
        raise ValueError("trailing bytes in CBOR")
    return val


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
    raise ValueError(f"unsupported CBOR major={major} ai={ai}")


# ==================== Wire Framing & Constrained CORE_UNLOCK_V1 Responder ====================


def recv_exact(conn: socket.socket, n: int) -> bytes:
    chunks = []
    rem = n
    while rem > 0:
        chunk = conn.recv(rem)
        if not chunk:
            raise EOFError("unexpected EOF")
        chunks.append(chunk)
        rem -= len(chunk)
    return b"".join(chunks)


def read_frame(conn: socket.socket):
    hdr = recv_exact(conn, HEADER_LEN)
    if hdr[:2] != FRAME_MAGIC:
        raise ValueError("invalid magic")
    ver_maj, ver_min, msg_type, flags, plen = struct.unpack(">BBBBH", hdr[2:])
    if plen > MAX_PAYLOAD_LEN:
        raise ValueError("frame too large")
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
    hdr = FRAME_MAGIC + struct.pack(
        ">BBBBH", PROTO_VER_MAJ, PROTO_VER_MIN, msg_type, FLAG_ENCRYPTED, ct_len
    )
    ct = aead_seal(key, seq, hdr, plaintext)
    return hdr + ct


def handle_client(conn: socket.socket, cfg: dict):
    server_seed = bytes.fromhex(cfg["server_sk_hex"])
    server_id = cfg["server_id"]
    clients = cfg["clients"]
    force_ver_maj = int(cfg.get("force_version_major", PROTO_VER_MAJ))

    try:
        ver_maj, _ver_min, msg_type, flags, hdr, payload = read_frame(conn)
    except Exception:
        return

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
    requested_caps = hello[4]
    share_epoch = hello[5]

    negotiated_caps = requested_caps & CAP_CORE_UNLOCK_V1
    if (negotiated_caps & CAP_CORE_UNLOCK_V1) == 0:
        err = cbor_encode({1: REASON_CAPABILITY_MISMATCH, 2: "CORE_UNLOCK_V1 required"})
        conn.sendall(pack_plain_frame(MSG_PROTOCOL_ERROR, err))
        return

    s_eph_sk = os.urandom(32)
    s_eph_pk = x25519_public_from_secret(s_eph_sk)
    server_nonce = os.urandom(32)

    unsigned_chal = cbor_encode({1: server_id, 2: s_eph_pk, 3: server_nonce, 4: negotiated_caps})
    chal_digest = hashlib.sha256(b"lanlock-v1-s-chal" + raw_hello + unsigned_chal).digest()
    server_sig = ed25519_sign(server_seed, chal_digest)
    chal_cbor = cbor_encode(
        {1: server_id, 2: s_eph_pk, 3: server_nonce, 4: negotiated_caps, 5: server_sig}
    )
    raw_chal = pack_plain_frame(MSG_SERVER_CHALLENGE, chal_cbor, ver_maj=force_ver_maj)
    conn.sendall(raw_chal)
    if force_ver_maj != PROTO_VER_MAJ:
        return

    shared = x25519_scalarmult(s_eph_sk, client_eph_pk)
    if shared == bytes(32):
        return
    transcript_1 = hashlib.sha256(raw_hello + raw_chal).digest()
    prk = hkdf_extract(transcript_1, shared)
    k_c2s = hkdf_expand(prk, b"lanlock-v1-c2s", 32)
    k_s2c = hkdf_expand(prk, b"lanlock-v1-s2c", 32)

    try:
        ver_maj2, _vm2, msg_type2, flags2, hdr2, payload2 = read_frame(conn)
    except Exception:
        return

    if (
        ver_maj2 != PROTO_VER_MAJ
        or msg_type2 != MSG_ATTESTATION_SUBMIT
        or not (flags2 & FLAG_ENCRYPTED)
    ):
        return

    pt = aead_open(k_c2s, 0, hdr2, payload2)
    if pt is None:
        return

    submit = cbor_decode(pt)
    bundle = submit[1]
    client_sig = submit[2]

    cid_hex = client_id_bytes.hex()
    client_rec = clients.get(cid_hex)
    if client_rec is None:
        dec = cbor_encode({1: 2, 2: REASON_UNKNOWN_CLIENT})
        conn.sendall(pack_encrypted_frame(MSG_UNLOCK_DECISION, k_s2c, 0, dec))
        return

    client_pk = bytes.fromhex(client_rec["client_pk_hex"])
    bundle_cbor = cbor_encode(bundle)
    attest_digest = hashlib.sha256(b"lanlock-v1-c-attest" + transcript_1 + bundle_cbor).digest()
    if (
        bundle[1] != client_id_bytes
        or bundle[2] != server_nonce
        or not ed25519_verify(client_pk, attest_digest, client_sig)
    ):
        dec = cbor_encode({1: 2, 2: REASON_AUTH_FAILED})
        conn.sendall(pack_encrypted_frame(MSG_UNLOCK_DECISION, k_s2c, 0, dec))
        return

    if share_epoch != int(client_rec["share_epoch"]):
        dec = cbor_encode({1: 2, 2: REASON_EPOCH_MISMATCH})
        conn.sendall(pack_encrypted_frame(MSG_UNLOCK_DECISION, k_s2c, 0, dec))
        return

    local_share = bytes.fromhex(client_rec["local_share_hex"])
    dec = cbor_encode({1: 1, 2: REASON_OK, 3: local_share, 4: share_epoch})
    conn.sendall(pack_encrypted_frame(MSG_UNLOCK_DECISION, k_s2c, 0, dec))


def main():
    parser = argparse.ArgumentParser(description="ESP32/MicroPython-subset LAN Lock v1 responder")
    parser.add_argument("--config", required=True, help="Path to JSON server config")
    parser.add_argument("--port-file", required=False, help="Optional path to write bound port")
    args = parser.parse_args()

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    bind_host = cfg.get("host", "127.0.0.1")
    bind_port = int(cfg.get("port", 0))
    max_conns = int(cfg.get("max_connections", 0))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_host, bind_port))
    srv.listen(8)
    actual_port = srv.getsockname()[1]

    if args.port_file:
        with open(args.port_file, "w", encoding="utf-8") as pf:
            pf.write(str(actual_port))
    print(f"READY {actual_port}", flush=True)

    handled = 0
    try:
        while True:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(5.0)
                handle_client(conn, cfg)
            handled += 1
            if max_conns > 0 and handled >= max_conns:
                break
    finally:
        srv.close()


if __name__ == "__main__":
    main()
