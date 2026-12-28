"""Pure MicroPython 1.22+ / CPython 3.11+ cryptographic primitives for LAN Lock ESP32 companion.

Zero external dependencies: implements RFC 7748 (X25519), RFC 8032 (Ed25519),
RFC 8439 (ChaCha20-Poly1305), RFC 5869 (HKDF-SHA256), and RFC 2898 (PBKDF2-HMAC-SHA256)
using only standard `hashlib` and `struct` so the exact same code runs on ESP32 MicroPython
and host CPython CI harnesses.
"""

import hashlib
import struct

# -------------------- Constant-time helpers --------------------


def ct_compare(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    if len(key) > 64:
        key = hashlib.sha256(key).digest()
    if len(key) < 64:
        key = key + b"\x00" * (64 - len(key))
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    inner = hashlib.sha256(ipad + msg).digest()
    return hashlib.sha256(opad + inner).digest()


def pbkdf2_hmac_sha256_32(passphrase: bytes, salt: bytes, iterations: int) -> bytes:
    """RFC 2898 PBKDF2-HMAC-SHA256 deriving a 32-byte key (matches lanlock-server)."""
    u = hmac_sha256(passphrase, salt + struct.pack(">I", 1))
    t = bytearray(u)
    for _ in range(1, iterations):
        u = hmac_sha256(passphrase, u)
        for i in range(32):
            t[i] ^= u[i]
    return bytes(t)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    t = b""
    ctr = 1
    while len(out) < length:
        t = hmac_sha256(prk, t + info + bytes([ctr]))
        out += t
        ctr += 1
    return out[:length]


# -------------------- RFC 7748 X25519 --------------------

P25519 = (1 << 255) - 19


def _cswap(swap: int, x2: int, x3: int):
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
    return x25519_scalarmult(sk, bytes([9]) + bytes(31))


# -------------------- RFC 8032 Ed25519 --------------------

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


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def ed25519_public_from_seed(seed: bytes) -> bytes:
    h = _sha512(seed)
    a_arr = bytearray(h[:32])
    a_arr[0] &= 248
    a_arr[31] &= 127
    a_arr[31] |= 64
    a = int.from_bytes(a_arr, "little")
    return _ed_encode_point(_ed_point_mul(a, ED_B))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = _sha512(seed)
    a_arr = bytearray(h[:32])
    a_arr[0] &= 248
    a_arr[31] &= 127
    a_arr[31] |= 64
    a = int.from_bytes(a_arr, "little")
    prefix = h[32:]
    pk = _ed_encode_point(_ed_point_mul(a, ED_B))
    r = int.from_bytes(_sha512(prefix + msg), "little") % ED_L
    r_enc = _ed_encode_point(_ed_point_mul(r, ED_B))
    k = int.from_bytes(_sha512(r_enc + pk + msg), "little") % ED_L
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
    k = int.from_bytes(_sha512(sig[:32] + pk + msg), "little") % ED_L
    lhs = _ed_point_mul(s, ED_B)
    rhs = _ed_point_add(r_pt, _ed_point_mul(k, a_pt))
    return _ed_point_eq(lhs, rhs)


# -------------------- RFC 8439 ChaCha20-Poly1305 --------------------


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qround(st, a: int, b: int, c: int, d: int):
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


def aead_seal_nonce(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("key must be 32 bytes and nonce 12 bytes")
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    tag = _poly1305_mac(otk, mac_data)
    return ct + tag


def aead_open_nonce(key: bytes, nonce: bytes, aad: bytes, ciphertext_with_tag: bytes):
    if len(key) != 32 or len(nonce) != 12 or len(ciphertext_with_tag) < 16:
        return None
    ct, tag = ciphertext_with_tag[:-16], ciphertext_with_tag[-16:]
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    expected = _poly1305_mac(otk, mac_data)
    if not ct_compare(tag, expected):
        return None
    return _chacha20_xor(key, 1, nonce, ct)


def aead_seal(key: bytes, seq: int, aad: bytes, plaintext: bytes) -> bytes:
    nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
    return aead_seal_nonce(key, nonce, aad, plaintext)


def aead_open(key: bytes, seq: int, aad: bytes, ciphertext_with_tag: bytes):
    nonce = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
    return aead_open_nonce(key, nonce, aad, ciphertext_with_tag)
