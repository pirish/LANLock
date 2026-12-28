"""Atomic `LANLOCK_ESP32_V1` encrypted companion bundle loader & writer (`FR-046`).

Compatible byte-for-byte with `crates/lanlock-server/src/esp32.rs`:
- PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 with canonical envelope AAD
- Atomic write-to-temp + rename protecting LittleFS/POSIX flash against sudden power loss
- Never stores standalone complete LUKS keys (`Principle 1`)
"""

import json
import os

from lanlock_crypto import aead_open_nonce, aead_seal_nonce, pbkdf2_hmac_sha256_32

ESP32_BUNDLE_MAGIC = "LANLOCK_ESP32_V1"
ESP32_BUNDLE_VERSION = 1
ESP32_KDF_NAME = "pbkdf2-hmac-sha256"
MIN_KDF_ITERATIONS = 10000
MIN_PASSPHRASE_LEN = 12


def canonical_bundle_aad(version: int, kdf: str, iterations: int, salt_hex: str) -> bytes:
    return f"{ESP32_BUNDLE_MAGIC}|{version}|{kdf}|{iterations}|{salt_hex}".encode("utf-8")


def decrypt_bundle_bytes(raw_bytes: bytes, passphrase: str) -> tuple:
    env = json.loads(raw_bytes.decode("utf-8"))
    if env.get("magic") != ESP32_BUNDLE_MAGIC or env.get("version") != ESP32_BUNDLE_VERSION:
        raise ValueError("unexpected ESP32 bundle magic or version")
    kdf = env.get("kdf", "")
    iterations = int(env.get("kdf_iterations", 0))
    if kdf != ESP32_KDF_NAME or iterations < MIN_KDF_ITERATIONS:
        raise ValueError("unsupported KDF or iterations below floor")

    salt_hex = env["salt_hex"]
    salt = bytes.fromhex(salt_hex)
    nonce = bytes.fromhex(env["nonce_hex"])
    ct = bytes.fromhex(env["ciphertext_hex"])
    if len(salt) != 32 or len(nonce) != 12 or len(ct) < 16:
        raise ValueError("invalid salt, nonce, or ciphertext length")

    expected_aad = canonical_bundle_aad(env["version"], kdf, iterations, salt_hex)
    if expected_aad.hex() != env.get("aad_hex"):
        raise ValueError("bundle AAD mismatch")

    key = pbkdf2_hmac_sha256_32(passphrase.encode("utf-8"), salt, iterations)
    pt = aead_open_nonce(key, nonce, expected_aad, ct)
    if pt is None:
        raise ValueError("bundle decryption or authentication failed")

    payload = json.loads(pt.decode("utf-8"))
    if len(bytes.fromhex(payload["server_ed25519_sk_hex"])) != 32:
        raise ValueError("invalid server_ed25519_sk_hex length")
    for c in payload.get("clients", []):
        if len(bytes.fromhex(c["local_share_hex"])) != 32:
            raise ValueError("invalid client local_share_hex length")
        if len(bytes.fromhex(c["client_ed25519_pk_hex"])) != 32:
            raise ValueError("invalid client_ed25519_pk_hex length")
    return payload, iterations


def encrypt_bundle_bytes(payload: dict, passphrase: str, iterations: int = 100000) -> bytes:
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise ValueError("passphrase too short")
    if iterations < MIN_KDF_ITERATIONS:
        raise ValueError("kdf_iterations below floor")
    salt = os.urandom(32)
    nonce = os.urandom(12)
    salt_hex = salt.hex()
    aad = canonical_bundle_aad(ESP32_BUNDLE_VERSION, ESP32_KDF_NAME, iterations, salt_hex)
    key = pbkdf2_hmac_sha256_32(passphrase.encode("utf-8"), salt, iterations)
    pt = json.dumps(payload).encode("utf-8")
    ct = aead_seal_nonce(key, nonce, aad, pt)
    env = {
        "magic": ESP32_BUNDLE_MAGIC,
        "version": ESP32_BUNDLE_VERSION,
        "kdf": ESP32_KDF_NAME,
        "kdf_iterations": iterations,
        "salt_hex": salt_hex,
        "nonce_hex": nonce.hex(),
        "aad_hex": aad.hex(),
        "ciphertext_hex": ct.hex(),
    }
    return json.dumps(env).encode("utf-8")


def atomic_write_bytes(path: str, data: bytes):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        if hasattr(f, "flush"):
            f.flush()
    os.rename(tmp, path)


def load_bundle_file(path: str, passphrase: str) -> tuple:
    with open(path, "rb") as f:
        raw = f.read()
    return decrypt_bundle_bytes(raw, passphrase)


def save_bundle_file(path: str, payload: dict, passphrase: str, iterations: int = 100000):
    raw = encrypt_bundle_bytes(payload, passphrase, iterations)
    atomic_write_bytes(path, raw)
