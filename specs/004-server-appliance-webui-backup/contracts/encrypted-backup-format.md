# Contract: Encrypted Server Backup Archive Format (`.llbak`)

**Feature**: `004-server-appliance-webui-backup`  
**Covers**: `FR-027`, `FR-028`, `SC-011`, `SC-012`

---

## 1. Cryptographic Envelope Specification (`LANLOCK_BACKUP_V1`)

1. **Key Derivation**:
   - Operator provides a backup passphrase (`len >= 12` bytes, wrapped in `Zeroizing`).
   - Generate a fresh 16-byte CSPRNG `salt`.
   - Derive a 32-byte `Secret32` encryption key via **Argon2id v19** (`m = 19_456 KiB`, `t = 2`, `p = 1`, output = 32 bytes).
2. **Authenticated Encryption**:
   - Serialize `ServerBackupPayload` to canonical JSON and compress with `gzip`.
   - Construct `BackupEnvelopeHeader` (`magic = "LANLOCK_BACKUP_V1"`, `format_version = 1`, metadata counts, Argon2id params, `salt_hex`, fresh 12-byte CSPRNG `nonce_hex`).
   - Compute `AAD = serde_json::to_vec(&header)`.
   - Encrypt compressed payload with **ChaCha20-Poly1305** (`key`, `nonce`, `aad`) → `ciphertext || 16-byte Poly1305 tag`.
   - Encode `EncryptedBackupFile { header, ciphertext_b64 }` as JSON with file mode `0600`.
3. **Zero-Secret Guarantees**:
   - Archive NEVER contains any complete client LUKS unlock key or client recovery passphrase (only local server shares encrypted at rest under the server's vault `storage_key`).
   - All plaintext key material derived or decrypted during export/verify/restore MUST live in `Zeroizing` / `Secret32` buffers and zeroize on drop.

---

## 2. Verification & Restore Safety Invariants (`SC-012`)

- **Rejection Cases** (MUST fail with typed `BackupError` BEFORE modifying any live store or file):
  - Unknown `magic` or unsupported `format_version != 1`.
  - Truncated, malformed JSON, invalid base64/hex, or missing required fields.
  - Any single-bit flip in `header` (rejected by ChaCha20-Poly1305 AAD check!).
  - Any single-bit flip in `ciphertext_b64` (rejected by Poly1305 tag check!).
  - Wrong passphrase (rejected by Poly1305 tag check!).
  - Corrupted gzip stream or malformed `ServerBackupPayload` (e.g., invalid 32-byte Ed25519 seed, invalid 32-byte storage key, empty TLS PEM when not `--keep-local-tls`).
- **Atomic Restore**:
  - Staging step validates every client, policy, share, key, and TLS cert completely in memory first.
  - Only after 100% validation passes does restore atomically write the restored keystore/TLS files (`0600`) and replace the SQLite tables inside a single transaction, then atomically hot-swap `ServerRuntimeState`'s `server_sk`, `storage_key`, `audit_signer`, and admin/session config (invalidating active Web UI sessions if admin credentials changed) so existing enrolled clients unlock immediately on their very first boot without restarting the process (`SC-011`).
