"""Canonical data models, enums, fingerprint helpers, and LLDESC1 descriptor codec.

Pure Python stdlib only so every model and validation rule is 100% testable outside
Anaconda's live installer image.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

DESCRIPTOR_PREFIX = "LLDESC1:"
PUBKEY_PREFIX = "LLBGPK1:"
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class FailureMode(str, Enum):
    """Behavior when LAN Lock enrollment fails during OS installation (FR-034)."""

    CONTINUE_WITH_MANUAL_LUKS = "continue_with_manual_luks"
    ABORT = "abort"

    @classmethod
    def parse(cls, value: str) -> "FailureMode":
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        raise ValueError(
            f"invalid failure-mode {value!r}; expected 'continue_with_manual_luks' or 'abort'"
        )


class BreakGlassMode(str, Enum):
    """Break-glass emergency recovery package export destination (FR-036)."""

    REMOVABLE_MEDIA = "removable_media"
    LOCAL_PATH = "local_path"
    HTTPS_ESCROW = "https_escrow"
    INTERACTIVE_PRINTABLE = "interactive_printable"

    @classmethod
    def parse(cls, value: str) -> "BreakGlassMode":
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        raise ValueError(
            f"invalid breakglass-mode {value!r}; expected one of "
            "'removable_media', 'local_path', 'https_escrow', 'interactive_printable'"
        )


@dataclass
class BeaconRef:
    """Non-secret off-site beacon descriptor used during enrollment."""

    beacon_id: str
    exchange_url: str
    beacon_ed25519_pk_hex: str

    def validate(self) -> None:
        if not self.beacon_id.strip():
            raise ValueError("beacon_id must not be empty")
        if not (
            self.exchange_url.startswith("https://") or self.exchange_url.startswith("http://")
        ):
            raise ValueError(f"invalid beacon exchange_url: {self.exchange_url!r}")
        if not HEX64_RE.match(self.beacon_ed25519_pk_hex.strip()):
            raise ValueError(f"beacon {self.beacon_id!r} requires a 64-hex Ed25519 public key")

    def to_kickstart_arg(self) -> str:
        return f"{self.beacon_id},{self.exchange_url},{self.beacon_ed25519_pk_hex.lower()}"

    @classmethod
    def from_kickstart_arg(cls, raw: str) -> "BeaconRef":
        parts = [p.strip() for p in raw.split(",")]
        if len(parts) != 3:
            raise ValueError(
                f"invalid beacon specification {raw!r}; expected '<id>,<exchange_url>,<64-hex-pk>'"
            )
        ref = cls(
            beacon_id=parts[0],
            exchange_url=parts[1],
            beacon_ed25519_pk_hex=parts[2].lower(),
        )
        ref.validate()
        return ref


def format_server_fingerprint_sha256(ed25519_pk_hex: str) -> str:
    """Compute canonical 'SHA256:<64-lowercase-hex>' fingerprint of a 32-byte Ed25519 public key."""
    cleaned = ed25519_pk_hex.strip().lower()
    if not HEX64_RE.match(cleaned):
        raise ValueError("server_ed25519_pk_hex must be 64 hexadecimal characters")
    digest = hashlib.sha256(bytes.fromhex(cleaned)).hexdigest()
    return f"SHA256:{digest}"


def format_fingerprint_short(fingerprint_sha256: str) -> str:
    """Format a short colon-grouped uppercase display prefix for visual operator verification."""
    norm = normalize_fingerprint(fingerprint_sha256)
    hex_part = norm.removeprefix("SHA256:")[:16].upper()
    return ":".join(hex_part[i : i + 2] for i in range(0, len(hex_part), 2))


def normalize_fingerprint(value: str) -> str:
    """Normalize a pinned server fingerprint to canonical 'SHA256:<64-lower-hex>'."""
    s = value.strip()
    if s.upper().startswith("SHA256:"):
        body = s.split(":", 1)[1].replace(":", "").strip().lower()
        if not HEX64_RE.match(body):
            raise ValueError(f"invalid SHA256 fingerprint: {value!r}")
        return f"SHA256:{body}"
    # Also accept raw 64-hex Ed25519 public key and convert to canonical SHA256 fingerprint
    body = s.replace(":", "").lower()
    if HEX64_RE.match(body):
        return format_server_fingerprint_sha256(body)
    raise ValueError(
        f"invalid server fingerprint {value!r}; expected 'SHA256:<64-hex>' or 64-hex public key"
    )


def fingerprint_matches(pinned: str, live_ed25519_pk_hex: str) -> bool:
    """Compare a pinned fingerprint (SHA256:... or raw 64-hex PK) against live server Ed25519 PK."""
    expected_fp = format_server_fingerprint_sha256(live_ed25519_pk_hex)
    try:
        # Check if pinned is a direct SHA256:... fingerprint
        if pinned.strip().upper().startswith("SHA256:"):
            return normalize_fingerprint(pinned) == expected_fp
        # If raw 64-hex: match either raw public key OR raw sha256 digest
        raw = pinned.strip().replace(":", "").lower()
        if not HEX64_RE.match(raw):
            return False
        return raw == live_ed25519_pk_hex.strip().lower() or f"SHA256:{raw}" == expected_fp
    except ValueError:
        return False


def validate_breakglass_pubkey(pubkey: str) -> str:
    """Validate an asymmetric LLBGPK1:<64-hex> X25519 recipient public key."""
    s = pubkey.strip()
    if not s.startswith(PUBKEY_PREFIX):
        raise ValueError("breakglass-pubkey must start with 'LLBGPK1:'")
    hex_body = s[len(PUBKEY_PREFIX) :].strip().lower()
    if not HEX64_RE.match(hex_body):
        raise ValueError(
            "breakglass-pubkey must contain 64 lowercase hex characters after LLBGPK1:"
        )
    if hex_body == "0" * 64:
        raise ValueError("breakglass-pubkey must not be all-zero")
    return f"{PUBKEY_PREFIX}{hex_body}"


@dataclass
class EnrollmentDescriptor:
    """Compact LLDESC1:<base64url> bootstrap descriptor generated by LAN Lock Server (FR-032)."""

    v: int
    server_admin_url: str
    server_unlock_addr: str
    server_pk_hex: str
    server_fp_sha256: str
    enroll_token: str
    policy_id: Optional[str] = None

    def validate(self) -> None:
        if self.v != 1:
            raise ValueError(f"unsupported enrollment descriptor version: {self.v}")
        if not (
            self.server_admin_url.startswith("https://")
            or self.server_admin_url.startswith("http://")
        ):
            raise ValueError("descriptor server_admin_url must start with https:// or http://")
        if ":" not in self.server_unlock_addr:
            raise ValueError("descriptor server_unlock_addr must be host:port")
        if not HEX64_RE.match(self.server_pk_hex.strip()):
            raise ValueError("descriptor server_pk_hex must be 64 hex characters")
        expected_fp = format_server_fingerprint_sha256(self.server_pk_hex)
        if normalize_fingerprint(self.server_fp_sha256) != expected_fp:
            raise ValueError("descriptor server_fp_sha256 does not match SHA-256 of server_pk_hex")
        if not HEX64_RE.match(self.enroll_token.strip()):
            raise ValueError("descriptor enroll_token must be 64 hex characters")

    def encode(self) -> str:
        self.validate()
        payload: dict[str, Any] = {
            "v": self.v,
            "server_admin_url": self.server_admin_url,
            "server_unlock_addr": self.server_unlock_addr,
            "server_pk_hex": self.server_pk_hex.lower(),
            "server_fp_sha256": format_server_fingerprint_sha256(self.server_pk_hex),
            "enroll_token": self.enroll_token.lower(),
        }
        if self.policy_id:
            payload["policy_id"] = self.policy_id
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        return f"{DESCRIPTOR_PREFIX}{b64}"

    @classmethod
    def decode(cls, raw: str) -> "EnrollmentDescriptor":
        text = raw.strip()
        if not text.startswith(DESCRIPTOR_PREFIX):
            raise ValueError(f"enrollment descriptor must start with '{DESCRIPTOR_PREFIX}'")
        encoded = text[len(DESCRIPTOR_PREFIX) :]
        padding = "=" * ((4 - len(encoded) % 4) % 4)
        try:
            decoded_bytes = base64.urlsafe_b64decode(encoded + padding)
            obj = json.loads(decoded_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"malformed LLDESC1 enrollment descriptor: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError("enrollment descriptor payload must be a JSON object")
        desc = cls(
            v=int(obj.get("v", 0)),
            server_admin_url=str(obj.get("server_admin_url", "")),
            server_unlock_addr=str(obj.get("server_unlock_addr", "")),
            server_pk_hex=str(obj.get("server_pk_hex", "")).lower(),
            server_fp_sha256=str(obj.get("server_fp_sha256", "")),
            enroll_token=str(obj.get("enroll_token", "")).lower(),
            policy_id=obj.get("policy_id") or None,
        )
        desc.validate()
        return desc


@dataclass
class LanLockAddonConfig:
    """Canonical configuration shared by Kickstart, D-Bus service, GUI, TUI, and InstallTask."""

    enabled: bool = False
    server_admin_url: str = ""
    server_unlock_addr: str = ""
    server_fingerprint: str = ""
    server_pk_hex: str = ""
    fingerprint_confirmed: bool = False
    enroll_token: str = ""
    descriptor_raw: str = ""
    beacons: list[BeaconRef] = field(default_factory=list)
    beacon_threshold_m: int = 1
    policy_id: Optional[str] = None
    devices: list[str] = field(default_factory=list)
    failure_mode: FailureMode = FailureMode.CONTINUE_WITH_MANUAL_LUKS
    breakglass_mode: BreakGlassMode = BreakGlassMode.REMOVABLE_MEDIA
    breakglass_dest: str = ""
    breakglass_pubkey: str = ""
    breakglass_passphrase: str = ""
    escrow_token: str = ""
    escrow_ca_bundle: str = ""
    interactive_recovery_confirmed: bool = False
    retry_budget_secs: int = 120

    def apply_descriptor(self, raw_descriptor: str) -> EnrollmentDescriptor:
        """Parse and apply an LLDESC1:... descriptor, marking fingerprint explicitly pinned."""
        desc = EnrollmentDescriptor.decode(raw_descriptor)
        self.enabled = True
        self.descriptor_raw = raw_descriptor.strip()
        self.server_admin_url = desc.server_admin_url
        self.server_unlock_addr = desc.server_unlock_addr
        self.server_pk_hex = desc.server_pk_hex
        self.server_fingerprint = desc.server_fp_sha256
        self.fingerprint_confirmed = True
        self.enroll_token = desc.enroll_token
        if desc.policy_id:
            self.policy_id = desc.policy_id
        return desc

    def sensitive_values(self) -> list[str]:
        """Return all non-empty secret strings that MUST be scrubbed post-install (FR-035)."""
        vals = [
            self.enroll_token,
            self.descriptor_raw,
            self.breakglass_passphrase,
            self.escrow_token,
        ]
        return [v for v in vals if v and v.strip()]

    def validate(self, *, unattended: bool) -> list[str]:
        """Validate configuration invariants; return list of human-readable errors."""
        if not self.enabled:
            return []
        errors: list[str] = []
        if not self.server_admin_url.strip():
            errors.append("server-admin-url is required")
        elif not (
            self.server_admin_url.startswith("https://")
            or self.server_admin_url.startswith("http://")
        ):
            errors.append("server-admin-url must start with https:// or http://")

        if not self.server_fingerprint.strip():
            errors.append(
                "pinned server-fingerprint is required (blind Trust-On-First-Use is forbidden)"
            )
        else:
            try:
                normalize_fingerprint(self.server_fingerprint)
            except ValueError as exc:
                errors.append(str(exc))

        if not unattended and not self.fingerprint_confirmed:
            errors.append("operator must explicitly verify and confirm the server fingerprint")

        if not self.enroll_token.strip():
            errors.append("enroll-token (or LLDESC1 descriptor) is required")
        elif not HEX64_RE.match(self.enroll_token.strip()):
            errors.append("enroll-token must be a 64-character hex string")

        for b in self.beacons:
            try:
                b.validate()
            except ValueError as exc:
                errors.append(str(exc))

        if self.beacon_threshold_m < 1:
            errors.append("beacon-threshold must be >= 1")
        if self.beacons and self.beacon_threshold_m > len(self.beacons):
            errors.append("beacon-threshold cannot exceed configured beacon count")

        if self.breakglass_pubkey.strip():
            try:
                validate_breakglass_pubkey(self.breakglass_pubkey)
            except ValueError as exc:
                errors.append(str(exc))

        if unattended:
            if self.breakglass_mode == BreakGlassMode.INTERACTIVE_PRINTABLE:
                errors.append(
                    "unattended Kickstart forbids breakglass-mode=interactive_printable; "
                    "use local_path, removable_media, or https_escrow"
                )
            if not self.breakglass_dest.strip():
                errors.append("breakglass-dest is required for unattended Kickstart enrollment")

        if self.breakglass_mode == BreakGlassMode.HTTPS_ESCROW:
            if not self.breakglass_dest.strip().startswith("https://"):
                errors.append("https_escrow breakglass-dest must be an https:// URL")
            if not (self.breakglass_pubkey.strip() or self.breakglass_passphrase.strip()):
                errors.append(
                    "https_escrow requires either breakglass-pubkey (LLBGPK1:...) "
                    "or breakglass-passphrase"
                )
        elif self.breakglass_mode in (
            BreakGlassMode.LOCAL_PATH,
            BreakGlassMode.REMOVABLE_MEDIA,
        ):
            if not self.breakglass_dest.strip():
                errors.append(f"{self.breakglass_mode.value} requires a breakglass-dest path")

        if self.retry_budget_secs < 10 or self.retry_budget_secs > 3600:
            errors.append("retry-budget must be between 10 and 3600 seconds")

        return errors
