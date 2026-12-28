"""Declarative Kickstart `%addon org_lanlock_enrollment` parser & scrubbed serializer (FR-031..FR-036)."""

from __future__ import annotations

import shlex
from typing import Iterable

from .model import (
    BeaconRef,
    BreakGlassMode,
    FailureMode,
    LanLockAddonConfig,
    validate_breakglass_pubkey,
)


class KickstartParseError(ValueError):
    """Raised when `%addon org_lanlock_enrollment` contains invalid or unsafe Kickstart directives."""


def _split_kv(line: str) -> tuple[str, str]:
    """Parse either `key=value`, `--key=value`, `key value`, or bare boolean flag `enabled`."""
    tokens = shlex.split(line, comments=True)
    if not tokens:
        return "", ""
    first = tokens[0].lstrip("-")
    if "=" in first:
        k, v = first.split("=", 1)
        return k.strip().lower(), v.strip()
    if len(tokens) == 1:
        return first.strip().lower(), ""
    return first.strip().lower(), " ".join(tokens[1:]).strip()


def parse_kickstart_addon(
    lines: Iterable[str],
    *,
    strict_unattended: bool = True,
) -> LanLockAddonConfig:
    """Parse `%addon org_lanlock_enrollment` lines into a validated `LanLockAddonConfig`."""
    cfg = LanLockAddonConfig()
    saw_explicit_enable = False

    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, val = _split_kv(stripped)
        if not key:
            continue

        try:
            if key == "enabled":
                cfg.enabled = True if val in ("", "1", "true", "yes") else False
                saw_explicit_enable = True
            elif key == "disabled":
                cfg.enabled = False
                saw_explicit_enable = True
            elif key == "server-admin-url":
                cfg.server_admin_url = val
                if not saw_explicit_enable:
                    cfg.enabled = True
            elif key == "server-unlock-addr":
                cfg.server_unlock_addr = val
            elif key == "server-fingerprint":
                cfg.server_fingerprint = val
                cfg.fingerprint_confirmed = True
            elif key == "server-pk-hex":
                cfg.server_pk_hex = val.lower()
            elif key == "enroll-token":
                cfg.enroll_token = val
            elif key == "descriptor":
                cfg.apply_descriptor(val)
                saw_explicit_enable = True
            elif key == "policy-id":
                cfg.policy_id = val or None
            elif key == "beacon":
                cfg.beacons.append(BeaconRef.from_kickstart_arg(val))
            elif key == "beacon-threshold":
                cfg.beacon_threshold_m = int(val)
            elif key == "device":
                if not val:
                    raise ValueError("device directive requires a non-empty device path")
                cfg.devices.append(val)
            elif key == "retry-budget":
                cfg.retry_budget_secs = int(val)
            elif key == "breakglass-mode":
                cfg.breakglass_mode = BreakGlassMode.parse(val)
            elif key == "breakglass-dest":
                cfg.breakglass_dest = val
            elif key == "breakglass-pubkey":
                cfg.breakglass_pubkey = validate_breakglass_pubkey(val)
            elif key == "breakglass-passphrase":
                cfg.breakglass_passphrase = val
            elif key == "escrow-token":
                cfg.escrow_token = val
            elif key == "escrow-ca-bundle":
                cfg.escrow_ca_bundle = val
            elif key == "failure-mode":
                cfg.failure_mode = FailureMode.parse(val)
            else:
                raise ValueError(f"unknown org_lanlock_enrollment directive: {key!r}")
        except ValueError as exc:
            raise KickstartParseError(f"line {lineno}: {exc}") from exc

    if cfg.enabled and strict_unattended:
        errors = cfg.validate(unattended=True)
        if errors:
            raise KickstartParseError("; ".join(errors))

    return cfg


def generate_kickstart_addon(cfg: LanLockAddonConfig) -> str:
    """Serialize `%addon org_lanlock_enrollment` for `/root/anaconda-ks.cfg` WITH ALL SECRETS REDACTED (FR-035)."""
    if not cfg.enabled:
        return ""

    lines = [
        "%addon org_lanlock_enrollment",
        "    enabled",
        "    # Sensitive enrollment credentials omitted by org_lanlock_enrollment",
    ]
    if cfg.server_admin_url:
        lines.append(f"    server-admin-url={cfg.server_admin_url}")
    if cfg.server_unlock_addr:
        lines.append(f"    server-unlock-addr={cfg.server_unlock_addr}")
    if cfg.server_fingerprint:
        lines.append(f"    server-fingerprint={cfg.server_fingerprint}")
    if cfg.policy_id:
        lines.append(f"    policy-id={cfg.policy_id}")
    for b in cfg.beacons:
        lines.append(f"    beacon={b.to_kickstart_arg()}")
    if cfg.beacon_threshold_m != 1:
        lines.append(f"    beacon-threshold={cfg.beacon_threshold_m}")
    for dev in cfg.devices:
        lines.append(f"    device={dev}")
    lines.append(f"    retry-budget={cfg.retry_budget_secs}")
    lines.append(f"    breakglass-mode={cfg.breakglass_mode.value}")
    if cfg.breakglass_dest:
        lines.append(f"    breakglass-dest={cfg.breakglass_dest}")
    if cfg.breakglass_pubkey:
        # Public key (LLBGPK1:...) is non-secret and safe to retain
        lines.append(f"    breakglass-pubkey={cfg.breakglass_pubkey}")
    if cfg.escrow_ca_bundle:
        lines.append(f"    escrow-ca-bundle={cfg.escrow_ca_bundle}")
    lines.append(f"    failure-mode={cfg.failure_mode.value}")
    lines.append("%end")
    return "\n".join(lines) + "\n"
