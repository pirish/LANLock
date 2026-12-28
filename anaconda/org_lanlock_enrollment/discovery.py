"""Server identity inspection (anti-TOFU) and authenticated non-consuming bootstrap discovery."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional

from .model import (
    BeaconRef,
    fingerprint_matches,
    format_fingerprint_short,
    format_server_fingerprint_sha256,
)


class DiscoveryError(RuntimeError):
    """Raised when server identity verification, connectivity, or bootstrap discovery fails."""


@dataclass
class ServerIdentitySnapshot:
    server_ed25519_pk_hex: str
    fingerprint_sha256: str
    fingerprint_short: str
    unlock_port: int
    protocol_version: int


@dataclass
class DiscoveredPolicy:
    policy_id: str
    name: str
    duress_mode: str
    beacon_threshold_m: int
    beacon_total_n: int


@dataclass
class BootstrapSnapshot:
    identity: ServerIdentitySnapshot
    default_policy_id: Optional[str]
    policies: list[DiscoveredPolicy]
    beacons: list[BeaconRef]
    token_id: str
    token_remaining_uses: Optional[int]
    token_expires_in_secs: int


def _build_ssl_context(ca_bundle: Optional[str] = None) -> ssl.SSLContext:
    if ca_bundle:
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


def _http_get_json(
    url: str,
    *,
    bearer_token: Optional[str] = None,
    ca_bundle: Optional[str] = None,
    timeout_secs: float = 10.0,
) -> dict:
    req = urllib.request.Request(url, method="GET")
    req.add_header("Accept", "application/json")
    if bearer_token:
        req.add_header("Authorization", f"Bearer {bearer_token.strip()}")
    ctx = _build_ssl_context(ca_bundle) if url.startswith("https://") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout_secs, context=ctx) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body)
    except urllib.error.HTTPError as exc:
        raise DiscoveryError(f"server returned HTTP {exc.code} for {url}") from exc
    except urllib.error.URLError as exc:
        raise DiscoveryError(f"unable to reach server {url}: {exc.reason}") from exc
    except Exception as exc:
        raise DiscoveryError(f"invalid server response from {url}: {exc}") from exc


def fetch_server_identity(
    server_admin_url: str,
    *,
    ca_bundle: Optional[str] = None,
    timeout_secs: float = 10.0,
) -> ServerIdentitySnapshot:
    """Fetch server public identity from GET /v1/admin/identity for explicit operator verification."""
    base = server_admin_url.rstrip("/")
    data = _http_get_json(
        f"{base}/v1/admin/identity",
        ca_bundle=ca_bundle,
        timeout_secs=timeout_secs,
    )
    pk_hex = str(data.get("server_ed25519_pk_hex", "")).strip().lower()
    computed_fp = format_server_fingerprint_sha256(pk_hex)
    reported_fp = str(data.get("fingerprint_sha256", "")).strip()
    if reported_fp and reported_fp.lower() != computed_fp.lower():
        raise DiscoveryError(
            "server identity response is inconsistent: reported fingerprint does not match Ed25519 PK"
        )
    return ServerIdentitySnapshot(
        server_ed25519_pk_hex=pk_hex,
        fingerprint_sha256=computed_fp,
        fingerprint_short=str(
            data.get("fingerprint_short") or format_fingerprint_short(computed_fp)
        ),
        unlock_port=int(data.get("unlock_port", 7443)),
        protocol_version=int(data.get("protocol_version", 1)),
    )


def verify_pinned_server_identity(
    server_admin_url: str,
    pinned_fingerprint: str,
    *,
    ca_bundle: Optional[str] = None,
    timeout_secs: float = 10.0,
) -> ServerIdentitySnapshot:
    """Fetch live server identity and strictly enforce pinned fingerprint match (zero blind TOFU)."""
    if not pinned_fingerprint or not pinned_fingerprint.strip():
        raise DiscoveryError(
            "pinned server fingerprint is required (blind Trust-On-First-Use is forbidden)"
        )
    ident = fetch_server_identity(server_admin_url, ca_bundle=ca_bundle, timeout_secs=timeout_secs)
    if not fingerprint_matches(pinned_fingerprint, ident.server_ed25519_pk_hex):
        raise DiscoveryError(
            f"server fingerprint mismatch: expected {pinned_fingerprint}, "
            f"got {ident.fingerprint_sha256} ({ident.fingerprint_short})"
        )
    return ident


def fetch_bootstrap(
    server_admin_url: str,
    pinned_fingerprint: str,
    enroll_token: str,
    *,
    ca_bundle: Optional[str] = None,
    timeout_secs: float = 10.0,
) -> BootstrapSnapshot:
    """Verify server fingerprint first, then call non-consuming GET /v1/admin/bootstrap."""
    verified_ident = verify_pinned_server_identity(
        server_admin_url,
        pinned_fingerprint,
        ca_bundle=ca_bundle,
        timeout_secs=timeout_secs,
    )
    base = server_admin_url.rstrip("/")
    data = _http_get_json(
        f"{base}/v1/admin/bootstrap",
        bearer_token=enroll_token,
        ca_bundle=ca_bundle,
        timeout_secs=timeout_secs,
    )
    boot_ident = data.get("identity") or {}
    boot_pk = str(boot_ident.get("server_ed25519_pk_hex", "")).strip().lower()
    if boot_pk and boot_pk != verified_ident.server_ed25519_pk_hex:
        raise DiscoveryError("server identity changed between /identity and /bootstrap")

    policies = [
        DiscoveredPolicy(
            policy_id=str(p["policy_id"]),
            name=str(p.get("name", p["policy_id"])),
            duress_mode=str(p.get("duress_mode", "fail_closed_only")),
            beacon_threshold_m=int(p.get("beacon_threshold_m", 1)),
            beacon_total_n=int(p.get("beacon_total_n", 1)),
        )
        for p in (data.get("policies") or [])
    ]
    beacons: list[BeaconRef] = []
    for b in data.get("beacons") or []:
        ref = BeaconRef(
            beacon_id=str(b["beacon_id"]),
            exchange_url=str(b["exchange_url"]),
            beacon_ed25519_pk_hex=str(b["beacon_ed25519_pk_hex"]).lower(),
        )
        ref.validate()
        beacons.append(ref)

    return BootstrapSnapshot(
        identity=verified_ident,
        default_policy_id=data.get("default_policy_id") or None,
        policies=policies,
        beacons=beacons,
        token_id=str(data.get("token_id", "")),
        token_remaining_uses=data.get("token_remaining_uses"),
        token_expires_in_secs=int(data.get("token_expires_in_secs", 0)),
    )
