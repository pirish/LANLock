"""LUKS volume discovery, installer network-online detection, and removable media helpers."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional


@dataclass
class LuksVolumeRef:
    device_path: str
    volume_uuid: str
    mapper_name: str = ""


def parse_crypttab(crypttab_path: Path) -> list[LuksVolumeRef]:
    """Parse /mnt/sysroot/etc/crypttab entries into LuksVolumeRef descriptors."""
    if not crypttab_path.is_file():
        return []
    volumes: list[LuksVolumeRef] = []
    for raw_line in crypttab_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        mapper_name, source = parts[0], parts[1]
        if source.startswith("UUID="):
            uuid = source.split("=", 1)[1].strip().strip('"').strip("'")
            dev = f"/dev/disk/by-uuid/{uuid}"
        elif source.startswith("luks-"):
            uuid = source.removeprefix("luks-")
            dev = f"/dev/disk/by-uuid/{uuid}"
        else:
            dev = source
            uuid = mapper_name.removeprefix("luks-")
        volumes.append(LuksVolumeRef(device_path=dev, volume_uuid=uuid, mapper_name=mapper_name))
    return volumes


def detect_luks_volumes(
    sysroot: Optional[Path] = None,
    storage_devices: Optional[Iterable[LuksVolumeRef]] = None,
) -> list[LuksVolumeRef]:
    """Detect LUKS target volumes from Anaconda Storage proxy (if provided) or sysroot crypttab."""
    if storage_devices is not None:
        return list(storage_devices)

    if sysroot is not None:
        crypttab = sysroot / "etc" / "crypttab"
        parsed = parse_crypttab(crypttab)
        if parsed:
            return parsed

    # Fallback: probe blkid for crypto_LUKS partitions when running inside live installer
    try:
        proc = subprocess.run(
            ["blkid", "-t", "TYPE=crypto_LUKS", "-o", "export"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            out: list[LuksVolumeRef] = []
            cur_dev = ""
            cur_uuid = ""
            for line in proc.stdout.splitlines() + [""]:
                if not line.strip():
                    if cur_dev and cur_uuid:
                        out.append(LuksVolumeRef(device_path=cur_dev, volume_uuid=cur_uuid))
                    cur_dev = ""
                    cur_uuid = ""
                elif line.startswith("DEVNAME="):
                    cur_dev = line.split("=", 1)[1].strip()
                elif line.startswith("UUID="):
                    cur_uuid = line.split("=", 1)[1].strip()
            return out
    except (FileNotFoundError, subprocess.SubprocessError):
        pass
    return []


def is_network_connected(sys_class_net: Path = Path("/sys/class/net")) -> bool:
    """Return True if at least one non-loopback network interface has carrier/operstate up (U1)."""
    if not sys_class_net.is_dir():
        return False
    for iface in sys_class_net.iterdir():
        if iface.name == "lo":
            continue
        oper_file = iface / "operstate"
        carrier_file = iface / "carrier"
        try:
            oper = oper_file.read_text(encoding="utf-8").strip().lower()
            if oper == "up":
                return True
        except OSError:
            pass
        try:
            if carrier_file.read_text(encoding="utf-8").strip() == "1":
                return True
        except OSError:
            pass
    return False


def discover_removable_mounts(
    search_roots: Iterable[Path] = (Path("/run/media"), Path("/media"), Path("/mnt")),
) -> list[Path]:
    """List writable mounted removable/external paths suitable for break-glass export."""
    mounts: list[Path] = []
    for root in search_roots:
        if not root.is_dir():
            continue
        for entry in sorted(root.iterdir()):
            if entry.name in ("sysroot", "sysimage", "install"):
                continue
            if entry.is_dir() and os.access(entry, os.W_OK):
                mounts.append(entry)
    return mounts
