"""Hybrid LAN Lock client & dracut module provisioning inside /mnt/sysroot (FR-033).

Strategy (Clarification Q4, Option A):
1. If `lanlock`, `lanlock-client`, and `90lanlock` dracut module are already installed inside
   the target sysroot (e.g., installed via `%packages`), reuse them (`preinstalled`).
2. Otherwise, try `dnf --installroot=<sysroot> install -y lanlock-client lanlock-dracut`
   when a configured OS repository provides those packages (`rpm_repo`).
3. If no repo provides them (stock RHEL/Rocky/Alma/Fedora ISO), automatically copy and
   SHA-256-verify the self-contained client payload bundled inside the Anaconda addon
   `updates.img` (`bundled_payload`).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

DEFAULT_PAYLOAD_DIR = Path("/usr/share/anaconda/addons/org_lanlock_enrollment/payload")
DEFAULT_RPM_PACKAGES = ("lanlock-client", "lanlock-dracut")


class ProvisioningError(RuntimeError):
    """Raised when neither RPM repository nor bundled payload can provision LAN Lock."""


@dataclass
class ProvisioningResult:
    source: str  # "preinstalled" | "rpm_repo" | "bundled_payload"
    lanlock_bin: Path
    lanlock_client_bin: Path
    dracut_module_dir: Path
    installed_files: list[Path]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _find_preinstalled(sysroot: Path) -> Optional[ProvisioningResult]:
    bin_candidates = [
        (sysroot / "usr/bin/lanlock", sysroot / "usr/bin/lanlock-client"),
        (sysroot / "usr/local/bin/lanlock", sysroot / "usr/local/bin/lanlock-client"),
    ]
    dracut_dir = sysroot / "usr/lib/dracut/modules.d/90lanlock"
    if not (dracut_dir / "module-setup.sh").is_file():
        return None
    for enroll_bin, client_bin in bin_candidates:
        if enroll_bin.is_file() and client_bin.is_file():
            return ProvisioningResult(
                source="preinstalled",
                lanlock_bin=enroll_bin,
                lanlock_client_bin=client_bin,
                dracut_module_dir=dracut_dir,
                installed_files=[],
            )
    return None


def _try_dnf_install(
    sysroot: Path,
    run_cmd: Callable[..., subprocess.CompletedProcess],
) -> Optional[ProvisioningResult]:
    cmd = [
        "dnf",
        f"--installroot={sysroot}",
        "install",
        "-y",
        "--setopt=install_weak_deps=False",
        *DEFAULT_RPM_PACKAGES,
    ]
    try:
        proc = run_cmd(cmd, capture_output=True, text=True, check=False, timeout=180)
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    found = _find_preinstalled(sysroot)
    if found is not None:
        found.source = "rpm_repo"
    return found


def _verify_payload_manifest(payload_dir: Path) -> None:
    manifest_path = payload_dir / "sha256-manifest.json"
    if not manifest_path.is_file():
        return
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ProvisioningError("bundled payload sha256-manifest.json must be a JSON object")
    for rel_path, expected_hex in manifest.items():
        file_path = payload_dir / rel_path
        if not file_path.is_file():
            raise ProvisioningError(f"bundled payload missing required file: {rel_path}")
        actual = _sha256_file(file_path)
        if actual.lower() != str(expected_hex).strip().lower():
            raise ProvisioningError(
                f"bundled payload SHA-256 mismatch for {rel_path}: "
                f"expected {expected_hex}, got {actual}"
            )


def _install_bundled_payload(sysroot: Path, payload_dir: Path) -> ProvisioningResult:
    if not payload_dir.is_dir():
        raise ProvisioningError(
            f"bundled payload directory not found at {payload_dir} and RPM packages unavailable"
        )
    _verify_payload_manifest(payload_dir)

    src_lanlock = payload_dir / "bin" / "lanlock"
    src_client = payload_dir / "bin" / "lanlock-client"
    src_dracut = payload_dir / "dracut" / "90lanlock"
    if not (
        src_lanlock.is_file()
        and src_client.is_file()
        and (src_dracut / "module-setup.sh").is_file()
    ):
        raise ProvisioningError(
            f"incomplete bundled payload in {payload_dir}; expected bin/lanlock, "
            "bin/lanlock-client, and dracut/90lanlock/module-setup.sh"
        )

    dst_bin_dir = sysroot / "usr/local/bin"
    dst_dracut_dir = sysroot / "usr/lib/dracut/modules.d/90lanlock"
    dst_bin_dir.mkdir(parents=True, exist_ok=True)
    dst_dracut_dir.mkdir(parents=True, exist_ok=True)

    installed: list[Path] = []
    dst_lanlock = dst_bin_dir / "lanlock"
    dst_client = dst_bin_dir / "lanlock-client"
    shutil.copy2(src_lanlock, dst_lanlock)
    shutil.copy2(src_client, dst_client)
    os.chmod(dst_lanlock, 0o755)  # noqa: S103
    os.chmod(dst_client, 0o755)  # noqa: S103
    installed.extend([dst_lanlock, dst_client])

    for item in sorted(src_dracut.iterdir()):
        if item.is_file():
            target = dst_dracut_dir / item.name
            shutil.copy2(item, target)
            if item.name.endswith(".sh"):
                os.chmod(target, 0o755)  # noqa: S103
            else:
                os.chmod(target, 0o644)
            installed.append(target)

    return ProvisioningResult(
        source="bundled_payload",
        lanlock_bin=dst_lanlock,
        lanlock_client_bin=dst_client,
        dracut_module_dir=dst_dracut_dir,
        installed_files=installed,
    )


def provision_lanlock_client(
    sysroot: Path,
    *,
    payload_dir: Path = DEFAULT_PAYLOAD_DIR,
    allow_rpm_repo: bool = True,
    run_cmd: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> ProvisioningResult:
    """Provision LAN Lock binaries and dracut module into target sysroot (repo-first + fallback)."""
    pre = _find_preinstalled(sysroot)
    if pre is not None:
        return pre
    if allow_rpm_repo:
        via_rpm = _try_dnf_install(sysroot, run_cmd)
        if via_rpm is not None:
            return via_rpm
    return _install_bundled_payload(sysroot, payload_dir)
