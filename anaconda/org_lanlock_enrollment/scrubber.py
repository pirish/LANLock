"""Deterministic secret scrubber for /root/anaconda-ks.cfg and installer logs (FR-035, SC-014).

Redacts:
1. Exact runtime secret strings (enrollment token, LLDESC1 descriptor, break-glass passphrase,
   escrow token, transient LUKS passphrase).
2. Both bare (`enroll-token=...`) and `--`-prefixed (`--enroll-token=...`) Kickstart/CLI
   key-value and whitespace-separated secret arguments (`I3`).
3. Any `LLDESC1:<base64url>` Enrollment Descriptor tokens.
4. Any `Authorization: Bearer <token>` HTTP headers.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

REDACTED_MARKER = "<REDACTED_BY_LANLOCK>"

# Structural regexes covering bare Kickstart directives and -- CLI flags (I3)
_STRUCTURAL_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"LLDESC1:[A-Za-z0-9_-]+"),
        REDACTED_MARKER,
    ),
    (
        re.compile(
            r"(?i)((?:--)?(?:enroll-token|descriptor|breakglass-passphrase|escrow-token|luks-passphrase)\s*[= ]\s*)(\"[^\"]*\"|'[^']*'|[^\s\r\n]+)"
        ),
        rf"\1{REDACTED_MARKER}",
    ),
    (
        re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)([^\s\r\n\"']+)"),
        rf"\1{REDACTED_MARKER}",
    ),
]


def scrub_text(text: str, exact_secrets: Iterable[str] = ()) -> str:
    """Scrub exact runtime secrets and structural credential patterns from text."""
    out = text
    # Sort longest-first so composite secrets (like LLDESC1) are replaced cleanly before substrings
    cleaned_secrets = sorted(
        {s for s in exact_secrets if s and len(s.strip()) >= 4},
        key=len,
        reverse=True,
    )
    for secret in cleaned_secrets:
        out = out.replace(secret, REDACTED_MARKER)
        stripped = secret.strip()
        if stripped != secret:
            out = out.replace(stripped, REDACTED_MARKER)

    for pattern, repl in _STRUCTURAL_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def scrub_file(path: Path, exact_secrets: Iterable[str] = ()) -> bool:
    """Scrub a single file in place; returns True if content changed."""
    if not path.is_file():
        return False
    try:
        original = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    scrubbed = scrub_text(original, exact_secrets)
    if scrubbed != original:
        path.write_text(scrubbed, encoding="utf-8")
        return True
    return False


def scrub_installed_artifacts(
    sysroot: Path,
    exact_secrets: Iterable[str] = (),
    extra_paths: Iterable[Path] = (),
) -> list[str]:
    """Scrub /root/anaconda-ks.cfg, /var/log/anaconda/*, and extra installer logs (FR-035)."""
    candidates: list[Path] = [
        sysroot / "root" / "anaconda-ks.cfg",
        sysroot / "root" / "original-ks.cfg",
    ]
    anaconda_log_dir = sysroot / "var" / "log" / "anaconda"
    if anaconda_log_dir.is_dir():
        for entry in sorted(anaconda_log_dir.rglob("*")):
            if entry.is_file():
                candidates.append(entry)

    for p in extra_paths:
        if p.is_dir():
            candidates.extend(sorted(f for f in p.rglob("*") if f.is_file()))
        else:
            candidates.append(p)

    scrubbed_paths: list[str] = []
    seen: set[Path] = set()
    secret_list = list(exact_secrets)
    for path in candidates:
        if path in seen:
            continue
        seen.add(path)
        if scrub_file(path, secret_list):
            scrubbed_paths.append(str(path))
    return scrubbed_paths
