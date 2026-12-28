#!/usr/bin/env python3
"""Conventional-Commits semantic version calculator for GitHub Actions releases.

Inspects git tags (`vMAJOR.MINOR.PATCH`) and commits since the latest tag to compute
the next semantic version:
  - `<type>!: ...` or `BREAKING CHANGE:` in commit body -> MAJOR bump
  - `feat` / `feat(...)` -> MINOR bump
  - `fix` / `perf` / `refactor` -> PATCH bump
  - `docs` / `chore` / `ci` / `test` / `style` / `build` only -> no release (unless forced)

When no `v*.*.*` tag exists yet in the repository, initializes from Cargo.toml's workspace
version (default `0.1.0`) when releasable commits exist (or `1.0.0` on a breaking commit).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

SEMVER_TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
CARGO_VERSION_RE = re.compile(r'^\s*version\s*=\s*"(\d+\.\d+\.\d+)"\s*$', re.MULTILINE)
CONVENTIONAL_HEADER_RE = re.compile(r"^(?P<type>[a-zA-Z]+)(?:\([^)]*\))?(?P<breaking>!)?:\s+.+$")


@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int

    def bump(self, kind: str) -> "SemVer":
        if kind == "major":
            return SemVer(self.major + 1, 0, 0)
        if kind == "minor":
            return SemVer(self.major, self.minor + 1, 0)
        if kind == "patch":
            return SemVer(self.major, self.minor, self.patch + 1)
        return self

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    @classmethod
    def parse(cls, raw: str) -> "SemVer":
        m = SEMVER_TAG_RE.match(raw.strip())
        if not m:
            cleaned = raw.strip().lstrip("v")
            parts = cleaned.split(".")
            if len(parts) != 3 or not all(p.isdigit() for p in parts):
                raise ValueError(f"invalid semver: {raw!r}")
            return cls(int(parts[0]), int(parts[1]), int(parts[2]))
        return cls(int(m.group(1)), int(m.group(2)), int(m.group(3)))


def detect_bump(commit_messages: Iterable[str]) -> str:
    """Return 'major', 'minor', 'patch', or 'none' for a sequence of commit messages."""
    bump = "none"
    rank = {"none": 0, "patch": 1, "minor": 2, "major": 3}

    for msg in commit_messages:
        lines = msg.strip().splitlines()
        if not lines:
            continue
        header = lines[0].strip()
        body = "\n".join(lines[1:])

        if "BREAKING CHANGE:" in body or "BREAKING-CHANGE:" in body:
            return "major"

        m = CONVENTIONAL_HEADER_RE.match(header)
        if not m:
            continue
        ctype = m.group("type").lower()
        is_breaking = bool(m.group("breaking"))
        if is_breaking:
            return "major"
        if ctype == "feat":
            cand = "minor"
        elif ctype in ("fix", "perf", "refactor"):
            cand = "patch"
        else:
            cand = "none"

        if rank[cand] > rank[bump]:
            bump = cand

    return bump


def _git(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def latest_semver_tag() -> Optional[str]:
    out = _git("tag", "--list", "v*.*.*", "--sort=-v:refname")
    for line in out.splitlines():
        tag = line.strip()
        if SEMVER_TAG_RE.match(tag):
            return tag
    return None


def commits_since(tag: Optional[str]) -> list[str]:
    rev_range = f"{tag}..HEAD" if tag else "HEAD"
    sep = "===LANLOCK_COMMIT_SEP==="
    out = _git("log", rev_range, f"--format=%B{sep}")
    return [chunk.strip() for chunk in out.split(sep) if chunk.strip()]


def cargo_workspace_version(cargo_toml: Path = Path("Cargo.toml")) -> SemVer:
    if cargo_toml.is_file():
        m = CARGO_VERSION_RE.search(cargo_toml.read_text(encoding="utf-8"))
        if m:
            return SemVer.parse(m.group(1))
    return SemVer(0, 1, 0)


def compute_next_release(
    *,
    last_tag: Optional[str],
    messages: Iterable[str],
    initial_version: SemVer,
    force_bump: str = "auto",
) -> tuple[bool, str, SemVer]:
    """Return `(should_release, bump_kind, next_version)`."""
    if force_bump in ("patch", "minor", "major"):
        bump = force_bump
    else:
        bump = detect_bump(messages)

    if last_tag is None:
        if bump == "none":
            return False, "none", initial_version
        if bump == "major" and initial_version.major == 0:
            return True, "major", SemVer(1, 0, 0)
        return True, bump, initial_version

    current = SemVer.parse(last_tag)
    if bump == "none":
        return False, "none", current
    return True, bump, current.bump(bump)


def main() -> int:
    parser = argparse.ArgumentParser(description="Compute next semantic version from git history.")
    parser.add_argument(
        "--force-bump",
        choices=("auto", "patch", "minor", "major"),
        default="auto",
        help="Override automatic Conventional Commit bump detection.",
    )
    parser.add_argument(
        "--github-output",
        default=os.environ.get("GITHUB_OUTPUT", ""),
        help="Optional path to GitHub Actions $GITHUB_OUTPUT file.",
    )
    args = parser.parse_args()

    last_tag = latest_semver_tag()
    messages = commits_since(last_tag)
    initial = cargo_workspace_version()

    should_release, bump_kind, next_ver = compute_next_release(
        last_tag=last_tag,
        messages=messages,
        initial_version=initial,
        force_bump=args.force_bump,
    )
    next_tag = f"v{next_ver}"

    outputs = {
        "previous_tag": last_tag or "",
        "bump": bump_kind,
        "version": str(next_ver),
        "tag": next_tag,
        "should_release": "true" if should_release else "false",
    }

    for k, v in outputs.items():
        print(f"{k}={v}")

    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as fh:
            for k, v in outputs.items():
                fh.write(f"{k}={v}\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
