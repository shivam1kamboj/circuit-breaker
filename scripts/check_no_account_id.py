#!/usr/bin/env python3
"""Fail if any tracked file holds a 12-digit AWS account number other than 000000000000
inside an ARN (arn:aws:...:<12 digits>:) or a cbpoc-...-<12 digits>- bucket name.

Works both in a git checkout (uses `git ls-files`) and in a `git archive` throwaway copy
(walks regular files under the current directory). Never prints the matched digits.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ARN_RE = re.compile(r"arn:aws:[a-z0-9-]+:[a-z0-9-]*:([0-9]{12}):")
BUCKET_RE = re.compile(r"cbpoc-[a-z0-9-]+-([0-9]{12})(?:[-/\"'\s]|$)")
MASK = "000000000000"


def find_leaks_in_text(text: str) -> int:
    """Return the count of non-zero 12-digit account ID matches in `text`."""
    hits = [m.group(1) for m in ARN_RE.finditer(text) if m.group(1) != MASK]
    hits += [m.group(1) for m in BUCKET_RE.finditer(text) if m.group(1) != MASK]
    return len(hits)


def tracked_files(root: Path) -> list[Path]:
    if (root / ".git").exists():
        out = subprocess.check_output(["git", "ls-files"], cwd=root).decode()
        return [root / p for p in out.splitlines() if p]
    return [p for p in sorted(root.rglob("*")) if p.is_file() and ".venv" not in p.parts]


def check_root(root: Path) -> tuple[int, list[tuple[str, int]]]:
    files = tracked_files(root)
    bad: list[tuple[str, int]] = []
    for p in files:
        if not p.is_file():
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        n = find_leaks_in_text(txt)
        if n:
            bad.append((str(p.relative_to(root)), n))
    return len(files), bad


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path.cwd()
    total, bad = check_root(root)
    if bad:
        print(f"FAIL: AWS account number found in {len(bad)} tracked file(s):")
        for rel, n in bad:
            print(f"  {rel} ({n} match(es))")
        return 1
    print(f"OK: no AWS account number in {total} tracked files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
