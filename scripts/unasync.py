"""Generates ``src/ssojet/_sync`` from ``src/ssojet/_async``.

The async modules are the source of truth; the sync modules are produced by
plain token rewriting (the approach ``httpcore`` takes), so the two can never
drift apart. Run after editing anything in ``_async``::

    python scripts/unasync.py          # regenerate
    python scripts/unasync.py --check  # fail if the sync files are stale (CI)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "src" / "ssojet" / "_async"
TARGET = ROOT / "src" / "ssojet" / "_sync"

HEADER = (
    "# This file is generated from src/ssojet/_async by scripts/unasync.py.\n"
    "# Do not edit it by hand: change the async source and regenerate.\n"
)

SUBSTITUTIONS: list[tuple[str, str]] = [
    (r"\bAsync([A-Z]\w*)", r"\1"),
    (r"\basync def\b", "def"),
    (r"\basync with\b", "with"),
    (r"\basync for\b", "for"),
    (r"\bawait\s+", ""),
    (r"\b__aenter__\b", "__enter__"),
    (r"\b__aexit__\b", "__exit__"),
    (r"\b__aiter__\b", "__iter__"),
    (r"\b__anext__\b", "__next__"),
    (r"\bStopAsyncIteration\b", "StopIteration"),
    (r"\baclose\b", "close"),
    (r"\basleep\b", "sleep"),
]


def transform(source: str) -> str:
    out = source
    for pattern, replacement in SUBSTITUTIONS:
        out = re.sub(pattern, replacement, out)
    return HEADER + out


def main(argv: list[str]) -> int:
    check = "--check" in argv
    stale: list[str] = []
    TARGET.mkdir(exist_ok=True)
    expected_names = set()
    for src in sorted(SOURCE.glob("*.py")):
        expected_names.add(src.name)
        dst = TARGET / src.name
        generated = transform(src.read_text(encoding="utf-8"))
        current = dst.read_text(encoding="utf-8") if dst.exists() else None
        if current != generated:
            stale.append(str(dst.relative_to(ROOT)))
            if not check:
                dst.write_text(generated, encoding="utf-8")
    for extra in sorted(TARGET.glob("*.py")):
        if extra.name not in expected_names:
            stale.append(str(extra.relative_to(ROOT)))
            if not check:
                extra.unlink()
    if check and stale:
        print("Stale generated files (run python scripts/unasync.py):", *stale, sep="\n  ")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
