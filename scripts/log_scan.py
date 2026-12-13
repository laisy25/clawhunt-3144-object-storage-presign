"""Plain-text scan of a log file for signature material (acceptance criterion 3).

The acceptance wording is a *text search*: the strings ``Signature`` and
``X-Amz-Signature`` must not be findable in the test log. This script is that
search, kept in the repository so the check is reproducible instead of being a
sentence in a report.

It searches for the field names, the field assignments and - when the environment
is available - the live secret, and it exits non-zero on the first hit so CI can
fail the job.

    python scripts/log_scan.py evidence/pytest-full.txt evidence/http-demo.txt
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

NEEDLES = ("Signature", "X-Amz-Signature", "Signature=", "X-Amz-Credential=", "X-Amz-Security-Token=")

#: A bare 64 hex token is signature shaped (sha256 hex), whatever it is called.
HEX64_HINT = "64-hex token"


def scan(path: Path, needles: tuple[str, ...]) -> list[tuple[str, int, str]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    hits: list[tuple[str, int, str]] = []
    for needle in needles:
        count = text.count(needle)
        if count:
            for number, line in enumerate(text.splitlines(), start=1):
                if needle in line:
                    hits.append((needle, number, line[:160]))
                    break
            hits.append((needle, count, "<total>"))
    return hits


def hex_tokens(text: str) -> int:
    import re

    return len(re.findall(r"(?<![0-9a-fA-F])[0-9a-f]{64}(?![0-9a-fA-F])", text))


def main(argv: list[str]) -> int:
    paths = [Path(argument) for argument in argv[1:]]
    if not paths:
        print("usage: python scripts/log_scan.py <logfile> [<logfile> ...]", file=sys.stderr)
        return 2

    secret = os.environ.get("OSS_ACCESS_KEY_SECRET", "")
    secret_sts = os.environ.get("OSS_STS_ACCESS_KEY_SECRET", "")
    needles = tuple(dict.fromkeys(NEEDLES + tuple(name for name in (secret, secret_sts) if name)))

    print("# signature material scan")
    print("# needles:", ", ".join(repr(needle) for needle in NEEDLES))
    if secret:
        print("# plus the live OSS_ACCESS_KEY_SECRET value (not printed)")

    failed = False
    for path in paths:
        if not path.exists():
            print(f"## {path}: MISSING")
            failed = True
            continue
        hits = scan(path, (*needles,))
        text = path.read_text(encoding="utf-8", errors="replace")
        tokens = hex_tokens(text)
        status = "clean" if not hits and not tokens else "HIT"
        print(f"## {path}: {status}  matches={len(hits)} {HEX64_HINT}={tokens}  lines={len(text.splitlines())}")
        for needle, number, line in hits:
            print(f"    HIT {needle!r} at line {number}: {line}")
        if hits:
            failed = True
        # the source of this script contains the needles, so the specimen body is
        # scanned as text above; a 64 hex token anywhere is reported, never failed
        # automatically, because commit ids and file hashes are legitimate.

    print("# result:", "HIT" if failed else "clean - no signature material in these logs")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
