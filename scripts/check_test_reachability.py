#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail when part of the test tree is invisible to the gates.

Checks, in order:

1. ``pytest --collect-only -q tests/unit`` collects at least one test.
2. Every file under ``tests/unit`` named ``test_*.py`` or ``*_test.py`` contributes at
   least one collected test. A file that collects nothing is an orphan: its tests never run.
3. Every file under ``tests/guards`` is named ``*.test.sh``, the pattern the guard runner
   globs. A file with another name is never executed.

Exit status: 0 reachable, 1 a violation, 2 pytest could not collect (collection error,
usage error, interruption). Status 2 is never a pass.
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
import sys
from pathlib import Path

UNIT_DIR = Path("tests/unit")
GUARD_DIR = Path("tests/guards")
TEST_FILE_PATTERNS = ("test_*.py", "*_test.py")
NODE_ID = re.compile(r"^(?P<path>[^\s:]+\.py)::")


def collect(root: Path) -> tuple[int, str, set[Path], int]:
    """Run pytest in collect-only mode and return (status, output, files, test count)."""
    command = [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"]
    proc = subprocess.run(
        [*command, str(UNIT_DIR)],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    output = proc.stdout + proc.stderr
    files: set[Path] = set()
    tests = 0
    for line in proc.stdout.splitlines():
        match = NODE_ID.match(line)
        if match:
            files.add(Path(match.group("path")))
            tests += 1
    return proc.returncode, output, files, tests


def looks_like_test(path: Path) -> bool:
    return any(fnmatch.fnmatch(path.name, pattern) for pattern in TEST_FILE_PATTERNS)


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    if not (root / UNIT_DIR).is_dir():
        print(f"check_test_reachability: FAIL, {UNIT_DIR} does not exist", file=sys.stderr)
        return 1

    status, output, collected, tests = collect(root)
    if status not in (0, 5):
        print(output, file=sys.stderr)
        print(
            f"check_test_reachability: cannot run: pytest collection exited with status {status}",
            file=sys.stderr,
        )
        return 2
    if tests == 0:
        print(
            f"check_test_reachability: FAIL, zero tests collected from {UNIT_DIR}",
            file=sys.stderr,
        )
        return 1

    problems = 0
    candidates = sorted(p for p in (root / UNIT_DIR).rglob("*.py") if looks_like_test(p))
    for candidate in candidates:
        relative = candidate.relative_to(root)
        if relative not in collected:
            print(
                f"check_test_reachability: orphan test file {relative}: no collected test",
                file=sys.stderr,
            )
            problems += 1

    guard_root = root / GUARD_DIR
    guard_files = (
        sorted(p for p in guard_root.rglob("*") if p.is_file()) if guard_root.is_dir() else []
    )
    for guard in guard_files:
        if not guard.name.endswith(".test.sh"):
            relative = guard.relative_to(root)
            print(
                f"check_test_reachability: {relative} is not named *.test.sh, so no gate runs it",
                file=sys.stderr,
            )
            problems += 1

    if problems:
        print(f"check_test_reachability: FAIL, {problems} unreachable file(s)", file=sys.stderr)
        return 1
    print(
        f"check_test_reachability: OK, {tests} test(s) in {len(collected)} file(s), "
        f"{len(guard_files)} guard test(s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
