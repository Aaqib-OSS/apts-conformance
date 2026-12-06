#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fold changelog fragments into a dated release section of CHANGELOG.md.

Usage: assemble_changelog.py vX.Y.Z [--root DIR] [--date YYYY-MM-DD]

Reads every ``changelog.d/*.md`` except ``README.md`` (format in changelog.d/README.md) and
any entries left under ``## [Unreleased]``, and writes a new ``## [X.Y.Z] - DATE`` section
below an empty ``[Unreleased]``. Entries are grouped by section in Keep a Changelog order.
Fragments whose section is ``none`` are dropped. Every fragment it read is deleted, after
CHANGELOG.md was written.

The script checks everything before it writes anything. A bad fragment, a malformed version,
a release that already exists or a release with no entries exits 1 and leaves the tree as it
was. The cause goes to stderr.
"""

from __future__ import annotations

import argparse
import datetime
import re
import sys
from pathlib import Path

SECTIONS = ("Added", "Changed", "Deprecated", "Removed", "Fixed", "Security")
VERSION_RE = re.compile(r"^v(\d+\.\d+\.\d+(?:rc\d+)?)$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
UNRELEASED = "## [Unreleased]"


class Refusal(Exception):
    """A reason to stop with exit status 1."""


def _fragment_key(path: Path) -> tuple[int, str]:
    head = path.name.split("-", 1)[0]
    return (int(head) if head.isdigit() else 10**9, path.name)


def read_fragments(root: Path) -> tuple[dict[str, list[str]], list[Path]]:
    """Return entries by section and every fragment file that was read."""
    directory = root / "changelog.d"
    if not directory.is_dir():
        raise Refusal(f"{directory} is not a directory")
    entries: dict[str, list[str]] = {name: [] for name in SECTIONS}
    used: list[Path] = []
    problems: list[str] = []
    for path in sorted(directory.glob("*.md"), key=_fragment_key):
        if path.name == "README.md":
            continue
        used.append(path)
        lines = path.read_text(encoding="utf-8").splitlines()
        section = lines[0].strip() if lines else ""
        if section != "none" and section not in SECTIONS:
            problems.append(f"{path.name}: unknown section {section!r}")
            continue
        if len(lines) > 1 and lines[1].strip():
            problems.append(f"{path.name}: a blank line must follow the section line")
            continue
        body = "\n".join(lines[2:]).strip()
        if not body:
            problems.append(f"{path.name}: empty body")
            continue
        if section != "none":
            entries[section].append(body)
    if problems:
        raise Refusal("\n".join(problems))
    return entries, used


def split_changelog(text: str) -> tuple[str, str, str]:
    """Split into the text before ``[Unreleased]``, its body and the older releases."""
    lines = text.splitlines()
    try:
        start = lines.index(UNRELEASED)
    except ValueError:
        raise Refusal(f"CHANGELOG.md has no '{UNRELEASED}' heading") from None
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## [")), len(lines))
    return (
        "\n".join(lines[:start]),
        "\n".join(lines[start + 1 : end]),
        "\n".join(lines[end:]),
    )


def unreleased_entries(body: str) -> dict[str, str]:
    """Parse the body of ``[Unreleased]`` into section name to entry text."""
    found: dict[str, list[str]] = {}
    current: str | None = None
    for line in body.splitlines():
        heading = re.match(r"^### (.+?)\s*$", line)
        if heading:
            current = heading.group(1)
            if current not in SECTIONS:
                raise Refusal(f"[Unreleased] has an unknown section {current!r}")
            found.setdefault(current, [])
        elif current is not None:
            found[current].append(line)
        elif line.strip():
            raise Refusal("[Unreleased] has text outside a ### section")
    return {
        name: "\n".join(lines).strip() for name, lines in found.items() if "".join(lines).strip()
    }


def assemble(root: Path, tag: str, date: str) -> int:
    match = VERSION_RE.match(tag)
    if not match:
        raise Refusal(f"version {tag!r} is not vN.N.N or vN.N.NrcN")
    version = match.group(1)
    if not DATE_RE.match(date):
        raise Refusal(f"date {date!r} is not YYYY-MM-DD")
    try:
        datetime.date.fromisoformat(date)
    except ValueError:
        raise Refusal(f"date {date!r} is not a real date") from None

    fragments, used = read_fragments(root)
    changelog = root / "CHANGELOG.md"
    before, unreleased_body, after = split_changelog(changelog.read_text(encoding="utf-8"))
    if re.search(rf"^## \[{re.escape(version)}\]", after, re.MULTILINE):
        raise Refusal(f"CHANGELOG.md already has a section for {version}")

    left = unreleased_entries(unreleased_body)
    blocks: list[str] = []
    for name in SECTIONS:
        chunks = ([left[name]] if name in left else []) + fragments[name]
        if chunks:
            blocks.append(f"### {name}\n\n" + "\n".join(chunks))
    if not blocks:
        raise Refusal("no entries to release: every fragment is 'none' and [Unreleased] is empty")

    section = f"## [{version}] - {date}\n\n" + "\n\n".join(blocks)
    parts = [before.rstrip("\n"), UNRELEASED, section]
    if after.strip():
        parts.append(after.strip("\n"))
    changelog.write_text("\n\n".join(parts) + "\n", encoding="utf-8")
    for path in used:
        path.unlink()
    print(f"assemble_changelog: wrote [{version}] with {len(used)} fragment(s) folded in")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="assemble_changelog.py", add_help=True)
    parser.add_argument("version", nargs="?", help="release tag, for example v1.2.3")
    parser.add_argument("--root", default=".", help="repository root (default: .)")
    parser.add_argument("--date", default=None, help="release date, default today in UTC")
    args = parser.parse_args(argv)
    try:
        if args.version is None:
            raise Refusal("missing version: pass the release tag, for example v1.2.3")
        date = args.date or datetime.datetime.now(datetime.UTC).date().isoformat()
        return assemble(Path(args.root), args.version, date)
    except Refusal as error:
        print(f"assemble_changelog: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
