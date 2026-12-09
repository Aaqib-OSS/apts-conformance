#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that every relative link in the documentation resolves.

Usage: check_docs_links.py [--root DIR] [--html DIR]

Without ``--html`` the script reads the Markdown files of the repository: every ``*.md`` in
``--root`` (default: the repository root) and every ``*.md`` under ``docs/``. For each
relative link it requires that the target file or directory exists and, when the link names a
heading of a Markdown file, that the heading exists under the rule GitHub uses to make anchors.
Links in code spans and fenced code blocks are skipped. External links are not fetched.

A page under ``docs/`` must not link to a file outside ``docs/``. The documentation site
serves only that folder, so such a link works on GitHub and breaks on the site. The way out is
an absolute ``https://github.com/OWNER/apts-conformance/blob/main/PATH`` URL, and the script
requires that ``PATH`` exists in the working tree, so a rename cannot leave the link dead.

With ``--html DIR`` the script reads the built site instead: every ``href`` and ``src`` of
every page (``print.html`` and ``404.html`` aside) must resolve to a file of the site, and a
fragment must name an ``id`` of its page.

Exit status: 0 when every link resolves, 1 for a broken link or a scan with nothing to check
(no Markdown file, no link, no page), 2 for bad usage.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote

_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_CODE_SPAN = re.compile(r"(`+)(?:(?!\1).)+?\1")
_INLINE = re.compile(r"\]\(\s*(<[^>]+>|[^)\s]+)")
_DEFINITION = re.compile(r"^ {0,3}\[[^\]]+\]:\s*(<[^>]+>|\S+)")
_ATTRIBUTE = re.compile(r"""\b(?:src|href|srcset)\s*=\s*"([^"]+)\"""")
_HEADING = re.compile(r"^ {0,3}#{1,6}[ \t]+(.*?)[ \t]*#*[ \t]*$")
_NAMED_ANCHOR = re.compile(r"""\b(?:id|name)\s*=\s*"([^"]+)\"""")
_MARKDOWN_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_HTML_TAG = re.compile(r"<[^>]+>")
_NOT_SLUG = re.compile(r"[^\w\- ]")
_HTML_ID = re.compile(r"""\bid\s*=\s*"([^"]+)\"""")
_HTML_LINK = re.compile(r"""\b(?:href|src)\s*=\s*"([^"]*)\"""")
_SKIPPED_PAGES = frozenset({"print.html", "404.html"})
_OWN_URL = re.compile(r"^https://github\.com/[^/]+/apts-conformance/(?:blob|tree)/main/([^#?]+)")


def _is_external(target: str) -> bool:
    """Return True for ``https://x``, ``mailto:x``, ``//x`` and any other scheme."""
    return target.startswith("//") or re.match(r"[A-Za-z][A-Za-z0-9+.\-]*:", target) is not None


def _slug(heading: str) -> str:
    """Return the anchor GitHub makes from the text of a heading."""
    text = _MARKDOWN_LINK.sub(r"\1", heading).replace("`", "")
    text = _HTML_TAG.sub("", text).lower()
    return _NOT_SLUG.sub("", text).replace(" ", "-")


def _outside_fences(text: str) -> list[tuple[int, str]]:
    """Return (line number, line) for the lines of ``text`` that sit outside a code fence."""
    kept: list[tuple[int, str]] = []
    fence = ""
    for number, line in enumerate(text.splitlines(), 1):
        match = _FENCE.match(line)
        if fence:
            if match and match.group(1)[0] == fence[0] and len(match.group(1)) >= len(fence):
                fence = ""
            continue
        if match:
            fence = match.group(1)
            continue
        kept.append((number, line))
    return kept


def _anchors(path: Path, cache: dict[Path, set[str]]) -> set[str]:
    """Return the anchors of a Markdown file: its heading slugs and its named HTML anchors."""
    if path not in cache:
        found: set[str] = set()
        seen: dict[str, int] = {}
        for _number, line in _outside_fences(path.read_text(encoding="utf-8", errors="replace")):
            heading = _HEADING.match(line)
            if heading:
                slug = _slug(heading.group(1))
                count = seen.get(slug, 0)
                seen[slug] = count + 1
                found.add(slug if count == 0 else f"{slug}-{count}")
            found.update(_NAMED_ANCHOR.findall(line))
        cache[path] = found
    return cache[path]


def _links(path: Path) -> list[tuple[int, str, bool]]:
    """Return (line number, target, raw HTML) for every link of a Markdown file outside code.

    The last item is True for a target that sits in an HTML attribute. The site builder leaves
    such a target as written, so the author names the built ``page.html``, not ``page.md``.
    """
    found: list[tuple[int, str, bool]] = []
    for number, line in _outside_fences(path.read_text(encoding="utf-8", errors="replace")):
        line = _CODE_SPAN.sub(lambda match: " " * len(match.group(0)), line)
        targets = [m.group(1) for m in _INLINE.finditer(line)]
        definition = _DEFINITION.match(line)
        if definition:
            targets.append(definition.group(1))
        found.extend((number, target.strip("<>"), False) for target in targets)
        for value in (m.group(1) for m in _ATTRIBUTE.finditer(line)):
            found.extend(
                (number, part.split()[0], True) for part in value.split(",") if part.strip()
            )
    return found


def _markdown_files(root: Path) -> list[Path]:
    files = sorted(root.glob("*.md"))
    docs = root / "docs"
    if docs.is_dir():
        files.extend(sorted(docs.rglob("*.md")))
    return files


def _check_markdown(root: Path) -> int:
    files = _markdown_files(root)
    if not files:
        print(f"check_docs_links: no Markdown file found under {root}", file=sys.stderr)
        return 1
    docs = root / "docs"
    cache: dict[Path, set[str]] = {}
    broken: list[str] = []
    checked = 0
    for page in files:
        in_docs = docs in page.parents
        for number, target, raw_html in _links(page):
            own = _OWN_URL.match(target)
            if own:
                checked += 1
                if not Path(os.path.normpath(root / unquote(own.group(1)))).exists():
                    broken.append(
                        f"{page.relative_to(root)}:{number}: {target}: "
                        f"{own.group(1)} does not exist in this repository"
                    )
                continue
            if not target or _is_external(target):
                continue
            checked += 1
            where = f"{page.relative_to(root)}:{number}: {target}"
            raw_path, _hash, fragment = target.partition("#")
            raw_path = raw_path.partition("?")[0]
            if raw_path:
                base = root if raw_path.startswith("/") else page.parent
                destination = Path(os.path.normpath(base / unquote(raw_path).lstrip("/")))
                source = destination.with_suffix(".md")
                if raw_html and destination.suffix == ".html" and source.is_file():
                    destination = source
            else:
                destination = page
            if not destination.exists():
                broken.append(f"{where}: the target does not exist")
                continue
            if in_docs and docs != destination and docs not in destination.parents:
                broken.append(
                    f"{where}: leaves docs/, which the site does not serve; use an absolute URL"
                )
                continue
            if fragment and destination.is_file() and destination.suffix == ".md":
                if unquote(fragment) not in _anchors(destination, cache):
                    broken.append(f"{where}: no heading or anchor #{fragment} in that file")
    if checked == 0:
        print(
            f"check_docs_links: no link in {len(files)} file(s); the scan would be vacuous",
            file=sys.stderr,
        )
        return 1
    return _report(broken, checked, f"{len(files)} files")


def _check_html(site: Path) -> int:
    if not site.is_dir():
        print(f"check_docs_links: {site} does not exist", file=sys.stderr)
        return 1
    pages = [p for p in sorted(site.rglob("*.html")) if p.name not in _SKIPPED_PAGES]
    if not pages:
        print(f"check_docs_links: no HTML page in {site}", file=sys.stderr)
        return 1
    ids: dict[Path, set[str]] = {}

    def page_ids(path: Path) -> set[str]:
        if path not in ids:
            ids[path] = set(_HTML_ID.findall(path.read_text(encoding="utf-8", errors="replace")))
        return ids[path]

    broken: list[str] = []
    checked = 0
    for page in pages:
        text = page.read_text(encoding="utf-8", errors="replace")
        for target in _HTML_LINK.findall(text):
            if not target or target == "#" or _is_external(target):
                continue
            checked += 1
            where = f"{page.relative_to(site)}: {target}"
            raw_path, _hash, fragment = target.partition("#")
            raw_path = raw_path.partition("?")[0]
            destination = (
                Path(os.path.normpath(page.parent / unquote(raw_path))) if raw_path else page
            )
            if destination.is_dir():
                destination = destination / "index.html"
            if not destination.is_file():
                broken.append(f"{where}: the target does not exist")
            elif fragment and destination.suffix == ".html":
                if unquote(fragment) not in page_ids(destination):
                    broken.append(f"{where}: no element with id {fragment} in that page")
    if checked == 0:
        print(f"check_docs_links: no link in {len(pages)} page(s)", file=sys.stderr)
        return 1
    return _report(broken, checked, f"{len(pages)} pages")


def _report(broken: list[str], checked: int, scope: str) -> int:
    if broken:
        print("\n".join(broken), file=sys.stderr)
        print(
            f"check_docs_links: FAIL, {len(broken)} broken link(s) among {checked}", file=sys.stderr
        )
        return 1
    print(f"check_docs_links: OK, {checked} links in {scope}")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Check the relative links of the documentation.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--html", type=Path, help="check this built site instead of the Markdown")
    args = parser.parse_args(argv)
    if args.html is not None:
        return _check_html(args.html)
    return _check_markdown(args.root)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
