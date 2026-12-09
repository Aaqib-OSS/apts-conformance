"""The files GitHub reads to route a newcomer: the code owners and the issue chooser."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CODEOWNERS = ROOT / ".github" / "CODEOWNERS"
CHOOSER = ROOT / ".github" / "ISSUE_TEMPLATE" / "config.yml"


def _rules(text: str) -> list[tuple[str, list[str]]]:
    """Return (pattern, owners) for every rule line of a CODEOWNERS file."""
    rules = []
    for raw in text.splitlines():
        line = raw.split("#", maxsplit=1)[0].strip()
        if line:
            pattern, *owners = line.split()
            rules.append((pattern, owners))
    return rules


def _links(text: str) -> dict[str, str]:
    """Return {url: about} for every contact link of the chooser."""
    links = {}
    for block in re.split(r"\n\s*-\s+name:", text)[1:]:
        url = re.search(r"^\s*url:\s*(\S+)\s*$", block, re.MULTILINE)
        about = re.search(r"^\s*about:\s*(.+?)\s*$", block, re.MULTILINE)
        assert url and about, f"a contact link lacks a url or an about: {block!r}"
        links[url.group(1)] = about.group(1)
    return links


def test_codeowners_gives_every_file_a_named_owner() -> None:
    rules = _rules(CODEOWNERS.read_text(encoding="utf-8"))
    assert rules, "CODEOWNERS holds no rule"
    catch_all = [owners for pattern, owners in rules if pattern == "*"]
    assert catch_all, "CODEOWNERS has no catch-all `*` rule"
    for owner in catch_all[-1]:
        assert re.fullmatch(r"@[A-Za-z0-9][A-Za-z0-9-]*", owner), f"not a user name: {owner}"
    assert catch_all[-1], "the catch-all rule names no owner"


def test_the_issue_chooser_keeps_blank_issues_off() -> None:
    text = CHOOSER.read_text(encoding="utf-8")
    assert re.search(r"^blank_issues_enabled:\s*false\s*$", text, re.MULTILINE)


def test_the_issue_chooser_points_to_security_docs_and_the_standard() -> None:
    links = _links(CHOOSER.read_text(encoding="utf-8"))
    assert "https://github.com/vladimirrott/apts-conformance/security/advisories/new" in links
    assert "https://vladimirrott.github.io/apts-conformance/" in links
    assert "https://github.com/OWASP/APTS" in links
    for url, about in links.items():
        assert url.startswith("https://"), f"a contact link is not https: {url}"
        assert len(about) >= 20, f"the about of {url} says too little"
