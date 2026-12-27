# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/assemble_changelog.py, run against a temporary repository layout."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "assemble_changelog.py"

HEADER = "# Changelog\n\nAll notable changes are documented here.\n\n"
README = "# Changelog fragments\n\nNot a fragment.\n"


def _env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "changelog.d").mkdir()
    (tmp_path / "changelog.d" / "README.md").write_text(README)
    (tmp_path / "CHANGELOG.md").write_text(HEADER + "## [Unreleased]\n")
    return tmp_path


def _fragment(repo: Path, name: str, text: str) -> Path:
    path = repo / "changelog.d" / name
    path.write_text(text)
    return path


def _run(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args, "--root", str(repo), "--date", "2026-12-07"],
        capture_output=True,
        text=True,
        check=False,
        env=_env(),
    )


def _changelog(repo: Path) -> str:
    return (repo / "CHANGELOG.md").read_text()


def test_each_section_lands_under_its_heading_in_canonical_order(repo: Path) -> None:
    for number, section in enumerate(
        ("Security", "Fixed", "Removed", "Deprecated", "Changed", "Added"), start=1
    ):
        _fragment(repo, f"{number}-x.md", f"{section}\n\n- entry {section}.\n")
    result = _run(repo, "v1.2.3")
    assert result.returncode == 0, result.stderr
    text = _changelog(repo)
    assert "## [Unreleased]\n\n## [1.2.3] - 2026-12-07\n\n### Added\n\n- entry Added.\n" in text
    positions = [
        text.index(f"### {s}\n\n- entry {s}.")
        for s in ("Added", "Changed", "Deprecated", "Removed", "Fixed", "Security")
    ]
    assert positions == sorted(positions)


def test_a_none_fragment_is_dropped_and_deleted(repo: Path) -> None:
    _fragment(repo, "1-a.md", "Added\n\n- kept.\n")
    none = _fragment(repo, "2-b.md", "none\n\nInternal rename.\n")
    assert _run(repo, "v1.0.0").returncode == 0
    assert "Internal rename" not in _changelog(repo)
    assert not none.exists()


def test_used_fragments_are_deleted_and_the_readme_stays(repo: Path) -> None:
    used = _fragment(repo, "1-a.md", "Fixed\n\n- repaired.\n")
    assert _run(repo, "v1.0.0").returncode == 0
    assert not used.exists()
    assert (repo / "changelog.d" / "README.md").read_text() == README


def test_a_non_markdown_file_is_not_a_fragment(repo: Path) -> None:
    keep = _fragment(repo, "notes.txt", "whatever")
    _fragment(repo, "1-a.md", "Added\n\n- one.\n")
    assert _run(repo, "v1.0.0").returncode == 0
    assert keep.exists()


def test_fragments_in_one_section_sort_by_issue_number(repo: Path) -> None:
    _fragment(repo, "10-b.md", "Added\n\n- ten.\n")
    _fragment(repo, "9-a.md", "Added\n\n- nine.\n")
    assert _run(repo, "v1.0.0").returncode == 0
    assert _changelog(repo).index("- nine.") < _changelog(repo).index("- ten.")


def test_an_unknown_section_fails_and_changes_nothing(repo: Path) -> None:
    good = _fragment(repo, "1-a.md", "Added\n\n- fine.\n")
    _fragment(repo, "2-b.md", "Improved\n\n- nope.\n")
    before = _changelog(repo)
    result = _run(repo, "v1.0.0")
    assert result.returncode == 1
    assert "2-b.md" in result.stderr and "unknown section 'Improved'" in result.stderr
    assert _changelog(repo) == before
    assert good.exists()


def test_an_empty_body_fails_with_the_cause(repo: Path) -> None:
    _fragment(repo, "1-a.md", "Added\n\n   \n")
    result = _run(repo, "v1.0.0")
    assert result.returncode == 1
    assert "empty body" in result.stderr


def test_a_missing_blank_line_after_the_section_fails(repo: Path) -> None:
    _fragment(repo, "1-a.md", "Added\n- glued.\n")
    result = _run(repo, "v1.0.0")
    assert result.returncode == 1
    assert "blank line" in result.stderr


def test_a_missing_version_fails_with_the_cause(repo: Path) -> None:
    _fragment(repo, "1-a.md", "Added\n\n- one.\n")
    result = _run(repo)
    assert result.returncode == 1
    assert "version" in result.stderr


@pytest.mark.parametrize("bad", ["1.2.3", "v1.2", "v1.2.3-x", "v1.2.3rc"])
def test_a_malformed_version_fails(repo: Path, bad: str) -> None:
    _fragment(repo, "1-a.md", "Added\n\n- one.\n")
    result = _run(repo, bad)
    assert result.returncode == 1
    assert "is not vN.N.N" in result.stderr
    assert "Traceback" not in result.stderr


def test_a_release_candidate_version_is_accepted(repo: Path) -> None:
    _fragment(repo, "1-a.md", "Added\n\n- one.\n")
    assert _run(repo, "v1.2.3rc1").returncode == 0
    assert "## [1.2.3rc1] - 2026-12-07" in _changelog(repo)


def test_unreleased_entries_move_into_the_new_section(repo: Path) -> None:
    (repo / "CHANGELOG.md").write_text(
        HEADER
        + "## [Unreleased]\n\n### Added\n\n- old entry\n  continued.\n\n### Fixed\n\n- old fix.\n"
    )
    _fragment(repo, "1-a.md", "Added\n\n- new entry.\n")
    assert _run(repo, "v1.0.0").returncode == 0
    text = _changelog(repo)
    assert text.startswith(HEADER + "## [Unreleased]\n\n## [1.0.0] - 2026-12-07\n")
    assert "### Added\n\n- old entry\n  continued.\n- new entry.\n" in text
    assert "### Fixed\n\n- old fix.\n" in text
    unreleased = text.split("## [Unreleased]")[1].split("## [1.0.0]")[0]
    assert unreleased.strip() == ""


def test_older_sections_stay_untouched_below_the_new_one(repo: Path) -> None:
    (repo / "CHANGELOG.md").write_text(
        HEADER + "## [Unreleased]\n\n## [0.9.0] - 2026-01-01\n\n### Added\n\n- ancient.\n"
    )
    _fragment(repo, "1-a.md", "Added\n\n- new.\n")
    assert _run(repo, "v1.0.0").returncode == 0
    text = _changelog(repo)
    assert text.index("## [1.0.0]") < text.index(
        "## [0.9.0] - 2026-01-01\n\n### Added\n\n- ancient."
    )


def test_a_release_that_already_exists_fails(repo: Path) -> None:
    (repo / "CHANGELOG.md").write_text(
        HEADER + "## [Unreleased]\n\n## [1.0.0] - 2026-01-01\n\n### Added\n\n- x.\n"
    )
    _fragment(repo, "1-a.md", "Added\n\n- new.\n")
    result = _run(repo, "v1.0.0")
    assert result.returncode == 1
    assert "already" in result.stderr


def test_nothing_to_fold_fails(repo: Path) -> None:
    _fragment(repo, "1-a.md", "none\n\nInternal only.\n")
    result = _run(repo, "v1.0.0")
    assert result.returncode == 1
    assert "no entries" in result.stderr


def test_a_changelog_without_an_unreleased_heading_fails(repo: Path) -> None:
    (repo / "CHANGELOG.md").write_text(HEADER)
    _fragment(repo, "1-a.md", "Added\n\n- one.\n")
    result = _run(repo, "v1.0.0")
    assert result.returncode == 1
    assert "[Unreleased]" in result.stderr


def test_text_under_unreleased_outside_a_section_fails(repo: Path) -> None:
    (repo / "CHANGELOG.md").write_text(HEADER + "## [Unreleased]\n\n- stray.\n")
    _fragment(repo, "1-a.md", "Added\n\n- one.\n")
    result = _run(repo, "v1.0.0")
    assert result.returncode == 1
    assert "outside" in result.stderr


def test_a_bad_date_fails(repo: Path) -> None:
    _fragment(repo, "1-a.md", "Added\n\n- one.\n")
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "v1.0.0", "--root", str(repo), "--date", "7/12/2026"],
        capture_output=True,
        text=True,
        check=False,
        env=_env(),
    )
    assert result.returncode == 1
    assert "date" in result.stderr


def test_the_default_date_is_today_utc(repo: Path) -> None:
    _fragment(repo, "1-a.md", "Added\n\n- one.\n")
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "v1.0.0", "--root", str(repo)],
        capture_output=True,
        text=True,
        check=False,
        env=_env(),
    )
    assert result.returncode == 0, result.stderr
    assert re.search(r"^## \[1\.0\.0\] - \d{4}-\d{2}-\d{2}$", _changelog(repo), re.MULTILINE)


def test_every_committed_fragment_can_be_released(repo: Path) -> None:
    """A fragment the release script refuses blocks the release, long after its merge."""
    _fragment(repo, "0-seed.md", "Added\n\n- a release needs one entry.\n")
    for path in (SCRIPT.parents[1] / "changelog.d").glob("*.md"):
        (repo / "changelog.d" / path.name).write_bytes(path.read_bytes())

    result = _run(repo, "v9.9.9")

    assert result.returncode == 0, result.stderr
