# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/check_docs_links.py, run against small temporary document trees."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_docs_links.py"


def _run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--root", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _write(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A clean tree: a README, a contributing guide, and two docs pages that link each other."""
    _write(
        tmp_path,
        "README.md",
        "# Title\n\nSee [the guide](docs/guide.md) and [rules](CONTRIBUTING.md).\n",
    )
    _write(tmp_path, "CONTRIBUTING.md", "# Contributing\n\nRead [the guide](docs/guide.md).\n")
    _write(tmp_path, "docs/guide.md", "# Guide\n\n## Set up\n\nGo to [more](more.md).\n")
    _write(tmp_path, "docs/more.md", "# More\n\n## Details\n\nBack to [the guide](guide.md).\n")
    return tmp_path


def test_a_clean_tree_passes_and_reports_what_it_read(tree: Path) -> None:
    result = _run(tree)
    assert result.returncode == 0, result.stderr
    assert "check_docs_links: OK" in result.stdout
    assert "4 files" in result.stdout


def test_a_link_to_a_missing_file_fails_with_file_line_and_target(tree: Path) -> None:
    _write(tree, "docs/more.md", "# More\n\n## Details\n\nSee [gone](missing.md).\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "docs/more.md:5:" in result.stderr
    assert "missing.md" in result.stderr
    assert "does not exist" in result.stderr


def test_a_link_to_a_missing_heading_fails(tree: Path) -> None:
    _write(tree, "CONTRIBUTING.md", "# Contributing\n\nRead [it](docs/guide.md#no-such-heading).\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "CONTRIBUTING.md:3:" in result.stderr
    assert "no heading" in result.stderr


def test_an_anchor_inside_the_same_file_is_checked(tree: Path) -> None:
    _write(tree, "docs/more.md", "# More\n\n## Details\n\n[up](#details) and [lost](#elsewhere).\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "#elsewhere" in result.stderr
    assert "#details" not in result.stderr


def test_a_docs_page_that_links_outside_docs_fails(tree: Path) -> None:
    _write(tree, "docs/more.md", "# More\n\nSee [the rules](../CONTRIBUTING.md).\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "docs/more.md:3:" in result.stderr
    assert "leaves docs/" in result.stderr


def test_a_root_file_may_link_into_docs_and_to_other_root_files(tree: Path) -> None:
    _write(tree, "LICENSE", "text\n")
    _write(tree, "README.md", "# T\n\n[a](docs/guide.md) [b](LICENSE) [c](CONTRIBUTING.md)\n")
    assert _run(tree).returncode == 0


def test_links_in_code_are_ignored(tree: Path) -> None:
    _write(
        tree,
        "docs/more.md",
        "# More\n\nUse `[x](nope.md)` inline.\n\n"
        "```md\n[y](also-nope.md)\n```\n\n"
        "~~~\n[z](nor-this.md)\n~~~\n\n"
        "[ok](guide.md)\n",
    )
    result = _run(tree)
    assert result.returncode == 0, result.stderr


def test_external_links_are_not_fetched_or_checked(tree: Path) -> None:
    _write(
        tree,
        "docs/more.md",
        "# More\n\n[a](https://example.org/x) [b](mailto:a@example.org) [c](http://example.org)\n\n[ok](guide.md)\n",
    )
    assert _run(tree).returncode == 0


def test_an_image_and_an_html_attribute_are_checked(tree: Path) -> None:
    _write(
        tree,
        "README.md",
        '# T\n\n![logo](assets/logo.svg)\n\n<img src="assets/other.svg">\n\n[g](docs/guide.md)\n',
    )
    result = _run(tree)
    assert result.returncode == 1
    assert "assets/logo.svg" in result.stderr
    assert "assets/other.svg" in result.stderr
    _write(tree, "assets/logo.svg", "<svg/>")
    _write(tree, "assets/other.svg", "<svg/>")
    assert _run(tree).returncode == 0


def test_a_srcset_attribute_is_checked(tree: Path) -> None:
    _write(
        tree,
        "README.md",
        '# T\n\n<picture><source srcset="assets/dark.svg"><img src="docs/guide.md"></picture>\n',
    )
    result = _run(tree)
    assert result.returncode == 1
    assert "assets/dark.svg" in result.stderr


def test_a_reference_style_definition_is_checked(tree: Path) -> None:
    _write(tree, "docs/more.md", "# More\n\nSee [the guide][g].\n\n[g]: nope.md\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "docs/more.md:5:" in result.stderr
    assert "nope.md" in result.stderr


def test_a_title_after_the_target_is_not_part_of_it(tree: Path) -> None:
    _write(
        tree,
        "docs/more.md",
        "# More\n\n[g](guide.md \"The guide\") and [h](guide.md#set-up 'Set up')\n",
    )
    assert _run(tree).returncode == 0


def test_a_directory_target_counts_as_existing(tree: Path) -> None:
    _write(tree, "docs/decisions/0001-x.md", "# One\n")
    _write(tree, "docs/more.md", "# More\n\n[all](decisions/) and [g](guide.md)\n")
    assert _run(tree).returncode == 0


def test_a_percent_encoded_target_resolves(tree: Path) -> None:
    _write(tree, "docs/a b.md", "# A\n")
    _write(tree, "docs/more.md", "# More\n\n[a](a%20b.md) and [g](guide.md)\n")
    assert _run(tree).returncode == 0


def test_a_root_absolute_target_resolves_from_the_repository_root(tree: Path) -> None:
    _write(tree, "README.md", "# T\n\n[g](/docs/guide.md) and [c](/CONTRIBUTING.md)\n")
    assert _run(tree).returncode == 0
    _write(tree, "README.md", "# T\n\n[g](/docs/nope.md)\n")
    assert _run(tree).returncode == 1


@pytest.mark.parametrize(
    ("heading", "anchor"),
    [
        ("## Set up", "set-up"),
        ("## `scripts/ci-local.sh` and hooks", "scriptsci-localsh-and-hooks"),
        ("## Why: the 3 rules!", "why-the-3-rules"),
        ("## Under_score and CamelCase", "under_score-and-camelcase"),
        ("## [A link](guide.md) in a heading", "a-link-in-a-heading"),
        ("## Trailing hashes ##", "trailing-hashes"),
    ],
)
def test_heading_anchors_follow_the_github_rule(tree: Path, heading: str, anchor: str) -> None:
    _write(tree, "docs/more.md", f"# More\n\n{heading}\n")
    _write(tree, "docs/guide.md", f"# Guide\n\n[x](more.md#{anchor})\n")
    result = _run(tree)
    assert result.returncode == 0, result.stderr


def test_a_repeated_heading_gets_a_numeric_suffix(tree: Path) -> None:
    _write(tree, "docs/more.md", "# More\n\n## Same\n\n## Same\n")
    _write(
        tree,
        "docs/guide.md",
        "# Guide\n\n[a](more.md#same) [b](more.md#same-1) [c](more.md#same-2)\n",
    )
    result = _run(tree)
    assert result.returncode == 1
    assert "#same-2" in result.stderr
    assert "#same-1" not in result.stderr


def test_a_heading_inside_a_code_block_is_not_an_anchor(tree: Path) -> None:
    _write(tree, "docs/more.md", "# More\n\n```md\n## Fake\n```\n")
    _write(tree, "docs/guide.md", "# Guide\n\n[x](more.md#fake)\n")
    assert _run(tree).returncode == 1


def test_an_anchor_on_a_non_markdown_target_is_not_checked(tree: Path) -> None:
    _write(tree, "src/code.py", "x = 1\n")
    _write(tree, "README.md", "# T\n\n[line](src/code.py#L1) and [g](docs/guide.md)\n")
    assert _run(tree).returncode == 0


def test_a_link_to_this_repositorys_own_blob_url_must_name_a_path_that_exists(tree: Path) -> None:
    own = "https://github.com/someone/apts-conformance"
    _write(tree, "src/code.py", "x = 1\n")
    _write(
        tree,
        "docs/more.md",
        f"# More\n\n[a]({own}/blob/main/src/code.py#L1) [b]({own}/tree/main/src) [g](guide.md)\n",
    )
    assert _run(tree).returncode == 0
    _write(tree, "docs/more.md", f"# More\n\n[a]({own}/blob/main/src/gone.py) [g](guide.md)\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "docs/more.md:3:" in result.stderr
    assert "src/gone.py" in result.stderr
    assert "does not exist" in result.stderr


def test_a_blob_url_of_another_repository_is_left_alone(tree: Path) -> None:
    _write(
        tree,
        "docs/more.md",
        "# More\n\n[a](https://github.com/someone/other/blob/main/nothing.py) [g](guide.md)\n",
    )
    assert _run(tree).returncode == 0


def test_a_blob_url_on_another_branch_is_left_alone(tree: Path) -> None:
    own = "https://github.com/someone/apts-conformance"
    _write(tree, "docs/more.md", f"# More\n\n[a]({own}/blob/v0.1.0/gone.py) [g](guide.md)\n")
    assert _run(tree).returncode == 0


def test_a_raw_html_link_to_a_page_may_name_the_built_html_file(tree: Path) -> None:
    _write(
        tree,
        "docs/more.md",
        '# More\n\n<a href="guide.html">go</a> <a href="guide.html#set-up">set up</a>\n',
    )
    assert _run(tree).returncode == 0


def test_a_raw_html_link_to_a_page_that_has_no_source_fails(tree: Path) -> None:
    _write(tree, "docs/more.md", '# More\n\n<a href="nowhere.html">go</a>\n')
    result = _run(tree)
    assert result.returncode == 1
    assert "nowhere.html" in result.stderr


def test_a_raw_html_link_to_a_missing_heading_fails(tree: Path) -> None:
    _write(tree, "docs/more.md", '# More\n\n<a href="guide.html#no-such">go</a>\n')
    result = _run(tree)
    assert result.returncode == 1
    assert "#no-such" in result.stderr


def test_a_markdown_link_to_an_html_file_stays_literal(tree: Path) -> None:
    _write(tree, "docs/more.md", "# More\n\n[go](guide.html)\n")
    result = _run(tree)
    assert result.returncode == 1
    assert "guide.html" in result.stderr


def test_an_empty_tree_is_refused_not_passed(tmp_path: Path) -> None:
    result = _run(tmp_path)
    assert result.returncode == 1
    assert "no Markdown file" in result.stderr


def test_a_tree_with_files_and_no_links_is_refused(tmp_path: Path) -> None:
    _write(tmp_path, "README.md", "# Title\n\nNo links here.\n")
    result = _run(tmp_path)
    assert result.returncode == 1
    assert "no link" in result.stderr


def test_several_problems_are_all_listed_before_exit(tree: Path) -> None:
    _write(tree, "docs/more.md", "# More\n\n[a](x1.md) [b](x2.md)\n\n[c](x3.md)\n")
    result = _run(tree)
    assert result.returncode == 1
    for name in ("x1.md", "x2.md", "x3.md"):
        assert name in result.stderr
    assert "3 broken" in result.stderr


# --- the generated site ---------------------------------------------------------------


@pytest.fixture
def site(tmp_path: Path) -> Path:
    _write(tmp_path, "index.html", '<a href="guide.html">g</a> <a href="https://example.org">x</a>')
    _write(tmp_path, "guide.html", '<h2 id="set-up">Set up</h2><a href="index.html#top">i</a>')
    _write(tmp_path, "sub/page.html", '<a href="../guide.html#set-up">g</a><img src="../logo.svg">')
    _write(tmp_path, "logo.svg", "<svg/>")
    _write(
        tmp_path,
        "index.html",
        '<a href="guide.html">g</a> <a href="sub/page.html">p</a> <h1 id="top">T</h1>',
    )
    return tmp_path


def test_a_clean_site_passes(site: Path) -> None:
    result = _run(site, "--html", str(site))
    assert result.returncode == 0, result.stderr
    assert "check_docs_links: OK" in result.stdout


def test_a_site_link_to_a_missing_page_fails(site: Path) -> None:
    _write(site, "guide.html", '<a href="gone.html">x</a>')
    result = _run(site, "--html", str(site))
    assert result.returncode == 1
    assert "guide.html" in result.stderr
    assert "gone.html" in result.stderr


def test_a_site_link_to_a_missing_id_fails(site: Path) -> None:
    _write(site, "sub/page.html", '<a href="../guide.html#nope">g</a>')
    result = _run(site, "--html", str(site))
    assert result.returncode == 1
    assert "#nope" in result.stderr


def test_a_site_link_to_a_missing_image_fails(site: Path) -> None:
    (site / "logo.svg").unlink()
    result = _run(site, "--html", str(site))
    assert result.returncode == 1
    assert "logo.svg" in result.stderr


def test_a_site_link_to_a_folder_needs_an_index_page(site: Path) -> None:
    _write(site, "sub/index.html", "<h1>Sub</h1>")
    _write(site, "guide.html", '<h2 id="set-up">S</h2><a href="sub/">folder</a>')
    assert _run(site, "--html", str(site)).returncode == 0
    (site / "sub" / "index.html").unlink()
    result = _run(site, "--html", str(site))
    assert result.returncode == 1
    assert "sub/" in result.stderr


def test_the_print_page_is_skipped(site: Path) -> None:
    _write(site, "print.html", '<a href="#chapter">x</a><a href="gone.html">y</a>')
    assert _run(site, "--html", str(site)).returncode == 0


def test_a_missing_site_directory_is_refused(tmp_path: Path) -> None:
    result = _run(tmp_path, "--html", str(tmp_path / "book"))
    assert result.returncode == 1
    assert "does not exist" in result.stderr


def test_a_site_without_pages_is_refused(tmp_path: Path) -> None:
    (tmp_path / "book").mkdir()
    result = _run(tmp_path, "--html", str(tmp_path / "book"))
    assert result.returncode == 1
    assert "no HTML page" in result.stderr


def test_the_real_repository_passes() -> None:
    root = Path(__file__).resolve().parents[2]
    result = _run(root)
    assert result.returncode == 0, result.stderr
