"""Tests for .github/workflows/cut-release.yml, the "Run workflow" button that cuts a release.

The button exists for a maintainer who cannot push a tag. It must build with the same script and
the same pinned actions as release.yml, create the tag only after that script passes, and write
nothing from a job other than the last one.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "cut-release.yml"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"


def _load(path: Path) -> dict[str, Any]:
    loaded = yaml.safe_load(path.read_text())
    assert isinstance(loaded, dict)
    return loaded


def _triggers(wf: dict[str, Any]) -> dict[str, Any]:
    # PyYAML reads the bare key `on` as the boolean True.
    return wf.get("on", wf.get(True))  # type: ignore[no-any-return]


def _steps(job: str) -> list[dict[str, Any]]:
    return _load(WORKFLOW)["jobs"][job]["steps"]  # type: ignore[no-any-return]


def _bodies(job: str) -> str:
    return "\n".join(step["run"] for step in _steps(job) if "run" in step)


def _uses(path: Path) -> list[str]:
    return sorted(re.findall(r"uses:\s*(\S+)", path.read_text()))


def test_only_a_person_starts_it_and_names_the_tag_and_the_commit() -> None:
    triggers = _triggers(_load(WORKFLOW))
    assert list(triggers) == ["workflow_dispatch"]
    inputs = triggers["workflow_dispatch"]["inputs"]
    assert sorted(inputs) == ["commit", "tag"]
    assert all(spec["required"] is True for spec in inputs.values())


def test_only_the_release_job_can_write() -> None:
    wf = _load(WORKFLOW)
    assert wf["permissions"] == {"contents": "read"}
    writers = [n for n, job in wf["jobs"].items() if "write" in str(job.get("permissions", {}))]
    assert writers == ["release"]
    assert wf["jobs"]["release"]["needs"] == "build"


def test_it_uses_the_same_pinned_actions_as_the_tag_workflow() -> None:
    assert _uses(WORKFLOW) == _uses(RELEASE)


def test_no_run_body_holds_an_expression() -> None:
    for job in ("build", "release"):
        assert "${{" not in _bodies(job)


def test_the_build_refuses_a_ref_other_than_main_and_an_existing_tag() -> None:
    body = _bodies("build")
    assert '"$GITHUB_REF" != "refs/heads/main"' in body
    assert "^[0-9a-f]{40}$" in body
    assert 'refs/tags/$TAG"' in body
    assert body.index("git tag -a") < body.index("scripts/release_rehearsal.sh")


def test_the_build_checks_out_the_named_commit_without_credentials() -> None:
    checkout = next(s for s in _steps("build") if "checkout" in s.get("uses", ""))
    assert checkout["with"] == {
        "ref": "${{ inputs.commit }}",
        "fetch-depth": 0,
        "persist-credentials": False,
    }


def test_the_release_creates_an_annotated_tag_then_verifies_it() -> None:
    body = _bodies("release")
    assert body.index("git/tags") < body.index("git/refs") < body.index("gh release create")
    for flag in ("--verify-tag", "--notes-file", "--prerelease"):
        assert flag in body
