# SPDX-License-Identifier: Apache-2.0
"""Tests for the jobs of .github/workflows/ci.yml.

``tests/interop`` sits outside the default ``testpaths``, so the only automated run of it is the
``interop`` job. These tests sit in the default gate and fail when that job is removed, stops
running the suite, can report a pass for a suite that failed or did not run, or stops being
advisory. They also pin the job names the branch ruleset requires (``docs/maintainers.md``).
"""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"

VENV = ["python", "-m", "venv", ".venv"]
PIP_UPGRADE = [".venv/bin/python", "-m", "pip", "install", "--upgrade", "pip"]
PIP_INSTALL = [".venv/bin/python", "-m", "pip", "install", "-e", ".[dev,interop]"]
PYTEST = [".venv/bin/python", "-m", "pytest", "tests/interop", "-q"]


@pytest.fixture(scope="module")
def workflow() -> dict[str, Any]:
    loaded = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def interop_job(workflow: dict[str, Any]) -> dict[str, Any]:
    assert "interop" in workflow["jobs"], "ci.yml has no interop job, so nothing runs tests/interop"
    job = workflow["jobs"]["interop"]
    assert isinstance(job, dict)
    return job


def commands(job: dict[str, Any]) -> list[list[str]]:
    """Return every line of every ``run`` step of ``job``, split the way a shell splits it."""
    return [
        shlex.split(line)
        for step in job["steps"]
        for line in step.get("run", "").splitlines()
        if line.strip()
    ]


def test_the_interop_job_installs_the_extra_and_then_runs_the_suite(
    workflow: dict[str, Any],
) -> None:
    """The harness must sit next to the interpreter that runs pytest (tests/interop/conftest.py)."""
    interop = interop_job(workflow)
    lines = commands(interop)
    assert PIP_INSTALL in lines
    assert PYTEST in lines, "the suite runs as exactly this command, with nothing that hides a fail"
    assert lines.index(PIP_INSTALL) < lines.index(PYTEST)


def test_no_step_of_the_interop_job_can_hide_a_failure_or_be_skipped(
    workflow: dict[str, Any],
) -> None:
    """Advisory is a property of the job. A forgiving step would turn a failed suite green."""
    interop = interop_job(workflow)
    assert "if" not in interop, "a skipped job reports success"
    for step in interop["steps"]:
        assert "continue-on-error" not in step, step
        assert "if" not in step, step
        assert "shell" not in step, step


def test_nothing_can_change_what_the_interop_job_runs(workflow: dict[str, Any]) -> None:
    """An allow list: a variable, a default shell or an extra line can skip the suite and pass.

    ``PYTEST_ADDOPTS=--co`` only collects the tests, and ``exit 0`` above the command never
    reaches it. Add a key here only after checking that it cannot do the same.
    """
    assert not {"env", "defaults"} & set(workflow), "these reach every step of every job"
    interop = interop_job(workflow)
    assert set(interop) == {"name", "runs-on", "timeout-minutes", "continue-on-error", "steps"}
    for step in interop["steps"]:
        assert set(step) <= ({"uses", "with"} if "uses" in step else {"name", "run"}), step
    assert [step["uses"].partition("@")[0] for step in interop["steps"] if "uses" in step] == [
        "actions/checkout",
        "actions/setup-python",
    ]
    runs = [step["run"].strip().splitlines() for step in interop["steps"] if "run" in step]
    assert [[shlex.split(line) for line in run] for run in runs] == [
        [VENV, PIP_UPGRADE, PIP_INSTALL],
        [PYTEST],
    ]


def test_the_interop_job_runs_for_every_pull_request(workflow: dict[str, Any]) -> None:
    """A path or branch filter would leave a change to the toolkit unchecked."""
    # YAML 1.1, which PyYAML follows, reads the key ``on`` as the boolean true.
    triggers = cast("dict[object, Any]", workflow)[True]
    assert triggers == {"push": {"branches": ["main"]}, "pull_request": None}


def test_the_interop_job_is_advisory(workflow: dict[str, Any]) -> None:
    """A failure of this job fails neither the run nor any job the branch ruleset requires."""
    assert interop_job(workflow)["continue-on-error"] is True
    for name, job in workflow["jobs"].items():
        assert "needs" not in job, f"job {name} must not wait for another job"


def test_the_required_checks_keep_their_names(workflow: dict[str, Any]) -> None:
    """The ruleset requires ``gate (python 3.11)`` and ``gate (python 3.13)``; dco is ``dco``."""
    jobs = workflow["jobs"]
    assert jobs["gate"]["name"] == "gate (python ${{ matrix.python }})"
    assert jobs["gate"]["strategy"]["matrix"]["python"] == ["3.11", "3.13"]
    assert "name" not in jobs["dco"]
    assert "continue-on-error" not in jobs["gate"]
    assert "continue-on-error" not in jobs["dco"]
    assert interop_job(workflow)["name"] == "interop (advisory)"


def test_the_interop_job_holds_read_access_and_no_secret(workflow: dict[str, Any]) -> None:
    interop = interop_job(workflow)
    assert interop.get("permissions", workflow["permissions"]) == {"contents": "read"}
    text = yaml.safe_dump(interop)
    assert "secrets." not in text
    assert "github.token" not in text
    checkout = [s for s in interop["steps"] if s.get("uses", "").startswith("actions/checkout@")]
    assert len(checkout) == 1
    assert checkout[0]["with"]["persist-credentials"] is False


def test_the_interop_job_is_bounded_in_time(workflow: dict[str, Any]) -> None:
    assert 0 < interop_job(workflow)["timeout-minutes"] <= 30
